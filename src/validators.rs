//! Source-vs-base validators: checks that compare a new file set
//! against a base file set, one finding per problem, each with a
//! severity. The precommit gate and the SR filing check both run
//! the registry, so a check written once is enforced at
//! submission time.
//!
//! A new validator is one implementation of [`SourceValidator`]
//! plus one registration line in [`ValidatorRegistry::new`]: no
//! new plumbing, no new call sites. The changelog validation is
//! the second: it runs the whole changelog validation over the new
//! and base `.changes` files, returning one error finding per rule
//! breach. The source-files cross-check is the third: it runs the
//! `check source-files` both-directions check over the new file
//! set, returning one error finding per missing entry or stray file.
//! The version-downgrade guard is the fourth: it refuses a filed
//! EVR older than the target's on a release target, and allows
//! it on Tumbleweed. The source-URL check is the fifth: it
//! downloads every URL `Source:` in the new file set and compares it with
//! the committed file, returning one error finding per mismatch or
//! unreachable URL. It is the one validator that fetches: its
//! downloader and committed side arrive through the run context,
//! never through the view.

use crate::changelog::files::needs_no_source_line;
use crate::changelog::spec::{
    TARBALL_SUFFIXES, expand_source_value, has_unresolved_macro, parse_spec, resolves_via_obscpio,
    source_value_matches_expanded,
};
use crate::changelog::validate::{
    ExpectedRefs, PackageSnapshot, PreparedValidation, Rule, ValidateOptions, ValidationReport,
    validate_prepared,
};
use crate::error::{ErrorKind, GeectlError};
use crate::local_build::{ServiceUrlOutcome, UrlDownloader};
use crate::spec::extract_spec_version;
use crate::text::has_suffix_ci;
use crate::version::{Evr, compare_versions, is_evr_part};
use crate::working_copy::md5_of_file;
use serde::Serialize;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;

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

/// What a submission targets: the rolling release or a versioned
/// release. A version downgrade is an error on a release target
/// and fine on Tumbleweed — a downgrade there is a normal part of
/// the rolling flow, not a mistake to refuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    /// The rolling release: `openSUSE:Factory` and its
    /// subprojects (staging targets included).
    Tumbleweed,
    /// Any other target: a versioned release.
    Release,
}

/// Classify a submission target by its project name:
/// `openSUSE:Factory` and its subprojects are Tumbleweed;
/// anything else is a release. The same `openSUSE:Factory` /
/// `openSUSE:Factory:*` shape the build scope uses for a Factory
/// target.
pub fn target_kind_for(project: &str) -> TargetKind {
    if project == "openSUSE:Factory" || project.starts_with("openSUSE:Factory:") {
        TargetKind::Tumbleweed
    } else {
        TargetKind::Release
    }
}

/// Whether a `Source:` value names a tarball a buildtime service
/// generates from a committed `.obscpio`: the tarball is generated
/// during the build and never committed, so there is no committed
/// file to compare — the same stem rule `resolves_via_obscpio`
/// applies to a `Source:` entry. The `_service` presence gate is
/// part of the rule: without a `_service` file no service runs,
/// so a committed `.obscpio` alone never skips the download — a
/// package carrying `foo-2.0.obscpio` with no `_service` has its
/// URL verified like any other.
/// The committed files a URL-source check compares against: the
/// md5 of a named file when it is committed, and whether a name
/// is committed at all. The directory check hashes lazily —
///
/// hashing every file up front fails the whole check on one
/// unreadable irrelevant file — while the remote check reads the
/// listing md5s, which are already in hand.
pub trait CommittedFiles {
    /// The md5 of a committed file, or `None` when it is not
    /// committed. Only a file a `Source:` actually references is
    /// ever hashed: an unreadable referenced file is a real
    /// failure, an unreadable irrelevant one is not.
    fn md5(&self, name: &str) -> Result<Option<String>, GeectlError>;
    /// Whether the name is committed, without reading any file:
    /// the `_service` / `*.obscpio` presence gate needs names
    /// only, never bytes.
    fn contains(&self, name: &str) -> bool;
}

/// The changelog validation inputs a call site supplies beyond the
/// file sets: the validate options (submitter identity, upstream
/// release list, entry count, downgrade handling) and the expected
/// CVE/bug references the new entries must mention. A caller that
/// knows them — the daemon, which files under a resolved identity
/// and knows the CVEs a plan claims — passes them here so the
/// scoped changelog validation judges those rules itself and
/// returns complete findings; a caller that does not (the
/// precommit gate, the SR filing check) passes none and the
/// lookup rules report themselves skipped, never passed silently.
/// The downgrade handling composes with the context's target
/// kind: either one allowing or deferring a downgrade skips the
/// upstream-releases OLDER finding, so inconsistent inputs
/// resolve permissively — options refusing a downgrade on a
/// Tumbleweed target still allow it, and options refusing one on
/// a known release target still defer it to the version
/// validator. A caller that wants the changelog itself to refuse
/// a downgrade names no target kind. Shared references only,
/// like the rest of the context; `Debug` reports presence and
/// counts, never the identity itself.
#[derive(Clone, Copy)]
pub struct ChangelogInputs<'a> {
    /// The validate options for the scoped changelog validation.
    pub options: &'a ValidateOptions<'a>,
    /// The expected references the new entries must mention.
    pub expected: &'a ExpectedRefs<'a>,
}

impl fmt::Debug for ChangelogInputs<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChangelogInputs")
            .field("entries", &self.options.entries)
            .field("releases", &self.options.releases.is_some())
            .field("expected_author", &self.options.expected_author.is_some())
            .field("news_section", &self.options.news_section.is_some())
            .field("downgrade_allowed", &self.options.downgrade_allowed)
            .field("downgrade_deferred", &self.options.downgrade_deferred)
            .field("expected_cves", &self.expected.cves.map(|set| set.len()))
            .field("expected_bugs", &self.expected.bugs.map(|set| set.len()))
            .finish()
    }
}

/// What a validator run knows about the submission beyond the file
/// sets: the target the submission goes to, when the call site
/// knows it, and the fetch inputs the source-URL validator needs.
/// The filing check names its target project; the precommit gate
/// names none — it cannot know where the submission will go, so
/// the target-relative rules that need it report themselves
/// skipped there instead of judging a target they cannot see.
/// The fetch inputs are `None` unless the call site passes them —
/// a caller without them gets the validator's skipped outcome,
/// never a download it did not ask for. The context stays `Copy`
/// (shared references only); `Debug` is manual, reporting only
/// whether the fetch inputs are present, since trait objects
/// carry no `Debug`.
#[derive(Clone, Copy, Default)]
pub struct ValidationCtx<'a> {
    /// The submission target's kind, or `None` when the call site
    /// names no submission target.
    pub target_kind: Option<TargetKind>,
    /// The URL downloader the source-URL validator fetches through,
    /// or `None` when the call site passes none.
    pub downloader: Option<&'a (dyn UrlDownloader + Send + Sync)>,
    /// The committed files the source-URL validator compares
    /// downloads against, or `None` when the call site passes none.
    pub committed: Option<&'a (dyn CommittedFiles + Send + Sync)>,
    /// The changelog inputs the changelog validator judges with,
    /// or `None` when the call site passes none — the validator
    /// then runs the default options and the lookup rules skip.
    pub changelog: Option<ChangelogInputs<'a>>,
    /// Newest N `.changes` entries the changelog validator lints
    /// and allows vs the target, overriding the changelog inputs'
    /// count when set (`--entries` on a filing leaf).
    pub changelog_entries: Option<usize>,
}

impl fmt::Debug for ValidationCtx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidationCtx")
            .field("target_kind", &self.target_kind)
            .field("downloader", &self.downloader.is_some())
            .field("committed", &self.committed.is_some())
            .field("changelog", &self.changelog)
            .field("changelog_entries", &self.changelog_entries)
            .finish()
    }
}

/// A check over a new effective package against a base one: the
/// view carries the resolved file set — the expanded file set,
/// link target resolved, spec contents decoded lossy — and the
/// base is `None` for a first submission, no base to compare
/// against. A validator reads only the files it cares about and
/// returns one finding per problem, each with its severity.
/// A validator is shared between the precommit gate and the SR
/// filing check, and the gate runs across threads: it must be safe
/// to share, so the trait carries `Send` + `Sync`. A validator
/// holds no mutable state — it reads the files it is given and
/// returns findings — so the bound costs nothing.
pub trait SourceValidator: Send + Sync {
    /// The validator's name, for the debug channel.
    fn name(&self) -> &'static str;

    /// Validate the new files against the base files, in the run
    /// context: the target the submission goes to, when the call
    /// site knows it. A validator that needs the target — the
    /// version-downgrade guard — reads it from the context; the
    /// others ignore it.
    fn validate(
        &self,
        new_files: &EffectivePackage,
        base_files: Option<&EffectivePackage>,
        ctx: ValidationCtx<'_>,
    ) -> Vec<Finding>;

    /// The rules this validator could not run over the file sets:
    /// one rendered line per skipped rule, `skipped: <rule>: <reason>`.
    /// A validator that runs every rule reports nothing; the
    /// changelog validator reports the lookup rules the registry
    /// never runs, so a clean pass never hides them. The default
    /// is empty — most validators skip nothing.
    fn skipped(
        &self,
        _new_files: &EffectivePackage,
        _base_files: Option<&EffectivePackage>,
        _ctx: ValidationCtx<'_>,
    ) -> Vec<String> {
        Vec::new()
    }
}

/// The validators the precommit gate and the SR filing check run:
/// every registered validator, in registration order, over the
/// same new and base file sets. Adding a validator is one
/// implementation plus one line in [`ValidatorRegistry::new`].
#[derive(Clone)]
pub struct ValidatorRegistry {
    validators: Vec<&'static dyn SourceValidator>,
    force: bool,
    entries: Option<usize>,
}

impl ValidatorRegistry {
    /// The registry with the built-in validators.
    pub fn new() -> Self {
        ValidatorRegistry {
            force: false,
            entries: None,
            validators: vec![
                &CopyrightHolderValidator,
                &ChangelogValidator,
                &SourceFilesValidator,
                &VersionDowngradeValidator,
                &SourceUrlValidator,
            ],
        }
    }

    /// Bypass validator refusals: error findings downgrade to
    /// warnings, still reported (`--force` on a filing leaf).
    pub fn with_force(mut self, force: bool) -> Self {
        self.force = force;
        self
    }

    /// Whether validator refusals are bypassed.
    pub fn force(&self) -> bool {
        self.force
    }

    /// Newest N `.changes` entries the changelog validator lints
    /// and allows vs the target (`--entries` on a filing leaf).
    pub fn with_entries(mut self, entries: usize) -> Self {
        self.entries = Some(entries.max(1));
        self
    }

    /// The configured changelog entry count.
    pub fn entries(&self) -> Option<usize> {
        self.entries
    }

    /// Register one more validator, run after the built-ins.
    pub fn register(&mut self, validator: &'static dyn SourceValidator) {
        self.validators.push(validator);
    }

    /// Run every registered validator over the new and base file
    /// sets, in registration order, and collect the findings.
    pub fn run(
        &self,
        new_files: &EffectivePackage,
        base_files: Option<&EffectivePackage>,
        ctx: ValidationCtx<'_>,
    ) -> Vec<Finding> {
        let mut ctx = ctx;
        if ctx.changelog_entries.is_none() {
            ctx.changelog_entries = self.entries;
        }
        self.validators
            .iter()
            .flat_map(|validator| validator.validate(new_files, base_files, ctx))
            .map(|mut finding| {
                if self.force {
                    finding.severity = Severity::Warning;
                }
                finding
            })
            .collect()
    }

    /// The rules no registered validator could run over the file
    /// sets, in registration order — the counterpart of [`Self::run`]
    /// for the rules the registry never runs, so the call sites
    /// surface them instead of passing silently.
    pub fn skipped(
        &self,
        new_files: &EffectivePackage,
        base_files: Option<&EffectivePackage>,
        ctx: ValidationCtx<'_>,
    ) -> Vec<String> {
        let mut ctx = ctx;
        if ctx.changelog_entries.is_none() {
            ctx.changelog_entries = self.entries;
        }
        self.validators
            .iter()
            .flat_map(|validator| validator.skipped(new_files, base_files, ctx))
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

/// One resolved file set a validator reads: the effective package
/// — the expanded file set, link target resolved, with the spec
/// contents decoded lossy — so every validator reads the same
/// view and none re-implements the listing, expansion, or
/// decoding rules. The call sites build it (the filing check from
/// the OBS reads, the precommit gate from the local directory
/// plus the base revision); a validator never sees a raw listing.
/// Files are `(name, content)` pairs, sorted by name; content
/// rides only for `.spec` and `.changes` files, matched
/// case-insensitively, and every other file is present by name
/// only with empty content.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EffectivePackage {
    files: Vec<(String, String)>,
}

impl EffectivePackage {
    /// The view over the given files, sorted by name so a run is
    /// deterministic regardless of the listing order.
    pub fn new(mut files: Vec<(String, String)>) -> Self {
        files.sort_by(|a, b| a.0.cmp(&b.0));
        EffectivePackage { files }
    }

    /// The files of the view, sorted by name.
    pub fn files(&self) -> &[(String, String)] {
        &self.files
    }

    /// The file names of the view, in order.
    pub fn names(&self) -> Vec<&str> {
        self.files.iter().map(|(name, _)| name.as_str()).collect()
    }

    /// Whether the view carries a `.spec` file, matched
    /// case-insensitively: a `FOO.SPEC`-only package is a spec
    /// package, not a spec-less one.
    pub fn has_spec(&self) -> bool {
        self.files
            .iter()
            .any(|(name, _)| has_suffix_ci(name, ".spec"))
    }

    /// Whether the view carries a `_service` file: the gate for
    /// the buildtime-service rules — a committed `.obscpio`
    /// resolves a `Source:` tarball only when a service runs, so
    /// a spoofed archive with no `_service` never skips a check.
    /// The gate lives on the view, not in each validator, so no
    /// validator can forget it.
    pub fn has_service_file(&self) -> bool {
        self.files.iter().any(|(name, _)| name == "_service")
    }

    /// The `.spec` files of the view with their parsed identity:
    /// the file name, the spec's own `Name:` tag, and its
    /// `Version:`. The name mapping is what the version guard
    /// matches on across a rename: a spec renamed to another
    /// file still compares against the base spec carrying the
    /// same `Name:`.
    pub fn specs(&self) -> Vec<SpecIdentity> {
        self.files
            .iter()
            .filter(|(name, _)| has_suffix_ci(name, ".spec"))
            .map(|(name, content)| {
                let parsed = parse_spec(content);
                SpecIdentity {
                    file: name.clone(),
                    name: parsed.name,
                    version: extract_spec_version(content),
                    epoch: parsed.epoch,
                    release: parsed.release,
                }
            })
            .collect()
    }
}

/// One `.spec` file of an effective package as the validators see
/// it: the file name, the spec's own `Name:` tag, and its
/// `Version:`, `Epoch:`, and `Release:` values — `None` when the
/// spec carries no such tag, `Some("")` for a present-but-empty
/// `Epoch:`/`Release:`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecIdentity {
    pub file: String,
    pub name: Option<String>,
    pub version: Option<String>,
    pub epoch: Option<String>,
    pub release: Option<String>,
}

/// One validator run's outcome, findings and skips together: a
/// clean pass never hides a check that never ran, and a finding
/// never rides without the skips beside it. The filing check
/// clears and records the whole report at once, so a reused
/// filing cannot report a previous filing's outcome on one side
/// and the new filing's on the other.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidatorReport {
    pub findings: Vec<Finding>,
    pub skipped: Vec<String>,
}

impl ValidatorReport {
    /// The empty report: no findings, no skips.
    pub fn empty() -> Self {
        Self::default()
    }

    /// The report of one run: the findings plus the rules the run
    /// could not run.
    pub fn new(findings: Vec<Finding>, skipped: Vec<String>) -> Self {
        ValidatorReport { findings, skipped }
    }
}

/// Warn when a spec drops a third-party `# Copyright` holder of
/// its base revision: the first validator on the registry. Hand
/// edits and template refreshes drop such lines, and nothing
/// reported it — a dropped holder is a warning, never a refusal:
/// the header template regenerates SUSE/Novell lines, so those
/// are excluded, and the comparison is by name only, so a year
/// bump or an added e-mail stays quiet. The detection follows
/// spec-cleaner's `RpmCopyright`: the notice forms it recognizes,
/// the year-led continuation lines, and its boilerplate rule for
/// SUSE holder lines.
pub struct CopyrightHolderValidator;

impl SourceValidator for CopyrightHolderValidator {
    fn name(&self) -> &'static str {
        "copyright-holder"
    }

    fn validate(
        &self,
        new_files: &EffectivePackage,
        base_files: Option<&EffectivePackage>,
        _ctx: ValidationCtx<'_>,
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

/// Validate the `.changes` files against the base: the whole
/// changelog validation as one registry validator — the entry
/// shape, the target-relative rules, the file references — scoped
/// to the submission, so a legacy quirk in the target's history
/// never refuses a filing. The options and expected references
/// ride in through the run context ([`ChangelogInputs`]): a call
/// site that supplies them gets those rules judged here, complete;
/// one that does not gets the default options, and the rules that
/// need a lookup the registry does not do — upstream releases,
/// the submitter identity, NEWS — are skipped inside the
/// validation, like `changelog validate` without them. Skipped
/// rules are surfaced, never passed silently: see
/// [`SourceValidator::skipped`].
/// `files-referenced-in-spec` is excluded from the registry
/// findings here: the source-files validator owns the
/// file-reference check, so a stray file is reported once, not
/// twice — [`ChangelogValidator::report`] carries it for a caller
/// that runs no source-files validator. Every finding is an
/// error: a changelog finding refuses the gate and the filing
/// alike.
pub struct ChangelogValidator;

impl SourceValidator for ChangelogValidator {
    fn name(&self) -> &'static str {
        "changelog"
    }

    fn validate(
        &self,
        new_files: &EffectivePackage,
        base_files: Option<&EffectivePackage>,
        ctx: ValidationCtx<'_>,
    ) -> Vec<Finding> {
        Self::run_changelog(new_files, base_files, ctx)
            .findings
            .into_iter()
            .filter(|finding| finding.rule != Rule::FilesReferencedInSpec)
            .map(|finding| {
                Finding::error(
                    finding.rule.id(),
                    format!("{}:{}: {}", finding.file, finding.line, finding.message),
                )
            })
            .collect()
    }

    fn skipped(
        &self,
        new_files: &EffectivePackage,
        base_files: Option<&EffectivePackage>,
        ctx: ValidationCtx<'_>,
    ) -> Vec<String> {
        Self::run_changelog(new_files, base_files, ctx)
            .skipped
            .into_iter()
            .map(|skipped| format!("skipped: {}: {}", skipped.rule.id(), skipped.reason))
            .collect()
    }
}

impl ChangelogValidator {
    /// The complete scoped changelog report for the file sets:
    /// the whole changelog validation, scoped to the submission,
    /// judged with the context's changelog inputs when the call
    /// site supplies them — identity, release list, entry count,
    /// downgrade handling and expected references all judged
    /// here, so the findings and the skipped rules are the whole
    /// verdict and no caller merges a second run into it. Unlike
    /// the registry findings, the report keeps
    /// `files-referenced-in-spec`: a caller running this validator
    /// alone (no source-files validator beside it) still gets the
    /// file-reference verdict. One caveat to the completeness: on
    /// a known release target the downgrade verdict defers to the
    /// version validator (see [`ChangelogInputs`]), so a caller
    /// running this report alone on such a target reads the
    /// downgrade as a recorded skip, not a finding — the skipped
    /// rules are part of the verdict, and a caller that reads
    /// only `findings` must name no target kind.
    pub fn report(
        &self,
        new_files: &EffectivePackage,
        base_files: Option<&EffectivePackage>,
        ctx: ValidationCtx<'_>,
    ) -> ValidationReport {
        Self::run_changelog(new_files, base_files, ctx)
    }

    /// The scoped changelog report for the file sets: the whole
    /// changelog validation, scoped to the submission. The target
    /// kind rides in from the call: on Tumbleweed the upstream-releases
    /// OLDER finding is skipped because a downgrade is allowed, and
    /// on a known release target it is skipped because the version
    /// validator refuses the downgrade there — the one place a
    /// downgrade refuses. With no target kind named (the precommit
    /// gate) the OLDER finding stands: there the changelog is the
    /// only voice. A call site's own downgrade handling in its
    /// changelog inputs stands beside the target kind's: either
    /// one allowing or deferring the downgrade skips the OLDER
    /// finding, so a caller that already judged the downgrade is
    /// never refused it a second time here. `validate` reads its
    /// findings and `skipped` its skipped rules, so the validation
    /// runs once per call — pure in-memory work over the
    /// snapshots, no server reads.
    fn run_changelog(
        new_files: &EffectivePackage,
        base_files: Option<&EffectivePackage>,
        ctx: ValidationCtx<'_>,
    ) -> ValidationReport {
        let local = PackageSnapshot::from_pairs(new_files.files());
        let target = base_files.map(|base| PackageSnapshot::from_pairs(base.files()));
        let downgrade_allowed = ctx.target_kind == Some(TargetKind::Tumbleweed);
        // A known release target defers the OLDER finding to
        // the version validator: it is the one place a
        // downgrade refuses there, so the changelog records a
        // skip with a reason instead of a second refusal of
        // the same downgrade. An unknown target keeps the
        // OLDER finding — the gate runs with no target kind,
        // and there the changelog is the only voice.
        let downgrade_deferred =
            ctx.target_kind.is_some() && ctx.target_kind != Some(TargetKind::Tumbleweed);
        let default_expected = ExpectedRefs::default();
        let (options, expected) = match ctx.changelog {
            Some(inputs) => {
                #[allow(deprecated)]
                let options = ValidateOptions {
                    entries: ctx.changelog_entries.unwrap_or(inputs.options.entries),
                    news_section: inputs.options.news_section,
                    releases: inputs.options.releases.clone(),
                    expected_author: inputs.options.expected_author,
                    downgrade_allowed: inputs.options.downgrade_allowed || downgrade_allowed,
                    downgrade_deferred: inputs.options.downgrade_deferred || downgrade_deferred,
                    tarball_present: inputs.options.tarball_present,
                    news_lookup_failed: inputs.options.news_lookup_failed,
                };
                (options, inputs.expected)
            }
            None => (
                ValidateOptions {
                    entries: ctx.changelog_entries.unwrap_or(1),
                    downgrade_allowed,
                    downgrade_deferred,
                    ..ValidateOptions::default()
                },
                &default_expected,
            ),
        };
        validate_prepared(
            PreparedValidation::new(&local, target.as_ref()),
            &options,
            expected,
            true,
        )
    }
}

/// Cross-check a package's spec `Source:`/`Patch:` entries against
/// the files in the new set, in both directions — the `check
/// source-files` leaf as one registry validator, over the file
/// sets the gate and the filing check already carry, so the same
/// drift refuses in the gate and at filing alike. Every
/// `.spec` file in the new set is checked; the base plays no part:
/// a file the submission drops needs no entry, and an entry the
/// submission adds must resolve in the submission. The entry counts
/// carry every spec's entries, so a second spec's stray file is
/// still flagged. Files the shared exemption set covers — the spec
/// and changes files themselves, service files, generated files —
/// need no entry. A `Source:` naming the tarball a buildtime
/// service generates from a committed `.obscpio` resolves against
/// that archive, under the same macro rules. A set with no spec
/// yields nothing: the call site skips a spec-less package before
/// running the registry, and the validator must not invent
/// findings for a package it cannot parse. Every finding is an
/// error: a missing entry or a stray file refuses the gate and the
/// filing alike.
pub struct SourceFilesValidator;

/// One `Source:`/`Patch:` entry of a `.spec` file: the spec it came
/// from, its kind, its value, and the spec's own `Name:`/`Version:`
/// tags for macro pinning. One type for the validators and the
/// `check` leaf alike, so the entry a check reads is the entry a
/// validator reads.
pub(crate) struct SourceEntry {
    pub(crate) spec: String,
    pub(crate) kind: &'static str,
    pub(crate) value: String,
    pub(crate) name: Option<String>,
    pub(crate) version: Option<String>,
}

/// The `Source:`/`Patch:` entries of the view's `.spec` files, in
/// file order: the shared entry collection for the validators that
/// read spec entries — the source-files cross-check and the
/// source-URL check read the same entries, so a spec parsed once
/// never drifts between them.
fn source_entries(new_files: &EffectivePackage) -> Vec<SourceEntry> {
    let mut entries: Vec<SourceEntry> = Vec::new();
    for (name, content) in new_files.files() {
        if !has_suffix_ci(name, ".spec") {
            continue;
        }
        let parsed = parse_spec(content);
        for value in parsed.sources {
            entries.push(SourceEntry {
                spec: name.clone(),
                kind: "Source",
                value,
                name: parsed.name.clone(),
                version: parsed.version.clone(),
            });
        }
        for value in parsed.patches {
            entries.push(SourceEntry {
                spec: name.clone(),
                kind: "Patch",
                value,
                name: parsed.name.clone(),
                version: parsed.version.clone(),
            });
        }
    }
    entries
}

/// One spec token (Version/Epoch/Release spelling, or a whole
/// EVR) for a finding message: bounded and stripped of terminal
/// controls, since the token comes from an untrusted spec file
/// and the library `Finding` is printed raw downstream — a bidi
/// or escape character in a Release token must not reach the
/// terminal through the diagnostic.
fn echo_spec_token(value: &str) -> String {
    let stripped = crate::debug::strip_terminal_controls(value);
    stripped.chars().take(64).collect()
}

/// Sanitize a Source: value (or a basename derived from one) for
/// a diagnostic: URL-shaped values redact, plain file names render
/// verbatim.
fn sanitize_source_value(value: &str) -> String {
    if crate::url::value_may_carry_credentials(value) {
        crate::url::sanitize_url_for_error(value)
    } else {
        value.to_string()
    }
}

impl SourceValidator for SourceFilesValidator {
    fn name(&self) -> &'static str {
        "source-files"
    }

    fn validate(
        &self,
        new_files: &EffectivePackage,
        _base_files: Option<&EffectivePackage>,
        _ctx: ValidationCtx<'_>,
    ) -> Vec<Finding> {
        let file_names: Vec<String> = new_files.names().into_iter().map(str::to_string).collect();
        let entries = source_entries(new_files);
        if entries.is_empty() && !new_files.has_spec() {
            return Vec::new();
        }
        let mut findings = Vec::new();
        // Every entry resolves to a file in the new set: the value's
        // `%{name}`/`%{version}` pin to its own spec's tags, so a
        // Source: naming one version while another is committed
        // fails. A Source: naming the tarball a buildtime service
        // generates from a committed `.obscpio` resolves against
        // that archive instead — but only when the view carries a
        // `_service` file: without a service definition no tarball
        // is generated, so a bare archive never resolves.
        for entry in &entries {
            let resolves = file_names.iter().any(|file| {
                source_value_matches_expanded(
                    &entry.value,
                    file,
                    entry.name.as_deref(),
                    entry.version.as_deref(),
                )
            }) || (new_files.has_service_file()
                && resolves_via_obscpio(
                    &entry.value,
                    entry.name.as_deref(),
                    entry.version.as_deref(),
                    &file_names,
                ));
            if !resolves {
                // A URL-shaped Source: value is sanitized like the
                // source-urls findings: a credentialed download URL
                // must never reach the diagnostic. The gate is the
                // shared one — a scheme, a scheme-relative
                // authority, or a `user:pass@` span — so schemeless
                // and scp-like values sanitize too, while a plain
                // file name renders verbatim.
                let value = sanitize_source_value(&entry.value);
                findings.push(Finding::error(
                    "source-entry-unresolved",
                    format!(
                        "{}: {} {} resolves to no file in the package",
                        entry.spec, entry.kind, value
                    ),
                ));
            }
        }
        // Every file in the new set is referenced by an entry, with
        // the same pinning: a file carrying another version than the
        // spec names is unreferenced, and its Source: is missing —
        // the two findings describe one drift from both sides.
        for file in &file_names {
            if needs_no_source_line(file) {
                continue;
            }
            let named = entries.iter().any(|entry| {
                source_value_matches_expanded(
                    &entry.value,
                    file,
                    entry.name.as_deref(),
                    entry.version.as_deref(),
                )
            });
            if !named {
                findings.push(Finding::error(
                    "source-file-unreferenced",
                    format!("{file} is not referenced by any Source: or Patch: entry"),
                ));
            }
        }
        findings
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
/// order. The detection follows spec-cleaner's `RpmCopyright`:
/// only the leading comment block counts, a notice is any of the
/// forms spec-cleaner recognizes, a year-led line right after a
/// copyright line is a continuation holder when its first word
/// looks like a name, and a SUSE/Novell line is one whose words
/// are all boilerplate — a line naming another holder alongside
/// SUSE stays a third-party holder. Lines with no comparable name
/// (a bare year, an empty holder) are skipped.
fn holders_in(files: &EffectivePackage) -> Vec<Holder> {
    let mut holders: Vec<Holder> = Vec::new();
    for (name, content) in files.files() {
        if !has_suffix_ci(name, ".spec") {
            continue;
        }
        // Whether the previous header line was a copyright line:
        // a year-led line only counts as a continuation holder
        // right after one, like spec-cleaner's `_prev_was_copyright`.
        let mut prev_was_copyright = false;
        for line in content.lines() {
            // The header is the leading comment block: the first
            // line that is neither blank nor a `#` comment ends it,
            // like spec-cleaner's copyright section.
            let trimmed = line.trim_start();
            if trimmed.is_empty() {
                // A blank line ends the copyright block but not the
                // header: a year-led line after it is no
                // continuation of a holder above the blank.
                prev_was_copyright = false;
                continue;
            }
            if !trimmed.starts_with('#') {
                break;
            }
            if let Some(holder_text) = copyright_notice_text(line) {
                prev_was_copyright = true;
                push_holder(&mut holders, &holder_text, line, name);
            } else if let Some(holder_text) = copyright_continuation_text(line) {
                if prev_was_copyright && looks_like_holder(&holder_text) {
                    prev_was_copyright = true;
                    push_holder(&mut holders, &holder_text, line, name);
                }
                // A year-led line that failed the holder test is
                // dropped but leaves the block open, so a following
                // holder line still counts as a continuation.
            } else if !is_year_led(line) {
                prev_was_copyright = false;
            }
        }
    }
    holders
}

/// Record one holder line, unless it is a SUSE/Novell line or has
/// no comparable name: the header template regenerates the distro
/// lines, and a bare year names no holder.
fn push_holder(holders: &mut Vec<Holder>, holder_text: &str, line: &str, file: &str) {
    let comparable = comparable_holder(holder_text);
    if comparable.is_empty() || is_suse_copyright_line(line) || is_novell_copyright_line(line) {
        return;
    }
    if holders.iter().any(|kept| kept.comparable == comparable) {
        return;
    }
    holders.push(Holder {
        comparable,
        line: line.trim().to_string(),
        file: file.to_string(),
    });
}

/// The holder text of a `# Copyright` notice line, following
/// spec-cleaner's `re_copyright_string` and
/// `re_copyright_notice`: `# Copyright (c) ...`, `# Copyright
/// ...` with no `(c)`, `# Copyright (C) ...`, `# Copyright ©
/// ...`, `# Copyright: ...`, and a commented-out `# # Copyright
/// ...`. `Copyrights` and `Copyrighted` are not notices: the
/// word boundary after `Copyright` keeps them out. Returns `None`
/// when the line is not a notice or the remainder is empty — a
/// notice must never be silently dropped, so an empty remainder
/// is not a holder at all.
fn copyright_notice_text(line: &str) -> Option<String> {
    let after_hash = line.trim_start().strip_prefix('#')?.trim_start();
    // A commented-out notice: `# # Copyright (c) 2023 Foo`.
    let after_hash = after_hash
        .strip_prefix('#')
        .map(str::trim_start)
        .unwrap_or(after_hash);
    let head = after_hash.get(..9)?;
    if !head.eq_ignore_ascii_case("copyright") {
        return None;
    }
    let rest = &after_hash[9..];
    // The word boundary: a word character right after `Copyright`
    // means `Copyrights` or `Copyrighted`, not a notice.
    if rest
        .chars()
        .next()
        .is_some_and(|c| c.is_alphanumeric() || c == '_')
    {
        return None;
    }
    let rest = rest.trim_start();
    let rest = rest.strip_prefix(':').map(str::trim_start).unwrap_or(rest);
    // The optional `(c)` marker, either case, or the `©` symbol.
    let rest = rest
        .strip_prefix("(c)")
        .or_else(|| rest.strip_prefix("(C)"))
        .map(str::trim_start)
        .unwrap_or(rest);
    let rest = rest.strip_prefix('©').map(str::trim_start).unwrap_or(rest);
    let rest = rest.trim();
    if rest.is_empty() {
        return None;
    }
    Some(rest.to_string())
}

/// The holder text of a year-led continuation line, following
/// spec-cleaner's `re_copyright_continuation`: `# 2022 Jane Doe`,
/// `# 2022 - 2024 Jane Doe`, `# 2018, 2020 Jane Doe`,
/// `# 2018-2020, 2022 Jane Doe`, `# 2022, Jane Doe`. The years
/// are the list or range before the holder; the holder is the
/// text after them. Returns `None` when the line is not shaped
/// like a continuation — the caller checks it follows a copyright
/// line and that the holder looks like a name.
fn copyright_continuation_text(line: &str) -> Option<String> {
    let rest = line.trim_start().strip_prefix('#')?.trim_start();
    let rest = consume_year(rest)?;
    let rest = consume_year_range(rest).unwrap_or(rest);
    let mut rest = rest;
    loop {
        let peek = rest.trim_start();
        let Some(after_comma) = peek.strip_prefix(',') else {
            break;
        };
        let after_comma = after_comma.trim_start();
        let Some(after_year) = consume_year(after_comma) else {
            break;
        };
        rest = consume_year_range(after_year).unwrap_or(after_year);
    }
    // A trailing comma, then whitespace and the holder.
    let rest = rest.strip_prefix(',').unwrap_or(rest);
    let rest = rest.strip_prefix(|c: char| c.is_whitespace())?;
    let rest = rest.trim_start();
    if rest.is_empty() {
        return None;
    }
    Some(rest.to_string())
}

/// Consume four digits: the year at the head of `text`, or `None`
/// when it does not start with one.
fn consume_year(text: &str) -> Option<&str> {
    let year = text.get(..4)?;
    if year.bytes().all(|b| b.is_ascii_digit()) {
        Some(&text[4..])
    } else {
        None
    }
}

/// Consume an optional ` - YYYY` year range after a year: the
/// dash may touch the years or stand spaced.
fn consume_year_range(text: &str) -> Option<&str> {
    let after_dash = text.trim_start().strip_prefix('-')?;
    let after_dash = after_dash.trim_start();
    consume_year(after_dash)
}

/// Whether a line is year-led, following spec-cleaner's
/// `re_copyright_year_led`: `#` then four digits with a word
/// boundary after them. A year-led line that is not a holder
/// leaves the copyright block open instead of ending it.
fn is_year_led(line: &str) -> bool {
    let Some(after_hash) = line.trim_start().strip_prefix('#') else {
        return false;
    };
    let after_hash = after_hash.trim_start();
    let Some(year) = after_hash.get(..4) else {
        return false;
    };
    if !year.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    // The word boundary: a fifth digit or letter means the digits
    // are part of a longer token, not a year.
    after_hash[4..]
        .chars()
        .next()
        .is_none_or(|c| !c.is_alphanumeric() && c != '_')
}

/// Whether holder text looks like a holder name, following
/// spec-cleaner's `_looks_like_holder`: the first word counts
/// when it contains a letter that is not lowercase — an uppercase
/// initial (`Jane`), a numeric-initial holder (`3M`), a camelCase
/// name (`openSUSE`), or an uncased script (`王小明`). An
/// all-lowercase first word (`was a good year`) is prose and does
/// not count.
fn looks_like_holder(text: &str) -> bool {
    let Some(first) = text.split_whitespace().next() else {
        return false;
    };
    first
        .chars()
        .any(|c| c.is_alphabetic() && !c.is_lowercase())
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
/// e-mail stays quiet. A year range may use an en dash or em dash
/// as well as a hyphen, like spec-cleaner's `© 2008–2013` form.
fn comparable_holder(text: &str) -> String {
    // `(c)` is one boilerplate unit: strip it before tokenizing,
    // so a bare `c` word — a middle initial, like `John C. Doe` —
    // survives instead of being dropped with it.
    let folded = fold_diacritics(&text.to_lowercase()).replace("(c)", " ");
    let mut tokens: Vec<String> = Vec::new();
    for token in folded.split_whitespace() {
        let stripped = token.trim_matches(|c: char| !c.is_alphanumeric());
        if stripped.is_empty() {
            continue;
        }
        if is_year_token(stripped) {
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
/// `2024-2025`, `2008–2013`. A year is four digits; a range joins
/// two with a slash or a dash — an ASCII hyphen, en dash, or em
/// dash, like spec-cleaner's `© 2008–2013` form — the second
/// either a full year or two digits.
fn is_year_token(token: &str) -> bool {
    let is_year = |part: &str| part.len() == 4 && part.bytes().all(|b| b.is_ascii_digit());
    let is_short_year = |part: &str| part.len() == 2 && part.bytes().all(|b| b.is_ascii_digit());
    if is_year(token) {
        return true;
    }
    for sep in ['/', '-', '–', '—'] {
        if let Some((first, second)) = token.split_once(sep)
            && is_year(first)
            && (is_year(second) || is_short_year(second))
        {
            return true;
        }
    }
    false
}

/// The words a SUSE copyright holder line consists of, after
/// spec-cleaner's `re_suse_copyright_boilerplate`: the copyright
/// boilerplate plus the holder wordings, current (`SUSE LLC and
/// contributors`) and legacy (`SUSE LINUX Products GmbH`, `SUSE
/// Linux AG`, the Nuremberg spellings). The Nuremberg pattern
/// below covers `Nuernberg` and `Nürnberg`; `Nuremberg` is a
/// word here.
const SUSE_COPYRIGHT_WORDS: &[&str] = &[
    "copyright",
    "copyrights",
    "suse",
    "llc",
    "and",
    "ag",
    "contributors",
    "linux",
    "products",
    "gmbh",
    "nuremberg",
    "germany",
];

/// Whether a copyright line is a SUSE holder line, following
/// spec-cleaner's `_is_suse_copyright`: removing the copyright
/// boilerplate and the SUSE holder words leaves nothing behind.
/// Legacy holder forms therefore count as SUSE, while a line
/// naming another holder alongside SUSE stays a third-party
/// copyright. The line must actually name SUSE: a line of only
/// generic boilerplate words (`Linux Products GmbH`) names no
/// SUSE holder and is not excluded.
fn is_suse_copyright_line(line: &str) -> bool {
    line_has_word(line, "suse") && boilerplate_only(line, &[])
}

/// Whether a copyright line is a Novell holder line: the same
/// boilerplate rule as SUSE, with the Novell wording added. The
/// header template regenerates Novell lines, so a pure Novell
/// line is excluded — but a line naming another holder alongside
/// Novell stays a third-party copyright, like the SUSE rule. The
/// line must actually name Novell: a line of only generic words
/// (`Inc LLC`) names no Novell holder and is not excluded.
fn is_novell_copyright_line(line: &str) -> bool {
    line_has_word(line, "novell") && boilerplate_only(line, &["novell", "inc"])
}

/// Whether a word appears in the line as a whole word, lowercased:
/// the SUSE/Novell exclusion needs the holder token actually
/// present, so a generic boilerplate line never counts as one.
fn line_has_word(line: &str, word: &str) -> bool {
    line.to_lowercase()
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .any(|token| token == word)
}

/// Whether stripping the copyright boilerplate (plus `extra`
/// holder words) from a line leaves nothing behind: every word
/// is a number, a boilerplate word, or a Nuremberg spelling, and
/// the rest is punctuation and whitespace. `(c)` is one
/// boilerplate unit, stripped before tokenizing so a bare `c`
/// word cannot survive and veto the line.
fn boilerplate_only(line: &str, extra: &[&str]) -> bool {
    let lower = line.to_lowercase();
    let without_c = lower.replace("(c)", "");
    let mut any_word = false;
    let mut word = String::new();
    for c in without_c.chars().chain(std::iter::once(' ')) {
        if c.is_alphanumeric() || c == '_' {
            word.push(c);
        } else {
            if !word.is_empty() {
                any_word = true;
                if !is_boilerplate_word(&word, extra) {
                    return false;
                }
                word.clear();
            }
        }
    }
    any_word
}

/// Whether one lowercased word is copyright boilerplate: all
/// digits, a boilerplate or extra holder word, or a Nuremberg
/// spelling (`n` plus one or two letters plus `rnberg`).
fn is_boilerplate_word(word: &str, extra: &[&str]) -> bool {
    if word.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if SUSE_COPYRIGHT_WORDS.contains(&word) || extra.contains(&word) {
        return true;
    }
    // `Nuernberg` / `Nürnberg`: `n`, one or two letters, `rnberg`.
    let len = word.chars().count();
    (8..=9).contains(&len) && word.starts_with('n') && word.ends_with("rnberg")
}

/// Refuse a version downgrade at file time — the filed EVR
/// (`Epoch:`/`Version:`/`Release:`) against the target's
/// current EVR, compared with RPM EVR semantics ([`Evr`], the
/// one ordering), not string comparison. The fourth validator
/// on the registry, and the one that closes the dry-run gap:
/// the old filing guard ran live-only, so a dry-run plan
/// printed "would file" for a downgrade the live filing
/// refused; the registry runs identically in dry-run and live.
///
/// Target-aware, by Tom's call: a downgrade is an error on a
/// release target and fine on Tumbleweed. The target kind arrives
/// in the run context — the filing check names its target project,
/// the precommit gate names none, so the rule reports itself
/// skipped there instead of judging a target it cannot see. On
/// Tumbleweed the rule does not run at all — not even the
/// missing-version and macro checks, which exist only to make the
/// comparison possible.
///
/// Semantics: a spec that exists but carries no readable
/// `Version:` — empty, missing, or a macro in the version —
/// refuses fail-closed with
/// the side named; a present `Epoch:` that is not a plain
/// integer refuses the same way (an absent epoch is 0, an epoch
/// drop is a downgrade even when the version rises, and an
/// epoch bump covers a version drop). Epoch and version decide
/// first. On an epoch+version tie the release decides only
/// where both spellings are concrete EVR releases: identical
/// literal spellings tie (the standard `0%{?dist}` on both
/// sides), the OBS build-counter placeholder ties against a
/// concrete release, and a present-but-empty or absent
/// `Release:` refuses — no release named is as unreadable as
/// an empty one, on either side. A differing macro or
/// malformed release spelling claims no ordering — macro
/// expansion is not guessed here, and refusing the standard
/// `0%{?dist}` to `1%{?dist}` bump
/// would make the guard unusable; the concrete-release
/// downgrade is the one this rule catches. A spec absent on
/// either side means no version to compare, so the rule skips
/// that spec. A first submission has no base, so the rule is
/// skipped and reported. Every spec the new and base sets
/// share is compared: by file name first, then by the spec's
/// own `Name:` tag, so a renamed spec still compares against
/// the base spec carrying the same name. A new spec with no
/// base counterpart is new or renamed, never a downgrade — but
/// when the sets share nothing at all the rule says so loudly in
/// `skipped` instead of passing silently: a rename must never
/// hide a downgrade.
pub struct VersionDowngradeValidator;

impl SourceValidator for VersionDowngradeValidator {
    fn name(&self) -> &'static str {
        "version-downgrade"
    }

    fn validate(
        &self,
        new_files: &EffectivePackage,
        base_files: Option<&EffectivePackage>,
        ctx: ValidationCtx<'_>,
    ) -> Vec<Finding> {
        // No target named, or no base: the rule cannot judge, so
        // it stays quiet — see `skipped`, which reports it.
        let Some(target_kind) = ctx.target_kind else {
            return Vec::new();
        };
        if target_kind == TargetKind::Tumbleweed {
            return Vec::new();
        }
        let Some(base_files) = base_files else {
            return Vec::new();
        };
        let mut findings = Vec::new();
        let new_specs = new_files.specs();
        let base_specs = base_files.specs();
        for new_spec in &new_specs {
            // The base counterpart by file name first, then by the
            // spec's own `Name:` tag: a renamed spec still compares
            // against the base spec carrying the same name. No
            // counterpart means the spec is new or renamed — the
            // disjoint case is reported by `skipped`, not refused
            // here: a rename is legitimate, and refusing it would
            // make renamed specs unfilable.
            let Some(matched) = base_specs
                .iter()
                .find(|base| base.file.eq_ignore_ascii_case(&new_spec.file))
                .or_else(|| {
                    new_spec.name.as_ref().and_then(|name| {
                        base_specs
                            .iter()
                            .find(|base| base.name.as_deref() == Some(name.as_str()))
                    })
                })
            else {
                continue;
            };
            let Some(filed) = &new_spec.version else {
                findings.push(Finding::error(
                    "version-downgrade",
                    format!(
                        "{}: cannot read the Version of the new spec (it carries no Version:)",
                        new_spec.file
                    ),
                ));
                continue;
            };
            if filed.contains('%') {
                findings.push(Finding::error(
                    "version-downgrade",
                    format!(
                        "{}: cannot compare versions: the filed Version {:?} contains a macro, so no ordering exists",
                        new_spec.file,
                        echo_spec_token(filed)
                    ),
                ));
                continue;
            }
            let Some(current) = &matched.version else {
                findings.push(Finding::error(
                    "version-downgrade",
                    format!(
                        "{}: cannot read the Version of the base spec (it carries no Version:)",
                        new_spec.file
                    ),
                ));
                continue;
            };
            if current.contains('%') {
                findings.push(Finding::error(
                    "version-downgrade",
                    format!(
                        "{}: cannot compare versions: the target Version {:?} contains a macro, so no ordering exists",
                        new_spec.file,
                        echo_spec_token(current)
                    ),
                ));
                continue;
            }
            // The epoch each side names: absent is 0, a present
            // spelling that is not a plain integer (empty, a
            // macro, overflowing) refuses — guessing 0 there
            // would hide an epoch drop.
            let epoch_of = |spec: &SpecIdentity, side: &str| -> Result<u64, Finding> {
                match spec.epoch.as_deref() {
                    None => Ok(0),
                    Some(epoch)
                        if !epoch.is_empty()
                            && epoch.bytes().all(|b| b.is_ascii_digit()) =>
                    {
                        epoch.parse::<u64>().map_err(|_| {
                            Finding::error(
                                "version-downgrade",
                                format!(
                                    "{}: cannot compare versions: the {side} Epoch {:?} is not a plain integer, so no ordering exists",
                                    new_spec.file,
                                    echo_spec_token(epoch)
                                ),
                            )
                        })
                    }
                    Some(epoch) => Err(Finding::error(
                        "version-downgrade",
                        format!(
                            "{}: cannot compare versions: the {side} Epoch {:?} is not a plain integer, so no ordering exists",
                            new_spec.file,
                            echo_spec_token(epoch)
                        ),
                    )),
                }
            };
            let filed_epoch = match epoch_of(new_spec, "filed") {
                Ok(epoch) => epoch,
                Err(finding) => {
                    findings.push(finding);
                    continue;
                }
            };
            let current_epoch = match epoch_of(matched, "target") {
                Ok(epoch) => epoch,
                Err(finding) => {
                    findings.push(finding);
                    continue;
                }
            };
            let evr_of = |spec: &SpecIdentity, epoch: u64, version: &str| Evr {
                epoch: spec.epoch.as_ref().map(|_| epoch),
                version: version.to_string(),
                release: spec.release.clone().filter(|release| !release.is_empty()),
            };
            let filed_evr = evr_of(new_spec, filed_epoch, filed);
            let current_evr = evr_of(matched, current_epoch, current);
            let decided = filed_epoch
                .cmp(&current_epoch)
                .then_with(|| compare_versions(filed, current));
            if decided == Ordering::Less {
                findings.push(Finding::error(
                    "version-downgrade",
                    format!(
                        "{}: filed EVR {} is older than {} in the target — a downgrade",
                        new_spec.file,
                        echo_spec_token(&filed_evr.to_string()),
                        echo_spec_token(&current_evr.to_string())
                    ),
                ));
                continue;
            }
            if decided == Ordering::Greater {
                continue;
            }
            // Epoch and version tie: the release decides where
            // it can be judged (see the validator doc).
            let filed_release = new_spec.release.as_deref();
            let current_release = matched.release.as_deref();
            if matches!(filed_release, None | Some(""))
                || matches!(current_release, None | Some(""))
            {
                let (side, reason) = if matches!(filed_release, None | Some("")) {
                    (
                        "new",
                        if filed_release.is_none() {
                            "the spec carries no Release: tag"
                        } else {
                            "the Release: tag carries no value"
                        },
                    )
                } else {
                    (
                        "base",
                        if current_release.is_none() {
                            "the spec carries no Release: tag"
                        } else {
                            "the Release: tag carries no value"
                        },
                    )
                };
                findings.push(Finding::error(
                    "version-downgrade",
                    format!(
                        "{}: cannot read the Release of the {side} spec ({reason})",
                        new_spec.file
                    ),
                ));
                continue;
            }
            let release_ordering = match (filed_release, current_release) {
                (Some(filed_release), Some(current_release))
                    if filed_release == current_release =>
                {
                    Some(Ordering::Equal)
                }
                (Some(filed_release), Some(current_release))
                    if is_evr_part(filed_release) && is_evr_part(current_release) =>
                {
                    Some(compare_versions(filed_release, current_release))
                }
                // The OBS build-counter placeholder carries no
                // release ordering: against a concrete release
                // it ties, in either direction.
                (Some("<CI_CNT>.<B_CNT>"), Some(current_release))
                    if is_evr_part(current_release) =>
                {
                    Some(Ordering::Equal)
                }
                (Some(filed_release), Some("<CI_CNT>.<B_CNT>")) if is_evr_part(filed_release) => {
                    Some(Ordering::Equal)
                }
                _ => None,
            };
            if release_ordering == Some(Ordering::Less) {
                findings.push(Finding::error(
                    "version-downgrade",
                    format!(
                        "{}: filed EVR {} is older than {} in the target — a downgrade",
                        new_spec.file,
                        echo_spec_token(&filed_evr.to_string()),
                        echo_spec_token(&current_evr.to_string())
                    ),
                ));
            }
        }
        findings
    }

    fn skipped(
        &self,
        new_files: &EffectivePackage,
        base_files: Option<&EffectivePackage>,
        ctx: ValidationCtx<'_>,
    ) -> Vec<String> {
        if ctx.target_kind.is_none() {
            return vec![
                "skipped: version-downgrade: no submission target known — the downgrade rule runs at filing"
                    .to_string(),
            ];
        }
        if ctx.target_kind == Some(TargetKind::Tumbleweed) {
            // The rule never runs on Tumbleweed — not even the
            // missing-version and macro checks — so it reports
            // that, never a no-base skip for a comparison that
            // would not run with a base either.
            return vec![
                "skipped: version-downgrade: Tumbleweed targets allow downgrades — the rule never runs there"
                    .to_string(),
            ];
        }
        let Some(base_files) = base_files else {
            return vec!["skipped: version-downgrade: no base to compare against".to_string()];
        };
        let new_specs = new_files.specs();
        if new_specs.is_empty() {
            return Vec::new();
        }
        let base_specs = base_files.specs();
        if base_specs.is_empty() {
            return vec![
                "skipped: version-downgrade: the base set carries no .spec file, so no version comparison ran"
                    .to_string(),
            ];
        }
        if !specs_share_any(&new_specs, &base_specs) {
            return vec![
                "skipped: version-downgrade: no shared spec between the new and base sets — the specs were renamed, so no version comparison ran"
                    .to_string(),
            ];
        }
        Vec::new()
    }
}

/// Whether the new and base spec sets share any spec: the same
/// file name, or the same `Name:` tag — the same match the
/// downgrade comparison uses, so the loud disjoint skip fires
/// exactly when no comparison ran.
fn specs_share_any(new_specs: &[SpecIdentity], base_specs: &[SpecIdentity]) -> bool {
    new_specs.iter().any(|new_spec| {
        base_specs
            .iter()
            .any(|base| base.file.eq_ignore_ascii_case(&new_spec.file))
            || new_spec.name.as_ref().is_some_and(|name| {
                base_specs
                    .iter()
                    .any(|base| base.name.as_deref() == Some(name.as_str()))
            })
    })
}

/// One URL `Source:` and its check outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UrlSourceReport {
    /// The `Source:` value as the spec wrote it.
    pub(crate) source: String,
    /// The expanded download URL (macros pinned, `#/` rename split
    /// off).
    pub(crate) url: String,
    /// The committed file the download is compared with.
    pub(crate) file: String,
    /// The outcome for this source.
    pub(crate) status: UrlSourceStatus,
    /// Why a source is `skipped`, when it is.
    pub(crate) reason: Option<String>,
    /// The mismatch detail for a `differs` source (both md5s).
    pub(crate) detail: Option<String>,
}

impl UrlSourceReport {
    /// The file name for display (JSON/text): the derived fallback
    /// comes from the sanitized URL, so a pathless credentialed
    /// Source: URL (`https://user:MARKER@example.org`, whose
    /// derived name is the authority itself) never exposes the
    /// credential in the complete output. An explicit `#/` rename
    /// is a packager-chosen plain file name and stays verbatim.
    /// Only the display derives from the sanitized URL — the
    /// comparison keeps the true derived name, which is the file
    /// the download actually produces.
    pub(crate) fn display_file(&self) -> String {
        let (_, derived) = split_url_rename(&self.url);
        if self.file == derived {
            let sanitized = crate::url::sanitize_url_for_error(&self.url);
            let (_, fallback) = split_url_rename(&sanitized);
            fallback.to_string()
        } else {
            self.file.clone()
        }
    }
}

/// The outcome for one URL `Source:`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UrlSourceStatus {
    /// The download's md5 matches the committed file.
    Match,
    /// The download's md5 differs from the committed file.
    Differs,
    /// The download failed: DNS, connect, HTTP error, or timeout.
    Unreachable,
    /// Not compared: service-generated, no committed file,
    /// unresolved macro, or past the size cap.
    Skipped,
}

impl UrlSourceStatus {
    /// The outcome spelling: `match`, `differs`, `unreachable`,
    /// `skipped`.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            UrlSourceStatus::Match => "match",
            UrlSourceStatus::Differs => "differs",
            UrlSourceStatus::Unreachable => "unreachable",
            UrlSourceStatus::Skipped => "skipped",
        }
    }
}

/// Split a `Source:` URL value at the `#/` rename: the download URL
/// and the committed file name it lands as. Without a rename the
/// file name is the URL path's last segment, without any query
/// string or `#fragment` — a fragment is metadata, not part of the
/// file name, and keeping it makes the name never match the
/// committed file.
pub(crate) fn split_url_rename(value: &str) -> (&str, &str) {
    if let Some((url, local)) = value.split_once("#/") {
        return (url, local);
    }
    let without_fragment = value.split('#').next().unwrap_or(value);
    let path = without_fragment
        .split('?')
        .next()
        .unwrap_or(without_fragment);
    let local = path.rsplit('/').next().unwrap_or(path);
    (value, local)
}

/// Committed md5s from a remote listing: every md5 is already in
/// hand, so both lookups are map reads. Presence is the listing's
/// file names, tracked separately from the md5s — a file without
/// an md5 is still committed, so the `_service` / `*.obscpio`
/// presence gate sees it.
pub(crate) struct ListingCommitted<'a> {
    md5s: &'a HashMap<String, String>,
    names: &'a HashSet<String>,
}

impl<'a> ListingCommitted<'a> {
    /// The committed side over a listing's md5 map and file names.
    pub(crate) fn new(md5s: &'a HashMap<String, String>, names: &'a HashSet<String>) -> Self {
        ListingCommitted { md5s, names }
    }
}

impl CommittedFiles for ListingCommitted<'_> {
    fn md5(&self, name: &str) -> Result<Option<String>, GeectlError> {
        Ok(self.md5s.get(name).cloned())
    }

    fn contains(&self, name: &str) -> bool {
        self.names.contains(name)
    }
}

/// Committed files on disk: the md5 is hashed on first use, and
/// presence is the directory listing.
pub(crate) struct DirCommitted<'a> {
    dir: &'a Path,
    names: &'a HashSet<String>,
}

impl<'a> DirCommitted<'a> {
    /// The committed side over a source directory and its file
    /// names.
    pub(crate) fn new(dir: &'a Path, names: &'a HashSet<String>) -> Self {
        DirCommitted { dir, names }
    }
}

impl CommittedFiles for DirCommitted<'_> {
    fn md5(&self, name: &str) -> Result<Option<String>, GeectlError> {
        if !self.names.contains(name) {
            return Ok(None);
        }
        Ok(Some(md5_of_file(&self.dir.join(name))?))
    }

    fn contains(&self, name: &str) -> bool {
        self.names.contains(name)
    }
}

pub(crate) fn resolves_via_obscpio_for_name(local: &str, committed: &dyn CommittedFiles) -> bool {
    if !committed.contains("_service") {
        return false;
    }
    let Some(suffix) = TARBALL_SUFFIXES
        .iter()
        .find(|suffix| has_suffix_ci(local, suffix))
    else {
        return false;
    };
    let stem = &local[..local.len() - suffix.len()];
    committed.contains(&format!("{stem}.obscpio"))
}

/// The pure scan of a URL-source check: per-source reports for the
/// sources that need no download, plus the pending downloads
/// (report index, URL, expected md5) for the ones that do. A report
/// with no reason is a pending download — the download phase fills
/// its status in — while a report with a reason is a pure skip, so
/// the validator's `skipped()` reads the same scan without
/// downloading.
struct UrlScan {
    reports: Vec<UrlSourceReport>,
    pending: Vec<(usize, String, String)>,
}

fn scan_url_sources(
    entries: &[SourceEntry],
    committed: &dyn CommittedFiles,
) -> Result<UrlScan, GeectlError> {
    let mut reports: Vec<UrlSourceReport> = Vec::new();
    let mut pending: Vec<(usize, String, String)> = Vec::new();
    for entry in entries {
        let expanded = expand_source_value(
            &entry.value,
            entry.name.as_deref(),
            entry.version.as_deref(),
        );
        // The scheme compares case-insensitively: an
        // `HTTP://` Source: URL downloads like an `http://` one,
        // instead of reporting as a skipped non-http(s) URL.
        let lower = expanded.to_ascii_lowercase();
        if !(lower.starts_with("http://") || lower.starts_with("https://")) {
            // A URL the downloader cannot fetch is still a URL
            // source: report it as skipped, so a package whose only
            // URL source is ftp:// says so instead of reporting
            // zero sources checked. A plain file name is not a URL
            // source and stays unreported.
            if expanded.contains("://") {
                let (url, local) = split_url_rename(&expanded);
                reports.push(UrlSourceReport {
                    source: entry.value.clone(),
                    url: url.to_string(),
                    file: local.to_string(),
                    status: UrlSourceStatus::Skipped,
                    reason: Some("non-http(s) URL".to_string()),
                    detail: None,
                });
            }
            continue;
        }
        let (url, local) = split_url_rename(&expanded);
        let mut report = UrlSourceReport {
            source: entry.value.clone(),
            url: url.to_string(),
            file: local.to_string(),
            status: UrlSourceStatus::Skipped,
            reason: None,
            detail: None,
        };
        if has_unresolved_macro(
            &entry.value,
            entry.name.as_deref(),
            entry.version.as_deref(),
        ) {
            report.reason = Some("unresolved macro".to_string());
        } else if let Some(expected) = committed.md5(local)? {
            pending.push((reports.len(), url.to_string(), expected.clone()));
        } else if committed.contains(local) {
            // Committed, but no md5 to compare against: a caller
            // whose committed side carries no md5s — a git tree —
            // reports the download skipped for that reason.
            // "no committed file" would be wrong here: the file
            // is committed. Presence is checked before the
            // service-generated fallback, so a committed
            // tarball with a matching service artifact reports
            // the committed reason, not the generated one.
            report.reason = Some("no committed md5".to_string());
        } else if resolves_via_obscpio_for_name(local, committed) {
            report.reason = Some("service-generated".to_string());
        } else {
            report.reason = Some("no committed file".to_string());
        }
        reports.push(report);
    }
    Ok(UrlScan { reports, pending })
}

/// Check every URL `Source:` in `entries` against `committed`:
/// expand `%{name}`/`%{version}`, apply the `#/` rename,
/// download the downloadable ones in one container run, and
/// compare hashes. A plain file name carries no scheme and is not
/// a URL source; a value with a scheme that is not http(s) is
/// one, and is reported as skipped with the reason instead of
/// silently dropped. Returns the per-source report, in spec order.
pub(crate) fn check_url_sources(
    downloader: &dyn UrlDownloader,
    entries: &[SourceEntry],
    committed: &dyn CommittedFiles,
) -> Result<Vec<UrlSourceReport>, GeectlError> {
    let mut scan = scan_url_sources(entries, committed)?;
    if !scan.pending.is_empty() {
        // One download per distinct URL: two specs naming the same
        // Source: URL share the bytes, so the second costs no
        // second container download. Each pending entry still
        // compares the one download against its own committed file.
        let mut urls: Vec<String> = Vec::new();
        for (_, url, _) in &scan.pending {
            if !urls.contains(url) {
                urls.push(url.clone());
            }
        }
        let temp = crate::env::scratch_dir().map_err(|e| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot create the source-urls download directory: {e}"),
            )
        })?;
        let outcomes = downloader.download_urls(temp.path(), &urls)?;
        if outcomes.len() != urls.len() {
            return Err(GeectlError::new(
                ErrorKind::InternalError,
                format!(
                    "the downloader returned {} outcome(s) for {} URL(s)",
                    outcomes.len(),
                    urls.len()
                ),
            ));
        }
        let by_url: HashMap<&str, &ServiceUrlOutcome> = urls
            .iter()
            .map(String::as_str)
            .zip(outcomes.iter())
            .collect();
        for (index, url, expected) in scan.pending {
            let outcome = by_url[url.as_str()];
            let (status, detail, reason) = match outcome {
                ServiceUrlOutcome::Downloaded { md5, .. } if md5 == &expected => {
                    (UrlSourceStatus::Match, None, None)
                }
                ServiceUrlOutcome::Downloaded { md5, .. } => (
                    UrlSourceStatus::Differs,
                    Some(format!("downloaded md5 {md5}, committed md5 {expected}")),
                    None,
                ),
                ServiceUrlOutcome::Unreachable => (UrlSourceStatus::Unreachable, None, None),
                ServiceUrlOutcome::TooLarge => (
                    UrlSourceStatus::Skipped,
                    None,
                    Some("exceeds size cap".to_string()),
                ),
            };
            scan.reports[index].status = status;
            scan.reports[index].detail = detail;
            scan.reports[index].reason = reason;
        }
    }
    Ok(scan.reports)
}

/// Whether the view carries a URL `Source:` that still needs a
/// download: the pure scan found at least one pending download
/// against the committed side. The run sites probe podman and
/// construct a downloader only when this is true — a package
/// whose URL sources are all pure-skipped (service-generated,
/// unresolved macro, no committed file, non-http(s)) never needs
/// podman at all. A scan failure counts as pending: the validator
/// must run to report the mechanism error.
pub(crate) fn has_pending_url_downloads(
    new_files: &EffectivePackage,
    committed: &dyn CommittedFiles,
) -> bool {
    match scan_url_sources(&source_entries(new_files), committed) {
        Ok(scan) => !scan.pending.is_empty(),
        Err(_) => true,
    }
}

/// The per-source pure skip lines of a scan: `skipped:
/// source-urls: <reason>: <file>` for every source the scan
/// skipped without downloading. Pending downloads carry no reason
/// and stay out — the validator checked those, or reported that
/// it could not.
fn pure_skip_lines(scan: &UrlScan) -> Vec<String> {
    scan.reports
        .iter()
        .filter(|report| report.status == UrlSourceStatus::Skipped && report.reason.is_some())
        .map(|report| {
            // A pathless credentialed URL has the authority as its
            // file name; the shared gate keeps plain file names
            // verbatim.
            format!(
                "skipped: source-urls: {}: {}",
                report.reason.as_deref().unwrap_or(""),
                sanitize_source_value(&report.file)
            )
        })
        .collect()
}

/// The URL `Source:` check, the fifth validator: it downloads
/// every URL `Source:` in the new file set through the run
/// context's downloader and compares each download with the
/// committed file — `match` passes, `differs` or `unreachable`
/// refuses, a download past the size cap warns. It is the one
/// validator that fetches: the downloader and the committed side
/// arrive through the context, so a caller that passes neither
/// gets the skipped outcome instead of a download it did not ask
/// for. The base is unused — the check is single-sided, download
/// against committed file. Registered last, so its findings render
/// after the cheap pure checks.
pub struct SourceUrlValidator;

/// The source-url mechanism finding: one constructor so the
/// validator and the filing construction-failure path keep the
/// rule ID and message consistent.
pub fn source_url_mechanism_finding(err: &crate::error::GeectlError) -> Finding {
    Finding::error(
        "source-url-mechanism",
        format!("source-url check failed: {err}"),
    )
}

impl SourceValidator for SourceUrlValidator {
    fn name(&self) -> &'static str {
        "source-urls"
    }

    fn validate(
        &self,
        new_files: &EffectivePackage,
        _base_files: Option<&EffectivePackage>,
        ctx: ValidationCtx<'_>,
    ) -> Vec<Finding> {
        let Some(downloader) = ctx.downloader else {
            // No downloader, so nothing downloads — but a scan
            // failure is still a mechanism error, not a silent
            // pass: an unreadable referenced file must refuse
            // even where the run sites never probe podman, and
            // skipped() alone would swallow it.
            if let Some(committed) = ctx.committed
                && let Err(err) = scan_url_sources(&source_entries(new_files), committed)
            {
                return vec![source_url_mechanism_finding(&err)];
            }
            return Vec::new();
        };
        let Some(committed) = ctx.committed else {
            return Vec::new();
        };
        let entries = source_entries(new_files);
        let reports = match check_url_sources(downloader, &entries, committed) {
            Ok(reports) => reports,
            Err(err) => {
                return vec![source_url_mechanism_finding(&err)];
            }
        };
        // The source is sanitized at the Finding boundary, like the
        // `check source-urls` renders: the report keeps the original
        // — the downloader fetches it — and only the diagnostics
        // redact, so a credentialed Source: URL never reaches the
        // precommit-gate error, the text, or the JSON payload.
        let mut findings = Vec::new();
        for report in reports {
            match report.status {
                UrlSourceStatus::Differs => findings.push(Finding::error(
                    "source-url-mismatch",
                    format!(
                        "{}: differs — {}",
                        crate::url::sanitize_url_for_error(&report.source),
                        report.detail.as_deref().unwrap_or("")
                    ),
                )),
                UrlSourceStatus::Unreachable => findings.push(Finding::error(
                    "source-url-unreachable",
                    format!(
                        "{}: unreachable",
                        crate::url::sanitize_url_for_error(&report.source)
                    ),
                )),
                UrlSourceStatus::Skipped
                    if report.reason.as_deref() == Some("exceeds size cap") =>
                {
                    findings.push(Finding::warning(
                        "source-url-skipped",
                        format!(
                            "{}: skipped — exceeds size cap",
                            crate::url::sanitize_url_for_error(&report.source)
                        ),
                    ))
                }
                _ => {}
            }
        }
        findings
    }

    fn skipped(
        &self,
        new_files: &EffectivePackage,
        _base_files: Option<&EffectivePackage>,
        ctx: ValidationCtx<'_>,
    ) -> Vec<String> {
        if !new_files.has_spec() {
            return vec!["skipped: source-urls: no .spec file".to_string()];
        }
        match (ctx.downloader, ctx.committed) {
            (Some(_), Some(committed)) => {
                // The pure scan only: the downloadable sources were
                // checked by validate(), so only the pure skips
                // report here. A scan error returns nothing — the
                // mechanism finding in validate() already reports
                // the failure.
                match scan_url_sources(&source_entries(new_files), committed) {
                    Ok(scan) => pure_skip_lines(&scan),
                    Err(_) => Vec::new(),
                }
            }
            (None, Some(committed)) => {
                // A scan error returns nothing — the mechanism
                // finding in validate() already reports the
                // failure.
                match scan_url_sources(&source_entries(new_files), committed) {
                    Ok(scan) => {
                        let pending = !scan.pending.is_empty();
                        let mut lines = pure_skip_lines(&scan);
                        if pending {
                            lines.push("skipped: source-urls: no downloader".to_string());
                        }
                        lines
                    }
                    Err(_) => Vec::new(),
                }
            }
            (_, None) => {
                // No committed side, so the scan cannot run:
                // classify without it. A non-http(s) URL and an
                // unresolved macro need no committed file to call
                // skipped; an http(s) source that would need a
                // download reports the missing input instead.
                let mut lines = Vec::new();
                let mut downloadable = false;
                for entry in source_entries(new_files) {
                    let expanded = expand_source_value(
                        &entry.value,
                        entry.name.as_deref(),
                        entry.version.as_deref(),
                    );
                    let lower = expanded.to_ascii_lowercase();
                    if lower.starts_with("http://") || lower.starts_with("https://") {
                        if has_unresolved_macro(
                            &entry.value,
                            entry.name.as_deref(),
                            entry.version.as_deref(),
                        ) {
                            let (_, local) = split_url_rename(&expanded);
                            // A pathless URL has the authority as its
                            // local name; the shared gate keeps plain
                            // file names verbatim.
                            let local = sanitize_source_value(local);
                            lines.push(format!("skipped: source-urls: unresolved macro: {local}"));
                        } else {
                            downloadable = true;
                        }
                    } else if expanded.contains("://") {
                        let (_, local) = split_url_rename(&expanded);
                        // A pathless credentialed URL has the
                        // authority as its local name
                        // (`git://user:pass@host`); the shared gate
                        // keeps plain file names verbatim.
                        let local = sanitize_source_value(local);
                        lines.push(format!("skipped: source-urls: non-http(s) URL: {local}"));
                    }
                }
                if downloadable {
                    lines.push(if ctx.downloader.is_none() {
                        "skipped: source-urls: no downloader".to_string()
                    } else {
                        "skipped: source-urls: no committed files".to_string()
                    });
                }
                lines
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `UrlDownloader` returning canned outcomes and recording
    /// the URLs it was asked for. `Mutex`, not `RefCell`: the run
    /// context needs `Send + Sync`.
    struct FakeDownloader {
        outcomes: Vec<ServiceUrlOutcome>,
        seen: std::sync::Mutex<Vec<String>>,
    }

    impl FakeDownloader {
        fn with(outcomes: Vec<ServiceUrlOutcome>) -> Self {
            FakeDownloader {
                outcomes,
                seen: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn seen(&self) -> Vec<String> {
            self.seen.lock().unwrap().clone()
        }
    }

    impl UrlDownloader for FakeDownloader {
        fn download_urls(
            &self,
            _workdir: &Path,
            urls: &[String],
        ) -> Result<Vec<ServiceUrlOutcome>, GeectlError> {
            self.seen.lock().unwrap().extend(urls.iter().cloned());
            Ok(self.outcomes.clone())
        }
    }

    /// Committed md5s from a canned map, for the URL validator
    /// tests.
    struct MapCommitted {
        md5s: HashMap<String, String>,
        names: HashSet<String>,
    }

    impl MapCommitted {
        fn new(md5s: &[(&str, &str)], names: &[&str]) -> Self {
            MapCommitted {
                md5s: md5s
                    .iter()
                    .map(|(name, md5)| (name.to_string(), md5.to_string()))
                    .collect(),
                names: names.iter().map(|name| name.to_string()).collect(),
            }
        }
    }

    impl CommittedFiles for MapCommitted {
        fn md5(&self, name: &str) -> Result<Option<String>, GeectlError> {
            Ok(self.md5s.get(name).cloned())
        }

        fn contains(&self, name: &str) -> bool {
            self.names.contains(name)
        }
    }

    /// A committed side whose md5 read always fails.
    struct FailingCommitted;

    impl CommittedFiles for FailingCommitted {
        fn md5(&self, _name: &str) -> Result<Option<String>, GeectlError> {
            Err(GeectlError::new(
                ErrorKind::InternalError,
                "cannot read the committed file",
            ))
        }

        fn contains(&self, _name: &str) -> bool {
            true
        }
    }

    /// The run context carrying a fake downloader and a canned
    /// committed side.
    fn url_ctx<'a>(
        downloader: &'a (dyn UrlDownloader + Send + Sync),
        committed: &'a (dyn CommittedFiles + Send + Sync),
    ) -> ValidationCtx<'a> {
        ValidationCtx {
            downloader: Some(downloader),
            committed: Some(committed),
            ..ValidationCtx::default()
        }
    }

    /// One `.spec` file as an effective package.
    fn url_view(spec: &str) -> EffectivePackage {
        EffectivePackage::new(vec![("foo.spec".to_string(), spec.to_string())])
    }

    /// The committed md5 a download matches, and a different one.
    const COMMITTED_MD5: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const DOWNLOADED_MD5: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    const URL_SPEC: &str = "Name: foo\nVersion: 2.0\nSource0: https://example.com/foo-2.0.tar.gz\n";

    #[test]
    fn source_url_validator_matches_a_downloaded_url() {
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: COMMITTED_MD5.to_string(),
            size: 23,
        }]);
        let committed =
            MapCommitted::new(&[("foo-2.0.tar.gz", COMMITTED_MD5)], &["foo-2.0.tar.gz"]);
        let view = url_view(URL_SPEC);
        let findings = SourceUrlValidator.validate(&view, None, url_ctx(&downloader, &committed));
        assert!(
            findings.is_empty(),
            "a matching download is clean: {findings:?}"
        );
        assert_eq!(
            downloader.seen(),
            vec!["https://example.com/foo-2.0.tar.gz".to_string()],
            "one download for one URL source"
        );
    }

    #[test]
    fn source_url_validator_flags_a_differing_download() {
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: DOWNLOADED_MD5.to_string(),
            size: 23,
        }]);
        let committed =
            MapCommitted::new(&[("foo-2.0.tar.gz", COMMITTED_MD5)], &["foo-2.0.tar.gz"]);
        let view = url_view(URL_SPEC);
        let findings = SourceUrlValidator.validate(&view, None, url_ctx(&downloader, &committed));
        assert_eq!(findings.len(), 1, "one mismatch finding: {findings:?}");
        assert_eq!(findings[0].rule, "source-url-mismatch");
        assert_eq!(findings[0].severity, Severity::Error);
        assert!(
            findings[0].message.contains(COMMITTED_MD5)
                && findings[0].message.contains(DOWNLOADED_MD5),
            "the message carries both md5s: {}",
            findings[0].message
        );
    }

    #[test]
    fn source_url_validator_never_echoes_a_credentialed_source_url() {
        // The sibling of the #1255 L2: a spec Source: URL carrying
        // userinfo for a private download host reached the Finding
        // message verbatim — the precommit gate and the filing check
        // render findings into the error, the text, and the JSON
        // payload. The report keeps the original — the downloader
        // fetches it — and only the diagnostics redact.
        const CREDENTIALED_SPEC: &str = "Name: foo\nVersion: 2.0\nSource0: https://user:MARKER@files.example.com/foo-2.0.tar.gz\n";
        let committed =
            MapCommitted::new(&[("foo-2.0.tar.gz", COMMITTED_MD5)], &["foo-2.0.tar.gz"]);
        let view = url_view(CREDENTIALED_SPEC);
        // The differs path: the download's md5 does not match.
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: DOWNLOADED_MD5.to_string(),
            size: 23,
        }]);
        let findings = SourceUrlValidator.validate(&view, None, url_ctx(&downloader, &committed));
        assert_eq!(findings.len(), 1, "one mismatch finding: {findings:?}");
        assert_eq!(findings[0].rule, "source-url-mismatch");
        assert!(
            !findings[0].message.contains("MARKER"),
            "{}",
            findings[0].message
        );
        assert!(
            !findings[0].render().contains("MARKER"),
            "{}",
            findings[0].render()
        );
        assert!(
            findings[0]
                .message
                .contains("https://files.example.com/foo-2.0.tar.gz"),
            "{}",
            findings[0].message
        );
        // The unreachable path renders the same way.
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Unreachable]);
        let findings = SourceUrlValidator.validate(&view, None, url_ctx(&downloader, &committed));
        assert_eq!(findings.len(), 1, "one unreachable finding: {findings:?}");
        assert_eq!(findings[0].rule, "source-url-unreachable");
        assert!(
            !findings[0].message.contains("MARKER"),
            "{}",
            findings[0].message
        );
        // The size-cap warning path too.
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::TooLarge]);
        let findings = SourceUrlValidator.validate(&view, None, url_ctx(&downloader, &committed));
        assert_eq!(findings.len(), 1, "one cap warning: {findings:?}");
        assert_eq!(findings[0].rule, "source-url-skipped");
        assert!(
            !findings[0].message.contains("MARKER"),
            "{}",
            findings[0].message
        );
        // The download itself keeps the credential: only the
        // diagnostics redact.
        assert_eq!(
            downloader.seen(),
            vec!["https://user:MARKER@files.example.com/foo-2.0.tar.gz".to_string()],
        );
    }

    #[test]
    fn source_url_validator_flags_an_unreachable_url() {
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Unreachable]);
        let committed =
            MapCommitted::new(&[("foo-2.0.tar.gz", COMMITTED_MD5)], &["foo-2.0.tar.gz"]);
        let view = url_view(URL_SPEC);
        let findings = SourceUrlValidator.validate(&view, None, url_ctx(&downloader, &committed));
        assert_eq!(findings.len(), 1, "one unreachable finding: {findings:?}");
        assert_eq!(findings[0].rule, "source-url-unreachable");
        assert_eq!(findings[0].severity, Severity::Error);
    }

    #[test]
    fn source_url_validator_warns_on_a_download_past_the_size_cap() {
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::TooLarge]);
        let committed =
            MapCommitted::new(&[("foo-2.0.tar.gz", COMMITTED_MD5)], &["foo-2.0.tar.gz"]);
        let view = url_view(URL_SPEC);
        let findings = SourceUrlValidator.validate(&view, None, url_ctx(&downloader, &committed));
        assert_eq!(findings.len(), 1, "one cap warning: {findings:?}");
        assert_eq!(findings[0].rule, "source-url-skipped");
        assert_eq!(findings[0].severity, Severity::Warning);
    }

    #[test]
    fn source_url_validator_reports_a_short_downloader_as_a_mechanism_error() {
        // A downloader that returns fewer outcomes than URLs is one
        // mechanism error, never a panic and never one finding per
        // URL.
        let downloader = FakeDownloader::with(vec![]);
        let committed =
            MapCommitted::new(&[("foo-2.0.tar.gz", COMMITTED_MD5)], &["foo-2.0.tar.gz"]);
        let view = url_view(URL_SPEC);
        let findings = SourceUrlValidator.validate(&view, None, url_ctx(&downloader, &committed));
        assert_eq!(findings.len(), 1, "one mechanism finding: {findings:?}");
        assert_eq!(findings[0].rule, "source-url-mechanism");
        assert_eq!(findings[0].severity, Severity::Error);
    }

    #[test]
    fn source_url_validator_reports_a_committed_read_failure_as_a_mechanism_error() {
        let downloader = FakeDownloader::with(vec![]);
        let committed = FailingCommitted;
        let view = url_view(URL_SPEC);
        let findings = SourceUrlValidator.validate(&view, None, url_ctx(&downloader, &committed));
        assert_eq!(findings.len(), 1, "one mechanism finding: {findings:?}");
        assert_eq!(findings[0].rule, "source-url-mechanism");
        assert_eq!(findings[0].severity, Severity::Error);
        assert!(
            downloader.seen().is_empty(),
            "no download when the committed read fails"
        );
    }

    #[test]
    fn source_url_validator_skips_without_a_downloader() {
        let committed =
            MapCommitted::new(&[("foo-2.0.tar.gz", COMMITTED_MD5)], &["foo-2.0.tar.gz"]);
        let view = url_view(URL_SPEC);
        let ctx = ValidationCtx {
            downloader: None,
            committed: Some(&committed),
            ..ValidationCtx::default()
        };
        assert!(
            SourceUrlValidator.validate(&view, None, ctx).is_empty(),
            "no downloader means no findings"
        );
        let skipped = SourceUrlValidator.skipped(&view, None, ctx);
        assert!(
            skipped
                .iter()
                .any(|line| line == "skipped: source-urls: no downloader"),
            "the missing downloader is recorded: {skipped:?}"
        );
    }

    #[test]
    fn source_url_validator_reports_a_scan_failure_without_a_downloader() {
        let committed = FailingCommitted;
        let view = url_view(URL_SPEC);
        let ctx = ValidationCtx {
            downloader: None,
            committed: Some(&committed),
            ..ValidationCtx::default()
        };
        let findings = SourceUrlValidator.validate(&view, None, ctx);
        assert_eq!(
            findings.len(),
            1,
            "a scan failure is a mechanism error: {findings:?}"
        );
        assert_eq!(findings[0].rule, "source-url-mechanism");
    }

    #[test]
    fn source_url_validator_skips_without_any_fetch_input() {
        let view = url_view(URL_SPEC);
        let ctx = ValidationCtx::default();
        assert!(
            SourceUrlValidator.validate(&view, None, ctx).is_empty(),
            "no fetch inputs means no findings"
        );
        let skipped = SourceUrlValidator.skipped(&view, None, ctx);
        assert!(
            skipped
                .iter()
                .any(|line| line == "skipped: source-urls: no downloader"),
            "the missing inputs are recorded: {skipped:?}"
        );
    }

    #[test]
    fn source_url_validator_skips_a_service_generated_tarball() {
        let downloader = FakeDownloader::with(vec![]);
        let committed = MapCommitted::new(&[], &["_service", "foo-2.0.obscpio"]);
        let view = url_view(URL_SPEC);
        let findings = SourceUrlValidator.validate(&view, None, url_ctx(&downloader, &committed));
        assert!(
            findings.is_empty(),
            "a service tarball is no finding: {findings:?}"
        );
        assert!(
            downloader.seen().is_empty(),
            "a service tarball is never downloaded"
        );
        let skipped = SourceUrlValidator.skipped(&view, None, url_ctx(&downloader, &committed));
        assert!(
            skipped
                .iter()
                .any(|line| line == "skipped: source-urls: service-generated: foo-2.0.tar.gz"),
            "the service skip is recorded: {skipped:?}"
        );
    }

    #[test]
    fn source_url_validator_verifies_an_obscpio_without_a_service() {
        // A committed `.obscpio` alone, with no `_service`, does
        // not skip — that package's URL is verified like any other.
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: COMMITTED_MD5.to_string(),
            size: 23,
        }]);
        let committed =
            MapCommitted::new(&[("foo-2.0.tar.gz", COMMITTED_MD5)], &["foo-2.0.obscpio"]);
        let view = url_view(URL_SPEC);
        let findings = SourceUrlValidator.validate(&view, None, url_ctx(&downloader, &committed));
        assert!(
            findings.is_empty(),
            "a matching download is clean: {findings:?}"
        );
        assert_eq!(
            downloader.seen(),
            vec!["https://example.com/foo-2.0.tar.gz".to_string()],
            "the URL is downloaded without a service"
        );
    }

    #[test]
    fn source_url_validator_skips_an_unresolved_macro() {
        let downloader = FakeDownloader::with(vec![]);
        let committed = MapCommitted::new(&[], &[]);
        let view =
            url_view("Name: foo\nVersion: 2.0\nSource0: https://example.com/%{upstream}.tar.gz\n");
        let findings = SourceUrlValidator.validate(&view, None, url_ctx(&downloader, &committed));
        assert!(
            findings.is_empty(),
            "an unresolved macro is no finding: {findings:?}"
        );
        assert!(
            downloader.seen().is_empty(),
            "an unresolved macro is never downloaded"
        );
        let skipped = SourceUrlValidator.skipped(&view, None, url_ctx(&downloader, &committed));
        assert!(
            skipped
                .iter()
                .any(|line| line == "skipped: source-urls: unresolved macro: %{upstream}.tar.gz"),
            "the macro skip is recorded: {skipped:?}"
        );
    }

    #[test]
    fn source_url_validator_skips_a_non_http_url() {
        let downloader = FakeDownloader::with(vec![]);
        let committed = MapCommitted::new(&[], &[]);
        let view = url_view("Name: foo\nVersion: 2.0\nSource0: ftp://example.com/foo-2.0.tar.gz\n");
        let findings = SourceUrlValidator.validate(&view, None, url_ctx(&downloader, &committed));
        assert!(
            findings.is_empty(),
            "a non-http URL is no finding: {findings:?}"
        );
        assert!(
            downloader.seen().is_empty(),
            "a non-http URL is never downloaded"
        );
        let skipped = SourceUrlValidator.skipped(&view, None, url_ctx(&downloader, &committed));
        assert!(
            skipped
                .iter()
                .any(|line| line == "skipped: source-urls: non-http(s) URL: foo-2.0.tar.gz"),
            "the non-http skip is recorded: {skipped:?}"
        );
    }

    #[test]
    fn source_url_validator_skips_a_pathless_credentialed_non_http_url() {
        // A pathless non-http(s) URL has the authority as its local
        // name: the skip line must not echo the credential.
        let downloader = FakeDownloader::with(vec![]);
        let committed = MapCommitted::new(&[], &[]);
        let view = url_view("Name: foo\nVersion: 2.0\nSource0: git://user:MARKER@example.com\n");
        let findings = SourceUrlValidator.validate(&view, None, url_ctx(&downloader, &committed));
        assert!(
            findings.is_empty(),
            "a non-http URL is no finding: {findings:?}"
        );
        let skipped = SourceUrlValidator.skipped(&view, None, url_ctx(&downloader, &committed));
        assert!(
            skipped
                .iter()
                .any(|line| line == "skipped: source-urls: non-http(s) URL: example.com"),
            "the credentialed skip redacts: {skipped:?}"
        );
        assert!(
            !skipped.iter().any(|line| line.contains("MARKER")),
            "{skipped:?}"
        );
    }

    #[test]
    fn source_url_validator_skips_a_source_with_no_committed_file() {
        let downloader = FakeDownloader::with(vec![]);
        let committed = MapCommitted::new(&[], &[]);
        let view = url_view(URL_SPEC);
        let findings = SourceUrlValidator.validate(&view, None, url_ctx(&downloader, &committed));
        assert!(
            findings.is_empty(),
            "no committed file is no finding: {findings:?}"
        );
        assert!(
            downloader.seen().is_empty(),
            "nothing is downloaded without a committed file"
        );
        let skipped = SourceUrlValidator.skipped(&view, None, url_ctx(&downloader, &committed));
        assert!(
            skipped
                .iter()
                .any(|line| line == "skipped: source-urls: no committed file: foo-2.0.tar.gz"),
            "the missing-file skip is recorded: {skipped:?}"
        );
    }

    #[test]
    fn source_url_validator_skips_a_committed_file_with_no_md5() {
        let downloader = FakeDownloader::with(vec![]);
        // The tarball is committed — its name is in the set — but
        // no md5 rides with it, like a git tree: the skip names
        // the missing md5, never a file that is not committed.
        let committed = MapCommitted::new(&[], &["foo-2.0.tar.gz"]);
        let view = url_view(URL_SPEC);
        let findings = SourceUrlValidator.validate(&view, None, url_ctx(&downloader, &committed));
        assert!(
            findings.is_empty(),
            "a committed file with no md5 is no finding: {findings:?}"
        );
        assert!(
            downloader.seen().is_empty(),
            "nothing is downloaded without a committed md5"
        );
        let skipped = SourceUrlValidator.skipped(&view, None, url_ctx(&downloader, &committed));
        assert!(
            skipped
                .iter()
                .any(|line| line == "skipped: source-urls: no committed md5: foo-2.0.tar.gz"),
            "the missing-md5 skip is recorded: {skipped:?}"
        );
    }

    #[test]
    fn source_url_validator_skips_a_package_without_a_spec() {
        let downloader = FakeDownloader::with(vec![]);
        let committed = MapCommitted::new(&[], &[]);
        let view = EffectivePackage::new(vec![(
            "README".to_string(),
            "nothing to see here".to_string(),
        )]);
        assert!(
            SourceUrlValidator
                .validate(&view, None, url_ctx(&downloader, &committed))
                .is_empty()
        );
        assert_eq!(
            SourceUrlValidator.skipped(&view, None, url_ctx(&downloader, &committed)),
            vec!["skipped: source-urls: no .spec file".to_string()]
        );
    }

    #[test]
    fn source_url_validator_ignores_non_url_sources() {
        let downloader = FakeDownloader::with(vec![]);
        let committed = MapCommitted::new(&[], &[]);
        let view = url_view("Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\n");
        let findings = SourceUrlValidator.validate(&view, None, url_ctx(&downloader, &committed));
        assert!(
            findings.is_empty(),
            "a plain file name is no finding: {findings:?}"
        );
        assert!(
            downloader.seen().is_empty(),
            "a plain file name is never downloaded"
        );
        assert!(
            SourceUrlValidator
                .skipped(&view, None, url_ctx(&downloader, &committed))
                .is_empty(),
            "a plain file name is not even a skip"
        );
    }

    #[test]
    fn source_url_validator_downloads_a_shared_url_once() {
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: COMMITTED_MD5.to_string(),
            size: 23,
        }]);
        let committed =
            MapCommitted::new(&[("foo-2.0.tar.gz", COMMITTED_MD5)], &["foo-2.0.tar.gz"]);
        let view = EffectivePackage::new(vec![
            ("foo.spec".to_string(), URL_SPEC.to_string()),
            (
                "bar.spec".to_string(),
                "Name: bar\nVersion: 2.0\nSource0: https://example.com/foo-2.0.tar.gz\n"
                    .to_string(),
            ),
        ]);
        let findings = SourceUrlValidator.validate(&view, None, url_ctx(&downloader, &committed));
        assert!(
            findings.is_empty(),
            "shared matching downloads are clean: {findings:?}"
        );
        assert_eq!(
            downloader.seen(),
            vec!["https://example.com/foo-2.0.tar.gz".to_string()],
            "two specs naming one URL download it once"
        );
    }

    #[test]
    fn source_url_validator_expands_name_and_version_before_downloading() {
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: COMMITTED_MD5.to_string(),
            size: 23,
        }]);
        let committed =
            MapCommitted::new(&[("foo-2.0.tar.gz", COMMITTED_MD5)], &["foo-2.0.tar.gz"]);
        let view = url_view(
            "Name: foo\nVersion: 2.0\nSource0: https://example.com/%{name}-%{version}.tar.gz\n",
        );
        let findings = SourceUrlValidator.validate(&view, None, url_ctx(&downloader, &committed));
        assert!(
            findings.is_empty(),
            "an expanded matching URL is clean: {findings:?}"
        );
        assert_eq!(
            downloader.seen(),
            vec!["https://example.com/foo-2.0.tar.gz".to_string()],
            "the download uses the expanded URL"
        );
    }

    #[test]
    fn source_url_validator_strips_a_fragment_from_the_local_name() {
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: COMMITTED_MD5.to_string(),
            size: 23,
        }]);
        let committed =
            MapCommitted::new(&[("foo-2.0.tar.gz", COMMITTED_MD5)], &["foo-2.0.tar.gz"]);
        let view = url_view(
            "Name: foo\nVersion: 2.0\nSource0: https://example.com/foo-2.0.tar.gz#sha256=deadbeef\n",
        );
        let findings = SourceUrlValidator.validate(&view, None, url_ctx(&downloader, &committed));
        assert!(
            findings.is_empty(),
            "a fragment is metadata, not a file: {findings:?}"
        );
        assert_eq!(
            downloader.seen(),
            vec!["https://example.com/foo-2.0.tar.gz#sha256=deadbeef".to_string()],
            "the download keeps the full URL"
        );
    }

    #[test]
    fn source_url_validator_applies_the_rename_before_downloading() {
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: COMMITTED_MD5.to_string(),
            size: 23,
        }]);
        let committed = MapCommitted::new(
            &[("renamed-1.0.tar.gz", COMMITTED_MD5)],
            &["renamed-1.0.tar.gz"],
        );
        let view = url_view(
            "Name: foo\nVersion: 2.0\nSource0: https://example.com/extra-1.0.tar.gz#/renamed-1.0.tar.gz\n",
        );
        let findings = SourceUrlValidator.validate(&view, None, url_ctx(&downloader, &committed));
        assert!(
            findings.is_empty(),
            "a renamed matching URL is clean: {findings:?}"
        );
        assert_eq!(
            downloader.seen(),
            vec!["https://example.com/extra-1.0.tar.gz".to_string()],
            "the download uses the pre-rename URL"
        );
    }

    #[test]
    fn source_url_validator_downloads_an_uppercase_http_url() {
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: COMMITTED_MD5.to_string(),
            size: 23,
        }]);
        let committed =
            MapCommitted::new(&[("foo-2.0.tar.gz", COMMITTED_MD5)], &["foo-2.0.tar.gz"]);
        let view =
            url_view("Name: foo\nVersion: 2.0\nSource0: HTTP://example.com/foo-2.0.tar.gz\n");
        let findings = SourceUrlValidator.validate(&view, None, url_ctx(&downloader, &committed));
        assert!(
            findings.is_empty(),
            "an uppercase scheme downloads: {findings:?}"
        );
        assert_eq!(
            downloader.seen(),
            vec!["HTTP://example.com/foo-2.0.tar.gz".to_string()],
            "the download keeps the written scheme"
        );
    }

    #[test]
    fn source_url_validator_runs_last_in_the_registry() {
        // The view carries a URL source whose download differs, and
        // the tarball is not in the view, so the source-files
        // validator errors too: the URL finding renders after it.
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: DOWNLOADED_MD5.to_string(),
            size: 23,
        }]);
        let committed =
            MapCommitted::new(&[("foo-2.0.tar.gz", COMMITTED_MD5)], &["foo-2.0.tar.gz"]);
        let view = url_view(URL_SPEC);
        let registry = ValidatorRegistry::new();
        let findings = registry.run(&view, None, url_ctx(&downloader, &committed));
        let rules: Vec<&str> = findings.iter().map(|finding| finding.rule).collect();
        let files_pos = rules
            .iter()
            .position(|rule| *rule == "source-entry-unresolved")
            .expect("a source-files finding");
        let url_pos = rules
            .iter()
            .position(|rule| *rule == "source-url-mismatch")
            .expect("a URL mismatch finding");
        assert!(
            files_pos < url_pos,
            "the URL validator runs after source-files: {rules:?}"
        );
    }

    #[test]
    fn registry_error_does_not_stop_the_url_download() {
        // `run()` has no short-circuit: a registry error still pays
        // the download, so the report stays complete.
        struct ErrorValidator;
        impl SourceValidator for ErrorValidator {
            fn name(&self) -> &'static str {
                "fake-error"
            }

            fn validate(
                &self,
                _new_files: &EffectivePackage,
                _base_files: Option<&EffectivePackage>,
                _ctx: ValidationCtx<'_>,
            ) -> Vec<Finding> {
                vec![Finding::error("fake-rule", "fake problem".to_string())]
            }
        }
        static ERROR_VALIDATOR: ErrorValidator = ErrorValidator;
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: COMMITTED_MD5.to_string(),
            size: 23,
        }]);
        let committed =
            MapCommitted::new(&[("foo-2.0.tar.gz", COMMITTED_MD5)], &["foo-2.0.tar.gz"]);
        let view = url_view(URL_SPEC);
        let mut registry = ValidatorRegistry::new();
        registry.register(&ERROR_VALIDATOR);
        let findings = registry.run(&view, None, url_ctx(&downloader, &committed));
        assert!(
            findings.iter().any(|finding| finding.rule == "fake-rule"),
            "the registry error is collected: {findings:?}"
        );
        assert_eq!(
            downloader.seen(),
            vec!["https://example.com/foo-2.0.tar.gz".to_string()],
            "the URL validator still downloads after a registry error"
        );
    }

    #[test]
    fn has_pending_url_downloads_is_false_for_pure_skipped_sources() {
        // A package whose URL sources are all pure-skipped needs
        // no podman: service-generated, unresolved macro, no
        // committed file, and non-http(s) alike.
        let service_generated = MapCommitted::new(
            &[("foo-2.0.obscpio", COMMITTED_MD5)],
            &["_service", "foo-2.0.obscpio"],
        );
        assert!(
            !has_pending_url_downloads(&url_view(URL_SPEC), &service_generated),
            "a service-generated tarball needs no download"
        );
        let unresolved = MapCommitted::new(&[], &[]);
        let unresolved_view = url_view(
            "Name: foo\nVersion: 2.0\nSource0: https://example.com/%{unknown}/foo-2.0.tar.gz\n",
        );
        assert!(
            !has_pending_url_downloads(&unresolved_view, &unresolved),
            "an unresolved macro needs no download"
        );
        let no_committed = MapCommitted::new(&[], &[]);
        assert!(
            !has_pending_url_downloads(&url_view(URL_SPEC), &no_committed),
            "no committed file needs no download"
        );
        let non_http = MapCommitted::new(&[], &[]);
        let non_http_view =
            url_view("Name: foo\nVersion: 2.0\nSource0: ftp://example.com/foo-2.0.tar.gz\n");
        assert!(
            !has_pending_url_downloads(&non_http_view, &non_http),
            "a non-http(s) URL needs no download"
        );
    }

    #[test]
    fn has_pending_url_downloads_is_true_for_a_pending_download() {
        let committed =
            MapCommitted::new(&[("foo-2.0.tar.gz", COMMITTED_MD5)], &["foo-2.0.tar.gz"]);
        assert!(
            has_pending_url_downloads(&url_view(URL_SPEC), &committed),
            "a committed tarball with an md5 still needs its download"
        );
    }

    #[test]
    fn has_pending_url_downloads_counts_a_scan_failure_as_pending() {
        assert!(
            has_pending_url_downloads(&url_view(URL_SPEC), &FailingCommitted),
            "a scan failure counts as pending"
        );
    }

    #[test]
    fn listing_committed_sees_a_service_file_without_an_md5() {
        // Presence is the listing's file names, not its md5 map:
        // a `_service` file without an md5 still opens the
        // service-generated gate, so the tarball skips instead of
        // reporting no committed file — and the downloader is
        // never called for it.
        let downloader = FakeDownloader::with(vec![]);
        let mut md5s = HashMap::new();
        md5s.insert("foo-2.0.obscpio".to_string(), COMMITTED_MD5.to_string());
        let names: HashSet<String> = ["_service", "foo-2.0.obscpio"]
            .iter()
            .map(|name| name.to_string())
            .collect();
        let listing = ListingCommitted::new(&md5s, &names);
        assert!(resolves_via_obscpio_for_name("foo-2.0.tar.gz", &listing));
        let reports =
            check_url_sources(&downloader, &source_entries(&url_view(URL_SPEC)), &listing)
                .expect("the scan runs");
        assert_eq!(reports.len(), 1, "one report: {reports:?}");
        assert_eq!(reports[0].status, UrlSourceStatus::Skipped);
        assert_eq!(reports[0].reason.as_deref(), Some("service-generated"));
        assert!(
            downloader.seen().is_empty(),
            "no download for a service-generated tarball"
        );
    }

    #[test]
    fn committed_tarball_without_an_md5_reports_no_committed_md5_despite_a_service_artifact() {
        // The tarball is committed but carries no md5, and a
        // matching service artifact exists: the report names the
        // committed reason — the file is committed, so
        // "service-generated" would misdescribe the skip.
        let downloader = FakeDownloader::with(vec![]);
        let mut md5s = HashMap::new();
        md5s.insert("foo-2.0.obscpio".to_string(), COMMITTED_MD5.to_string());
        let names: HashSet<String> = ["_service", "foo-2.0.obscpio", "foo-2.0.tar.gz"]
            .iter()
            .map(|name| name.to_string())
            .collect();
        let listing = ListingCommitted::new(&md5s, &names);
        assert!(resolves_via_obscpio_for_name("foo-2.0.tar.gz", &listing));
        let reports =
            check_url_sources(&downloader, &source_entries(&url_view(URL_SPEC)), &listing)
                .expect("the scan runs");
        assert_eq!(reports.len(), 1, "one report: {reports:?}");
        assert_eq!(reports[0].status, UrlSourceStatus::Skipped);
        assert_eq!(reports[0].reason.as_deref(), Some("no committed md5"));
        assert!(
            downloader.seen().is_empty(),
            "no download for a committed tarball without an md5"
        );
    }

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
    fn pair(base: &str, new: &str) -> (EffectivePackage, EffectivePackage) {
        (
            EffectivePackage::new(vec![spec_with(&[base])]),
            EffectivePackage::new(vec![spec_with(&[new])]),
        )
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
                _new_files: &EffectivePackage,
                _base_files: Option<&EffectivePackage>,
                _ctx: ValidationCtx<'_>,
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
        let findings = registry.run(&new, Some(&base), ValidationCtx::default());
        // Copyright first, changelog second, the registered fake
        // last: the pair carries no `.changes` file, so the
        // changelog validator adds the one submission-level error
        // — the spec-file findings are scoped away when no
        // `.changes` file is touched, and the missing entry is the
        // refusal that remains. The source-files validator stays
        // quiet: the spec carries no entries and the only file is
        // the spec itself.
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].rule, "copyright-holder-removed");
        assert_eq!(findings[0].severity, Severity::Warning);
        assert_eq!(findings[1].rule, "submission-carries-entry");
        assert_eq!(findings[1].severity, Severity::Error);
        assert_eq!(findings[2].rule, "fake-rule");
        assert_eq!(findings[2].severity, Severity::Error);
    }

    /// A `.changes` file with one new entry over the base: the
    /// newest entry is a plain fix, the older entries are the ones
    /// the base carries.
    const CHANGES_NEW: &str = "-------------------------------------------------------------------\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix a crash (boo#123456)\n\n-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.0\n  * Fix a crash (boo#123456)\n\n-------------------------------------------------------------------\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n";
    /// The base `.changes` file: the two older entries, no new one.
    const CHANGES_BASE: &str = "-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.0\n  * Fix a crash (boo#123456)\n\n-------------------------------------------------------------------\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n";
    const CHANGELOG_SPEC: &str =
        "Name: foo\nVersion: 1.0\nLicense: GPL-3.0-only\nSource0: foo-1.0.tar.gz\n%changelog\n";

    /// The new and base file sets for a clean changelog submission.
    fn changelog_pair() -> (EffectivePackage, EffectivePackage) {
        let new = EffectivePackage::new(vec![
            ("foo.spec".to_string(), CHANGELOG_SPEC.to_string()),
            ("foo.changes".to_string(), CHANGES_NEW.to_string()),
            ("foo-1.0.tar.gz".to_string(), "binary".to_string()),
        ]);
        let base = EffectivePackage::new(vec![
            ("foo.spec".to_string(), CHANGELOG_SPEC.to_string()),
            ("foo.changes".to_string(), CHANGES_BASE.to_string()),
            ("foo-1.0.tar.gz".to_string(), "binary".to_string()),
        ]);
        (new, base)
    }

    #[test]
    fn changelog_validator_passes_a_clean_submission() {
        let (new, base) = changelog_pair();
        let findings = ChangelogValidator.validate(&new, Some(&base), ValidationCtx::default());
        assert!(findings.is_empty(), "findings: {findings:?}");
    }

    #[test]
    fn registry_force_downgrades_errors_to_warnings() {
        let (_, base) = changelog_pair();
        let findings = ValidatorRegistry::new().with_force(true).run(
            &base,
            Some(&base),
            ValidationCtx::default(),
        );
        assert!(!findings.is_empty(), "findings still reported");
        assert!(
            findings
                .iter()
                .all(|finding| finding.severity == Severity::Warning),
            "all findings downgraded to warnings"
        );
    }

    #[test]
    fn registry_entries_allows_two_new_entries() {
        let (new, _) = changelog_pair();
        let base = EffectivePackage::new(vec![
            ("foo.spec".to_string(), CHANGELOG_SPEC.to_string()),
            (
                "foo.changes".to_string(),
                "-------------------------------------------------------------------\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n".to_string(),
            ),
            ("foo-1.0.tar.gz".to_string(), "binary".to_string()),
        ]);
        let one = ValidatorRegistry::new().run(&new, Some(&base), ValidationCtx::default());
        assert!(
            one.iter()
                .any(|finding| finding.rule == "changes-file-format"),
            "one entry refuses two new entries"
        );
        let two = ValidatorRegistry::new().with_entries(2).run(
            &new,
            Some(&base),
            ValidationCtx::default(),
        );
        assert!(
            two.iter()
                .all(|finding| finding.rule != "changes-file-format"),
            "two entries allows"
        );
    }

    #[test]
    fn registry_entries_default_honours_changelog_inputs() {
        let (new, _) = changelog_pair();
        let base = EffectivePackage::new(vec![
            ("foo.spec".to_string(), CHANGELOG_SPEC.to_string()),
            (
                "foo.changes".to_string(),
                "-------------------------------------------------------------------\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n".to_string(),
            ),
            ("foo-1.0.tar.gz".to_string(), "binary".to_string()),
        ]);
        let options = ValidateOptions {
            entries: 2,
            ..ValidateOptions::default()
        };
        let findings = ValidatorRegistry::new().run(
            &new,
            Some(&base),
            changelog_ctx(&options, &ExpectedRefs::default()),
        );
        assert!(
            findings
                .iter()
                .all(|finding| finding.rule != "changes-file-format"),
            "inputs entries honoured"
        );
        let findings = ValidatorRegistry::new().with_entries(1).run(
            &new,
            Some(&base),
            changelog_ctx(&options, &ExpectedRefs::default()),
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.rule == "changes-file-format"),
            "with_entries overrides inputs"
        );
    }

    #[test]
    fn changelog_validator_refuses_a_submission_with_no_new_entry() {
        // The `.changes` file is identical to the base: the
        // submission carries no new entry, and the finding renders
        // with the rule, the file and the line.
        let (_, base) = changelog_pair();
        let findings = ChangelogValidator.validate(&base, Some(&base), ValidationCtx::default());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Error);
        assert_eq!(
            findings[0].render(),
            "error: submission-carries-entry: foo.changes:0: no .changes file differs from the target — every submit request carries an entry"
        );
    }

    #[test]
    fn changelog_validator_is_quiet_without_a_base() {
        // A first submission has no target: the target-relative
        // rules skip, and the clean local file passes.
        let (new, _) = changelog_pair();
        let findings = ChangelogValidator.validate(&new, None, ValidationCtx::default());
        assert!(findings.is_empty(), "findings: {findings:?}");
    }

    #[test]
    fn changelog_validator_skipped_names_the_lookup_rules() {
        // The lookup rules never run in the gate or at filing:
        // they are reported as skipped, not passed silently. The
        // author rule needs a submitter identity, so it is skipped
        // with a base present; the releases rule runs its range
        // check with a base and is skipped only with no target.
        let (new, base) = changelog_pair();
        let skipped = ChangelogValidator.skipped(&new, Some(&base), ValidationCtx::default());
        assert!(
            skipped
                .iter()
                .any(|line| line.starts_with("skipped: entry-author-matches-submitter: ")),
            "skipped: {skipped:?}"
        );
        let skipped = ChangelogValidator.skipped(&new, None, ValidationCtx::default());
        assert!(
            skipped
                .iter()
                .any(|line| line.starts_with("skipped: upstream-releases: ")),
            "skipped: {skipped:?}"
        );
    }

    #[test]
    fn changelog_validator_leaves_file_references_to_the_source_files_validator() {
        // A stray file is the source-files validator's finding, not
        // this one's: the changelog validator reports nothing for
        // it, so the gate never names the same file twice.
        let (new, base) = changelog_pair();
        let mut files = new.files().to_vec();
        files.push(("stray.txt".to_string(), String::new()));
        let new = EffectivePackage::new(files);
        let findings = ChangelogValidator.validate(&new, Some(&base), ValidationCtx::default());
        assert!(
            findings
                .iter()
                .all(|finding| finding.rule != "files-referenced-in-spec"),
            "findings: {findings:?}"
        );
        assert!(findings.is_empty(), "findings: {findings:?}");
    }

    /// A run context carrying the given changelog inputs.
    fn changelog_ctx<'a>(
        options: &'a ValidateOptions<'a>,
        expected: &'a ExpectedRefs<'a>,
    ) -> ValidationCtx<'a> {
        ValidationCtx {
            changelog: Some(ChangelogInputs { options, expected }),
            ..ValidationCtx::default()
        }
    }

    #[test]
    fn changelog_inputs_judge_the_entry_author() {
        // With the submitter identity supplied, the author rule
        // runs here: the matching identity passes with no skip,
        // a different one refuses — the caller never merges an
        // unscoped run in to learn either.
        let (new, base) = changelog_pair();
        let options = ValidateOptions {
            expected_author: Some("Jane Packager <jane@example.com>"),
            ..ValidateOptions::default()
        };
        let report = ChangelogValidator.report(
            &new,
            Some(&base),
            changelog_ctx(&options, &ExpectedRefs::default()),
        );
        assert!(
            report.findings.is_empty(),
            "findings: {:?}",
            report.findings
        );
        assert!(
            report
                .skipped
                .iter()
                .all(|skip| skip.rule != Rule::EntryAuthorMatchesSubmitter),
            "skipped: {:?}",
            report.skipped
        );
        let options = ValidateOptions {
            expected_author: Some("Other Packager <other@example.com>"),
            ..ValidateOptions::default()
        };
        let report = ChangelogValidator.report(
            &new,
            Some(&base),
            changelog_ctx(&options, &ExpectedRefs::default()),
        );
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.rule == Rule::EntryAuthorMatchesSubmitter),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn changelog_inputs_judge_expected_references() {
        // The completeness half of bug-references runs here with
        // the expected set supplied: a claimed CVE the new entry
        // never mentions refuses, a cited bug reference passes.
        let (new, base) = changelog_pair();
        let cves: std::collections::BTreeSet<String> =
            ["CVE-2026-12345".to_string()].into_iter().collect();
        let expected = ExpectedRefs {
            cves: Some(&cves),
            bugs: None,
        };
        let report = ChangelogValidator.report(
            &new,
            Some(&base),
            changelog_ctx(&ValidateOptions::default(), &expected),
        );
        assert!(
            report.findings.iter().any(|finding| {
                finding.rule == Rule::BugReferences && finding.message.contains("CVE-2026-12345")
            }),
            "findings: {:?}",
            report.findings
        );
        let bugs: std::collections::BTreeSet<String> =
            ["boo#123456".to_string()].into_iter().collect();
        let expected = ExpectedRefs {
            cves: None,
            bugs: Some(&bugs),
        };
        let report = ChangelogValidator.report(
            &new,
            Some(&base),
            changelog_ctx(&ValidateOptions::default(), &expected),
        );
        assert!(
            report
                .findings
                .iter()
                .all(|finding| finding.rule != Rule::BugReferences),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn changelog_inputs_expected_refs_stay_newest_only_without_a_base() {
        // No base to demonstrate added entries against: the
        // searched set is the newest `entries` entries, so a
        // claimed CVE mentioned only in older history refuses —
        // the same verdict the unscoped run gives.
        let sep = "-".repeat(67);
        let changes = format!(
            "{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix a crash.\n\n{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix CVE-2026-12345.\n"
        );
        let new = EffectivePackage::new(vec![
            ("foo.spec".to_string(), CHANGELOG_SPEC.to_string()),
            ("foo.changes".to_string(), changes),
            ("foo-1.0.tar.gz".to_string(), "binary".to_string()),
        ]);
        let cves: std::collections::BTreeSet<String> =
            ["CVE-2026-12345".to_string()].into_iter().collect();
        let expected = ExpectedRefs {
            cves: Some(&cves),
            bugs: None,
        };
        let options = ValidateOptions {
            expected_author: Some("Jane Packager <jane@example.com>"),
            ..ValidateOptions::default()
        };
        let report = ChangelogValidator.report(&new, None, changelog_ctx(&options, &expected));
        assert!(
            report.findings.iter().any(|finding| {
                finding.rule == Rule::BugReferences && finding.message.contains("CVE-2026-12345")
            }),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn changelog_inputs_judge_the_release_list() {
        // A 1.0 -> 1.2 bump crossing 1.1 the entry never names:
        // with the fetched release list supplied the scoped run
        // itself reports the crossed release; without inputs the
        // rule skips and no finding names it.
        let spec = |version: &str| {
            format!(
                "Name: foo\nVersion: {version}\nLicense: GPL-3.0-only\nSource0: foo-{version}.tar.gz\n%changelog\n"
            )
        };
        let sep = "-".repeat(67);
        let new_changes = format!(
            "{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.2\n  * Fix a crash.\n\n{CHANGES_BASE}"
        );
        let new = EffectivePackage::new(vec![
            ("foo.spec".to_string(), spec("1.2")),
            ("foo.changes".to_string(), new_changes),
            ("foo-1.2.tar.gz".to_string(), "binary".to_string()),
        ]);
        let base = EffectivePackage::new(vec![
            ("foo.spec".to_string(), spec("1.0")),
            ("foo.changes".to_string(), CHANGES_BASE.to_string()),
            ("foo-1.0.tar.gz".to_string(), "binary".to_string()),
        ]);
        let release = |version: &str| crate::changelog::Release {
            version: version.to_string(),
            tag: version.to_string(),
            date: None,
            flagged: false,
            object: true,
        };
        let options = ValidateOptions {
            expected_author: Some("Jane Packager <jane@example.com>"),
            releases: Some(crate::changelog::UpstreamReleases::Fetched {
                releases: vec![release("1.0"), release("1.1"), release("1.2")],
                tag_prefix: None,
            }),
            ..ValidateOptions::default()
        };
        let report = ChangelogValidator.report(
            &new,
            Some(&base),
            changelog_ctx(&options, &ExpectedRefs::default()),
        );
        assert!(
            report.findings.iter().any(|finding| {
                finding.rule == Rule::UpstreamReleases && finding.message.contains("1.1")
            }),
            "findings: {:?}",
            report.findings
        );
        let report = ChangelogValidator.report(&new, Some(&base), ValidationCtx::default());
        assert!(
            report
                .findings
                .iter()
                .all(|finding| finding.rule != Rule::UpstreamReleases),
            "findings: {:?}",
            report.findings
        );
        assert!(
            report
                .skipped
                .iter()
                .any(|skip| skip.rule == Rule::UpstreamReleases),
            "skipped: {:?}",
            report.skipped
        );
    }

    #[test]
    fn changelog_inputs_carry_entries_and_downgrade_handling() {
        // entries=2 lints the second submitted entry here, and a
        // caller-allowed downgrade skips the OLDER finding here —
        // neither needs an unscoped fallback run.
        let sep = "-".repeat(67);
        let broken = "-".repeat(60);
        let changes = format!(
            "{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.1\n  * Fix a crash.\n\n{broken}\nMon Jun  1 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.1\n  * Fix another crash.\n\n{CHANGES_BASE}"
        );
        let new = EffectivePackage::new(vec![
            (
                "foo.spec".to_string(),
                CHANGELOG_SPEC.replace("Version: 1.0", "Version: 1.1"),
            ),
            ("foo.changes".to_string(), changes),
            ("foo-1.1.tar.gz".to_string(), "binary".to_string()),
        ]);
        let options = ValidateOptions {
            entries: 2,
            expected_author: Some("Jane Packager <jane@example.com>"),
            ..ValidateOptions::default()
        };
        let report = ChangelogValidator.report(
            &new,
            None,
            changelog_ctx(&options, &ExpectedRefs::default()),
        );
        assert!(
            report.findings.iter().any(|finding| {
                finding.rule == Rule::ChangesFileFormat
                    && finding.message.contains("separator is 60 dashes")
            }),
            "findings: {:?}",
            report.findings
        );

        let (new, base) = changelog_pair();
        let mut files = new.files().to_vec();
        for (name, content) in &mut files {
            if name == "foo.spec" {
                *content = CHANGELOG_SPEC
                    .replace("Version: 1.0", "Version: 0.9")
                    .replace("foo-1.0.tar.gz", "foo-0.9.tar.gz");
            }
            if name == "foo-1.0.tar.gz" {
                *name = "foo-0.9.tar.gz".to_string();
            }
        }
        let downgraded = EffectivePackage::new(files);
        let options = ValidateOptions {
            expected_author: Some("Jane Packager <jane@example.com>"),
            downgrade_allowed: true,
            ..ValidateOptions::default()
        };
        let report = ChangelogValidator.report(
            &downgraded,
            Some(&base),
            changelog_ctx(&options, &ExpectedRefs::default()),
        );
        assert!(
            report
                .findings
                .iter()
                .all(|finding| finding.rule != Rule::UpstreamReleases),
            "findings: {:?}",
            report.findings
        );
        assert!(
            report
                .skipped
                .iter()
                .any(|skip| skip.rule == Rule::UpstreamReleases),
            "the allowed downgrade records its skip: {:?}",
            report.skipped
        );
        let report = ChangelogValidator.report(&downgraded, Some(&base), ValidationCtx::default());
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.rule == Rule::UpstreamReleases),
            "findings: {:?}",
            report.findings
        );
        // A known release target defers the downgrade verdict to
        // the version validator even through report() alone: no
        // finding, the deferral recorded as a skip. A caller
        // reading only findings must name no target kind.
        let report = ChangelogValidator.report(
            &downgraded,
            Some(&base),
            ValidationCtx {
                target_kind: Some(TargetKind::Release),
                ..ValidationCtx::default()
            },
        );
        assert!(
            report
                .findings
                .iter()
                .all(|finding| finding.rule != Rule::UpstreamReleases),
            "findings: {:?}",
            report.findings
        );
        assert!(
            report
                .skipped
                .iter()
                .any(|skip| skip.rule == Rule::UpstreamReleases),
            "skipped: {:?}",
            report.skipped
        );
    }

    #[test]
    fn changelog_inputs_reach_the_registry_findings_and_skips() {
        // The registry surface judges with the inputs too, not
        // only report(): a wrong identity refuses through
        // validate(), and skipped() no longer names the author
        // rule once an identity is supplied.
        let (new, base) = changelog_pair();
        let options = ValidateOptions {
            expected_author: Some("Other Packager <other@example.com>"),
            ..ValidateOptions::default()
        };
        let expected = ExpectedRefs::default();
        let ctx = changelog_ctx(&options, &expected);
        let findings = ChangelogValidator.validate(&new, Some(&base), ctx);
        assert!(
            findings
                .iter()
                .any(|finding| finding.rule == "entry-author-matches-submitter"),
            "findings: {findings:?}"
        );
        let skipped = ChangelogValidator.skipped(&new, Some(&base), ctx);
        assert!(
            skipped
                .iter()
                .all(|line| !line.starts_with("skipped: entry-author-matches-submitter: ")),
            "skipped: {skipped:?}"
        );
    }

    #[test]
    fn changelog_report_keeps_file_references_the_registry_drops() {
        // The complete report carries files-referenced-in-spec
        // for a caller with no source-files validator beside it;
        // the registry findings still drop it, so the gate never
        // names the same file twice.
        let (new, base) = changelog_pair();
        let mut files = new.files().to_vec();
        files.push(("stray.txt".to_string(), String::new()));
        let new = EffectivePackage::new(files);
        let report = ChangelogValidator.report(&new, Some(&base), ValidationCtx::default());
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.rule == Rule::FilesReferencedInSpec),
            "findings: {:?}",
            report.findings
        );
        let findings = ChangelogValidator.validate(&new, Some(&base), ValidationCtx::default());
        assert!(
            findings
                .iter()
                .all(|finding| finding.rule != "files-referenced-in-spec"),
            "findings: {findings:?}"
        );
    }

    /// A spec carrying the given `Source:`/`Patch:` lines, plus a
    /// file set of the given names.
    fn source_pair(spec_lines: &[&str], files: &[&str]) -> EffectivePackage {
        let mut spec = String::from("Name: foo\nVersion: 1.0\n");
        for line in spec_lines {
            spec.push_str(line);
            spec.push('\n');
        }
        let mut pairs = vec![("foo.spec".to_string(), spec)];
        for file in files {
            pairs.push((file.to_string(), String::new()));
        }
        EffectivePackage::new(pairs)
    }

    #[test]
    fn source_files_validator_passes_a_clean_pair() {
        let new = source_pair(
            &["Source0: foo-1.0.tar.gz", "Patch0: fix.patch"],
            &["foo-1.0.tar.gz", "fix.patch"],
        );
        let findings = SourceFilesValidator.validate(&new, None, ValidationCtx::default());
        assert!(findings.is_empty(), "findings: {findings:?}");
    }

    #[test]
    fn source_files_validator_flags_a_missing_entry_from_both_sides() {
        // The spec names 2.0 while 1.0 is committed: the entry is
        // unresolved, and the committed file is unreferenced — one
        // drift, two findings, like the `check source-files` leaf.
        let new = source_pair(&["Source0: foo-2.0.tar.gz"], &["foo-1.0.tar.gz"]);
        let findings = SourceFilesValidator.validate(&new, None, ValidationCtx::default());
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].rule, "source-entry-unresolved");
        assert_eq!(findings[0].severity, Severity::Error);
        assert!(
            findings[0].message.contains("foo-2.0.tar.gz"),
            "finding names the entry: {}",
            findings[0].message
        );
        assert_eq!(findings[1].rule, "source-file-unreferenced");
        assert_eq!(findings[1].severity, Severity::Error);
        assert!(
            findings[1].message.contains("foo-1.0.tar.gz"),
            "finding names the file: {}",
            findings[1].message
        );
    }

    #[test]
    fn source_files_validator_never_echoes_a_credentialed_source_url() {
        // The source-urls sibling, one validator over: an unresolved
        // URL Source: names the entry value verbatim in the finding,
        // so a credentialed download URL would reach the diagnostic
        // the same way.
        let new = source_pair(
            &["Source0: https://user:MARKER@files.example.com/foo-2.0.tar.gz"],
            &["foo-1.0.tar.gz"],
        );
        let findings = SourceFilesValidator.validate(&new, None, ValidationCtx::default());
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].rule, "source-entry-unresolved");
        assert!(
            !findings[0].message.contains("MARKER"),
            "{}",
            findings[0].message
        );
        assert!(
            findings[0]
                .message
                .contains("https://files.example.com/foo-2.0.tar.gz"),
            "{}",
            findings[0].message
        );
        // A plain file name with an `@` is not a URL and renders
        // verbatim — the sanitizer must not strip it as userinfo.
        let new = source_pair(&["Source0: foo@bar-2.0.tar.gz"], &["foo-1.0.tar.gz"]);
        let findings = SourceFilesValidator.validate(&new, None, ValidationCtx::default());
        assert_eq!(findings[0].rule, "source-entry-unresolved");
        assert!(
            findings[0].message.contains("foo@bar-2.0.tar.gz"),
            "{}",
            findings[0].message
        );
        // The schemeless, scheme-relative, and scp-like forms carry
        // no `://` and sanitize the same way.
        for (value, redacted) in [
            (
                "Source0: user:MARKER@files.example.com/foo-2.0.tar.gz",
                "files.example.com/foo-2.0.tar.gz",
            ),
            (
                "Source0: //user:MARKER@files.example.com/foo-2.0.tar.gz",
                "//files.example.com/foo-2.0.tar.gz",
            ),
            (
                "Source0: user:MARKER@files.example.com:foo-2.0.tar.gz",
                "files.example.com:foo-2.0.tar.gz",
            ),
        ] {
            let new = source_pair(&[value], &["foo-1.0.tar.gz"]);
            let findings = SourceFilesValidator.validate(&new, None, ValidationCtx::default());
            assert_eq!(findings.len(), 2, "{value}: {findings:?}");
            assert_eq!(findings[0].rule, "source-entry-unresolved");
            assert!(
                !findings[0].message.contains("MARKER"),
                "{}",
                findings[0].message
            );
            assert!(
                findings[0].message.contains(redacted),
                "{}",
                findings[0].message
            );
        }
    }

    #[test]
    fn source_files_validator_redacts_a_schemeless_credential_query() {
        // A schemeless Source: with a credential in the query:
        // no `://`, no leading `//`, no bare userinfo, so the
        // gate leaves it verbatim and the finding echoes the
        // credential (plusky CR on #1255). The complete finding
        // must omit the credential while ordinary file names
        // still render verbatim.
        let new = source_pair(
            &["Source0: example.org/archive?token=MARKER"],
            &["foo-1.0.tar.gz"],
        );
        let findings = SourceFilesValidator.validate(&new, None, ValidationCtx::default());
        assert_eq!(findings.len(), 2, "findings: {findings:?}");
        assert_eq!(findings[0].rule, "source-entry-unresolved");
        assert!(
            !findings[0].message.contains("MARKER"),
            "{}",
            findings[0].message
        );
        assert!(
            findings[0]
                .message
                .contains("example.org/archive?token=[redacted]"),
            "{}",
            findings[0].message
        );
        // A credential smuggled as an encoded nested URL in a
        // query value redacts the same way.
        let new = source_pair(
            &["Source0: example.org/archive?next=https%3A%2F%2Fuser%3ASECRET%40evil.example%2Fx"],
            &["foo-1.0.tar.gz"],
        );
        let findings = SourceFilesValidator.validate(&new, None, ValidationCtx::default());
        assert_eq!(findings[0].rule, "source-entry-unresolved");
        assert!(
            !findings[0].message.contains("SECRET"),
            "{}",
            findings[0].message
        );
        // An ordinary file name still renders verbatim.
        let new = source_pair(&["Source0: foo-2.0.tar.gz"], &["foo-1.0.tar.gz"]);
        let findings = SourceFilesValidator.validate(&new, None, ValidationCtx::default());
        assert!(
            findings[0].message.contains("foo-2.0.tar.gz"),
            "{}",
            findings[0].message
        );
    }

    #[test]
    fn source_files_validator_flags_a_stray_file() {
        let new = source_pair(
            &["Source0: foo-1.0.tar.gz"],
            &["foo-1.0.tar.gz", "stray.txt"],
        );
        let findings = SourceFilesValidator.validate(&new, None, ValidationCtx::default());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule, "source-file-unreferenced");
        assert_eq!(findings[0].severity, Severity::Error);
        assert!(
            findings[0].message.contains("stray.txt"),
            "finding names the file: {}",
            findings[0].message
        );
    }

    #[test]
    fn source_files_validator_resolves_a_tarball_from_its_obscpio() {
        // No tarball is committed: the entry names the tarball a
        // buildtime service generates from the archive, so it
        // resolves against the archive — and the archive itself
        // needs no entry. The `_service` file is what makes the
        // archive a generated tarball's source.
        let new = source_pair(
            &["Source0: foo-1.0.tar.gz"],
            &["_service", "foo-1.0.obscpio"],
        );
        let findings = SourceFilesValidator.validate(&new, None, ValidationCtx::default());
        assert!(findings.is_empty(), "findings: {findings:?}");
    }

    #[test]
    fn source_files_validator_obscpio_without_a_service_does_not_resolve() {
        // A committed `.obscpio` with no `_service` file names no
        // generated tarball: the entry stays unresolved instead of
        // letting a spoofed archive stand in for one.
        let new = source_pair(&["Source0: foo-1.0.tar.gz"], &["foo-1.0.obscpio"]);
        let findings = SourceFilesValidator.validate(&new, None, ValidationCtx::default());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule, "source-entry-unresolved");
    }

    #[test]
    fn source_files_validator_is_quiet_without_a_spec() {
        // No spec to parse: the validator invents no findings for
        // a package the call site skips before running the registry.
        let new = EffectivePackage::new(vec![("stray.txt".to_string(), String::new())]);
        let findings = SourceFilesValidator.validate(&new, None, ValidationCtx::default());
        assert!(findings.is_empty(), "findings: {findings:?}");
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
        let findings =
            CopyrightHolderValidator.validate(&new, Some(&base), ValidationCtx::default());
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
        assert!(
            CopyrightHolderValidator
                .validate(&new, Some(&base), ValidationCtx::default())
                .is_empty()
        );
    }

    #[test]
    fn copyright_holder_year_bump_is_quiet() {
        let (base, new) = pair(
            "# Copyright (c) 2016 Ioda-Net Sàrl … Bruno Friedmann",
            "# Copyright (c) 2025 Ioda-Net Sàrl … Bruno Friedmann",
        );
        assert!(
            CopyrightHolderValidator
                .validate(&new, Some(&base), ValidationCtx::default())
                .is_empty()
        );
    }

    #[test]
    fn copyright_holder_year_range_is_quiet() {
        let (base, new) = pair(
            "# Copyright (c) 2024 Jane Doe",
            "# Copyright (c) 2024/25 Jane Doe",
        );
        assert!(
            CopyrightHolderValidator
                .validate(&new, Some(&base), ValidationCtx::default())
                .is_empty()
        );
    }

    #[test]
    fn copyright_holder_added_email_is_quiet() {
        let (base, new) = pair(
            "# Copyright (c) 2016 Ioda-Net Sàrl … Bruno Friedmann",
            "# Copyright (c) 2016 Ioda-Net Sàrl … Bruno Friedmann <bruno@ioda-net.ch>",
        );
        assert!(
            CopyrightHolderValidator
                .validate(&new, Some(&base), ValidationCtx::default())
                .is_empty()
        );
    }

    #[test]
    fn copyright_holder_trailing_comma_is_quiet() {
        let (base, new) = pair(
            "# Copyright (c) 2024 Jane Doe",
            "# Copyright (c) 2024 Jane Doe,",
        );
        assert!(
            CopyrightHolderValidator
                .validate(&new, Some(&base), ValidationCtx::default())
                .is_empty()
        );
    }

    #[test]
    fn copyright_holder_and_contributors_is_quiet() {
        let (base, new) = pair(
            "# Copyright (c) 2024 Jane Doe",
            "# Copyright (c) 2024 Jane Doe and contributors",
        );
        assert!(
            CopyrightHolderValidator
                .validate(&new, Some(&base), ValidationCtx::default())
                .is_empty()
        );
    }

    #[test]
    fn copyright_holder_respelled_is_quiet() {
        // Only punctuation and case move: the same holder.
        let (base, new) = pair(
            "# Copyright (c) 2024 Ioda-Net Sàrl",
            "# Copyright (c) 2024 IODA NET SARL",
        );
        assert!(
            CopyrightHolderValidator
                .validate(&new, Some(&base), ValidationCtx::default())
                .is_empty()
        );
    }

    #[test]
    fn copyright_holder_suse_line_is_excluded() {
        // A dropped SUSE line is the template regenerating, not a
        // dropped third-party holder.
        let (base, new) = pair(
            "# Copyright (c) 2024 SUSE LLC",
            "# Copyright (c) 2024 Jane Doe",
        );
        assert!(
            CopyrightHolderValidator
                .validate(&new, Some(&base), ValidationCtx::default())
                .is_empty()
        );
    }

    #[test]
    fn copyright_holder_generic_boilerplate_line_is_not_suse() {
        // `Linux Products GmbH` is only generic boilerplate words:
        // it names no SUSE holder, so dropping it warns.
        let (base, new) = pair(
            "# Copyright (c) 2024 Linux Products GmbH",
            "# Copyright (c) 2024 Jane Doe",
        );
        let findings =
            CopyrightHolderValidator.validate(&new, Some(&base), ValidationCtx::default());
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("Linux Products GmbH"));
    }

    #[test]
    fn copyright_holder_generic_boilerplate_line_is_not_novell() {
        // `Inc LLC` is only generic words: it names no Novell
        // holder, so dropping it warns.
        let (base, new) = pair(
            "# Copyright (c) 2024 Inc LLC",
            "# Copyright (c) 2024 Jane Doe",
        );
        let findings =
            CopyrightHolderValidator.validate(&new, Some(&base), ValidationCtx::default());
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("Inc LLC"));
    }

    #[test]
    fn copyright_holder_middle_initial_is_kept() {
        // A middle initial is part of the name: dropping it is a
        // holder change, not a respelling.
        let (base, new) = pair(
            "# Copyright (c) 2024 John C. Doe",
            "# Copyright (c) 2024 John Doe",
        );
        let findings =
            CopyrightHolderValidator.validate(&new, Some(&base), ValidationCtx::default());
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("John C. Doe"));
    }

    #[test]
    fn copyright_holder_bare_c_notice_still_strips() {
        // `(c)` is still boilerplate: dropping it alone stays quiet.
        let (base, new) = pair("# Copyright (c) 2024 Jane Doe", "# Copyright 2024 Jane Doe");
        assert!(
            CopyrightHolderValidator
                .validate(&new, Some(&base), ValidationCtx::default())
                .is_empty()
        );
    }

    #[test]
    fn copyright_holder_novell_line_is_excluded() {
        let (base, new) = pair(
            "# Copyright (c) 2010 Novell, Inc.",
            "# Copyright (c) 2024 Jane Doe",
        );
        assert!(
            CopyrightHolderValidator
                .validate(&new, Some(&base), ValidationCtx::default())
                .is_empty()
        );
    }

    #[test]
    fn copyright_holder_no_base_is_quiet() {
        let new = EffectivePackage::new(vec![spec_with(&["# Copyright (c) 2024 Jane Doe"])]);
        assert!(
            CopyrightHolderValidator
                .validate(&new, None, ValidationCtx::default())
                .is_empty()
        );
    }

    #[test]
    fn copyright_holder_no_spec_files_is_quiet() {
        let base = EffectivePackage::new(vec![(
            "foo.changes".to_string(),
            "# Copyright (c) 2024 Jane Doe".to_string(),
        )]);
        let new = EffectivePackage::new(vec![("foo.changes".to_string(), "nothing".to_string())]);
        assert!(
            CopyrightHolderValidator
                .validate(&new, Some(&base), ValidationCtx::default())
                .is_empty()
        );
    }

    #[test]
    fn copyright_holder_new_holder_is_not_a_drop() {
        // A holder added in the new spec warns nothing: only
        // drops are findings.
        let base = EffectivePackage::new(vec![spec_with(&["# Copyright (c) 2024 Jane Doe"])]);
        let new = EffectivePackage::new(vec![spec_with(&[
            "# Copyright (c) 2024 Jane Doe",
            "# Copyright (c) 2024 John Smith",
        ])]);
        assert!(
            CopyrightHolderValidator
                .validate(&new, Some(&base), ValidationCtx::default())
                .is_empty()
        );
    }

    #[test]
    fn copyright_holder_multiple_drops_warn_once_each() {
        let base = EffectivePackage::new(vec![spec_with(&[
            "# Copyright (c) 2024 Jane Doe",
            "# Copyright (c) 2024 John Smith",
            "# Copyright (c) 2024 SUSE LLC",
        ])]);
        let new = EffectivePackage::new(vec![spec_with(&["# Copyright (c) 2024 Jane Doe"])]);
        let findings =
            CopyrightHolderValidator.validate(&new, Some(&base), ValidationCtx::default());
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("John Smith"));
    }

    #[test]
    fn copyright_holder_notice_without_c_is_detected() {
        // spec-cleaner keeps `Copyright YEAR` with no `(c)` marker.
        let (base, new) = pair(
            "# Copyright 2015 John Doe <john@example.com>",
            "# Copyright (c) 2024 Jane Doe",
        );
        let findings =
            CopyrightHolderValidator.validate(&new, Some(&base), ValidationCtx::default());
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("John Doe"));
    }

    #[test]
    fn copyright_holder_notice_capital_c_is_detected() {
        let (base, new) = pair(
            "# Copyright (C) 2016 Jane Roe",
            "# Copyright (c) 2024 Jane Doe",
        );
        let findings =
            CopyrightHolderValidator.validate(&new, Some(&base), ValidationCtx::default());
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("Jane Roe"));
    }

    #[test]
    fn copyright_holder_notice_copyright_symbol_is_detected() {
        // spec-cleaner's `Copyright © 2008–2013` form, en-dash range.
        let (base, new) = pair(
            "# Copyright © 2008–2013 Foo Bar",
            "# Copyright (c) 2024 Jane Doe",
        );
        let findings =
            CopyrightHolderValidator.validate(&new, Some(&base), ValidationCtx::default());
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("Foo Bar"));
    }

    #[test]
    fn copyright_holder_en_dash_year_range_bump_is_quiet() {
        let (base, new) = pair(
            "# Copyright © 2008–2013 Foo Bar",
            "# Copyright © 2014–2019 Foo Bar",
        );
        assert!(
            CopyrightHolderValidator
                .validate(&new, Some(&base), ValidationCtx::default())
                .is_empty()
        );
    }

    #[test]
    fn copyright_holder_notice_colon_is_detected() {
        let (base, new) = pair("# Copyright: 2020 Foo Bar", "# Copyright (c) 2024 Jane Doe");
        let findings =
            CopyrightHolderValidator.validate(&new, Some(&base), ValidationCtx::default());
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("Foo Bar"));
    }

    #[test]
    fn copyright_holder_commented_out_notice_is_detected() {
        // spec-cleaner keeps `# # Copyright (c) 2023 Foo`.
        let (base, new) = pair(
            "# # Copyright (c) 2023 Foo Bar",
            "# Copyright (c) 2024 Jane Doe",
        );
        let findings =
            CopyrightHolderValidator.validate(&new, Some(&base), ValidationCtx::default());
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("Foo Bar"));
    }

    #[test]
    fn copyright_holder_copyrights_plural_is_not_a_notice() {
        let (base, new) = pair("# Copyrights 2020 Foo Bar", "# Copyright (c) 2024 Jane Doe");
        assert!(
            CopyrightHolderValidator
                .validate(&new, Some(&base), ValidationCtx::default())
                .is_empty()
        );
    }

    #[test]
    fn copyright_holder_continuation_drop_warns() {
        // A year-led continuation holder dropped with the main
        // line kept: spec-cleaner keeps it as its own copyright.
        let base = EffectivePackage::new(vec![spec_with(&[
            "# Copyright (c) 2022 Foo Bar",
            "# 2022 Jane Doe",
        ])]);
        let new = EffectivePackage::new(vec![spec_with(&["# Copyright (c) 2022 Foo Bar"])]);
        let findings =
            CopyrightHolderValidator.validate(&new, Some(&base), ValidationCtx::default());
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("Jane Doe"));
    }

    #[test]
    fn copyright_holder_continuation_kept_is_quiet() {
        let base = EffectivePackage::new(vec![spec_with(&[
            "# Copyright (c) 2022 Foo Bar",
            "# 2022 Jane Doe",
        ])]);
        let new = EffectivePackage::new(vec![spec_with(&[
            "# Copyright (c) 2022 Foo Bar",
            "# 2022 Jane Doe",
        ])]);
        assert!(
            CopyrightHolderValidator
                .validate(&new, Some(&base), ValidationCtx::default())
                .is_empty()
        );
    }

    #[test]
    fn copyright_holder_continuation_year_list_and_range() {
        // `2018, 2020` and `2022 - 2024` continuations, from
        // spec-cleaner's continuation fixture.
        let base = EffectivePackage::new(vec![spec_with(&[
            "# Copyright (c) 2022 Foo Bar",
            "# 2018, 2020 Jane Doe",
            "# 2022 - 2024 John Smith",
        ])]);
        let new = EffectivePackage::new(vec![spec_with(&["# Copyright (c) 2022 Foo Bar"])]);
        let findings =
            CopyrightHolderValidator.validate(&new, Some(&base), ValidationCtx::default());
        assert_eq!(findings.len(), 2);
        assert!(findings[0].message.contains("Jane Doe"));
        assert!(findings[1].message.contains("John Smith"));
    }

    #[test]
    fn copyright_holder_continuation_after_suse_line_counts() {
        // A SUSE line still counts as a copyright for continuation
        // purposes, like spec-cleaner's `_prev_was_copyright`.
        let base = EffectivePackage::new(vec![spec_with(&[
            "# Copyright (c) 2022 SUSE LLC",
            "# 2022 Jane Doe",
        ])]);
        let new = EffectivePackage::new(vec![spec_with(&["# Copyright (c) 2022 SUSE LLC"])]);
        let findings =
            CopyrightHolderValidator.validate(&new, Some(&base), ValidationCtx::default());
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("Jane Doe"));
    }

    #[test]
    fn copyright_holder_prose_continuation_is_not_a_holder() {
        // `was a good year` is prose: dropped, and it leaves the
        // block open so the following holder still counts.
        let base = EffectivePackage::new(vec![spec_with(&[
            "# Copyright (c) 2022 Foo Bar",
            "# 2022 was a good year for this package",
            "# 2022 Jane Doe",
        ])]);
        let new = EffectivePackage::new(vec![spec_with(&["# Copyright (c) 2022 Foo Bar"])]);
        let findings =
            CopyrightHolderValidator.validate(&new, Some(&base), ValidationCtx::default());
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("Jane Doe"));
    }

    #[test]
    fn copyright_holder_year_led_before_any_copyright_is_not_a_holder() {
        // A year-led line as the very first line is dropped, not
        // counted as the first line of a notice.
        let base = EffectivePackage::new(vec![spec_with(&["# 2022 Jane Doe"])]);
        let new = EffectivePackage::new(vec![spec_with(&["# Copyright (c) 2024 SUSE LLC"])]);
        assert!(
            CopyrightHolderValidator
                .validate(&new, Some(&base), ValidationCtx::default())
                .is_empty()
        );
    }

    #[test]
    fn copyright_holder_blank_line_ends_continuation_block() {
        // A blank line ends the copyright block: a year-led line
        // after it is no continuation.
        let base = EffectivePackage::new(vec![spec_with(&[
            "# Copyright (c) 2022 Foo Bar",
            "",
            "# 2022 Jane Doe",
        ])]);
        let new = EffectivePackage::new(vec![spec_with(&["# Copyright (c) 2022 Foo Bar"])]);
        assert!(
            CopyrightHolderValidator
                .validate(&new, Some(&base), ValidationCtx::default())
                .is_empty()
        );
    }

    #[test]
    fn copyright_holder_continuation_holder_shapes() {
        // Numeric-initial, camelCase, uncased-script and accented
        // holders all count, from spec-cleaner's fixture.
        let base = EffectivePackage::new(vec![spec_with(&[
            "# Copyright (c) 2022 Foo Bar",
            "# 2022 3M",
            "# 2022 openSUSE contributors",
            "# 2022 王小明",
            "# 2022 Čech",
        ])]);
        let new = EffectivePackage::new(vec![spec_with(&["# Copyright (c) 2022 Foo Bar"])]);
        let findings =
            CopyrightHolderValidator.validate(&new, Some(&base), ValidationCtx::default());
        assert_eq!(findings.len(), 4);
    }

    #[test]
    fn copyright_holder_suse_continuation_is_not_a_holder() {
        // A SUSE continuation is a SUSE line, not a holder.
        let base = EffectivePackage::new(vec![spec_with(&[
            "# Copyright (c) 2022 Foo Bar",
            "# 2022 SUSE LLC",
        ])]);
        let new = EffectivePackage::new(vec![spec_with(&["# Copyright (c) 2022 Foo Bar"])]);
        assert!(
            CopyrightHolderValidator
                .validate(&new, Some(&base), ValidationCtx::default())
                .is_empty()
        );
    }

    #[test]
    fn copyright_holder_suse_mention_with_other_holder_warns() {
        // spec-cleaner keeps a line naming SUSE alongside another
        // holder as a third-party copyright; dropping it warns.
        let (base, new) = pair(
            "# Copyright (c) 2022 Bernhard M. Wiedemann / SUSE LLC",
            "# Copyright (c) 2024 Jane Doe",
        );
        let findings =
            CopyrightHolderValidator.validate(&new, Some(&base), ValidationCtx::default());
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("Wiedemann"));
    }

    #[test]
    fn copyright_holder_suse_llc_with_other_holder_warns() {
        let (base, new) = pair(
            "# Copyright (c) 2020 SUSE LLC, IBM",
            "# Copyright (c) 2024 Jane Doe",
        );
        let findings =
            CopyrightHolderValidator.validate(&new, Some(&base), ValidationCtx::default());
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("IBM"));
    }

    #[test]
    fn copyright_holder_suse_software_solutions_warns() {
        let (base, new) = pair(
            "# Copyright (c) 2021 SUSE Software Solutions GmbH",
            "# Copyright (c) 2024 Jane Doe",
        );
        let findings =
            CopyrightHolderValidator.validate(&new, Some(&base), ValidationCtx::default());
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("Software Solutions"));
    }

    #[test]
    fn copyright_holder_legacy_suse_line_is_excluded() {
        // Legacy SUSE holder forms still count as SUSE.
        let (base, new) = pair(
            "# Copyright (c) 2013 SUSE LINUX Products GmbH, Nuernberg, Germany.",
            "# Copyright (c) 2024 Jane Doe",
        );
        assert!(
            CopyrightHolderValidator
                .validate(&new, Some(&base), ValidationCtx::default())
                .is_empty()
        );
    }

    #[test]
    fn copyright_holder_legacy_suse_range_is_excluded() {
        let (base, new) = pair(
            "# Copyright (c) 2019-2024 SUSE LINUX GmbH, Nuernberg, Germany.",
            "# Copyright (c) 2024 Jane Doe",
        );
        assert!(
            CopyrightHolderValidator
                .validate(&new, Some(&base), ValidationCtx::default())
                .is_empty()
        );
    }

    #[test]
    fn copyright_holder_novell_with_other_holder_warns() {
        // A line naming Novell alongside another holder is a
        // third-party copyright, like the SUSE rule.
        let (base, new) = pair(
            "# Copyright (c) 2010 Novell, Inc. and Jane Doe",
            "# Copyright (c) 2024 Jane Doe",
        );
        let findings =
            CopyrightHolderValidator.validate(&new, Some(&base), ValidationCtx::default());
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("Novell"));
    }

    #[test]
    fn copyright_holder_outside_header_is_not_a_holder() {
        // A `# Copyright` line past the header (in `%description`)
        // is not a holder: spec-cleaner only reads the header.
        let mut base_spec = spec_with(&["# Copyright (c) 2024 Jane Doe"]).1;
        base_spec.push_str("%description\n# Copyright (c) 2024 John Smith\n");
        let base = EffectivePackage::new(vec![("foo.spec".to_string(), base_spec)]);
        let new = EffectivePackage::new(vec![spec_with(&["# Copyright (c) 2024 Jane Doe"])]);
        assert!(
            CopyrightHolderValidator
                .validate(&new, Some(&base), ValidationCtx::default())
                .is_empty()
        );
    }

    fn versioned_spec(name: &str, version: &str) -> (String, String) {
        (
            name.to_string(),
            format!("Name: foo\nVersion: {version}\nRelease: 1\n"),
        )
    }

    /// A spec file with the given file name, `Name:` tag, and version.
    fn named_spec(file: &str, name: &str, version: &str) -> (String, String) {
        (
            file.to_string(),
            format!("Name: {name}\nVersion: {version}\nRelease: 1\n"),
        )
    }

    fn release_ctx() -> ValidationCtx<'static> {
        ValidationCtx {
            target_kind: Some(TargetKind::Release),
            ..ValidationCtx::default()
        }
    }

    fn tumbleweed_ctx() -> ValidationCtx<'static> {
        ValidationCtx {
            target_kind: Some(TargetKind::Tumbleweed),
            ..ValidationCtx::default()
        }
    }

    #[test]
    fn target_kind_for_classifies_factory_and_releases() {
        assert_eq!(target_kind_for("openSUSE:Factory"), TargetKind::Tumbleweed);
        assert_eq!(
            target_kind_for("openSUSE:Factory:Staging:A"),
            TargetKind::Tumbleweed
        );
        assert_eq!(
            target_kind_for("devel:languages:python"),
            TargetKind::Release
        );
        assert_eq!(target_kind_for("openSUSE:Leap:15.6"), TargetKind::Release);
        assert_eq!(target_kind_for("home:alice"), TargetKind::Release);
    }

    #[test]
    fn version_downgrade_refuses_a_downgrade_on_a_release_target() {
        let new = EffectivePackage::new(vec![versioned_spec("foo.spec", "1.0")]);
        let base = EffectivePackage::new(vec![versioned_spec("foo.spec", "2.0")]);
        let findings = VersionDowngradeValidator.validate(&new, Some(&base), release_ctx());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule, "version-downgrade");
        assert_eq!(findings[0].severity, Severity::Error);
        assert!(
            findings[0]
                .message
                .contains("filed EVR 1.0-1 is older than 2.0-1 in the target"),
            "finding names both versions: {}",
            findings[0].message
        );
    }

    #[test]
    fn version_downgrade_judges_the_whole_evr() {
        let spec = |epoch: Option<&str>, version: &str, release: Option<&str>| {
            let mut text = "Name: foo\n".to_string();
            if let Some(epoch) = epoch {
                text.push_str(&format!("Epoch: {epoch}\n"));
            }
            text.push_str(&format!("Version: {version}\n"));
            if let Some(release) = release {
                text.push_str(&format!("Release: {release}\n"));
            }
            EffectivePackage::new(vec![("foo.spec".to_string(), text)])
        };
        let findings = |new: &EffectivePackage, base: &EffectivePackage| {
            VersionDowngradeValidator.validate(new, Some(base), release_ctx())
        };
        // An epoch drop is a downgrade even when the version
        // rises; an epoch bump covers a version drop.
        let found = findings(
            &spec(None, "3.0", Some("1")),
            &spec(Some("1"), "2.0", Some("1")),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0]
                .message
                .contains("filed EVR 3.0-1 is older than 1:2.0-1"),
            "{}",
            found[0].message
        );
        assert!(
            findings(
                &spec(Some("1"), "1.0", Some("1")),
                &spec(None, "2.0", Some("1")),
            )
            .is_empty()
        );
        // A concrete release drop on an epoch+version tie is a
        // downgrade; a release bump is not.
        assert_eq!(
            findings(&spec(None, "2.0", Some("1")), &spec(None, "2.0", Some("2")),).len(),
            1
        );
        assert!(findings(&spec(None, "2.0", Some("2")), &spec(None, "2.0", Some("1")),).is_empty());
        // Identical macro release spellings tie, and a differing
        // macro bump claims no ordering rather than refusing.
        assert!(
            findings(
                &spec(None, "2.0", Some("0%{?dist}")),
                &spec(None, "2.0", Some("0%{?dist}")),
            )
            .is_empty()
        );
        assert!(
            findings(
                &spec(None, "2.0", Some("1%{?dist}")),
                &spec(None, "2.0", Some("0%{?dist}")),
            )
            .is_empty()
        );
        // The build-counter placeholder ties against a concrete
        // release in either direction.
        assert!(
            findings(
                &spec(None, "2.0", Some("<CI_CNT>.<B_CNT>")),
                &spec(None, "2.0", Some("1")),
            )
            .is_empty()
        );
        assert!(
            findings(
                &spec(None, "2.0", Some("1")),
                &spec(None, "2.0", Some("<CI_CNT>.<B_CNT>")),
            )
            .is_empty()
        );
        // A malformed epoch refuses on either side: empty, a
        // macro, non-numeric, overflowing.
        for epoch in ["", "%{epoch}", "one", "18446744073709551616"] {
            let found = findings(
                &spec(Some(epoch), "2.0", Some("1")),
                &spec(None, "2.0", Some("1")),
            );
            assert_eq!(found.len(), 1, "epoch {epoch:?}: {found:?}");
            assert!(
                found[0].message.contains("filed Epoch"),
                "{}",
                found[0].message
            );
            let found = findings(
                &spec(None, "2.0", Some("1")),
                &spec(Some(epoch), "2.0", Some("1")),
            );
            assert_eq!(found.len(), 1, "epoch {epoch:?}: {found:?}");
            assert!(
                found[0].message.contains("target Epoch"),
                "{}",
                found[0].message
            );
        }
        // A present-but-empty Release refuses on a tie.
        let found = findings(&spec(None, "2.0", Some("")), &spec(None, "2.0", Some("1")));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].message.contains("cannot read the Release"),
            "{}",
            found[0].message
        );
        // An absent Release refuses on a tie like an empty one,
        // either side, both sides included: no release named is
        // as unreadable as an empty one against a concrete 5.
        for (new, base, side) in [
            (spec(None, "2.0", None), spec(None, "2.0", Some("5")), "new"),
            (
                spec(None, "2.0", Some("1")),
                spec(None, "2.0", None),
                "base",
            ),
            (spec(None, "2.0", None), spec(None, "2.0", None), "new"),
        ] {
            let found = findings(&new, &base);
            assert_eq!(found.len(), 1, "{found:?}");
            assert!(
                found[0]
                    .message
                    .contains(&format!("cannot read the Release of the {side} spec")),
                "{}",
                found[0].message
            );
        }
        // Whitespace before the colon is the same tag: a target
        // `Epoch : 2` is an epoch the filed spec drops, and a
        // target `Release : 5` is a release drop on a tie.
        let raw =
            |text: &str| EffectivePackage::new(vec![("foo.spec".to_string(), text.to_string())]);
        let found = findings(
            &spec(None, "2.0", Some("1")),
            &raw("Name: foo\nEpoch : 2\nVersion: 2.0\nRelease: 1\n"),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        let found = findings(
            &spec(None, "2.0", Some("1")),
            &raw("Name: foo\nVersion: 2.0\nRelease : 5\n"),
        );
        assert_eq!(found.len(), 1, "{found:?}");
    }

    #[test]
    fn version_downgrade_diagnostic_strips_spec_tokens() {
        // A bidi control in a Release token reaches the EVR
        // spelling; the finding carries it stripped, never raw.
        let raw =
            |text: &str| EffectivePackage::new(vec![("foo.spec".to_string(), text.to_string())]);
        let new = raw("Name: foo\nVersion: 1.0\nRelease: 1\u{202e}evil\n");
        let base = raw("Name: foo\nVersion: 2.0\nRelease: 1\n");
        let found = VersionDowngradeValidator.validate(&new, Some(&base), release_ctx());
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            !found[0].message.contains('\u{202e}'),
            "finding carries a raw bidi control: {}",
            found[0].message
        );
    }

    #[test]
    fn version_downgrade_allows_a_downgrade_on_tumbleweed() {
        let new = EffectivePackage::new(vec![versioned_spec("foo.spec", "1.0")]);
        let base = EffectivePackage::new(vec![versioned_spec("foo.spec", "2.0")]);
        assert!(
            VersionDowngradeValidator
                .validate(&new, Some(&base), tumbleweed_ctx())
                .is_empty()
        );
        // The rule never runs on Tumbleweed, so the skip names
        // that — never a no-base skip for a comparison that would
        // not run with a base either.
        assert_eq!(
            VersionDowngradeValidator.skipped(&new, Some(&base), tumbleweed_ctx()),
            vec![
                "skipped: version-downgrade: Tumbleweed targets allow downgrades — the rule never runs there"
                    .to_string()
            ]
        );
    }

    #[test]
    fn version_downgrade_allows_an_equal_and_newer_version() {
        let base = EffectivePackage::new(vec![versioned_spec("foo.spec", "2.0")]);
        for version in ["2.0", "2.1"] {
            let new = EffectivePackage::new(vec![versioned_spec("foo.spec", version)]);
            assert!(
                VersionDowngradeValidator
                    .validate(&new, Some(&base), release_ctx())
                    .is_empty(),
                "version {version} files over 2.0"
            );
        }
    }

    #[test]
    fn version_downgrade_refuses_a_macro_version() {
        let base = EffectivePackage::new(vec![versioned_spec("foo.spec", "2.0")]);
        let new = EffectivePackage::new(vec![versioned_spec("foo.spec", "%{version}")]);
        let findings = VersionDowngradeValidator.validate(&new, Some(&base), release_ctx());
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].message.contains("contains a macro"),
            "{}",
            findings[0].message
        );
        let new = EffectivePackage::new(vec![versioned_spec("foo.spec", "1.0")]);
        let base = EffectivePackage::new(vec![versioned_spec("foo.spec", "%{version}")]);
        let findings = VersionDowngradeValidator.validate(&new, Some(&base), release_ctx());
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].message.contains("target Version"),
            "{}",
            findings[0].message
        );
    }

    #[test]
    fn version_downgrade_refuses_a_spec_without_a_version() {
        let base = EffectivePackage::new(vec![versioned_spec("foo.spec", "2.0")]);
        let new = EffectivePackage::new(vec![(
            "foo.spec".to_string(),
            "Name: foo\nRelease: 1\n".to_string(),
        )]);
        let findings = VersionDowngradeValidator.validate(&new, Some(&base), release_ctx());
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0]
                .message
                .contains("cannot read the Version of the new spec"),
            "{}",
            findings[0].message
        );
        let new = EffectivePackage::new(vec![versioned_spec("foo.spec", "1.0")]);
        let base = EffectivePackage::new(vec![(
            "foo.spec".to_string(),
            "Name: foo\nRelease: 1\n".to_string(),
        )]);
        let findings = VersionDowngradeValidator.validate(&new, Some(&base), release_ctx());
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0]
                .message
                .contains("cannot read the Version of the base spec"),
            "{}",
            findings[0].message
        );
    }

    #[test]
    fn version_downgrade_skips_without_a_base_or_a_target() {
        let new = EffectivePackage::new(vec![versioned_spec("foo.spec", "1.0")]);
        assert!(
            VersionDowngradeValidator
                .validate(&new, None, release_ctx())
                .is_empty()
        );
        assert_eq!(
            VersionDowngradeValidator.skipped(&new, None, release_ctx()),
            vec!["skipped: version-downgrade: no base to compare against".to_string()]
        );
        // On Tumbleweed the rule never runs — not even the
        // comparison a base would enable — so the skip says that,
        // never a no-base line for a run that would not happen.
        assert!(
            VersionDowngradeValidator
                .validate(&new, None, tumbleweed_ctx())
                .is_empty()
        );
        assert_eq!(
            VersionDowngradeValidator.skipped(&new, None, tumbleweed_ctx()),
            vec!["skipped: version-downgrade: Tumbleweed targets allow downgrades — the rule never runs there"
                .to_string()]
        );
        let base = EffectivePackage::new(vec![versioned_spec("foo.spec", "2.0")]);
        assert!(
            VersionDowngradeValidator
                .validate(&new, Some(&base), ValidationCtx::default())
                .is_empty()
        );
        assert_eq!(
            VersionDowngradeValidator.skipped(&new, Some(&base), ValidationCtx::default()),
            vec!["skipped: version-downgrade: no submission target known — the downgrade rule runs at filing"
                .to_string()]
        );
    }

    #[test]
    fn version_downgrade_compares_each_shared_spec() {
        let new = EffectivePackage::new(vec![
            versioned_spec("foo.spec", "1.0"),
            versioned_spec("bar.spec", "3.0"),
        ]);
        let base = EffectivePackage::new(vec![
            versioned_spec("foo.spec", "2.0"),
            versioned_spec("bar.spec", "3.0"),
        ]);
        let findings = VersionDowngradeValidator.validate(&new, Some(&base), release_ctx());
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].message.starts_with("foo.spec:"),
            "{}",
            findings[0].message
        );
    }

    #[test]
    fn effective_package_discovers_specs_case_insensitively() {
        let view = EffectivePackage::new(vec![(
            "FOO.SPEC".to_string(),
            "Name: foo\nVersion: 1.0\n".to_string(),
        )]);
        assert!(view.has_spec());
        assert_eq!(view.specs().len(), 1);
        assert_eq!(view.specs()[0].file, "FOO.SPEC");
        assert_eq!(view.specs()[0].name.as_deref(), Some("foo"));
        let empty = EffectivePackage::new(vec![("foo.changes".to_string(), String::new())]);
        assert!(!empty.has_spec());
        assert!(empty.specs().is_empty());
    }

    #[test]
    fn effective_package_names_the_service_gate() {
        let with_service = EffectivePackage::new(vec![
            ("_service".to_string(), String::new()),
            ("foo-1.0.obscpio".to_string(), String::new()),
        ]);
        assert!(with_service.has_service_file());
        let without = EffectivePackage::new(vec![("foo-1.0.obscpio".to_string(), String::new())]);
        assert!(!without.has_service_file());
    }

    #[test]
    fn version_downgrade_compares_a_renamed_spec_by_name() {
        // The spec file was renamed, but the `Name:` tag still
        // matches the base spec: the downgrade is caught, not
        // hidden behind the rename.
        let new = EffectivePackage::new(vec![named_spec("bar.spec", "foo", "1.0")]);
        let base = EffectivePackage::new(vec![named_spec("foo.spec", "foo", "2.0")]);
        let findings = VersionDowngradeValidator.validate(&new, Some(&base), release_ctx());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule, "version-downgrade");
        assert!(
            findings[0].message.starts_with("bar.spec:"),
            "{}",
            findings[0].message
        );
        assert!(
            VersionDowngradeValidator
                .skipped(&new, Some(&base), release_ctx())
                .is_empty()
        );
    }

    #[test]
    fn version_downgrade_pairs_specs_by_file_name_case_insensitively() {
        // `FOO.SPEC` and `foo.spec` are the same spec file: the
        // downgrade is caught, not hidden behind the case.
        let new = EffectivePackage::new(vec![versioned_spec("FOO.SPEC", "1.0")]);
        let base = EffectivePackage::new(vec![versioned_spec("foo.spec", "2.0")]);
        let findings = VersionDowngradeValidator.validate(&new, Some(&base), release_ctx());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule, "version-downgrade");
        assert!(
            VersionDowngradeValidator
                .skipped(&new, Some(&base), release_ctx())
                .is_empty()
        );
    }

    #[test]
    fn version_downgrade_reports_disjoint_spec_sets_loudly() {
        // No shared file name and no shared `Name:` tag: nothing
        // was compared, and the filing says so instead of passing
        // silently.
        let new = EffectivePackage::new(vec![named_spec("bar.spec", "bar", "1.0")]);
        let base = EffectivePackage::new(vec![named_spec("foo.spec", "foo", "2.0")]);
        assert!(
            VersionDowngradeValidator
                .validate(&new, Some(&base), release_ctx())
                .is_empty()
        );
        assert_eq!(
            VersionDowngradeValidator.skipped(&new, Some(&base), release_ctx()),
            vec!["skipped: version-downgrade: no shared spec between the new and base sets — the specs were renamed, so no version comparison ran"
                .to_string()]
        );
    }

    #[test]
    fn version_downgrade_reports_a_base_without_specs_loudly() {
        let new = EffectivePackage::new(vec![named_spec("foo.spec", "foo", "1.0")]);
        let base = EffectivePackage::new(vec![("foo.changes".to_string(), String::new())]);
        assert!(
            VersionDowngradeValidator
                .validate(&new, Some(&base), release_ctx())
                .is_empty()
        );
        assert_eq!(
            VersionDowngradeValidator.skipped(&new, Some(&base), release_ctx()),
            vec!["skipped: version-downgrade: the base set carries no .spec file, so no version comparison ran"
                .to_string()]
        );
    }

    #[test]
    fn validator_report_carries_findings_and_skips_together() {
        let report = ValidatorReport::new(
            vec![Finding::warning(
                "copyright-holder-removed",
                "dropped".to_string(),
            )],
            vec!["skipped: version-downgrade: no base to compare against".to_string()],
        );
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.skipped.len(), 1);
        assert!(ValidatorReport::empty().findings.is_empty());
        assert!(ValidatorReport::empty().skipped.is_empty());
    }

    #[test]
    fn version_downgrade_refuses_a_tilde_pre_release() {
        let new = EffectivePackage::new(vec![versioned_spec("foo.spec", "1.0~rc1")]);
        let base = EffectivePackage::new(vec![versioned_spec("foo.spec", "1.0")]);
        let findings = VersionDowngradeValidator.validate(&new, Some(&base), release_ctx());
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn registry_runs_the_downgrade_rule_with_a_release_target() {
        let new = EffectivePackage::new(vec![versioned_spec("foo.spec", "1.0")]);
        let base = EffectivePackage::new(vec![versioned_spec("foo.spec", "2.0")]);
        let registry = ValidatorRegistry::new();
        let findings = registry.run(&new, Some(&base), release_ctx());
        assert!(
            findings
                .iter()
                .any(|finding| finding.rule == "version-downgrade"),
            "registry runs the downgrade rule: {:?}",
            findings
                .iter()
                .map(|finding| finding.rule)
                .collect::<Vec<_>>()
        );
        assert!(
            !registry
                .run(&new, Some(&base), tumbleweed_ctx())
                .iter()
                .any(|finding| finding.rule == "version-downgrade"),
            "Tumbleweed allows the downgrade"
        );
        assert!(
            registry
                .skipped(&new, Some(&base), ValidationCtx::default())
                .iter()
                .any(|line| line.starts_with("skipped: version-downgrade:")),
            "no target named: the rule is reported skipped"
        );
    }

    #[test]
    fn registry_reports_a_release_downgrade_once_through_the_version_validator() {
        // The clean changelog pair, with the base spec bumped to
        // 2.0: a downgrade, and the only defect in the pair. On a
        // release target the version validator refuses it, and the
        // changelog OLDER finding defers to it — one refusal, not
        // two. With no target kind named the changelog still
        // reports OLDER, and the version validator stays quiet.
        let (new, _base) = changelog_pair();
        let base = EffectivePackage::new(vec![
            (
                "foo.spec".to_string(),
                CHANGELOG_SPEC.replace("Version: 1.0", "Version: 2.0"),
            ),
            ("foo.changes".to_string(), CHANGES_BASE.to_string()),
            ("foo-1.0.tar.gz".to_string(), "binary".to_string()),
        ]);
        let registry = ValidatorRegistry::new();
        let findings = registry.run(&new, Some(&base), release_ctx());
        assert_eq!(
            findings.len(),
            1,
            "one refusal for one downgrade: {:?}",
            findings
                .iter()
                .map(|finding| finding.rule)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.rule == "version-downgrade")
                .count(),
            1,
            "one version-downgrade refusal: {:?}",
            findings
                .iter()
                .map(|finding| finding.rule)
                .collect::<Vec<_>>()
        );
        assert!(
            !findings
                .iter()
                .any(|finding| finding.rule == "upstream-releases"),
            "the changelog OLDER finding must defer: {:?}",
            findings
                .iter()
                .map(|finding| finding.rule)
                .collect::<Vec<_>>()
        );
        assert!(
            registry
                .skipped(&new, Some(&base), release_ctx())
                .iter()
                .any(
                    |line| line.contains("upstream-releases") && line.contains("version validator")
                ),
            "the deferral is reported skipped"
        );
        let findings = registry.run(&new, Some(&base), ValidationCtx::default());
        assert_eq!(
            findings.len(),
            1,
            "no target named: the changelog is the only voice: {:?}",
            findings
                .iter()
                .map(|finding| finding.rule)
                .collect::<Vec<_>>()
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.rule == "upstream-releases"),
            "no target named: the changelog still reports OLDER: {:?}",
            findings
                .iter()
                .map(|finding| finding.rule)
                .collect::<Vec<_>>()
        );
        assert!(
            !findings
                .iter()
                .any(|finding| finding.rule == "version-downgrade"),
            "no target named: the version validator stays quiet"
        );
    }
}
