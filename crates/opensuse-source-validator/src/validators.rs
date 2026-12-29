//! Source-vs-base validators: checks that compare a new file set
//! against a base file set, one finding per problem, each with a
//! severity. The precommit gate and the SR filing check both run
//! the registry, so a check written once is enforced at
//! submission time.
//!
//! A new validator is one implementation of [`SourceValidator`]
//! plus one registration line in [`ValidatorRegistry::new`]: no
//! new plumbing, no new call sites. In registration order: the
//! copyright-holder warning, the changelog validation over the new
//! and base `.changes` files, the source-files cross-check (the
//! `check source-files` both-directions check, plus the invalid
//! filename rule), the byte-content check (empty/non-validating
//! patch, encrypted zip, signature verification over the bytes
//! the view carries), the baselibs check (a `baselibs.conf`
//! package reference the spec does not build refuses), the
//! stale-changes check (a `.changes` file naming no built
//! (sub)package refuses), the rust-service check (a rust
//! build requirement with no
//! `_service`, or a `cargo_vendor` service whose `update`
//! param is set to something other than `true`, warns), the
//! service-mode check (a `_service` mode outside the run
//! context's allowlist — an absent mode runs server-side —
//! and a stray generated `_service:*` file refuse, judged
//! by the listing kind the context names), the
//! patches-applied check (every defined patch
//! applied, every applied patch defined), the spec-shape check
//! (`Name:`/`Version:` shape and the deprecated `rust-packaging`
//! build requirement), the forbidden `%files` paths check
//! (`/usr/man`, `/usr/info`, and `/usr/bin/X11` entries), the
//! name-target check (the stem spec and the stem
//! spec's `Name:` against the filing package the run context
//! names; none named reports skipped, never a pass), the
//! version-downgrade guard (a filed EVR older than the
//! target's refuses on every target kind, Factory included),
//! and the source-URL check. The
//! source-URL check downloads every URL `Source:` in the new file
//! set and compares it with the committed file, and warns on
//! `http:` URLs from the pure scan whether or not a download runs.
//! It is the one validator that fetches: its downloader and
//! committed side arrive through the run context, never through
//! the view.

//!
//! # Example
//!
//! Run the built-in registry over an in-memory file set. Content
//! rides only for `.spec` and `.changes` files; other files are
//! present by name. Findings carry a severity and a rule; rules
//! that could not run report through `skipped`, never as a pass:
//!
//! ```
//! use opensuse_source_validator::validators::{
//!     EffectivePackage, Severity, ValidationCtx, ValidatorRegistry,
//! };
//!
//! let package = EffectivePackage::new(vec![
//!     (
//!         "foo.spec".to_string(),
//!         "Name: foo\nVersion: 1.0\nSource0: foo-1.0.tar.gz\n\n%changelog\n"
//!             .to_string(),
//!     ),
//!     (
//!         "foo.changes".to_string(),
//!         format!(
//!             "{}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n",
//!             "-".repeat(67)
//!         ),
//!     ),
//! ]);
//! let registry = ValidatorRegistry::new();
//! let findings = registry.run(&package, None, ValidationCtx::default());
//! for finding in &findings {
//!     println!("{}", finding.render());
//! }
//! let skipped = registry.skipped(&package, None, ValidationCtx::default());
//! for line in &skipped {
//!     println!("{line}");
//! }
//! // foo-1.0.tar.gz is not in the file set: the sole finding.
//! assert_eq!(findings.len(), 1);
//! assert_eq!(findings[0].severity, Severity::Error);
//! assert_eq!(findings[0].rule, "source-entry-unresolved");
//! assert!(findings[0].render().contains("source-entry-unresolved"));
//! // No base to compare against, so that rule reports skipped.
//! assert!(skipped.iter().any(|line| line.contains("version-downgrade")));
//! ```

use crate::changelog::files::needs_no_source_line;
use crate::changelog::spec::{
    SourceFileIndex, TARBALL_SUFFIXES, expand_source_value, has_unresolved_macro,
    obscpio_probe_matcher, parse_spec, source_value_matcher,
};
use crate::changelog::validate::{
    ExpectedRefs, PackageSnapshot, PreparedValidation, Rule, ValidateOptions, ValidationReport,
    system_now, validate_prepared,
};
use crate::document::{LineKind, parse_document};
use crate::error::{Error, ErrorKind};
use crate::spec::{
    MacroClosers, ParserDirectiveKind, ScanStep, ScannerState, SectionKind, ShellKind, TagNumber,
    colon_value, extract_spec_version, is_conditional_directive, is_parser_directive,
    is_separator_whitespace, macro_definition_argument_may_set_name, macro_definition_may_set_name,
    numbered_tag_definition, parse_macro_definition, parse_macro_definition_argument,
    parse_macro_undefinition, source_value_matches,
};
use crate::support::{MAX_MD5_FILE_BYTES, md5_of_file_capped};
use crate::text::has_suffix_ci;
use crate::version::{Evr, compare_versions, is_evr_part};
use serde::Serialize;
use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::path::Path;
use std::sync::{Arc, OnceLock};

/// One URL source download.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceUrlOutcome {
    /// The download completed: the bytes' md5 hex digest and byte
    /// count.
    Downloaded { md5: String, size: u64 },
    /// The download failed: DNS, connect, HTTP error, or timeout.
    Unreachable,
    /// The download passed the size cap.
    TooLarge,
}

/// Downloads URL sources for comparison with committed files.
pub trait UrlDownloader {
    /// Download each URL, in order, into the scratch `workdir`
    /// (a caller-owned temp dir the container mounts, never the
    /// package directory): one outcome per URL, in the same order.
    fn download_urls(
        &self,
        workdir: &Path,
        urls: &[String],
    ) -> Result<Vec<ServiceUrlOutcome>, crate::error::Error>;
}

/// The severity of one validator finding: a warning is reported
/// and the run proceeds; an error refuses the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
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
/// release. The kind no longer gates the version-downgrade
/// guard — a filed EVR older than the target's refuses on every
/// kind, Factory included — but call sites still name it: it is
/// part of the run context a consumer reads, and removing it
/// would break every constructor for no judgement gain.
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
    fn md5(&self, name: &str) -> Result<Option<String>, Error>;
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
/// The downgrade handling composes with the base's presence:
/// with a base to compare against, the upstream-releases OLDER
/// finding always defers to the version validator, which judges
/// the full EVR on every target kind — an epoch bump covering a
/// version drop passes there, and a downgrade refuses once, not
/// twice. A caller-allowed downgrade (a recorded intentional
/// downgrade) skips the OLDER finding the same way. Shared
/// references only,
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
            .field("now", &self.options.now)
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
/// names none. No rule gates on the kind any more — the
/// version-downgrade guard judges the full EVR against the base
/// on every kind, named or not — but the field stays part of the
/// context call sites construct.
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
    /// The filing package the submission files as — the
    /// source/devel package identity, not the submission
    /// target package: a renamed devel package
    /// (`python-foo` submitted to `Factory/foo`) judges its
    /// stem spec and `Name:` against `python-foo`.
    /// `None` when the call site names no filing identity;
    /// a spec-carrying view with none named reports the
    /// name-target rule skipped, never a silent pass.
    pub target_package: Option<&'a str>,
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
    /// The `_service` policy the service-mode validator judges
    /// with: the listing kind and the mode allowlist. `None`
    /// when the call site names no listing policy — the
    /// validator then reports itself skipped over a view
    /// carrying `_service` or generated `_service:*` entries,
    /// never a silent pass.
    pub service_policy: Option<ServicePolicy<'a>>,
}

impl fmt::Debug for ValidationCtx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidationCtx")
            .field("target_kind", &self.target_kind)
            .field("target_package", &self.target_package)
            .field("downloader", &self.downloader.is_some())
            .field("committed", &self.committed.is_some())
            .field("changelog", &self.changelog)
            .field("changelog_entries", &self.changelog_entries)
            .field("service_policy", &self.service_policy)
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
    /// site knows it, and the fetch and changelog inputs beside
    /// it. A validator reads only the inputs it judges through.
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
                &ByteContentValidator,
                &BaselibsValidator,
                &StaleChangesValidator,
                &RustServiceValidator,
                &ServiceModeValidator,
                &PatchesAppliedValidator,
                &SpecShapeValidator,
                &ForbiddenFilesPathsValidator,
                &NameTargetValidator,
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
/// only with empty content. Raw bytes for the byte-judged
/// files ride beside the pairs when the caller supplies them
/// ([`EffectivePackage::with_file_bytes`]).
#[derive(Clone, Default)]
pub struct EffectivePackage {
    files: Vec<(String, String)>,
    bytes: Vec<(String, Vec<u8>)>,
    /// The byte-content outcomes judged over this view,
    /// computed once and shared by `validate` and `skipped`:
    /// signature verification is the expensive part of a
    /// registry run and must not run twice for one view. The
    /// cache is not part of the view's identity — equality and
    /// debug read the files and bytes only — and
    /// [`EffectivePackage::with_file_bytes`] resets it.
    byte_outcomes: OnceLock<Arc<Vec<(String, ByteOutcome)>>>,
}

impl fmt::Debug for EffectivePackage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EffectivePackage")
            .field("files", &self.files)
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

impl PartialEq for EffectivePackage {
    fn eq(&self, other: &Self) -> bool {
        self.files == other.files && self.bytes == other.bytes
    }
}

impl Eq for EffectivePackage {}

impl EffectivePackage {
    /// The view over the given files, sorted by name so a run is
    /// deterministic regardless of the listing order.
    pub fn new(mut files: Vec<(String, String)>) -> Self {
        files.sort_by(|a, b| a.0.cmp(&b.0));
        EffectivePackage {
            files,
            bytes: Vec::new(),
            byte_outcomes: OnceLock::new(),
        }
    }

    /// Carry raw file bytes beside the name-and-content view:
    /// the byte-judging rules (patch, zip, signature
    /// verification, `baselibs.conf` references, the
    /// stale-changes `_service` read, the rust `_service`
    /// check) read these, and a byte-judged file without bytes
    /// here reports itself skipped instead of passing silently.
    /// Sorted by name like the files; a repeated name keeps its
    /// last bytes. Additive: a view built without bytes judges
    /// exactly as before, with the byte rules reported skipped.
    pub fn with_file_bytes(mut self, bytes: impl IntoIterator<Item = (String, Vec<u8>)>) -> Self {
        // New bytes are a new view: outcomes judged over the
        // old bytes must not survive into it.
        self.byte_outcomes = OnceLock::new();
        self.bytes = bytes.into_iter().collect();
        self.bytes.sort_by(|a, b| a.0.cmp(&b.0));
        self.bytes.dedup_by(|later, earlier| {
            if later.0 == earlier.0 {
                earlier.1 = std::mem::take(&mut later.1);
                true
            } else {
                false
            }
        });
        self
    }

    /// The raw bytes carried for `name`, or `None` when the
    /// view carries none — the distinction between an empty
    /// file and an unread one the byte rules judge on.
    pub fn file_bytes(&self, name: &str) -> Option<&[u8]> {
        self.bytes
            .binary_search_by(|(carried, _)| carried.as_str().cmp(name))
            .ok()
            .map(|at| self.bytes[at].1.as_slice())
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

    fn skipped(
        &self,
        _new_files: &EffectivePackage,
        base_files: Option<&EffectivePackage>,
        _ctx: ValidationCtx<'_>,
    ) -> Vec<String> {
        match base_files {
            None => vec![
                "skipped: copyright-holder: no base given — nothing to compare against".to_string(),
            ],
            // A spec-less base carries no holders by
            // construction, so no comparison ran; a base spec
            // with no holders did compare and stays quiet.
            Some(base) if !base.has_spec() => vec![
                "skipped: copyright-holder: the base set carries no .spec file, so no holder comparison ran"
                    .to_string(),
            ],
            Some(_) => Vec::new(),
        }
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
/// that runs no source-files validator.
/// `changes-file-belongs-to-package` is excluded the same way:
/// the stale-changes validator owns the stray-`.changes`
/// judgement in the registry, with the upstream
/// `product_converter` skip and matching-changes prerequisite
/// the changelog rule does not carry, so a stray file is
/// judged once, by that owner, and never refused here where
/// the owner skips it. Every finding is an error: a changelog
/// finding refuses the gate and the filing alike.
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
            .filter(|finding| {
                finding.rule != Rule::FilesReferencedInSpec
                    && finding.rule != Rule::ChangesFileBelongsToPackage
            })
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
    /// `files-referenced-in-spec` and
    /// `changes-file-belongs-to-package`: a caller running this
    /// validator alone (no source-files or stale-changes
    /// validator beside it) still gets the file-reference and
    /// stray-`.changes` verdicts. One caveat to the completeness:
    /// with a base to compare against, the downgrade verdict
    /// defers to the version validator (see [`ChangelogInputs`]),
    /// so a caller running this report alone reads the downgrade
    /// as a recorded skip, not a finding — the skipped rules are
    /// part of the verdict, and a caller that reads only
    /// `findings` must judge the downgrade through
    /// [`judge_evr_downgrade`] or the registry beside it.
    pub fn report(
        &self,
        new_files: &EffectivePackage,
        base_files: Option<&EffectivePackage>,
        ctx: ValidationCtx<'_>,
    ) -> ValidationReport {
        Self::run_changelog(new_files, base_files, ctx)
    }

    /// The scoped changelog report for the file sets: the whole
    /// changelog validation, scoped to the submission. With a
    /// base to compare against, the upstream-releases OLDER
    /// finding defers to the version validator on every target
    /// kind — the one place a downgrade refuses, judging the
    /// full EVR, so an epoch bump covering a version drop is
    /// not refused here either. A call site's own downgrade
    /// handling in its changelog inputs stands beside that: a
    /// caller-allowed downgrade skips the OLDER finding, so a
    /// caller that already judged the downgrade is never
    /// refused it a second time here. `validate` reads its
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
        // With a base, the OLDER finding defers to the version
        // validator on every target kind: it is the one place a
        // downgrade refuses, judging the full EVR, so the
        // changelog records a skip with a reason instead of a
        // second, version-only refusal of the same downgrade —
        // and an epoch bump covering a version drop, newer by
        // EVR, is not refused here. Only a caller's own recorded
        // allowance allows a downgrade past the changelog.
        let downgrade_deferred = base_files.is_some();
        let default_expected = ExpectedRefs::default();
        let (options, expected) = match ctx.changelog {
            Some(inputs) => {
                #[allow(deprecated)]
                let options = ValidateOptions {
                    entries: ctx.changelog_entries.unwrap_or(inputs.options.entries),
                    news_section: inputs.options.news_section,
                    releases: inputs.options.releases.clone(),
                    expected_author: inputs.options.expected_author,
                    // A caller-supplied clock stands (deterministic
                    // runs); without one the registry is production
                    // wiring and passes the system time, so the
                    // future-date rule never skips in the gate or
                    // at filing.
                    now: inputs.options.now.or_else(|| Some(system_now())),
                    downgrade_allowed: inputs.options.downgrade_allowed,
                    downgrade_deferred: inputs.options.downgrade_deferred || downgrade_deferred,
                    tarball_present: inputs.options.tarball_present,
                    news_lookup_failed: inputs.options.news_lookup_failed,
                };
                (options, inputs.expected)
            }
            None => (
                ValidateOptions {
                    entries: ctx.changelog_entries.unwrap_or(1),
                    now: Some(system_now()),
                    downgrade_allowed: false,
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
#[doc(hidden)]
pub struct SourceEntry {
    #[doc(hidden)]
    pub spec: String,
    #[doc(hidden)]
    pub kind: &'static str,
    #[doc(hidden)]
    pub value: String,
    #[doc(hidden)]
    pub name: Option<String>,
    #[doc(hidden)]
    pub version: Option<String>,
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
    let stripped = crate::support::strip_terminal_controls(value);
    stripped.chars().take(64).collect()
}

/// The first whitespace-delimited token of a spec line.
fn first_token(line: &str) -> &str {
    line.split_whitespace().next().unwrap_or_default()
}

/// Whether a package file name is invalid: shell metacharacters
/// (including glob, brace, escape, comment, and history forms),
/// control characters, whitespace, a path separator, or a
/// leading `-` an argument parser would read as a flag. The
/// server source validator refuses the same set. One judgement
/// for the registry and the `check source-files` leaf, so the
/// leaf cannot pass a name the registry refuses. Doc-hidden
/// seam, not stable API.
#[doc(hidden)]
pub fn invalid_filename(name: &str) -> bool {
    name.is_empty()
        || name == "."
        || name == ".."
        || name.starts_with('-')
        || name.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(
                    c,
                    '[' | ']'
                        | '('
                        | ')'
                        | '<'
                        | '>'
                        | ';'
                        | '|'
                        | '&'
                        | '$'
                        | '\''
                        | '"'
                        | '`'
                        | '*'
                        | '?'
                        | '{'
                        | '}'
                        | '\\'
                        | '#'
                        | '!'
                        | '/'
                )
        })
}

/// Sanitize a Source: value (or a basename derived from one) for
/// a diagnostic: URL-shaped values redact, plain file names render
/// verbatim.
fn sanitize_source_value(value: &str) -> String {
    if crate::support::value_may_carry_credentials(value) {
        crate::support::sanitize_url_for_error(value)
    } else {
        value.to_string()
    }
}

/// Mark which entries resolve and which files are named,
/// in one indexed pass over the entries: each entry
/// derives its matcher once and reads the files it names
/// from the index, instead of judging every entry against
/// every file in both directions. An entry naming the
/// tarball a buildtime service generates resolves through
/// a committed `.obscpio` when the package carries a
/// `_service` file. Returns `(resolved, named)` aligned
/// with `entries` and `files`. One marking for the
/// registry validator and the `check source-files` leaf,
/// so the two cannot drift. Doc-hidden seam.
#[doc(hidden)]
pub fn source_entry_matches(
    entries: &[SourceEntry],
    files: &[String],
    has_service_file: bool,
) -> (Vec<bool>, Vec<bool>) {
    let index = SourceFileIndex::new(files);
    let obscpio_names: Vec<String> = files
        .iter()
        .filter(|file| file.ends_with(".obscpio"))
        .cloned()
        .collect();
    let obscpio_index = SourceFileIndex::new(&obscpio_names);
    let mut resolved = vec![false; entries.len()];
    let mut named = vec![false; files.len()];
    let mut unnamed = files.len();
    for (at, entry) in entries.iter().enumerate() {
        let matcher = source_value_matcher(
            &entry.value,
            entry.name.as_deref(),
            entry.version.as_deref(),
        );
        for &file_at in index.matching(&matcher).iter() {
            if !named[file_at] {
                named[file_at] = true;
                unnamed -= 1;
            }
            resolved[at] = true;
            if unnamed == 0 {
                break;
            }
        }
        if !resolved[at]
            && has_service_file
            && let Some(probe) = obscpio_probe_matcher(
                &entry.value,
                entry.name.as_deref(),
                entry.version.as_deref(),
            )
            && obscpio_index.any_match(&probe)
        {
            resolved[at] = true;
        }
    }
    (resolved, named)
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
        let mut findings = Vec::new();
        // An invalid file name refuses regardless of the spec: the
        // name alone is the problem, so the rule runs even on a
        // spec-less set. The name renders debug-quoted: a name
        // carrying a newline must not break the diagnostic line.
        for file in &file_names {
            if invalid_filename(file) {
                findings.push(Finding::error(
                    "invalid-filename",
                    format!("{file:?} is not a valid package file name"),
                ));
            }
        }
        let entries = source_entries(new_files);
        if entries.is_empty() && !new_files.has_spec() {
            return findings;
        }
        // Every entry resolves to a file in the new set: the value's
        // `%{name}`/`%{version}` pin to its own spec's tags, so a
        // Source: naming one version while another is committed
        // fails. A Source: naming the tarball a buildtime service
        // generates from a committed `.obscpio` resolves against
        // that archive instead — but only when the view carries a
        // `_service` file: without a service definition no tarball
        // is generated, so a bare archive never resolves. Every
        // file in the new set is referenced by an entry, with the
        // same pinning: a file carrying another version than the
        // spec names is unreferenced, and its Source: is missing —
        // the two findings describe one drift from both sides.
        // Both directions mark in one indexed pass.
        let (resolved, named) =
            source_entry_matches(&entries, &file_names, new_files.has_service_file());
        for (entry, resolves) in entries.iter().zip(&resolved) {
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
        for (file, named) in file_names.iter().zip(&named) {
            if needs_no_source_line(file) || invalid_filename(file) {
                // An invalid name already refused above; the
                // unreferenced voice would only repeat it.
                continue;
            }
            if !named {
                findings.push(Finding::error(
                    "source-file-unreferenced",
                    format!("{file} is not referenced by any Source: or Patch: entry"),
                ));
            }
        }
        dedupe_findings(findings)
    }
}

/// One voice per distinct finding: duplicate definitions and
/// identical entries report once, never once per copy.
fn dedupe_findings(findings: Vec<Finding>) -> Vec<Finding> {
    let mut seen: HashSet<(Severity, &'static str, String)> = HashSet::new();
    findings
        .into_iter()
        .filter(|finding| seen.insert((finding.severity, finding.rule, finding.message.clone())))
        .collect()
}

/// Whether a file's bytes are judged by a byte-reading
/// validator: the byte-content files (patches, zips, signatures,
/// keyrings), plus `baselibs.conf` and `_service`, whose content
/// the baselibs, stale-changes, and rust-service checks judge.
/// One predicate for every loader that supplies the bytes — the
/// directory loader, the remote filing view, and the
/// pull-request tree view — so the set read is the set judged:
/// a name added to one side alone would read bytes nobody
/// judges, or judge bytes nobody read.
pub fn is_byte_judged_file(name: &str) -> bool {
    is_byte_content_file(name) || name == "baselibs.conf" || name == "_service"
}

/// Whether a file's bytes are judged by [`ByteContentValidator`]
/// itself: patches (`.patch`/`.diff`/`.dif`), zip archives, and
/// signature and keyring files. `baselibs.conf` and `_service`
/// ride the same byte view but belong to their own validators,
/// never to the signature verification judge. Suffixes match
/// case-insensitively, like the rest of the view.
fn is_byte_content_file(name: &str) -> bool {
    [".patch", ".diff", ".dif", ".zip", ".keyring"]
        .iter()
        .any(|suffix| has_suffix_ci(name, suffix))
        || is_signature_file(name)
}

/// Whether a file name is a signature file: a detached
/// OpenPGP (`.sig`/`.sign`/`.asc`) or minisign (`.minisig`)
/// signature, matched case-insensitively like the rest of
/// the view.
fn is_signature_file(name: &str) -> bool {
    [".sig", ".sign", ".asc", ".minisig"]
        .iter()
        .any(|suffix| has_suffix_ci(name, suffix))
}

/// The byte-content check: the upstream source validator's
/// byte-judging rules (`20-files-present-and-referenced` empty /
/// non-validating patch and encrypted zip, `25-keyring-validate`
/// signature verification) as typed checks over the bytes the
/// view carries. Every finding is an error, matching upstream
/// severity, except a signature verified by a key already
/// expired at signing, which warns. A patch must carry a
/// plausible diff (unified, context, normal, or git
/// binary/mode/rename form) and a zip's central directory must
/// show no encrypted entry. Signatures verify in full against
/// the package keyring: more than one `.keyring` file refuses,
/// a detached OpenPGP (`.sig`/`.sign`/`.asc`) or minisign
/// (`.minisig`) signature must verify against a key in the
/// keyring over the signed file's bytes, a clearsigned `.asc`
/// must verify over its embedded text, and a signature or
/// keyring that does not parse, or a signature that does not
/// verify, refuses — never a silent pass. Half a pair
/// refuses too: a signature with no keyring to verify
/// against and a keyring with no signature file verify
/// nothing, where stock only warns about the first and
/// says nothing about the second; neither half present is
/// an unsigned package and is not judged here. The missing
/// half is a listing fact: it refuses even when the
/// present half's bytes are unread or its shape is
/// unclassified, while a half already refusing on its own
/// shape reports that refusal alone. The signing
/// component must also be valid at the signature's creation
/// time on the shallow expected surface: not revoked, and
/// carrying the sign key flag in a verified self-signature
/// or subkey binding — or, on an old key whose self-signature
/// carries no key-flags subpacket at all, a signing
/// algorithm, the shape `gpg --verify` accepts. A component
/// already expired at signing still verifies, like stock,
/// and warns instead of refusing. Anything outside that
/// surface refuses instead of being evaluated further. A
/// detached signature whose signed file is absent verifies
/// against the decompressed stream of a compressed form of
/// it (`.gz`/`.bz2`/`.xz`/`.zst`), the kernel.org
/// convention stock follows, and plain text around a
/// keyring's armored blocks — the `gpg --list-keys` listing
/// documenting the key — is skipped like `gpg --import`
/// skips it.
/// Private key material in a signature or keyring file
/// refuses. Verification is
/// local only: no network, no keyserver, no trust database;
/// the keyring in the package is the whole trust root, exactly
/// as upstream `25-keyring-validate` runs gpg against it. A
/// byte-judged file whose bytes the view does not carry, a
/// signed file whose bytes the view does not carry, a zip
/// whose central directory cannot be read, and a signature
/// shape this check cannot classify report through
/// [`SourceValidator::skipped`], never as a silent pass.
pub struct ByteContentValidator;

/// One byte-judged file's outcome: findings, or the reason the
/// file could not be judged.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ByteOutcome {
    Findings(Vec<Finding>),
    Unjudged(String),
}

/// The byte-judged outcomes of the view, computed once per
/// view and shared by `validate` and `skipped`, so a registry
/// run asking for both verifies every signature once, and a
/// file cannot be both judged and reported unjudged.
fn byte_outcomes(new_files: &EffectivePackage) -> Arc<Vec<(String, ByteOutcome)>> {
    Arc::clone(
        new_files
            .byte_outcomes
            .get_or_init(|| Arc::new(compute_byte_outcomes(new_files))),
    )
}

/// Judge every byte-judged file of the view, in file order.
fn compute_byte_outcomes(new_files: &EffectivePackage) -> Vec<(String, ByteOutcome)> {
    let signatures = SignatureContext::new(new_files);
    let mut outcomes = Vec::new();
    for name in new_files.names() {
        if !is_byte_content_file(name) {
            continue;
        }
        let outcome = match new_files.file_bytes(name) {
            None => ByteOutcome::Unjudged("the view carries no bytes for this file".to_string()),
            Some(bytes) => judge_byte_file(name, bytes, new_files, &signatures),
        };
        outcomes.push((name.to_string(), outcome));
    }
    // More than one keyring refuses even when every keyring
    // outcome is unjudged (bytes the view does not carry):
    // the refusal rides on the first keyring outcome.
    let multiple_reported = outcomes.iter().any(|(_, outcome)| {
        matches!(outcome, ByteOutcome::Findings(findings)
            if findings.iter().any(|finding| finding.rule == "keyring-multiple"))
    });
    if signatures.keyrings.len() > 1
        && !multiple_reported
        && let Some((_, outcome)) = outcomes
            .iter_mut()
            .find(|(name, _)| has_suffix_ci(name, ".keyring"))
    {
        *outcome = ByteOutcome::Findings(vec![Finding::error(
            "keyring-multiple",
            format!(
                "more than one keyring file present: {}",
                signatures.keyrings.join(", ")
            ),
        )]);
    }
    // A keyring with no signature file refuses on the
    // listing alone, even when the keyring outcome is
    // unjudged (bytes the view does not carry, or a shape
    // this check cannot classify): the missing half needs
    // no bytes to judge. A keyring already refusing on its
    // own count, shape, or parse reports that refusal
    // alone.
    let keyring_refusal_reported = outcomes.iter().any(|(_, outcome)| {
        matches!(outcome, ByteOutcome::Findings(findings)
        if findings.iter().any(|finding| matches!(
            finding.rule,
            "keyring-without-signature"
                | "keyring-multiple"
                | "keyring-unparsable"
                | "keyring-empty"
        )))
    });
    if !signatures.keyrings.is_empty()
        && signatures.signatures.is_empty()
        && !keyring_refusal_reported
        && let Some((name, outcome)) = outcomes
            .iter_mut()
            .find(|(name, _)| has_suffix_ci(name, ".keyring"))
        && matches!(outcome, ByteOutcome::Unjudged(_))
    {
        *outcome = ByteOutcome::Findings(vec![keyring_without_signature(name)]);
    }
    // A signature with no keyring refuses on the listing
    // alone, even when the signature outcome is unjudged
    // (bytes the view does not carry, or a shape this
    // check cannot classify): the missing half needs no
    // bytes to judge. Every signature half refuses, like
    // every judged signature does; a signature already
    // refusing on its own shape reports that refusal
    // alone.
    if signatures.keyrings.is_empty() {
        for (name, outcome) in outcomes.iter_mut() {
            if is_signature_file(name) && matches!(outcome, ByteOutcome::Unjudged(_)) {
                *outcome = ByteOutcome::Findings(vec![signature_without_keyring(name)]);
            }
        }
    }
    outcomes
}

/// Judge one byte-judged file's bytes by its suffix.
fn judge_byte_file(
    name: &str,
    bytes: &[u8],
    package: &EffectivePackage,
    signatures: &SignatureContext,
) -> ByteOutcome {
    if has_suffix_ci(name, ".patch") || has_suffix_ci(name, ".diff") || has_suffix_ci(name, ".dif")
    {
        judge_patch(name, bytes)
    } else if has_suffix_ci(name, ".zip") {
        judge_zip(name, bytes)
    } else if has_suffix_ci(name, ".keyring") {
        signatures.judge_keyring(name, bytes)
    } else {
        signatures.judge_signature(name, bytes, package)
    }
}

/// Whether the bytes hold nothing but ASCII whitespace.
fn bytes_blank(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| byte.is_ascii_whitespace())
}

/// The patch rules: an empty (zero-byte or whitespace-only)
/// patch refuses, and a patch carrying no plausible diff
/// refuses — upstream runs `patch --dry-run` and refuses its
/// failure, the commit-header-only file being the named case;
/// the typed bound is the diff shapes a real patch carries.
fn judge_patch(name: &str, bytes: &[u8]) -> ByteOutcome {
    if bytes_blank(bytes) {
        return ByteOutcome::Findings(vec![Finding::error(
            "patch-empty",
            format!("patch file {name} is empty"),
        )]);
    }
    if patch_carries_diff(bytes) {
        ByteOutcome::Findings(Vec::new())
    } else {
        ByteOutcome::Findings(vec![Finding::error(
            "patch-non-validating",
            format!("patch file {name} carries no diff"),
        )])
    }
}

/// Whether the patch bytes carry a plausible diff, body
/// included: a unified hunk under a `---`/`+++` file header
/// pair whose body lines satisfy the hunk counts and change
/// a line, a context-diff hunk with both ranges and their
/// body lines, a normal-diff command with the `<`/`>` lines
/// its ranges name, a git binary patch with its literal/delta
/// block, or a complete git mode/rename/copy change. A new
/// or deleted empty file is its mode line (and index line)
/// alone: a content header after the mode line makes the
/// file non-empty, and its hunk must then complete like
/// any other — a truncated hunk after a creation or
/// deletion mode line carries no diff. A header, banner,
/// or half a pair with no body modifies nothing and
/// carries no diff. Lines are read lossily; a diff header
/// is ASCII in every plausible shape.
fn patch_carries_diff(bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(bytes);
    let mut scan = PatchDiffScan::default();
    text.lines().any(|line| scan.feed(line)) || scan.finish()
}

/// The pending-shape state of `patch_carries_diff`: at most
/// one incomplete shape is open at a time, and a line that
/// cannot complete it closes it and reads as a fresh line,
/// so pieces of two truncated shapes never combine into a
/// diff neither carries.
#[derive(Default)]
struct PatchDiffScan {
    old_header: bool,
    new_header: bool,
    git_header: bool,
    /// The git pair line the next line must carry: the
    /// `new mode` after `old mode`, the `rename to` after
    /// `rename from`, the `copy to` after `copy from`.
    git_pair: Option<&'static str>,
    /// A `new file mode` / `deleted file mode` line
    /// stands: the empty creation or deletion completes
    /// when the file section ends, but a content header
    /// after it opens the hunk that must complete.
    git_empty_file: bool,
    unified: Option<UnifiedHunk>,
    context: Option<ContextHunk>,
    normal: Option<NormalHunk>,
    binary: Option<BinaryHunk>,
}

/// A unified hunk being read: the old/new line counts its
/// header still owes, and whether a body line changed
/// anything. A combined (`@@@`) hunk owes one old count per
/// parent.
struct UnifiedHunk {
    old_remaining: Vec<u64>,
    new_remaining: u64,
    changed: bool,
    combined: bool,
}

/// A context hunk being read: the stage it stands in and
/// the body lines the current range still owes.
struct ContextHunk {
    stage: ContextStage,
    remaining: u64,
    changed: bool,
}

#[derive(PartialEq, Eq)]
enum ContextStage {
    /// The banner read; the `*** N,M ****` range is next.
    OldRange,
    /// Reading the old body; the `--- N,M ----` range
    /// follows it.
    OldBody,
    /// The old body read; the new range is next. The old
    /// range owed no lines, so no body line stands between
    /// the ranges.
    NewRange,
    /// Reading the new body.
    NewBody,
}

/// A normal-diff command being read: the `<` lines, the
/// `---` separator of a change, and the `>` lines it owes.
struct NormalHunk {
    old_remaining: u64,
    separator: bool,
    new_remaining: u64,
}

/// A git binary patch being read: its literal/delta header,
/// then the encoded block.
#[derive(PartialEq, Eq)]
enum BinaryHunk {
    Header,
    Data,
}

impl PatchDiffScan {
    /// Feed one line: true when the line completes a diff
    /// shape.
    fn feed(&mut self, line: &str) -> bool {
        if self.unified.is_some() {
            match self.feed_unified(line) {
                Feed::Complete => return true,
                Feed::Consumed => return false,
                Feed::Reprocess => {}
            }
        }
        if self.context.is_some() {
            match self.feed_context(line) {
                Feed::Complete => return true,
                Feed::Consumed => return false,
                Feed::Reprocess => {}
            }
        }
        if self.normal.is_some() {
            match self.feed_normal(line) {
                Feed::Complete => return true,
                Feed::Consumed => return false,
                Feed::Reprocess => {}
            }
        }
        if self.binary.is_some() {
            match self.feed_binary(line) {
                Feed::Complete => return true,
                Feed::Consumed => return false,
                Feed::Reprocess => {}
            }
        }
        if let Some(pair) = self.git_pair.take()
            && line.starts_with(pair)
        {
            return true;
        }
        if self.git_empty_file {
            if line.starts_with("index ") {
                // The empty file's index line: the
                // creation or deletion still stands alone.
                return false;
            }
            self.git_empty_file = false;
            if line.starts_with("--- ")
                || line.starts_with("---\t")
                || line.starts_with("+++ ")
                || line.starts_with("+++\t")
                || line.starts_with("@@")
                || line == "GIT binary patch"
            {
                // A content header: the file is not empty,
                // and the shape it opens must complete.
                return self.feed_fresh(line);
            }
            // The file section ended on the mode line
            // alone: the empty creation or deletion.
            return true;
        }
        self.feed_fresh(line)
    }

    /// Whether the bytes end on a complete shape no line
    /// completed: the empty creation or deletion whose
    /// mode line ends the patch.
    fn finish(&self) -> bool {
        self.git_empty_file
    }

    /// Read a line with no shape open.
    fn feed_fresh(&mut self, line: &str) -> bool {
        if line.starts_with("diff --git ") || line.starts_with("diff --cc ") {
            self.git_header = true;
            self.old_header = false;
            self.new_header = false;
            return false;
        }
        if self.git_header {
            // A complete metadata change: a mode, rename,
            // or copy pair. The creation/deletion of an
            // empty file opens the pending state its
            // section end completes. Half a pair opens the
            // pending state and carries nothing by itself.
            for (opening, pair) in [
                ("old mode ", "new mode "),
                ("rename from ", "rename to "),
                ("copy from ", "copy to "),
            ] {
                if line.starts_with(opening) {
                    self.git_pair = Some(pair);
                    return false;
                }
            }
            if line.starts_with("new file mode ") || line.starts_with("deleted file mode ") {
                self.git_empty_file = true;
                return false;
            }
        }
        if line == "GIT binary patch" {
            self.binary = Some(BinaryHunk::Header);
        } else if line.starts_with("--- ") || line.starts_with("---\t") {
            self.old_header = true;
            self.new_header = false;
        } else if line.starts_with("+++ ") || line.starts_with("+++\t") {
            if self.old_header {
                self.new_header = true;
            }
        } else if self.old_header
            && self.new_header
            && let Some(hunk) = unified_hunk(line)
        {
            // A hunk owing no lines changes nothing;
            // the headers stand for a following hunk.
            if hunk.old_remaining.iter().any(|count| *count > 0) || hunk.new_remaining > 0 {
                self.unified = Some(hunk);
            }
        } else if line.starts_with("***************") {
            self.context = Some(ContextHunk {
                stage: ContextStage::OldRange,
                remaining: 0,
                changed: false,
            });
        } else if let Some(hunk) = normal_hunk(line) {
            self.normal = Some(hunk);
        }
        false
    }

    /// Feed a line to the open unified hunk.
    fn feed_unified(&mut self, line: &str) -> Feed {
        let hunk = self.unified.as_mut().expect("checked by caller");
        if line.starts_with('\\') {
            // The `\ No newline at end of file` marker
            // consumes no count.
            return Feed::Consumed;
        }
        let consumed = if hunk.combined {
            feed_combined_body(hunk, line)
        } else if line.starts_with('-') {
            match hunk.old_remaining.first_mut() {
                Some(remaining) if *remaining > 0 => {
                    *remaining -= 1;
                    hunk.changed = true;
                    true
                }
                _ => false,
            }
        } else if line.starts_with('+') {
            if hunk.new_remaining > 0 {
                hunk.new_remaining -= 1;
                hunk.changed = true;
                true
            } else {
                false
            }
        } else if line.starts_with(' ') || line.is_empty() {
            // A context line; an empty line is the empty
            // context line with its space stripped, which
            // the patch reader still consumes as context.
            let old = hunk.old_remaining.first_mut();
            match old {
                Some(remaining) if *remaining > 0 && hunk.new_remaining > 0 => {
                    *remaining -= 1;
                    hunk.new_remaining -= 1;
                    true
                }
                _ => false,
            }
        } else {
            false
        };
        if !consumed {
            // The body broke before the counts were met:
            // a truncated hunk, and the line reads fresh.
            self.unified = None;
            return Feed::Reprocess;
        }
        let hunk = self.unified.as_ref().expect("checked by caller");
        if hunk.old_remaining.iter().all(|count| *count == 0) && hunk.new_remaining == 0 {
            let changed = hunk.changed;
            self.unified = None;
            if changed {
                return Feed::Complete;
            }
            // A context-only hunk changes nothing; the
            // headers stand for a following hunk.
            return Feed::Consumed;
        }
        Feed::Consumed
    }

    /// Feed a line to the open context hunk.
    fn feed_context(&mut self, line: &str) -> Feed {
        if line == "\\ No newline at end of file"
            && self
                .context
                .as_ref()
                .is_some_and(|hunk| hunk.stage != ContextStage::OldRange)
        {
            // The marker after the old body consumes no
            // count; the new range still follows.
            return Feed::Consumed;
        }
        let hunk = self.context.as_mut().expect("checked by caller");
        match hunk.stage {
            ContextStage::OldRange => match context_range(line, "*** ", " ****") {
                Some(count) => {
                    hunk.remaining = count;
                    hunk.stage = if count == 0 {
                        ContextStage::NewRange
                    } else {
                        ContextStage::OldBody
                    };
                    Feed::Consumed
                }
                None => {
                    self.context = None;
                    Feed::Reprocess
                }
            },
            ContextStage::OldBody => {
                if context_body_line(line, &['!', '-']) {
                    hunk.changed |= context_body_changed(line);
                    hunk.remaining -= 1;
                    if hunk.remaining == 0 {
                        hunk.stage = ContextStage::NewRange;
                    }
                    Feed::Consumed
                } else {
                    self.context = None;
                    Feed::Reprocess
                }
            }
            ContextStage::NewRange => match context_range(line, "--- ", " ----") {
                Some(count) => {
                    hunk.remaining = count;
                    if count == 0 {
                        let changed = hunk.changed;
                        self.context = None;
                        if changed {
                            Feed::Complete
                        } else {
                            Feed::Consumed
                        }
                    } else {
                        hunk.stage = ContextStage::NewBody;
                        Feed::Consumed
                    }
                }
                None => {
                    self.context = None;
                    Feed::Reprocess
                }
            },
            ContextStage::NewBody => {
                if context_body_line(line, &['!', '+']) {
                    hunk.changed |= context_body_changed(line);
                    hunk.remaining -= 1;
                    if hunk.remaining == 0 {
                        let changed = hunk.changed;
                        self.context = None;
                        if changed {
                            return Feed::Complete;
                        }
                    }
                    Feed::Consumed
                } else {
                    self.context = None;
                    Feed::Reprocess
                }
            }
        }
    }

    /// Feed a line to the open normal-diff command.
    fn feed_normal(&mut self, line: &str) -> Feed {
        if line == "\\ No newline at end of file" {
            // The marker after the old lines consumes no
            // count; the separator still follows.
            return Feed::Consumed;
        }
        let hunk = self.normal.as_mut().expect("checked by caller");
        if hunk.old_remaining > 0 {
            if line == "<" || line.starts_with("< ") {
                hunk.old_remaining -= 1;
                if hunk.old_remaining == 0 && !hunk.separator && hunk.new_remaining == 0 {
                    self.normal = None;
                    return Feed::Complete;
                }
                return Feed::Consumed;
            }
        } else if hunk.separator {
            if line == "---" {
                hunk.separator = false;
                return Feed::Consumed;
            }
        } else if hunk.new_remaining > 0 && (line == ">" || line.starts_with("> ")) {
            hunk.new_remaining -= 1;
            if hunk.new_remaining == 0 {
                self.normal = None;
                return Feed::Complete;
            }
            return Feed::Consumed;
        }
        self.normal = None;
        Feed::Reprocess
    }

    /// Feed a line to the open git binary patch.
    fn feed_binary(&mut self, line: &str) -> Feed {
        match self.binary {
            Some(BinaryHunk::Header) => {
                if binary_block_header(line) {
                    self.binary = Some(BinaryHunk::Data);
                    Feed::Consumed
                } else {
                    self.binary = None;
                    Feed::Reprocess
                }
            }
            Some(BinaryHunk::Data) => {
                // The encoded block carries no whitespace;
                // a spaced line is the next header, and the
                // block it should have carried is missing.
                if line.is_empty() || line.contains([' ', '\t']) {
                    self.binary = None;
                    Feed::Reprocess
                } else {
                    // The encoded block itself: the header
                    // alone, with no block, is corrupt.
                    self.binary = None;
                    Feed::Complete
                }
            }
            None => Feed::Reprocess,
        }
    }
}

/// How a pending shape took a line.
enum Feed {
    /// The line completed a diff shape.
    Complete,
    /// The line belongs to the pending shape.
    Consumed,
    /// The pending shape broke; the line reads fresh.
    Reprocess,
}

/// Feed one combined-diff body line: two prefix columns,
/// one per parent — `++` added, `--` removed from both,
/// `- `/` -` removed from one, `+ `/` +` present in the
/// result and one parent, two spaces context. False when
/// the line is no combined body line or overruns a count.
fn feed_combined_body(hunk: &mut UnifiedHunk, line: &str) -> bool {
    let mut prefix = line.chars();
    let (Some(first), Some(second)) = (prefix.next(), prefix.next()) else {
        return false;
    };
    if hunk.old_remaining.len() != 2 {
        return false;
    }
    let (old_first, old_second, new, changed) = match (first, second) {
        ('+', '+') => (0, 0, 1, true),
        ('-', '-') => (1, 1, 0, true),
        ('-', ' ') => (1, 0, 0, true),
        (' ', '-') => (0, 1, 0, true),
        ('+', ' ') => (0, 1, 1, true),
        (' ', '+') => (1, 0, 1, true),
        (' ', ' ') => (1, 1, 1, false),
        _ => return false,
    };
    if hunk.old_remaining[0] < old_first
        || hunk.old_remaining[1] < old_second
        || hunk.new_remaining < new
    {
        return false;
    }
    hunk.old_remaining[0] -= old_first;
    hunk.old_remaining[1] -= old_second;
    hunk.new_remaining -= new;
    hunk.changed |= changed;
    true
}

/// A unified-diff hunk header: `@@ -a[,b] +c[,d] @@`, the
/// combined-diff `@@@ -a[,b] -c[,d] +e[,f] @@@` form
/// included, read as the counts its body owes.
fn unified_hunk(line: &str) -> Option<UnifiedHunk> {
    let rest = line.strip_prefix("@@")?;
    let (combined, rest) = match rest.strip_prefix('@') {
        Some(rest) => (true, rest),
        None => (false, rest),
    };
    let mut old_remaining = Vec::new();
    let mut new_remaining = None;
    let mut terminated = false;
    for token in rest.split_whitespace() {
        if token == "@@" || token == "@@@" {
            terminated = true;
            break;
        }
        if let Some(count) = token.strip_prefix('-') {
            old_remaining.push(hunk_count(count)?);
        } else {
            let count = token.strip_prefix('+')?;
            if new_remaining.replace(hunk_count(count)?).is_some() {
                return None;
            }
        }
    }
    if !terminated || old_remaining.is_empty() || (combined && old_remaining.len() != 2) {
        return None;
    }
    Some(UnifiedHunk {
        old_remaining,
        new_remaining: new_remaining?,
        changed: false,
        combined,
    })
}

/// The line count of one hunk range: `a` is one line,
/// `a,b` is `b` lines.
fn hunk_count(range: &str) -> Option<u64> {
    let (start, count) = match range.split_once(',') {
        Some((start, count)) => (start, Some(count)),
        None => (range, None),
    };
    if start.is_empty() || !start.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match count {
        Some(count) => {
            if count.is_empty() || !count.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            count.parse().ok()
        }
        None => Some(1),
    }
}

/// A context-diff range line, `*** 1,3 ****` or
/// `--- 1,3 ----`, read as the body lines it owes: a range
/// owes its span, a lone `0` owes nothing, a lone number
/// owes one line.
fn context_range(line: &str, opening: &str, closing: &str) -> Option<u64> {
    let range = line.strip_prefix(opening)?.strip_suffix(closing)?;
    match range.split_once(',') {
        Some((start, end)) => {
            let start: u64 = start.parse().ok()?;
            let end: u64 = end.parse().ok()?;
            if start == 0 || end < start {
                return None;
            }
            Some(end - start + 1)
        }
        None => {
            let start: u64 = range.parse().ok()?;
            Some(u64::from(start != 0))
        }
    }
}

/// A context-diff body line: a two-column prefix — two
/// spaces for context, or a change marker and a space.
fn context_body_line(line: &str, markers: &[char]) -> bool {
    // An empty line is the empty context line with its
    // two-space prefix stripped.
    if line.is_empty() || line == " " || line.starts_with("  ") {
        return true;
    }
    let mut chars = line.chars();
    match (chars.next(), chars.next()) {
        (Some(marker), Some(' ')) => markers.contains(&marker),
        // A marker alone is the changed empty line with
        // its trailing space stripped.
        (Some(marker), None) => markers.contains(&marker),
        _ => false,
    }
}

/// Whether a context body line changes a line: a marker
/// prefix, never context.
fn context_body_changed(line: &str) -> bool {
    line.starts_with(['!', '-', '+'])
}

/// A normal-diff command, `1,3c1,3`, `2a3`, `4d3`, read as
/// the lines it owes: an addition owes its `>` lines, a
/// deletion its `<` lines, a change both around the `---`
/// separator. A command owing no changed line is no diff.
fn normal_hunk(line: &str) -> Option<NormalHunk> {
    let verb_at = line.find(['a', 'c', 'd'])?;
    let (left, rest) = line.split_at(verb_at);
    let verb = rest.chars().next()?;
    let right = &rest[verb.len_utf8()..];
    let old = normal_range_count(left)?;
    let new = normal_range_count(right)?;
    match verb {
        'a' if new > 0 => Some(NormalHunk {
            old_remaining: 0,
            separator: false,
            new_remaining: new,
        }),
        'd' if old > 0 => Some(NormalHunk {
            old_remaining: old,
            separator: false,
            new_remaining: 0,
        }),
        'c' if old > 0 && new > 0 => Some(NormalHunk {
            old_remaining: old,
            separator: true,
            new_remaining: new,
        }),
        _ => None,
    }
}

/// The line count of one normal-diff range: `a,b` owes its
/// span, a lone `0` owes nothing, a lone number owes one
/// line.
fn normal_range_count(range: &str) -> Option<u64> {
    match range.split_once(',') {
        Some((start, end)) => {
            let start: u64 = start.parse().ok()?;
            let end: u64 = end.parse().ok()?;
            if start == 0 || end < start {
                return None;
            }
            Some(end - start + 1)
        }
        None => {
            let start: u64 = range.parse().ok()?;
            Some(u64::from(start != 0))
        }
    }
}

/// A git binary block header: `literal N` or `delta N`.
fn binary_block_header(line: &str) -> bool {
    ["literal ", "delta "].iter().any(|opening| {
        line.strip_prefix(opening)
            .is_some_and(|count| !count.is_empty() && count.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// The zip rules: an encrypted entry refuses (upstream refuses
/// a zip `unzip -t` cannot extract, encrypted or corrupt; the
/// typed bound reads the central directory through the `zip`
/// crate, so encryption is judged exactly and an unreadable
/// central directory reports unjudged instead of guessing
/// corrupt), and an archive with no entries refuses, as
/// `unzip -t` refuses it.
fn judge_zip(name: &str, bytes: &[u8]) -> ByteOutcome {
    let archive = match zip::ZipArchive::new(std::io::Cursor::new(bytes)) {
        Ok(archive) => archive,
        Err(error) => {
            return ByteOutcome::Unjudged(format!("zip central directory unreadable: {error}"));
        }
    };
    if archive.is_empty() {
        return ByteOutcome::Findings(vec![Finding::error(
            "zip-empty",
            format!("zip file {name} carries no entries"),
        )]);
    }
    // Entry metadata only: `by_index_data` reads no local
    // header and extracts nothing. Bit 0 (encrypted, set by
    // ZipCrypto and AES alike) or bit 6 (strong encryption,
    // which the format requires to accompany bit 0) on any
    // entry is the refusal.
    let mut encrypted = false;
    for index in 0..archive.len() {
        match archive.by_index_data(index) {
            Ok(entry) => {
                encrypted |= entry.encrypted() || entry.flags().as_u16() & 0x40 != 0;
            }
            // Unreadable entry metadata is unjudged, never a
            // clean verdict: the entry could be the encrypted one.
            // Defensive: the index is bounded by `archive.len()`,
            // so no archive shape reaches this today.
            Err(error) => {
                return ByteOutcome::Unjudged(format!("zip entry metadata unreadable: {error}"));
            }
        }
    }
    if encrypted {
        return ByteOutcome::Findings(vec![Finding::error(
            "zip-encrypted",
            format!("zip file {name} carries an encrypted entry"),
        )]);
    }
    // The crate indexes entries by name, so a duplicate name
    // hides the earlier entry from index iteration — an
    // encrypted entry behind a plain duplicate would pass
    // unseen. Duplicate names are therefore unjudged, never
    // a pass.
    if archive.has_duplicate_names() {
        return ByteOutcome::Unjudged(
            "zip central directory carries duplicate entry names".to_string(),
        );
    }
    ByteOutcome::Findings(Vec::new())
}

/// The package's signature-verification context, built once
/// per run: the keyring files present, the OpenPGP keys and
/// minisign key parsed out of them, and the parse failure when
/// a keyring carries neither. Verification itself is delegated
/// to maintained libraries — rPGP (`pgp`) for OpenPGP and
/// `minisign-verify` for minisign — never hand-rolled crypto.
struct SignatureContext {
    /// Every `.keyring` file name in the package, in order.
    keyrings: Vec<String>,
    /// Every signature file name in the package, in order.
    signatures: Vec<String>,
    /// OpenPGP keys parsed from the keyring bytes (armored
    /// blocks and binary packets, several keys per file).
    pgp_keys: Vec<pgp::composed::SignedPublicKey>,
    /// The minisign public key parsed from the keyring bytes,
    /// when the keyring carries one instead of OpenPGP keys.
    minisign_key: Option<minisign_verify::PublicKey>,
    /// Keyrings present that yielded no usable key, by name.
    keyring_errors: Vec<(String, String)>,
}

impl SignatureContext {
    fn new(package: &EffectivePackage) -> Self {
        let keyrings: Vec<String> = package
            .names()
            .into_iter()
            .filter(|name| has_suffix_ci(name, ".keyring"))
            .map(str::to_string)
            .collect();
        let signatures: Vec<String> = package
            .names()
            .into_iter()
            .filter(|name| is_signature_file(name))
            .map(str::to_string)
            .collect();
        let mut pgp_keys = Vec::new();
        let mut minisign_key = None;
        let mut keyring_errors = Vec::new();
        for name in &keyrings {
            let Some(bytes) = package.file_bytes(name) else {
                continue;
            };
            if bytes_blank(bytes) {
                continue;
            }
            // A minisign keyring is comment-plus-base64 text;
            // try it before the strict OpenPGP parse, which
            // would refuse it as corrupt packets. Armored or
            // binary OpenPGP material never decodes as a
            // minisign key, so the order cannot misclassify.
            if let Ok(text) = std::str::from_utf8(bytes) {
                // Exact line shape first: the minisign decoders
                // ignore trailing lines, and trailing material
                // behind a valid key refuses like everywhere
                // else in this check.
                let lines: Vec<&str> = text
                    .lines()
                    .filter(|line| !line.trim().is_empty())
                    .collect();
                let decoded = match lines.as_slice() {
                    [comment, _key] if comment.starts_with("untrusted comment:") => {
                        minisign_verify::PublicKey::decode(text.trim()).ok()
                    }
                    [key] => minisign_verify::PublicKey::from_base64(key.trim()).ok(),
                    _ => None,
                };
                if let Some(key) = decoded {
                    minisign_key = Some(key);
                    continue;
                }
            }
            match parse_pgp_keys(bytes) {
                Ok(keys) if !keys.is_empty() => pgp_keys.extend(keys),
                Ok(_) => keyring_errors.push((
                    name.clone(),
                    format!(
                        "keyring file {name} carries no parseable OpenPGP or minisign public key"
                    ),
                )),
                Err(error) => keyring_errors.push((
                    name.clone(),
                    format!("keyring file {name} does not parse: {error}"),
                )),
            }
        }
        SignatureContext {
            keyrings,
            signatures,
            pgp_keys,
            minisign_key,
            keyring_errors,
        }
    }

    /// The keyring rules: empty refuses, more than one keyring
    /// file refuses (upstream `25-keyring-validate`), a
    /// keyring carrying no parseable key refuses, and an
    /// otherwise clean keyring with no signature file in
    /// the package refuses — the pair is incomplete and
    /// nothing was verified. The multiple-keyring finding
    /// rides on every keyring and dedupes to one report, so
    /// an unjudged keyring cannot suppress the refusal.
    fn judge_keyring(&self, name: &str, bytes: &[u8]) -> ByteOutcome {
        match judge_signature_shape(name, bytes) {
            ByteOutcome::Findings(findings) if findings.is_empty() => {}
            outcome => return outcome,
        }
        let mut findings = Vec::new();
        if self.keyrings.len() > 1 {
            findings.push(Finding::error(
                "keyring-multiple",
                format!(
                    "more than one keyring file present: {}",
                    self.keyrings.join(", ")
                ),
            ));
        }
        for (keyring, error) in &self.keyring_errors {
            if keyring == name {
                findings.push(Finding::error("keyring-unparsable", error.clone()));
            }
        }
        if findings.is_empty() && self.signatures.is_empty() {
            findings.push(keyring_without_signature(name));
        }
        ByteOutcome::Findings(findings)
    }

    /// The signature rules: shape first (empty and truncated
    /// armor refuse as before), then full verification against
    /// the keyring. No keyring refuses: an unverifiable
    /// signature is half a pair, where stock only warns and
    /// exits clean. A signature whose signed file is absent
    /// refuses; signed bytes the view does not carry report
    /// skipped; a signature that does not parse or does not
    /// verify refuses.
    fn judge_signature(&self, name: &str, bytes: &[u8], package: &EffectivePackage) -> ByteOutcome {
        match judge_signature_shape(name, bytes) {
            ByteOutcome::Findings(findings) if !findings.is_empty() => {
                return ByteOutcome::Findings(findings);
            }
            ByteOutcome::Unjudged(reason) => return ByteOutcome::Unjudged(reason),
            _ => {}
        }
        if self.keyrings.is_empty() {
            return ByteOutcome::Findings(vec![signature_without_keyring(name)]);
        }
        if has_suffix_ci(name, ".minisig") {
            return self.judge_minisig(name, bytes, package);
        }
        // A clearsigned message carries its payload embedded;
        // it needs no sibling file.
        if is_clearsigned(bytes) {
            return self.judge_clearsigned(name, bytes);
        }
        let Some(payload_name) = signed_file_name(name) else {
            return ByteOutcome::Unjudged(format!("cannot derive the signed file of {name}"));
        };
        // The signed file itself, or — stock's kernel.org
        // convention — every compressed form of it present
        // when the file itself is absent, verified over the
        // decompressed stream. The exact file present means
        // the compressed forms are not consulted, like stock.
        let payload_forms = match signed_payload_forms(package, &payload_name) {
            Ok(forms) => forms,
            Err(outcome) => return outcome,
        };
        if payload_forms.is_empty() {
            return ByteOutcome::Findings(vec![Finding::error(
                "signature-without-file",
                format!(
                    "signature file {name} signs {payload_name}, which is not in the package in plain or compressed form"
                ),
            )]);
        }
        if self.pgp_keys.is_empty() {
            return ByteOutcome::Unjudged(
                "the keyring carries no OpenPGP key to verify against".to_string(),
            );
        }
        let signatures = match parse_detached_signatures(bytes) {
            Ok(signatures) if !signatures.is_empty() => signatures,
            Ok(_) => {
                return ByteOutcome::Findings(vec![Finding::error(
                    "signature-unparsable",
                    format!("signature file {name} carries no OpenPGP signature"),
                )]);
            }
            Err(error) => {
                return ByteOutcome::Findings(vec![Finding::error(
                    "signature-unparsable",
                    format!(
                        "signature file {name} does not parse as an OpenPGP signature: {error}"
                    ),
                )]);
            }
        };
        // Every signature present must verify against every
        // payload form judged: a second, invalid signature
        // behind a valid first one refuses, and so does a
        // compressed form whose decompressed stream does not
        // verify beside one that does.
        let mut expired_key = false;
        for form in &payload_forms {
            // Decompress one form, judge it, drop it: the
            // bounded streams never accumulate.
            let payload: std::borrow::Cow<'_, [u8]> = match form {
                PayloadForm::Plain(bytes) => std::borrow::Cow::Borrowed(bytes),
                PayloadForm::Compressed(form_name, bytes) => {
                    match decompress_payload(form_name, bytes) {
                        Ok(payload) => std::borrow::Cow::Owned(payload),
                        Err(DecompressError::TooLarge) => {
                            return ByteOutcome::Unjudged(format!(
                                "the decompressed stream of {form_name} exceeds the judged-bytes bound"
                            ));
                        }
                        Err(DecompressError::Corrupt) => {
                            return ByteOutcome::Findings(vec![Finding::error(
                                "signature-invalid",
                                format!("signed file {form_name} does not decompress"),
                            )]);
                        }
                    }
                }
            };
            for signature in &signatures {
                match signature_verifies(
                    &self.pgp_keys,
                    &signature.signature,
                    |key| signature.verify(key, &payload).is_ok(),
                    |subkey| signature.verify(subkey, &payload).is_ok(),
                ) {
                    VerifyOutcome::Verified => {}
                    VerifyOutcome::VerifiedExpiredKey => expired_key = true,
                    VerifyOutcome::Failed => {
                        return ByteOutcome::Findings(vec![Finding::error(
                            "signature-invalid",
                            format!(
                                "signature file {name} does not verify against the keyring for {payload_name}"
                            ),
                        )]);
                    }
                }
            }
        }
        ByteOutcome::Findings(expired_key_warning(name, expired_key))
    }

    /// A clearsigned `.asc`: verify the embedded text against
    /// any keyring key (primary or subkey).
    fn judge_clearsigned(&self, name: &str, bytes: &[u8]) -> ByteOutcome {
        if self.pgp_keys.is_empty() {
            return ByteOutcome::Unjudged(
                "the keyring carries no OpenPGP key to verify against".to_string(),
            );
        }
        // The parser error debug-echoes parsed packet
        // contents (a secret-key packet in the signature
        // block, say) and findings flow into reports and
        // logs, so the refusal stays generic, like the
        // keyring and detached paths.
        let message = match pgp::composed::CleartextSignedMessage::from_armor(bytes) {
            Ok((message, _headers)) => message,
            Err(_) => {
                return ByteOutcome::Findings(vec![Finding::error(
                    "signature-unparsable",
                    format!("clearsigned file {name} does not parse"),
                )]);
            }
        };
        // A signature block carrying no signature packet
        // verifies vacuously; refuse it like a detached
        // signature file carrying none.
        if message.signatures().is_empty() {
            return ByteOutcome::Findings(vec![Finding::error(
                "signature-unparsable",
                format!("clearsigned file {name} carries no OpenPGP signature"),
            )]);
        }
        // Every signature on the message must verify against
        // some keyring key, not only the first that matches.
        let expired_key = std::cell::Cell::new(false);
        let verified = message
            .verify_many(|_index, signature, text| {
                let outcome = signature_verifies(
                    &self.pgp_keys,
                    signature,
                    |key| signature.verify(key, text).is_ok(),
                    |subkey| signature.verify(subkey, text).is_ok(),
                );
                if outcome == VerifyOutcome::VerifiedExpiredKey {
                    expired_key.set(true);
                }
                if outcome != VerifyOutcome::Failed {
                    Ok(())
                } else {
                    Err(pgp::errors::Error::from(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "no keyring key verifies this signature",
                    )))
                }
            })
            .is_ok();
        if verified {
            ByteOutcome::Findings(expired_key_warning(name, expired_key.get()))
        } else {
            ByteOutcome::Findings(vec![Finding::error(
                "signature-invalid",
                format!("clearsigned file {name} does not verify against the keyring"),
            )])
        }
    }

    /// A `.minisig`: verify against the minisign key in the
    /// keyring over the signed file's bytes.
    fn judge_minisig(&self, name: &str, bytes: &[u8], package: &EffectivePackage) -> ByteOutcome {
        let Some(payload_name) = signed_file_name(name) else {
            return ByteOutcome::Unjudged(format!("cannot derive the signed file of {name}"));
        };
        if !package.names().contains(&payload_name.as_str()) {
            return ByteOutcome::Findings(vec![Finding::error(
                "signature-without-file",
                format!("signature file {name} signs {payload_name}, which is not in the package"),
            )]);
        }
        let Some(payload) = package.file_bytes(&payload_name) else {
            return ByteOutcome::Unjudged(format!(
                "the view carries no bytes for signed file {payload_name}"
            ));
        };
        let Some(key) = &self.minisign_key else {
            return ByteOutcome::Unjudged(
                "the keyring carries no minisign key to verify against".to_string(),
            );
        };
        let Ok(text) = std::str::from_utf8(bytes) else {
            return ByteOutcome::Findings(vec![Finding::error(
                "signature-unparsable",
                format!("minisign signature file {name} is not text"),
            )]);
        };
        // Exact line shape first: the decoder ignores extra
        // lines, and trailing material behind a valid minisign
        // signature refuses.
        let lines: Vec<&str> = text
            .lines()
            .filter(|line| !line.trim().is_empty())
            .collect();
        let shape_ok = matches!(
            lines.as_slice(),
            [untrusted, _sig, trusted, _global]
                if untrusted.starts_with("untrusted comment:")
                    && trusted.starts_with("trusted comment:")
        );
        if !shape_ok {
            return ByteOutcome::Findings(vec![Finding::error(
                "signature-unparsable",
                format!("minisign signature file {name} does not parse: unexpected line shape"),
            )]);
        }
        let signature = match minisign_verify::Signature::decode(text.trim()) {
            Ok(signature) => signature,
            Err(_) => {
                return ByteOutcome::Findings(vec![Finding::error(
                    "signature-unparsable",
                    format!("minisign signature file {name} does not parse"),
                )]);
            }
        };
        match key.verify(payload, &signature, false) {
            Ok(()) => ByteOutcome::Findings(Vec::new()),
            Err(_) => ByteOutcome::Findings(vec![Finding::error(
                "signature-invalid",
                format!(
                    "minisign signature file {name} does not verify against the keyring for {payload_name}"
                ),
            )]),
        }
    }
}

/// One data signature's verification outcome against the
/// keyring: verified by a component valid at signing time,
/// verified by a component already expired at signing time
/// (stock `gpg --verify` accepts it with a warning, so the
/// finding warns rather than refusing), or not verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerifyOutcome {
    Verified,
    VerifiedExpiredKey,
    Failed,
}

/// The missing-keyring refusal for a signature with no
/// keyring file in the package.
fn signature_without_keyring(name: &str) -> Finding {
    Finding::error(
        "signature-without-keyring",
        format!("signature file {name} has no keyring to verify against"),
    )
}

/// The missing-signature refusal for a keyring with no
/// signature file in the package.
fn keyring_without_signature(name: &str) -> Finding {
    Finding::error(
        "keyring-without-signature",
        format!("keyring file {name} has no signature file to verify"),
    )
}

/// The expired-key warning for a verified signature, or no
/// finding when the signing component was valid at signing.
fn expired_key_warning(name: &str, expired_key: bool) -> Vec<Finding> {
    if expired_key {
        vec![Finding::warning(
            "signature-expired-key",
            format!(
                "signature file {name} verifies with a key that was already expired when the signature was made"
            ),
        )]
    } else {
        Vec::new()
    }
}

/// Whether a data signature verifies against a keyring key
/// whose signing component was valid at the signature's
/// creation time. Validity is judged at signing time, not
/// at validation time: a key that expires, is revoked, or
/// loses its sign flag only after signing still verifies a
/// signature made while it was valid — a package signed
/// before a key rotation stays valid for the life of the
/// product, and keyrings cannot be chased to undo a later
/// rotation or expiry. A component already expired at
/// signing is the one exception to refusal: stock
/// `gpg --verify` exits 0 on it ("Good signature" beside an
/// expired-key warning, the shape of upstreams that keep
/// signing with a lapsed key), so it verifies and warns.
/// The validity surface is deliberately shallow: the
/// primary key carries no revocation created at or before
/// signing, its self-signatures verify, and the component
/// that verifies the data — the primary key or a subkey,
/// upstream signers commonly sign with a subkey — carries
/// the sign key flag at signature time (or, on an old key
/// with no key-flags subpacket at all, a signing algorithm)
/// and is not revoked at or before signing. A revocation
/// with no creation time refuses: when it took effect
/// cannot be judged. Anything outside that surface does
/// not verify: no further evaluation of exotic key shapes
/// is attempted. A signature with no creation time does
/// not verify.
fn signature_verifies(
    keys: &[pgp::composed::SignedPublicKey],
    signature: &pgp::packet::Signature,
    verify_primary: impl Fn(&pgp::composed::SignedPublicKey) -> bool,
    verify_subkey: impl Fn(&pgp::composed::SignedPublicSubKey) -> bool,
) -> VerifyOutcome {
    let Some(created) = signature.created() else {
        return VerifyOutcome::Failed;
    };
    let at = u64::from(created.as_secs());
    let mut expired = false;
    for key in keys {
        let Some((primary_signs, primary_expired)) = primary_state_at(key, at) else {
            continue;
        };
        if primary_signs && verify_primary(key) {
            if !primary_expired {
                return VerifyOutcome::Verified;
            }
            expired = true;
        }
        for subkey in &key.public_subkeys {
            let Some(subkey_expired) = subkey_signing_valid_at(key, subkey, at) else {
                continue;
            };
            if verify_subkey(subkey) {
                if !primary_expired && !subkey_expired {
                    return VerifyOutcome::Verified;
                }
                expired = true;
            }
        }
    }
    if expired {
        VerifyOutcome::VerifiedExpiredKey
    } else {
        VerifyOutcome::Failed
    }
}

/// The primary key's state at `at` (Unix seconds): `None`
/// when the key is revoked at or before `at`, created
/// after `at`, or carries no verifiable self-signature;
/// otherwise whether the self-signature governing at `at`
/// grants signing, and whether the key is expired at `at`
/// (expired verifies with a warning, never a refusal — see
/// [`signature_verifies`]). A revocation
/// created after `at` does not refuse a signature made
/// before it. Direct key self-signatures are the
/// flags/expiry source when present (the v6 shape), else
/// the user-id self-certifications (the v4 shape); either
/// way the governing signature is chosen at `at` (see
/// [`latest_signature_at`]). Third-party certifications are
/// neither verified nor consulted: a keyring exported with
/// them stays usable. Every self-signature present must
/// verify; a corrupt one refuses the key instead of being
/// skipped.
fn primary_state_at(key: &pgp::composed::SignedPublicKey, at: u64) -> Option<(bool, bool)> {
    use pgp::types::KeyDetails as _;
    if revoked_at_or_before(&key.details.revocation_signatures, at) {
        return None;
    }
    let created = u64::from(key.primary_key.created_at().as_secs());
    if at < created {
        return None;
    }
    let mut direct = Vec::new();
    for signature in &key.details.direct_signatures {
        if !issued_by_primary(key, signature) {
            continue;
        }
        signature.verify_key(&key.primary_key).ok()?;
        direct.push(signature);
    }
    let mut certifications = Vec::new();
    for user in &key.details.users {
        for signature in &user.signatures {
            if !issued_by_primary(key, signature) {
                continue;
            }
            signature
                .verify_certification(&key.primary_key, pgp::types::Tag::UserId, &user.id)
                .ok()?;
            certifications.push(signature);
        }
    }
    let chosen =
        latest_signature_at(&direct, at).or_else(|| latest_signature_at(&certifications, at))?;
    let expired = expired_at(chosen, created, at)
        || key
            .primary_key
            .legacy_v3_expiration_days()
            .is_some_and(|days| at >= created + u64::from(days) * 86_400);
    Some((signs_at(chosen, key.primary_key.algorithm()), expired))
}

/// Whether a subkey may sign at `at`, and whether it is
/// expired at `at` (`None` when it may not sign): no
/// subkey revocation created at or before `at` (a later
/// revocation does not refuse a signature made before it),
/// the subkey bindings verify against the primary key (one
/// library call, including the embedded primary-key
/// binding signature a signing subkey carries), and the
/// binding signature governing at `at` grants signing. An
/// encryption-only subkey — key flags present without the
/// sign flag — never signs.
fn subkey_signing_valid_at(
    key: &pgp::composed::SignedPublicKey,
    subkey: &pgp::composed::SignedPublicSubKey,
    at: u64,
) -> Option<bool> {
    use pgp::types::KeyDetails as _;
    if revoked_at_or_before(
        subkey.signatures.iter().filter(|signature| {
            signature.typ() == Some(pgp::packet::SignatureType::SubkeyRevocation)
        }),
        at,
    ) {
        return None;
    }
    if subkey.verify_bindings(&key.primary_key).is_err() {
        return None;
    }
    let created = u64::from(subkey.key.created_at().as_secs());
    if at < created {
        return None;
    }
    let bindings: Vec<&pgp::packet::Signature> = subkey
        .signatures
        .iter()
        .filter(|signature| signature.typ() == Some(pgp::packet::SignatureType::SubkeyBinding))
        .collect();
    let binding = latest_signature_at(&bindings, at)?;
    if !signs_at(binding, subkey.key.algorithm()) {
        return None;
    }
    Some(expired_at(binding, created, at))
}

/// Whether a key signature names the primary key as its
/// issuer, or names no issuer at all (verification then
/// decides). A signature naming another issuer is a
/// third-party signature and is not consulted.
fn issued_by_primary(
    key: &pgp::composed::SignedPublicKey,
    signature: &pgp::packet::Signature,
) -> bool {
    use pgp::types::KeyDetails as _;
    let fingerprints = signature.issuer_fingerprint();
    let key_ids = signature.issuer_key_id();
    (fingerprints.is_empty() && key_ids.is_empty())
        || fingerprints
            .iter()
            .any(|fingerprint| *fingerprint == &key.primary_key.fingerprint())
        || key_ids
            .iter()
            .any(|key_id| *key_id == &key.primary_key.legacy_key_id())
}

/// Whether any revocation signature was created at or
/// before `at`. A revocation with no creation time counts:
/// when it took effect cannot be judged, so it refuses
/// rather than passing a possibly revoked component.
fn revoked_at_or_before<'a>(
    revocations: impl IntoIterator<Item = &'a pgp::packet::Signature>,
    at: u64,
) -> bool {
    revocations.into_iter().any(|signature| {
        signature
            .created()
            .is_none_or(|created| u64::from(created.as_secs()) <= at)
    })
}

/// The signature governing at `at`: the newest created at
/// or before `at`, so a later self-signature or binding —
/// usage or expiry changed after signing — does not
/// retroactively judge an earlier signature when the older
/// signature is retained in the keyring. When none is at or
/// before `at` (an export commonly strips superseded
/// signatures, leaving only a newer one), the newest
/// overall governs. A signature with no creation time
/// sorts oldest.
fn latest_signature_at<'a>(
    signatures: &[&'a pgp::packet::Signature],
    at: u64,
) -> Option<&'a pgp::packet::Signature> {
    let created =
        |signature: &pgp::packet::Signature| signature.created().map_or(0, |time| time.as_secs());
    signatures
        .iter()
        .copied()
        .filter(|signature| u64::from(created(signature)) <= at)
        .max_by_key(|signature| created(signature))
        .or_else(|| {
            signatures
                .iter()
                .copied()
                .max_by_key(|signature| created(signature))
        })
}

/// Whether a binding or self-signature grants signing to a
/// component of `algorithm`: a key-flags subpacket decides
/// when present — flags present without the sign flag are
/// encryption-only and never sign. No key-flags subpacket
/// at all is the old-key shape (a 2002 DSA keyring carries
/// none): the algorithm decides, as `gpg --verify` infers
/// usage for such keys, so a DSA primary signs and an
/// ElGamal subkey still does not.
fn signs_at(
    signature: &pgp::packet::Signature,
    algorithm: pgp::crypto::public_key::PublicKeyAlgorithm,
) -> bool {
    let flags_present = signature.config().is_some_and(|config| {
        config
            .hashed_subpackets()
            .any(|subpacket| matches!(subpacket.data, pgp::packet::SubpacketData::KeyFlags(_)))
    });
    if flags_present {
        signature.key_flags().sign()
    } else {
        algorithm.can_sign()
    }
}

/// Whether the component a binding or self-signature
/// describes, created at `created`, is expired at `at` under
/// the signature's key-expiration duration. No expiration
/// subpacket, or a zero duration, does not expire.
fn expired_at(signature: &pgp::packet::Signature, created: u64, at: u64) -> bool {
    signature
        .key_expiration_time()
        .and_then(|duration| duration.as_secs())
        .is_some_and(|seconds| at >= created + u64::from(seconds))
}

/// Split armored text into its blocks of one label. With
/// `allow_outside_text` false, any non-blank material
/// outside a block refuses: trailing junk behind a valid
/// signature block is unparsable material, never ignored.
/// A keyring allows plain text around its blocks — the
/// `gpg --list-keys` listing documenting the key, which
/// `gpg --import` skips — but an armor header of another
/// type outside the blocks still refuses, so a signature or
/// private-key block cannot ride along as "text".
fn armor_blocks(text: &str, label: &str, allow_outside_text: bool) -> Option<Vec<String>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut blocks = Vec::new();
    let mut block: Vec<&str> = Vec::new();
    let mut in_block = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == begin {
            if in_block {
                return None;
            }
            in_block = true;
            block.clear();
        }
        if in_block {
            block.push(line);
            if trimmed == end {
                in_block = false;
                blocks.push(block.join("\n"));
            }
        } else if !trimmed.is_empty()
            && (!allow_outside_text
                || trimmed.starts_with("-----BEGIN PGP")
                || trimmed.starts_with("-----END PGP")
                || trimmed.chars().any(|ch| ch.is_control() && ch != '\t'))
        {
            return None;
        }
    }
    if in_block {
        return None;
    }
    Some(blocks)
}

/// Parse every OpenPGP public key in keyring bytes: armored
/// blocks one by one (a keyring commonly concatenates several
/// `PGP PUBLIC KEY BLOCK`s, which a single armor read would
/// stop after the first of), or binary packets in sequence.
/// Plain text around the armored blocks is skipped, like
/// `gpg --import` skips the `gpg --list-keys` listing that
/// commonly documents a keyring. Strict otherwise: every
/// block and packet must parse and no material may trail
/// the last one — a corrupt second key refuses the keyring
/// instead of being silently dropped. The parser
/// stops at material it does not expect (a secret-key packet
/// behind a public key, say) without an error, so the parsed
/// keys must re-serialize to exactly the bytes read: any
/// remainder is unexpected material and refuses. Errors are
/// static generic strings, never the parser error: it
/// debug-echoes parsed packet contents, secret material
/// included, and findings flow into reports and logs.
fn parse_pgp_keys(bytes: &[u8]) -> Result<Vec<pgp::composed::SignedPublicKey>, &'static str> {
    use pgp::composed::Deserializable as _;
    use std::io::Read as _;
    let text = String::from_utf8_lossy(bytes);
    if text.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----") {
        // Armored keyrings are text: bytes that are not
        // UTF-8 around the blocks are binary material riding
        // along, not documenting text, and refuse.
        let text = std::str::from_utf8(bytes).map_err(|_| "material outside the key blocks")?;
        let blocks = armor_blocks(text, "PGP PUBLIC KEY BLOCK", true)
            .ok_or("material outside the key blocks")?;
        let mut keys = Vec::new();
        for block in &blocks {
            // One block may carry several keys (the standard
            // shape): collect every item, refuse on any error.
            let (many, _headers) =
                pgp::composed::SignedPublicKey::from_armor_many(block.as_bytes())
                    .map_err(|_| "unparsable OpenPGP public key material")?;
            let block_keys = many
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| "unparsable OpenPGP public key material")?;
            // The raw packets behind the armor, for the exact
            // length check; the armor read above already
            // judged the block's checksum and shape.
            let mut raw = Vec::new();
            pgp::armor::Dearmor::new(block.as_bytes())
                .read_to_end(&mut raw)
                .map_err(|_| "unparsable OpenPGP public key material")?;
            check_exact_key_bytes(&block_keys, raw.len())?;
            keys.extend(block_keys);
        }
        return Ok(keys);
    }
    let bytes = bytes.trim_ascii_end();
    let many = pgp::composed::SignedPublicKey::from_bytes_many(bytes)
        .map_err(|_| "unparsable OpenPGP public key material")?;
    let keys = many
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "unparsable OpenPGP public key material")?;
    check_exact_key_bytes(&keys, bytes.len())?;
    Ok(keys)
}

/// The exact-surface check behind [`parse_pgp_keys`]: the
/// parsed public keys re-serialize to the byte count read,
/// so nothing the parser skipped — a secret-key packet, a
/// trust packet, an unsigned subkey — rides along unjudged.
fn check_exact_key_bytes(
    keys: &[pgp::composed::SignedPublicKey],
    raw_len: usize,
) -> Result<(), &'static str> {
    use pgp::ser::Serialize as _;
    let mut serialized = 0usize;
    for key in keys {
        let mut out = Vec::new();
        key.to_writer(&mut out)
            .map_err(|_| "unparsable OpenPGP public key material")?;
        serialized += out.len();
    }
    if serialized != raw_len {
        return Err("material outside the public keys");
    }
    Ok(())
}

/// Parse every detached OpenPGP signature in signature bytes,
/// armored blocks or binary packets, with the same strictness
/// as [`parse_pgp_keys`]: trailing or corrupt material
/// refuses instead of riding behind a valid first signature,
/// and errors are static generic strings for the same
/// no-echo reason.
fn parse_detached_signatures(
    bytes: &[u8],
) -> Result<Vec<pgp::composed::DetachedSignature>, &'static str> {
    use pgp::composed::Deserializable as _;
    let text = String::from_utf8_lossy(bytes);
    if text.contains("-----BEGIN PGP SIGNATURE-----") {
        let blocks = armor_blocks(&text, "PGP SIGNATURE", false)
            .ok_or("material outside the signature blocks")?;
        let mut signatures = Vec::new();
        for block in &blocks {
            // One block may carry several signature packets
            // (the standard gpg multi-signer shape): collect
            // every item, refuse on any error, so a corrupt
            // or invalid second packet cannot ride behind a
            // valid first one.
            let (many, _headers) =
                pgp::composed::DetachedSignature::from_armor_many(block.as_bytes())
                    .map_err(|_| "unparsable OpenPGP signature material")?;
            for signature in many {
                signatures.push(signature.map_err(|_| "unparsable OpenPGP signature material")?);
            }
        }
        return Ok(signatures);
    }
    let many = pgp::composed::DetachedSignature::from_bytes_many(bytes)
        .map_err(|_| "unparsable OpenPGP signature material")?;
    many.collect::<Result<Vec<_>, _>>()
        .map_err(|_| "unparsable OpenPGP signature material")
}

/// Whether the bytes are a clearsigned message.
fn is_clearsigned(bytes: &[u8]) -> bool {
    String::from_utf8_lossy(bytes)
        .lines()
        .any(|line| line.trim() == "-----BEGIN PGP SIGNED MESSAGE-----")
}

/// The file a detached signature signs: its name minus the
/// signature suffix (`.sig`, `.sign`, `.asc`, `.minisig`),
/// matched case-insensitively like the rest of the view. One
/// derivation for the validator and every loader that supplies
/// the signed bytes — the directory loader, the remote filing
/// view, and the pull-request tree view — so the payload a
/// loader carries is the payload verification judges.
pub fn signed_file_name(name: &str) -> Option<String> {
    [".minisig", ".sign", ".sig", ".asc"]
        .iter()
        .find(|suffix| has_suffix_ci(name, suffix))
        .map(|suffix| name[..name.len() - suffix.len()].to_string())
        .filter(|base| !base.is_empty())
}

/// The compressed forms a detached signature verifies
/// against when the signed file itself is absent, in
/// stock's order.
const COMPRESSED_PAYLOAD_EXTENSIONS: [&str; 4] = ["gz", "bz2", "xz", "zst"];

/// The compressed file names for `payload_name` present in
/// `names`, matched case-insensitively like the rest of
/// the view.
fn compressed_payload_names<'a>(
    names: impl IntoIterator<Item = &'a str>,
    payload_name: &str,
) -> Vec<String> {
    let names: Vec<&str> = names.into_iter().collect();
    // Every case-variant match is judged: matching is
    // case-insensitive, so a second spelling of the same
    // compressed form cannot ride unjudged behind the first.
    COMPRESSED_PAYLOAD_EXTENSIONS
        .iter()
        .flat_map(|extension| {
            let candidate = format!("{payload_name}.{extension}");
            names
                .iter()
                .filter(move |name| name.eq_ignore_ascii_case(&candidate))
                .map(|name| (*name).to_string())
                .collect::<Vec<_>>()
        })
        .collect()
}

/// One payload form a detached signature judges: the
/// signed file's own bytes, or one compressed form of it
/// by name with its bytes. Forms are judged one at a time
/// and dropped, so decompressed streams never accumulate
/// past one bounded stream however many forms are present.
enum PayloadForm<'a> {
    Plain(&'a [u8]),
    Compressed(String, &'a [u8]),
}

/// The payload forms a detached signature judges: the
/// signed file itself when it is in the package, else
/// every compressed form of it present (stock verifies
/// each one). An empty result means no form is present. A
/// present form whose bytes the view does not carry is
/// unjudged, never a pass.
fn signed_payload_forms<'a>(
    package: &'a EffectivePackage,
    payload_name: &str,
) -> Result<Vec<PayloadForm<'a>>, ByteOutcome> {
    if package.names().contains(&payload_name) {
        return match package.file_bytes(payload_name) {
            Some(bytes) => Ok(vec![PayloadForm::Plain(bytes)]),
            None => Err(ByteOutcome::Unjudged(format!(
                "the view carries no bytes for signed file {payload_name}"
            ))),
        };
    }
    let mut forms = Vec::new();
    for name in compressed_payload_names(package.names(), payload_name) {
        let Some(bytes) = package.file_bytes(&name) else {
            return Err(ByteOutcome::Unjudged(format!(
                "the view carries no bytes for signed file {name}"
            )));
        };
        forms.push(PayloadForm::Compressed(name, bytes));
    }
    Ok(forms)
}

/// Why a compressed payload did not decompress: corrupt
/// stream, or a decompressed stream past the bound.
enum DecompressError {
    Corrupt,
    TooLarge,
}

/// Decompress one compressed payload form, bounded: the
/// decompressed stream is judged bytes like any other, so
/// it stops at the snapshot bound instead of expanding
/// without limit behind a small compressed file. Each
/// format goes through its dedicated library; multi-stream
/// gzip, bzip2 and xz read every concatenated stream and
/// refuse trailing garbage, like `zcat`/`bzcat`/`xzcat`, so
/// a second stream cannot ride unjudged behind the first.
fn decompress_payload(name: &str, bytes: &[u8]) -> Result<Vec<u8>, DecompressError> {
    use std::io::Read as _;
    // The snapshot total bound, shared with the loaders:
    // no judged view carries more than this in total.
    const MAX_DECOMPRESSED_PAYLOAD_BYTES: u64 =
        crate::changelog::validate::MAX_SNAPSHOT_TOTAL_BYTES as u64;
    let reader: Box<dyn std::io::Read> = if has_suffix_ci(name, ".gz") {
        Box::new(flate2::read::MultiGzDecoder::new(bytes))
    } else if has_suffix_ci(name, ".bz2") {
        Box::new(bzip2::read::MultiBzDecoder::new(bytes))
    } else if has_suffix_ci(name, ".xz") {
        Box::new(liblzma::read::XzDecoder::new_multi_decoder(bytes))
    } else if has_suffix_ci(name, ".zst") {
        Box::new(zstd::stream::read::Decoder::new(bytes).map_err(|_| DecompressError::Corrupt)?)
    } else {
        return Err(DecompressError::Corrupt);
    };
    let mut payload = Vec::new();
    reader
        .take(MAX_DECOMPRESSED_PAYLOAD_BYTES + 1)
        .read_to_end(&mut payload)
        .map_err(|_| DecompressError::Corrupt)?;
    if payload.len() as u64 > MAX_DECOMPRESSED_PAYLOAD_BYTES {
        return Err(DecompressError::TooLarge);
    }
    Ok(payload)
}

/// The signed payloads among `names`: every listed file a
/// detached signature in the same listing signs, derived from
/// the names alone before any read. A loader carrying file
/// bytes for [`ByteContentValidator`] carries these beside the
/// byte-judged files, so signature verification judges the
/// signed bytes instead of reporting the signed file skipped
/// for want of them. When the signed file itself is absent,
/// its compressed forms present are the payloads judged, so
/// they are derived instead (minisign has no compressed
/// form, like stock). A signature whose payload is not listed
/// in any form derives nothing here — the validator refuses
/// that shape itself.
pub fn signed_payload_names<'a>(names: impl IntoIterator<Item = &'a str>) -> HashSet<String> {
    let names: HashSet<&str> = names.into_iter().collect();
    let mut payloads = HashSet::new();
    for name in &names {
        let Some(payload) = signed_file_name(name) else {
            continue;
        };
        if names.contains(payload.as_str()) {
            payloads.insert(payload);
        } else if !has_suffix_ci(name, ".minisig") {
            payloads.extend(compressed_payload_names(names.iter().copied(), &payload));
        }
    }
    payloads
}

/// The signature/keyring shape rules, judged before
/// verification: empty refuses; private key material
/// refuses; every armored block must close, in order, and
/// any armor prefix that is not a complete known block
/// closing in order refuses; a complete block of a type
/// this check does not classify (a `PGP MESSAGE`) and a
/// `.asc` carrying no armor at all are unjudged (a binary
/// signature under an armor name is not a shape this check
/// classifies). A clean shape then goes to full
/// verification against the keyring in [`SignatureContext`].
fn judge_signature_shape(name: &str, bytes: &[u8]) -> ByteOutcome {
    let keyring = has_suffix_ci(name, ".keyring");
    if bytes_blank(bytes) {
        let (rule, kind) = if keyring {
            ("keyring-empty", "keyring")
        } else {
            ("signature-empty", "signature")
        };
        return ByteOutcome::Findings(vec![Finding::error(
            rule,
            format!("{kind} file {name} is empty"),
        )]);
    }
    if carries_private_key_material(name, bytes) {
        return ByteOutcome::Findings(vec![Finding::error(
            "private-key-material",
            format!("{name} carries private key material"),
        )]);
    }
    // Minisign signatures and keys are comment-plus-base64
    // text, not PGP armor: shape is non-emptiness, and the
    // minisign parser judges the rest during verification.
    if has_suffix_ci(name, ".minisig") {
        return ByteOutcome::Findings(Vec::new());
    }
    let text = String::from_utf8_lossy(bytes);
    match scan_armor_blocks(&text) {
        ArmorScan::Truncated(block) => ByteOutcome::Findings(vec![Finding::error(
            "signature-truncated",
            format!("{name} carries a truncated or unmatched {block} armor block"),
        )]),
        ArmorScan::Unjudged(reason) => ByteOutcome::Unjudged(reason),
        ArmorScan::Clean { saw_known_begin } => {
            if has_suffix_ci(name, ".asc") && !saw_known_begin {
                ByteOutcome::Unjudged("no PGP armor block in an .asc file".to_string())
            } else {
                ByteOutcome::Findings(Vec::new())
            }
        }
    }
}

/// Whether signature or keyring bytes carry private key
/// material on the shallow expected surface: an OpenPGP
/// private/secret key block header, a PEM private-key
/// header, or a minisign secret-key comment line in a
/// keyring or minisig file. The markers are header-shaped,
/// so a clearsigned text discussing private keys — whose
/// armor-shaped lines are dash-escaped — does not match,
/// and a minisign signature's own comment (`signature from
/// minisign secret key`) is not a secret-key file. Binary
/// secret packets carry no marker; the strict keyring parse
/// refuses them as material outside the public keys.
fn carries_private_key_material(name: &str, bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(bytes);
    if text.contains("BEGIN PGP PRIVATE KEY BLOCK")
        || text.contains("BEGIN PGP SECRET KEY BLOCK")
        || text.contains("PRIVATE KEY-----")
    {
        return true;
    }
    (has_suffix_ci(name, ".keyring") || has_suffix_ci(name, ".minisig"))
        && text.lines().any(|line| {
            matches!(
                line.trim(),
                "untrusted comment: minisign secret key"
                    | "untrusted comment: minisign encrypted secret key"
            )
        })
}

/// One armor scan outcome: every block a complete known block
/// closing in order (and whether a known BEGIN was seen, the
/// `.asc` no-armor bound), the block left truncated or
/// unmatched, or why a complete block cannot be classified.
enum ArmorScan {
    Clean { saw_known_begin: bool },
    Truncated(String),
    Unjudged(String),
}

/// The block one armor header names: a classified type, the
/// clearsigned-message header (which no END closes — its
/// signature block follows), or a complete header of a type
/// this check does not classify, by its label.
enum ArmorBlock {
    Known(&'static str),
    SignedMessage,
    Unknown(String),
}

impl ArmorBlock {
    fn label(&self) -> &str {
        match self {
            ArmorBlock::Known(label) => label,
            ArmorBlock::SignedMessage => "PGP SIGNED MESSAGE",
            ArmorBlock::Unknown(label) => label,
        }
    }
}

/// One complete armor header: BEGIN or END, the block it
/// names, and the offset just past the header line's dashes
/// and trailing whitespace.
struct ArmorHeader {
    is_begin: bool,
    block: ArmorBlock,
    end: usize,
}

/// Parse the armor header candidate at a dash run, `None`
/// when the run opens no armor prefix. A candidate is four
/// or more dashes before `BEGIN PGP` / `END PGP` (or before
/// an end-of-file truncation of that keyword): the plausible
/// partial-header shape. A complete header carries exactly
/// five dashes on both sides of a clean type phrase and
/// nothing but whitespace after the closing dashes; anything
/// else — four dashes, a type cut short, a missing closing
/// run — is `Err` with the block label when the phrase names
/// one, plain `PGP` when it does not. The type phrase scan
/// is capped, so a candidate costs bounded work.
fn parse_armor_header(
    text: &str,
    dash_start: usize,
    dash_end: usize,
) -> Option<Result<ArmorHeader, String>> {
    let bytes = text.as_bytes();
    let rest = &text[dash_end..];
    let (is_begin, keyword_len) = if rest.starts_with("BEGIN PGP") {
        (true, "BEGIN PGP".len())
    } else if rest.starts_with("END PGP") {
        (false, "END PGP".len())
    } else if !rest.is_empty() && ("BEGIN PGP".starts_with(rest) || "END PGP".starts_with(rest)) {
        // The file ends inside the keyword itself.
        return Some(Err("PGP".to_string()));
    } else {
        return None;
    };
    let type_start = dash_end + keyword_len;
    if bytes.get(type_start) != Some(&b' ') {
        return Some(Err("PGP".to_string()));
    }
    let phrase_start = type_start + 1;
    let mut at = phrase_start;
    while at < bytes.len()
        && at - phrase_start < 64
        && matches!(bytes[at], b'A'..=b'Z' | b'0'..=b'9' | b' ' | b',' | b'/')
    {
        at += 1;
    }
    let phrase = &text[phrase_start..at];
    let clean = phrase
        .bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_uppercase())
        && phrase
            .bytes()
            .last()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && !phrase.contains("  ");
    let label = if clean {
        format!("PGP {phrase}")
    } else {
        "PGP".to_string()
    };
    if dash_end - dash_start != 5 || !clean || bytes.get(at) != Some(&b'-') {
        return Some(Err(label));
    }
    let mut end = at;
    while bytes.get(end) == Some(&b'-') {
        end += 1;
    }
    if end - at != 5 {
        return Some(Err(label));
    }
    while matches!(bytes.get(end), Some(b' ' | b'\t' | b'\r')) {
        end += 1;
    }
    if end < bytes.len() && bytes[end] != b'\n' {
        return Some(Err(label));
    }
    let block = match phrase {
        "SIGNATURE" => ArmorBlock::Known("PGP SIGNATURE"),
        "PUBLIC KEY BLOCK" => ArmorBlock::Known("PGP PUBLIC KEY BLOCK"),
        "SIGNED MESSAGE" => ArmorBlock::SignedMessage,
        _ => ArmorBlock::Unknown(label),
    };
    Some(Ok(ArmorHeader {
        is_begin,
        block,
        end,
    }))
}

/// Scan the armor blocks in one pass. A keyring may carry
/// several blocks back to back, so presence of one END
/// proves nothing about the last block: the scan walks the
/// headers in textual order, and any `BEGIN PGP` / `END PGP`
/// prefix that is not a complete known block closing in
/// order refuses — a partial header, a BEGIN while a block
/// is open (nested or interleaved armor, or a truncated
/// block ahead of a complete one), an END that does not
/// close the open block (a stray END, or another type's
/// END), a clearsigned header no signature block follows,
/// and a block still open at the end of the file. A complete
/// block of an unclassified type closes in order like any
/// other, then reports unjudged instead of passing. The
/// named type is the block left open, or the stray header's
/// own type when nothing is open.
///
/// The pass is linear: each byte is visited once, dash runs
/// are skipped whole, and a header candidate parses in
/// bounded work, so many-block keyrings cost their size, not
/// its square.
fn scan_armor_blocks(text: &str) -> ArmorScan {
    let bytes = text.as_bytes();
    // The open block's label and whether its type is
    // unclassified.
    let mut open: Option<(String, bool)> = None;
    let mut awaiting_signature = false;
    let mut unknown_seen: Option<String> = None;
    let mut saw_known_begin = false;
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] != b'-' {
            at += 1;
            continue;
        }
        let dash_start = at;
        while bytes.get(at) == Some(&b'-') {
            at += 1;
        }
        if at - dash_start < 4 {
            continue;
        }
        let Some(header) = parse_armor_header(text, dash_start, at) else {
            continue;
        };
        let header = match header {
            Ok(header) => header,
            Err(label) => {
                let block = match open {
                    Some((open_label, _)) => open_label,
                    None if awaiting_signature => "PGP SIGNED MESSAGE".to_string(),
                    None => label,
                };
                return ArmorScan::Truncated(block);
            }
        };
        at = header.end;
        let label = header.block.label().to_string();
        match header.block {
            ArmorBlock::SignedMessage => {
                if let Some((open_label, _)) = open {
                    return ArmorScan::Truncated(open_label);
                }
                if awaiting_signature || !header.is_begin {
                    return ArmorScan::Truncated(label);
                }
                awaiting_signature = true;
                saw_known_begin = true;
            }
            ArmorBlock::Known(_) if header.is_begin => {
                if let Some((open_label, _)) = open {
                    return ArmorScan::Truncated(open_label);
                }
                if awaiting_signature && label != "PGP SIGNATURE" {
                    return ArmorScan::Truncated("PGP SIGNED MESSAGE".to_string());
                }
                awaiting_signature = false;
                saw_known_begin = true;
                open = Some((label, false));
            }
            ArmorBlock::Unknown(_) if header.is_begin => {
                if let Some((open_label, _)) = open {
                    return ArmorScan::Truncated(open_label);
                }
                if awaiting_signature {
                    return ArmorScan::Truncated("PGP SIGNED MESSAGE".to_string());
                }
                open = Some((label, true));
            }
            // An END of a known or unclassified type.
            _ => match open.take() {
                Some((open_label, unknown)) if open_label == label => {
                    if unknown && unknown_seen.is_none() {
                        unknown_seen = Some(label);
                    }
                }
                Some((open_label, _)) => return ArmorScan::Truncated(open_label),
                None if awaiting_signature => {
                    return ArmorScan::Truncated("PGP SIGNED MESSAGE".to_string());
                }
                None => return ArmorScan::Truncated(label),
            },
        }
    }
    if let Some((open_label, _)) = open {
        return ArmorScan::Truncated(open_label);
    }
    if awaiting_signature {
        return ArmorScan::Truncated("PGP SIGNED MESSAGE".to_string());
    }
    if let Some(label) = unknown_seen {
        return ArmorScan::Unjudged(format!(
            "complete {label} armor block is not a signature or keyring shape this check classifies"
        ));
    }
    ArmorScan::Clean { saw_known_begin }
}

impl SourceValidator for ByteContentValidator {
    fn name(&self) -> &'static str {
        "byte-content"
    }

    fn validate(
        &self,
        new_files: &EffectivePackage,
        _base_files: Option<&EffectivePackage>,
        _ctx: ValidationCtx<'_>,
    ) -> Vec<Finding> {
        dedupe_findings(
            byte_outcomes(new_files)
                .iter()
                .flat_map(|(_, outcome)| match outcome {
                    ByteOutcome::Findings(findings) => findings.clone(),
                    ByteOutcome::Unjudged(_) => Vec::new(),
                })
                .collect(),
        )
    }

    fn skipped(
        &self,
        new_files: &EffectivePackage,
        _base_files: Option<&EffectivePackage>,
        _ctx: ValidationCtx<'_>,
    ) -> Vec<String> {
        byte_outcomes(new_files)
            .iter()
            .filter_map(|(name, outcome)| match outcome {
                ByteOutcome::Unjudged(reason) => {
                    Some(format!("skipped: byte-content: {name}: {reason}"))
                }
                ByteOutcome::Findings(_) => None,
            })
            .collect()
    }
}

/// The packages the view's specs build: every spec `Name:` and
/// subpackage, across every `.spec` file. `unjudgeable` names
/// why the set cannot be trusted complete — no spec, a
/// macro-built name, an inexact spec context, duplicate
/// spec copies under one plain name with differing bytes
/// (which copy is effective is ambiguous, so no copy's
/// names are claimed) — so a reference
/// outside the set is then reported skipped, never refused on
/// a set that may be missing the package it names.
/// `multibuild` is candidate-level, not set-level: a name the
/// spec text literally builds judges normally, and only a
/// name outside the set is unjudged, since a `_multibuild`
/// flavour may build it under a suffix the plain names do
/// not carry.
struct BuiltPackages {
    names: HashSet<String>,
    unjudgeable: Option<String>,
    multibuild: bool,
}

fn built_packages(view: &EffectivePackage) -> BuiltPackages {
    let mut names = HashSet::new();
    let mut unjudgeable = None;
    let multibuild = view.names().contains(&"_multibuild");
    let mut saw_spec = false;
    let mut spec_copies: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
    for (file, content) in view.files() {
        if !has_suffix_ci(file, ".spec") {
            continue;
        }
        saw_spec = true;
        match spec_copies.get(file.as_str()) {
            Some(first) if *first != content.as_str() && unjudgeable.is_none() => {
                unjudgeable = Some(format!(
                    "duplicate entries carry the plain name {} with differing bytes, so which copy builds is unjudged",
                    echo_spec_token(file)
                ));
            }
            Some(_) => {}
            None => {
                spec_copies.insert(file.as_str(), content.as_str());
            }
        }
        let parsed = parse_spec(content);
        if parsed.context_inexact && unjudgeable.is_none() {
            unjudgeable = Some(format!(
                "{file} has an inexact spec context, so later subpackages are unjudged"
            ));
        }
        if parsed.name.as_deref().is_none_or(str::is_empty) && unjudgeable.is_none() {
            unjudgeable = Some(format!("{file} carries no Name: tag"));
        }
        if parsed.name_conditional && unjudgeable.is_none() {
            unjudgeable = Some(format!(
                "{file} carries a conditional Name: tag, so which packages it builds is unjudged"
            ));
        }
        let name_ambiguity = deciding_tag_ambiguity(content).name;
        if name_ambiguity.is_ambiguous() && unjudgeable.is_none() {
            unjudgeable = Some(format!(
                "{file} Name: tag {}, so which packages it builds is unjudged",
                name_ambiguity.reason()
            ));
        }
        let mut record = |name: &str, names: &mut HashSet<String>| {
            if name.contains('%') || name.contains('<') {
                if unjudgeable.is_none() {
                    unjudgeable = Some(format!(
                        "{file} builds a macro-named package ({})",
                        echo_spec_token(name)
                    ));
                }
            } else if !name.is_empty() {
                names.insert(name.to_string());
            }
        };
        if let Some(name) = &parsed.name {
            record(name, &mut names);
        }
        for sub in &parsed.subpackages {
            // `parse_spec` expands the `%name` macro as it
            // stands at each `%package` declaration, so a
            // redefinition after the `Name:` tag names the
            // built package it actually builds; a name still
            // macro-bearing here is unjudged, never
            // substituted with the original tag.
            record(sub, &mut names);
        }
    }
    if !saw_spec && unjudgeable.is_none() {
        unjudgeable = Some("the view carries no .spec file".to_string());
    }
    BuiltPackages {
        names,
        unjudgeable,
        multibuild,
    }
}

/// The git-pool spelling equivalence: `+` and `_` name the
/// same package across the OBS and git spellings.
fn git_normalize(name: &str) -> String {
    name.replace('+', "_")
}

/// The `baselibs.conf` check: the upstream `70-baselibs` rule.
/// A package reference naming a package the spec does not build
/// is stale — the server declines the submission over it, so
/// the gate refuses it first, one error per stale name. The
/// judged shapes are every naming form the directive grammar
/// models — bare (a leading `+` allowed), `package <name>`,
/// prefixed, and indented naming — and every `package <name>`
/// segment of a configuration directive. Comments and blank
/// lines are ignored; indented or prefixed directive, filter,
/// and `block!` lines name no built package, and header
/// configuration naming no package (prefixes alone, the
/// `arch <src> <dst>` pair, a `targetname` template, a
/// `targets` declaration) is not a
/// reference. Anything else — a multi-token line naming no
/// plain package, a placeholder or macro name — is reported
/// skipped with its line, never silently passed and never
/// guessed at. A view carrying `baselibs.conf` without
/// its bytes, non-UTF-8 content, and a built-package set that
/// cannot be trusted complete likewise report skipped.
pub struct BaselibsValidator;

/// One baselibs outcome: the findings, and the reasons parts
/// of the file could not be judged. The shared walk behind
/// `validate` and `skipped`, so a reference cannot be both
/// refused and reported unjudged.
fn baselibs_outcome(view: &EffectivePackage) -> (Vec<Finding>, Vec<String>) {
    if !view.names().contains(&"baselibs.conf") {
        return (Vec::new(), Vec::new());
    }
    let Some(bytes) = view.file_bytes("baselibs.conf") else {
        return (
            Vec::new(),
            vec![
                "skipped: baselibs: baselibs.conf: the view carries no bytes for this file"
                    .to_string(),
            ],
        );
    };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return (
            Vec::new(),
            vec![
                "skipped: baselibs: baselibs.conf: content is not UTF-8 text, so package references were not judged"
                    .to_string(),
            ],
        );
    };
    let mut references: Vec<(usize, String)> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    for reference_line in opensuse_spec_model::baselibs::baselibs_package_references(text) {
        use opensuse_spec_model::baselibs::{BaselibsReferenceLine, BaselibsUnjudgedReason};
        match reference_line {
            BaselibsReferenceLine::Reference(reference) => {
                references.push((reference.line, reference.name));
            }
            BaselibsReferenceLine::Unjudged(unjudged) => {
                let line_no = unjudged.line;
                skipped.push(match unjudged.reason {
                    BaselibsUnjudgedReason::PackageSegmentNamesNoPlainPackage => format!(
                        "skipped: baselibs: baselibs.conf:{line_no}: the package segment names no plain package, so it was not judged"
                    ),
                    BaselibsUnjudgedReason::TokensAfterPackageSegment => format!(
                        "skipped: baselibs: baselibs.conf:{line_no}: tokens after the package segment were not judged"
                    ),
                    BaselibsUnjudgedReason::NotPlainPackageName(token) => format!(
                        "skipped: baselibs: baselibs.conf:{line_no}: {} is not a plain package name, so it was not judged",
                        echo_spec_token(&token)
                    ),
                    BaselibsUnjudgedReason::MultiTokenLine => format!(
                        "skipped: baselibs: baselibs.conf:{line_no}: a multi-token line that names no plain package was not judged"
                    ),
                });
            }
        }
    }
    if references.is_empty() {
        return (Vec::new(), skipped);
    }
    let built = built_packages(view);
    if let Some(reason) = built.unjudgeable {
        skipped.push(format!(
            "skipped: baselibs: baselibs.conf: {reason}, so package references were not judged"
        ));
        return (Vec::new(), skipped);
    }
    // The git-pool spelling equivalence applies to built
    // names and references alike: a spec building `libfoo++`
    // builds the `libfoo__` a baselibs reference names.
    let built_normalized: HashSet<String> =
        built.names.iter().map(|name| git_normalize(name)).collect();
    let mut findings = Vec::new();
    // Stale references dedupe under the same equivalence:
    // `libgone++` and `libgone__` are one stale package,
    // refused once.
    let mut seen: HashSet<String> = HashSet::new();
    for (line, name) in &references {
        let normalized = git_normalize(name);
        if built_normalized.contains(&normalized) || !seen.insert(normalized) {
            continue;
        }
        if built.multibuild {
            skipped.push(format!(
                "skipped: baselibs: baselibs.conf:{line}: {} names no package the spec text builds, and _multibuild flavour names are unjudged, so it was not judged",
                echo_spec_token(name)
            ));
            continue;
        }
        findings.push(Finding::error(
            "baselibs-stale-package",
            format!(
                "baselibs.conf:{line}: {} is not a package the spec builds — remove the stale baselibs.conf entry or restore the subpackage",
                echo_spec_token(name)
            ),
        ));
    }
    (findings, skipped)
}

impl SourceValidator for BaselibsValidator {
    fn name(&self) -> &'static str {
        "baselibs"
    }

    fn validate(
        &self,
        new_files: &EffectivePackage,
        _base_files: Option<&EffectivePackage>,
        _ctx: ValidationCtx<'_>,
    ) -> Vec<Finding> {
        baselibs_outcome(new_files).0
    }

    fn skipped(
        &self,
        new_files: &EffectivePackage,
        _base_files: Option<&EffectivePackage>,
        _ctx: ValidationCtx<'_>,
    ) -> Vec<String> {
        baselibs_outcome(new_files).1
    }
}

/// The stale `.changes` check: the upstream
/// `45-stale-changes` rule. A `.changes` file naming no
/// built (sub)package and mentioned by no `Source:` entry
/// refuses — the server declines the submission over it,
/// so the gate refuses it first, one error per stale file.
/// The `+`/`_` spelling equivalence applies to built names
/// and stems alike: a spec building `libfoo++` builds
/// `libfoo__.changes` in the git spelling. A
/// `product_converter` service skips the rule upstream, so
/// the defined services are read from the `_service` bytes
/// the view carries: a proven `product_converter` skips
/// outright, and an unread or unparsable `_service` beside
/// a stale candidate reports skipped, since it could
/// define one. A built-package set that cannot be trusted
/// complete (unread or macro-bearing spec, inexact spec
/// context) likewise reports skipped, as does a stale
/// candidate a `_multibuild` flavour could build. A view
/// carrying no `.spec` file is not judged: the rule names
/// built packages, and a spec-less package builds none
/// here. Unknowns report through `skipped`, never as a
/// pass and never as a refusal on a name nobody judged.
/// The upstream prerequisite stands before the stale loop:
/// with no `.changes` file naming a built (sub)package at
/// all, the rule warns (`stale-changes-no-matching-changes`)
/// and refuses nothing, so the only changelog is never
/// refused as stale; a stray beside a matching file
/// refuses as above.
pub struct StaleChangesValidator;

/// One stale-changes outcome: the findings, and the reasons
/// candidates could not be judged. The shared walk behind
/// `validate` and `skipped`, so a candidate cannot be both
/// refused and reported unjudged.
fn stale_changes_outcome(view: &EffectivePackage) -> (Vec<Finding>, Vec<String>) {
    let mut changes: Vec<&str> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for name in view.names() {
        if has_suffix_ci(name, ".changes") && seen.insert(name) {
            changes.push(name);
        }
    }
    if changes.is_empty() || !view.has_spec() {
        return (Vec::new(), Vec::new());
    }
    // The defined services, or why they are unknown. A
    // proven `product_converter` skips the rule before any
    // built-name judgement, as upstream.
    let mut services_unknown: Option<String> = None;
    if view.has_service_file() {
        match view.file_bytes("_service") {
            None => {
                services_unknown = Some("the view carries no bytes for _service".to_string());
            }
            Some(bytes) => match parse_service_entries(bytes) {
                Ok(services) => {
                    if services
                        .iter()
                        .any(|service| service.name == "product_converter")
                    {
                        return (Vec::new(), Vec::new());
                    }
                }
                Err(reason) => {
                    services_unknown = Some(format!("_service: {reason}"));
                }
            },
        }
    }
    let built = built_packages(view);
    if let Some(reason) = &built.unjudgeable {
        return (
            Vec::new(),
            vec![format!(
                "skipped: stale-changes: {reason}, so stale .changes files were not judged"
            )],
        );
    }
    let sources: Vec<String> = view
        .files()
        .iter()
        .filter(|(name, _content)| has_suffix_ci(name, ".spec"))
        .flat_map(|(_name, content)| parse_spec(content).sources)
        .collect();
    let built_normalized: HashSet<String> =
        built.names.iter().map(|name| git_normalize(name)).collect();
    // The upstream `DO_PASS` prerequisite: the stale loop
    // runs only once some `.changes` file names a built
    // (sub)package. Without one the rule warns and exits
    // successfully — a Source:-mentioned stray does not set
    // the prerequisite. Where a `_multibuild` flavour or an
    // unknown service set could still supply the matching
    // file or the skip, the prerequisite is unjudged and
    // the candidate loop below reports each candidate
    // skipped instead of warning on a guess.
    let matching = changes.iter().any(|name| {
        let stem = &name[..name.len() - ".changes".len()];
        built_normalized.contains(&git_normalize(stem))
    });
    if !matching && services_unknown.is_none() && !built.multibuild {
        return (
            vec![Finding::warning(
                "stale-changes-no-matching-changes",
                "no .changes file names a built (sub)package, so stale .changes files were not judged"
                    .to_string(),
            )],
            Vec::new(),
        );
    }
    let mut findings = Vec::new();
    let mut skipped = Vec::new();
    for name in changes {
        let stem = &name[..name.len() - ".changes".len()];
        if built_normalized.contains(&git_normalize(stem)) {
            continue;
        }
        // A `Source:` entry naming the file exempts it
        // through the shared glob matcher — a macro or URL
        // source exempts its `.changes` file, in the full
        // name and the stem spelling alike.
        if sources
            .iter()
            .any(|source| source_value_matches(source, name) || source_value_matches(source, stem))
        {
            continue;
        }
        if let Some(reason) = &services_unknown {
            skipped.push(format!(
                "skipped: stale-changes: {} names no built (sub)package in the spec text, and the defined services are unknown ({reason}), so a product_converter skip is unjudged and the rule was not judged for it",
                echo_spec_token(name)
            ));
            continue;
        }
        if built.multibuild {
            skipped.push(format!(
                "skipped: stale-changes: {} names no built (sub)package in the spec text, and _multibuild flavour names are unjudged, so the rule was not judged for it",
                echo_spec_token(name)
            ));
            continue;
        }
        findings.push(Finding::error(
            "stale-changes-file",
            format!(
                "{} is not a subpackage changes file, please remove",
                echo_spec_token(name)
            ),
        ));
    }
    (findings, skipped)
}

impl SourceValidator for StaleChangesValidator {
    fn name(&self) -> &'static str {
        "stale-changes"
    }

    fn validate(
        &self,
        new_files: &EffectivePackage,
        _base_files: Option<&EffectivePackage>,
        _ctx: ValidationCtx<'_>,
    ) -> Vec<Finding> {
        stale_changes_outcome(new_files).0
    }

    fn skipped(
        &self,
        new_files: &EffectivePackage,
        _base_files: Option<&EffectivePackage>,
        _ctx: ValidationCtx<'_>,
    ) -> Vec<String> {
        stale_changes_outcome(new_files).1
    }
}

/// The rust `_service` check: the upstream
/// `80-rust-enforce-audit-capability` rule. A spec build-
/// requiring `rust`, `cargo`, `cargo-packaging`, or
/// `rust+cargo` warns when no `_service` file is carried,
/// and any `cargo_vendor` service whose `update` param is
/// set to something other than `true` warns; a missing
/// `update` param counts as true, and `cargo_audit`
/// presence is not judged, matching stock. A spec whose
/// context turns inexact
/// before a rust requirement is read reports skipped, since
/// one may sit in the unread suffix. The deprecated
/// `rust-packaging` requirement is the spec-shape check's
/// refusal and does not trigger this one. Service presence
/// is judged by name, like upstream; the service mode is not judged. A `_service` the
/// view carries without bytes reports skipped; a `_service`
/// that does not parse as the services document refuses,
/// because the cargo_vendor update setting is then unproven — fail
/// closed, never a silent pass. Duplicate spec copies with
/// differing bytes and unread (empty) spec content report
/// skipped: no finding is claimed from an ambiguous copy.
/// A guarded or duplicated Name: does not exempt a spec:
/// the first tag is not proven to be the deciding one. A package proven to carry no
/// rust build requirement is not judged here at all, malformed
/// `_service` included.
pub struct RustServiceValidator;

/// One rust-service outcome: findings and skipped reasons, the
/// shared walk behind `validate` and `skipped`.
fn rust_service_outcome(view: &EffectivePackage) -> (Vec<Finding>, Vec<String>) {
    // The exempt packages upstream names carry no rust
    // sources of their own, so the audit capability is not
    // theirs to configure.
    const EXEMPT: &[&str] = &[
        "cargo-audit-advisory-db",
        "obs-service-cargo_vendor",
        "obs-service-cargo_audit",
    ];
    let mut rust_specs: Vec<&str> = Vec::new();
    // A spec whose context turns inexact before any rust
    // requirement is read may carry one in the unread suffix
    // `parse_spec` stops before: rust cannot be ruled out, so
    // the spec is reported skipped per spec, as
    // `built_packages` reports its inexact specs, never passed
    // silently. A rust requirement in the exact prefix is
    // proven and judged normally, inexact suffix or not.
    let mut skipped: Vec<String> = Vec::new();
    for (name, content) in spec_copies(view) {
        // Duplicate copies with differing bytes, and unread
        // (empty) content: which copy builds, or whether it
        // carries a rust requirement, is unjudged — reported
        // skipped, never a finding claimed from one copy and
        // never a silent pass. Identical copies judge once.
        let Some(content) = content else {
            skipped.push(format!(
                "skipped: rust-service: {name}: duplicate entries carry the plain name with differing bytes, so which copy builds is unjudged"
            ));
            continue;
        };
        if content.is_empty() {
            skipped.push(format!(
                "skipped: rust-service: {name}: the spec content was not read, so a rust build requirement cannot be ruled out"
            ));
            continue;
        }
        let parsed = parse_spec(content);
        // The exemption keys on the deciding Name: a guarded
        // or duplicated first Name is not proven to be the
        // package that builds, so it cannot exempt the spec.
        if !deciding_tag_ambiguity(content).name.is_ambiguous()
            && parsed
                .name
                .as_deref()
                .is_some_and(|name| EXEMPT.contains(&name))
        {
            continue;
        }
        let rust = parsed.build_requires.iter().any(|value| {
            value
                .split(|c: char| c.is_whitespace() || c == ',')
                .any(|token| {
                    ["rust", "cargo", "cargo-packaging", "rust+cargo"]
                        .iter()
                        .any(|name| build_requires_token_names(token, name))
                })
        });
        if rust {
            rust_specs.push(name);
        } else if parsed.context_inexact {
            skipped.push(format!(
                "skipped: rust-service: {name}: inexact spec context, so a rust build requirement in the unread suffix cannot be ruled out"
            ));
        }
    }
    if rust_specs.is_empty() {
        return (Vec::new(), skipped);
    }
    if !view.has_service_file() {
        return (
            rust_specs
                .iter()
                .map(|spec| {
                    Finding::warning(
                        "rust-service-missing",
                        format!(
                            "{spec}: rust build requirement but the package carries no _service file, so cargo services cannot run"
                        ),
                    )
                })
                .collect(),
            skipped,
        );
    }
    let Some(bytes) = view.file_bytes("_service") else {
        skipped.push(
            "skipped: rust-service: _service: the view carries no bytes for this file".to_string(),
        );
        return (Vec::new(), skipped);
    };
    let services = match parse_service_entries(bytes) {
        Ok(services) => services,
        Err(reason) => {
            return (
                vec![Finding::error(
                    "rust-service-unparsable",
                    format!(
                        "_service: {reason}, so the cargo_vendor update setting cannot be judged"
                    ),
                )],
                skipped,
            );
        }
    };
    // Any vendor service with an update param set to
    // something other than true warns: a missing update
    // param defaults to true in stock, one updating vendor
    // service does not cover another that does not update,
    // and inside one service a true beside a false is
    // ambiguous, not updating.
    let vendor_lacks_update = services
        .iter()
        .filter(|service| service.name == "cargo_vendor")
        .any(|service| {
            let mut updates = service.params.iter().filter(|(name, _)| name == "update");
            updates.any(|(_, value)| value.trim() != "true")
        });
    let mut findings = Vec::new();
    for spec in &rust_specs {
        if vendor_lacks_update {
            findings.push(Finding::warning(
                "rust-cargo-vendor-update",
                format!(
                    "{spec}: cargo_vendor service in _service does not update (update is not true)"
                ),
            ));
        }
    }
    (findings, skipped)
}

/// One `<service>` of a `_service` file: its name, its `mode`
/// attribute (`None` when absent — OBS then runs the service
/// server-side), and its `<param>` name/value pairs,
/// entity-resolved. Element and attribute names match exactly
/// and unqualified: a `MODE=` or namespace-qualified attribute
/// is no mode to OBS, so it is no mode here either.
struct ServiceEntry {
    name: String,
    mode: Option<String>,
    params: Vec<(String, String)>,
}

/// Parse a `_service` file into its service entries, strictly:
/// one unqualified `<services>` root, plain `<service>`
/// children, plain `<param>` children holding text. Tokenizing
/// is `quick-xml`'s, configured strict (end names and comments
/// checked, no dangling `&`, no unmatched end tags); comments
/// and processing instructions are ignored, so a commented-out
/// service never counts. Anything else — a DOCTYPE, a
/// namespace-qualified name, a missing service or param name,
/// stray text, a second root, non-UTF-8 content — is an error
/// naming the construct, never a partial list: the caller
/// refuses on it instead of guessing the service state.
fn parse_service_entries(bytes: &[u8]) -> Result<Vec<ServiceEntry>, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "content is not UTF-8 text".to_string())?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    fn echo(name: &str) -> String {
        format!("{:?}", echo_spec_token(name))
    }
    fn attributes(
        start: &quick_xml::events::BytesStart<'_>,
        element: &str,
    ) -> Result<Vec<(String, String)>, String> {
        let mut attrs = Vec::new();
        for attr in start.attributes() {
            let attr = attr.map_err(|err| {
                format!(
                    "bad attribute on <{element}>: {}",
                    echo_spec_token(&err.to_string())
                )
            })?;
            let key = attr.key.as_ref();
            if key == "xmlns" || key.contains(':') {
                return Err(format!(
                    "namespace-qualified attribute {} on <{element}>",
                    echo(key)
                ));
            }
            let value = attr
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .map_err(|err| {
                    format!(
                        "bad value of attribute {} on <{element}>: {}",
                        echo(key),
                        echo_spec_token(&err.to_string())
                    )
                })?
                .into_owned();
            attrs.push((key.to_string(), value));
        }
        Ok(attrs)
    }
    fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
        attrs
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
    #[derive(PartialEq)]
    enum State {
        BeforeRoot,
        InRoot,
        InService,
        InParam,
        AfterRoot,
    }
    let mut reader = quick_xml::reader::Reader::from_str(text);
    {
        let config = reader.config_mut();
        config.trim_text(false);
        config.check_end_names = true;
        config.check_comments = true;
        config.allow_dangling_amp = false;
        config.allow_unmatched_ends = false;
    }
    let mut state = State::BeforeRoot;
    let mut services: Vec<ServiceEntry> = Vec::new();
    let mut current: Option<ServiceEntry> = None;
    let mut param: Option<(String, String)> = None;
    let mut seen_event = false;
    loop {
        let event = reader
            .read_event()
            .map_err(|err| format!("not well-formed XML: {}", echo_spec_token(&err.to_string())))?;
        let first_event = !seen_event;
        seen_event = true;
        let empty_element = matches!(event, quick_xml::events::Event::Empty(_));
        match event {
            quick_xml::events::Event::Eof => {
                return match state {
                    State::AfterRoot => Ok(services),
                    State::BeforeRoot => Err("no <services> root element".to_string()),
                    _ => Err("the document ends inside the <services> root".to_string()),
                };
            }
            quick_xml::events::Event::Decl(decl) => {
                if !first_event {
                    return Err(
                        "an XML declaration stands away from the start of the file".to_string()
                    );
                }
                let version = decl.version().map_err(|err| {
                    format!("bad XML declaration: {}", echo_spec_token(&err.to_string()))
                })?;
                if version != "1.0" {
                    return Err(format!(
                        "XML version {} is not supported: only 1.0",
                        echo(&version)
                    ));
                }
                if let Some(encoding) = decl.encoding() {
                    let encoding = encoding.map_err(|err| {
                        format!("bad XML declaration: {}", echo_spec_token(&err.to_string()))
                    })?;
                    if !encoding.eq_ignore_ascii_case("UTF-8") {
                        return Err(format!(
                            "the XML declaration names encoding {}, not UTF-8",
                            echo(&encoding)
                        ));
                    }
                }
            }
            quick_xml::events::Event::DocType(_) => {
                return Err(
                    "a DOCTYPE stands in the file: its entities could spell a service the file does not plainly carry"
                        .to_string(),
                );
            }
            quick_xml::events::Event::Comment(_) | quick_xml::events::Event::PI(_) => {}
            quick_xml::events::Event::Text(text_event) => {
                let content = text_event.xml10_content();
                match state {
                    State::InParam => {
                        if let Some((_, value)) = param.as_mut() {
                            value.push_str(&content);
                        }
                    }
                    _ if content
                        .chars()
                        .all(|c| matches!(c, ' ' | '\t' | '\r' | '\n')) => {}
                    _ => {
                        return Err(
                            "stray character data stands where only elements belong".to_string()
                        );
                    }
                }
            }
            quick_xml::events::Event::CData(cdata) => {
                let content = cdata.xml10_content();
                match state {
                    State::InParam => {
                        if let Some((_, value)) = param.as_mut() {
                            value.push_str(&content);
                        }
                    }
                    _ if content
                        .chars()
                        .all(|c| matches!(c, ' ' | '\t' | '\r' | '\n')) => {}
                    _ => {
                        return Err(
                            "stray character data stands where only elements belong".to_string()
                        );
                    }
                }
            }
            quick_xml::events::Event::GeneralRef(reference) => {
                let spelled = format!("&{};", reference.xml10_content());
                let resolved = quick_xml::escape::unescape_with(&spelled, |entity| {
                    quick_xml::escape::resolve_xml_entity(entity)
                })
                .map_err(|err| {
                    format!(
                        "bad entity reference {}: {}",
                        echo(&spelled),
                        echo_spec_token(&err.to_string())
                    )
                })?;
                match state {
                    State::InParam => {
                        if let Some((_, value)) = param.as_mut() {
                            value.push_str(&resolved);
                        }
                    }
                    _ if resolved
                        .chars()
                        .all(|c| matches!(c, ' ' | '\t' | '\r' | '\n')) => {}
                    _ => {
                        return Err(
                            "stray character data stands where only elements belong".to_string()
                        );
                    }
                }
            }
            quick_xml::events::Event::Start(start) | quick_xml::events::Event::Empty(start) => {
                let empty = empty_element;
                let name_binding = start.name();
                let name = name_binding.as_ref();
                match state {
                    State::BeforeRoot => {
                        if name != "services" {
                            return Err(format!(
                                "the root element is <{}>, not <services>",
                                echo(name)
                            ));
                        }
                        attributes(&start, name)?;
                        state = if empty {
                            State::AfterRoot
                        } else {
                            State::InRoot
                        };
                    }
                    State::InRoot => {
                        if name != "service" {
                            return Err(format!(
                                "the root carries a <{}> element, not a plain <service>",
                                echo(name)
                            ));
                        }
                        let attrs = attributes(&start, name)?;
                        let Some(service_name) =
                            attr(&attrs, "name").filter(|name| !name.is_empty())
                        else {
                            return Err("a <service> carries no name".to_string());
                        };
                        let entry = ServiceEntry {
                            name: service_name.to_string(),
                            mode: attr(&attrs, "mode").map(str::to_string),
                            params: Vec::new(),
                        };
                        if empty {
                            services.push(entry);
                        } else {
                            current = Some(entry);
                            state = State::InService;
                        }
                    }
                    State::InService => {
                        if name != "param" {
                            return Err(format!(
                                "a <service> carries a <{}> element, not a plain <param>",
                                echo(name)
                            ));
                        }
                        let attrs = attributes(&start, name)?;
                        let Some(param_name) = attr(&attrs, "name").filter(|name| !name.is_empty())
                        else {
                            return Err("a <param> carries no name".to_string());
                        };
                        if empty {
                            if let Some(entry) = current.as_mut() {
                                entry.params.push((param_name.to_string(), String::new()));
                            }
                        } else {
                            param = Some((param_name.to_string(), String::new()));
                            state = State::InParam;
                        }
                    }
                    State::InParam => {
                        return Err(format!(
                            "a <param> carries a <{}> element: a parameter value is text",
                            echo(name)
                        ));
                    }
                    State::AfterRoot => {
                        return Err(format!(
                            "a <{}> element stands after the <services> root",
                            echo(name)
                        ));
                    }
                }
            }
            quick_xml::events::Event::End(end) => {
                let name = end.name().as_ref().to_string();
                match (&state, name.as_str()) {
                    (State::InRoot, "services") => state = State::AfterRoot,
                    (State::InService, "service") => {
                        if let Some(entry) = current.take() {
                            services.push(entry);
                        }
                        state = State::InRoot;
                    }
                    (State::InParam, "param") => {
                        if let Some(param) = param.take()
                            && let Some(entry) = current.as_mut()
                        {
                            entry.params.push(param);
                        }
                        state = State::InService;
                    }
                    _ => {
                        return Err(format!("unexpected closing tag </{}>", echo(&name)));
                    }
                }
            }
        }
    }
}

impl SourceValidator for RustServiceValidator {
    fn name(&self) -> &'static str {
        "rust-service"
    }

    fn validate(
        &self,
        new_files: &EffectivePackage,
        _base_files: Option<&EffectivePackage>,
        _ctx: ValidationCtx<'_>,
    ) -> Vec<Finding> {
        rust_service_outcome(new_files).0
    }

    fn skipped(
        &self,
        new_files: &EffectivePackage,
        _base_files: Option<&EffectivePackage>,
        _ctx: ValidationCtx<'_>,
    ) -> Vec<String> {
        rust_service_outcome(new_files).1
    }
}

/// What a listing's `_service:*` entries are. In an OBS
/// listing (and a local checkout of one) they are the stored
/// output of the services `_service` defines; in a git tree
/// any `_service:*` file is generated output committed to the
/// checkout, defined service or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceListingKind {
    /// An OBS source listing: generated entries are stored
    /// service output, judged against the defined services.
    Obs,
    /// A git tree listing: generated entries are committed
    /// files, stray whatever `_service` defines.
    GitTree,
}

/// The `_service` modes a submission may carry. Any other
/// mode — including an absent mode, which runs the service
/// server-side by default — is declined by Factory's source
/// check.
pub const SUBMISSION_SERVICE_MODES: &[&str] = &["localonly", "disabled", "buildtime", "manual"];

/// The consumer policy one `_service` judgement runs under:
/// the listing kind the generated entries judge by, and the
/// mode allowlist a service may carry. The grammar — the
/// `_service` document, the mode token, the generated-entry
/// naming — is the validator's; which modes a submission may
/// carry and how stray generated files judge per listing kind
/// is the consumer's call, named here instead of re-derived
/// per consumer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServicePolicy<'a> {
    /// The listing the generated `_service:*` entries stand in.
    pub listing: ServiceListingKind,
    /// The modes a service may carry, or `None` when the
    /// consumer does not judge modes at all: a devel or home
    /// listing may legitimately carry server-side services,
    /// and only a Factory submission declines them. Under an
    /// allowlist an absent mode is in no list, so it refuses.
    pub allowed_modes: Option<&'a [&'a str]>,
}

impl ServicePolicy<'_> {
    /// The submission policy: the Factory allowlist
    /// ([`SUBMISSION_SERVICE_MODES`]) over the named listing.
    pub fn submission(listing: ServiceListingKind) -> Self {
        ServicePolicy {
            listing,
            allowed_modes: Some(SUBMISSION_SERVICE_MODES),
        }
    }

    /// The listing-only policy: stray generated files and a
    /// malformed `_service` judge, modes do not.
    pub fn listing_only(listing: ServiceListingKind) -> Self {
        ServicePolicy {
            listing,
            allowed_modes: None,
        }
    }
}

/// One service-generated listing entry split into its parts:
/// `_service:<service>:<file>` is `(service, file)`. Both
/// fields must stand: `_service::foo` names no service and
/// `_service:obs_scm:` names no output, so neither is
/// generated output. The literal generated-entry grammar,
/// shared by every consumer instead of re-derived per view.
pub fn generated_service_entry(name: &str) -> Option<(&str, &str)> {
    let rest = name.strip_prefix("_service:")?;
    let (service, file) = rest.split_once(':')?;
    (!service.is_empty() && !file.is_empty()).then_some((service, file))
}

/// One `_service` listing judgement: the proven findings, the
/// rules the inputs could not judge (each named — unread
/// `_service` bytes, a generated entry whose defined services
/// are unknown), the defined service names (`None` when they
/// cannot be known — bytes unread or malformed — so dependent
/// rules read unknown instead of guessing), and every
/// `cargo_vendor` `update` parameter value, trimmed, in file
/// order across every such service. Empty findings and empty
/// unknowns is the only pass.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ServiceJudgement {
    /// Problems proven on the exact names and bytes read.
    pub findings: Vec<Finding>,
    /// Rules that could not run over these inputs, named.
    pub unknowns: Vec<String>,
    /// The services `_service` defines, or `None` when unknown.
    pub defined: Option<BTreeSet<String>>,
    /// Every `cargo_vendor` `update` parameter value, trimmed.
    pub cargo_vendor_updates: Vec<String>,
}

/// Judge one listing's `_service` file and generated entries
/// under `policy`: each service's mode against the allowlist
/// (an absent mode runs server-side and refuses), and each
/// generated `_service:*` entry by listing kind — stored
/// output of a defined service in an OBS listing, stray
/// committed output in a git tree. `names` is the raw listing
/// (generated entries under their `_service:*` names, never
/// expanded plain); `service_bytes` is the `_service` content
/// the caller read, `None` when the listing names `_service`
/// but its bytes were not read — modes and the defined set
/// then read unknown, never a pass. Bytes for a listing that
/// names no `_service` judge nothing: the listing is the
/// evidence, not the caller's read cache. Malformed `_service`
/// bytes refuse on the exact bytes read, and the defined set
/// stays unknown beside the refusal: a malformed element
/// could define a service the well-formed ones do not name.
/// A listing with no `_service` defines no services, so every
/// generated entry is stray.
pub fn judge_service_listing<'a>(
    names: impl IntoIterator<Item = &'a str>,
    service_bytes: Option<&[u8]>,
    policy: ServicePolicy<'_>,
) -> ServiceJudgement {
    let names: Vec<&str> = names.into_iter().collect();
    let mut judgement = ServiceJudgement::default();
    if !names.contains(&"_service") {
        judgement.defined = Some(BTreeSet::new());
    } else {
        match service_bytes {
            None => {
                judgement.unknowns.push(
                    "the _service bytes were not read, so its modes are unjudged".to_string(),
                );
            }
            Some(bytes) => match parse_service_entries(bytes) {
                Err(reason) => {
                    judgement.findings.push(Finding::error(
                        "service-file-malformed",
                        format!("_service is not a well-formed services document: {reason}"),
                    ));
                }
                Ok(services) => {
                    let mut defined = BTreeSet::new();
                    for service in &services {
                        defined.insert(service.name.clone());
                        if service.name == "cargo_vendor" {
                            // Every update parameter of every
                            // cargo_vendor service, in file
                            // order: an empty value is a set
                            // parameter that is not true, never
                            // an absent (default-true) one.
                            judgement.cargo_vendor_updates.extend(
                                service
                                    .params
                                    .iter()
                                    .filter(|(name, _)| name == "update")
                                    .map(|(_, value)| value.trim().to_string()),
                            );
                        }
                        if let Some(allowed) = policy.allowed_modes {
                            let allowance = if allowed.is_empty() {
                                "no modes are allowed in a submission".to_string()
                            } else {
                                format!("only {} are allowed in a submission", allowed.join(", "))
                            };
                            match &service.mode {
                                Some(mode) if allowed.contains(&mode.as_str()) => {}
                                Some(mode) => judgement.findings.push(Finding::error(
                                    "service-mode-not-allowed",
                                    format!(
                                        "service {} runs with mode {:?}; {allowance}",
                                        echo_spec_token(&service.name),
                                        echo_spec_token(mode)
                                    ),
                                )),
                                None => judgement.findings.push(Finding::error(
                                    "service-mode-not-allowed",
                                    format!(
                                        "service {} names no mode, so it runs server-side by default; {allowance}",
                                        echo_spec_token(&service.name)
                                    ),
                                )),
                            }
                        }
                    }
                    judgement.defined = Some(defined);
                }
            },
        }
    }
    // Stray generated files, by listing kind. A git tree
    // proves every generated entry stray whatever `_service`
    // defines or fails to define; an OBS listing judges each
    // entry against the defined set, and an unknown defined
    // set leaves the entries unjudged, never passed.
    // One voice per distinct generated entry: a view carrying
    // a name twice proves one stray file, not two.
    let mut seen_generated: HashSet<&str> = HashSet::new();
    let generated: Vec<&str> = names
        .iter()
        .copied()
        .filter(|name| name.starts_with("_service:") && seen_generated.insert(name))
        .collect();
    if policy.listing == ServiceListingKind::GitTree {
        for name in generated {
            judgement.findings.push(Finding::error(
                "generated-service-file-stray",
                format!(
                    "{} is a generated _service file committed to the checkout",
                    echo_spec_token(name)
                ),
            ));
        }
        judgement.findings = dedupe_findings(judgement.findings);
        return judgement;
    }
    if generated.is_empty() {
        judgement.findings = dedupe_findings(judgement.findings);
        return judgement;
    }
    let Some(defined) = &judgement.defined else {
        judgement.unknowns.push(
            "generated _service:* files are present but the defined services are unknown"
                .to_string(),
        );
        return judgement;
    };
    for name in generated {
        match generated_service_entry(name) {
            Some((service, _file)) => {
                if !defined.contains(service) {
                    judgement.findings.push(Finding::error(
                        "generated-service-file-stray",
                        format!(
                            "{} is generated output of service {}, which _service does not define",
                            echo_spec_token(name),
                            echo_spec_token(service)
                        ),
                    ));
                }
            }
            None => judgement.findings.push(Finding::error(
                "generated-service-file-stray",
                format!(
                    "{} is a generated _service file naming no service output",
                    echo_spec_token(name)
                ),
            )),
        }
    }
    judgement.findings = dedupe_findings(judgement.findings);
    judgement
}

/// The `_service` mode and stray-generated-file check: every
/// service mode outside the run context's allowlist — an
/// absent mode runs server-side — and every stray generated
/// `_service:*` file for the context's listing kind refuses,
/// through [`judge_service_listing`] over the view's raw
/// names and `_service` bytes. A view carrying `_service`
/// without bytes, and generated entries whose defined
/// services are unknown, report skipped; a run context naming
/// no service policy reports skipped over a view carrying
/// `_service` or generated entries. Never a silent pass.
pub struct ServiceModeValidator;

/// One service-mode outcome: findings and skipped reasons, the
/// shared walk behind `validate` and `skipped`.
fn service_mode_outcome(
    view: &EffectivePackage,
    ctx: ValidationCtx<'_>,
) -> (Vec<Finding>, Vec<String>) {
    let relevant = view.has_service_file()
        || view
            .names()
            .iter()
            .any(|name| name.starts_with("_service:"));
    let Some(policy) = ctx.service_policy else {
        if relevant {
            return (
                Vec::new(),
                vec![
                    "skipped: service-mode: no service listing policy in the run context, so the registry arm did not judge _service modes or generated _service:* files"
                        .to_string(),
                ],
            );
        }
        return (Vec::new(), Vec::new());
    };
    let judgement = judge_service_listing(view.names(), view.file_bytes("_service"), policy);
    let skipped = judgement
        .unknowns
        .iter()
        .map(|unknown| format!("skipped: service-mode: {unknown}"))
        .collect();
    (judgement.findings, skipped)
}

impl SourceValidator for ServiceModeValidator {
    fn name(&self) -> &'static str {
        "service-mode"
    }

    fn validate(
        &self,
        new_files: &EffectivePackage,
        _base_files: Option<&EffectivePackage>,
        ctx: ValidationCtx<'_>,
    ) -> Vec<Finding> {
        service_mode_outcome(new_files, ctx).0
    }

    fn skipped(
        &self,
        new_files: &EffectivePackage,
        _base_files: Option<&EffectivePackage>,
        ctx: ValidationCtx<'_>,
    ) -> Vec<String> {
        service_mode_outcome(new_files, ctx).1
    }
}

/// One defined patch of a spec: its number, the file it names,
/// and whether a `%patchlist` entry defined it (the message
/// names the definition site).
struct PatchDef {
    number: u32,
    value: String,
    from_list: bool,
}

/// The patches an auto form applies: every defined patch, the
/// `-m`/`-M` ranges, and the positional numbers of
/// `%autopatch 1 3`. One shape for the live, commented-out,
/// macro-mentioned, and function-mentioned auto forms, so they
/// cannot drift.
#[derive(Default)]
struct PatchAuto {
    all: bool,
    ranges: Vec<(u32, u32)>,
    numbers: HashSet<u32>,
}

impl PatchAuto {
    fn applies(&self, number: u32) -> bool {
        self.all
            || self.numbers.contains(&number)
            || self
                .ranges
                .iter()
                .any(|(low, high)| *low <= number && number <= *high)
    }

    fn merge(&mut self, other: PatchAuto) {
        self.all |= other.all;
        self.ranges.extend(other.ranges);
        self.numbers.extend(other.numbers);
    }
}

/// The patch facts of one spec, from a line scan: definitions,
/// applications, and the shapes the scan cannot judge. A patch
/// application inside `%if` counts as applied: the condition is
/// not evaluated, the same stance the `Requires:` scan takes.
#[derive(Default)]
struct PatchScan {
    defs: Vec<PatchDef>,
    applied: HashSet<u32>,
    commented: HashSet<u32>,
    /// Applications inside a macro definition body.
    macro_mentioned: HashSet<u32>,
    /// Applications inside a shell function body.
    function_mentioned: HashSet<u32>,
    /// Live `%autosetup` (without `-N`), `%autopatch`, and
    /// `BuildSystem:` applications.
    auto: PatchAuto,
    /// The same auto forms commented out: a deliberate disable
    /// warns instead of refusing.
    commented_auto: PatchAuto,
    /// The same auto forms inside a macro definition: the
    /// expansion cannot be judged here, so it warns.
    macro_auto: PatchAuto,
    /// The same auto forms inside a shell function: the body
    /// may or may not be called, so it warns.
    function_auto: PatchAuto,
    /// Why the scan cannot judge this spec, when it cannot: a
    /// macro or out-of-range patch number, a `%{patches}`
    /// expansion, or an `%include` whose definitions live
    /// outside the view. Every distinct reason reports, never
    /// only the last one seen.
    unjudgeable: Vec<&'static str>,
    /// Definitions may hide outside the view (an `%include`, a
    /// macro-numbered definition), so a referenced number may
    /// be defined there: undefined errors suppress.
    hidden_defs: bool,
}

impl PatchScan {
    fn auto_applies(&self, number: u32) -> bool {
        self.auto.applies(number)
    }

    fn add_unjudgeable(&mut self, reason: &'static str) {
        if !self.unjudgeable.contains(&reason) {
            self.unjudgeable.push(reason);
        }
    }
}

/// Which part of a spec the patch scan is in: definitions live in
/// the preamble, applications in script sections, prose sections
/// carry neither, and a `%patchlist` section defines by listing.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PatchSection {
    Preamble,
    Script,
    Prose,
    PatchList,
    SourceList,
}

/// The section kind a directive opens, or `None` for a directive
/// that opens no section. `%package` returns to a tag preamble.
/// The classification is the spec model's exact
/// case-insensitive one, so an uppercase `%PREP` opens the
/// script section here exactly as it ends the preamble in
/// `parse_spec`, and a junk `%filetrigger` suffix opens
/// nothing. `%changelog` opens no patch section: the scans
/// stop at it before asking.
fn patch_section(token: &str) -> Option<PatchSection> {
    match SectionKind::classify(token)? {
        SectionKind::Package => Some(PatchSection::Preamble),
        SectionKind::Prep
        | SectionKind::GenerateBuildRequires
        | SectionKind::Conf
        | SectionKind::Build
        | SectionKind::Install
        | SectionKind::Check
        | SectionKind::Clean
        | SectionKind::Pre
        | SectionKind::Post
        | SectionKind::PreUn
        | SectionKind::PostUn
        | SectionKind::PreTrans
        | SectionKind::PostTrans
        | SectionKind::PreUnTrans
        | SectionKind::PostUnTrans
        | SectionKind::VerifyScript
        | SectionKind::Trigger
        | SectionKind::TriggerIn
        | SectionKind::TriggerUn
        | SectionKind::TriggerPostUn
        | SectionKind::TriggerPreIn
        | SectionKind::FileTrigger
        | SectionKind::FileTriggerIn
        | SectionKind::FileTriggerUn
        | SectionKind::FileTriggerPostUn
        | SectionKind::TransFileTrigger
        | SectionKind::TransFileTriggerIn
        | SectionKind::TransFileTriggerUn
        | SectionKind::TransFileTriggerPostUn => Some(PatchSection::Script),
        SectionKind::Description
        | SectionKind::Files
        | SectionKind::SePolicy
        | SectionKind::End => Some(PatchSection::Prose),
        SectionKind::PatchList => Some(PatchSection::PatchList),
        SectionKind::SourceList => Some(PatchSection::SourceList),
        SectionKind::Changelog => None,
        // A section kind added after this match was written
        // is prose to the patch scan — neither definitions
        // nor applications are read from it — until it is
        // classified here deliberately.
        _ => Some(PatchSection::Prose),
    }
}

/// Whether a token is a macro definition directive
/// (`%define` / `%global`), exact and exact-case like rpm
/// (`%DEFINE` / `%GLOBAL` define nothing) and like every
/// parser-directive read in the model.
fn is_define_token(token: &str) -> bool {
    matches!(
        ParserDirectiveKind::classify(token),
        Some(ParserDirectiveKind::Define | ParserDirectiveKind::Global)
    )
}

/// Whether a line is a macro definition, judged by the
/// typed reader so option-bearing and glued spellings
/// (`%define -e name body`, `%define-eg name body`) count
/// like the plain form; a malformed define token still
/// counts, its body is no plain command text either.
fn is_define_line(trimmed: &str) -> bool {
    parse_macro_definition(trimmed).is_some() || is_define_token(first_token(trimmed))
}

/// Whether a token is the `%changelog` section directive,
/// exact and case-insensitive.
fn is_changelog_token(token: &str) -> bool {
    SectionKind::classify(token) == Some(SectionKind::Changelog)
}

/// A `Patch:` / `PatchN:` definition line: the number (bare
/// `Patch:` is Patch0) and the file it names, or the reason a
/// definition-shaped line cannot be judged — a macro number
/// (`Patch%{n}:`, `Patch1%{n}:`) or a number beyond `u32` is a
/// definition the scan cannot number, never a silently
/// invisible one.
enum PatchDefinition {
    Defined(u32, String),
    Unjudgeable(&'static str),
}

fn patch_definition(line: &str) -> Option<PatchDefinition> {
    let definition = numbered_tag_definition(line, "Patch")?;
    let number = match definition.number {
        TagNumber::Macro => {
            return Some(PatchDefinition::Unjudgeable("a macro patch number"));
        }
        TagNumber::Bare => 0,
        TagNumber::Numbered(digits) => match digits.parse() {
            Ok(number) => number,
            Err(_) => {
                return Some(PatchDefinition::Unjudgeable("a patch number out of range"));
            }
        },
    };
    // An empty numbered definition is a definition with no
    // file, like the bare empty form: it reports, never
    // silently passes.
    let value = first_token(definition.value);
    Some(PatchDefinition::Defined(number, value.to_string()))
}

/// A patch number token: the number, or why it cannot be
/// judged — all digits beyond `u32` is out of range, anything
/// else is a macro expansion.
fn patch_number(text: &str) -> Result<u32, &'static str> {
    text.parse().map_err(|_| {
        if !text.is_empty() && text.chars().all(|c| c.is_ascii_digit()) {
            "a patch number out of range"
        } else {
            "a macro patch number"
        }
    })
}

/// Split one spec line into shell commands: token lists split
/// at command separators (`;`, `|`, `&`, parentheses, braces),
/// with `=`, backticks, and commas as token delimiters and a
/// `#` at a word start ending the line as a comment. The scan
/// is shell-lexical, not a punctuation split: single/double
/// quote state and backslash escapes suppress separator and
/// comment meaning (`echo "; %patch0"` is echo text,
/// `echo '#'; %patch0` still applies), a quoted token still
/// reads as its text (`'%autopatch'`), and a redirection
/// operator consumes its target (`%patch >2` is bare Patch0,
/// `%autosetup >-N` carries no `-N`), fd-dup forms included.
/// Macro expansions stay one token (`%{P:0}`, `%patch%{n}`,
/// `%(...)`): separators inside them are macro text, not
/// shell. One tokenizer for script, macro, and comment
/// application reading, so an attached separator
/// (`%autopatch;echo`, `%patch 1;echo`) and a compound line
/// (`%setup -q; %patch0`) read the same in all three.
/// One shell command: its tokens and its redirection targets,
/// kept apart — a target is never an option-tail token
/// (`%patch >2` is bare Patch0), but `patch -p1 < %{P:0}`
/// applies through its target.
struct ShellCommand<'a> {
    tokens: Vec<&'a str>,
    /// Redirection targets other than a plain `<` input: an
    /// expansion there names a file the command writes, never
    /// a patch it applies.
    targets: Vec<&'a str>,
    /// Plain `<` input targets: `patch -p1 < %{P:0}` applies
    /// through its input, `patch -p1 > %{P:0}` does not.
    input_targets: Vec<&'a str>,
}

fn shell_commands(line: &str) -> (Vec<ShellCommand<'_>>, bool) {
    /// One command-list context: the line itself, or a
    /// command frame (`$(...)`, `<(...)`) nested in it.
    /// Entering a command frame suspends the outer
    /// context; its closer resumes it, so the frame
    /// start is a command position and the outer token
    /// stream continues after it.
    #[derive(Default)]
    struct Ctx<'a> {
        command: Vec<&'a str>,
        targets: Vec<&'a str>,
        input_targets: Vec<&'a str>,
        token_start: Option<usize>,
        target_token: bool,
        target_input: bool,
        pending_input: bool,
        expect_target: bool,
    }

    fn flush_token<'a>(line: &'a str, ctx: &mut Ctx<'a>, end: usize, drop_fd: bool) {
        if let Some(start) = ctx.token_start.take() {
            let token = line[start..end].trim_matches(|c| c == '\'' || c == '"');
            // A digit run attached to a redirection is its file
            // descriptor (`2>log`), never a positional patch
            // number, and a redirection target is consumed by
            // its operator, never an option-tail token.
            if !token.is_empty() && !(drop_fd && token.chars().all(|c| c.is_ascii_digit())) {
                if ctx.target_token && ctx.target_input {
                    ctx.input_targets.push(token);
                } else if ctx.target_token {
                    ctx.targets.push(token);
                } else {
                    ctx.command.push(token);
                }
            }
        }
        ctx.target_token = false;
        ctx.target_input = false;
    }

    fn flush_command<'a>(commands: &mut Vec<ShellCommand<'a>>, ctx: &mut Ctx<'a>) {
        if !ctx.command.is_empty() {
            commands.push(ShellCommand {
                tokens: std::mem::take(&mut ctx.command),
                targets: std::mem::take(&mut ctx.targets),
                input_targets: std::mem::take(&mut ctx.input_targets),
            });
        } else {
            ctx.targets.clear();
            ctx.input_targets.clear();
        }
    }

    let chars: Vec<(usize, char)> = line.char_indices().collect();
    let mut commands = Vec::new();
    let mut ctxs: Vec<Ctx<'_>> = vec![Ctx::default()];
    // Shell-stack depth after each command frame this
    // scan entered, so its own closer (not a plain
    // subshell's) resumes the outer context.
    let mut command_frame_depths: Vec<usize> = Vec::new();
    // The shared scanner-state model: macro spans, the
    // span-scoped quote decision, escapes, comments, and
    // typed shell frame kinds read the same here as in
    // every other scan.
    let mut scanner = ScannerState::span();
    let mut i = 0;
    while i < chars.len() {
        let (at, c) = chars[i];
        let was_in_macro = scanner.in_macro() && !scanner.in_plain_nested();
        let kind_before = scanner.shell_kind();
        let frames_before = scanner.shell_frame_count();
        let word_frame = kind_before.is_some_and(|kind| kind.is_word());
        if ctxs.last().expect("outer context").expect_target
            && !was_in_macro
            && !word_frame
            && !scanner.quote_open()
            && !scanner.is_escaped()
        {
            let ctx = ctxs.last_mut().expect("outer context");
            if c.is_whitespace() {
                i += 1;
                continue;
            }
            if c == '#' {
                break;
            }
            if !matches!(c, ';' | '|' | '&' | '(' | ')' | '{' | '}') {
                ctx.target_token = true;
                ctx.target_input = ctx.pending_input;
            }
            ctx.expect_target = false;
        }
        // A comment starts only where a token could start:
        // no token is open and the scanner's delimiter class
        // starts a word here, so a `#` attached to a brace
        // or an expansion closer is token text.
        scanner.at_word_start =
            ctxs.last().expect("outer context").token_start.is_none() && scanner.at_word_start;
        match scanner.step(
            c,
            &line[at + c.len_utf8()..],
            chars.get(i + 1).map(|(_, next)| *next),
        ) {
            ScanStep::Comment => break,
            ScanStep::MacroOpen => {
                let ctx = ctxs.last_mut().expect("outer context");
                if ctx.token_start.is_none() {
                    ctx.token_start = Some(at);
                }
                i += 2;
                continue;
            }
            ScanStep::EscapedPercent => {
                // A literal percent segment is token text;
                // the brace after it opens nothing.
                let ctx = ctxs.last_mut().expect("outer context");
                if ctx.token_start.is_none() {
                    ctx.token_start = Some(at);
                }
                i += 2;
                continue;
            }
            ScanStep::ShellOpen(ShellKind::Command) => {
                // A command frame starts a command
                // position: suspend the outer context and
                // judge its contents as commands.
                let ctx = ctxs.last_mut().expect("outer context");
                flush_token(line, ctx, at, false);
                command_frame_depths.push(scanner.shell_frame_count());
                ctxs.push(Ctx::default());
                i += 2;
                continue;
            }
            ScanStep::ShellOpen(_) => {
                // A word/array frame is token text; its
                // contents carry no command state.
                let ctx = ctxs.last_mut().expect("outer context");
                if ctx.token_start.is_none() {
                    ctx.token_start = Some(at);
                }
                i += 2;
                continue;
            }
            ScanStep::PlainMacroOpen => {
                // A macro opened inside a plain-quote segment
                // judges as its own macro command; the inert
                // segment text before it is a separate command.
                let ctx = ctxs.last_mut().expect("outer context");
                flush_token(line, ctx, at, false);
                flush_command(&mut commands, ctx);
                ctx.token_start = Some(at);
                i += 2;
                continue;
            }
            ScanStep::PlainMacroClose => {
                // The nested macro token ends at its closer;
                // the plain segment after it is inert text in
                // a separate command.
                let ctx = ctxs.last_mut().expect("outer context");
                flush_token(line, ctx, at + c.len_utf8(), false);
                flush_command(&mut commands, ctx);
                i += 1;
                continue;
            }
            ScanStep::Inert => {
                // Quoted or escaped text is token text, never
                // a separator or comment start.
                let ctx = ctxs.last_mut().expect("outer context");
                if ctx.token_start.is_none() {
                    ctx.token_start = Some(at);
                }
                i += 1;
                continue;
            }
            ScanStep::Delimiter | ScanStep::Text if was_in_macro => {
                // Macro text: the span ends where the shared
                // model says, and its contents are one token.
                i += 1;
                continue;
            }
            ScanStep::Delimiter if word_frame => {
                // A delimiter inside (or closing) a
                // word/array frame is token text.
                let ctx = ctxs.last_mut().expect("outer context");
                if ctx.token_start.is_none() {
                    ctx.token_start = Some(at);
                }
                i += 1;
                continue;
            }
            ScanStep::Delimiter => {
                let ctx = ctxs.last_mut().expect("outer context");
                flush_token(line, ctx, at, false);
                flush_command(&mut commands, ctx);
                // The closer of a command frame this scan
                // entered resumes the outer context.
                if command_frame_depths.last() == Some(&frames_before)
                    && scanner.shell_frame_count() + 1 == frames_before
                    && ctxs.len() > 1
                {
                    command_frame_depths.pop();
                    ctxs.pop();
                }
                i += 1;
                continue;
            }
            ScanStep::Text if word_frame => {
                // Separator, whitespace, and redirection
                // inside a word/array frame are token text.
                let ctx = ctxs.last_mut().expect("outer context");
                if ctx.token_start.is_none() {
                    ctx.token_start = Some(at);
                }
                i += 1;
                continue;
            }
            ScanStep::Text => {}
        }
        if c == '<' || c == '>' {
            let ctx = ctxs.last_mut().expect("outer context");
            // A digit token attached to the operator is its
            // fd (`2<file`); `-p1<file` is a strip count and a
            // plain input redirection.
            let fd_prefix = ctx.token_start.is_some_and(|start| {
                let token = &line[start..at];
                !token.is_empty() && token.chars().all(|c| c.is_ascii_digit())
            });
            flush_token(line, ctx, at, true);
            // Consume the operator run (`>>`, `<<`, `<<<`,
            // `<>`), an attached fd-dup or clobber suffix
            // (`>&`, `<&`, `>|`), and a heredoc strip marker
            // (`<<-`); the target token after it is discarded.
            let mut j = i;
            while j < chars.len() && matches!(chars[j].1, '<' | '>') {
                j += 1;
            }
            if j < chars.len() && matches!(chars[j].1, '&' | '|') {
                j += 1;
            }
            if c == '<' && j - i >= 2 && j < chars.len() && chars[j].1 == '-' {
                j += 1;
            }
            // Only a plain `<` with no fd prefix feeds the
            // command's stdin; `>`, `>>`, `2>`, `<<`, `<<<`,
            // `<>`, and fd-dup forms name other files.
            ctx.pending_input = c == '<' && j - i == 1 && !fd_prefix;
            i = j;
            ctx.expect_target = true;
            continue;
        }
        let separator = matches!(c, ';' | '|' | '&');
        // `=` is token text, not a delimiter: an env-prefix
        // assignment (`FOO=1 %patch0`) and a macro assignment
        // (`%define apply=%autopatch`) read as one token each,
        // and the command-position reader skips the former.
        let delimiter = c.is_whitespace() || matches!(c, '`' | ',');
        // A `#` reaching here is token text (a comment
        // start already broke the scan): it neither flushes
        // the token nor ends the command.
        if separator || delimiter {
            let ctx = ctxs.last_mut().expect("outer context");
            flush_token(line, ctx, at, false);
            if separator {
                flush_command(&mut commands, ctx);
            }
            i += 1;
            continue;
        }
        let ctx = ctxs.last_mut().expect("outer context");
        if ctx.token_start.is_none() {
            ctx.token_start = Some(at);
        }
        i += 1;
    }
    while let Some(mut ctx) = ctxs.pop() {
        flush_token(line, &mut ctx, line.len(), false);
        flush_command(&mut commands, &mut ctx);
    }
    (commands, scanner.exotic_construct())
}

/// Whether a patch construct stands inside arithmetic
/// (`$((...))` or a bare `((...))` command): arithmetic is
/// expression text, and a patch application spelled there
/// is exotic composition the scan reports unjudgeable
/// rather than modelling arithmetic exactly. Arithmetic
/// beside a real application judges as before.
fn arithmetic_patch_construct(line: &str) -> bool {
    const CONSTRUCTS: &[&str] = &[
        "%patch",
        "%autopatch",
        "%autosetup",
        "%buildsystem_prep",
        "%{P:",
        "%{PATCH",
        "%{Patch",
        "%{patches}",
        "%{patch",
        "%{autopatch",
        "%{autosetup",
        "%{buildsystem_prep",
    ];
    let bytes = line.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if !line.is_char_boundary(i) {
            i += 1;
            continue;
        }
        let dollar = line[i..].starts_with("$((");
        let bare = line[i..].starts_with("((")
            && (i == 0
                || matches!(
                    bytes[i - 1],
                    b' ' | b'\t' | b';' | b'|' | b'&' | b'(' | b'=' | b'`'
                ));
        if !dollar && !bare {
            i += 1;
            continue;
        }
        let mut depth = 0usize;
        let mut j = if dollar { i + 1 } else { i };
        while j < bytes.len() {
            match bytes[j] {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        j += 1;
                        break;
                    }
                }
                _ => {}
            }
            j += 1;
        }
        let span = &line[i..j.min(line.len())];
        if CONSTRUCTS.iter().any(|construct| span.contains(construct)) {
            return true;
        }
        i = j.max(i + 1);
    }
    false
}

/// Whether a line ends inside an open single/double quote, so
/// the next physical line is still quoted text. Macro
/// expansions and a comment tail carry no quote state.
#[cfg(test)]
fn ends_in_quote(line: &str) -> bool {
    let mut scan = QuoteScan::default();
    scan.feed(line);
    scan.verdict()
}

/// The incremental quote scan behind `ends_in_quote`: the
/// shared scanner-state model fed one segment at a time, so
/// a logical line joined from thousands of continuations
/// scans each segment once instead of rescanning the whole
/// joined line per segment. A balanced quote inside a macro
/// span opens no continuation, a straddling or unclosed one
/// is plain macro text, and a comment tail carries no quote
/// state. The one judgement that reads past its segment is
/// a quote inside a macro span whose inert/plain reading
/// appending could reverse (no closing quote in the fed
/// text, the span ending under neither reading or only
/// the plain one, a carried shell context, the simulation
/// budget); the scanner marks that judgement unsettled,
/// feeding it marks the scan invalid for reuse across
/// segments, and the caller rescans the joined line whole,
/// exactly as before, for that exotic shape. A quote that
/// settles where it stands — balanced inside a macro that
/// closes in the fed text, plain-segment, shell, or
/// escaped — extends by segment like any other text.
#[derive(Default)]
struct QuoteScan {
    scanner: Option<ScannerState>,
    /// A comment started: the tail carries no quote state
    /// and later segments feed nothing.
    comment: bool,
    /// The next character is consumed with an opener.
    skip_next: bool,
    /// An unsettled quote judgement stands in the fed
    /// text: the state is exact for the text fed so far,
    /// but appending more text could have judged that
    /// quote differently, so the scan must not be
    /// extended.
    invalid: bool,
    /// The last character fed, for the boundary judgement
    /// when a segment appends.
    last_fed: Option<char>,
}

impl QuoteScan {
    fn feed(&mut self, text: &str) {
        if self.comment || self.invalid {
            return;
        }
        if let Some(scanner) = &mut self.scanner {
            // Extending over an appended segment: the
            // quote-simulation budget grows with the line,
            // as a whole-line scan's budget would.
            scanner.grow_quote_sim_budget(text.len());
        }
        let scanner = self.scanner.get_or_insert_with(ScannerState::span);
        for (at, c) in text.char_indices() {
            if self.skip_next {
                self.skip_next = false;
                self.last_fed = Some(c);
                continue;
            }
            let rest = &text[at + c.len_utf8()..];
            let step = scanner.step(c, rest, rest.chars().next());
            self.last_fed = Some(c);
            match step {
                ScanStep::Comment => {
                    self.comment = true;
                    return;
                }
                ScanStep::MacroOpen
                | ScanStep::PlainMacroOpen
                | ScanStep::ShellOpen(_)
                | ScanStep::EscapedPercent => self.skip_next = true,
                _ => {}
            }
        }
        // Exact for the text fed in this call; an
        // unsettled judgement only bars extending later.
        self.invalid = scanner.quote_unsettled();
    }

    /// Whether appending `delta` could judge the boundary
    /// differently than the whole-line scan: an opener
    /// split across the splice (`%` then `{`, `$` then
    /// `'`, `<` then `(`) was fed without its second
    /// character.
    fn boundary_invalid(&self, delta: &str) -> bool {
        let Some(first) = delta.chars().next() else {
            return false;
        };
        match self.last_fed {
            Some('%') => matches!(first, '{' | '(' | '%'),
            Some('$') => matches!(first, '\'' | '{' | '('),
            Some('<' | '>' | '?' | '*' | '+' | '@' | '!') => first == '(',
            _ => false,
        }
    }

    fn verdict(&self) -> bool {
        // An exotic construct on the line (quote simulation
        // past its budget judging pairs inert, or kin)
        // leaves the quote state itself uncertain: the next
        // line joins, so the joined line reports
        // unjudgeable instead of the next line judging
        // exactly as a fresh command the exact reading
        // would still quote.
        self.scanner
            .as_ref()
            .is_some_and(|scanner| scanner.quote_open() || scanner.exotic_construct())
    }
}

/// The tokens of one shell command from its command position:
/// leading shell keywords (`then`, `do`, `if`, ...) are syntax
/// around the command, not the command itself, and neither are
/// the `command`/`sudo`/`env` prefixes (with their flags and
/// env assignments): `sudo FOO=1 %patch0` applies at `%patch0`.
fn command_tokens<'a>(tokens: &'a [&'a str]) -> &'a [&'a str] {
    let mut at = 0;
    while let Some(token) = tokens.get(at) {
        if matches!(
            *token,
            "if" | "elif" | "then" | "else" | "while" | "until" | "do" | "!" | "time"
        ) || is_env_assignment(token)
        {
            at += 1;
            continue;
        }
        if matches!(command_name(token), "command" | "sudo" | "env") {
            // Argument-taking flags are per-prefix: `sudo -p`
            // takes a prompt and `env -u` a name, but
            // `command -p` takes nothing — reading it as
            // argument-taking would consume the patch command
            // itself.
            let arg_flags: &[&str] = match command_name(token) {
                "sudo" => &["-u", "-g", "-h", "-p", "-C", "-T"],
                "env" => &["-u", "-C", "--unset"],
                _ => &[],
            };
            at += 1;
            // Prefix flags are syntax too; `sudo -u user` and
            // kin take their argument with them.
            while let Some(flag) = tokens.get(at) {
                if !flag.starts_with('-') || *flag == "-" {
                    break;
                }
                at += 1;
                if arg_flags.contains(flag) {
                    at += 1;
                }
            }
            continue;
        }
        break;
    }
    &tokens[at.min(tokens.len())..]
}

/// A command token's name: `/usr/bin/patch` and `./patch` are
/// the `patch` command.
fn command_name(token: &str) -> &str {
    token.rsplit('/').next().unwrap_or(token)
}

/// A shell env-prefix assignment token (`FOO=1`): syntax
/// around the command, not the command itself.
fn is_env_assignment(token: &str) -> bool {
    let Some((name, _)) = token.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.chars().next().is_some_and(|c| c.is_ascii_digit())
}

/// One piece of an application line's option tail: a positional
/// token, a bare short flag, a short flag with its argument, or
/// an argument-taking flag at the end of the line.
enum OptionToken<'a> {
    Positional(&'a str),
    Flag(char),
    Argument(char, &'a str),
    MissingArgument(char),
}

/// Scan an option tail the way getopt reads it: short flags
/// cluster (`-EP1`, `-qm1`), and an argument-taking flag takes
/// the rest of its cluster or, at the cluster's end, the next
/// token — so `-Ep 1` reads `1` as the strip count and `-EP1`
/// reads it as the patch number. One scan for `%patch`,
/// `%autopatch`, and `%autosetup`, so the three cannot disagree
/// about the same cluster.
fn scan_option_tokens<'a>(tokens: &[&'a str], arg_flags: &[char]) -> Vec<OptionToken<'a>> {
    let mut scanned = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let token = tokens[i];
        i += 1;
        let Some(cluster) = token
            .strip_prefix('-')
            .filter(|rest| !rest.is_empty() && !rest.starts_with('-'))
        else {
            scanned.push(OptionToken::Positional(token));
            continue;
        };
        for (at, flag) in cluster.char_indices() {
            if arg_flags.contains(&flag) {
                let rest = &cluster[at + flag.len_utf8()..];
                if !rest.is_empty() {
                    scanned.push(OptionToken::Argument(flag, rest));
                } else if i < tokens.len() {
                    scanned.push(OptionToken::Argument(flag, tokens[i]));
                    i += 1;
                } else {
                    scanned.push(OptionToken::MissingArgument(flag));
                }
                break;
            }
            scanned.push(OptionToken::Flag(flag));
        }
    }
    scanned
}

/// The patch applications one line names: numbers, auto forms,
/// and why a shape cannot be judged.
#[derive(Default)]
struct LineApplications {
    numbers: Vec<u32>,
    auto: PatchAuto,
    unjudgeable: Vec<&'static str>,
}

impl LineApplications {
    fn unjudgeable(&mut self, reason: &'static str) {
        if !self.unjudgeable.contains(&reason) {
            self.unjudgeable.push(reason);
        }
    }
}

/// How a command treats a `%{P:N}` expansion in its tokens:
/// an applying command (`patch`, `git apply`, the `%patch`
/// macros) applies it, a print/read/no-op command names it as
/// text and applies nothing, and an unknown command cannot be
/// judged — skipped, never a silent pass.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ExpansionMode {
    Apply,
    Ignore,
    Unjudged,
}

fn expansion_mode(tokens: &[&str]) -> ExpansionMode {
    let Some(first) = tokens.first() else {
        return ExpansionMode::Ignore;
    };
    let name = command_name(first);
    // The `%patch`/`%autopatch`/`%autosetup`/`%buildsystem_prep`
    // macros record their application through
    // `command_application`; an expansion in their option tail
    // is not a second application (`%autosetup -N %{P:0}`
    // applies nothing, `%autopatch -m 1 %{P:0}` applies its
    // range), so it records nothing here.
    if name.starts_with("%patch")
        || matches!(name, "%autopatch" | "%autosetup" | "%buildsystem_prep")
        || name.starts_with("%{patch")
        || name.starts_with("%{autopatch")
        || name.starts_with("%{autosetup")
        || name.starts_with("%{buildsystem_prep")
        || name.starts_with("%{expand:")
    {
        return ExpansionMode::Ignore;
    }
    // Only a clear applying form counts: a dry-run, reverse,
    // check, stat, or help form of an applying command applies
    // nothing, and `quilt import` registers a patch in the
    // series without applying it — skipped, never applied.
    if name == "patch" {
        return if non_applying_flag(
            &tokens[1..],
            &[
                'b', 'B', 'd', 'D', 'F', 'g', 'i', 'o', 'p', 'r', 'V', 'x', 'Y', 'z',
            ],
            &["--dry-run", "--reverse", "--help", "--version", "--check"],
            &['R', 'h', 'v'],
        ) {
            ExpansionMode::Ignore
        } else {
            ExpansionMode::Apply
        };
    }
    if name == "git" && matches!(tokens.get(1), Some(&"apply")) {
        return if non_applying_flag(
            &tokens[2..],
            &['p', 'C'],
            &[
                "--check",
                "--reverse",
                "--stat",
                "--numstat",
                "--summary",
                "--help",
            ],
            &['R', 'h'],
        ) {
            ExpansionMode::Ignore
        } else {
            ExpansionMode::Apply
        };
    }
    if name == "git" && matches!(tokens.get(1), Some(&"am")) {
        return if non_applying_flag(
            &tokens[2..],
            &['p', 'C', 'S'],
            &[
                "--abort",
                "--skip",
                "--quit",
                "--show-current-patch",
                "--help",
            ],
            &['h'],
        ) {
            ExpansionMode::Ignore
        } else {
            ExpansionMode::Apply
        };
    }
    if name == "quilt" && matches!(tokens.get(1), Some(&"push")) {
        return if non_applying_flag(&tokens[2..], &['F'], &["--dry-run", "--help"], &['h']) {
            ExpansionMode::Ignore
        } else {
            ExpansionMode::Apply
        };
    }
    if name == "quilt" && matches!(tokens.get(1), Some(&"import")) {
        return ExpansionMode::Unjudged;
    }
    if matches!(
        name,
        "echo"
            | "printf"
            | "export"
            | "local"
            | "declare"
            | "readonly"
            | "typeset"
            | "cat"
            | "head"
            | "tail"
            | "less"
            | "more"
            | "grep"
            | "egrep"
            | "fgrep"
            | "test"
            | "["
            | "true"
            | "false"
            | ":"
            | "ls"
            | "stat"
            | "file"
            | "md5sum"
            | "sha1sum"
            | "sha256sum"
            | "cp"
            | "mv"
            | "rm"
            | "ln"
            | "chmod"
            | "chown"
            | "touch"
            | "mkdir"
            | "rmdir"
            | "install"
            | "dd"
            | "basename"
            | "dirname"
            | "readlink"
            | "realpath"
            | "wc"
            | "sort"
            | "uniq"
            | "cut"
            | "tr"
            | "diff"
            | "cmp"
            | "tar"
            | "unzip"
            | "zip"
            | "gzip"
            | "gunzip"
            | "xz"
            | "bzip2"
            | "zstd"
            | "pwd"
            | "cd"
            | "pushd"
            | "popd"
            | "sleep"
            | "date"
            | "id"
            | "whoami"
            | "hostname"
            | "uname"
            | "printenv"
            | "which"
            | "type"
            | "set"
            | "unset"
            | "shift"
            | "umask"
            | "wait"
            | "kill"
            | "sed"
            | "awk"
            | "perl"
    ) {
        return ExpansionMode::Ignore;
    }
    ExpansionMode::Unjudged
}

/// Whether an option tail carries a flag that makes its
/// command apply nothing (dry-run, reverse, check, stat,
/// help): long flags exact or `--flag=value`, short flags
/// through the shared cluster scan, so an argument-taking
/// flag's argument (`patch -pR`) never reads as the flag.
fn non_applying_flag(
    tail: &[&str],
    arg_flags: &[char],
    long_flags: &[&str],
    short_flags: &[char],
) -> bool {
    scan_option_tokens(tail, arg_flags)
        .iter()
        .any(|piece| match piece {
            OptionToken::Flag(flag) => short_flags.contains(flag),
            OptionToken::Positional(token) => long_flags.iter().any(|long| {
                *token == *long
                    || token
                        .strip_prefix(long)
                        .is_some_and(|rest| rest.starts_with('='))
            }),
            _ => false,
        })
}

/// Whether the expansion in `tokens[at]` names an option
/// value rather than the patch being applied
/// (`patch -o %{P:0}`, `git apply --directory=%{P:0}`): only
/// a positional expansion, a plain `<` input target, or
/// `patch --input=`/`-i` names the applied patch. An
/// assignment-shaped token (`FOO=%{P:0}`) names a value too.
fn expansion_is_option_value(tokens: &[&str], at: usize) -> bool {
    let token = tokens[at];
    if !token.contains("%{") {
        return false;
    }
    if is_env_assignment(token) {
        return true;
    }
    let name = command_name(tokens[0]);
    if let Some((flag, _)) = token.split_once('=')
        && flag.starts_with("--")
    {
        return !(name == "patch" && flag == "--input");
    }
    // The previous token is an argument-taking flag whose
    // value this token is, unless it is `patch -i`.
    if at > 0 {
        let prev = tokens[at - 1];
        let arg_flags: &[&str] = if name == "patch" {
            &[
                "-b",
                "-B",
                "-d",
                "-D",
                "-F",
                "-g",
                "-o",
                "-p",
                "-r",
                "-V",
                "-x",
                "-Y",
                "-z",
                "--output",
                "--directory",
                "--reject-file",
                "--prefix",
                "--basename-prefix",
                "--suffix",
                "--fuzz",
                "--strip",
                "--version-control",
                "--get",
                "--define",
            ]
        } else if name == "git" {
            &[
                "-p",
                "-C",
                "-S",
                "--directory",
                "--exclude",
                "--include",
                "--whitespace",
                "--build-fake-ancestor",
                "--patch-format",
            ]
        } else if name == "quilt" {
            &["-F", "--fuzz"]
        } else {
            &[]
        };
        if arg_flags.contains(&prev) {
            return true;
        }
    }
    // An attached short-flag argument (`-o%{P:0}`): the first
    // argument-taking flag in the cluster takes the rest,
    // expansion included, as its value — `patch -i%{P:0}`
    // excepted, whose value is the applied patch.
    if let Some(cluster) = token
        .strip_prefix('-')
        .filter(|rest| !rest.starts_with('-'))
    {
        let arg_flags: &[char] = if name == "patch" {
            &[
                'b', 'B', 'd', 'D', 'F', 'g', 'i', 'o', 'p', 'r', 'V', 'x', 'Y', 'z',
            ]
        } else if name == "git" {
            &['p', 'C', 'S']
        } else if name == "quilt" {
            &['F']
        } else {
            &[]
        };
        for flag in cluster.chars() {
            if !flag.is_ascii_alphanumeric() {
                break;
            }
            if arg_flags.contains(&flag) {
                return !(name == "patch" && flag == 'i');
            }
        }
    }
    false
}

/// Read the applications in one line through the shared shell
/// tokenizer: every command position (`%setup -q; %patch0`
/// applies at the second command, `echo %patch0` at none), plus
/// the `%{P:N}` / `%{PATCHN}` expansions and `%{patches}` in
/// the tokens (and redirection targets) of an applying
/// command, which a script applies by hand. A macro definition
/// line drops its `%define`/`%global` prefix first, so the
/// body reads at its own command positions; the same scan
/// serves script, macro, function, and comment lines, and only
/// the recording (applied, macro-mentioned, function-mentioned,
/// commented-out) differs.
fn line_applications(line: &str) -> LineApplications {
    let mut applications = LineApplications::default();
    let (mut commands, exotic) = shell_commands(line);
    if exotic {
        applications.unjudgeable("a shell construct inside a macro nested in a quoted segment");
        return applications;
    }
    if arithmetic_patch_construct(line) {
        applications.unjudgeable("a patch application inside arithmetic");
        return applications;
    }
    if let Some(definition) = parse_macro_definition(line) {
        // The keyword, options, and macro name are the
        // definition prefix; the body after them is the
        // command text, judged by the typed reader so
        // option-bearing spellings drain the same prefix.
        // An assignment spelling (`%define apply=%autopatch`)
        // carries the body as the assignment's value.
        let body = definition.body.strip_prefix('=').unwrap_or(definition.body);
        let (body_commands, exotic) = shell_commands(body);
        if exotic {
            applications.unjudgeable("a shell construct inside a macro nested in a quoted segment");
            return applications;
        }
        commands = body_commands;
    } else if let Some(first) = commands.first_mut()
        && first
            .tokens
            .first()
            .is_some_and(|token| is_define_token(token))
    {
        // A malformed definition the typed reader refuses:
        // the directive and the next token are still the
        // prefix, never command text.
        if let Some(name) = first.tokens.get(1)
            && let Some((_, body)) = name.split_once('=')
        {
            first.tokens.drain(..1);
            if body.is_empty() {
                first.tokens.drain(..1);
            } else {
                first.tokens[0] = body;
            }
        } else {
            let count = first.tokens.len().min(2);
            first.tokens.drain(..count);
        }
    }
    for command in &commands {
        let tokens = command_tokens(&command.tokens);
        let Some(first) = tokens.first() else {
            continue;
        };
        let mode = expansion_mode(tokens);
        // A macro command records through `command_application`
        // even though its option-tail expansions record
        // nothing; every other Ignore command records nothing
        // at all.
        let macro_command = {
            let name = command_name(first);
            name.starts_with("%patch")
                || matches!(name, "%autopatch" | "%autosetup" | "%buildsystem_prep")
                || name.starts_with("%{patch")
                || name.starts_with("%{autopatch")
                || name.starts_with("%{autosetup")
                || name.starts_with("%{buildsystem_prep")
                || name.starts_with("%{expand:")
        };
        if mode == ExpansionMode::Ignore && !macro_command {
            continue;
        }
        let numbers_before = applications.numbers.len();
        let unjudgeable_before = applications.unjudgeable.len();
        if mode != ExpansionMode::Ignore {
            for (at, token) in tokens.iter().enumerate() {
                // An expansion naming an option value is not
                // the patch being applied.
                if mode == ExpansionMode::Apply && expansion_is_option_value(tokens, at) {
                    continue;
                }
                scan_patch_expansions(token, &mut applications, mode);
            }
        }
        // Only a plain `<` input target can carry the applied
        // patch, and only for a command that reads it
        // (`patch`, `git apply`/`am`); an output target names
        // a file the command writes and records nothing.
        let reads_input = command_name(first) == "patch"
            || (command_name(first) == "git" && matches!(tokens.get(1), Some(&"apply" | &"am")));
        if reads_input || mode == ExpansionMode::Unjudged {
            for token in &command.input_targets {
                scan_patch_expansions(token, &mut applications, mode);
            }
        }
        let hand = (mode == ExpansionMode::Apply
            && (command_name(first) == "patch"
                || (command_name(first) == "git"
                    && matches!(tokens.get(1), Some(&"apply" | &"am")))
                || (command_name(first) == "quilt" && matches!(tokens.get(1), Some(&"push")))))
            || (command_name(first) == "quilt" && matches!(tokens.get(1), Some(&"import")));
        // An expansion in an output target with no filename
        // or input form beside it is the would-be patch
        // misdirected to a file the command writes: it
        // applies nothing and no hand form excuses it.
        let output_expansion = command.targets.iter().any(|target| {
            target.contains("%{P:")
                || target.contains("%{PATCH")
                || target.contains("%{Patch")
                || target.contains("%{patches}")
        });
        let hand_form = !command.input_targets.is_empty()
            || tokens[1..]
                .iter()
                .any(|token| !token.starts_with('-') && !token.contains("%{"));
        if hand
            && (!output_expansion || hand_form)
            && applications.numbers.len() == numbers_before
            && applications.unjudgeable.len() == unjudgeable_before
        {
            // A hand application by filename or redirection
            // cannot be numbered here: skipped, never refused
            // as not-applied and never silently passed.
            applications.unjudgeable("a hand patch application");
        }
        command_application(tokens, &mut applications, false);
    }
    applications
}

/// Whether a patch expansion or application sits inside a
/// macro conditional (`%{?with_x:%{P:0}}`, `%{!?with_x:%patch0}`)
/// in this token: the conditional span is read by nesting, so
/// an expansion after the conditional
/// (`%{?with_x:foo}-%{P:0}`) is not inside it.
fn conditional_patch_expansion(token: &str) -> bool {
    // One document-model pass over the token: the model
    // owns where each conditional span ends (shared quote
    // judgement and escape rule, so a balanced quoted
    // closer or an escaped closer
    // (`%{?with_x:\\}%{P:0}}`) ends nothing early, and a
    // straddling quoted closer (`%{?with_x:'}%{P:0}'`)
    // ends the conditional exactly where the model ends
    // the span; an unclosed conditional runs to the token
    // end). Only outermost conditional spans are read: a
    // patch marker inside a nested conditional is inside
    // the outer span's text too, and the outermost spans
    // are disjoint, so nested conditionals stay linear
    // instead of rescanning the remaining span per opener.
    let spans = crate::document::macro_spans(token);
    // An inexact span boundary decides nothing here: a
    // patch marker inside it, after its fallback end, or
    // in a conditional it may swallow is unjudgeable,
    // never read as inside or outside a conditional by
    // the fallback end. The caller records the token
    // unjudgeable and no expansion in it applies.
    if spans.iter().any(|span| !span.exact)
        && [
            "%{P:",
            "%{PATCH",
            "%{Patch",
            "%{patches}",
            ":%patch",
            ":%autopatch",
            ":%autosetup",
            "%patch",
            "%autopatch",
            "%autosetup",
            "%{patch",
            "%{autopatch",
            "%{autosetup",
            "%{buildsystem_prep",
        ]
        .iter()
        .any(|marker| token.contains(marker))
    {
        return true;
    }
    let mut covered_until = 0;
    for span in spans {
        if span.span.start < covered_until {
            continue;
        }
        let text = span.text(token);
        if !(text.starts_with("%{?") || text.starts_with("%{!?")) {
            continue;
        }
        covered_until = span.span.end;
        if text.contains("%{P:")
            || text.contains("%{PATCH")
            || text.contains("%{Patch")
            || text.contains("%{patches}")
            || text.contains(":%patch")
            || text.contains(":%autopatch")
            || text.contains(":%autosetup")
        {
            return true;
        }
    }
    false
}
/// The `%{P:N}` / `%{PATCHN}` expansions and `%{patches}` in
/// one shell token, plus a macro-conditional application
/// (`%{?with_foo:%patch0}`) whose expansion cannot be judged.
/// Token-scoped, so the shell tokenizer has already dropped
/// comments and echo text never reaches here.
fn scan_patch_expansions(token: &str, applications: &mut LineApplications, mode: ExpansionMode) {
    // A patch expansion inside a macro conditional
    // (`%{?with_x:%{P:0}}`) applies only when the condition
    // holds, which this scan does not evaluate: skipped,
    // never recorded applied.
    if conditional_patch_expansion(token) {
        applications.unjudgeable("a macro-conditional patch application");
        return;
    }
    // `%%` is one literal percent segment, consumed as a
    // pair: `%%{P:0}` names the literal file `%{P:0}` and
    // records nothing, while `%%%{P:0}` is a literal
    // percent plus a live expansion.
    let mut search = 0;
    while search < token.len() {
        let Some(open) = token[search..].find('%').map(|found| search + found) else {
            break;
        };
        if token[open..].starts_with("%%") {
            search = open + 2;
            continue;
        }
        if !token[open..].starts_with("%{") {
            search = open + 1;
            continue;
        }
        search = open + 2;
        let rest = &token[open + 2..];
        if rest.starts_with("patches}") {
            applications.unjudgeable("a %{patches} expansion");
            continue;
        }
        if !rest.starts_with("expand:")
            && (rest.contains(":%patch")
                || rest.contains(":%autopatch")
                || rest.contains(":%autosetup"))
        {
            applications.unjudgeable("a macro-conditional patch application");
            continue;
        }
        let Some(rest) = rest
            .strip_prefix("P:")
            .or_else(|| rest.strip_prefix("PATCH"))
            .or_else(|| rest.strip_prefix("Patch"))
        else {
            continue;
        };
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        if !digits.is_empty() && rest[digits.len()..].starts_with('}') {
            match (mode, patch_number(&digits)) {
                (ExpansionMode::Apply, Ok(number)) => applications.numbers.push(number),
                (_, Err(reason)) => applications.unjudgeable(reason),
                // An unknown command consuming the expansion
                // cannot be judged either way.
                _ => applications.unjudgeable("a patch expansion in an unjudged command"),
            }
        } else if rest.starts_with('%') || rest[digits.len()..].starts_with('%') {
            // `%{P:%{n}}` and `%{P:1%{n}}` alike: the number
            // is partly or wholly a macro expansion.
            applications.unjudgeable("a macro patch number");
        }
    }
}
/// Read one command at its command position: `%autosetup`,
/// `%autopatch`, and `%patch` forms, with the option tail
/// bounded by the command's end — the next command's words are
/// never this command's positionals.
fn command_application(tokens: &[&str], applications: &mut LineApplications, braced: bool) {
    let Some(first) = tokens.first() else {
        return;
    };
    // Braced spellings expand to the same command:
    // `%{patch0}`, `%{autopatch -p1}`, `%{expand:%patch0}`,
    // nested expands included. Arguments inside the braces
    // precede the tokens after them.
    if let Some(inner) = first
        .strip_prefix("%{")
        .and_then(|rest| rest.strip_suffix('}'))
    {
        let inner = inner.strip_prefix("expand:").unwrap_or(inner).trim_start();
        if inner.starts_with("%{") {
            // Nested `%{expand:%{expand:%patch0}}`.
            let mut unwrapped: Vec<&str> = vec![inner];
            unwrapped.extend_from_slice(&tokens[1..]);
            command_application(&unwrapped, applications, braced);
            return;
        }
        // `%{patch0}` names the macro without its `%`;
        // `%{expand:%patch0}` keeps it.
        let inner = inner.strip_prefix('%').unwrap_or(inner);
        if inner.starts_with("patch")
            || inner.starts_with("autopatch")
            || inner.starts_with("autosetup")
            || inner.starts_with("buildsystem_prep")
        {
            let mut unwrapped: Vec<&str> = inner.split_whitespace().collect();
            unwrapped.extend_from_slice(&tokens[1..]);
            command_application(&unwrapped, applications, true);
            return;
        }
    }
    match *first {
        "autopatch" | "autosetup" | "buildsystem_prep" if braced => {
            let mut unwrapped: Vec<&str> = vec![match *first {
                "autopatch" => "%autopatch",
                "autosetup" => "%autosetup",
                _ => "%buildsystem_prep",
            }];
            unwrapped.extend_from_slice(&tokens[1..]);
            command_application(&unwrapped, applications, false);
        }
        "%buildsystem_prep" => {
            applications.auto.all = true;
        }
        "%autosetup" => {
            if !autosetup_no_patch(tokens) {
                applications.auto.all = true;
            }
        }
        "%autopatch" => {
            let (auto, reason) = autopatch_application(tokens);
            applications.auto.merge(auto);
            if let Some(reason) = reason {
                applications.unjudgeable(reason);
            }
        }
        _ => {
            if let Some(rest) = first
                .strip_prefix("%patch")
                .or_else(|| first.strip_prefix("patch").filter(|_| braced))
            {
                patch_command_application(rest, tokens, applications);
            }
        }
    }
}

/// The patch numbers one `%patch` command applies, or the
/// reason the command cannot be judged. Handles `%patchN`,
/// `%patch` with positional numbers (the rpm >= 4.18 form,
/// `%patch 1 -p1`), repeated `-P` numbers (attached, separate,
/// or clustered as `-EP1`, accumulating), and bare `%patch`
/// (Patch0, only when no number is named).
fn patch_command_application(rest: &str, tokens: &[&str], applications: &mut LineApplications) {
    if rest.is_empty() {
        // Positional and `-P` numbers accumulate; bare `%patch`
        // with no number named is Patch0. The other
        // argument-taking flags (`-p` strip count, `-b` suffix,
        // `-d` directory, `-F` fuzz, `-o` output, `-z` backup)
        // consume their argument in the scan, clustered or
        // separate, so it never reads as a positional number.
        let mut explicit = false;
        for piece in scan_option_tokens(&tokens[1..], &['P', 'b', 'd', 'F', 'o', 'p', 'z']) {
            match piece {
                OptionToken::Argument('P', value) => {
                    explicit = true;
                    match patch_number(value) {
                        Ok(number) => applications.numbers.push(number),
                        Err(reason) => applications.unjudgeable(reason),
                    }
                }
                OptionToken::MissingArgument('P') => {
                    explicit = true;
                    applications.unjudgeable("a macro patch number");
                }
                OptionToken::Positional(token) => {
                    // A positional is a patch number or it
                    // cannot be judged (`%patch foo`, `%patch
                    // $n`): never bare Patch0 by default.
                    explicit = true;
                    if token.chars().all(|c| c.is_ascii_digit()) {
                        match patch_number(token) {
                            Ok(number) => applications.numbers.push(number),
                            Err(reason) => applications.unjudgeable(reason),
                        }
                    } else {
                        applications.unjudgeable("a macro patch number");
                    }
                }
                OptionToken::Flag(flag) if flag.is_ascii_digit() => {
                    // `%patch -1` names no readable number.
                    explicit = true;
                    applications.unjudgeable("a macro patch number");
                }
                OptionToken::Flag(_)
                | OptionToken::Argument(..)
                | OptionToken::MissingArgument(_) => {}
            }
        }
        if !explicit {
            applications.numbers.push(0);
        }
    } else if rest.chars().all(|c| c.is_ascii_digit()) {
        match patch_number(rest) {
            Ok(number) => applications.numbers.push(number),
            Err(reason) => applications.unjudgeable(reason),
        }
    } else if rest != "list" {
        // `%patch%{n}` and kin: the number is a macro.
        applications.unjudgeable("a macro patch number");
    }
}

/// Whether an `%autosetup` line carries `-N` (apply no patches),
/// read through the shared cluster scan: `-a`/`-b`/`-n`/`-p`/`-S`
/// take the rest of the cluster or the next token as their
/// argument, so `-qN` applies nothing and `-p1N` still applies.
fn autosetup_no_patch(tokens: &[&str]) -> bool {
    scan_option_tokens(&tokens[1..], &['a', 'b', 'n', 'p', 'S'])
        .iter()
        .any(|piece| matches!(piece, OptionToken::Flag('N')))
}

/// What one `%autopatch` line applies: every patch, the
/// `-m`/`-M` range, the positional numbers, or a combination;
/// a macro or out-of-range bound or number cannot be judged.
/// Clustered bounds (`-qm1`) and a clustered strip count
/// (`-qp 1`) read through the shared scan.
fn autopatch_application(tokens: &[&str]) -> (PatchAuto, Option<&'static str>) {
    let mut auto = PatchAuto::default();
    let mut restricted = false;
    let mut low = None;
    let mut high = None;
    for piece in scan_option_tokens(&tokens[1..], &['m', 'M', 'p']) {
        match piece {
            OptionToken::Argument(flag @ ('m' | 'M'), value) => {
                restricted = true;
                match patch_number(value) {
                    Ok(parsed) if flag == 'm' => low = Some(parsed),
                    Ok(parsed) => high = Some(parsed),
                    Err(reason) => return (auto, Some(reason)),
                }
            }
            OptionToken::MissingArgument('m' | 'M') => {
                return (auto, Some("a macro %autopatch range"));
            }
            OptionToken::Positional(token) => {
                // A positional is a patch number or it cannot
                // be judged (`%autopatch foo`): never apply-all
                // by default.
                restricted = true;
                if token.chars().all(|c| c.is_ascii_digit()) {
                    match patch_number(token) {
                        Ok(number) => {
                            auto.numbers.insert(number);
                        }
                        Err(reason) => return (auto, Some(reason)),
                    }
                } else {
                    return (auto, Some("a macro %autopatch range"));
                }
            }
            OptionToken::Flag(flag) if flag.is_ascii_digit() => {
                return (auto, Some("a macro %autopatch range"));
            }
            OptionToken::Flag(_) | OptionToken::Argument(..) | OptionToken::MissingArgument(_) => {}
        }
    }
    if low.is_some() || high.is_some() {
        auto.ranges
            .push((low.unwrap_or(0), high.unwrap_or(u32::MAX)));
    }
    if !restricted {
        auto.all = true;
    }
    (auto, None)
}

/// Where a mentioned application sits: a macro definition body
/// or a shell function body. The warning names the context, so
/// the two record separately.
#[derive(Clone, Copy)]
enum MentionContext {
    MacroDefinition,
    ShellFunction,
}

/// Record a macro definition, macro body, or shell function
/// body line: the applications it names are mentioned in that
/// context, and a shape it cannot judge (`%{patches}`, a macro
/// number) makes the spec unjudgeable rather than refused.
fn record_mentioned_line(scan: &mut PatchScan, line: &str, context: MentionContext) {
    let applications = line_applications(line);
    let (mentioned, auto) = match context {
        MentionContext::MacroDefinition => (&mut scan.macro_mentioned, &mut scan.macro_auto),
        MentionContext::ShellFunction => (&mut scan.function_mentioned, &mut scan.function_auto),
    };
    mentioned.extend(applications.numbers);
    auto.merge(applications.auto);
    for reason in applications.unjudgeable {
        scan.add_unjudgeable(reason);
    }
}

/// Record a commented-out application line (the `#` already
/// stripped): a deliberate disable warns instead of refusing,
/// including the auto forms and a macro-numbered application
/// whose patch cannot be named — that warns for every
/// otherwise-unapplied patch rather than refusing one.
fn record_commented_line(scan: &mut PatchScan, line: &str) {
    if is_build_system_tag(line) {
        scan.commented_auto.all = true;
        return;
    }
    let applications = line_applications(line);
    scan.commented.extend(applications.numbers);
    scan.commented_auto.merge(applications.auto);
    if !applications.unjudgeable.is_empty() {
        scan.commented_auto.all = true;
    }
}

/// Update the macro-body closer stack for one line: `%{`/`%(`
/// open a macro, `${`/`$(` and a shell brace group or
/// subshell open shell frames, and plain delimiters follow
/// the shared `MacroClosers` model — so `${HOME}`,
/// `{ echo; }`, and awk `'}'` inside a macro body never exit
/// the macro early, and a balanced define line
/// (`%define foo %{?with_x:%(echo {)foo}bar}`) never swallows
/// the lines after it. Quoted spans follow the shared
/// `QuoteState` model and a comment tail outside a macro
/// span carries no brace state. One helper for the
/// logical-line joiner and the patch scan, so the two
/// cannot disagree about where a macro body ends.
fn macro_stack_update(stack: &mut MacroClosers, line: &str) -> bool {
    let chars: Vec<(usize, char)> = line.char_indices().collect();
    // The shared scanner-state model in body mode: shell
    // openers and plain openers open shell frames/depth,
    // the span-scoped quote decision and the escape rule
    // read as in every other scan, and a comment tail
    // outside a macro span carries no brace state.
    let mut scanner = ScannerState::body(std::mem::take(stack));
    let mut i = 0;
    while i < chars.len() {
        let (at, c) = chars[i];
        match scanner.step(
            c,
            &line[at + c.len_utf8()..],
            chars.get(i + 1).map(|(_, next)| *next),
        ) {
            ScanStep::Comment => break,
            ScanStep::MacroOpen
            | ScanStep::PlainMacroOpen
            | ScanStep::ShellOpen(_)
            | ScanStep::EscapedPercent => i += 1,
            _ => {}
        }
        i += 1;
    }
    // The exotic signal travels with the stack: the
    // carried frames are the fallback reading (the span
    // only reads longer, so later lines read as macro
    // body, mentioned never applied), and the caller
    // records the spec unjudgeable instead of judging
    // where the body ends by the fallback boundary.
    let exotic = scanner.exotic_construct();
    *stack = scanner.into_closers();
    exotic
}

/// What a heredoc operator opens: a delimiter word read
/// through the shared escape/quote/macro state, or an
/// unjudgeable delimiter (a macro or `$` segment that
/// cannot be read literally) whose body cannot be
/// bounded here and reports skipped, never a certain
/// non-heredoc or a truncated delimiter.
enum HeredocDelimiter {
    Word(String),
    Unjudgeable,
}

/// The body state a heredoc delimiter leaves: the word
/// itself, or a sentinel no line can equal for an
/// unjudgeable delimiter.
fn heredoc_body_state(delimiter: Option<HeredocDelimiter>) -> Option<String> {
    match delimiter {
        Some(HeredocDelimiter::Word(word)) => Some(word),
        Some(HeredocDelimiter::Unjudgeable) => Some("\0heredoc-unjudgeable".to_string()),
        None => None,
    }
}

/// Decode one ANSI-C escape at `at` (a backslash) in a
/// `$'...'` segment: the decoded character and the end
/// past the escape. `None` for an escape this reader
/// does not decode, which the caller reports
/// unjudgeable rather than misnaming the delimiter.
fn ansi_c_escape(chars: &[char], at: usize) -> Option<(char, usize)> {
    let simple = match chars.get(at + 1)? {
        'a' => '\u{7}',
        'b' => '\u{8}',
        'e' | 'E' => '\u{1b}',
        'f' => '\u{c}',
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        'v' => '\u{b}',
        '\\' => '\\',
        '\'' => '\'',
        '"' => '"',
        '?' => '?',
        'x' | 'u' | 'U' => {
            let (digits, max) = match chars[at + 1] {
                'x' => (16, 2),
                'u' => (16, 4),
                _ => (16, 8),
            };
            let mut value = 0u32;
            let mut count = 0;
            while count < max
                && let Some(digit) = chars.get(at + 2 + count).and_then(|c| c.to_digit(digits))
            {
                value = value * digits + digit;
                count += 1;
            }
            if count == 0 {
                return None;
            }
            return char::from_u32(value).map(|decoded| (decoded, at + 2 + count));
        }
        c @ '0'..='7' => {
            let mut value = c.to_digit(8)?;
            let mut count = 1;
            while count < 3
                && let Some(digit) = chars.get(at + 1 + count).and_then(|c| c.to_digit(8))
            {
                value = value * 8 + digit;
                count += 1;
            }
            return char::from_u32(value).map(|decoded| (decoded, at + 1 + count));
        }
        'c' => {
            // `\cX` is the control character X & 0x1f.
            let control = *chars.get(at + 2)?;
            let value = if control == '?' {
                0x7f
            } else {
                (control as u32) & 0x1f
            };
            return char::from_u32(value).map(|decoded| (decoded, at + 3));
        }
        // An unknown escape keeps its backslash in bash
        // (`$'\q'` names `\q`); only the backslash is
        // consumed here and the character follows as text.
        _ => return Some(('\\', at + 1)),
    };
    Some((simple, at + 2))
}

/// Read one heredoc delimiter word at `start` as one
/// segment composition over escape, quote, and macro
/// state: `\EOF`, `'EO'F`, `"EO"F`, and `E\OF` all name
/// `EOF`, braces are word characters (`<<EOF}` names
/// `EOF}`), a quoted empty segment is the empty
/// delimiter, `%%` is a literal percent, and a literal
/// `%{expand:EOF}` segment expands in place quoted,
/// unquoted, or escaped, because macro expansion
/// precedes shell quoting. Any other macro, `$`, or
/// backtick segment makes the word unjudgeable. `None`
/// when no word stands there (a bare digit word is an
/// arithmetic shift operand, not a delimiter).
fn heredoc_word(
    chars: &[char],
    start: usize,
    stop_closer: Option<char>,
) -> Option<(HeredocDelimiter, usize)> {
    heredoc_word_segments(chars, start, stop_closer).map(|(delimiter, end, _)| (delimiter, end))
}

/// The delimiter word, its end, and whether a quote or
/// escape segment contributed (so an empty or digit word
/// still names a delimiter).
fn heredoc_word_segments(
    chars: &[char],
    start: usize,
    stop_closer: Option<char>,
) -> Option<(HeredocDelimiter, usize, bool)> {
    let mut word = String::new();
    let mut unjudgeable = false;
    let mut quoted_or_escaped = false;
    let mut macro_segment = false;
    // Plain-delimiter depth against the nested macro's
    // closer: a brace pair inside the word is word
    // text, the closer that ends the nested macro ends
    // the word.
    let mut plain_depth = 0usize;
    let mut i = start;
    while i < chars.len() {
        let c = chars[i];
        if stop_closer == Some(c) && plain_depth == 0 {
            break;
        }
        if matches!((stop_closer, c), (Some('}'), '{') | (Some(')'), '(')) {
            plain_depth += 1;
        } else if stop_closer == Some(c) {
            plain_depth -= 1;
        }
        if c.is_whitespace() || matches!(c, ';' | '|' | '&' | '<' | '>' | '(' | ')') {
            break;
        }
        match c {
            '\\' => {
                quoted_or_escaped = true;
                match chars.get(i + 1) {
                    // `\\%%EOF` expands to `\%EOF`: the
                    // percent pair is one literal segment
                    // behind the escape.
                    Some('%') if chars.get(i + 2) == Some(&'%') => {
                        word.push('%');
                        i += 3;
                    }
                    // `\%{expand:EOF}` expands in rpm with
                    // the backslash retained, escaping the
                    // first expanded character; a literal
                    // plain expansion names the same word.
                    Some('%') if matches!(chars.get(i + 2), Some('{' | '(')) => {
                        let (expanded, end, quoted) = heredoc_macro_segment(chars, i + 1);
                        match expanded {
                            Some(expanded)
                                if !quoted
                                    && !expanded.is_empty()
                                    && expanded.chars().all(|c| {
                                        !c.is_whitespace()
                                            && !matches!(
                                                c,
                                                ';' | '|'
                                                    | '&'
                                                    | '<'
                                                    | '>'
                                                    | '('
                                                    | ')'
                                                    | '\''
                                                    | '"'
                                                    | '\\'
                                                    | '$'
                                                    | '`'
                                                    | '%'
                                            )
                                    }) =>
                            {
                                word.push_str(&expanded);
                            }
                            _ => unjudgeable = true,
                        }
                        i = end;
                    }
                    Some(next) => {
                        word.push(*next);
                        i += 2;
                    }
                    None => {
                        unjudgeable = true;
                        i += 1;
                    }
                }
            }
            '\'' | '"' => {
                quoted_or_escaped = true;
                i += 1;
                let mut closed = false;
                while i < chars.len() {
                    let inner = chars[i];
                    if inner == c {
                        closed = true;
                        i += 1;
                        break;
                    }
                    if inner == '%' {
                        // A macro segment inside the quoted
                        // segment expands-or-unjudgeable like
                        // an unquoted one.
                        let (expanded, end, _) = heredoc_macro_segment(chars, i);
                        match expanded {
                            Some(expanded) => word.push_str(&expanded),
                            None => unjudgeable = true,
                        }
                        i = end;
                        continue;
                    }
                    if inner == '\\' && c == '"' {
                        // Inside double quotes a backslash is
                        // literal except before `$`, a
                        // backtick, `"`, or a backslash.
                        match chars.get(i + 1) {
                            Some(next @ ('$' | '`' | '"' | '\\')) => {
                                word.push(*next);
                                i += 2;
                            }
                            _ => {
                                word.push('\\');
                                i += 1;
                            }
                        }
                        continue;
                    }
                    word.push(inner);
                    i += 1;
                }
                if !closed {
                    unjudgeable = true;
                }
            }
            '%' => {
                macro_segment = true;
                let (expanded, end, quoted) = heredoc_macro_segment(chars, i);
                match expanded {
                    Some(expanded) => {
                        word.push_str(&expanded);
                        quoted_or_escaped |= quoted;
                    }
                    None => unjudgeable = true,
                }
                i = end;
            }
            '$' if matches!(chars.get(i + 1), Some('\'' | '"')) => {
                // A `$'...'` ANSI-C quote segment (escapes
                // decoded) or a `$"..."` quote segment:
                // both name the word, composed with the
                // segments around them, and a macro segment
                // inside expands like a quoted one.
                quoted_or_escaped = true;
                let quote = chars[i + 1];
                i += 2;
                let mut closed = false;
                while i < chars.len() {
                    let inner = chars[i];
                    if inner == quote {
                        closed = true;
                        i += 1;
                        break;
                    }
                    if inner == '%' {
                        let (expanded, end, _) = heredoc_macro_segment(chars, i);
                        match expanded {
                            Some(expanded) => word.push_str(&expanded),
                            None => unjudgeable = true,
                        }
                        i = end;
                        continue;
                    }
                    if inner == '\\' {
                        if quote == '"' {
                            match chars.get(i + 1) {
                                Some(next @ ('$' | '`' | '"' | '\\')) => {
                                    word.push(*next);
                                    i += 2;
                                }
                                _ => {
                                    word.push('\\');
                                    i += 1;
                                }
                            }
                            continue;
                        }
                        match ansi_c_escape(chars, i) {
                            Some((decoded, end)) => {
                                word.push(decoded);
                                i = end;
                            }
                            None => {
                                // An escape that cannot be
                                // decoded here is
                                // unjudgeable, never a
                                // misnamed delimiter.
                                unjudgeable = true;
                                i += 2;
                            }
                        }
                        continue;
                    }
                    word.push(inner);
                    i += 1;
                }
                if !closed {
                    unjudgeable = true;
                }
            }
            '$' => {
                // A `$` expansion segment: its value cannot
                // be read literally.
                let name_len = chars[i + 1..]
                    .iter()
                    .take_while(|c| c.is_ascii_alphanumeric() || **c == '_')
                    .count();
                if matches!(chars.get(i + 1), Some('{' | '(')) {
                    let mut closers = MacroClosers::default();
                    closers.open_macro(chars[i + 1]);
                    i += 2;
                    while i < chars.len() && !closers.is_empty() {
                        let inner = chars[i];
                        if inner == '\\' {
                            i += 2;
                            continue;
                        }
                        if matches!(inner, '{' | '(' | '}' | ')') {
                            closers.plain_or_close(inner);
                        }
                        i += 1;
                    }
                    unjudgeable = true;
                } else if name_len > 0 {
                    unjudgeable = true;
                    i += 1 + name_len;
                } else {
                    word.push(c);
                    i += 1;
                }
            }
            '`' => {
                unjudgeable = true;
                i += 1;
                while i < chars.len() && chars[i] != '`' {
                    i += 1;
                }
                i = (i + 1).min(chars.len());
            }
            _ => {
                word.push(c);
                i += 1;
            }
        }
    }
    if unjudgeable {
        return Some((HeredocDelimiter::Unjudgeable, i, quoted_or_escaped));
    }
    if word.is_empty() && !quoted_or_escaped && macro_segment {
        // An empty expansion alone (`<<%{expand:}`) names
        // no delimiter here: the word after it in the
        // expanded reading cannot be bounded.
        return Some((HeredocDelimiter::Unjudgeable, i, quoted_or_escaped));
    }
    if (word.is_empty() && !quoted_or_escaped)
        || (!quoted_or_escaped && word.chars().all(|c| c.is_ascii_digit()))
    {
        return None;
    }
    Some((HeredocDelimiter::Word(word), i, quoted_or_escaped))
}

/// One macro segment in a heredoc delimiter word at `at`
/// (a `%`): the literal text it expands to, its end, and
/// whether a quote or escape segment inside it
/// contributed. A literal `%{expand:}` segment expands
/// in place, `%%` is a literal percent, and a bare `%`
/// is literal; every other macro segment is
/// unjudgeable.
fn heredoc_macro_segment(chars: &[char], at: usize) -> (Option<String>, usize, bool) {
    match chars.get(at + 1) {
        Some('%') => (Some("%".to_string()), at + 2, false),
        Some('{' | '(') => {
            let mut closers = MacroClosers::default();
            closers.open_macro(chars[at + 1]);
            let mut i = at + 2;
            while i < chars.len() && !closers.is_empty() {
                let inner = chars[i];
                if inner == '\\' {
                    i += 2;
                    continue;
                }
                if inner == '%' && matches!(chars.get(i + 1), Some('{' | '(')) {
                    closers.open_macro(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if matches!(inner, '{' | '(' | '}' | ')') {
                    closers.plain_or_close(inner);
                }
                i += 1;
            }
            if !closers.is_empty() {
                return (None, i, false);
            }
            let raw: String = chars[at..i].iter().collect();
            let expanded = raw
                .strip_prefix("%{expand:")
                .and_then(|rest| rest.strip_suffix('}'))
                .and_then(|inner| {
                    if inner.is_empty() {
                        return Some((String::new(), false));
                    }
                    let inner_chars: Vec<char> = inner.chars().collect();
                    match heredoc_word_segments(&inner_chars, 0, None) {
                        Some((HeredocDelimiter::Word(word), end, quoted))
                            if end == inner_chars.len() =>
                        {
                            Some((word, quoted))
                        }
                        _ => None,
                    }
                });
            match expanded {
                Some((expanded, quoted)) => (Some(expanded), i, quoted),
                None => (None, i, false),
            }
        }
        _ => {
            let name_len = chars[at + 1..]
                .iter()
                .take_while(|c| c.is_ascii_alphanumeric() || **c == '_')
                .count();
            if name_len > 0 {
                (None, at + 1 + name_len, false)
            } else {
                (Some("%".to_string()), at + 1, false)
            }
        }
    }
}

/// The heredoc delimiter a script line opens (`<<EOF`,
/// `<<-EOF`, `<<\"EOF\"`, `<<EOF-1`), or `None`. A herestring
/// (`<<<`) opens no body, and a `<<` inside quotes, a comment,
/// a macro span, or arithmetic (`$((a << b))`) is not an
/// operator. The body lines are text, not commands.
fn heredoc_delimiter(line: &str) -> Option<HeredocDelimiter> {
    let chars: Vec<(usize, char)> = line.char_indices().collect();
    // The shared scanner-state model: a `<<` inside
    // quotes, a comment, or a macro span is not an
    // operator — a macro expansion that expands to a
    // comment (`%{expand:# <<EOF}`) opens no heredoc, and
    // a `<<` inside a span is unjudgeable, never a certain
    // heredoc swallowing the following lines.
    let mut scanner = ScannerState::span();
    // Plain chars for the delimiter reader, materialized
    // once at the first heredoc operator: a line of
    // failed `<<` operators must not re-collect per try.
    let mut word_chars: Option<Vec<char>> = None;
    let mut i = 0;
    while i < chars.len() {
        let (at, c) = chars[i];
        if (!scanner.in_macro() || (scanner.in_plain_nested() && !scanner.plain_segment_open()))
            && !scanner.quote_open()
            && !scanner.is_escaped()
            && !scanner.in_word_text_expansion()
        {
            let next = chars.get(i + 1).map(|(_, next)| *next);
            let arithmetic = (c == '$'
                && next == Some('(')
                && chars.get(i + 2).map(|(_, next)| *next) == Some('('))
                || (c == '(' && next == Some('(') && scanner.at_word_start);
            if arithmetic {
                // Arithmetic: `<<` inside is a shift, not a
                // heredoc. A bare `((` whose span does not
                // close on the line is a nested subshell,
                // and a heredoc inside it still opens.
                let mut depth = 0usize;
                let mut j = if c == '$' { i + 1 } else { i };
                while j < chars.len() {
                    match chars[j].1 {
                        '(' => depth += 1,
                        ')' => {
                            depth -= 1;
                            if depth == 0 {
                                j += 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                    j += 1;
                }
                if depth == 0 {
                    i = j;
                    scanner.at_word_start = false;
                    continue;
                }
            }
            if c == '<' && next == Some('<') {
                if chars.get(i + 2).map(|(_, next)| *next) == Some('<') {
                    // Herestring: no body follows.
                    i += 3;
                    scanner.at_word_start = false;
                    continue;
                }
                let mut j = i + 2;
                if chars.get(j).map(|(_, next)| *next) == Some('-') {
                    j += 1;
                }
                while chars.get(j).is_some_and(|(_, c)| c.is_whitespace()) {
                    j += 1;
                }
                // The delimiter word reads through escape,
                // quote, and macro state, never truncated
                // at the first quote or macro. Its reader
                // takes plain chars, cached above.
                let word_chars =
                    word_chars.get_or_insert_with(|| chars.iter().map(|(_, c)| *c).collect());
                if scanner.exotic_construct() {
                    // The operator stands after an exotic
                    // construct: whether it is inside the
                    // macro span the fallback read longer is
                    // unjudgeable, never a certain heredoc
                    // swallowing the following lines.
                    return Some(HeredocDelimiter::Unjudgeable);
                }
                if let Some((delimiter, _)) =
                    heredoc_word(word_chars, j, scanner.plain_nested_closer())
                {
                    return Some(delimiter);
                }
                i = j;
                scanner.at_word_start = false;
                continue;
            }
        }
        match scanner.step(
            c,
            &line[at + c.len_utf8()..],
            chars.get(i + 1).map(|(_, next)| *next),
        ) {
            ScanStep::Comment => break,
            ScanStep::MacroOpen
            | ScanStep::PlainMacroOpen
            | ScanStep::ShellOpen(_)
            | ScanStep::EscapedPercent => i += 1,
            _ => {}
        }
        i += 1;
    }
    // No operator found, but an exotic construct may have
    // hidden one inside the span the fallback read
    // longer: unjudgeable, never a certain non-heredoc.
    // A delimiter read before any exotic construct above
    // returns exact, as written.
    if scanner.exotic_construct() {
        return Some(HeredocDelimiter::Unjudgeable);
    }
    None
}

/// The spec's logical lines for the patch scan, joined
/// section-aware: a backslash continuation (or an open quote)
/// in a script section or a macro body joins the next line as
/// an argument to the previous command, so `echo applying \`
/// continued onto `%patch0` applies nothing, and a macro
/// definition joins its continued body. A preamble tag, prose,
/// or list continuation never joins, so it cannot swallow the
/// next definition, section, or entry. The splice is
/// shell-exact: backslash-newline vanishes with no inserted
/// space (a mid-token `%pat\` + `ch0` applies), and
/// backslash-space is an escaped space, not a continuation.
///
/// The joined line accumulates in place and its head facts
/// (first token, definition standing, trailing backslashes,
/// quote state) update from each appended segment alone, so
/// a line joined from thousands of continuations costs its
/// total length, not the square of it.
fn logical_lines(content: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut pending: Option<PendingLogical> = None;
    let mut section = PatchSection::Preamble;
    // Closers of a macro definition body still open: lines
    // inside are macro body, joined like script lines.
    let mut macro_stack = MacroClosers::default();
    let mut heredoc: Option<String> = None;
    let mut stopped = false;
    for line in content.lines() {
        let mut joined = match pending.take() {
            Some(head) => head.append(line),
            None => PendingLogical::fresh(line),
        };
        if stopped {
            lines.push(joined.text);
            continue;
        }
        if let Some(delimiter) = &heredoc {
            if joined.text.trim() == delimiter {
                heredoc = None;
            }
            lines.push(joined.text);
            continue;
        }
        let token = joined.token();
        let token_section = patch_section(token);
        let token_changelog = is_changelog_token(token);
        let in_macro_body = !macro_stack.is_empty();
        let is_define = joined.is_define();
        let joinable = token_section.is_none()
            && !token_changelog
            && (in_macro_body || section == PatchSection::Script || is_define);
        let backslash_continuation = joined.trailing_backslashes % 2 == 1;
        // A backslash continuation joins whatever the quote
        // state, so the quote scan runs only when it decides.
        let quote_continuation = joinable
            && !backslash_continuation
            && !joined.starts_with_hash()
            && joined.ends_in_quote();
        if joinable && (backslash_continuation || quote_continuation) {
            if backslash_continuation {
                joined.pop_continuation();
                joined.splice_space = false;
            } else {
                joined.splice_space = true;
            }
            pending = Some(joined);
            continue;
        }
        // A section or %changelog token inside a macro
        // body is body text: it moves no section state and
        // stops no scan.
        if !in_macro_body && token_changelog {
            stopped = true;
        } else if !in_macro_body && let Some(next) = token_section {
            section = next;
        }
        if section == PatchSection::Script && !in_macro_body && !is_define {
            heredoc = heredoc_body_state(heredoc_delimiter(&joined.text));
        }
        if in_macro_body || is_define {
            // An exotic body line joins the next line
            // through the quote scan above and its stack
            // is the fallback reading; the patch scan
            // records the unjudgeable verdict on the joined
            // line, so no separate signal is kept here.
            let _ = macro_stack_update(&mut macro_stack, &joined.text);
        }
        lines.push(joined.text);
    }
    if let Some(head) = pending {
        lines.push(head.text);
    }
    lines
}

/// One logical line being joined: the accumulated text and
/// the head facts the join judgement reads, each updated
/// from the appended segment alone.
struct PendingLogical {
    text: String,
    /// The next segment splices with one space (open
    /// quote) rather than none (backslash).
    splice_space: bool,
    /// Byte index of the first non-whitespace character,
    /// or `None` while the text is all whitespace.
    content_start: Option<usize>,
    /// Byte index where the first token ends, or `None`
    /// while it runs to the end of the text.
    token_end: Option<usize>,
    /// The definition standing when it cannot change by
    /// appending; `None` while an appended segment could
    /// still complete (or break) a definition spelling.
    define: Option<bool>,
    /// Incremental scan of a `%define-` head: the state
    /// after `define_scan_len` trimmed bytes, and the state
    /// before the last scanned byte (the splice pop of a
    /// trailing backslash rolls back to it).
    define_scan: DefineScan,
    define_scan_prev: DefineScan,
    define_scan_len: usize,
    trailing_backslashes: usize,
    /// The quote scan over the first `quote_fed_len` bytes
    /// of the text, when one has run and may be extended.
    quote_scan: Option<QuoteScan>,
    quote_fed_len: usize,
}

impl PendingLogical {
    fn fresh(line: &str) -> Self {
        let mut pending = PendingLogical {
            text: line.to_string(),
            splice_space: false,
            content_start: None,
            token_end: None,
            define: None,
            define_scan: DefineScan::Head,
            define_scan_prev: DefineScan::Head,
            define_scan_len: 0,
            trailing_backslashes: line.chars().rev().take_while(|c| *c == '\\').count(),
            quote_scan: None,
            quote_fed_len: 0,
        };
        pending.refresh_head_facts(0);
        pending
    }

    /// Append the next physical line under the splice the
    /// pending head carries.
    fn append(mut self, line: &str) -> Self {
        let head_len = self.text.len();
        let appended_start;
        if self.splice_space {
            self.text.push(' ');
            appended_start = self.text.len();
            self.text.push_str(line.trim());
        } else {
            appended_start = head_len;
            self.text.push_str(line);
        }
        // The trailing backslash run: the appended segment
        // alone decides it, unless the segment is nothing
        // but backslashes under a backslash splice, where
        // the head run continues into it.
        let appended = &self.text[appended_start..];
        let appended_run = appended.chars().rev().take_while(|c| *c == '\\').count();
        self.trailing_backslashes = if appended.is_empty() && !self.splice_space {
            self.trailing_backslashes
        } else if !self.splice_space && appended_run == appended.len() && !appended.is_empty() {
            self.trailing_backslashes + appended_run
        } else {
            appended_run
        };
        self.refresh_head_facts(appended_start);
        self
    }

    /// Update the head facts from the text at and after
    /// `appended_start`: the content start and token end
    /// settle once and never move, and the definition
    /// standing recomputes only while it is unsettled.
    fn refresh_head_facts(&mut self, appended_start: usize) {
        if self.content_start.is_none() {
            self.content_start = self.text[appended_start..]
                .char_indices()
                .find(|(_, c)| !c.is_whitespace())
                .map(|(at, _)| appended_start + at);
        }
        if self.token_end.is_none()
            && let Some(start) = self.content_start
        {
            if self.splice_space && appended_start > start + 1 {
                // The inserted splice space terminates the
                // token the head carried.
                self.token_end = Some(appended_start - 1);
            } else {
                // The token search resumes where the
                // appended segment starts: everything
                // before it is the unterminated token
                // itself.
                let search_from = start.max(appended_start);
                self.token_end = self.text[search_from..]
                    .char_indices()
                    .find(|(_, c)| c.is_whitespace())
                    .map(|(at, _)| search_from + at);
            }
        }
        self.refresh_define_scan();
        if self.define.is_none() {
            self.define = match self.define_scan {
                DefineScan::SettledTrue => Some(true),
                DefineScan::SettledFalse => Some(false),
                _ if self.trimmed().starts_with("%define-") => None,
                _ => define_fact(self.trimmed(), self.token(), self.token_end.is_some()),
            };
        }
    }

    /// Extend the `%define-` head scan over the trimmed
    /// bytes not yet scanned: each byte transitions once,
    /// so an options token grown by thousands of
    /// continuations costs its total length.
    fn refresh_define_scan(&mut self) {
        if !self.trimmed().starts_with("%define-") {
            self.define_scan = DefineScan::Head;
            self.define_scan_prev = DefineScan::Head;
            self.define_scan_len = 0;
            return;
        }
        if self.define_scan_len < "%define-".len() {
            self.define_scan = DefineScan::OptionsInitial;
            self.define_scan_prev = DefineScan::OptionsInitial;
            self.define_scan_len = "%define-".len();
        }
        while let Some(c) = self.trimmed()[self.define_scan_len..].chars().next() {
            self.define_scan_prev = self.define_scan;
            self.define_scan = self.define_scan.step(c);
            self.define_scan_len += c.len_utf8();
        }
    }

    /// Pop the splice backslash. When it was the only
    /// non-whitespace character, no token stands: the
    /// cached head facts reset so the appended segment
    /// reads as the fresh head it is.
    fn pop_continuation(&mut self) {
        if self.define_scan_len == self.trimmed().len() && self.define_scan_len > 0 {
            if self.define_scan_prev != self.define_scan {
                // The backslash settled the standing; the
                // spliced segment rejudges it.
                self.define = None;
            }
            self.define_scan = self.define_scan_prev;
            self.define_scan_len -= 1;
        }
        self.text.pop();
        self.trailing_backslashes -= 1;
        if self.content_start == Some(self.text.len()) {
            self.content_start = None;
            self.token_end = None;
            self.define = None;
            self.define_scan = DefineScan::Head;
            self.define_scan_prev = DefineScan::Head;
            self.define_scan_len = 0;
        }
    }

    fn trimmed(&self) -> &str {
        match self.content_start {
            Some(start) => &self.text[start..],
            None => "",
        }
    }

    fn token(&self) -> &str {
        match self.content_start {
            Some(start) => &self.text[start..self.token_end.unwrap_or(self.text.len())],
            None => "",
        }
    }

    fn starts_with_hash(&self) -> bool {
        self.trimmed().starts_with('#')
    }

    fn is_define(&mut self) -> bool {
        if let Some(define) = self.define {
            return define;
        }
        if self.trimmed().starts_with("%define-") {
            // The cached scan answers for this segment:
            // a valid name stands, options or an unclosed
            // parameter list do not yet.
            return matches!(self.define_scan, DefineScan::Name | DefineScan::SettledTrue);
        }
        // An unsettled standing still answers for this
        // segment exactly as the direct reading does.
        is_define_line(self.trimmed())
    }

    /// Whether the joined text ends inside an open quote,
    /// extending the carried scan over the appended
    /// segment alone when it may be extended.
    fn ends_in_quote(&mut self) -> bool {
        if let Some(scan) = &self.quote_scan {
            let delta = &self.text[self.quote_fed_len..];
            if !scan.invalid && (scan.comment || !scan.boundary_invalid(delta)) {
                let mut scan = self.quote_scan.take().expect("checked above");
                scan.feed(delta);
                self.quote_fed_len = self.text.len();
                let verdict = scan.verdict();
                if !scan.invalid {
                    self.quote_scan = Some(scan);
                }
                return verdict;
            }
        }
        let mut scan = QuoteScan::default();
        scan.feed(&self.text);
        self.quote_fed_len = self.text.len();
        let verdict = scan.verdict();
        self.quote_scan = if scan.invalid { None } else { Some(scan) };
        verdict
    }
}

/// The incremental reading of a `%define-` head: glued
/// `-e`/`-g` options, then the name, then an optional
/// parameter list. Mirrors `parse_macro_definition` for
/// the glued spelling without rescanning the head.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DefineScan {
    Head,
    /// The glued dash with no option letter yet: anything
    /// but `e`/`g` next is no definition.
    OptionsInitial,
    Options,
    /// Whitespace after glued options: a name or another
    /// `-e`/`-g` option token follows.
    OptionsSep,
    OptionsDash,
    Name,
    Params,
    SettledTrue,
    SettledFalse,
}

impl DefineScan {
    fn step(self, c: char) -> Self {
        match self {
            DefineScan::Head => DefineScan::Head,
            DefineScan::OptionsInitial => match c {
                'e' | 'g' => DefineScan::Options,
                _ => DefineScan::SettledFalse,
            },
            DefineScan::Options => match c {
                'e' | 'g' => DefineScan::Options,
                ' ' | '\t' => DefineScan::OptionsSep,
                c if c.is_ascii_alphabetic() || c == '_' => DefineScan::Name,
                _ => DefineScan::SettledFalse,
            },
            DefineScan::OptionsSep => match c {
                ' ' | '\t' => DefineScan::OptionsSep,
                '-' => DefineScan::OptionsDash,
                c if c.is_ascii_alphabetic() || c == '_' => DefineScan::Name,
                _ => DefineScan::SettledFalse,
            },
            DefineScan::OptionsDash => match c {
                'e' | 'g' => DefineScan::Options,
                _ => DefineScan::SettledFalse,
            },
            DefineScan::Name => match c {
                c if c.is_ascii_alphanumeric() || c == '_' => DefineScan::Name,
                '(' => DefineScan::Params,
                _ => DefineScan::SettledTrue,
            },
            DefineScan::Params => match c {
                ')' => DefineScan::SettledTrue,
                _ => DefineScan::Params,
            },
            DefineScan::SettledTrue => DefineScan::SettledTrue,
            DefineScan::SettledFalse => DefineScan::SettledFalse,
        }
    }
}

/// The definition standing of a trimmed logical line when
/// appending a segment cannot change it: `Some` settled,
/// `None` while the spelling could still complete or break
/// (an unterminated keyword token, a `%define-` options
/// spelling with no name yet).
fn define_fact(trimmed: &str, token: &str, token_terminated: bool) -> Option<bool> {
    if !token_terminated {
        // The token is the whole trimmed line: an exact
        // keyword could still grow into a different token,
        // a keyword prefix could still complete, and an
        // options spelling still owes its name. Judging
        // from the token alone keeps a single token grown
        // by thousands of continuations off the square of
        // its length.
        // The splice pops one trailing backslash before
        // the appended segment lands, so the token minus
        // that backslash is what the segment completes:
        // `%define\` + ` foo` and a keyword split
        // mid-spelling spell the definition the joined
        // text carries.
        let spliced = token.strip_suffix('\\').unwrap_or(token);
        let could_complete = "%define".starts_with(spliced)
            || "%global".starts_with(spliced)
            || spliced.starts_with("%define-");
        return (!could_complete).then_some(false);
    }
    if is_define_line(trimmed) {
        // A terminated keyword token stands whatever
        // follows.
        return Some(true);
    }
    // A terminated token that is no keyword can never
    // become one by appending, except the options spelling
    // still owing its name.
    (!token.starts_with("%define-")).then_some(false)
}

/// Scan one spec's patch definitions and applications. The scan
/// stops at `%changelog`: the prose after it carries no tags.
/// A `%define`/`%global` or `%include` is a parser directive in
/// any section, so it reads the same in a script, prose, or
/// list section as in the preamble.
fn scan_patches(content: &str) -> PatchScan {
    let mut scan = PatchScan::default();
    let mut section = PatchSection::Preamble;
    // Closers of a macro definition body still open: lines
    // inside are macro body, not applications.
    let mut macro_stack = MacroClosers::default();
    // A `BuildSystem:` tag generates `%prep` (applying every
    // patch) only when the spec defines no `%prep` of its
    // own; an explicit `%prep` without `%buildsystem_prep`
    // applies nothing by itself.
    let mut build_system = false;
    let mut saw_prep = false;
    // The heredoc body being read, when one is open: its
    // lines are text, not commands.
    let mut heredoc: Option<String> = None;
    // Brace depth inside a shell function definition: its
    // body may or may not be called, so applications there
    // warn like macro mentions instead of passing silently.
    let mut function_depth: Option<i32> = None;
    // A function definition whose body brace opens on the
    // next line (`apply_fix()` then `{`).
    let mut pending_function = false;
    // The highest patch number defined so far, tracked as
    // definitions land: a patch list numbers its entries
    // after it without rescanning every definition.
    let mut highest_def: Option<u32> = None;
    for line in logical_lines(content) {
        let trimmed = line.trim_start();
        // A %changelog spelled inside a macro body or a
        // heredoc body is body text, not the section: the
        // stop is judged only at top level.
        if !macro_stack.is_empty() {
            if macro_stack_update(&mut macro_stack, &line) {
                scan.add_unjudgeable("a macro body read under the exotic fallback");
            }
            record_mentioned_line(&mut scan, trimmed, MentionContext::MacroDefinition);
            continue;
        }
        if let Some(delimiter) = &heredoc {
            if trimmed.trim_end() == delimiter {
                heredoc = None;
            }
            continue;
        }
        if is_changelog_token(first_token(trimmed)) {
            break;
        }
        if trimmed.starts_with('#') {
            // A commented application in a script or the preamble
            // is a deliberate disable: recorded, not applied.
            if matches!(section, PatchSection::Script | PatchSection::Preamble) {
                record_commented_line(&mut scan, trimmed.trim_start_matches('#').trim_start());
            }
            continue;
        }
        let token = first_token(trimmed);
        if let Some(next) = patch_section(token) {
            section = next;
            if SectionKind::classify(token) == Some(SectionKind::Prep) {
                saw_prep = true;
            }
            function_depth = None;
            pending_function = false;
            continue;
        }
        if matches!(
            ParserDirectiveKind::classify(token),
            Some(ParserDirectiveKind::Include | ParserDirectiveKind::Load)
        ) {
            // %include and %load both pull definitions from
            // outside the view.
            scan.hidden_defs = true;
            scan.add_unjudgeable("an %include/%load outside the view");
            continue;
        }
        if is_define_line(trimmed) {
            // The definition line itself names the macro; an
            // application in its body may or may not expand
            // where it is invoked.
            record_mentioned_line(&mut scan, trimmed, MentionContext::MacroDefinition);
            if macro_stack_update(&mut macro_stack, &line) {
                scan.add_unjudgeable("a macro body read under the exotic fallback");
            }
            continue;
        }
        if section == PatchSection::Script
            && (function_depth.is_some() || pending_function || is_function_definition(trimmed))
        {
            let opens = function_body_opens(trimmed);
            let (delta, exotic) = brace_delta(trimmed);
            // An exotic line's brace state is the fallback
            // reading: the function body stays open and the
            // spec reports unjudgeable, never a depth judged
            // exact by a boundary the fallback moved.
            let depth = if exotic {
                scan.add_unjudgeable("a shell function body read under the exotic fallback");
                (function_depth.unwrap_or(0) + delta).max(1)
            } else {
                function_depth.unwrap_or(0) + delta
            };
            record_mentioned_line(&mut scan, trimmed, MentionContext::ShellFunction);
            if depth > 0 {
                function_depth = Some(depth);
                pending_function = false;
            } else if function_depth.is_some() {
                function_depth = None;
                pending_function = false;
            } else {
                // Definition line with no body opener yet:
                // the brace may open on the next line.
                pending_function = !opens;
                function_depth = None;
            }
            continue;
        }
        match section {
            PatchSection::PatchList => {
                if !trimmed.is_empty()
                    && !is_conditional_directive(token)
                    && !is_parser_directive(token)
                {
                    // List entries take sequential numbers after
                    // the highest tag definition so far; past
                    // the highest representable number the entry
                    // cannot be numbered and the spec reports
                    // skipped instead of wrapping onto Patch0.
                    let number = match highest_def {
                        None => Some(0),
                        Some(highest) => highest.checked_add(1),
                    };
                    match number {
                        Some(number) => {
                            highest_def = Some(number);
                            scan.defs.push(PatchDef {
                                number,
                                value: first_token(trimmed).to_string(),
                                from_list: true,
                            });
                        }
                        None => {
                            scan.add_unjudgeable("a patch number out of range");
                        }
                    }
                }
            }
            PatchSection::SourceList | PatchSection::Prose => {}
            PatchSection::Preamble => match patch_definition(trimmed) {
                Some(PatchDefinition::Defined(number, value)) => {
                    highest_def = Some(highest_def.map_or(number, |highest| highest.max(number)));
                    scan.defs.push(PatchDef {
                        number,
                        value,
                        from_list: false,
                    });
                }
                Some(PatchDefinition::Unjudgeable(reason)) => {
                    if reason == "a macro patch number" {
                        scan.hidden_defs = true;
                    }
                    scan.add_unjudgeable(reason);
                }
                None => {
                    if is_build_system_tag(trimmed) {
                        build_system = true;
                    }
                }
            },
            PatchSection::Script => {
                let applications = line_applications(trimmed);
                scan.applied.extend(applications.numbers);
                scan.auto.merge(applications.auto);
                for reason in applications.unjudgeable {
                    scan.add_unjudgeable(reason);
                }
                match heredoc_delimiter(trimmed) {
                    Some(HeredocDelimiter::Unjudgeable) => {
                        scan.add_unjudgeable("a heredoc delimiter macro");
                        heredoc = heredoc_body_state(Some(HeredocDelimiter::Unjudgeable));
                    }
                    delimiter => heredoc = heredoc_body_state(delimiter),
                }
            }
        }
    }
    if build_system && !saw_prep {
        scan.auto.all = true;
    }
    scan
}

/// Whether a script line opens a shell function definition:
/// `name() {`, `name () {`, `function name {`,
/// `function name() {`, a subshell body `name() (`, or the
/// definition alone with its brace on the next line. The
/// body runs only if called.
fn is_function_definition(trimmed: &str) -> bool {
    let mut words = trimmed.split_whitespace().peekable();
    let Some(first) = words.next() else {
        return false;
    };
    let name = if first == "function" {
        let Some(word) = words.next() else {
            return false;
        };
        word.strip_suffix("()").unwrap_or(word)
    } else if let Some(name) = first.strip_suffix("()") {
        name
    } else if words.peek().is_some_and(|word| word.starts_with("()")) {
        first
    } else {
        return false;
    };
    !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.chars().next().is_some_and(|c| c.is_ascii_digit())
}

/// Whether a function definition line opens its body on the
/// same line (a `{` brace group or a `(` subshell).
fn function_body_opens(trimmed: &str) -> bool {
    trimmed.contains('{') || trimmed.trim_end().ends_with('(')
}

/// Net body-brace delta of one line outside quotes and macro
/// expansions: `{`/`}` brace groups and `(`/`)` subshells
/// both nest a function body.
fn brace_delta(line: &str) -> (i32, bool) {
    // The shared scanner-state model: delimiters inside
    // quotes, a comment, a macro span, or a shell
    // expansion carry no brace state, and an escaped or
    // commented closer (`apply() { echo \}`,
    // `apply() { # }`) closes nothing, as in every other
    // scan. A brace attached to a `#` (`echo }#`,
    // `echo {#`, `echo x#}`) is token text and counts
    // nothing.
    let mut scanner = ScannerState::span();
    let mut delta = 0i32;
    let chars: Vec<(usize, char)> = line.char_indices().collect();
    let mut i = 0;
    while i < chars.len() {
        let (at, c) = chars[i];
        let was_in_macro = scanner.in_macro() && !scanner.in_plain_nested();
        let was_in_shell = scanner.in_shell_expansion();
        match scanner.step(
            c,
            &line[at + c.len_utf8()..],
            chars.get(i + 1).map(|(_, next)| *next),
        ) {
            ScanStep::Comment => break,
            ScanStep::MacroOpen
            | ScanStep::PlainMacroOpen
            | ScanStep::ShellOpen(_)
            | ScanStep::EscapedPercent => i += 1,
            ScanStep::Delimiter if !was_in_macro && !was_in_shell => {
                let hash_attached = chars.get(i + 1).map(|(_, next)| *next) == Some('#')
                    || (i > 0 && chars[i - 1].1 == '#');
                delta += match c {
                    '(' => 1,
                    ')' => -1,
                    '{' if !hash_attached => 1,
                    '}' if !hash_attached => -1,
                    _ => 0,
                };
            }
            _ => {}
        }
        i += 1;
    }
    (delta, scanner.exotic_construct())
}
/// Whether a preamble line is a `BuildSystem:` tag with a value:
/// the build-system macros apply the defined patches in `%prep`.
fn is_build_system_tag(trimmed: &str) -> bool {
    let Some(head) = trimmed.get(.."BuildSystem".len()) else {
        return false;
    };
    if !head.eq_ignore_ascii_case("BuildSystem") {
        return false;
    }
    // A comment-only value (`BuildSystem: # cmake`) names no
    // build system, like every other tag reader.
    colon_value(&trimmed["BuildSystem".len()..])
        .is_some_and(|value| !value.is_empty() && !value.starts_with('#'))
}

/// Every defined patch is applied and every applied patch is
/// defined: an unapplied patch is a silently missing fix, and an
/// application of an undefined patch fails the build. A commented
/// or mentioned application warns instead of refusing: the
/// disable is deliberate, or the expansion or call cannot be
/// judged here.
/// A spec the scan cannot judge reports skipped, never passed.
pub struct PatchesAppliedValidator;

impl SourceValidator for PatchesAppliedValidator {
    fn name(&self) -> &'static str {
        "patches-applied"
    }

    fn validate(
        &self,
        new_files: &EffectivePackage,
        _base_files: Option<&EffectivePackage>,
        _ctx: ValidationCtx<'_>,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();
        for (name, content) in new_files.files() {
            if !has_suffix_ci(name, ".spec") {
                continue;
            }
            let scan = scan_patches(content);
            let defined: HashSet<u32> = scan.defs.iter().map(|def| def.number).collect();
            if !scan.hidden_defs {
                let mut referenced: Vec<u32> = scan.applied.iter().copied().collect();
                referenced.sort_unstable();
                for number in referenced {
                    if !defined.contains(&number) {
                        findings.push(Finding::error(
                            "patch-undefined",
                            format!(
                                "{name}: %patch{number} applies Patch{number}, which is not defined"
                            ),
                        ));
                    }
                }
            }
            if !scan.unjudgeable.is_empty() {
                continue;
            }
            // Duplicate definitions of one number report once.
            let mut seen_defs: HashSet<u32> = HashSet::new();
            for def in &scan.defs {
                if !seen_defs.insert(def.number) {
                    continue;
                }
                if scan.applied.contains(&def.number) || scan.auto_applies(def.number) {
                    continue;
                }
                let site = if def.from_list {
                    format!("%patchlist entry {}", def.value)
                } else {
                    format!("Patch{}: {}", def.number, def.value)
                };
                // One warning voice per patch, even when it is
                // both commented out and mentioned.
                let mut warned = false;
                if scan.commented.contains(&def.number) || scan.commented_auto.applies(def.number) {
                    findings.push(Finding::warning(
                        "patch-commented-out",
                        format!("{name}: {site} is applied only in a comment"),
                    ));
                    warned = true;
                } else {
                    let in_macro = scan.macro_mentioned.contains(&def.number)
                        || scan.macro_auto.applies(def.number);
                    let in_function = scan.function_mentioned.contains(&def.number)
                        || scan.function_auto.applies(def.number);
                    if in_macro || in_function {
                        let context = if in_macro && in_function {
                            "a macro definition or shell function"
                        } else if in_macro {
                            "a macro definition"
                        } else {
                            "a shell function"
                        };
                        findings.push(Finding::warning(
                            "patch-macro-mentioned",
                            format!("{name}: {site} is applied only inside {context}"),
                        ));
                        warned = true;
                    }
                }
                if !warned {
                    findings.push(Finding::error(
                        "patch-not-applied",
                        format!("{name}: {site} is defined but never applied"),
                    ));
                }
            }
        }
        findings
    }

    fn skipped(
        &self,
        new_files: &EffectivePackage,
        _base_files: Option<&EffectivePackage>,
        _ctx: ValidationCtx<'_>,
    ) -> Vec<String> {
        if !new_files.has_spec() {
            return vec!["skipped: patches-applied: no .spec file".to_string()];
        }
        new_files
            .files()
            .iter()
            .filter(|(name, _)| has_suffix_ci(name, ".spec"))
            .flat_map(|(name, content)| {
                scan_patches(content)
                    .unjudgeable
                    .into_iter()
                    .map(|reason| format!("skipped: patches-applied: {name}: {reason}"))
                    .collect::<Vec<_>>()
            })
            .collect()
    }
}

/// Why one deciding tag's reading is ambiguous: the tag is
/// guarded (`%if`-family) or duplicated in a preamble the
/// readers take it from, or it (or its absence) is read in
/// unreliable context — a broken conditional structure or an
/// inexact span stands before where it (or its absence) is
/// read, so the context it stands in cannot be trusted even
/// when the tag itself is single and unguarded, or absent.
/// The diagnostic names the actual cause: a lone `Version:` after a stray `%else` is neither
/// guarded nor duplicated, and saying so sends the packager
/// hunting a guard that is not there.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct TagAmbiguity {
    guarded_or_duplicated: bool,
    unreliable_context: bool,
}

impl TagAmbiguity {
    fn is_ambiguous(self) -> bool {
        self.guarded_or_duplicated || self.unreliable_context
    }

    /// The cause as a diagnostic clause, after "the filed
    /// Version: tag".
    fn reason(self) -> &'static str {
        match (self.guarded_or_duplicated, self.unreliable_context) {
            (true, true) => "is guarded or duplicated, in unreliable context",
            (true, false) => "is guarded or duplicated",
            (false, true) => "is read, or its absence is read, in unreliable context",
            (false, false) => "is ambiguous",
        }
    }
}

/// The deciding tags of one spec whose reading is ambiguous:
/// a guarded (`%if`-family) or duplicated `Name:` / `Version:` /
/// `Epoch:` / `Release:` in a preamble the readers take
/// it from, or one read (or absent) in unreliable
/// context. The tag readers take the first occurrence, so a guarded first tag
/// standing over the branch that actually builds — or a
/// duplicate the reader silently drops — would judge an EVR
/// the spec does not carry: a guarded `Version: 9.9` over an
/// `%else` `Version: 1.0` read as newer than a 2.0 base and
/// the downgrade passed. Ambiguous deciding input refuses
/// fail-closed, like a macro `Version:`; the branch is never
/// picked here.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct DecidingTagAmbiguity {
    name: TagAmbiguity,
    version: TagAmbiguity,
    epoch: TagAmbiguity,
    release: TagAmbiguity,
}

fn deciding_tag_ambiguity(content: &str) -> DecidingTagAmbiguity {
    // (occurrences, guarded) per deciding tag in the initial
    // preamble, and again in later (`%package`) preambles.
    // The identity readers take the first occurrence in any
    // preamble, so a deciding tag absent from the initial
    // preamble is read from a later one: a guarded or
    // duplicated spelling there is the same ambiguity,
    // section-shifted. A tag the initial preamble names is
    // read there; later spellings never reach the reader
    // and do not ambiguate it.
    let mut initial = [(0usize, false); 4];
    let mut later = [(0usize, false); 4];
    let mut in_initial = true;
    let mut tainted = [false; 4];
    for line in parse_document(content).lines {
        if line.section.is_some() {
            in_initial = false;
        }
        if !line.context_exact {
            // The context from here is the fallback reading,
            // and the identity readers stop here too, in any
            // preamble: a deciding tag not yet read may
            // stand past this line — an Epoch: after an
            // inexact span in a package preamble reads as
            // absent, epoch 0 — so absent slots taint and
            // only the exact prefix counted above stands.
            for slot in 0..4 {
                tainted[slot] |= initial[slot].0 == 0 && later[slot].0 == 0;
            }
            break;
        }
        if line.macro_depth > 0 || line.continued {
            // A macro body moves neither identity reader: a
            // `%changelog` spelled inside one stops neither
            // them nor this scan, so deciding tags after the
            // body still count.
            continue;
        }
        if matches!(
            line.kind,
            LineKind::Section(ref section) if section.kind == SectionKind::Changelog
        ) {
            break;
        }
        if line.conditional_issue.is_some() {
            // The conditional context from here is unreliable:
            // a deciding tag whose first occurrence (initial
            // or later preamble) stands after the issue, or
            // is absent, is not trusted; one already read
            // stands exact.
            for slot in 0..4 {
                tainted[slot] |= initial[slot].0 == 0 && later[slot].0 == 0;
            }
        }
        if !in_initial && !line.in_preamble() {
            continue;
        }
        let Some(tag) = line.tag() else {
            continue;
        };
        if tag.qualifier.is_some() || !matches!(tag.number, TagNumber::Bare) {
            continue;
        }
        let slot = if tag.name.eq_ignore_ascii_case("name") {
            0
        } else if tag.name.eq_ignore_ascii_case("version") {
            1
        } else if tag.name.eq_ignore_ascii_case("epoch") {
            2
        } else if tag.name.eq_ignore_ascii_case("release") {
            3
        } else {
            continue;
        };
        let counts = if in_initial { &mut initial } else { &mut later };
        counts[slot].0 += 1;
        counts[slot].1 |= line.conditional_depth() > 0;
    }
    let ambiguous = |slot: usize| TagAmbiguity {
        guarded_or_duplicated: initial[slot].0 > 1
            || initial[slot].1
            || (initial[slot].0 == 0 && (later[slot].0 > 1 || later[slot].1)),
        unreliable_context: tainted[slot],
    };
    DecidingTagAmbiguity {
        name: ambiguous(0),
        version: ambiguous(1),
        epoch: ambiguous(2),
        release: ambiguous(3),
    }
}

/// One file set's spec identities with their deciding-tag
/// ambiguity, aligned by index. An ambiguous `Name:` —
/// guarded, duplicated, or read (or absent) in unreliable
/// context — reads as no identity at all, so counterpart
/// matching and the genuinely-new / simply-removed judgement
/// treat it as unreadable, never as the first tag's name.
fn specs_and_ambiguity(
    package: &EffectivePackage,
) -> (Vec<SpecIdentity>, Vec<DecidingTagAmbiguity>) {
    let mut specs = package.specs();
    let ambiguity: Vec<DecidingTagAmbiguity> = package
        .files()
        .iter()
        .filter(|(name, _)| has_suffix_ci(name, ".spec"))
        .map(|(_, content)| deciding_tag_ambiguity(content))
        .collect();
    debug_assert_eq!(specs.len(), ambiguity.len());
    for (spec, ambiguous) in specs.iter_mut().zip(&ambiguity) {
        if ambiguous.name.is_ambiguous() {
            spec.name = None;
        }
    }
    (specs, ambiguity)
}

/// A spec's `Name:` as an identity the downgrade guard can
/// match on: a plain package name, nothing else. An absent,
/// empty, macro-carrying, multi-token, guarded, or duplicated
/// `Name:` is an identity the guard cannot establish — never
/// a name that simply matches nothing, and never a literal
/// two specs happen to share (`%{name}` on both sides proves
/// no identity).
fn spec_identity_name(spec: &SpecIdentity) -> Option<&str> {
    spec.name.as_deref().filter(|name| {
        !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+'))
    })
}

/// The base counterpart of one submitted spec, resolved the one
/// way every consumer resolves it: by file name first
/// (case-insensitive), then by the spec's own `Name:` tag. A
/// file match whose `Name:` matches a different base spec is
/// ambiguous identity, and two counterparts either way is
/// ambiguous — which base EVR the submission replaces is never
/// guessed, and no first match judges beside the ambiguity.
enum Counterpart {
    /// Exactly one base spec, by index.
    One(usize),
    /// No base spec matches.
    None,
    /// Several base specs are named, or file and `Name:` name
    /// different ones: the indices both identities named, and
    /// why the comparison is ambiguous.
    Ambiguous(Vec<usize>, String),
}

impl Counterpart {
    /// The base indices this resolution names, whichever way it
    /// resolved.
    fn indices(&self) -> &[usize] {
        match self {
            Counterpart::One(index) => std::slice::from_ref(index),
            Counterpart::None => &[],
            Counterpart::Ambiguous(indices, _) => indices,
        }
    }
}

fn counterpart(new_spec: &SpecIdentity, base_specs: &[SpecIdentity]) -> Counterpart {
    let by_file: Vec<usize> = base_specs
        .iter()
        .enumerate()
        .filter(|(_, base)| base.file.eq_ignore_ascii_case(&new_spec.file))
        .map(|(index, _)| index)
        .collect();
    let by_name: Vec<usize> = match spec_identity_name(new_spec) {
        Some(name) => base_specs
            .iter()
            .enumerate()
            .filter(|(_, base)| spec_identity_name(base) == Some(name))
            .map(|(index, _)| index)
            .collect(),
        None => Vec::new(),
    };
    let counterparts = if by_file.is_empty() {
        by_name
    } else if by_name.is_empty() || by_name == by_file {
        by_file
    } else {
        return Counterpart::Ambiguous(
            by_file.into_iter().chain(by_name).collect(),
            "its file name and its Name: tag match different base specs, so the EVR comparison is ambiguous"
                .to_string(),
        );
    };
    match counterparts.as_slice() {
        [] => Counterpart::None,
        [index] => Counterpart::One(*index),
        many => Counterpart::Ambiguous(
            many.to_vec(),
            format!(
                "{} base specs match it, so the EVR comparison is ambiguous",
                many.len()
            ),
        ),
    }
}

/// Every submitted spec's counterpart, resolved before any
/// judgement. Claim ambiguity is not resolved here: a base
/// spec claimed by two submitted specs is ambiguous for
/// both claimants only once the caller checks
/// [`base_claim_counts`] — every caller must, so neither
/// claimant judges against it.
fn counterparts_for(new_specs: &[SpecIdentity], base_specs: &[SpecIdentity]) -> Vec<Counterpart> {
    new_specs
        .iter()
        .map(|new_spec| counterpart(new_spec, base_specs))
        .collect()
}

/// How many submitted specs claim each base spec, counting
/// every index a resolution names: a base claimed more than
/// once has no single submitted counterpart, so a one-to-one
/// claim on it beside another claimant — a retained `foo.spec`
/// renamed to `Name: bar` beside an added `renamed.spec`
/// carrying `Name: foo`, both naming the base
/// `foo.spec`/`Name: foo` — is ambiguous identity for every
/// claimant, never two judgements against the same base EVR.
fn base_claim_counts(counterparts: &[Counterpart], base_len: usize) -> Vec<usize> {
    let mut claims = vec![0usize; base_len];
    for counterpart in counterparts {
        // One submitted spec naming a base twice (file and
        // Name: both) is one claim, not two.
        let mut named: Vec<usize> = Vec::new();
        for index in counterpart.indices() {
            if !named.contains(index) {
                named.push(*index);
                claims[*index] += 1;
            }
        }
    }
    claims
}

/// The base spec the version-downgrade guard compares a new spec
/// against, when exactly one counterpart resolves: the same
/// file name first, then the same `Name:` tag. One match rule
/// for the guard and for the spec-shape check's duplicate
/// suppression, so the two cannot disagree about which specs
/// the guard judges. An ambiguous resolution matches nothing
/// here — the guard refuses it as ambiguous, and the shape
/// check keeps its own voice beside that refusal.
fn matched_base_spec<'a>(
    new_spec: &SpecIdentity,
    base_specs: &'a [SpecIdentity],
) -> Option<&'a SpecIdentity> {
    match counterpart(new_spec, base_specs) {
        Counterpart::One(index) => Some(&base_specs[index]),
        Counterpart::None | Counterpart::Ambiguous(..) => None,
    }
}

/// The version-downgrade guard's decision for one matched pair:
/// every refusal cause named, so the guard renders its diagnostic
/// from the verdict and the spec-shape check suppresses its
/// duplicate voice exactly where the verdict is an error. One
/// decision for both, so the two cannot disagree about which
/// shape errors the guard already voices.
enum DowngradeVerdict {
    FiledVersionMissing,
    FiledVersionMacro,
    BaseVersionMissing,
    BaseVersionMacro,
    FiledEpochInvalid,
    BaseEpochInvalid,
    /// The filed EVR is older: epoch or version below the base,
    /// or a release drop on an epoch+version tie. The
    /// parsed epochs ride along for the EVR spelling.
    Downgrade {
        filed_epoch: u64,
        current_epoch: u64,
    },
    /// An epoch+version tie with a `Release:` missing on one
    /// side only, or present-but-empty on either side. The same
    /// absence on both sides ties equal: neither spec names a
    /// release the other drops.
    ReleaseMissing,
    /// A deciding tag (`Version:` / `Epoch:`, or `Release:` on
    /// an epoch+version tie) whose reading is ambiguous on
    /// one side — guarded or duplicated, or read (or
    /// absent) in unreliable context: which spelling
    /// stands, if any, is not guessed, so no ordering
    /// exists. The reason names the actual cause for the
    /// diagnostic.
    AmbiguousTag {
        side: &'static str,
        tag: &'static str,
        reason: &'static str,
    },
    /// An epoch+version tie whose differing release spellings
    /// claim no ordering: differing macro/counter skeletons,
    /// a macro spelling against a concrete or counter
    /// release, a concrete release a counter may or may not
    /// reach, or a malformed spelling. Unjudgeable refuses,
    /// like a macro `Version:`.
    ReleaseUnjudgeable,
    /// Newer by EVR: epoch or version above the base, or a
    /// release bump on an epoch+version tie. The parsed epochs
    /// ride along for the EVR spelling, like the downgrade.
    Newer {
        filed_epoch: u64,
        current_epoch: u64,
    },
    /// No downgrade and not newer: a tie whose releases order
    /// equal (identical spellings, the same macro/counter
    /// skeleton with literal segments tying, the
    /// build-counter placeholder, or a counter-bearing
    /// release whose zero lower bound reaches the concrete
    /// release it replaces).
    Ok,
}

impl DowngradeVerdict {
    fn is_error(&self) -> bool {
        !matches!(self, DowngradeVerdict::Ok | DowngradeVerdict::Newer { .. })
    }
}

/// The epoch a spec names: absent is 0, a present spelling that
/// is not a plain integer (empty, a macro, overflowing) is
/// unreadable — guessing 0 there would hide an epoch drop.
fn parse_epoch(epoch: Option<&str>) -> Option<u64> {
    match epoch {
        None => Some(0),
        Some(epoch) if !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()) => {
            epoch.parse::<u64>().ok()
        }
        Some(_) => None,
    }
}

/// Split a release spelling into literal, macro, and OBS
/// build-counter segments. Only the shallow shapes a release
/// carries are segments: `%{name}` / `%{?name}` and bare
/// `%name`, a name starting with a letter, and the OBS
/// counters `<CI_CNT>` / `<B_CNT>` the build substitutes
/// with a non-negative integer (the PTF release
/// `<CI_CNT>.<base-build>.PTF.<bug>.<seq>` carries one).
/// Anything else — an unclosed or empty `%{}`, a parametric
/// or nested macro (`%{lua:...}`, `%{expand:...}`), `%%`,
/// `%1`, a lone `%`, an unknown `<...>` placeholder — is
/// malformed, as is a literal segment carrying characters
/// no EVR component carries or a release starting with a
/// separator. Literal text splits into dotted components
/// (`.4`, `.PTF`, `.123` in the PTF tail), so an identical
/// alphabetic component ties and the numeric components
/// around it decide; a differing alphabetic component
/// still claims no ordering in the caller.
fn release_segments(release: &str) -> Option<Vec<Result<String, String>>> {
    if !release
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '%' || c == '<')
        || release.contains("..")
        || release.ends_with('.')
    {
        return None;
    }
    let mut segments = Vec::new();
    let mut literal = String::new();
    // Flush literal text as dotted components, each keeping
    // its leading separator: `.4.PTF.123.0` is `.4`, `.PTF`,
    // `.123`, `.0`, and a separator-boundary component
    // (`.9` against `1`) keeps the shape that refuses it. A
    // separator right before a macro/counter segment
    // (`150400.` in `150400.<CI_CNT>.1`) stays with the
    // component it follows.
    let flush_literal = |segments: &mut Vec<Result<String, String>>, literal: &mut String| {
        let mut component = String::new();
        for c in literal.drain(..) {
            if c == '.' && !component.is_empty() {
                segments.push(Ok(std::mem::take(&mut component)));
            }
            component.push(c);
        }
        if component == "."
            && let Some(Ok(previous)) = segments.last_mut()
        {
            previous.push('.');
            return;
        }
        if !component.is_empty() {
            segments.push(Ok(component));
        }
    };
    let mut chars = release.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' && c != '<' {
            literal.push(c);
            continue;
        }
        flush_literal(&mut segments, &mut literal);
        if c == '<' {
            let mut name = String::new();
            let mut closed = false;
            for c in chars.by_ref() {
                if c == '>' {
                    closed = true;
                    break;
                }
                name.push(c);
            }
            if !closed || !matches!(name.as_str(), "CI_CNT" | "B_CNT") {
                return None;
            }
            segments.push(Err(format!("<{name}>")));
            continue;
        }
        let mac = match chars.peek() {
            Some('{') => {
                chars.next();
                let mut name = String::new();
                let mut closed = false;
                for c in chars.by_ref() {
                    if c == '}' {
                        closed = true;
                        break;
                    }
                    name.push(c);
                }
                let bare = name.strip_prefix('?').unwrap_or(&name);
                if !closed
                    || !bare.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                    || !bare.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    return None;
                }
                format!("%{{{name}}}")
            }
            Some(c) if c.is_ascii_alphabetic() => {
                let mut mac = String::from("%");
                while let Some(c) = chars.peek() {
                    if c.is_ascii_alphanumeric() || *c == '_' {
                        mac.push(chars.next().unwrap());
                    } else {
                        break;
                    }
                }
                mac
            }
            _ => return None,
        };
        segments.push(Err(mac));
    }
    flush_literal(&mut segments, &mut literal);
    // Literal components are EVR text: alphanumerics and the
    // separators RPM carries, never `-`/`:`/whitespace/`%`.
    // A lone `.` component is the separator between two
    // macro/counter segments and ties identical; doubled
    // and trailing separators already refused above.
    let literal_ok = segments.iter().all(|segment| match segment {
        Ok(text) => text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '~' | '^')),
        Err(_) => true,
    });
    literal_ok.then_some(segments)
}

/// The shape of a literal component with each digit run
/// folded to one `#`: `10` and `2` share `#`, `.9` and `1`
/// do not. Two differing literal components order soundly
/// only where both are dotted numerics of one shape — the
/// numeric difference is decided inside the literals, and
/// the same macro/counter expansion on both sides cannot
/// flip it. A differing alphabetic or
/// separator-boundary segment (`1a` against
/// `1`, `.9` against `1`) is decided at the segment boundary,
/// where the expansion continues the segment, so it claims
/// no ordering.
fn numeric_shape(text: &str) -> Option<String> {
    if text.is_empty()
        || !text.chars().all(|c| c.is_ascii_digit() || c == '.')
        || !text.chars().any(|c| c.is_ascii_digit())
    {
        return None;
    }
    let mut shape = String::new();
    let mut in_digits = false;
    for c in text.chars() {
        if c.is_ascii_digit() {
            if !in_digits {
                shape.push('#');
            }
            in_digits = true;
        } else {
            shape.push(c);
            in_digits = false;
        }
    }
    Some(shape)
}

/// The zero lower bound of a counter-bearing release whose
/// counters are whole dotted components and whose other
/// components are concrete EVR text: `<CI_CNT>.4.PTF.123.0`
/// bounds at `0.4.PTF.123.0`, because the build substitutes
/// each counter with a non-negative integer. A macro beside
/// a counter, a counter merged into a literal component, or
/// an empty component bounds nothing here — the expansion
/// could continue the component either way.
fn counter_lower_bound(release: &str) -> Option<String> {
    let mut counters = 0;
    let bound: Vec<&str> = release
        .split('.')
        .map(|component| match component {
            "<CI_CNT>" | "<B_CNT>" => {
                counters += 1;
                Some("0")
            }
            component if is_evr_part(component) => Some(component),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    (counters > 0).then(|| bound.join("."))
}

/// Order two differing release spellings on an epoch+version
/// tie. Concrete spellings compare as EVR parts. Spellings
/// sharing one macro/counter skeleton — the same macro and
/// counter segments in the same places, the standard
/// `0%{?dist}` shape and the PTF
/// `<CI_CNT>.<base-build>.PTF.<bug>.<seq>` shape alike —
/// compare their differing literal segments where
/// [`numeric_shape`] allows, so `0%{?dist}` against
/// `1%{?dist}` and a PTF sequence drop are the downgrades
/// they spell; identical literal segments tie. The exact OBS
/// build-counter placeholder ties against any well-formed
/// release: the counter only ever rises. A counter-bearing
/// release against a concrete one orders only where its
/// zero lower bound ([`counter_lower_bound`]) already
/// decides it — the PTF shape over the standard
/// `Release: 0` is newer, and that `0` filed back over a
/// PTF release is a proven downgrade — while a concrete
/// release the counter may or may not reach claims no
/// ordering. Anything else — differing skeletons, macro
/// against concrete or counter, boundary-decided literals,
/// malformed — claims no ordering and refuses in the
/// caller, never passes silently.
fn release_ordering(filed: &str, current: &str) -> Option<Ordering> {
    if filed == "<CI_CNT>.<B_CNT>" || current == "<CI_CNT>.<B_CNT>" {
        let other = if filed == "<CI_CNT>.<B_CNT>" {
            current
        } else {
            filed
        };
        // A counter-bearing other side ties only in the
        // CI_CNT-led shapes the rising check-in counter
        // argues for (the PTF form); a B_CNT-led or
        // counter-suffixed shape has no such argument
        // against the placeholder and claims no ordering.
        let counter_bearing = other.contains("<CI_CNT>") || other.contains("<B_CNT>");
        let well_formed = is_evr_part(other)
            || ((!counter_bearing || other.starts_with("<CI_CNT>"))
                && release_segments(other)
                    .is_some_and(|segments| segments.iter().any(|segment| segment.is_err())));
        return well_formed.then_some(Ordering::Equal);
    }
    if is_evr_part(filed) && is_evr_part(current) {
        return Some(compare_versions(filed, current));
    }
    // One counter-bearing side against a concrete side: the
    // zero lower bound decides only in the direction it
    // proves. A filed bound at or above the concrete
    // release cannot downgrade it; a current bound above
    // the filed concrete release proves the downgrade. A
    // bound below or merely reaching the other side from
    // the current side proves nothing — the counter may
    // still pass it — so those claim no ordering.
    match (counter_lower_bound(filed), counter_lower_bound(current)) {
        (Some(bound), None) if is_evr_part(current) => {
            return match compare_versions(&bound, current) {
                Ordering::Greater => Some(Ordering::Greater),
                Ordering::Equal => Some(Ordering::Equal),
                Ordering::Less => None,
            };
        }
        (None, Some(bound)) if is_evr_part(filed) => {
            return match compare_versions(&bound, filed) {
                Ordering::Greater => Some(Ordering::Less),
                Ordering::Equal | Ordering::Less => None,
            };
        }
        _ => {}
    }
    let filed_segments = release_segments(filed)?;
    let current_segments = release_segments(current)?;
    if filed_segments.len() != current_segments.len()
        || !filed_segments.iter().any(|segment| segment.is_err())
    {
        return None;
    }
    let mut ordering = Ordering::Equal;
    let mut after_macro = false;
    for (filed_segment, current_segment) in filed_segments.iter().zip(&current_segments) {
        match (filed_segment, current_segment) {
            (Err(filed_macro), Err(current_macro)) if filed_macro == current_macro => {
                after_macro = true;
            }
            (Ok(filed_text), Ok(current_text)) if filed_text == current_text => {
                after_macro = false;
            }
            (Ok(filed_text), Ok(current_text)) => {
                if numeric_shape(filed_text)? != numeric_shape(current_text)? {
                    return None;
                }
                // A literal right after a macro whose leading
                // digit runs differ in length (`1` against
                // `01`) is boundary-decided: a digit-ending
                // expansion merges into the run and the longer
                // spelling wins, and an empty conditional
                // expansion merges the runs either side of the
                // macro, so no earlier segment decision
                // survives it either. Refuse regardless.
                if after_macro {
                    let leading_digits =
                        |text: &str| text.chars().take_while(|c| c.is_ascii_digit()).count();
                    if leading_digits(filed_text) != leading_digits(current_text) {
                        return None;
                    }
                }
                if ordering == Ordering::Equal {
                    ordering = compare_versions(filed_text, current_text);
                }
                after_macro = false;
            }
            _ => return None,
        }
    }
    Some(ordering)
}

/// Decide the downgrade guard for a matched pair. Epoch and
/// version decide first; on a tie the release decides where
/// [`release_ordering`] orders the spellings, and a differing
/// spelling it cannot order refuses unjudgeable.
fn downgrade_verdict(
    new_spec: &SpecIdentity,
    base: &SpecIdentity,
    new_ambiguous: DecidingTagAmbiguity,
    base_ambiguous: DecidingTagAmbiguity,
) -> DowngradeVerdict {
    // An ambiguous deciding tag refuses before any reading
    // of it: the first occurrence the tag readers take may
    // be the branch that does not build, a tag read in
    // unreliable context may not stand where it reads, and
    // an absent one may stand past the issue. The
    // release is checked on the tie below, where it decides; an
    // epoch+version decision stands whatever the release
    // spelling's shape.
    for (ambiguous, side, tag) in [
        (new_ambiguous.version, "filed", "Version"),
        (new_ambiguous.epoch, "filed", "Epoch"),
        (base_ambiguous.version, "target", "Version"),
        (base_ambiguous.epoch, "target", "Epoch"),
    ] {
        if ambiguous.is_ambiguous() {
            return DowngradeVerdict::AmbiguousTag {
                side,
                tag,
                reason: ambiguous.reason(),
            };
        }
    }
    let Some(filed) = new_spec.version.as_deref() else {
        return DowngradeVerdict::FiledVersionMissing;
    };
    if filed.contains('%') {
        return DowngradeVerdict::FiledVersionMacro;
    }
    let Some(current) = base.version.as_deref() else {
        return DowngradeVerdict::BaseVersionMissing;
    };
    if current.contains('%') {
        return DowngradeVerdict::BaseVersionMacro;
    }
    let Some(filed_epoch) = parse_epoch(new_spec.epoch.as_deref()) else {
        return DowngradeVerdict::FiledEpochInvalid;
    };
    let Some(current_epoch) = parse_epoch(base.epoch.as_deref()) else {
        return DowngradeVerdict::BaseEpochInvalid;
    };
    match filed_epoch
        .cmp(&current_epoch)
        .then_with(|| compare_versions(filed, current))
    {
        Ordering::Less => DowngradeVerdict::Downgrade {
            filed_epoch,
            current_epoch,
        },
        Ordering::Greater => DowngradeVerdict::Newer {
            filed_epoch,
            current_epoch,
        },
        Ordering::Equal => {
            if new_ambiguous.release.is_ambiguous() {
                return DowngradeVerdict::AmbiguousTag {
                    side: "filed",
                    tag: "Release",
                    reason: new_ambiguous.release.reason(),
                };
            }
            if base_ambiguous.release.is_ambiguous() {
                return DowngradeVerdict::AmbiguousTag {
                    side: "target",
                    tag: "Release",
                    reason: base_ambiguous.release.reason(),
                };
            }
            let filed_release = new_spec.release.as_deref();
            let current_release = base.release.as_deref();
            if filed_release.is_none() && current_release.is_none() {
                return DowngradeVerdict::Ok;
            }
            if matches!(filed_release, None | Some(""))
                || matches!(current_release, None | Some(""))
            {
                return DowngradeVerdict::ReleaseMissing;
            }
            let (Some(filed_release), Some(current_release)) = (filed_release, current_release)
            else {
                return DowngradeVerdict::ReleaseMissing;
            };
            if filed_release == current_release {
                return DowngradeVerdict::Ok;
            }
            match release_ordering(filed_release, current_release) {
                Some(Ordering::Less) => DowngradeVerdict::Downgrade {
                    filed_epoch,
                    current_epoch,
                },
                Some(Ordering::Greater) => DowngradeVerdict::Newer {
                    filed_epoch,
                    current_epoch,
                },
                Some(Ordering::Equal) => DowngradeVerdict::Ok,
                None => DowngradeVerdict::ReleaseUnjudgeable,
            }
        }
    }
}

/// Whether a `BuildRequires:` token names `name`: the bare
/// name, a capability form (`name(...)`), an attached
/// comparison (`name>=1`), or a boolean spelling
/// (`(name or other)`) — never a longer name that merely
/// starts with it (`name-foo`, `namefoo>=1`). One matcher for
/// the deprecated `rust-packaging` refusal and the rust-service
/// trigger, so the two cannot disagree about a token.
fn build_requires_token_names(token: &str, name: &str) -> bool {
    let token = token.trim_start_matches('(').trim_end_matches([',', ')']);
    let Some(rest) = token.strip_prefix(name) else {
        return false;
    };
    rest.is_empty()
        || rest.starts_with('(')
        || rest.starts_with(">=")
        || rest.starts_with("<=")
        || rest.starts_with("!=")
        || rest.starts_with('=')
        || rest.starts_with('<')
        || rest.starts_with('>')
}

/// The shape of a spec's own tags: a missing `Name:`, a missing,
/// empty, or dashed `Version:`, `Version: AUTO` without the
/// `get_version_number.sh` it requires, a macro `Version:`
/// warning, and the deprecated `rust-packaging` build
/// requirement. Where the version-downgrade guard already errors
/// on a missing or macro version (a uniquely matched base, on
/// every target kind), this check stays quiet on that spec: one
/// refusal, one voice.
pub struct SpecShapeValidator;

impl SourceValidator for SpecShapeValidator {
    fn name(&self) -> &'static str {
        "spec-shape"
    }

    fn validate(
        &self,
        new_files: &EffectivePackage,
        base_files: Option<&EffectivePackage>,
        _ctx: ValidationCtx<'_>,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();
        let (base_specs, base_ambiguity) = base_files.map(specs_and_ambiguity).unwrap_or_default();
        // The specs the downgrade guard judges, resolved the
        // guard's own way: a uniquely matched, singly claimed
        // counterpart, on every target kind. An ambiguous or
        // double-claimed spec is refused as ambiguous there, and
        // this check keeps its own voice beside that refusal.
        let (new_specs, new_ambiguity) = specs_and_ambiguity(new_files);
        let counterparts = counterparts_for(&new_specs, &base_specs);
        let claims = base_claim_counts(&counterparts, base_specs.len());
        let judged: Vec<&SpecIdentity> = if base_files.is_some() {
            new_specs
                .iter()
                .enumerate()
                .filter(|(index, _)| match &counterparts[*index] {
                    Counterpart::One(base_index) => claims[*base_index] == 1,
                    Counterpart::None | Counterpart::Ambiguous(..) => false,
                })
                .map(|(_, spec)| spec)
                .collect()
        } else {
            Vec::new()
        };
        let downgrade_judges = |identity: &SpecIdentity| judged.contains(&identity);
        // The downgrade guard errors on a filed EVR older than
        // the matched base (and on an unreadable version, epoch,
        // or release): where it does, the AUTO/dash shape errors
        // stay quiet — one refusal, one voice. Where it does
        // not (a newer dashed version, a tie whose release
        // does not drop), the shape error is the
        // only voice and stands. The verdict is the guard's own
        // decision, shared, so suppression cannot drift from it.
        let downgrade_errors = |identity: &SpecIdentity| {
            downgrade_judges(identity)
                && matched_base_spec(identity, &base_specs).is_some_and(|base| {
                    let new_index = new_specs.iter().position(|spec| spec == identity);
                    let base_index = base_specs.iter().position(|spec| std::ptr::eq(spec, base));
                    downgrade_verdict(
                        identity,
                        base,
                        new_index.map_or_default(|index| new_ambiguity[index]),
                        base_index.map_or_default(|index| base_ambiguity[index]),
                    )
                    .is_error()
                })
        };
        let mut spec_index = 0usize;
        for (name, content) in new_files.files() {
            if !has_suffix_ci(name, ".spec") {
                continue;
            }
            let ambiguous_name = new_ambiguity
                .get(spec_index)
                .is_some_and(|ambiguity| ambiguity.name.is_ambiguous());
            spec_index += 1;
            let parsed = parse_spec(content);
            if parsed.name.is_none() {
                findings.push(Finding::error(
                    "spec-name-missing",
                    format!("{name}: no Name: tag"),
                ));
            }
            let identity = SpecIdentity {
                file: name.clone(),
                // The guard's identity clears a guarded or
                // duplicated Name:; this loop's identity is
                // the same one, so suppression matching sees
                // the judged spec.
                name: if ambiguous_name {
                    None
                } else {
                    parsed.name.clone()
                },
                version: parsed.version.clone(),
                epoch: parsed.epoch.clone(),
                release: parsed.release.clone(),
            };
            match parsed.version.as_deref() {
                None => {
                    if !downgrade_judges(&identity) {
                        findings.push(Finding::error(
                            "spec-version-missing",
                            format!("{name}: no Version: tag"),
                        ));
                    }
                }
                Some("AUTO") => {
                    if !downgrade_errors(&identity)
                        && !new_files.names().contains(&"get_version_number.sh")
                    {
                        findings.push(Finding::error(
                            "spec-version-auto",
                            format!(
                                "{name}: Version: AUTO requires get_version_number.sh in the package"
                            ),
                        ));
                    }
                }
                Some(version) if version.contains('%') => {
                    // A macro version's expansion decides the dash
                    // rule too, so the warning is the whole voice.
                    if !downgrade_judges(&identity) {
                        findings.push(Finding::warning(
                            "spec-version-macro",
                            format!("{name}: Version: {version} contains a macro"),
                        ));
                    }
                }
                Some(version) if version.contains('-') => {
                    if !downgrade_errors(&identity) {
                        findings.push(Finding::error(
                            "spec-version-dash",
                            format!("{name}: Version: {version} contains a dash"),
                        ));
                    }
                }
                Some(_) => {}
            }
            // Token match: attached, boolean, and multi-dep
            // spellings fire, `rust-packaging-foo` does not.
            let rust_packaging = parsed.build_requires.iter().any(|value| {
                value
                    .split(|c: char| c.is_whitespace() || c == ',')
                    .any(|token| build_requires_token_names(token, "rust-packaging"))
            });
            if rust_packaging {
                findings.push(Finding::error(
                    "buildrequires-rust-packaging",
                    format!(
                        "{name}: BuildRequires: rust-packaging is deprecated, use cargo-packaging"
                    ),
                ));
            }
        }
        findings
    }

    fn skipped(
        &self,
        new_files: &EffectivePackage,
        _base_files: Option<&EffectivePackage>,
        _ctx: ValidationCtx<'_>,
    ) -> Vec<String> {
        if new_files.has_spec() {
            Vec::new()
        } else {
            vec!["skipped: spec-shape: no .spec file".to_string()]
        }
    }
}

/// The forbidden `%files` paths: an entry under `/usr/man`,
/// `/usr/info`, or `/usr/bin/X11` — the legacy locations the
/// upstream `60-spec-filelist` source check refuses, judged
/// here over the document model so every registry consumer
/// (the precommit gate, the filing check, the standalone
/// check, and the `source_validator` service entry) refuses
/// them before submission instead of server-side. The
/// post-build filelist judgement stays with the binary
/// checker; this check reads only the literal `%files`
/// entries the source carries. Directive-prefixed entries
/// (`%attr(...)`, `%defattr(...)`, `%verify(...)`, `%caps(...)`,
/// `%lang(...)`, `%dir`, `%config`, `%ghost`, `%artifact`,
/// `%missingok`, `%doc`, `%license`, `%readme`) judge by the
/// path they name; an `%exclude` binds the one entry after it,
/// which names a path the package does not ship and is exempt. Known directory macros expand
/// to their distro values (`%{_prefix}/man/...` is
/// `/usr/man/...`, `%{_mandir}/...` is `/usr/share/man/...`);
/// an entry whose remaining macro could complete a forbidden
/// path, a `%files -f` listfile, an unknown macro directive
/// in `%files`, a spec whose line context is inexact,
/// duplicate spec copies with differing bytes, and unread
/// (empty) spec content report skipped with the reason,
/// never a silent pass.
pub struct ForbiddenFilesPathsValidator;

impl SourceValidator for ForbiddenFilesPathsValidator {
    fn name(&self) -> &'static str {
        "forbidden-files-paths"
    }

    fn validate(
        &self,
        new_files: &EffectivePackage,
        _base_files: Option<&EffectivePackage>,
        _ctx: ValidationCtx<'_>,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();
        for (name, content) in spec_copies(new_files) {
            let Some(content) = content else {
                continue;
            };
            for entry in scan_forbidden_files(content).forbidden {
                findings.push(Finding::error(
                    "files-forbidden-path",
                    format!("{name}: %files entry {entry} uses a forbidden file path"),
                ));
            }
        }
        findings
    }

    fn skipped(
        &self,
        new_files: &EffectivePackage,
        _base_files: Option<&EffectivePackage>,
        _ctx: ValidationCtx<'_>,
    ) -> Vec<String> {
        if !new_files.has_spec() {
            return vec!["skipped: forbidden-files-paths: no .spec file".to_string()];
        }
        spec_copies(new_files)
            .into_iter()
            .flat_map(|(name, content)| match content {
                // Unread (empty) content: the %files entries
                // are unjudged, reported skipped, never a
                // silent pass.
                Some("") => vec![format!(
                    "skipped: forbidden-files-paths: {name}: the spec content was not read, so its %files entries are unjudged"
                )],
                Some(content) => scan_forbidden_files(content)
                    .unjudgeable
                    .into_iter()
                    .map(|reason| format!("skipped: forbidden-files-paths: {name}: {reason}"))
                    .collect::<Vec<_>>(),
                None => vec![format!(
                    "skipped: forbidden-files-paths: {name}: duplicate entries carry the plain name with differing bytes, so which copy builds is unjudged"
                )],
            })
            .collect()
    }
}

/// The view's spec files grouped by plain name: identical
/// duplicate copies are one effective spec, and a name whose
/// copies differ carries `None` — which copy builds is
/// unjudged, so no rule claims a finding from either copy
/// and the duplicate reports skipped instead.
fn spec_copies(view: &EffectivePackage) -> Vec<(&str, Option<&str>)> {
    let mut copies: Vec<(&str, Option<&str>)> = Vec::new();
    for (name, content) in view.files() {
        if !has_suffix_ci(name, ".spec") {
            continue;
        }
        match copies.iter_mut().find(|(held, _)| *held == name.as_str()) {
            Some((_, held)) => {
                if *held != Some(content.as_str()) {
                    *held = None;
                }
            }
            None => copies.push((name.as_str(), Some(content.as_str()))),
        }
    }
    copies
}

/// The name-target check: the submission builds as the
/// filing package the run context names — a stem
/// `<target>.spec` and `<target>.changes` in the view, and
/// the stem spec's `Name:` naming it. The filing package is
/// the source/devel identity, never the submission target
/// package a rename files to. The stem spelling and the
/// `Name:` tag both match case-insensitively and under the
/// git-pool `+`/`_` equivalence, like every other gate
/// predicate: `FOO.SPEC` carrying `Name: FOO` files as
/// `foo`. A spec-less view (a kiwi, Dockerfile, or mkosi
/// package) carries no `Name:` to judge and is not judged. A
/// spec-carrying view with no filing package named, a stem spec
/// whose content the view does not carry (empty content is
/// the unread mark a consumer view stands in), a
/// macro-bearing `Name:`, and duplicate stem-spec copies
/// with differing bytes report skipped, never a pass and
/// never a refusal on bytes nobody judged.
pub struct NameTargetValidator;

/// One name-target outcome: findings and skipped reasons, the
/// shared walk behind `validate` and `skipped`.
fn name_target_outcome(
    view: &EffectivePackage,
    target: Option<&str>,
) -> (Vec<Finding>, Vec<String>) {
    if !view.has_spec() {
        return (Vec::new(), Vec::new());
    }
    let Some(target) = target.filter(|target| !target.is_empty()) else {
        return (
            Vec::new(),
            vec![
                "skipped: name-target: no filing package names the Name/spec match rule"
                    .to_string(),
            ],
        );
    };
    let stem_matches = |name: &str, suffix: &str| {
        has_suffix_ci(name, suffix)
            && git_normalize(&name[..name.len() - suffix.len()])
                .eq_ignore_ascii_case(&git_normalize(target))
    };
    let mut findings = Vec::new();
    let mut skipped = Vec::new();
    let stem_specs: Vec<(&str, Option<&str>)> = spec_copies(view)
        .into_iter()
        .filter(|(name, _)| stem_matches(name, ".spec"))
        .collect();
    if stem_specs.is_empty() {
        findings.push(Finding::error(
            "spec-target-mismatch",
            format!(
                "no {target}.spec in the submission; a package submitted as {target} carries its stem spec"
            ),
        ));
        return (findings, skipped);
    }
    // A missing stem `.changes` is the changelog rule's
    // judgement (`spec-has-changes-file` covers every spec),
    // so the registry refuses it once, by that owner.
    // Every stem spelling judges: case-variant duplicates
    // (`foo.spec` beside `Foo.SPEC`) each carry a Name the
    // build could read.
    for (file, content) in stem_specs {
        let Some(content) = content else {
            skipped.push(format!(
                "skipped: name-target: {file}: duplicate entries carry the plain name with differing bytes, so which copy builds is unjudged"
            ));
            continue;
        };
        if content.is_empty() {
            skipped.push(format!(
                "skipped: name-target: {file}: the stem spec content was not read, so its Name is unjudged"
            ));
            continue;
        }
        if deciding_tag_ambiguity(content).name.is_ambiguous() {
            skipped.push(format!(
                "skipped: name-target: {file}: the Name tag is guarded or duplicated, so which Name builds is unjudged"
            ));
            continue;
        }
        match parse_spec(content).name {
            None => findings.push(Finding::error(
                "name-target-mismatch",
                format!(
                    "{file}: carries no Name tag; a package submitted as {target} builds as Name: {target}"
                ),
            )),
            Some(name) if name.contains('%') => skipped.push(format!(
                "skipped: name-target: {file}: Name {} carries a macro, so the Name/target match is unjudged",
                echo_spec_token(&name)
            )),
            Some(name)
                if !git_normalize(&name).eq_ignore_ascii_case(&git_normalize(target)) =>
            {
                findings.push(Finding::error(
                    "name-target-mismatch",
                    format!(
                        "{file}: a package submitted as {target} has to build as Name: {target} - found Name {}",
                        echo_spec_token(&name)
                    ),
                ));
            }
            Some(_) => {}
        }
    }
    (findings, skipped)
}

impl SourceValidator for NameTargetValidator {
    fn name(&self) -> &'static str {
        "name-target"
    }

    fn validate(
        &self,
        new_files: &EffectivePackage,
        _base_files: Option<&EffectivePackage>,
        ctx: ValidationCtx<'_>,
    ) -> Vec<Finding> {
        name_target_outcome(new_files, ctx.target_package).0
    }

    fn skipped(
        &self,
        new_files: &EffectivePackage,
        _base_files: Option<&EffectivePackage>,
        ctx: ValidationCtx<'_>,
    ) -> Vec<String> {
        name_target_outcome(new_files, ctx.target_package).1
    }
}

/// One spec's forbidden-`%files` scan: the forbidden entries as
/// written, and the reasons part of the file list could not be
/// judged.
struct ForbiddenFilesScan {
    forbidden: Vec<String>,
    unjudgeable: Vec<&'static str>,
}

impl ForbiddenFilesScan {
    fn add_unjudgeable(&mut self, reason: &'static str) {
        if !self.unjudgeable.contains(&reason) {
            self.unjudgeable.push(reason);
        }
    }
}

/// The argument of a brace construct: the text up to the
/// brace closing the construct, counting nested `%{...}`
/// spans, or `None` when it never closes.
fn brace_argument(rest: &str) -> Option<&str> {
    let mut depth = 1usize;
    let mut index = 0;
    while index < rest.len() {
        if rest[index..].starts_with("%{") {
            depth += 1;
            index += 2;
        } else if rest[index..].starts_with('}') {
            depth -= 1;
            if depth == 0 {
                return Some(&rest[..index]);
            }
            index += 1;
        } else {
            index += rest[index..].chars().next().map_or(1, char::len_utf8);
        }
    }
    None
}

/// `text` cut at the first `}` closing no `%{...}` span
/// opened inside it: the end of a definition body inside
/// an enclosing conditional.
fn truncate_at_unmatched_brace(text: &str) -> &str {
    let mut depth = 0usize;
    let mut index = 0;
    while index < text.len() {
        if text[index..].starts_with("%{") {
            depth += 1;
            index += 2;
        } else if text[index..].starts_with('}') {
            if depth == 0 {
                return &text[..index];
            }
            depth -= 1;
            index += 1;
        } else {
            index += text[index..].chars().next().map_or(1, char::len_utf8);
        }
    }
    text
}

/// The value a definition carries for the scan: `None`
/// (unjudgeable when used) for a parametric definition or
/// a continuation join over budget, else the body with an
/// assignment `=` stripped.
fn definition_value(body: &str, options: Option<&str>, truncated: bool) -> Option<String> {
    if options.is_some() || truncated {
        None
    } else {
        Some(body.strip_prefix('=').unwrap_or(body).trim().to_string())
    }
}

/// The spec-local definitions one forbidden-`%files` scan
/// collected, indexed by name: a redefined directory macro
/// voids its distro value, any other defined macro expands
/// to its value, and a differing redefinition (conditional
/// branches included) has no single value. The index keeps
/// recording and entry expansion off the definition count:
/// an entry expands only the macros it references, never
/// every definition the spec carries.
#[derive(Default)]
struct FilesDefinitions {
    /// Defined macros in definition order, with the value
    /// each expands to (`None`: no single value).
    defined: Vec<(String, Option<String>)>,
    /// Name to position in `defined`.
    index: HashMap<String, usize>,
    /// Directory macros the spec redefines or undefines.
    redefined: HashSet<String>,
}

impl FilesDefinitions {
    /// Record one collected definition.
    fn record_definition(&mut self, name: &str, value: Option<String>) {
        if FILES_DIR_MACROS
            .iter()
            .any(|(macro_name, ..)| *macro_name == name)
        {
            self.redefined.insert(name.to_string());
        } else if let Some(&at) = self.index.get(name) {
            let known = &mut self.defined[at].1;
            if *known != value {
                *known = None;
            }
        } else {
            self.index.insert(name.to_string(), self.defined.len());
            self.defined.push((name.to_string(), value));
        }
    }

    /// Record one collected undefinition: an undefined
    /// directory macro voids its distro value like a
    /// redefined one; an undefined spec-local macro has no
    /// value to expand.
    fn record_undefinition(&mut self, name: &str) {
        if FILES_DIR_MACROS
            .iter()
            .any(|(macro_name, ..)| *macro_name == name)
        {
            self.redefined.insert(name.to_string());
        } else if let Some(&at) = self.index.get(name) {
            self.defined[at].1 = None;
        } else {
            self.index.insert(name.to_string(), self.defined.len());
            self.defined.push((name.to_string(), None));
        }
    }

    /// Whether `text` references a directory macro the
    /// spec itself redefines, in braced, conditional
    /// (`%{?_mandir}`), parametric-call, or bare spelling:
    /// the distro value no longer holds, so the entry is
    /// unjudgeable.
    fn uses_redefined_dir_macro(&self, text: &str) -> bool {
        !self.redefined.is_empty()
            && referenced_macro_names(text)
                .iter()
                .any(|name| self.redefined.contains(*name))
    }
}

/// The forms one macro reference stands in: braced
/// `%{name}`, conditional `%{?name}`, parametric-call
/// `%{name ...}`, and bare `%name` ending where the name
/// ends.
#[derive(Clone, Copy, Default)]
struct ReferenceForms {
    braced: bool,
    conditional: bool,
    parametric: bool,
    bare: bool,
}

impl ReferenceForms {
    fn merge(&mut self, other: ReferenceForms) {
        self.braced |= other.braced;
        self.conditional |= other.conditional;
        self.parametric |= other.parametric;
        self.bare |= other.bare;
    }
}

/// The macro names `text` references in a form the
/// expansion judges, with the forms each stands in. A
/// conditional value form (`%{?name:value}`) references no
/// expansion here, exactly as the substring checks it
/// replaces read it. Each name stands once, in
/// first-reference order.
fn referenced_macro_forms(text: &str) -> Vec<(&str, ReferenceForms)> {
    let bytes = text.as_bytes();
    let mut names: Vec<(&str, ReferenceForms)> = Vec::new();
    let mut seen: HashMap<&str, usize> = HashMap::new();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] != b'%' {
            at += 1;
            continue;
        }
        let mut cursor = at + 1;
        let braced = bytes.get(cursor) == Some(&b'{');
        let mut conditional = false;
        if braced {
            cursor += 1;
            conditional = bytes.get(cursor) == Some(&b'?');
            if conditional {
                cursor += 1;
            }
        }
        let name_start = cursor;
        while bytes
            .get(cursor)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            cursor += 1;
        }
        if cursor > name_start {
            let forms = if braced {
                match bytes.get(cursor) {
                    Some(b'}') if conditional => Some(ReferenceForms {
                        conditional: true,
                        ..ReferenceForms::default()
                    }),
                    Some(b'}') => Some(ReferenceForms {
                        braced: true,
                        ..ReferenceForms::default()
                    }),
                    // A parametric call; the conditional
                    // spelling with a space is no form the
                    // expansion reads.
                    Some(b' ' | b'\t') if !conditional => Some(ReferenceForms {
                        parametric: true,
                        ..ReferenceForms::default()
                    }),
                    _ => None,
                }
            } else {
                Some(ReferenceForms {
                    bare: true,
                    ..ReferenceForms::default()
                })
            };
            if let Some(forms) = forms {
                let name = &text[name_start..cursor];
                match seen.get(name) {
                    Some(&at) => names[at].1.merge(forms),
                    None => {
                        seen.insert(name, names.len());
                        names.push((name, forms));
                    }
                }
            }
        }
        at += 1;
    }
    names
}

/// The macro names `text` references, each once, in
/// first-reference order.
fn referenced_macro_names(text: &str) -> Vec<&str> {
    referenced_macro_forms(text)
        .into_iter()
        .map(|(name, _)| name)
        .collect()
}

/// Whether a reference to `name` in one of `forms` stands
/// in `text` as written: the braced, conditional, and
/// parametric spellings as substrings, the bare spelling
/// ending where the name ends. A form derived from a
/// substituted value can fail to stand when the value's
/// tail merges with the text after it (`%foo` before
/// `bar` is a reference to `foobar`, not `foo`).
fn reference_stands(text: &str, name: &str, forms: ReferenceForms) -> bool {
    (forms.braced && text.contains(&format!("%{{{name}}}")))
        || (forms.conditional && text.contains(&format!("%{{?{name}}}")))
        || (forms.parametric
            && (text.contains(&format!("%{{{name} ")) || text.contains(&format!("%{{{name}\t"))))
        || (forms.bare && {
            let bare = format!("%{name}");
            text.match_indices(&bare).any(|(at, _)| {
                let after = &text[at + bare.len()..];
                after.is_empty()
                    || !after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            })
        })
}

/// Substitute `value` for every braced, conditional, and
/// bare reference to `name` in `text` in one scan, or
/// `None` when the result would exceed the expansion
/// budget. The budget check runs before each append that
/// could pass it for good — the text still to copy can
/// only shrink by its own length under later
/// substitutions in this scan — so no oversized
/// allocation stands. The second element says whether
/// any reference stood to substitute.
fn replace_defined_macro(text: &str, name: &str, value: &str) -> Option<(String, bool)> {
    let bytes = text.as_bytes();
    let mut rebuilt = String::with_capacity(text.len().min(FILES_ENTRY_EXPANSION_BUDGET));
    let mut copied = 0;
    let mut substituted = false;
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] != b'%' {
            at += 1;
            continue;
        }
        let mut cursor = at + 1;
        let braced = bytes.get(cursor) == Some(&b'{');
        if braced {
            cursor += 1;
            if bytes.get(cursor) == Some(&b'?') {
                cursor += 1;
            }
        }
        let name_start = cursor;
        while bytes
            .get(cursor)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            cursor += 1;
        }
        let end = if &text[name_start..cursor] != name {
            None
        } else if braced {
            (bytes.get(cursor) == Some(&b'}')).then_some(cursor + 1)
        } else {
            // The name read maximally, so it ends where
            // the macro name ends.
            Some(cursor)
        };
        let Some(end) = end else {
            at += 1;
            continue;
        };
        rebuilt.push_str(&text[copied..at]);
        if rebuilt.len() + value.len() > FILES_ENTRY_EXPANSION_BUDGET + (text.len() - end) {
            return None;
        }
        rebuilt.push_str(value);
        copied = end;
        substituted = true;
        at = end;
    }
    rebuilt.push_str(&text[copied..]);
    if rebuilt.len() > FILES_ENTRY_EXPANSION_BUDGET {
        return None;
    }
    Some((rebuilt, substituted))
}

/// Whether `rest` opens a definition construct spelling:
/// the plain and brace forms of define/global/undefine.
fn is_definition_construct(rest: &str) -> bool {
    [
        "%define",
        "%global",
        "%undefine",
        "%{define:",
        "%{global:",
        "%{undefine:",
    ]
    .iter()
    .any(|keyword| rest.starts_with(keyword))
}

/// For each byte position of `text`, whether an
/// `%{expand:` frame stands open there, judged by the
/// shared scanner model in macro-text mode — a comment or
/// shell quote outside a span carries no state (rpm
/// expands macros there), while a quoted or nested closer
/// inside the span ends nothing early. The state recorded
/// at a position is the state before its character feeds,
/// so a construct standing inside the frame reads open
/// and one standing after its closing brace reads closed.
fn expand_positions(text: &str) -> Vec<bool> {
    let mut positions = vec![false; text.len()];
    let mut scanner = ScannerState::macro_only();
    let mut skip_next = false;
    let mut chars = text.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        positions[at] = scanner.in_expand();
        if skip_next {
            skip_next = false;
            continue;
        }
        let rest = &text[at + c.len_utf8()..];
        let next = chars.peek().map(|&(_, next)| next);
        match scanner.step(c, rest, next) {
            ScanStep::MacroOpen
            | ScanStep::PlainMacroOpen
            | ScanStep::ShellOpen(_)
            | ScanStep::EscapedPercent => skip_next = true,
            _ => {}
        }
    }
    positions
}

/// Scan one spec's `%files` sections over the document model:
/// every entry line in a `%files` section, conditional guards
/// judged as if they held, comments and parser directives
/// passed over. A line whose context is inexact is not judged
/// by its fallback section reading; the scan reports the spec
/// unjudgeable instead.
fn scan_forbidden_files(content: &str) -> ForbiddenFilesScan {
    let mut scan = ForbiddenFilesScan {
        forbidden: Vec::new(),
        unjudgeable: Vec::new(),
    };
    let document = parse_document(content);
    // Spec-local macro definitions: a redefined directory
    // macro voids its distro value (entries using it are
    // unjudgeable); any other defined macro expands to its
    // defined value before judging, so `%define mydir
    // /usr/man` cannot hide the path it names. A parametric
    // definition has no single value and is unjudgeable
    // when used.
    let mut definitions = FilesDefinitions::default();
    // Lines carrying a definition construct, with their
    // backslash continuations joined, bounded by the
    // expansion budget: a continued value is the whole
    // value, never its first line alone. Only a single
    // trailing backslash continues: an escaped `\\` or a
    // backslash before trailing space ends the line, and
    // the next definition stands on its own. A join over
    // budget keeps the name and marks the value
    // unjudgeable. A comment line still defines: rpm
    // expands macros in comments, so `# %define _mandir
    // /usr/man` redefines the directory macro. Changelog
    // lines define nothing here: the changelog is prose
    // after the entries, and a definition spelled there
    // names no value the entries above it carried.
    let mut logical: Vec<(String, bool)> = Vec::new();
    let mut lines = document.lines.iter();
    while let Some(line) = lines.next() {
        if line
            .section
            .is_some_and(|section| section.kind == SectionKind::Changelog)
        {
            continue;
        }
        let mut text = line.text.trim().to_string();
        if ![
            "%define",
            "%global",
            "%{define:",
            "%{global:",
            "%undefine",
            "%{undefine:",
        ]
        .iter()
        .any(|keyword| text.contains(keyword))
        {
            continue;
        }
        let mut raw = line.text;
        let mut truncated = false;
        while raw.ends_with('\\') && !raw.ends_with("\\\\") {
            if text.len() > FILES_ENTRY_EXPANSION_BUDGET {
                truncated = true;
                break;
            }
            let Some(next) = lines.next() else { break };
            text.pop();
            text.push(' ');
            text.push_str(next.text.trim());
            raw = next.text;
        }
        logical.push((text, truncated));
    }
    // Collect every definition construct on those lines,
    // wherever it stands: line-start, inside a conditional
    // (`%{!?mydir:%define mydir /usr/man}`, the common
    // conditional-define idiom), a brace form after a tag
    // value or beside another definition, with a trailing
    // comment. The spec model's reader parses each
    // construct, so the option spellings collect as rpm
    // reads them; `%global` with options (rpm errors, but
    // the name must not hide) retries through `%define`.
    'logical: for (text, truncated) in &logical {
        // Where an `%{expand:` frame stands open, by byte
        // position: a literal-percent definition inside
        // one is rescanned, one after its closing brace
        // is literal text. No expand opener, no scan.
        let in_expand = text.contains("%{expand:").then(|| expand_positions(text));
        // The length of the percent run ending at the
        // previous percent, for the parity judgement
        // below without rescanning the run per percent.
        let mut percent_run = 0usize;
        let mut previous_at: Option<usize> = None;
        // Overlapping definition spellings each scan the
        // remaining suffix -- a parametric list to its
        // distant `)`, an unclosed brace argument to the
        // line end, a body copied per spelling -- so the
        // scan work is budgeted against the line length:
        // past the budget the scan is unjudgeable instead
        // of the quadratic scan running or the unscanned
        // definitions, known name or not, reading as
        // absent. Each spelling charges the bytes it
        // actually read or copied, so one spelling past
        // the budget is bounded by its own charge and
        // the total stays linear.
        let budget = text.len().saturating_mul(8).saturating_add(1024);
        let mut scanned = 0usize;
        for (at, _) in text.match_indices('%') {
            percent_run = if previous_at == Some(at.wrapping_sub(1)) && at > 0 {
                percent_run + 1
            } else {
                1
            };
            previous_at = Some(at);
            let rest = &text[at..];
            // A definition construct executes when the
            // percent run it stands in is odd: `%define`
            // and `%%%define` (a literal `%%` then the
            // construct) define, `%%define` and
            // `%%%%define` are literal percent text. The
            // run before this percent is even exactly when
            // the whole run is odd.
            if percent_run.is_multiple_of(2) {
                // Inside `%{expand:...}` the expansion is
                // rescanned, so the literal-percent form
                // defines there after all; that shape is
                // unjudgeable rather than a silent pass.
                if is_definition_construct(rest)
                    && in_expand.as_ref().is_some_and(|positions| positions[at])
                {
                    scan.add_unjudgeable(
                        "a definition inside an %expand could redefine a directory macro",
                    );
                }
                continue;
            }
            let mut charge = 0usize;
            if let Some((prefix, global)) = [("%{define:", false), ("%{global:", true)]
                .iter()
                .find(|(prefix, _)| rest.starts_with(prefix))
            {
                match brace_argument(&rest[prefix.len()..]) {
                    Some(argument) => {
                        // The argument scan, the definition
                        // parse over it (the `%global`
                        // retry included), and the value
                        // copy when one is recorded.
                        charge = prefix.len() + argument.len() + 1 + 2 * argument.len();
                        if let Some(definition) = parse_macro_definition_argument(argument, *global)
                            .or_else(|| parse_macro_definition_argument(argument, false))
                        {
                            if definition.options.is_none() && !truncated {
                                charge += definition.body.len();
                            }
                            definitions.record_definition(
                                definition.name,
                                definition_value(definition.body, definition.options, *truncated),
                            );
                        }
                    }
                    // The argument scan read the whole
                    // remaining suffix for its closer.
                    None => charge = rest.len(),
                }
            } else if let Some(after_prefix) = rest.strip_prefix("%{undefine:") {
                match brace_argument(after_prefix) {
                    Some(argument) => {
                        charge = "%{undefine:".len() + 2 * argument.len() + 1;
                        if let Some(name) = argument
                            .trim()
                            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                            .next()
                            .filter(|name| !name.is_empty())
                        {
                            definitions.record_undefinition(name);
                        }
                    }
                    None => charge = rest.len(),
                }
            } else if rest.starts_with("%undefine") {
                let truncated_rest = truncate_at_unmatched_brace(rest);
                charge = truncated_rest.len() + 1;
                if let Some(name) = parse_macro_undefinition(truncated_rest) {
                    definitions.record_undefinition(name);
                }
            } else if rest.starts_with("%define") || rest.starts_with("%global") {
                // A `%global` carrying options retries
                // through the `%define` reading of its tail
                // in place, under the same keyword boundary
                // the plain reader judges (a separator or a
                // glued option dash): copying the remaining
                // suffix to respell the keyword instead
                // reads the whole suffix per spelling,
                // quadratic on repeated spellings whose
                // body truncates at an early unmatched
                // brace, and charges a cheap failed head
                // for a suffix it never read.
                let retry_tail = rest.strip_prefix("%global").filter(|tail| {
                    tail.starts_with(is_separator_whitespace) || tail.starts_with('-')
                });
                let definition = match parse_macro_definition(rest) {
                    Some(definition) => Some(definition),
                    None => {
                        retry_tail.and_then(|tail| parse_macro_definition_argument(tail, false))
                    }
                };
                match definition {
                    Some(definition) => {
                        // The body runs to the end of the line or
                        // the closing brace of an enclosing
                        // conditional, whichever comes first.
                        let body = truncate_at_unmatched_brace(definition.body);
                        // The head and parametric scan to the
                        // body, the truncation scan over it,
                        // and the value copy when one is
                        // recorded.
                        charge = rest.len() - definition.body.len() + body.len() + 1;
                        if definition.options.is_none() && !truncated {
                            charge += body.len();
                        }
                        definitions.record_definition(
                            definition.name,
                            definition_value(body, definition.options, *truncated),
                        );
                    }
                    None => {
                        // A valid head whose parse failed
                        // scanned the whole remaining suffix
                        // for its parametric closer, once per
                        // reading that reached it: the plain
                        // reading, and the `%global` retry
                        // whose head the plain reading
                        // refused for its options
                        // (`%global -e foo( ` names nothing
                        // plainly, so the retry head is
                        // judged on the tail). A cheap failed
                        // head under both readings read only
                        // its keyword and first words.
                        let mut words = rest.split_ascii_whitespace();
                        let head =
                            words.next().map_or(0, str::len) + words.next().map_or(0, str::len) + 2;
                        let plain_may_set = macro_definition_may_set_name(rest).is_some();
                        let retry_may_set = retry_tail.is_some_and(|tail| {
                            macro_definition_argument_may_set_name(tail, false).is_some()
                        });
                        charge = match (plain_may_set, retry_may_set) {
                            (true, true) => 2 * rest.len(),
                            (true, false) | (false, true) => rest.len() + head,
                            (false, false) => head,
                        };
                    }
                }
            }
            scanned = scanned.saturating_add(charge);
            if scanned > budget {
                scan.add_unjudgeable(
                    "embedded definitions on one line exceed the scan work budget",
                );
                break 'logical;
            }
        }
    }
    for line in &document.lines {
        if !line.context_exact {
            scan.add_unjudgeable("the spec line context is inexact");
            continue;
        }
        let in_files = line
            .section
            .is_some_and(|section| section.kind == SectionKind::Files);
        if let LineKind::Section(section) = &line.kind {
            if section.kind == SectionKind::Files
                && section
                    .args
                    .split_whitespace()
                    .any(|arg| arg.starts_with("-f"))
            {
                scan.add_unjudgeable("a %files -f listfile carries the entries");
            }
            continue;
        }
        // An %include/%load anywhere pulls definitions or
        // entries from outside the view: the macros it
        // defines, and any %files section it carries, are
        // not judged here.
        if let LineKind::ParserDirective(parser) = &line.kind
            && matches!(
                parser.kind,
                ParserDirectiveKind::Include | ParserDirectiveKind::Load
            )
        {
            scan.add_unjudgeable("an %include/%load outside the view carries definitions");
            continue;
        }
        if !in_files {
            continue;
        }
        if line.macro_depth > 0 || line.continued {
            scan.add_unjudgeable("a macro body stands inside %files");
            continue;
        }
        match &line.kind {
            LineKind::Blank | LineKind::Comment(_) | LineKind::Conditional(_) => {}
            LineKind::ParserDirective(parser) => {
                if parser.kind == ParserDirectiveKind::Include {
                    scan.add_unjudgeable("an %include inside %files carries entries");
                }
            }
            LineKind::Tag(_) | LineKind::Directive(_) | LineKind::Body => {
                judge_files_line(line.text.trim(), &definitions, &mut scan);
            }
            LineKind::Section(_) => {}
            _ => scan.add_unjudgeable("an unclassified line stands inside %files"),
        }
    }
    scan
}

/// How a `%files` directive binds the entry after it: most
/// directives (`%attr(...)`, `%config(noreplace)`, `%dir`)
/// only annotate it, `%doc` / `%license` / `%readme` make it
/// documentation-relative, and `%exclude` names a path the
/// package does not ship. One classification serves the
/// written line and the entries a macro value introduces, so
/// the two chains cannot drift apart.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FilesDirective {
    Neutral,
    Doc,
    Exclude,
}

fn files_directive_kind(name: &str) -> Option<FilesDirective> {
    match name {
        "attr" | "defattr" | "verify" | "caps" | "lang" | "dir" | "ghost" | "config"
        | "artifact" | "missingok" => Some(FilesDirective::Neutral),
        "doc" | "license" | "readme" => Some(FilesDirective::Doc),
        "exclude" => Some(FilesDirective::Exclude),
        _ => None,
    }
}

/// A `%files` directive chain parsed off the front of one
/// token: `%exclude%attr(0644,root,root)/usr/man/bar` carries
/// the exclusion and the entry it binds in one token, while a
/// spaced chain (`%exclude %attr(...) /usr/man/bar`) arrives
/// one directive per token and the caller carries the pending
/// binding across the neutral tokens.
enum FilesDirectiveChain<'a> {
    /// The token does not open with a known directive.
    NotDirective,
    /// A directive argument does not close.
    UnclosedArgument,
    Chain {
        excluded: bool,
        doc: bool,
        remainder: &'a str,
    },
}

/// The text after a directive argument's closing paren,
/// counting nested parens, or `None` when it does not close.
/// `argument` is the text after the opening paren.
fn files_directive_argument_tail(argument: &str) -> Option<&str> {
    let mut depth = 1usize;
    for (at, ch) in argument.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&argument[at + ch.len_utf8()..]);
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_files_directive_chain(token: &str) -> FilesDirectiveChain<'_> {
    let mut rest = token;
    let mut excluded = false;
    let mut doc = false;
    let mut saw_directive = false;
    while let Some(after_percent) = rest.strip_prefix('%') {
        // A macro expansion opens an entry, not a directive.
        if after_percent.starts_with(['{', '(']) {
            break;
        }
        let name_len = after_percent
            .bytes()
            .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
            .count();
        if name_len == 0 {
            break;
        }
        let Some(kind) = files_directive_kind(&after_percent[..name_len]) else {
            break;
        };
        saw_directive = true;
        match kind {
            FilesDirective::Neutral => {}
            FilesDirective::Doc => doc = true,
            FilesDirective::Exclude => excluded = true,
        }
        let mut tail = &after_percent[name_len..];
        if let Some(paren) = tail.strip_prefix('(') {
            let Some(after_argument) = files_directive_argument_tail(paren) else {
                return FilesDirectiveChain::UnclosedArgument;
            };
            tail = after_argument;
        }
        rest = tail;
        if !rest.starts_with('%') {
            break;
        }
    }
    if saw_directive {
        FilesDirectiveChain::Chain {
            excluded,
            doc,
            remainder: rest,
        }
    } else {
        FilesDirectiveChain::NotDirective
    }
}

/// Whether a token is an unknown macro call — bare `%word`, a
/// parenthesized call `%word(...)`, or a suffixed `%word.txt`
/// — whose expansion carries entries this scan cannot see. A
/// `%word/...` token is a path under a macro prefix and
/// judges by its segments; a known directive token is a
/// directive, never a call.
fn is_unknown_files_macro_call(token: &str) -> bool {
    let Some(word) = token.strip_prefix('%') else {
        return false;
    };
    let name_len = word
        .bytes()
        .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        .count();
    let (name, tail) = word.split_at(name_len);
    !name.is_empty() && files_directive_kind(name).is_none() && !tail.starts_with('/')
}

/// Judge one `%files` entry line: consume the file-directive
/// chain (`%config(noreplace) %attr(0644,root,root) /path`),
/// then judge each remaining token as an entry. An unknown
/// `%word` directive is a macro call whose expansion carries
/// the entries, so the line is unjudgeable; an `%exclude`
/// binds the one entry after it — leading or mid-line, the
/// rest of the line still judges — and that entry names a
/// path the package does not ship and is exempt; `%doc` /
/// `%license` tokens may be build-directory-relative.
fn judge_files_line(text: &str, definitions: &FilesDefinitions, scan: &mut ForbiddenFilesScan) {
    let mut rest = text;
    let mut excluded = false;
    let mut doc_relative = false;
    while let Some(after_percent) = rest.strip_prefix('%') {
        // A macro expansion opens an entry, not a directive.
        if after_percent.starts_with(['{', '(']) {
            break;
        }
        let name_len = after_percent
            .bytes()
            .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
            .count();
        if name_len == 0 {
            break;
        }
        let name = &after_percent[..name_len];
        let mut tail = &after_percent[name_len..];
        if let Some(paren) = tail.strip_prefix('(') {
            let Some(after_argument) = files_directive_argument_tail(paren) else {
                scan.add_unjudgeable("a %files directive argument does not close");
                return;
            };
            tail = after_argument;
        }
        match files_directive_kind(name) {
            Some(FilesDirective::Neutral) => {}
            Some(FilesDirective::Doc) => doc_relative = true,
            Some(FilesDirective::Exclude) => excluded = true,
            None => {
                scan.add_unjudgeable("a macro directive inside %files carries entries");
                return;
            }
        }
        rest = tail.trim_start();
        if rest.is_empty() {
            return;
        }
    }
    // The leading chain seeds the same pending binding a
    // directive chain standing after an entry on the line
    // sets: it binds the one entry after it — a leading
    // %exclude exempts that entry only, never the rest of
    // the line — and neutral directive tokens preserve a
    // pending %exclude / %doc binding instead of consuming
    // it.
    let mut pending_excluded = excluded;
    let mut pending_doc = false;
    for entry in split_files_entries(rest) {
        match parse_files_directive_chain(&entry) {
            FilesDirectiveChain::Chain {
                excluded: chain_excluded,
                doc: chain_doc,
                remainder: "",
            } => {
                pending_excluded |= chain_excluded;
                pending_doc |= chain_doc;
                continue;
            }
            FilesDirectiveChain::UnclosedArgument => {
                scan.add_unjudgeable("a %files directive argument does not close");
                pending_excluded = false;
                pending_doc = false;
                continue;
            }
            _ => {}
        }
        if pending_excluded && !is_unknown_files_macro_call(&entry) && !entry.contains("%(") {
            pending_excluded = false;
            pending_doc = false;
            continue;
        }
        let entry_doc_relative = doc_relative || pending_doc;
        pending_excluded = false;
        pending_doc = false;
        match judge_files_entry(&entry, entry_doc_relative, definitions) {
            FilesEntryVerdict::Forbidden => scan.forbidden.push(entry.to_string()),
            FilesEntryVerdict::Clean => {}
            FilesEntryVerdict::Unjudgeable => {
                scan.add_unjudgeable("a %files entry macro could name a forbidden path");
            }
        }
    }
}

/// Split a `%files` line's entries on whitespace, keeping a
/// double-quoted entry (rpm quoting for paths with spaces)
/// whole, quotes retained: the expanded entry is split again
/// with this same function, so a quoted entry a macro value
/// introduces stays one entry and its quotes are stripped
/// only when the final entry is judged. A known directive's
/// argument stays one token too, so `%verify(not md5)` and
/// `%attr(0644, root, root)` do not split into an argument
/// fragment that could consume a pending binding.
fn split_files_entries(rest: &str) -> Vec<String> {
    let mut entries = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut prev = '\0';
    for ch in rest.chars() {
        match ch {
            '"' if brace_depth == 0 && paren_depth == 0 => quoted = !quoted,
            '{' if prev == '%' && !quoted => brace_depth += 1,
            '}' if brace_depth > 0 && !quoted => brace_depth -= 1,
            '(' if !quoted
                && brace_depth == 0
                && (paren_depth > 0
                    || matches!(
                        parse_files_directive_chain(&current),
                        FilesDirectiveChain::Chain { remainder: "", .. }
                    )) =>
            {
                paren_depth += 1;
            }
            ')' if !quoted && brace_depth == 0 && paren_depth > 0 => paren_depth -= 1,
            ch if ch.is_whitespace() && !quoted && brace_depth == 0 && paren_depth == 0 => {
                if !current.is_empty() {
                    entries.push(std::mem::take(&mut current));
                }
                prev = ch;
                continue;
            }
            _ => {}
        }
        current.push(ch);
        prev = ch;
    }
    if !current.is_empty() {
        entries.push(current);
    }
    entries
}

/// One `%files` entry's verdict.
enum FilesEntryVerdict {
    Forbidden,
    Clean,
    Unjudgeable,
}

/// The directory macros with one distro value, expanded before
/// judging so `%{_prefix}/man/...` reads as the `/usr/man/...`
/// it names and `%{_mandir}/...` as the `/usr/share/man/...`
/// it names. A macro with no single value stays as written.
const FILES_DIR_MACROS: &[(&str, &str, &str, &str, &str)] = &[
    ("_prefix", "/usr", "%{_prefix}", "%{?_prefix}", "%_prefix"),
    ("prefix", "/usr", "%{prefix}", "%{?prefix}", "%prefix"),
    (
        "_exec_prefix",
        "/usr",
        "%{_exec_prefix}",
        "%{?_exec_prefix}",
        "%_exec_prefix",
    ),
    (
        "_bindir",
        "/usr/bin",
        "%{_bindir}",
        "%{?_bindir}",
        "%_bindir",
    ),
    (
        "_sbindir",
        "/usr/sbin",
        "%{_sbindir}",
        "%{?_sbindir}",
        "%_sbindir",
    ),
    (
        "_libexecdir",
        "/usr/libexec",
        "%{_libexecdir}",
        "%{?_libexecdir}",
        "%_libexecdir",
    ),
    (
        "_datadir",
        "/usr/share",
        "%{_datadir}",
        "%{?_datadir}",
        "%_datadir",
    ),
    (
        "_datarootdir",
        "/usr/share",
        "%{_datarootdir}",
        "%{?_datarootdir}",
        "%_datarootdir",
    ),
    (
        "_mandir",
        "/usr/share/man",
        "%{_mandir}",
        "%{?_mandir}",
        "%_mandir",
    ),
    (
        "_infodir",
        "/usr/share/info",
        "%{_infodir}",
        "%{?_infodir}",
        "%_infodir",
    ),
    (
        "_docdir",
        "/usr/share/doc",
        "%{_docdir}",
        "%{?_docdir}",
        "%_docdir",
    ),
    (
        "_sysconfdir",
        "/etc",
        "%{_sysconfdir}",
        "%{?_sysconfdir}",
        "%_sysconfdir",
    ),
    (
        "_libdir",
        "/usr/lib64",
        "%{_libdir}",
        "%{?_libdir}",
        "%_libdir",
    ),
    (
        "_includedir",
        "/usr/include",
        "%{_includedir}",
        "%{?_includedir}",
        "%_includedir",
    ),
    (
        "_localstatedir",
        "/var",
        "%{_localstatedir}",
        "%{?_localstatedir}",
        "%_localstatedir",
    ),
    (
        "_sharedstatedir",
        "/var/lib",
        "%{_sharedstatedir}",
        "%{?_sharedstatedir}",
        "%_sharedstatedir",
    ),
];

/// A literal forbidden path carried by a conditional macro
/// value: `:/usr/man/...`, the else-branch form
/// `:/usr/man:/usr/share/man`, and the split forms
/// `:/usr}/man/...` / `:/usr/bin}/X11/...`.
fn conditional_literal_forbidden(text: &str) -> bool {
    if !text.contains(':') {
        return false;
    }
    // Whitespace after the conditional colon is insignificant
    // (`%{expand: /usr/man}`, `%{?with_x: /usr/man}`).
    let mut compact = String::with_capacity(text.len());
    let mut after_colon = false;
    for ch in text.chars() {
        if after_colon && matches!(ch, ' ' | '\t') {
            continue;
        }
        after_colon = ch == ':';
        compact.push(ch);
    }
    let text = compact.as_str();
    [
        ":/usr/man/",
        ":/usr/man}",
        ":/usr/man:",
        ":/usr/man%",
        ":/usr/info/",
        ":/usr/info}",
        ":/usr/info:",
        ":/usr/info%",
        ":/usr/bin/X11/",
        ":/usr/bin/X11}",
        ":/usr/bin/X11:",
        ":/usr/bin/X11%",
        ":/usr}/man",
        ":/usr}/info",
        ":/usr}/bin/X11",
        ":/usr/bin}/X11",
    ]
    .iter()
    .any(|literal| text.contains(literal))
}

/// The most text one `%files` entry may expand to. The pass
/// limit bounds iteration count, not allocated bytes: a
/// definition referencing itself several times multiplies the
/// replacement text on every pass, so expansion enforces this
/// output budget while constructing each replacement and an
/// entry over budget is unjudgeable before any oversized
/// allocation.
const FILES_ENTRY_EXPANSION_BUDGET: usize = 64 * 1024;

/// `text.replace(needle, value)`, or `None` when the result
/// would exceed the expansion budget — checked from the match
/// count before allocating the replacement.
fn replace_within_budget(text: &str, needle: &str, value: &str) -> Option<String> {
    let count = text.matches(needle).count();
    let projected = text
        .len()
        .checked_sub(count.checked_mul(needle.len())?)?
        .checked_add(count.checked_mul(value.len())?)?;
    if projected > FILES_ENTRY_EXPANSION_BUDGET {
        return None;
    }
    Some(text.replace(needle, value))
}

/// Replace the bare macro spelling `%name` — only where the
/// macro name ends there, so a longer name sharing the prefix
/// stays whole — or `None` when the result would exceed the
/// expansion budget, checked before allocating the rebuild.
fn replace_bare_macro_within_budget(text: &str, bare: &str, value: &str) -> Option<String> {
    let ends_name = |after: &str| {
        after.is_empty() || !after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
    };
    let mut projected = text.len();
    let mut rest = text;
    while let Some(at) = rest.find(bare) {
        let after = &rest[at + bare.len()..];
        if ends_name(after) {
            projected = projected
                .checked_sub(bare.len())?
                .checked_add(value.len())?;
            if projected > FILES_ENTRY_EXPANSION_BUDGET {
                return None;
            }
        }
        rest = after;
    }
    let mut rebuilt = String::with_capacity(projected);
    let mut rest = text;
    while let Some(at) = rest.find(bare) {
        let after = &rest[at + bare.len()..];
        rebuilt.push_str(&rest[..at]);
        if ends_name(after) {
            rebuilt.push_str(value);
        } else {
            rebuilt.push_str(bare);
        }
        rest = after;
    }
    rebuilt.push_str(rest);
    Some(rebuilt)
}

/// Judge one `%files` entry token against the anchored
/// forbidden set: the installed path starts `usr/man`,
/// `usr/info`, or `usr/bin/X11` — the bare `/usr/man`
/// directory entry included; the same sequence deeper in
/// the path (`/opt/foo/usr/man/...`) names a different
/// directory and passes. Empty, `.`, and `..` segments
/// normalize away before judging. A plain relative entry
/// is buildroot-relative, so `usr/man/...` names the
/// forbidden directory; a `%doc` / `%license` relative
/// entry is source-relative and names no installed path.
/// A remaining macro or glob segment standing where it
/// could complete the anchored sequence (`%{foo_dir}/man/...`,
/// `/usr/%{dir}/...`, `/usr/bin/X*/...`) is unjudgeable; a
/// macro pinned below a literal directory
/// (`%{_datadir}/%{name}/man/...`) cannot move the entry
/// under a forbidden directory and judges clean. An entry
/// using a directory macro the spec itself redefines is
/// unjudgeable: the distro value no longer holds.
fn judge_files_entry(
    entry: &str,
    doc_relative: bool,
    definitions: &FilesDefinitions,
) -> FilesEntryVerdict {
    if entry.len() > FILES_ENTRY_EXPANSION_BUDGET {
        return FilesEntryVerdict::Unjudgeable;
    }
    if definitions.uses_redefined_dir_macro(entry) {
        return FilesEntryVerdict::Unjudgeable;
    }
    // A literal forbidden path inside a conditional macro
    // (`%{?with_x:/usr/man/...}`) names it exactly when the
    // condition holds.
    if conditional_literal_forbidden(entry) {
        return FilesEntryVerdict::Forbidden;
    }
    // `%{buildroot}` prefixes name the installed path below
    // the build root; strip it before judging.
    let entry = entry.strip_prefix("%{buildroot}").unwrap_or(entry);
    let mut expanded = entry.to_string();
    // Expand spec-local definitions (bounded; a definition
    // cycle or parametric definition is unjudgeable). Only
    // the macros the entry references expand, in definition
    // order within a pass: a value introducing a later
    // definition expands it in the same pass, one
    // introducing an earlier definition waits for the next,
    // exactly as a walk over every definition read it,
    // without the walk.
    for _ in 0..8 {
        let mut pending: std::collections::BTreeMap<usize, ReferenceForms> =
            referenced_macro_forms(&expanded)
                .into_iter()
                .filter_map(|(name, forms)| definitions.index.get(name).map(|&at| (at, forms)))
                .collect();
        let mut visited: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
        let mut changed = false;
        while let Some((at, forms)) = pending.pop_first() {
            if !visited.insert(at) {
                continue;
            }
            let (name, value) = &definitions.defined[at];
            // A parametric call of a definition, or a
            // definition with no single value, is
            // unjudgeable where the reference stands in
            // the entry as written; a form derived from a
            // substituted value whose tail merged with the
            // following text stands nowhere.
            if (forms.parametric || value.is_none()) && reference_stands(&expanded, name, forms) {
                return FilesEntryVerdict::Unjudgeable;
            }
            let Some(value) = value else {
                continue;
            };
            let Some((next, substituted)) = replace_defined_macro(&expanded, name, value) else {
                return FilesEntryVerdict::Unjudgeable;
            };
            if !substituted {
                continue;
            }
            expanded = next;
            changed = true;
            // A reference this expansion introduces to a
            // later definition expands in this pass; one
            // to an earlier or visited definition waits
            // for the next. The introduced references
            // derive from the substituted value alone, so
            // an entry referencing thousands of
            // definitions is not rescanned whole per
            // visited macro.
            for (introduced_name, introduced_forms) in referenced_macro_forms(value) {
                if let Some(&introduced) = definitions.index.get(introduced_name)
                    && introduced > at
                    && !visited.contains(&introduced)
                {
                    pending
                        .entry(introduced)
                        .or_default()
                        .merge(introduced_forms);
                }
            }
        }
        if !changed {
            break;
        }
    }
    // A defined macro still referenced after the passes is
    // a cycle or a chain past the pass bound: unjudgeable,
    // braced forms first, exactly as the checks below
    // order them.
    let referenced_defined: Vec<ReferenceForms> = referenced_macro_forms(&expanded)
        .into_iter()
        .filter(|(name, _)| definitions.index.contains_key(*name))
        .map(|(_, forms)| forms)
        .collect();
    if referenced_defined
        .iter()
        .any(|forms| forms.braced || forms.conditional || forms.parametric)
    {
        return FilesEntryVerdict::Unjudgeable;
    }
    // The pre-expansion checks reapply to the expanded
    // entry: a defined value can itself name a redefined
    // directory macro or carry a conditional literal.
    if definitions.uses_redefined_dir_macro(&expanded) {
        return FilesEntryVerdict::Unjudgeable;
    }
    if conditional_literal_forbidden(&expanded) {
        return FilesEntryVerdict::Forbidden;
    }
    if referenced_defined.iter().any(|forms| forms.bare) {
        return FilesEntryVerdict::Unjudgeable;
    }
    for (_, value, braced, conditional, bare) in FILES_DIR_MACROS {
        if expanded.contains(braced) {
            let Some(next) = replace_within_budget(&expanded, braced, value) else {
                return FilesEntryVerdict::Unjudgeable;
            };
            expanded = next;
        }
        if expanded.contains(conditional) {
            let Some(next) = replace_within_budget(&expanded, conditional, value) else {
                return FilesEntryVerdict::Unjudgeable;
            };
            expanded = next;
        }
        // The bare spelling, `%_prefix/...`, ends the macro
        // name at a slash or the end of the entry.
        if expanded.contains(bare) {
            let Some(next) = replace_bare_macro_within_budget(&expanded, bare, value) else {
                return FilesEntryVerdict::Unjudgeable;
            };
            expanded = next;
        }
    }
    // The conditional-literal check reapplies after distro
    // expansion (`%{?with_x:%{_prefix}/man}`), with any
    // buildroot prefix a defined value carried stripped.
    let expanded = if expanded.contains("%{buildroot}") {
        expanded.replace("%{buildroot}", "")
    } else {
        expanded
    };
    if conditional_literal_forbidden(&expanded) {
        return FilesEntryVerdict::Forbidden;
    }
    // Expansion can introduce entry boundaries the line split
    // could not see (`%define paths /usr/share/foo
    // /usr/man/bar`): re-tokenize the expanded text with the
    // same quote handling and judge every entry it carries.
    // A quote that does not wrap a whole entry leaves the
    // boundaries ambiguous and is unjudgeable.
    let mut verdict = FilesEntryVerdict::Clean;
    // A macro value can also introduce the directives that
    // prefix an entry (`%exclude /usr/man/...` names a path
    // the package does not ship); they bind the entry after
    // them exactly as on the written line. An unknown `%word`
    // token is a macro call whose expansion carries entries.
    let mut excluded_next = false;
    let mut doc_next = false;
    for introduced in split_files_entries(&expanded) {
        // Every directive form binds exactly as on the
        // written line: a directive-only token updates the
        // pending binding and preserves one already pending,
        // so an argument directive (`%attr(...)`,
        // `%config(noreplace)`, `%verify(not md5)`,
        // `%lang(en)`, `%caps(...)`, `%defattr(...)`) between
        // %exclude / %doc and its entry never consumes the
        // binding. A glued chain carries its entry as the
        // remainder (`%exclude%attr(...)/usr/man/bar`).
        let (token_excluded, token_doc, entry_token) =
            match parse_files_directive_chain(&introduced) {
                FilesDirectiveChain::UnclosedArgument => {
                    return FilesEntryVerdict::Unjudgeable;
                }
                FilesDirectiveChain::Chain {
                    excluded: chain_excluded,
                    doc: chain_doc,
                    remainder: "",
                } => {
                    excluded_next |= chain_excluded;
                    doc_next |= chain_doc;
                    continue;
                }
                FilesDirectiveChain::Chain {
                    excluded: chain_excluded,
                    doc: chain_doc,
                    remainder,
                } => (chain_excluded, chain_doc, remainder),
                FilesDirectiveChain::NotDirective => (false, false, introduced.as_str()),
            };
        // A shell expansion carries text this scan cannot
        // see (`%(echo /usr/man)`), and an unknown macro call
        // token carries entries it cannot see, exactly as on
        // the written line.
        if entry_token.contains("%(") || is_unknown_files_macro_call(entry_token) {
            return FilesEntryVerdict::Unjudgeable;
        }
        let entry_token = if let Some(inner) = entry_token
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
        {
            if inner.contains('"') {
                return FilesEntryVerdict::Unjudgeable;
            }
            inner
        } else if entry_token.contains('"') {
            return FilesEntryVerdict::Unjudgeable;
        } else {
            entry_token
        };
        if excluded_next || token_excluded {
            excluded_next = false;
            doc_next = false;
            continue;
        }
        let entry_doc_relative = doc_relative || doc_next || token_doc;
        doc_next = false;
        match judge_expanded_files_entry(entry_token, entry_doc_relative) {
            FilesEntryVerdict::Forbidden => return FilesEntryVerdict::Forbidden,
            FilesEntryVerdict::Unjudgeable => verdict = FilesEntryVerdict::Unjudgeable,
            FilesEntryVerdict::Clean => {}
        }
    }
    verdict
}

/// Judge one fully expanded `%files` entry against the
/// anchored forbidden set, as `judge_files_entry` documents.
fn judge_expanded_files_entry(expanded: &str, doc_relative: bool) -> FilesEntryVerdict {
    let absolute = expanded.starts_with('/');
    if doc_relative && !absolute {
        return FilesEntryVerdict::Clean;
    }
    let mut segments: Vec<&str> = Vec::new();
    for segment in expanded.split('/') {
        match segment {
            "" | "." => {}
            ".." => match segments.last() {
                // Parent traversal clamps at the absolute
                // root: `/../usr/man/...` names `/usr/man/...`.
                // A relative entry keeps its leading `..`: it
                // escapes the build root and names no anchored
                // path.
                None if absolute => {}
                None => segments.push(segment),
                Some(&"..") => segments.push(segment),
                // A macro or glob segment above `..` has no
                // known depth to traverse from.
                Some(last) if last.contains(['%', '*', '?', '[']) => {
                    return FilesEntryVerdict::Unjudgeable;
                }
                Some(_) => {
                    segments.pop();
                }
            },
            _ => segments.push(segment),
        }
    }
    let forbidden = segments.len() >= 2
        && segments[0] == "usr"
        && (segments[1] == "man"
            || segments[1] == "info"
            || (segments[1] == "bin" && segments.get(2) == Some(&"X11")));
    if forbidden {
        return FilesEntryVerdict::Forbidden;
    }
    let flexible = |segment: &str| segment.contains('%') || segment.contains(['*', '?', '[']);
    // A flexible segment directly above a literal `usr/man`,
    // `usr/info`, or `usr/bin/X11` sequence could complete
    // the anchored path (`%{foo}/usr/man/...`).
    let flexible_above_literal = segments.windows(3).any(|window| {
        flexible(window[0]) && window[1] == "usr" && matches!(window[2], "man" | "info")
    }) || segments.windows(4).any(|window| {
        flexible(window[0]) && window[1] == "usr" && window[2] == "bin" && window[3] == "X11"
    });
    if flexible_above_literal {
        return FilesEntryVerdict::Unjudgeable;
    }
    // A macro glued to the anchored segment
    // (`%{_prefix}%{?with_x:/man}/...`, `/usr/bin%{?x:/X11}`)
    // could complete the forbidden sequence inside one
    // segment.
    let glued = match segments.first() {
        Some(first) if first.starts_with("usr") && *first != "usr" && flexible(first) => true,
        Some(&"usr") => match segments.get(1) {
            Some(second) if second.starts_with("bin") && *second != "bin" && flexible(second) => {
                segments
                    .get(2)
                    .is_some_and(|third| third.starts_with("X11"))
            }
            Some(&"bin") => segments.get(2).is_some_and(|third| {
                third.starts_with("X11") && *third != "X11" && flexible(third)
            }),
            _ => false,
        },
        _ => false,
    };
    if glued {
        return FilesEntryVerdict::Unjudgeable;
    }
    // Forbidden pieces in adjacent flexible segments below
    // an unpinned head (double conditionals, glued pieces
    // below a macro) could complete the anchored sequence;
    // a pinned segment between the pieces (`usr/share/man`)
    // cannot.
    let head_pinned_clean = match segments.first() {
        Some(&"usr") => segments
            .get(1)
            .is_some_and(|second| !flexible(second) && !matches!(*second, "man" | "info" | "bin")),
        Some(first) => !flexible(first),
        None => true,
    };
    let adjacent_pieces = segments.windows(2).any(|pair| {
        pair[0].contains("usr")
            && (pair[1].contains("man") || pair[1].contains("info") || pair[1].contains("X11"))
    }) || segments.windows(3).any(|triple| {
        triple[0].contains("usr") && triple[1].contains("bin") && triple[2].contains("X11")
    });
    if !head_pinned_clean && adjacent_pieces && segments.iter().any(|segment| flexible(segment)) {
        return FilesEntryVerdict::Unjudgeable;
    }
    let completes = match segments.first() {
        Some(first) if flexible(first) => segments
            .get(1)
            .is_some_and(|next| matches!(*next, "man" | "info" | "bin")),
        Some(&"usr") => match segments.get(1) {
            Some(second) if flexible(second) => true,
            Some(&"bin") => segments.get(2).is_some_and(|third| flexible(third)),
            _ => false,
        },
        _ => false,
    };
    if completes {
        return FilesEntryVerdict::Unjudgeable;
    }
    FilesEntryVerdict::Clean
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

/// One proven EVR downgrade: the submitted spec and the exact
/// filed/target EVR pair the comparison judged, spelled the way
/// the finding renders them. A consumer applying its own
/// intentional-downgrade policy matches its recorded decision
/// against this pair — the policy stays in the consumer, the
/// judgement is the validator's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvrDowngrade {
    /// The submitted spec file.
    pub file: String,
    /// The filed EVR in full: the exact spelling an override
    /// policy matches. The finding renders it bounded.
    pub filed_evr: String,
    /// The target EVR in full, like the filed EVR.
    pub target_evr: String,
}

/// One full-EVR downgrade judgement over a submitted file set
/// against a base: proven downgrades, comparisons that could
/// not be judged (each named — ambiguous identity, an unreadable
/// deciding input, an identity that cannot be established beside
/// a match), the matched specs newer than the base, and the
/// recorded skip when no comparison ran. Empty downgrades, empty
/// unjudgeable, and no skip is the only pass; the newer list is
/// how a consumer tells "files are older in the target" from a
/// tie without re-deriving the comparison.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EvrDowngradeJudgement {
    /// Proven downgrades, each with its exact EVR pair.
    pub downgrades: Vec<EvrDowngrade>,
    /// Comparisons that could not be judged, each named.
    pub unjudgeable: Vec<String>,
    /// Matched specs whose filed EVR is newer than the base,
    /// each named with both EVRs, rendered bounded.
    pub newer: Vec<String>,
    /// The recorded skip when no comparison ran: no base, a
    /// spec-less side, or disjoint spec sets. A skip is never a
    /// silent pass — it rides the registry's skipped lines.
    pub skipped: Option<String>,
}

/// The EVR spelling one spec's identity carries, with the
/// parsed epoch: an explicit epoch spells even at zero, an
/// absent or empty release spells nothing. Terminal controls
/// are stripped, so a spelling a finding renders (bounded at
/// the diagnostic) and a pair a consumer matches are the
/// same string.
fn evr_spelling(spec: &SpecIdentity, epoch: u64) -> String {
    let evr = Evr {
        epoch: spec.epoch.as_ref().map(|_| epoch),
        version: spec.version.clone().unwrap_or_default(),
        release: spec.release.clone().filter(|release| !release.is_empty()),
    };
    crate::support::strip_terminal_controls(&evr.to_string())
}

/// Judge the submitted specs against the base specs by full EVR
/// (`Epoch:`/`Version:`/`Release:`, RPM ordering), on every
/// target kind — Factory included, and with no target kind named
/// when a base exists: a filed EVR older than the target's is a
/// downgrade wherever it files, and an intentional one is the
/// consumer's recorded policy over [`EvrDowngrade`], never a
/// silent pass here.
///
/// Semantics: every submitted spec is matched against its base
/// counterpart by file name first, then by the spec's own
/// `Name:` tag, so a renamed spec still compares; a file match
/// whose `Name:` matches a different base spec is ambiguous
/// identity, never the file match alone, and two submitted
/// specs claiming the same base spec is ambiguous the same way:
/// no claimant judges. An unmatched submitted spec is genuinely
/// new only when its own identity reads and every base identity
/// reads — otherwise it can be a renamed base spec carrying a
/// downgrade beside a matched spec, and reads unjudgeable. The
/// mirror holds for a disappearing base spec. An ambiguous
/// deciding tag (`Version:` / `Epoch:` for the ordering,
/// `Release:` on an epoch+version tie) — guarded,
/// duplicated, or read (or absent) in unreliable context
/// after a broken conditional or an inexact span — is
/// unjudgeable the same way, with the actual cause named:
/// the first occurrence may be the branch that does not
/// build, so no ordering is guessed from it. An ambiguous
/// `Name:` is no identity for matching or the genuinely-new /
/// simply-removed judgement, but a spec matched to its
/// base by file name still judges its EVR: the file
/// establishes the counterpart, and the name spelling
/// decides nothing in the ordering. When no submitted
/// spec matches any base spec at all, the comparison never ran
/// and records a skip — a rename must never hide a downgrade
/// behind a silent pass. A malformed or missing deciding input
/// (epoch, version, or the release on an epoch+version tie) is
/// unjudgeable, never a pass. No base at all is a first
/// submission, and a spec-less base is a first spec over an
/// existing package: both record a skip. Epoch and version
/// decide first — an epoch drop is a downgrade even when the
/// version rises, and an epoch bump covers a version drop. On
/// an epoch+version tie the release decides: identical literal
/// spellings tie (the standard `0%{?dist}` on both sides),
/// spellings sharing one macro/counter skeleton compare
/// their dotted-numeric literal components (so `1%{?dist}` to
/// `0%{?dist}` and a PTF `<CI_CNT>.<base-build>.PTF.<bug>.<seq>`
/// sequence drop are the downgrades they spell, and the bump
/// back is newer), the OBS build-counter placeholder ties, a
/// counter-bearing release orders against a concrete one
/// where its zero lower bound already decides it (the PTF
/// shape over `Release: 0` is newer; that `0` filed back is a
/// proven downgrade), the same
/// absent `Release:` on both sides ties equal, and a
/// present-but-empty `Release:`, or one absent on one side
/// only, refuses — against a concrete release, no release
/// named is as unreadable as an empty one. A
/// differing release spelling with no such ordering — differing
/// macro/counter skeletons, macro against concrete or counter,
/// a concrete release a counter may or may not reach,
/// malformed — refuses
/// unjudgeable, like a macro `Version:`: macro expansion is not
/// guessed here.
pub fn judge_evr_downgrade(
    new_files: &EffectivePackage,
    base_files: Option<&EffectivePackage>,
) -> EvrDowngradeJudgement {
    let Some(base_files) = base_files else {
        return EvrDowngradeJudgement {
            skipped: Some("skipped: version-downgrade: no base to compare against".to_string()),
            ..EvrDowngradeJudgement::default()
        };
    };
    let (new_specs, new_ambiguity) = specs_and_ambiguity(new_files);
    let (base_specs, base_ambiguity) = specs_and_ambiguity(base_files);
    let mut judgement = EvrDowngradeJudgement::default();
    if new_specs.is_empty() {
        judgement.skipped = Some(
            "skipped: version-downgrade: the submitted set carries no .spec file, so no EVR comparison ran"
                .to_string(),
        );
        return judgement;
    }
    if base_specs.is_empty() {
        judgement.skipped = Some(
            "skipped: version-downgrade: the base set carries no .spec file, so no version comparison ran"
                .to_string(),
        );
        return judgement;
    }
    let counterparts = counterparts_for(&new_specs, &base_specs);
    let claims = base_claim_counts(&counterparts, base_specs.len());
    let mut matched_any = false;
    let mut matched_base = vec![false; base_specs.len()];
    let mut unmatched_new: Vec<usize> = Vec::new();
    for (new_index, new_spec) in new_specs.iter().enumerate() {
        let (matched, matched_index) = match &counterparts[new_index] {
            Counterpart::None => {
                unmatched_new.push(new_index);
                continue;
            }
            Counterpart::One(index) if claims[*index] > 1 => {
                matched_base[*index] = true;
                matched_any = true;
                judgement.unjudgeable.push(format!(
                    "{}: another submitted spec also matches base spec {}, so the EVR comparison is ambiguous",
                    new_spec.file, base_specs[*index].file
                ));
                continue;
            }
            Counterpart::One(index) => {
                matched_base[*index] = true;
                (&base_specs[*index], *index)
            }
            Counterpart::Ambiguous(indices, reason) => {
                for index in indices {
                    matched_base[*index] = true;
                }
                matched_any = true;
                judgement
                    .unjudgeable
                    .push(format!("{}: {reason}", new_spec.file));
                continue;
            }
        };
        matched_any = true;
        // The shared verdict decides; this renders its
        // diagnostic. The spec-shape check suppresses its
        // duplicate voice from the same verdict.
        match downgrade_verdict(
            new_spec,
            matched,
            new_ambiguity[new_index],
            base_ambiguity[matched_index],
        ) {
            DowngradeVerdict::Ok => {}
            DowngradeVerdict::Newer {
                filed_epoch,
                current_epoch,
            } => judgement.newer.push(format!(
                "{}: filed EVR {} is newer than {} in the target",
                new_spec.file,
                echo_spec_token(&evr_spelling(new_spec, filed_epoch)),
                echo_spec_token(&evr_spelling(matched, current_epoch))
            )),
            DowngradeVerdict::Downgrade {
                filed_epoch,
                current_epoch,
            } => judgement.downgrades.push(EvrDowngrade {
                file: new_spec.file.clone(),
                filed_evr: evr_spelling(new_spec, filed_epoch),
                target_evr: evr_spelling(matched, current_epoch),
            }),
            DowngradeVerdict::AmbiguousTag { side, tag, reason } => {
                judgement.unjudgeable.push(format!(
                    "{}: cannot compare versions: the {side} {tag}: tag {reason}, so no ordering exists",
                    new_spec.file
                ))
            }
            DowngradeVerdict::FiledVersionMissing => judgement.unjudgeable.push(format!(
                "{}: cannot read the Version of the new spec (it carries no Version:)",
                new_spec.file
            )),
            DowngradeVerdict::FiledVersionMacro => judgement.unjudgeable.push(format!(
                "{}: cannot compare versions: the filed Version {:?} contains a macro, so no ordering exists",
                new_spec.file,
                echo_spec_token(new_spec.version.as_deref().unwrap_or_default())
            )),
            DowngradeVerdict::BaseVersionMissing => judgement.unjudgeable.push(format!(
                "{}: cannot read the Version of the base spec (it carries no Version:)",
                new_spec.file
            )),
            DowngradeVerdict::BaseVersionMacro => judgement.unjudgeable.push(format!(
                "{}: cannot compare versions: the target Version {:?} contains a macro, so no ordering exists",
                new_spec.file,
                echo_spec_token(matched.version.as_deref().unwrap_or_default())
            )),
            DowngradeVerdict::FiledEpochInvalid => judgement.unjudgeable.push(format!(
                "{}: cannot compare versions: the filed Epoch {:?} is not a plain integer, so no ordering exists",
                new_spec.file,
                echo_spec_token(new_spec.epoch.as_deref().unwrap_or_default())
            )),
            DowngradeVerdict::BaseEpochInvalid => judgement.unjudgeable.push(format!(
                "{}: cannot compare versions: the target Epoch {:?} is not a plain integer, so no ordering exists",
                new_spec.file,
                echo_spec_token(matched.epoch.as_deref().unwrap_or_default())
            )),
            DowngradeVerdict::ReleaseUnjudgeable => judgement.unjudgeable.push(format!(
                "{}: cannot compare versions: the filed Release {:?} and the target Release {:?} claim no ordering, so no downgrade verdict exists",
                new_spec.file,
                echo_spec_token(new_spec.release.as_deref().unwrap_or_default()),
                echo_spec_token(matched.release.as_deref().unwrap_or_default())
            )),
            DowngradeVerdict::ReleaseMissing => {
                let filed_release = new_spec.release.as_deref();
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
                        if matched.release.is_none() {
                            "the spec carries no Release: tag"
                        } else {
                            "the Release: tag carries no value"
                        },
                    )
                };
                judgement.unjudgeable.push(format!(
                    "{}: cannot read the Release of the {side} spec ({reason})",
                    new_spec.file
                ));
            }
        }
    }
    if !matched_any {
        judgement.skipped = Some(
            "skipped: version-downgrade: no shared spec between the new and base sets — the specs were renamed, so no version comparison ran"
                .to_string(),
        );
        return judgement;
    }
    // An unmatched submitted spec beside a matched one is
    // genuinely new only when its identity reads and every base
    // identity reads: with an unreadable identity on either
    // side it can be a renamed base spec, and a rename must
    // never hide a downgrade beside the match.
    let mut unmatched_unknown = false;
    for index in unmatched_new {
        if spec_identity_name(&new_specs[index]).is_none()
            || base_specs
                .iter()
                .any(|base| spec_identity_name(base).is_none())
        {
            unmatched_unknown = true;
            judgement.unjudgeable.push(format!(
                "{}: no base spec matches it and a spec identity cannot be read, so it cannot be established as a genuinely new spec",
                new_specs[index].file
            ));
        }
    }
    // The mirror: a disappearing base spec is simply removed
    // only when its identity and every submitted identity read,
    // so an unreadable identity cannot hide which package went
    // away beside a matched spec. When an unmatched submitted
    // spec already reported the same identity gap, it is not
    // reported twice.
    for (index, base_spec) in base_specs.iter().enumerate() {
        if unmatched_unknown {
            break;
        }
        if !matched_base[index]
            && (spec_identity_name(base_spec).is_none()
                || new_specs
                    .iter()
                    .any(|spec| spec_identity_name(spec).is_none()))
        {
            judgement.unjudgeable.push(format!(
                "{}: no submitted spec matches it and a spec identity cannot be read, so it cannot be established as simply removed",
                base_spec.file
            ));
        }
    }
    judgement
}

/// Refuse a version downgrade at file time — the filed EVR
/// (`Epoch:`/`Version:`/`Release:`) against the target's
/// current EVR, compared with RPM EVR semantics, not string
/// comparison, on every target kind: Factory/Tumbleweed, a
/// release target, and a run with no target kind named when a
/// base exists. The registry runs identically in dry-run and
/// live, so a dry-run plan never prints "would file" for a
/// downgrade the live filing refuses. The judgement itself is
/// [`judge_evr_downgrade`]; this validator renders its proven
/// downgrades and unjudgeable comparisons as error findings and
/// its recorded skip through `skipped`. An intentional
/// downgrade has no silent path here: it refuses, and a
/// consumer with a recorded decision applies that policy over
/// the judgement's exact EVR pairs (or the registry's force
/// bypass), never by the guard looking away.
pub struct VersionDowngradeValidator;

impl SourceValidator for VersionDowngradeValidator {
    fn name(&self) -> &'static str {
        "version-downgrade"
    }

    fn validate(
        &self,
        new_files: &EffectivePackage,
        base_files: Option<&EffectivePackage>,
        _ctx: ValidationCtx<'_>,
    ) -> Vec<Finding> {
        let judgement = judge_evr_downgrade(new_files, base_files);
        let mut findings: Vec<Finding> = judgement
            .downgrades
            .iter()
            .map(|downgrade| {
                Finding::error(
                    "version-downgrade",
                    format!(
                        "{}: filed EVR {} is older than {} in the target — a downgrade",
                        downgrade.file,
                        echo_spec_token(&downgrade.filed_evr),
                        echo_spec_token(&downgrade.target_evr)
                    ),
                )
            })
            .collect();
        findings.extend(
            judgement
                .unjudgeable
                .into_iter()
                .map(|message| Finding::error("version-downgrade", message)),
        );
        findings
    }

    fn skipped(
        &self,
        new_files: &EffectivePackage,
        base_files: Option<&EffectivePackage>,
        _ctx: ValidationCtx<'_>,
    ) -> Vec<String> {
        judge_evr_downgrade(new_files, base_files)
            .skipped
            .into_iter()
            .collect()
    }
}

/// One URL `Source:` and its check outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct UrlSourceReport {
    /// The `Source:` value as the spec wrote it.
    #[doc(hidden)]
    pub source: String,
    /// The expanded download URL (macros pinned, `#/` rename split
    /// off).
    #[doc(hidden)]
    pub url: String,
    /// The committed file the download is compared with.
    #[doc(hidden)]
    pub file: String,
    /// The outcome for this source.
    #[doc(hidden)]
    pub status: UrlSourceStatus,
    /// Why a source is `skipped`, when it is.
    #[doc(hidden)]
    pub reason: Option<String>,
    /// The mismatch detail for a `differs` source (both md5s).
    #[doc(hidden)]
    pub detail: Option<String>,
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
    #[doc(hidden)]
    pub fn display_file(&self) -> String {
        let (_, derived) = split_url_rename(&self.url);
        if self.file == derived {
            let sanitized = crate::support::sanitize_url_for_error(&self.url);
            let (_, fallback) = split_url_rename(&sanitized);
            fallback.to_string()
        } else {
            self.file.clone()
        }
    }
}

/// The outcome for one URL `Source:`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum UrlSourceStatus {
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
    #[doc(hidden)]
    pub fn as_str(self) -> &'static str {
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
#[doc(hidden)]
pub fn split_url_rename(value: &str) -> (&str, &str) {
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
pub struct ListingCommitted<'a> {
    md5s: &'a HashMap<String, String>,
    names: &'a HashSet<String>,
}

impl<'a> ListingCommitted<'a> {
    /// The committed side over a listing's md5 map and file names.
    pub fn new(md5s: &'a HashMap<String, String>, names: &'a HashSet<String>) -> Self {
        ListingCommitted { md5s, names }
    }
}

impl CommittedFiles for ListingCommitted<'_> {
    fn md5(&self, name: &str) -> Result<Option<String>, Error> {
        Ok(self.md5s.get(name).cloned())
    }

    fn contains(&self, name: &str) -> bool {
        self.names.contains(name)
    }
}

/// Committed files on disk: the md5 is hashed on first use, and
/// presence is the directory listing.
pub struct DirCommitted<'a> {
    dir: &'a Path,
    names: &'a HashSet<String>,
}

impl<'a> DirCommitted<'a> {
    /// The committed side over a source directory and its file
    /// names.
    pub fn new(dir: &'a Path, names: &'a HashSet<String>) -> Self {
        DirCommitted { dir, names }
    }
}

impl CommittedFiles for DirCommitted<'_> {
    fn md5(&self, name: &str) -> Result<Option<String>, Error> {
        if !self.names.contains(name) {
            return Ok(None);
        }
        Ok(Some(md5_of_file_capped(
            &self.dir.join(name),
            MAX_MD5_FILE_BYTES,
        )?))
    }

    fn contains(&self, name: &str) -> bool {
        self.names.contains(name)
    }
}

#[doc(hidden)]
pub fn resolves_via_obscpio_for_name(local: &str, committed: &dyn CommittedFiles) -> bool {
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
) -> Result<UrlScan, Error> {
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
#[doc(hidden)]
pub fn check_url_sources(
    downloader: &dyn UrlDownloader,
    entries: &[SourceEntry],
    committed: &dyn CommittedFiles,
) -> Result<Vec<UrlSourceReport>, Error> {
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
        let temp = tempfile::tempdir().map_err(|e| {
            Error::new(
                ErrorKind::InternalError,
                format!("cannot create the source-urls download directory: {e}"),
            )
        })?;
        let outcomes = downloader.download_urls(temp.path(), &urls)?;
        if outcomes.len() != urls.len() {
            return Err(Error::new(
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
pub fn has_pending_url_downloads(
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
pub fn source_url_mechanism_finding(err: &Error) -> Finding {
    Finding::error(
        "source-url-mechanism",
        format!("source-url check failed: {err}"),
    )
}

/// The `http:` URL warnings of the pure scan: every `Source:` /
/// `Patch:` value and `URL:` tag naming an `http://` URL, whether
/// or not a download runs. Plain http is a supply-chain warning,
/// never a refusal, and the value renders sanitized like the
/// download findings.
fn http_url_warnings(new_files: &EffectivePackage) -> Vec<Finding> {
    let mut findings = Vec::new();
    for entry in source_entries(new_files) {
        if entry.value.to_ascii_lowercase().starts_with("http://") {
            findings.push(Finding::warning(
                "source-url-http",
                format!(
                    "{}: {} {} uses http://, not https://",
                    entry.spec,
                    entry.kind,
                    sanitize_source_value(&entry.value)
                ),
            ));
        }
    }
    for (name, content) in new_files.files() {
        if !has_suffix_ci(name, ".spec") {
            continue;
        }
        // Every preamble URL: the main package's and each
        // subpackage's, indented spellings included.
        for url in parse_spec(content).urls {
            if url.to_ascii_lowercase().starts_with("http://") {
                findings.push(Finding::warning(
                    "source-url-http",
                    format!(
                        "{name}: URL {} uses http://, not https://",
                        sanitize_source_value(&url)
                    ),
                ));
            }
        }
    }
    dedupe_findings(findings)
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
        // The http warning is pure-scan: it fires with no
        // downloader and no committed side alike.
        let mut findings = http_url_warnings(new_files);
        let Some(downloader) = ctx.downloader else {
            // No downloader, so nothing downloads — but a scan
            // failure is still a mechanism error, not a silent
            // pass: an unreadable referenced file must refuse
            // even where the run sites never probe podman, and
            // skipped() alone would swallow it.
            if let Some(committed) = ctx.committed
                && let Err(err) = scan_url_sources(&source_entries(new_files), committed)
            {
                findings.push(source_url_mechanism_finding(&err));
            }
            return findings;
        };
        let Some(committed) = ctx.committed else {
            return findings;
        };
        let entries = source_entries(new_files);
        let reports = match check_url_sources(downloader, &entries, committed) {
            Ok(reports) => reports,
            Err(err) => {
                findings.push(source_url_mechanism_finding(&err));
                return findings;
            }
        };
        // The source is sanitized at the Finding boundary, like the
        // `check source-urls` renders: the report keeps the original
        // — the downloader fetches it — and only the diagnostics
        // redact, so a credentialed Source: URL never reaches the
        // precommit-gate error, the text, or the JSON payload.
        for report in reports {
            match report.status {
                UrlSourceStatus::Differs => findings.push(Finding::error(
                    "source-url-mismatch",
                    format!(
                        "{}: differs — {}",
                        crate::support::sanitize_url_for_error(&report.source),
                        report.detail.as_deref().unwrap_or("")
                    ),
                )),
                UrlSourceStatus::Unreachable => findings.push(Finding::error(
                    "source-url-unreachable",
                    format!(
                        "{}: unreachable",
                        crate::support::sanitize_url_for_error(&report.source)
                    ),
                )),
                UrlSourceStatus::Skipped
                    if report.reason.as_deref() == Some("exceeds size cap") =>
                {
                    findings.push(Finding::warning(
                        "source-url-skipped",
                        format!(
                            "{}: skipped — exceeds size cap",
                            crate::support::sanitize_url_for_error(&report.source)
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
                            lines.push("skipped: source-urls: no downloader supplied — fetching checks do not run here".to_string());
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
                        "skipped: source-urls: no downloader or committed files supplied — URL sources are not downloaded and referenced archives are not read or digest-checked here".to_string()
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
        ) -> Result<Vec<ServiceUrlOutcome>, Error> {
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
        fn md5(&self, name: &str) -> Result<Option<String>, Error> {
            Ok(self.md5s.get(name).cloned())
        }

        fn contains(&self, name: &str) -> bool {
            self.names.contains(name)
        }
    }

    /// A committed side whose md5 read always fails.
    struct FailingCommitted;

    impl CommittedFiles for FailingCommitted {
        fn md5(&self, _name: &str) -> Result<Option<String>, Error> {
            Err(Error::new(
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
                .any(|line| line == "skipped: source-urls: no downloader supplied — fetching checks do not run here"),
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
                .any(|line| line == "skipped: source-urls: no downloader or committed files supplied — URL sources are not downloaded and referenced archives are not read or digest-checked here"),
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
        assert_eq!(
            findings.len(),
            1,
            "an uppercase scheme downloads, with the http warning: {findings:?}"
        );
        assert_eq!(findings[0].rule, "source-url-http");
        assert_eq!(findings[0].severity, Severity::Warning);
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
        spec.push_str("Name: foo\nVersion: 1.0\nRelease: 1\n");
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
    const CHANGELOG_SPEC: &str = "Name: foo\nVersion: 1.0\nRelease: 1\nLicense: GPL-3.0-only\nSource0: foo-1.0.tar.gz\n%changelog\n";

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

    /// A fixed clock after the June 2026 fixture entries
    /// (newest Tue Jun  2 16:31:48 UTC 2026, timestamp
    /// 1780417908): assertions over the fixture judge against
    /// it, never the host clock.
    const FIXTURE_NOW: i64 = 1_780_504_308;

    #[test]
    fn changelog_validator_passes_a_clean_submission() {
        let (new, base) = changelog_pair();
        let options = ValidateOptions {
            now: Some(FIXTURE_NOW),
            ..ValidateOptions::default()
        };
        let findings = ChangelogValidator.validate(
            &new,
            Some(&base),
            changelog_ctx(&options, &ExpectedRefs::default()),
        );
        assert!(findings.is_empty(), "findings: {findings:?}");
    }

    #[test]
    fn changelog_validator_refuses_a_future_dated_entry() {
        // The newest entry is Tue Jun  2 16:31:48 UTC 2026
        // (timestamp 1780417908); a supplied clock one second
        // before it refuses that entry as future-dated, and the
        // older entries stay past. Without supplied inputs the
        // registry wiring passes the system time, so the rule
        // runs there and never reports skipped.
        let (new, base) = changelog_pair();
        let options = ValidateOptions {
            now: Some(1_780_417_907),
            ..ValidateOptions::default()
        };
        let findings = ChangelogValidator.validate(
            &new,
            Some(&base),
            changelog_ctx(&options, &ExpectedRefs::default()),
        );
        assert_eq!(findings.len(), 1, "findings: {findings:?}");
        assert_eq!(findings[0].rule, "future-entry-date");
        assert_eq!(findings[0].severity, Severity::Error);
        let skipped = ChangelogValidator.skipped(&new, Some(&base), ValidationCtx::default());
        assert!(
            skipped
                .iter()
                .all(|line| !line.starts_with("skipped: future-entry-date:")),
            "system-time wiring runs the rule: {skipped:?}"
        );
    }

    #[test]
    fn registry_force_downgrades_errors_to_warnings() {
        let (_, base) = changelog_pair();
        let options = ValidateOptions {
            now: Some(FIXTURE_NOW),
            ..ValidateOptions::default()
        };
        let findings = ValidatorRegistry::new().with_force(true).run(
            &base,
            Some(&base),
            changelog_ctx(&options, &ExpectedRefs::default()),
        );
        // Pin the findings exactly: the entry-less submission
        // error, downgraded — nothing else rides along masked.
        assert_eq!(findings.len(), 1, "findings: {findings:?}");
        assert_eq!(findings[0].rule, "submission-carries-entry");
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
        let options = ValidateOptions {
            now: Some(FIXTURE_NOW),
            ..ValidateOptions::default()
        };
        let findings = ChangelogValidator.validate(
            &base,
            Some(&base),
            changelog_ctx(&options, &ExpectedRefs::default()),
        );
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
        let options = ValidateOptions {
            now: Some(FIXTURE_NOW),
            ..ValidateOptions::default()
        };
        let findings = ChangelogValidator.validate(
            &new,
            None,
            changelog_ctx(&options, &ExpectedRefs::default()),
        );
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
        let options = ValidateOptions {
            now: Some(FIXTURE_NOW),
            ..ValidateOptions::default()
        };
        let findings = ChangelogValidator.validate(
            &new,
            Some(&base),
            changelog_ctx(&options, &ExpectedRefs::default()),
        );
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
            now: Some(FIXTURE_NOW),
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
            now: Some(FIXTURE_NOW),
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
        // With a base, the downgrade verdict defers to the
        // version validator even through report() alone, on
        // every target kind and with none named: no finding,
        // the deferral recorded as a skip. A caller reading
        // only findings must judge the downgrade beside it.
        let report = ChangelogValidator.report(&downgraded, Some(&base), ValidationCtx::default());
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
    fn source_files_cross_check_scales() {
        // Thousands of entries against thousands of files,
        // literal and macro-pinned alike: the indexed
        // marking pass stays near-linear. The bound is
        // generous for a debug build on a shared machine;
        // judging every entry against every file took
        // orders of magnitude longer at this size.
        let mut spec = String::from("Name: foo\nVersion: 1.0\n");
        let mut files = Vec::new();
        for i in 0..5000 {
            spec.push_str(&format!("Source{i}: file{i}-%{{version}}.tar.gz\n"));
            files.push((format!("file{i}-1.0.tar.gz"), String::new()));
        }
        spec.push_str("%description\nFoo.\n");
        files.push(("foo.spec".to_string(), spec));
        let view = EffectivePackage::new(files);
        let start = std::time::Instant::now();
        let findings = SourceFilesValidator.validate(&view, None, ValidationCtx::default());
        assert!(findings.is_empty(), "{findings:?}");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "source-files cross-check took {:?}",
            start.elapsed()
        );
        // Segment patterns: no literal prefix, a suffix
        // every file shares, and the discriminating text
        // in the middle. Candidate generation reads the
        // segment, so this stays near-linear too instead
        // of verifying every file per entry.
        let mut spec = String::from("Name: foo\nVersion: 1.0\n");
        let mut files = Vec::new();
        for i in 0..10000 {
            spec.push_str(&format!("Source{i}: %{{other}}mid{i}%{{other}}.tar.gz\n"));
            files.push((format!("xmid{i}y.tar.gz"), String::new()));
        }
        spec.push_str("%description\nFoo.\n");
        files.push(("foo.spec".to_string(), spec));
        let view = EffectivePackage::new(files);
        let start = std::time::Instant::now();
        let findings = SourceFilesValidator.validate(&view, None, ValidationCtx::default());
        assert!(findings.is_empty(), "{findings:?}");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "segment cross-check took {:?}",
            start.elapsed()
        );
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
        // A release drop on an epoch+version tie is a
        // downgrade; a release bump is not.
        assert_eq!(
            findings(&spec(None, "2.0", Some("1")), &spec(None, "2.0", Some("2")),).len(),
            1
        );
        assert!(findings(&spec(None, "2.0", Some("2")), &spec(None, "2.0", Some("1")),).is_empty());
        // Identical macro release spellings tie. Spellings
        // sharing one macro skeleton compare their literal
        // segments: the standard bump passes and the drop
        // back is the downgrade it spells.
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
        let found = findings(
            &spec(None, "2.0", Some("0%{?dist}")),
            &spec(None, "2.0", Some("1%{?dist}")),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].message.contains("is older than"),
            "{}",
            found[0].message
        );
        // Same-skeleton siblings order the same way: dotted
        // literals, a leading macro, a bare macro name, and
        // several macros in one spelling.
        for (filed, current) in [
            ("1.0%{?dist}", "1.1%{?dist}"),
            ("%{?dist}0", "%{?dist}1"),
            ("0%dist", "1%dist"),
            ("0%{?dist}.1", "0%{?dist}.2"),
            ("0%{?a}%{?b}", "1%{?a}%{?b}"),
        ] {
            assert_eq!(
                findings(
                    &spec(None, "2.0", Some(filed)),
                    &spec(None, "2.0", Some(current)),
                )
                .len(),
                1,
                "{filed} vs {current} is a downgrade"
            );
            assert!(
                findings(
                    &spec(None, "2.0", Some(current)),
                    &spec(None, "2.0", Some(filed)),
                )
                .is_empty(),
                "{current} vs {filed} is a bump"
            );
        }
        // A differing spelling with no ordering refuses
        // unjudgeable instead of passing silently: differing
        // macro skeletons, macro against concrete either way,
        // and malformed spellings.
        for (filed, current) in [
            ("0%{?dist}", "1%{?other}"),
            ("0%{?dist}", "1"),
            ("1", "0%{?dist}"),
            ("0%{?dist", "1%{?dist}"),
            ("1-2", "2"),
            // Boundary-decided literals: the macro expansion
            // continues the segment, so the literal difference
            // alone orders nothing.
            ("1a%{?dist}", "1%{?dist}"),
            ("1%{?dist}", "1a%{?dist}"),
            ("0%{?dist}.9", "0%{?dist}1"),
            ("0%{?dist}.1", "0%{?dist}1"),
            // A post-macro leading digit run differing in
            // length merges with a digit-ending expansion.
            ("%{?dist}1", "%{?dist}01"),
            ("%{?dist}01", "%{?dist}1"),
            ("0%{?dist}1", "0%{?dist}01"),
            ("%{?dist}1.10", "%{?dist}01.2"),
            ("2%{?dist}1", "1%{?dist}01"),
            ("1%{?dist}01", "2%{?dist}1"),
            ("10%{?dist}1", "2%{?dist}01"),
            // Malformed macro and literal shapes.
            ("1%{}", "0%{}"),
            ("1%{?}", "0%{?}"),
            ("1%1", "0%1"),
            ("1%9abc", "0%9abc"),
            ("1%_", "0%_"),
            (".2%{?dist}", ".1%{?dist}"),
            ("~2%{?dist}", "~1%{?dist}"),
            ("2%%a%{?dist}", "1%%a%{?dist}"),
            ("1%{lua:print(1)}", "0%{lua:print(1)}"),
            ("1%{expand:%{foo}}", "0%{expand:%{foo}}"),
            // The placeholder does not tie a malformed side.
            ("<CI_CNT>.<B_CNT>", "0%{?dist"),
            ("<CI_CNT>.<B_CNT>", "1-2"),
        ] {
            let found = findings(
                &spec(None, "2.0", Some(filed)),
                &spec(None, "2.0", Some(current)),
            );
            assert_eq!(found.len(), 1, "{filed} vs {current}: {found:?}");
            assert!(
                found[0].message.contains("claim no ordering"),
                "{}",
                found[0].message
            );
        }
        // The build-counter placeholder ties against a concrete
        // or macro release in either direction.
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
        assert!(
            findings(
                &spec(None, "2.0", Some("<CI_CNT>.<B_CNT>")),
                &spec(None, "2.0", Some("1%{?dist}")),
            )
            .is_empty()
        );
        // The PTF release shape the PTF flow generates
        // (`<CI_CNT>.<base-build>.PTF.<bug>.<seq>`) judges
        // against the source release it replaces: the counter
        // expands to a non-negative integer, so even its
        // zero lower bound beats the standard `Release: 0`,
        // and filing that `0` back over a PTF release is the
        // proven downgrade it spells. The exact placeholder
        // ties it in either direction, like any well-formed
        // release.
        assert!(
            findings(
                &spec(None, "2.0", Some("<CI_CNT>.4.PTF.123.0")),
                &spec(None, "2.0", Some("0")),
            )
            .is_empty(),
            "PTF release over Release: 0 is newer"
        );
        let found = findings(
            &spec(None, "2.0", Some("0")),
            &spec(None, "2.0", Some("<CI_CNT>.4.PTF.123.0")),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].message.contains("is older than"),
            "{}",
            found[0].message
        );
        for (filed, current) in [
            ("<CI_CNT>.4.PTF.123.0", "<CI_CNT>.<B_CNT>"),
            ("<CI_CNT>.<B_CNT>", "<CI_CNT>.4.PTF.123.0"),
        ] {
            assert!(
                findings(
                    &spec(None, "2.0", Some(filed)),
                    &spec(None, "2.0", Some(current)),
                )
                .is_empty(),
                "{filed} vs {current} ties the placeholder"
            );
        }
        // Same counter skeleton: the literal segments decide,
        // so a sequence, base-build, or bug drop is the
        // downgrade it spells and the bump back passes.
        for (filed, current) in [
            ("<CI_CNT>.4.PTF.123.0", "<CI_CNT>.4.PTF.123.1"),
            ("<CI_CNT>.3.PTF.123.0", "<CI_CNT>.4.PTF.123.0"),
            ("<CI_CNT>.4.PTF.111.0", "<CI_CNT>.4.PTF.222.0"),
            ("150400.<CI_CNT>.1", "150400.<CI_CNT>.2"),
        ] {
            let found = findings(
                &spec(None, "2.0", Some(filed)),
                &spec(None, "2.0", Some(current)),
            );
            assert_eq!(found.len(), 1, "{filed} vs {current}: {found:?}");
            assert!(
                found[0].message.contains("is older than"),
                "{}",
                found[0].message
            );
            assert!(
                findings(
                    &spec(None, "2.0", Some(current)),
                    &spec(None, "2.0", Some(filed)),
                )
                .is_empty(),
                "{current} vs {filed} is a bump"
            );
        }
        // A counter beside a macro on one skeleton orders
        // its literal components the same way.
        assert_eq!(
            findings(
                &spec(None, "2.0", Some("<CI_CNT>.1%{?dist}")),
                &spec(None, "2.0", Some("<CI_CNT>.2%{?dist}")),
            )
            .len(),
            1,
            "counter+macro literal drop is a downgrade"
        );
        // Counter shapes whose zero lower bound already
        // reaches the concrete side cannot downgrade it;
        // a concrete side the counter may or may not reach
        // claims no ordering and refuses, either direction.
        for (filed, current) in [
            ("<CI_CNT>", "0"),
            ("<B_CNT>.1", "0"),
            ("150400.<CI_CNT>.<B_CNT>", "150400.0.0"),
            ("<CI_CNT>.4.PTF.123.0", "0.4"),
        ] {
            assert!(
                findings(
                    &spec(None, "2.0", Some(filed)),
                    &spec(None, "2.0", Some(current)),
                )
                .is_empty(),
                "{filed} vs {current} cannot downgrade"
            );
        }
        for (filed, current) in [
            ("<CI_CNT>.4.PTF.123.0", "999"),
            ("999", "<CI_CNT>.4.PTF.123.0"),
            ("150400.<CI_CNT>.<B_CNT>", "150400.3.1"),
            ("0.4.PTF.123.0", "<CI_CNT>.4.PTF.123.0"),
            // A counter beside a macro, a macro against a
            // counter shape, and malformed counter spellings
            // claim no ordering.
            ("<CI_CNT>%{?dist}.1", "0"),
            ("<CI_CNT>.4.PTF.123.0", "0%{?dist}"),
            ("0%{?dist}", "<CI_CNT>.4.PTF.123.0"),
            ("<CI_CNT", "0"),
            ("<FOO>.1", "0"),
            ("<CI_CNT>.4.PTF..0", "0"),
            ("<CI_CNT>.4.PTF.123.0", "<B_CNT>.4.PTF.123.0"),
            ("<CI_CNT>.4.PTF.123.0", "<CI_CNT>.4.XYZ.123.0"),
            ("<CI_CNT>.<B_CNT>", "<CI_CNT>.4.PTF..0"),
            ("<CI_CNT>.4.PTF.123.0", "1-2"),
            ("<CI_CNT>-4", "1"),
            ("<CI_CNT>.<B_CNT>", "<B_CNT>.999"),
            ("<B_CNT>", "<CI_CNT>.<B_CNT>"),
            ("150400.<CI_CNT>.<B_CNT>", "<CI_CNT>.<B_CNT>"),
        ] {
            let found = findings(
                &spec(None, "2.0", Some(filed)),
                &spec(None, "2.0", Some(current)),
            );
            assert_eq!(found.len(), 1, "{filed} vs {current}: {found:?}");
            assert!(
                found[0].message.contains("claim no ordering"),
                "{}",
                found[0].message
            );
        }
        // A separator component between macros ties
        // identical, so the literal after it decides.
        assert_eq!(
            findings(
                &spec(None, "2.0", Some("1%{?dist}.%{?extra}1")),
                &spec(None, "2.0", Some("1%{?dist}.%{?extra}2")),
            )
            .len(),
            1,
            "dot-between-macros literal drop is a downgrade"
        );
        // The PTF judgement holds on every target kind.
        for ctx in [release_ctx(), tumbleweed_ctx(), ValidationCtx::default()] {
            assert!(
                VersionDowngradeValidator
                    .validate(
                        &spec(None, "2.0", Some("<CI_CNT>.4.PTF.123.0")),
                        Some(&spec(None, "2.0", Some("0"))),
                        ctx,
                    )
                    .is_empty(),
                "PTF release passes on {ctx:?}"
            );
            assert_eq!(
                VersionDowngradeValidator
                    .validate(
                        &spec(None, "2.0", Some("<CI_CNT>.4.PTF.123.0")),
                        Some(&spec(None, "2.0", Some("<CI_CNT>.4.PTF.123.1"))),
                        ctx,
                    )
                    .len(),
                1,
                "PTF sequence drop refuses on {ctx:?}"
            );
        }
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
        // An absent Release refuses on a tie against a concrete
        // one, either side: no release named is as unreadable
        // as an empty one there. The same absence on both sides
        // ties equal — neither spec names a release the other
        // drops.
        assert!(
            findings(&spec(None, "2.0", None), &spec(None, "2.0", None)).is_empty(),
            "absent on both sides ties"
        );
        for (new, base, side) in [
            (spec(None, "2.0", None), spec(None, "2.0", Some("5")), "new"),
            (
                spec(None, "2.0", Some("1")),
                spec(None, "2.0", None),
                "base",
            ),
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
    fn version_downgrade_diagnostic_bounds_rendered_evrs() {
        // Rendered EVRs are bounded like every other spec token
        // a finding echoes; the typed pair keeps the full
        // spelling for exact override matching.
        let raw = |text: String| EffectivePackage::new(vec![("foo.spec".to_string(), text)]);
        let long_release = "1".to_string() + &"a".repeat(200);
        let new = raw(format!(
            "Name: foo\nVersion: 1.0\nRelease: {long_release}\n"
        ));
        let base = raw(format!(
            "Name: foo\nVersion: 2.0\nRelease: {long_release}\n"
        ));
        let judgement = judge_evr_downgrade(&new, Some(&base));
        assert_eq!(judgement.downgrades.len(), 1, "{judgement:?}");
        assert!(judgement.downgrades[0].filed_evr.contains(&long_release));
        assert!(judgement.downgrades[0].target_evr.contains(&long_release));
        let found = VersionDowngradeValidator.validate(&new, Some(&base), release_ctx());
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            !found[0].message.contains(&"a".repeat(65)),
            "finding renders an unbounded EVR: {}",
            found[0].message
        );
        // The newer rendering bounds the same way.
        let new = raw(format!(
            "Name: foo\nVersion: 3.0\nRelease: {long_release}\n"
        ));
        let judgement = judge_evr_downgrade(&new, Some(&base));
        assert_eq!(judgement.newer.len(), 1, "{judgement:?}");
        assert!(
            !judgement.newer[0].contains(&"a".repeat(65)),
            "newer renders an unbounded EVR: {}",
            judgement.newer[0]
        );
    }

    #[test]
    fn version_downgrade_refuses_on_every_target_kind() {
        // Factory/Tumbleweed, a release target, and no target
        // kind named at all: with a base to compare against the
        // full EVR judges on every kind — a version drop, an
        // epoch drop under a newer version, and a release drop
        // on a tie all refuse, and none reports a skip.
        let spec = |epoch: Option<&str>, version: &str, release: &str| {
            let mut text = "Name: foo\n".to_string();
            if let Some(epoch) = epoch {
                text.push_str(&format!("Epoch: {epoch}\n"));
            }
            text.push_str(&format!("Version: {version}\nRelease: {release}\n"));
            EffectivePackage::new(vec![("foo.spec".to_string(), text)])
        };
        for ctx in [tumbleweed_ctx(), release_ctx(), ValidationCtx::default()] {
            for (new, base) in [
                (spec(None, "1.0", "1"), spec(None, "2.0", "1")),
                (spec(None, "3.0", "1"), spec(Some("1"), "2.0", "1")),
                (spec(None, "2.0", "1"), spec(None, "2.0", "2")),
            ] {
                let findings = VersionDowngradeValidator.validate(&new, Some(&base), ctx);
                assert_eq!(findings.len(), 1, "{ctx:?}: {findings:?}");
                assert_eq!(findings[0].rule, "version-downgrade");
                assert!(
                    VersionDowngradeValidator
                        .skipped(&new, Some(&base), ctx)
                        .is_empty(),
                    "{ctx:?}: the comparison ran, so no skip"
                );
            }
            // An epoch bump covering a version drop is newer by
            // EVR and passes on every kind.
            assert!(
                VersionDowngradeValidator
                    .validate(
                        &spec(Some("1"), "1.0", "1"),
                        Some(&spec(None, "2.0", "1")),
                        ctx
                    )
                    .is_empty(),
                "{ctx:?}: epoch bump passes"
            );
        }
    }

    #[test]
    fn version_downgrade_refuses_ambiguous_spec_identity() {
        // File name and Name: matching different base specs is
        // ambiguous identity: no first-match judgement, on any
        // target kind.
        let new = EffectivePackage::new(vec![named_spec("foo.spec", "bar", "1.0")]);
        let base = EffectivePackage::new(vec![
            named_spec("foo.spec", "foo", "2.0"),
            named_spec("bar.spec", "bar", "2.0"),
        ]);
        let findings = VersionDowngradeValidator.validate(&new, Some(&base), tumbleweed_ctx());
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(
            findings[0].message.contains("ambiguous"),
            "{}",
            findings[0].message
        );
        // Two submitted specs claiming one base spec: ambiguous
        // for both claimants, neither judges against it.
        let new = EffectivePackage::new(vec![
            named_spec("foo.spec", "bar", "3.0"),
            named_spec("renamed.spec", "foo", "3.0"),
        ]);
        let base = EffectivePackage::new(vec![named_spec("foo.spec", "foo", "2.0")]);
        let findings = VersionDowngradeValidator.validate(&new, Some(&base), release_ctx());
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(
            findings
                .iter()
                .all(|finding| finding.message.contains("ambiguous")),
            "{findings:?}"
        );
        // Several base specs matching one submitted spec by
        // Name: is ambiguous the same way.
        let new = EffectivePackage::new(vec![named_spec("renamed.spec", "foo", "1.0")]);
        let base = EffectivePackage::new(vec![
            named_spec("foo.spec", "foo", "2.0"),
            named_spec("other.spec", "foo", "2.0"),
        ]);
        let findings =
            VersionDowngradeValidator.validate(&new, Some(&base), ValidationCtx::default());
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(
            findings[0].message.contains("ambiguous"),
            "{}",
            findings[0].message
        );
    }

    #[test]
    fn version_downgrade_refuses_unreadable_identity_beside_a_match() {
        // An unmatched submitted spec beside a matched one is
        // genuinely new only when every identity reads: a
        // macro Name: cannot establish it as new.
        let new = EffectivePackage::new(vec![
            named_spec("foo.spec", "foo", "2.0"),
            named_spec("extra.spec", "%{name}", "1.0"),
        ]);
        let base = EffectivePackage::new(vec![named_spec("foo.spec", "foo", "2.0")]);
        let findings = VersionDowngradeValidator.validate(&new, Some(&base), tumbleweed_ctx());
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(
            findings[0].message.starts_with("extra.spec:"),
            "{}",
            findings[0].message
        );
        // The mirror: a disappearing base spec whose identity
        // cannot be read is not established as simply removed.
        let new = EffectivePackage::new(vec![named_spec("foo.spec", "foo", "2.0")]);
        let base = EffectivePackage::new(vec![
            named_spec("foo.spec", "foo", "2.0"),
            named_spec("extra.spec", "%{name}", "1.0"),
        ]);
        let findings = VersionDowngradeValidator.validate(&new, Some(&base), release_ctx());
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(
            findings[0].message.starts_with("extra.spec:"),
            "{}",
            findings[0].message
        );
        // A genuinely new spec with readable identities beside
        // a match, and a cleanly removed one, pass.
        let new = EffectivePackage::new(vec![
            named_spec("foo.spec", "foo", "2.0"),
            named_spec("extra.spec", "extra", "1.0"),
        ]);
        let clean_base = EffectivePackage::new(vec![named_spec("foo.spec", "foo", "2.0")]);
        assert!(
            VersionDowngradeValidator
                .validate(&new, Some(&clean_base), release_ctx())
                .is_empty(),
            "readable new spec beside a match is new"
        );
        assert!(
            VersionDowngradeValidator
                .validate(&clean_base, Some(&new), release_ctx())
                .is_empty(),
            "readable removed spec beside a match is removed"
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
    fn version_downgrade_refuses_guarded_or_duplicated_deciding_tags() {
        // The tag readers take the first occurrence, so a
        // guarded first tag over the branch that builds — or a
        // duplicate — must refuse unjudgeable, never judge the
        // first spelling: each of these read as newer than (or
        // tied with) the base and passed before.
        let base = EffectivePackage::new(vec![named_spec("foo.spec", "foo", "2.0")]);
        for (label, text) in [
            (
                "guarded version",
                "Name: foo\n%if 0\nVersion: 9.9\n%else\nVersion: 1.0\n%endif\nRelease: 1\n",
            ),
            (
                "duplicated version",
                "Name: foo\nVersion: 9.9\nVersion: 1.0\nRelease: 1\n",
            ),
            (
                "guarded epoch",
                "Name: foo\n%if 0\nEpoch: 5\n%endif\nVersion: 1.0\nRelease: 1\n",
            ),
            (
                "duplicated epoch",
                "Name: foo\nEpoch: 5\nEpoch: 0\nVersion: 1.0\nRelease: 1\n",
            ),
            (
                "guarded release on a tie",
                "Name: foo\nVersion: 2.0\n%if 0\nRelease: 9\n%else\nRelease: 0\n%endif\n",
            ),
            (
                "duplicated release on a tie",
                "Name: foo\nVersion: 2.0\nRelease: 9\nRelease: 0\n",
            ),
            // A deciding tag absent from the initial preamble
            // is read from a later preamble, so a guarded or
            // duplicated spelling there is the same ambiguity.
            (
                "guarded version in a package preamble",
                "Name: foo\nRelease: 1\n%description\nFoo.\n%package sub\n%if 0\nVersion: 9.9\n%else\nVersion: 1.0\n%endif\n",
            ),
            (
                "version after a conditional issue",
                "Name: foo\n%else\nVersion: 9.9\nRelease: 1\n",
            ),
            (
                "version in a package preamble after a conditional issue in a section",
                "Name: foo\nRelease: 1\n%description\n%else\nFoo.\n%package sub\nVersion: 9.9\n",
            ),
            (
                "duplicated version in a package preamble",
                "Name: foo\nRelease: 1\n%description\nFoo.\n%package sub\nVersion: 9.9\nVersion: 1.0\n",
            ),
            // A `%changelog` inside a macro body moves
            // neither reader nor the ambiguity scan:
            // deciding tags after the body still count.
            (
                "guarded version after macro-body changelog",
                "%define body %{expand:\n%changelog\n}\nName: foo\n%if 0\nVersion: 9.9\n%else\nVersion: 1.0\n%endif\nRelease: 1\n",
            ),
            (
                "duplicated version after macro-body changelog",
                "%define body %{expand:\n%changelog\n}\nName: foo\nVersion: 9.9\nVersion: 1.0\nRelease: 1\n",
            ),
        ] {
            let new = EffectivePackage::new(vec![("foo.spec".to_string(), text.to_string())]);
            let judgement = judge_evr_downgrade(&new, Some(&base));
            assert!(judgement.downgrades.is_empty(), "{label}: {judgement:?}");
            assert!(judgement.newer.is_empty(), "{label}: {judgement:?}");
            assert_eq!(judgement.unjudgeable.len(), 1, "{label}: {judgement:?}");
            if label.contains("conditional issue") {
                // Neither guarded nor duplicated: the broken
                // conditional is the cause, and the diagnostic
                // names it instead of a guard that is not there.
                assert!(
                    judgement.unjudgeable[0].contains("unreliable context"),
                    "{label}: {judgement:?}"
                );
                assert!(
                    !judgement.unjudgeable[0].contains("guarded or duplicated"),
                    "{label}: {judgement:?}"
                );
            } else {
                assert!(
                    judgement.unjudgeable[0].contains("guarded or duplicated"),
                    "{label}: {judgement:?}"
                );
            }
        }
        // The mirror: a guarded deciding tag on the base side
        // is unjudgeable the same way.
        let new = EffectivePackage::new(vec![named_spec("foo.spec", "foo", "3.0")]);
        let guarded_base = EffectivePackage::new(vec![(
            "foo.spec".to_string(),
            "Name: foo\n%if 1\nVersion: 2.0\n%endif\nRelease: 1\n".to_string(),
        )]);
        let judgement = judge_evr_downgrade(&new, Some(&guarded_base));
        assert_eq!(judgement.unjudgeable.len(), 1, "{judgement:?}");
        assert!(judgement.newer.is_empty(), "{judgement:?}");
        // A guarded release does not block an epoch+version
        // decision: the release shape is irrelevant there.
        let new = EffectivePackage::new(vec![(
            "foo.spec".to_string(),
            "Name: foo\nVersion: 3.0\n%if 0\nRelease: 9\n%else\nRelease: 0\n%endif\n".to_string(),
        )]);
        let judgement = judge_evr_downgrade(&new, Some(&base));
        assert_eq!(judgement.newer.len(), 1, "{judgement:?}");
        assert!(judgement.unjudgeable.is_empty(), "{judgement:?}");
        // A guarded or duplicated Name: is no identity: an
        // unmatched spec carrying one beside a match cannot be
        // established as genuinely new, even when the first
        // spelling names a readable package.
        for unreadable in [
            "%if 1\nName: extra\n%endif\nVersion: 1.0\nRelease: 1\n",
            "Name: extra\nName: extra\nVersion: 1.0\nRelease: 1\n",
        ] {
            let new = EffectivePackage::new(vec![
                named_spec("foo.spec", "foo", "2.0"),
                ("extra.spec".to_string(), unreadable.to_string()),
            ]);
            let judgement = judge_evr_downgrade(&new, Some(&base));
            assert_eq!(judgement.unjudgeable.len(), 1, "{judgement:?}");
            assert!(
                judgement.unjudgeable[0].starts_with("extra.spec:"),
                "{judgement:?}"
            );
        }
        // A deciding tag the initial preamble names is read
        // there: a differing subpackage spelling never
        // reaches the reader and does not ambiguate it.
        let new = EffectivePackage::new(vec![(
            "foo.spec".to_string(),
            "Name: foo\nVersion: 3.0\nRelease: 1\n%description\nFoo.\n%package sub\nVersion: 1.0\nVersion: 0.5\n".to_string(),
        )]);
        let judgement = judge_evr_downgrade(&new, Some(&base));
        assert_eq!(judgement.newer.len(), 1, "{judgement:?}");
        assert!(judgement.unjudgeable.is_empty(), "{judgement:?}");
        // A deciding tag already read single and unguarded
        // in a later preamble stands exact past a
        // conditional issue there.
        let new = EffectivePackage::new(vec![(
            "foo.spec".to_string(),
            "Name: foo\nEpoch: 0\nRelease: 1\n%description\nFoo.\n%package sub\nVersion: 3.0\n%else\n"
                .to_string(),
        )]);
        let judgement = judge_evr_downgrade(&new, Some(&base));
        assert_eq!(judgement.newer.len(), 1, "{judgement:?}");
        assert!(judgement.unjudgeable.is_empty(), "{judgement:?}");
        // An Epoch: standing after an inexact span in a
        // package preamble, absent from the initial
        // preamble, is under-read as epoch 0 by the readers
        // stopping at the inexact line: absent deciding
        // tags taint on any inexact line, not only an
        // initial-preamble one.
        let repeated = "'{".repeat(100);
        let new = EffectivePackage::new(vec![(
            "foo.spec".to_string(),
            format!(
                "Name: foo\nVersion: 3.0\nRelease: 1\n%description\nFoo.\n%package sub\n%{{expand:{repeated}'}} ; echo '\n}}\nEpoch: 5\n"
            ),
        )]);
        let judgement = judge_evr_downgrade(&new, Some(&base));
        assert_eq!(judgement.unjudgeable.len(), 1, "{judgement:?}");
        assert!(judgement.newer.is_empty(), "{judgement:?}");
        assert!(
            judgement.unjudgeable[0].contains("unreliable context"),
            "{judgement:?}"
        );
        assert!(
            !judgement.unjudgeable[0].contains("guarded or duplicated"),
            "{judgement:?}"
        );
        // A guarded Name: matched by file name still judges
        // the EVR: identity is only unreadable for matching.
        let new = EffectivePackage::new(vec![(
            "foo.spec".to_string(),
            "%if 1\nName: foo\n%endif\nVersion: 1.0\nRelease: 1\n".to_string(),
        )]);
        let judgement = judge_evr_downgrade(&new, Some(&base));
        assert_eq!(judgement.downgrades.len(), 1, "{judgement:?}");
        assert!(judgement.unjudgeable.is_empty(), "{judgement:?}");
        // The shape check's suppression sees the same cleared
        // identity: a guarded Name: with no Version:, matched
        // by file, is the guard's refusal alone, never a
        // duplicated spec-version-missing beside it.
        let new = EffectivePackage::new(vec![(
            "foo.spec".to_string(),
            "%if 1\nName: foo\n%endif\nRelease: 1\n".to_string(),
        )]);
        let findings = SpecShapeValidator.validate(&new, Some(&base), release_ctx());
        assert!(
            findings
                .iter()
                .all(|finding| finding.rule != "spec-version-missing"),
            "{findings:?}"
        );
    }

    #[test]
    fn version_downgrade_absent_tag_in_unreliable_context_names_the_absence() {
        // The unreliable-context taint also fires for a tag
        // that is absent: its absence is what is read, so the
        // diagnostic must not presuppose the tag exists.
        let base = EffectivePackage::new(vec![named_spec("foo.spec", "foo", "2.0")]);
        for (label, text, side_tag) in [
            (
                "absent version",
                "Name: foo\n%else\nRelease: 1\n",
                "the filed Version: tag",
            ),
            (
                "absent epoch",
                "Name: foo\nVersion: 3.0\n%else\nRelease: 1\n",
                "the filed Epoch: tag",
            ),
            (
                "absent release on a tie",
                "Name: foo\nEpoch: 0\nVersion: 2.0\n%else\n",
                "the filed Release: tag",
            ),
        ] {
            let new = EffectivePackage::new(vec![("foo.spec".to_string(), text.to_string())]);
            let judgement = judge_evr_downgrade(&new, Some(&base));
            assert_eq!(judgement.unjudgeable.len(), 1, "{label}: {judgement:?}");
            assert!(
                judgement.unjudgeable[0].contains(&format!(
                    "{side_tag} is read, or its absence is read, in unreliable context"
                )),
                "{label}: {judgement:?}"
            );
            assert!(
                !judgement.unjudgeable[0].contains("guarded or duplicated"),
                "{label}: {judgement:?}"
            );
        }
        // The mirror on the target side names the absence too.
        let new = EffectivePackage::new(vec![named_spec("foo.spec", "foo", "3.0")]);
        let absent_epoch_base = EffectivePackage::new(vec![(
            "foo.spec".to_string(),
            "Name: foo\nVersion: 2.0\n%else\nRelease: 1\n".to_string(),
        )]);
        let judgement = judge_evr_downgrade(&new, Some(&absent_epoch_base));
        assert_eq!(judgement.unjudgeable.len(), 1, "{judgement:?}");
        assert!(
            judgement.unjudgeable[0].contains(
                "the target Epoch: tag is read, or its absence is read, in unreliable context"
            ),
            "{judgement:?}"
        );
    }

    #[test]
    fn version_downgrade_skips_without_a_base() {
        // No base is a first submission on every target kind:
        // no finding, the recorded skip. With a base, no target
        // kind named still judges — the comparison needs no
        // kind.
        let new = EffectivePackage::new(vec![versioned_spec("foo.spec", "1.0")]);
        for ctx in [tumbleweed_ctx(), release_ctx(), ValidationCtx::default()] {
            assert!(
                VersionDowngradeValidator
                    .validate(&new, None, ctx)
                    .is_empty(),
                "{ctx:?}"
            );
            assert_eq!(
                VersionDowngradeValidator.skipped(&new, None, ctx),
                vec!["skipped: version-downgrade: no base to compare against".to_string()],
                "{ctx:?}"
            );
        }
        let base = EffectivePackage::new(vec![versioned_spec("foo.spec", "2.0")]);
        assert_eq!(
            VersionDowngradeValidator
                .validate(&new, Some(&base), ValidationCtx::default())
                .len(),
            1
        );
        assert!(
            VersionDowngradeValidator
                .skipped(&new, Some(&base), ValidationCtx::default())
                .is_empty()
        );
        // A submitted set with no spec records its skip loudly,
        // never a silent pass.
        let spec_less = EffectivePackage::new(vec![("foo.changes".to_string(), String::new())]);
        assert!(
            VersionDowngradeValidator
                .validate(&spec_less, Some(&base), release_ctx())
                .is_empty()
        );
        assert_eq!(
            VersionDowngradeValidator.skipped(&spec_less, Some(&base), release_ctx()),
            vec![
                "skipped: version-downgrade: the submitted set carries no .spec file, so no EVR comparison ran"
                    .to_string()
            ]
        );
    }

    #[test]
    fn judge_evr_downgrade_names_the_pair_newer_and_unjudgeable() {
        // The typed judgement a consumer applies its override
        // policy over: the exact EVR pair per downgrade, the
        // newer specs, and the unjudgeable comparisons — no
        // re-derivation from finding strings.
        let new = EffectivePackage::new(vec![
            named_spec("foo.spec", "foo", "1.0"),
            named_spec("bar.spec", "bar", "3.0"),
            named_spec("baz.spec", "baz", "%{version}"),
        ]);
        let base = EffectivePackage::new(vec![
            named_spec("foo.spec", "foo", "2.0"),
            named_spec("bar.spec", "bar", "2.0"),
            named_spec("baz.spec", "baz", "2.0"),
        ]);
        let judgement = judge_evr_downgrade(&new, Some(&base));
        assert_eq!(
            judgement.downgrades,
            vec![EvrDowngrade {
                file: "foo.spec".to_string(),
                filed_evr: "1.0-1".to_string(),
                target_evr: "2.0-1".to_string(),
            }]
        );
        assert_eq!(
            judgement.newer,
            vec!["bar.spec: filed EVR 3.0-1 is newer than 2.0-1 in the target".to_string()]
        );
        assert_eq!(judgement.unjudgeable.len(), 1, "{judgement:?}");
        assert!(judgement.unjudgeable[0].starts_with("baz.spec:"));
        assert_eq!(judgement.skipped, None);
        // No base: the recorded first-submission skip.
        let judgement = judge_evr_downgrade(&new, None);
        assert!(judgement.downgrades.is_empty());
        assert!(judgement.unjudgeable.is_empty());
        assert!(judgement.skipped.is_some());
    }

    #[test]
    fn version_downgrade_compares_each_shared_spec() {
        let new = EffectivePackage::new(vec![
            named_spec("foo.spec", "foo", "1.0"),
            named_spec("bar.spec", "bar", "3.0"),
        ]);
        let base = EffectivePackage::new(vec![
            named_spec("foo.spec", "foo", "2.0"),
            named_spec("bar.spec", "bar", "3.0"),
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
    fn registry_runs_the_downgrade_rule_on_every_target_kind() {
        let new = EffectivePackage::new(vec![versioned_spec("foo.spec", "1.0")]);
        let base = EffectivePackage::new(vec![versioned_spec("foo.spec", "2.0")]);
        let registry = ValidatorRegistry::new();
        for ctx in [tumbleweed_ctx(), release_ctx(), ValidationCtx::default()] {
            assert!(
                registry
                    .run(&new, Some(&base), ctx)
                    .iter()
                    .any(|finding| finding.rule == "version-downgrade"),
                "{ctx:?}: registry runs the downgrade rule"
            );
            assert!(
                !registry
                    .skipped(&new, Some(&base), ctx)
                    .iter()
                    .any(|line| line.starts_with("skipped: version-downgrade:")),
                "{ctx:?}: the comparison ran, so no downgrade skip"
            );
        }
    }

    #[test]
    fn registry_reports_a_downgrade_once_through_the_version_validator() {
        // The clean changelog pair, with the base spec bumped to
        // 2.0: a downgrade, and the only defect in the pair. On
        // every target kind — and with none named — the version
        // validator refuses it, and the changelog OLDER finding
        // defers to it: one refusal, not two.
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
        for ctx in [tumbleweed_ctx(), release_ctx(), ValidationCtx::default()] {
            let findings = registry.run(&new, Some(&base), ctx);
            assert_eq!(
                findings.len(),
                1,
                "{ctx:?}: one refusal for one downgrade: {:?}",
                findings
                    .iter()
                    .map(|finding| finding.rule)
                    .collect::<Vec<_>>()
            );
            assert_eq!(findings[0].rule, "version-downgrade", "{ctx:?}");
            assert!(
                registry.skipped(&new, Some(&base), ctx).iter().any(|line| {
                    line.contains("upstream-releases") && line.contains("version validator")
                }),
                "{ctx:?}: the deferral is reported skipped"
            );
        }
    }

    #[test]
    fn registry_passes_an_epoch_bump_covering_a_version_drop() {
        // Filed 1:1.0 over 2.0: newer by EVR, older by version
        // alone. The changelog OLDER finding defers to the EVR
        // verdict on every kind, so the registry passes it —
        // no version-only refusal beside the EVR pass.
        let (new, _base) = changelog_pair();
        let mut files = new.files().to_vec();
        for (name, content) in &mut files {
            if name == "foo.spec" {
                *content = CHANGELOG_SPEC.replace("Version: 1.0", "Epoch: 1\nVersion: 1.0");
            }
        }
        let new = EffectivePackage::new(files);
        let base = EffectivePackage::new(vec![
            (
                "foo.spec".to_string(),
                CHANGELOG_SPEC.replace("Version: 1.0", "Version: 2.0"),
            ),
            ("foo.changes".to_string(), CHANGES_BASE.to_string()),
            ("foo-1.0.tar.gz".to_string(), "binary".to_string()),
        ]);
        let registry = ValidatorRegistry::new();
        for ctx in [tumbleweed_ctx(), release_ctx(), ValidationCtx::default()] {
            let findings = registry.run(&new, Some(&base), ctx);
            assert!(
                findings
                    .iter()
                    .all(|finding| finding.rule != "version-downgrade"
                        && finding.rule != "upstream-releases"),
                "{ctx:?}: epoch bump passes: {findings:?}"
            );
        }
    }
    /// Registry findings for one spec plus extra name-only files.
    fn shape_findings(spec: &str, extra: &[&str]) -> Vec<Finding> {
        let mut files = vec![("foo.spec".to_string(), spec.to_string())];
        for name in extra {
            files.push((name.to_string(), String::new()));
        }
        let view = EffectivePackage::new(files);
        ValidatorRegistry::new().run(&view, None, ValidationCtx::default())
    }

    /// Registry findings for one spec plus extra name-only files,
    /// as `(severity, rule)` pairs.
    fn shape_rules(spec: &str, extra: &[&str]) -> Vec<(Severity, &'static str)> {
        shape_findings(spec, extra)
            .iter()
            .map(|finding| (finding.severity, finding.rule))
            .collect()
    }

    /// Registry skipped lines for one spec plus extra name-only
    /// files.
    fn skipped_lines(spec: &str, extra: &[&str]) -> Vec<String> {
        let mut files = vec![("foo.spec".to_string(), spec.to_string())];
        for name in extra {
            files.push((name.to_string(), String::new()));
        }
        let view = EffectivePackage::new(files);
        ValidatorRegistry::new().skipped(&view, None, ValidationCtx::default())
    }

    fn has_rule(rules: &[(Severity, &'static str)], severity: Severity, rule: &str) -> bool {
        rules
            .iter()
            .any(|(sev, name)| *sev == severity && *name == rule)
    }

    const PATCH_SPEC_HEAD: &str = "Name: foo\nVersion: 1.0\nSource0: foo-1.0.tar.gz\n";

    #[test]
    fn patches_mentioned_in_option_define_and_load_hidden_defs() {
        // An application in an option-bearing definition
        // body is macro-mentioned, like the plain form.
        for define in [
            "%define apply_fix %patch0 -p1",
            "%define -e apply_fix %patch0 -p1",
            "%define-eg apply_fix %patch0 -p1",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n{define}\n%prep\n%setup -q\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{define}: {rules:?}"
            );
        }
        // %load pulls definitions from outside the view,
        // like %include.
        let spec =
            format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%load macros.inc\n%prep\n%setup -q\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "%load hidden defs: {rules:?}"
        );
    }

    #[test]
    fn patches_defined_but_not_applied_error() {
        let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-not-applied"),
            "defined-not-applied errors: {rules:?}"
        );
    }

    #[test]
    fn patches_applied_forms_pass() {
        for prep in [
            "%patch0 -p1",
            "%patch -P 0 -p1",
            "%patch -P0 -p1",
            "%patch -p1",
            "%autosetup -p1",
            "%autopatch -p1",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && !has_rule(&rules, Severity::Error, "patch-undefined"),
                "{prep} applies Patch0: {rules:?}"
            );
            assert!(
                !skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("patches-applied")),
                "{prep} is judged applied, not skipped"
            );
        }
        // Unnumbered Patch: is Patch0, bare %patch applies it.
        let spec = format!("{PATCH_SPEC_HEAD}Patch: fix.patch\n%prep\n%setup -q\n%patch -p1\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "unnumbered patch applied: {rules:?}"
        );
        // BuildSystem: applies patches itself.
        let spec = format!(
            "{PATCH_SPEC_HEAD}BuildSystem: cmake\nPatch0: fix.patch\n%prep\n%buildsystem_prep\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "BuildSystem auto-applies: {rules:?}"
        );
    }

    #[test]
    fn autosetup_no_patch_flag_does_not_apply() {
        let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%autosetup -N -p1\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-not-applied"),
            "%autosetup -N applies nothing: {rules:?}"
        );
        let spec =
            format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%autosetup -N -p1\n%patch0 -p1\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "manual %patch0 after -N applies: {rules:?}"
        );
    }

    #[test]
    fn autopatch_range_applies_only_the_range() {
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: a.patch\nPatch1: b.patch\nPatch2: c.patch\nPatch3: d.patch\n%prep\n%setup -q\n%autopatch -m 1 -M 2 -p1\n"
        );
        let rules = shape_rules(
            &spec,
            &["foo-1.0.tar.gz", "a.patch", "b.patch", "c.patch", "d.patch"],
        );
        let count = rules
            .iter()
            .filter(|(sev, rule)| *sev == Severity::Error && *rule == "patch-not-applied")
            .count();
        assert_eq!(count, 2, "Patch0 and Patch3 outside the range: {rules:?}");
    }

    #[test]
    fn patch_referenced_but_not_defined_errors() {
        for prep in ["%patch3 -p1", "%patch -P 3 -p1", "%patch -P3 -p1"] {
            let spec = format!("{PATCH_SPEC_HEAD}%prep\n%setup -q\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-undefined"),
                "{prep} with no Patch3 errors: {rules:?}"
            );
        }
        // A plain opener of the other delimiter type inside a
        // macro does not extend it: rpm counts a plain `{`
        // only inside `%{}` and a plain `(` only inside
        // `%()`, so the macro ends at its own closer and the
        // command after it still applies.
        for prep in [
            "echo %(echo {) ; %patch9 -p1",
            "echo %(grep -c '{' f) ; %patch9 -p1",
            "echo %{?with_x:(BAR} ; %patch9 -p1",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}%prep\n%setup -q\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-undefined"),
                "{prep} still applies Patch9: {rules:?}"
            );
        }
        // A plain opener matching an ancestor delimiter
        // extends the macro: the `}` after `foo` balances
        // the plain `{` inside `%()`, so the separator and
        // `%patch9` after it are still conditional text,
        // never a command. The mirror holds for a plain
        // `(` inside `%{}` nested in `%()`.
        for prep in [
            "echo %{?with_x:%(echo {)foo};%patch9 -p1}",
            "echo %(echo %{?with_x:(}foo);%patch9 -p1)",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}%prep\n%setup -q\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-undefined"),
                "{prep} applies nothing: {rules:?}"
            );
        }
        // Prose mentioning a patch macro is not an application.
        let spec = format!(
            "{PATCH_SPEC_HEAD}%description\nDownstream applies %patch9 by hand.\n%prep\n%setup -q\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-undefined"),
            "description prose is not an application: {rules:?}"
        );
    }

    #[test]
    fn exotic_fallback_uncertainty_reaches_every_scan() {
        // Repeated reactive quotes exhaust the quote
        // budget and the straddling quote reads inert: the
        // fallback boundary decides nothing in any scan
        // that discards the scanner's exotic signal.
        let repeated = "'{'".repeat(100);
        let line = format!("%{{expand:{repeated}'}} ; echo '}}");
        // The joiner joins the next line instead of
        // judging it a fresh command.
        assert!(ends_in_quote(&line), "{line}");
        // The brace scan reports the exotic reading beside
        // its delta.
        assert!(brace_delta(&line).1, "{line}");
        // A heredoc operator after the exotic construct,
        // or hidden inside it, is unjudgeable; one read
        // before it stays exact.
        assert!(matches!(
            heredoc_delimiter(&format!("echo {line} <<EOF")),
            Some(HeredocDelimiter::Unjudgeable)
        ));
        assert!(matches!(
            heredoc_delimiter(&format!("echo %{{expand:{repeated}'}} <<EOF '}}")),
            Some(HeredocDelimiter::Unjudgeable)
        ));
        assert!(matches!(
            heredoc_delimiter(&format!("cat <<EOF {line}")),
            Some(HeredocDelimiter::Word(ref word)) if word == "EOF"
        ));
        // A patch marker in a token carrying an inexact
        // span is unjudgeable, never inside or outside a
        // conditional by the fallback end.
        let token = format!("%{{?with_x:{repeated}'}}%{{P:0}} ; echo '}}");
        assert!(conditional_patch_expansion(&token), "{token}");
        let token = format!("%{{expand:{repeated}'}} ; echo '}}%{{P:0}}");
        assert!(conditional_patch_expansion(&token), "{token}");
        // A macro body read under the fallback reports the
        // spec unjudgeable instead of judging where the
        // body ends.
        let spec = format!(
            "{PATCH_SPEC_HEAD}%define foo %{{expand:{repeated}'}} ; echo '\n}}\nPatch0: fix.patch\n%prep\n%setup -q\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && !has_rule(&rules, Severity::Error, "patch-undefined"),
            "macro body under the exotic fallback is unjudgeable: {rules:?}"
        );
        assert!(
            skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                .iter()
                .any(|line| line.contains("patches-applied")),
            "macro body under the exotic fallback reports skipped"
        );
    }

    #[test]
    fn macro_ancestor_plain_openers_extend_quote_and_brace_scans() {
        // The plain `{` inside `%()` matches the ancestor
        // `%{}` frame, so the macro is still open at the
        // quote / brace group: neither carries shell state.
        assert!(!ends_in_quote("%{?with_x:%(echo {)foo}\""));
        assert_eq!(brace_delta("%{?with_x:%(echo {)foo}{").0, 0);
        // Once the conditional really ends, shell state
        // counts again.
        assert!(ends_in_quote("%{?with_x:%(echo {)foo}%{P:0}}\""));
        assert_eq!(brace_delta("%{?with_x:%(echo {)foo}%{P:0}}{").0, 1);
        // One shared quote model: a balanced quote inside
        // a macro span is inert in the joiner and the
        // brace scan alike, and an unclosed quote inside
        // the macro is plain text, never a continuation.
        assert!(!ends_in_quote("%{expand:echo '}'}"));
        assert_eq!(brace_delta("%{expand:echo '}'} {").0, 1);
        assert!(!ends_in_quote("%{expand:echo '}"));
        assert_eq!(brace_delta("%{expand:echo '} {").0, 1);
        // The command scan reads the same span: the
        // command after the macro still applies.
        let spec = format!(
            "{PATCH_SPEC_HEAD}%prep\n%setup -q\necho %{{expand:echo '}}'}} ; %patch9 -p1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-undefined"),
            "quoted closer inside macro ends nothing early: {rules:?}"
        );
    }

    #[test]
    fn define_keyword_split_by_continuation_joins_its_body() {
        // The splice pops the trailing backslash, so a
        // definition keyword split by the continuation
        // (%define\\, a split keyword, %global\\) is the
        // definition the joined text spells: its body
        // lines join, a %changelog-shaped body line stops
        // nothing, and the application after the body
        // joins its own split number.
        for head in [
            "%define foo %{expand:",
            "%define\\\n foo %{expand:",
            "%def\\\nine foo %{expand:",
            "%global\\\n foo %{expand:",
            "%glo\\\nbal foo %{expand:",
        ] {
            let spec = format!(
                "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\n{head}\n%changelog\n}}\n%patch\\\n0 -p1\n"
            );
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{head:?} applies: {rules:?}"
            );
            let skipped = skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !skipped.iter().any(|line| line.contains("patches-applied")),
                "{head:?} judged, not skipped: {skipped:?}"
            );
        }
    }

    #[test]
    fn macro_body_changelog_and_section_lines_do_not_stop_the_patch_scan() {
        // %changelog / %prep spelled inside a macro body
        // are body text: the definition and application
        // after the body still judge.
        let spec = format!(
            "{PATCH_SPEC_HEAD}%define body %{{expand:\n%changelog\n%prep\n}}\nPatch0: fix.patch\n%prep\n%setup -q\n%patch9 -p1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-undefined")
                && has_rule(&rules, Severity::Error, "patch-not-applied"),
            "macro-body directives stop nothing: {rules:?}"
        );
        // A conditional patch expansion behind a balanced
        // quote in a nested macro is still conditional.
        assert!(conditional_patch_expansion(
            "%{?with_x:%{expand:'}'}%{P:0}}"
        ));
        // A quoted closer ends the conditional where the
        // document span model ends it: the patch expansion
        // after it is outside the conditional, never
        // unjudgeable as conditional.
        assert!(!conditional_patch_expansion("%{?with_x:'}%{P:0}'"));
        assert!(!conditional_patch_expansion("%{!?with_x:'}%{P:0}'"));
        // The negated conditional reads in either marker
        // order: `%{?!with_x:...}` is conditional too.
        assert!(conditional_patch_expansion("%{?!with_x:%{P:0}}"));
        assert!(!conditional_patch_expansion("%{?!with_x:'}%{P:0}'"));
        assert!(!conditional_patch_expansion("%{?with_x:\"}%{P:0}\""));
        // Nested conditionals read from one model pass:
        // rescanning the remaining span per opener is
        // quadratic in the nesting depth.
        let nested = format!("{}%{{P:0}}{}", "%{?a:".repeat(20_000), "}".repeat(20_000));
        let started = std::time::Instant::now();
        assert!(conditional_patch_expansion(&nested));
        #[cfg(not(debug_assertions))]
        assert!(
            started.elapsed() < std::time::Duration::from_millis(100),
            "nested conditional scan took {:?}",
            started.elapsed()
        );
        #[cfg(debug_assertions)]
        let _ = started;
    }

    #[test]
    fn balanced_define_plain_openers_do_not_swallow_following_lines() {
        // A plain opener matching an ancestor macro frame
        // extends that frame, and a plain opener with no
        // matching ancestor closes nothing: each define line
        // is balanced (rpm 4.20.1 expands them cleanly), so
        // the Patch0 definition and %patch9 after it are
        // judged, never read as macro body.
        for define in [
            "%define foo %{?with_x:%(echo {)foo}bar}",
            "%define foo %(echo %{?with_x:(}foo))",
            "%define foo %(echo {)",
            "%define foo %{?with_x:(}foo}",
            // A shell opener matching an ancestor macro
            // frame increments it like a plain opener, so
            // the cross-type macro nested inside the shell
            // expansion buries nothing.
            "%define foo %{expand:${x:-%(echo })}",
            "%define foo %(echo $(echo %{expand:)})",
            "%define foo %{?with_x:${y:-%(echo })}",
            // A balanced quote inside the macro carries no
            // brace state and opens no continuation; an
            // unclosed quote inside the macro is plain
            // text, so the macro still ends at its closer.
            "%define foo %{expand:echo '}'}",
            "%define foo %{expand:echo \"}\"}",
            "%define foo %{expand:awk '{print}'}",
            "%define foo %{expand:echo '}",
            "%define foo %{expand:don't }",
            // A comment tail inside the macro is macro
            // text, not a comment: the closer after it
            // still ends the body, as in every other scan.
            "%define foo %{expand:echo # }",
        ] {
            let spec = format!(
                "{PATCH_SPEC_HEAD}{define}\nPatch0: fix.patch\n%prep\n%setup -q\n%patch9 -p1\n"
            );
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-undefined")
                    && has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{define} swallows nothing: {rules:?}"
            );
        }
        // Shell frames inside a macro body still keep it
        // open: a subshell, arithmetic, and a nested
        // command substitution close with their own
        // closers, never with the macro's `}`.
        for body in [
            "(echo hi\n%patch0 -p1\n)",
            "echo $((1 + 2))\n%patch0 -p1",
            "echo ${x:-$(echo '}')}\n%patch0 -p1",
        ] {
            let spec = format!(
                "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%define apply() %{{expand:\n{body}\n}}\n%prep\n%setup -q\n"
            );
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Warning, "patch-macro-mentioned")
                    && !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "shell body {body:?} keeps macro body open: {rules:?}"
            );
        }
    }

    #[test]
    fn scanner_state_straddle_escape_comment_and_macro_heredoc() {
        // A quote pair straddling the macro closer is plain
        // macro text: rpm ends the span at the quoted closer,
        // so the definition and application after it judge.
        for define in [
            "%define foo %{expand:echo '} ; echo '",
            "%define foo %{expand:echo \"} ; echo \"",
            "%define foo %(echo ') ; echo '",
            "%define foo %{expand:{ echo '} ; echo '}",
        ] {
            let spec = format!(
                "{PATCH_SPEC_HEAD}{define}\nPatch0: fix.patch\n%prep\n%setup -q\n%patch9 -p1\n"
            );
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-undefined")
                    && has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{define} swallows nothing: {rules:?}"
            );
        }
        // An escaped or commented closer does not close a
        // shell function body: the application inside warns.
        for opener in ["apply() { echo \\}", "apply() { # }"] {
            let spec = format!(
                "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{opener}\n%patch0 -p1\n}}\n%setup -q\n"
            );
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Warning, "patch-macro-mentioned")
                    && !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{opener} keeps the function body open: {rules:?}"
            );
        }
        // An escaped closer inside a conditional does not end
        // it: the patch expansion stays conditional, skipped.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\npatch -p1 < %{{?with_x:\\}}%{{P:0}}}}\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("patches-applied")),
            "conditional escape reports skipped: {rules:?}"
        );
        // The nested straddle reads the same: neither
        // frame stays open past the line.
        let spec = format!(
            "{PATCH_SPEC_HEAD}%define foo %{{?with_x:%{{expand:echo '}} ; echo '}}\nPatch0: fix.patch\n%prep\n%setup -q\n%patch9 -p1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-undefined")
                && has_rule(&rules, Severity::Error, "patch-not-applied"),
            "nested straddle swallows nothing: {rules:?}"
        );
        // A comment inside a macro span closes no function
        // body either: the macro closer after it is macro
        // text ending the span, not the body.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\napply() {{ echo %{{expand:# }}\n%patch0 -p1\n}}\n%setup -q\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Warning, "patch-macro-mentioned")
                && !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "comment in macro keeps the function body open: {rules:?}"
        );
        // A heredoc operator inside a macro expansion that
        // expands to a comment opens no heredoc.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\necho %{{expand:# <<EOF}}\n%patch9 -p1\nEOF\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-undefined"),
            "macro-contained heredoc operator swallows nothing: {rules:?}"
        );
        // A real heredoc after a macro span still opens,
        // and one inside a conditional span does not.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\ncat %{{expand:x}} <<EOF\n%patch0 -p1\nEOF\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-not-applied"),
            "heredoc after macro still opens: {rules:?}"
        );
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\ncat %{{?with_x:<<EOF}}\n%patch9 -p1\nEOF\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-undefined"),
            "conditional heredoc operator swallows nothing: {rules:?}"
        );
    }

    #[test]
    fn scanner_constructs_shell_quote_plain_segment_delimiter_word_adjacency() {
        // A quote pair straddling the macro closer inside a
        // shell frame is plain macro text like any other
        // straddle: the shell construct never closes on the
        // line, so rpm ends the span at the quoted closer
        // and the following definition/application judge.
        for define in [
            "%define foo %{expand:$(echo '} ; echo '",
            "%define foo %(echo ${x:-') ; echo '",
            "%define foo %{expand:(echo '} ; echo '",
            "%define foo %{expand:$(echo \"} ; echo \"",
            // Balanced shell quote control: the shell
            // construct closes after the quote and the span
            // ends on the line; nothing is swallowed either.
            "%define foo %{expand:$(echo '}')}",
        ] {
            let spec = format!(
                "{PATCH_SPEC_HEAD}{define}\nPatch0: fix.patch\n%prep\n%setup -q\n%patch9 -p1\n"
            );
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-undefined")
                    && has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{define} swallows nothing: {rules:?}"
            );
        }
        // The segment between a straddling quote pair is
        // shell-quoted in the expanded reading: separators,
        // applications, other quotes, heredoc operators,
        // and braces inside it carry no state until the
        // plain closing quote.
        for prep in [
            "echo %{expand:echo '} ; %patch0 -p1 ; echo '",
            "echo %{expand:echo \"} ; %patch0 -p1 ; echo \"",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{prep} applies nothing: {rules:?}"
            );
        }
        for prep in [
            "echo %{expand:echo '} \" ; echo '",
            "echo %{expand:echo \"} ' ; echo \"",
            "echo %{expand:echo '} <<EOF ; echo '",
        ] {
            let spec = format!(
                "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\n{prep}\n%patch9 -p1\nEOF\n"
            );
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-undefined"),
                "{prep} swallows nothing: {rules:?}"
            );
        }
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\napply() {{ echo %{{expand:echo '}} ; }} ; echo '\n%patch0 -p1\n}}\n%setup -q\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Warning, "patch-macro-mentioned")
                && !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "plain segment brace closes no function body: {rules:?}"
        );
        // The heredoc delimiter word follows escape, quote,
        // and macro state: `\EOF`, `'EO'F`, `"EO"F`,
        // `E\OF`, and a literal expand all name EOF, so the
        // body is text and the line after the terminator
        // judges again.
        for opener in [
            r"cat <<\EOF",
            "cat <<'EO'F",
            "cat <<\"EO\"F",
            r"cat <<E\OF",
            "cat <<%{expand:EOF}",
            "cat <<%{expand:EO}F",
            r"cat <<-\EOF",
        ] {
            let spec = format!(
                "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{opener}\n%patch0 -p1\nEOF\n%patch9 -p1\n"
            );
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-not-applied")
                    && has_rule(&rules, Severity::Error, "patch-undefined"),
                "{opener} opens an EOF heredoc: {rules:?}"
            );
        }
        // A macro delimiter that cannot be read literally
        // is unjudgeable, never a certain non-heredoc.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\ncat <<%{{foo}}\n%patch9 -p1\nEOF\n"
        );
        assert!(
            skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                .iter()
                .any(|line| line.contains("patches-applied")),
            "macro heredoc delimiter reports skipped"
        );
        // A `$` delimiter segment is unjudgeable the
        // same way.
        let spec =
            format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\ncat <<$EOF\n%patch9 -p1\nEOF\n");
        assert!(
            skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                .iter()
                .any(|line| line.contains("patches-applied")),
            "$ heredoc delimiter reports skipped"
        );
        // A `#` attached to a macro expansion is token
        // text in every scan, as in the expanded reading:
        // the quote after it opens a continuation and the
        // heredoc operator after it still opens.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\necho %{{expand:x}}# '\n%patch0 -p1\n'\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-not-applied"),
            "macro-adjacent # opens no comment: {rules:?}"
        );
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\ncat %{{expand:x}}# <<EOF\n%patch0 -p1\nEOF\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-not-applied"),
            "heredoc after macro-adjacent # still opens: {rules:?}"
        );
        // Spaced control: a `#` at word start after the
        // expansion is a comment and its quote is inert.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\necho %{{expand:x}} # '\n%patch0 -p1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "spaced # after macro is a comment: {rules:?}"
        );
        // `=` is token text, so a `#` attached after it is
        // token text in every scan too.
        let spec =
            format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\necho x=# '\n%patch0 -p1\n'\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-not-applied"),
            "=-adjacent # opens no comment: {rules:?}"
        );
    }

    #[test]
    fn scanner_segment_composition_word_start() {
        // Only shell-metacharacter delimiters start a word
        // outside a span: `{`/`}` are token text, and a shell
        // expansion closer (`${x}`, `$(...)`, `<(...)`, an
        // extglob or array group) keeps token adjacency, so an
        // attached `#` is token text in the shell-command scan.
        for prep in [
            "echo }# ; %patch0 -p1",
            "echo {# ; %patch0 -p1",
            "echo ${x}# ; %patch0 -p1",
            "echo $(echo x)# ; %patch0 -p1",
            "echo <(echo x)# ; %patch0 -p1",
            "echo !(x)# ; %patch0 -p1",
            "a=(1 2)# ; %patch0 -p1",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{prep} applies Patch0: {rules:?}"
            );
        }
        // A spaced `#` after a brace is a comment to end of
        // line; the application on the next line judges.
        let spec =
            format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\necho }} # comment\n%patch0 -p1\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "spaced # after a brace comments to end of line: {rules:?}"
        );
        // A subshell closer is a metacharacter: the attached
        // `#` starts a comment and swallows the application.
        for prep in ["(echo x)# ; %patch0 -p1", "echo x;# %patch0 -p1"] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{prep} applies nothing: {rules:?}"
            );
        }
        // The same adjacency in the joiner scan: the quote
        // after the attached `#` opens a continuation and the
        // application line is quoted text.
        for opener in [
            "echo }# '",
            "echo {# '",
            "echo ${x}# '",
            "echo $(echo x)# '",
            "echo <(echo x)# '",
            "echo !(x)# '",
        ] {
            let spec =
                format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{opener}\n%patch0 -p1\n'\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{opener} quote continuation swallows the application: {rules:?}"
            );
        }
        for opener in ["(echo x)# '", "echo } # '"] {
            let spec =
                format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{opener}\n%patch0 -p1\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{opener} comment quote is inert: {rules:?}"
            );
        }
        // The same adjacency in the heredoc scan: the operator
        // after the attached `#` still opens its body.
        for opener in [
            "cat }# <<EOF",
            "cat {# <<EOF",
            "cat ${x}# <<EOF",
            "cat $(echo x)# <<EOF",
        ] {
            let spec = format!(
                "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{opener}\n%patch0 -p1\nEOF\n%patch9 -p1\n"
            );
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-not-applied")
                    && has_rule(&rules, Severity::Error, "patch-undefined"),
                "{opener} opens an EOF heredoc: {rules:?}"
            );
        }
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\ncat (echo x)# <<EOF\n%patch9 -p1\nEOF\n%patch0 -p1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-undefined")
                && !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "subshell-adjacent # comments out the heredoc operator: {rules:?}"
        );
        // The same adjacency in the brace scan: a `}#` token
        // closes no function body, and the quote after it
        // joins the application into the body line.
        for opener in [
            "apply() { echo }# '",
            "apply() { echo ${x}# '",
            "apply() { echo $(echo x)# '",
        ] {
            let spec = format!(
                "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{opener}\n'\n%patch0 -p1\n}}\n%setup -q\n"
            );
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Warning, "patch-macro-mentioned")
                    && !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{opener} keeps the function body open: {rules:?}"
            );
        }
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\napply() {{ (echo x)# '\n}}\n%patch0 -p1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && !has_rule(&rules, Severity::Warning, "patch-macro-mentioned"),
            "subshell-adjacent # comment quote closes nothing: {rules:?}"
        );
        // The same adjacency on a macro-definition tail: the
        // quote joins the definition line after it.
        for define in [
            "%define foo %{expand:x} echo }# '",
            "%define foo %{expand:x} echo ${x}# '",
            "%define foo %{expand:x} echo $(echo x)# '",
        ] {
            let spec = format!(
                "{PATCH_SPEC_HEAD}{define}\nPatch0: fix.patch\n'\n%prep\n%setup -q\n%patch9 -p1\n"
            );
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-undefined")
                    && !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{define} quote continuation joins the Patch0 line: {rules:?}"
            );
        }
        let spec = format!(
            "{PATCH_SPEC_HEAD}%define foo %{{expand:x}} (echo x)# '\nPatch0: fix.patch\n%prep\n%setup -q\n%patch9 -p1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-undefined")
                && has_rule(&rules, Severity::Error, "patch-not-applied"),
            "comment quote on a define tail joins nothing: {rules:?}"
        );
        // Word-text expansion contents carry no shell state:
        // a `#`, quote, or heredoc operator inside `${...}`
        // or an extglob group is pattern/operator text.
        for prep in [
            "echo ${x:-a # b} ; %patch0 -p1",
            "echo !(x|#y) ; %patch0 -p1",
            "cat ${x:-<<EOF} ; %patch0 -p1",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{prep} applies Patch0: {rules:?}"
            );
        }
    }

    #[test]
    fn scanner_segment_composition_heredoc_delimiter_word() {
        // The heredoc delimiter word is a segment composition:
        // a macro segment inside a quoted segment expands (or
        // is unjudgeable) like an unquoted one, because macro
        // expansion precedes shell quoting.
        for opener in [
            "cat <<'%{expand:EOF}'",
            "cat <<\"%{expand:EOF}\"",
            "cat <<'EO%{expand:F}'",
            "cat <<'%{expand:EO}F'",
            "cat <<'%{expand:%{expand:EOF}}'",
            r"cat <<\%{expand:EOF}",
            "cat <<%{expand:'EOF'}",
        ] {
            let spec = format!(
                "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{opener}\n%patch0 -p1\nEOF\n%patch9 -p1\n"
            );
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-not-applied")
                    && has_rule(&rules, Severity::Error, "patch-undefined"),
                "{opener} opens an EOF heredoc: {rules:?}"
            );
        }
        for opener in ["cat <<'%{foo}'", "cat <<'%foo'", "cat <<\"%(echo EOF)\""] {
            let spec =
                format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{opener}\n%patch9 -p1\nEOF\n");
            assert!(
                skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("patches-applied")),
                "{opener} delimiter reports skipped"
            );
        }
        // `%%` is a literal percent in the delimiter word,
        // quoted or not; a backslash inside double quotes is
        // literal before an ordinary character.
        for (opener, terminator) in [
            ("cat <<%%EOF", "%EOF"),
            ("cat <<'%%EOF'", "%EOF"),
            ("cat <<\"\\EOF\"", "\\EOF"),
        ] {
            let spec = format!(
                "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{opener}\n%patch0 -p1\n{terminator}\n%patch9 -p1\n"
            );
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-not-applied")
                    && has_rule(&rules, Severity::Error, "patch-undefined"),
                "{opener} opens a {terminator} heredoc: {rules:?}"
            );
        }
        // Braces are word characters in the delimiter word:
        // they neither break it nor name a shorter delimiter.
        for (opener, terminator) in [
            ("cat <<EOF}", "EOF}"),
            ("cat <<{EOF}", "{EOF}"),
            ("cat <<EOF{x}", "EOF{x}"),
        ] {
            let spec = format!(
                "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{opener}\n%patch9 -p1\nEOF\n%patch0 -p1\n{terminator}\n%patch9 -p1\n"
            );
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-not-applied")
                    && has_rule(&rules, Severity::Error, "patch-undefined"),
                "{opener} opens a {terminator} heredoc: {rules:?}"
            );
        }
        // A quoted empty word is the empty delimiter, ending
        // at the blank line; an empty segment beside a word
        // names that word.
        for opener in [
            "cat <<''",
            "cat <<\"\"",
            "cat <<-''",
            "cat <<'%{expand:}'",
            "cat <<%{expand:''}",
        ] {
            let spec = format!(
                "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{opener}\n%patch0 -p1\n\n%patch9 -p1\n"
            );
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-not-applied")
                    && has_rule(&rules, Severity::Error, "patch-undefined"),
                "{opener} opens an empty-delimiter heredoc: {rules:?}"
            );
        }
        for opener in ["cat <<''EOF", "cat <<%{expand:}EOF"] {
            let spec = format!(
                "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{opener}\n%patch0 -p1\nEOF\n%patch9 -p1\n"
            );
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-not-applied")
                    && has_rule(&rules, Severity::Error, "patch-undefined"),
                "{opener} opens an EOF heredoc: {rules:?}"
            );
        }
        // A quoted `$` segment names the literal delimiter;
        // an empty expansion alone names none and reports
        // skipped instead of judging the body as commands.
        for (opener, terminator) in [
            ("cat <<\"$EOF\"", "$EOF"),
            ("cat <<'$EOF'", "$EOF"),
            ("cat <<\"\\$EOF\"", "$EOF"),
        ] {
            let spec = format!(
                "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{opener}\n%patch0 -p1\n{terminator}\n%patch9 -p1\n"
            );
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-not-applied")
                    && has_rule(&rules, Severity::Error, "patch-undefined"),
                "{opener} opens a {terminator} heredoc: {rules:?}"
            );
        }
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\ncat <<%{{expand:}}\n%patch0 -p1\nEOF\n"
        );
        assert!(
            skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                .iter()
                .any(|line| line.contains("patches-applied")),
            "empty expand delimiter reports skipped"
        );
    }

    #[test]
    fn scanner_segment_composition_plain_segment_macro() {
        // A macro opener inside a plain-quote segment is live
        // macro text: the nested macro judges as a macro
        // command, while the segment around it stays inert.
        for prep in [
            "echo %{expand:echo '} %{expand:%patch0} ; echo '",
            "echo %{expand:echo '%{expand:%patch0} } ; echo '",
            "echo %(echo ') %{expand:%patch0} ; echo '",
            "echo %{expand:echo \"} %{expand:%patch0} ; echo \"",
            "echo %{expand:echo '} %{patch0} ; echo '",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && !has_rule(&rules, Severity::Warning, "patch-macro-mentioned"),
                "{prep} nested macro applies Patch0: {rules:?}"
            );
            assert!(
                !skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("patches-applied")),
                "{prep} is judged applied, not skipped"
            );
        }
        for prep in [
            "echo %{expand:echo '} %patch0 ; echo '",
            "echo %{expand:echo '} %{expand:echo hi} ; echo '",
            "echo %{expand:echo '} %(echo hi) ; echo '",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{prep} applies nothing: {rules:?}"
            );
        }
        // The nested macro in a definition or function body
        // warns as macro-mentioned, like any body application.
        let spec = format!(
            "{PATCH_SPEC_HEAD}%define foo %{{expand:echo '}} %{{expand:%patch0}} ; echo '\nPatch0: fix.patch\n%prep\n%setup -q\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Warning, "patch-macro-mentioned")
                && !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "nested macro in a define body is macro-mentioned: {rules:?}"
        );
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\napply() {{ echo %{{expand:echo '}} %{{expand:%patch0}} ; echo '\n}}\n%setup -q\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Warning, "patch-macro-mentioned")
                && !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "nested macro in a function body is macro-mentioned: {rules:?}"
        );
        // An escaped opener inside the segment still
        // expands in rpm.
        for prep in [
            "echo %{expand:echo \"} \\%{expand:%patch0} ; echo \"",
            "echo %{expand:echo '} \\%{expand:%patch0} ; echo '",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{prep} nested macro applies Patch0: {rules:?}"
            );
        }
        // A heredoc operator inside the nested macro is macro
        // text and opens no heredoc.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\necho %{{expand:echo '}} %{{expand:<<EOF}} ; echo '\n%patch9 -p1\nEOF\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-undefined"),
            "nested-macro heredoc operator swallows nothing: {rules:?}"
        );
    }

    #[test]
    fn scanner_frame_kind_quote_nested_percent_heredoc_dollar() {
        // Frame kind reaches the shell-command scan: word,
        // pattern, and array contents are token text even
        // after a separator, delimiter, or space inside the
        // frame, so an application spelled there applies
        // nothing.
        for prep in [
            "echo ${x:-a;%patch0}",
            "echo ${x:-a|%patch0}",
            "echo ${x:-(%patch0)}",
            "echo ${x:-a&&%patch0}",
            "echo !(a;%patch0)",
            "[[ x == !(a;%patch0) ]]",
            "a=( %patch0 )",
            "a=(1 %patch0 2)",
            "a=('a b' %patch0)",
            "echo ${x:-%patch0}",
            "echo !( %patch0 )",
            "a=(%patch0)",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{prep} applies nothing: {rules:?}"
            );
        }
        // A command-list frame starts a command position at
        // its start, not only after a separator inside it;
        // a command frame nested in a word frame still runs.
        for prep in [
            "echo $(%patch0)",
            "echo $( %patch0 )",
            "echo <(%patch0)",
            "echo $(patch -p1 < %{P:0})",
            "echo $(echo a ; %patch0)",
            "echo ${x:-$(%patch0)}",
            "( %patch0 )",
            "{ %patch0; }",
            "patch -p1 < <(%{P:0})",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{prep} applies Patch0: {rules:?}"
            );
        }
        for prep in [
            "echo \"$(%patch0)\"",
            "echo ${x:-\"$(%patch0)\"}",
            "a=($(%patch0))",
            "echo $'E\\'OF' ; %patch0 -p1",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{prep} applies Patch0: {rules:?}"
            );
        }
        // Quote state inside a word-text frame protects its
        // closer: the quoted `}` or `)` is word text and the
        // quote pair ends inside the frame.
        for prep in [
            "echo ${x:-'}'} ; %patch0 -p1",
            "echo ${x:-\"} \"} ; %patch0 -p1",
            "echo $(echo ${x:-'}'}) ; %patch0 -p1",
            "echo !(a')'b) ; %patch0 -p1",
            "echo ${x:-'a b'} ; %patch0 -p1",
            "echo ${x:-\"a b\"} ; %patch0 -p1",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{prep} applies Patch0: {rules:?}"
            );
        }
        // Nested-macro content feeds plain-segment state as
        // expanded text: a quote inside it ends the segment,
        // and a separator inside it splits commands.
        for prep in [
            "echo %(echo ') %{expand:echo '} ; %patch0 -p1 ; echo '",
            "echo %{expand:echo '} %{expand:echo ' { } ; %patch0 -p1 ; echo '",
            "echo %{expand:echo '} %{expand:; %patch0 -p1} ; echo '",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{prep} applies Patch0: {rules:?}"
            );
        }
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\necho %(echo ') %{{expand:echo '}} <<EOF\n%patch0 -p1\nEOF\n%patch9 -p1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-not-applied")
                && has_rule(&rules, Severity::Error, "patch-undefined"),
            "segment ended in nested macro, heredoc opens: {rules:?}"
        );
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\necho %(echo ') %{{expand:echo '}} ; %patch0 -p1\n%patch9 -p1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && has_rule(&rules, Severity::Error, "patch-undefined"),
            "segment ended in nested macro, no quote join: {rules:?}"
        );
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\napply() {{ echo %(echo ') %{{expand:echo '}} ; %patch0 -p1 ; echo '\n}}\n%setup -q\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Warning, "patch-macro-mentioned")
                && !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "nested-expanded application in function body mentioned: {rules:?}"
        );
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%define foo %(echo ') %{{expand:echo '}} ; %patch0 -p1 ; echo '\n%prep\n%setup -q\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Warning, "patch-macro-mentioned")
                && !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "nested-expanded application in define body mentioned: {rules:?}"
        );
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\necho %{{expand:echo '}} %{{expand:echo ' <<EOF}}\n%patch0 -p1\nEOF\n%patch9 -p1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-not-applied")
                && has_rule(&rules, Severity::Error, "patch-undefined"),
            "heredoc operator in expanded nested macro opens: {rules:?}"
        );
        // `%%` is one literal segment: only an unescaped
        // `%{`/`%(` opens a macro frame, in a plain segment
        // and at command position alike.
        for prep in [
            "echo %{expand:echo '} %%{expand:%patch0} ; echo '",
            "echo %{expand:echo '} %%%%{expand:%patch0} ; echo '",
            "%%{expand:%patch0}",
            "%%{patch0}",
            "echo %%{expand:%patch0}",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{prep} applies nothing: {rules:?}"
            );
        }
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\necho %{{expand:echo '}} %%%{{expand:%patch0}} ; echo '\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "literal percent plus live macro applies: {rules:?}"
        );
        // A `$'...'`/`$"..."` heredoc delimiter segment names
        // the word, escapes decoded, composed with the
        // segments around it.
        for (opener, terminator) in [
            ("cat <<$'EOF'", "EOF"),
            ("cat <<$\"EOF\"", "EOF"),
            ("cat <<$'EO'F", "EOF"),
            ("cat <<$'EOF'X", "EOFX"),
            ("cat <<''$'EOF'", "EOF"),
            (r"cat <<$'\x45OF'", "EOF"),
            ("cat <<$'%{expand:EOF}'", "EOF"),
            (r"cat <<$'E\'OF'", "E'OF"),
        ] {
            let spec = format!(
                "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{opener}\n%patch0 -p1\n{terminator}\n%patch9 -p1\n"
            );
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-not-applied")
                    && has_rule(&rules, Severity::Error, "patch-undefined"),
                "{opener} opens a {terminator} heredoc: {rules:?}"
            );
        }
    }

    #[test]
    fn scanner_bound_plausible_judged_exotic_unjudgeable() {
        // Bound contract: plausible spec shapes are judged
        // exactly; exotic shell/macro composition that could
        // carry an application is unjudgeable (skipped), never
        // a silently wrong applied/not-applied verdict.
        let assert_not_applied = |prep: &str| {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{prep} applies nothing: {rules:?}"
            );
            assert!(
                !skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("patches-applied")),
                "{prep} is judged, not skipped"
            );
        };
        let assert_applied = |prep: &str| {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && !has_rule(&rules, Severity::Warning, "patch-macro-mentioned"),
                "{prep} applies Patch0: {rules:?}"
            );
            assert!(
                !skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("patches-applied")),
                "{prep} is judged applied, not skipped"
            );
        };
        let assert_unjudgeable_spec = |spec: &str, label: &str| {
            let rules = shape_rules(spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && !has_rule(&rules, Severity::Error, "patch-undefined")
                    && !has_rule(&rules, Severity::Warning, "patch-macro-mentioned")
                    && !has_rule(&rules, Severity::Warning, "patch-commented-out"),
                "{label} is unjudgeable, not misjudged: {rules:?}"
            );
            assert!(
                skipped_lines(spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("patches-applied")),
                "{label} reports skipped"
            );
        };
        let assert_unjudgeable = |prep: &str| {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            assert_unjudgeable_spec(&spec, prep);
        };

        // An escaped shell opener is literal text, in double
        // quotes and out of them; the unescaped and
        // double-escaped forms still run their command.
        for prep in [
            "echo \"\\$(%patch0)\"",
            "echo \"a\\$(%patch0)b\" ; echo hi",
            "echo \"\\<(%patch0)\"",
            "echo \"\\>(%patch0)\"",
            "echo \\$(%patch0)",
            "echo \\${x:-%patch0}",
            "echo ${x:-\"\\$(%patch0)\"}",
        ] {
            assert_not_applied(prep);
        }
        for prep in [
            "echo \"$(%patch0)\"",
            "echo \"\\\\$(%patch0)\"",
            "echo \"\\\"$(%patch0)\\\"\"",
            "echo ${x:-\"$(%patch0)\"}",
        ] {
            assert_applied(prep);
        }

        // `%%` is a literal percent in a quoted or attached
        // patch-expansion token too: the named file is the
        // literal `%{P:0}`, a hand application the scan
        // cannot number, never Patch0 applied. A literal
        // percent plus a live expansion still applies.
        for prep in [
            "patch -p1 < \"%%{P:0}\"",
            "patch -p1 \"%%{P:0}\"",
            "git apply \"%%{P:0}\"",
            "patch -p1 < '%%{P:0}'",
            "patch -p1 x\"%%{P:0}\"y",
            "patch -p1 \"%%{PATCH0}\"",
            "patch -p1 \"%%%%{P:0}\"",
        ] {
            assert_unjudgeable(prep);
        }
        assert_applied("patch -p1 \"%%%{P:0}\"");

        // Arithmetic is expression text: a patch construct
        // inside `$((...))`/`((...))` is exotic and
        // unjudgeable, while arithmetic beside a real
        // application judges exactly.
        for prep in [
            "echo $(( %patch0 ))",
            "(( %patch0 ))",
            "x=$(( %patch0 ))",
            "echo $(( 1 ; %patch0 ))",
            "a=( $(( %patch0 )) )",
            "echo $(echo $(( %patch0 )))",
            "echo $(( $(%patch0) + 1 ))",
            "echo $(( %{P:0} ))",
        ] {
            assert_unjudgeable(prep);
        }
        for prep in [
            "echo $((1 + 2)) ; %patch0 -p1",
            "x=$((1 + 2)) ; %patch0 -p1",
            "for ((i=0;i<1;i++)); do %patch0 -p1; done",
            "((x = a << b))
%patch0 -p1",
            "echo \"$((1 << 2))\" ; %patch0 -p1",
        ] {
            assert_applied(prep);
        }
        let spec = format!(
            "{PATCH_SPEC_HEAD}%define foo echo $(( %patch0 ))\nPatch0: fix.patch\n%prep\n%setup -q\n"
        );
        assert_unjudgeable_spec(&spec, "arithmetic in a define body");
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\napply() {{ echo $(( %patch0 )); }}\n%setup -q\n"
        );
        assert_unjudgeable_spec(&spec, "arithmetic in a function body");

        // Quote simulation past its work budget (repeated
        // reactive quote pairs in a macro that does not
        // close on the line) is exotic composition: the
        // inert fallback reads a longer span, and the line
        // reports unjudgeable instead of judging it.
        let prep = format!("echo %{{expand:{}'}} <<EOF '", "'{'".repeat(100));
        assert_unjudgeable(&prep);

        // A shell frame or comment inside a macro nested in
        // a plain-quote segment is exotic composition:
        // unjudgeable, never judged by segment machinery.
        // The same constructs after the segment toggles off
        // are ordinary expanded text and judge exactly.
        for prep in [
            "echo %{expand:echo '} %{expand:${x:-a;%patch0}} ; echo '",
            "echo %{expand:echo '} %{expand:a=( %patch0 )} ; echo '",
            "echo %{expand:echo '} %{expand:!(a;%patch0)} ; echo '",
            "echo %{expand:echo '} %{expand:${x:-%patch0}} ; echo '",
            "echo %(echo ') %{expand:echo '} %{expand:# foo} ; %patch0 -p1 ; echo '",
        ] {
            assert_unjudgeable(prep);
        }
        let spec = format!(
            "{PATCH_SPEC_HEAD}%define foo %{{expand:echo '}} %{{expand:${{x:-a;%patch0}}}} ; echo '\nPatch0: fix.patch\n%prep\n%setup -q\n"
        );
        assert_unjudgeable_spec(&spec, "plain-nested shell frame in a define body");
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\napply() {{ echo %(echo ') %{{expand:echo '}} %{{expand:# foo}} ; %patch0 -p1 ; echo '\n}}\n%setup -q\n"
        );
        assert_unjudgeable_spec(&spec, "plain-nested comment in a function body");
        assert_not_applied("echo %(echo ') %{expand:echo '} ${x:-a;%patch0} ; echo '");
        assert_not_applied("echo %(echo ') %{expand:echo '} # foo ; %patch0 -p1");
    }

    #[test]
    fn patch_commented_out_or_macro_mentioned_warns_not_errors() {
        let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\n# %patch0 -p1\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Warning, "patch-commented-out")
                && !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "commented application warns: {rules:?}"
        );
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%define apply_fix %patch0 -p1\n%prep\n%setup -q\n%apply_fix\n"
        );
        let findings = shape_findings(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            findings.iter().any(|finding| {
                finding.severity == Severity::Warning
                    && finding.rule == "patch-macro-mentioned"
                    && finding.message
                        == "foo.spec: Patch0: fix.patch is applied only inside a macro definition"
            }) && !findings
                .iter()
                .any(|finding| finding.rule == "patch-not-applied"),
            "macro-mentioned application warns naming the macro definition: {findings:?}"
        );
        // Mentioned in both a macro definition and a shell
        // function: one warning naming both contexts.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%define apply_fix %patch0 -p1\n%prep\napply_fix() {{\n%patch0 -p1\n}}\n%setup -q\n"
        );
        let findings = shape_findings(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        let warnings: Vec<&Finding> = findings
            .iter()
            .filter(|finding| finding.rule == "patch-macro-mentioned")
            .collect();
        assert_eq!(warnings.len(), 1, "one warning voice: {findings:?}");
        assert_eq!(
            warnings[0].message,
            "foo.spec: Patch0: fix.patch is applied only inside a macro definition or shell function",
            "both contexts named: {findings:?}"
        );
        // The auto form inside a macro definition reads the same.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%define apply_fix %autopatch -p1\n%prep\n%setup -q\n"
        );
        let findings = shape_findings(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            findings.iter().any(|finding| {
                finding.rule == "patch-macro-mentioned"
                    && finding.message
                        == "foo.spec: Patch0: fix.patch is applied only inside a macro definition"
            }),
            "macro auto form warns naming the macro definition: {findings:?}"
        );
    }

    #[test]
    fn patchlist_patches_need_an_application() {
        let head = format!("{PATCH_SPEC_HEAD}%description\nFoo.\n");
        let spec = format!("{head}%patchlist\nfix.patch\nother.patch\n%prep\n%autosetup -p1\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch", "other.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "%patchlist with %autosetup applies: {rules:?}"
        );
        let spec = format!("{head}%patchlist\nfix.patch\nother.patch\n%prep\n%setup -q\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch", "other.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-not-applied"),
            "%patchlist without application errors: {rules:?}"
        );
        let spec = format!(
            "{head}%patchlist\nfix.patch\nother.patch\n%prep\n%setup -q\n%patch -P 0 -p1\n%patch -P 1 -p1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch", "other.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && !has_rule(&rules, Severity::Error, "patch-undefined"),
            "%patchlist entries take sequential numbers: {rules:?}"
        );
    }

    #[test]
    fn patch_macro_number_reports_skipped_not_error() {
        let spec =
            format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\n%patch%{{n}} -p1\n");
        let view = EffectivePackage::new(vec![
            ("foo.spec".to_string(), spec),
            ("foo-1.0.tar.gz".to_string(), String::new()),
            ("fix.patch".to_string(), String::new()),
        ]);
        let registry = ValidatorRegistry::new();
        let findings = registry.run(&view, None, ValidationCtx::default());
        assert!(
            !findings.iter().any(|f| f.rule == "patch-not-applied"),
            "a macro patch number cannot judge application: {findings:?}"
        );
        assert!(
            registry
                .skipped(&view, None, ValidationCtx::default())
                .iter()
                .any(|line| line.contains("patches-applied")),
            "the unjudged rule reports skipped"
        );
    }

    #[test]
    fn patches_positional_and_repeated_p_forms_apply() {
        // rpm >= 4.18 positional numbers: `%patch 1` applies
        // Patch1 (not Patch0), and several positionals apply each.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: a.patch\nPatch1: b.patch\nPatch2: c.patch\n%prep\n%setup -q\n%patch 1 -p1\n%patch 0 2 -p1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "a.patch", "b.patch", "c.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && !has_rule(&rules, Severity::Error, "patch-undefined"),
            "positional %patch numbers apply: {rules:?}"
        );
        // A positional number with no definition is undefined, and
        // does not also claim Patch0.
        let spec = format!("{PATCH_SPEC_HEAD}%prep\n%setup -q\n%patch 3 -p1\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-undefined"),
            "positional %patch 3 with no Patch3 errors: {rules:?}"
        );
        // Repeated -P accumulates instead of overwriting.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: a.patch\nPatch1: b.patch\n%prep\n%setup -q\n%patch -P0 -P 1 -p1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "a.patch", "b.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && !has_rule(&rules, Severity::Error, "patch-undefined"),
            "repeated -P accumulates: {rules:?}"
        );
        // %autopatch positional numbers apply exactly those, not
        // every patch.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: a.patch\nPatch1: b.patch\nPatch2: c.patch\n%prep\n%setup -q\n%autopatch 1 2 -p1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "a.patch", "b.patch", "c.patch"]);
        let count = rules
            .iter()
            .filter(|(sev, rule)| *sev == Severity::Error && *rule == "patch-not-applied")
            .count();
        assert_eq!(count, 1, "only Patch0 outside %autopatch 1 2: {rules:?}");
        // A macro positional number cannot be judged.
        let spec =
            format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\n%patch %{{n}} -p1\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "macro positional does not refuse: {rules:?}"
        );
        assert!(
            skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                .iter()
                .any(|line| line.contains("patches-applied")),
            "macro positional reports skipped"
        );
    }

    #[test]
    fn patch_unjudgeable_shapes_warn_or_skip_not_error() {
        // Each spec defines Patch0 and applies it only through a
        // shape the scan cannot fully judge: a warning or a
        // skipped line, never a patch-not-applied refusal.
        for (label, spec, warning, skipped) in [
            (
                "define continuation",
                format!(
                    "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%define apply() \\\n%patch0 -p1\n%prep\n%setup -q\n%apply\n"
                ),
                Some("patch-macro-mentioned"),
                false,
            ),
            (
                "define in script section",
                format!(
                    "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\n%define apply %patch0 -p1\n%apply\n"
                ),
                Some("patch-macro-mentioned"),
                false,
            ),
            (
                "define %{patches}",
                format!(
                    "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%define apply %{{patches}}\n%prep\n%setup -q\n%apply\n"
                ),
                None,
                true,
            ),
            (
                "define macro number",
                format!(
                    "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%define apply %patch%{{n}} -p1\n%prep\n%setup -q\n%apply\n"
                ),
                None,
                true,
            ),
            (
                "define autopatch",
                format!(
                    "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%define apply %autopatch -p1\n%prep\n%setup -q\n%apply\n"
                ),
                Some("patch-macro-mentioned"),
                false,
            ),
            (
                "commented autosetup",
                format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\n# %autosetup -p1\n"),
                Some("patch-commented-out"),
                false,
            ),
            (
                "commented autopatch",
                format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\n# %autopatch -p1\n"),
                Some("patch-commented-out"),
                false,
            ),
            (
                "commented macro number",
                format!(
                    "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\n# %patch%{{n}} -p1\n"
                ),
                Some("patch-commented-out"),
                false,
            ),
        ] {
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{label} does not refuse: {rules:?}"
            );
            // Exact mechanism: a warning shape warns and does
            // not skip; a skipped shape skips and does not warn.
            match warning {
                Some(rule) => assert!(
                    has_rule(&rules, Severity::Warning, rule),
                    "{label} warns {rule}: {rules:?}"
                ),
                None => assert!(
                    !has_rule(&rules, Severity::Warning, "patch-commented-out")
                        && !has_rule(&rules, Severity::Warning, "patch-macro-mentioned"),
                    "{label} does not warn: {rules:?}"
                ),
            }
            assert_eq!(
                skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("patches-applied")),
                skipped,
                "{label} skipped={skipped}"
            );
        }
        // An %include in a script section hides definitions and
        // applications alike: skipped, and an applied number the
        // include may define is not undefined.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\n%include patches.inc\n%patch3 -p1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && !has_rule(&rules, Severity::Error, "patch-undefined"),
            "script %include does not refuse: {rules:?}"
        );
        assert!(
            skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                .iter()
                .any(|line| line.contains("patches-applied")),
            "script %include reports skipped"
        );
        // A commented %autopatch range covers only its range.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: a.patch\nPatch1: b.patch\n%prep\n%setup -q\n# %autopatch -m 0 -M 0 -p1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "a.patch", "b.patch"]);
        assert!(
            has_rule(&rules, Severity::Warning, "patch-commented-out")
                && has_rule(&rules, Severity::Error, "patch-not-applied"),
            "commented range warns in range, errors outside: {rules:?}"
        );
        // A macro-numbered definition hides which number it
        // defines: an application may be it, so neither side
        // refuses and the rule reports skipped.
        let spec =
            format!("{PATCH_SPEC_HEAD}Patch%{{n}}: fix.patch\n%prep\n%setup -q\n%patch0 -p1\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && !has_rule(&rules, Severity::Error, "patch-undefined"),
            "macro-numbered definition does not refuse: {rules:?}"
        );
        assert!(
            skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                .iter()
                .any(|line| line.contains("patches-applied")),
            "macro-numbered definition reports skipped"
        );
    }

    #[test]
    fn patch_number_overflow_is_unjudgeable_not_a_panic() {
        // The highest u32 patch number plus a %patchlist entry:
        // the list numbering cannot continue, reported skipped.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch4294967295: a.patch\n%description\nFoo.\n%patchlist\nb.patch\n%prep\n%autosetup -p1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "a.patch", "b.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "patchlist after Patch4294967295 does not refuse: {rules:?}"
        );
        assert!(
            skipped_lines(&spec, &["foo-1.0.tar.gz", "a.patch", "b.patch"])
                .iter()
                .any(|line| line.contains("patches-applied")),
            "patchlist overflow reports skipped"
        );
        // A definition number beyond u32 is unjudgeable, not
        // silently invisible.
        let spec = format!("{PATCH_SPEC_HEAD}Patch99999999999: fix.patch\n%prep\n%setup -q\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "overflow definition does not refuse: {rules:?}"
        );
        assert!(
            skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                .iter()
                .any(|line| line.contains("patches-applied")),
            "overflow definition reports skipped"
        );
        // An application number beyond u32 likewise, in both the
        // attached and the -P spelling.
        for prep in ["%patch99999999999 -p1", "%patch -P99999999999 -p1"] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && !has_rule(&rules, Severity::Error, "patch-undefined"),
                "{prep} does not refuse: {rules:?}"
            );
            assert!(
                skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("patches-applied")),
                "{prep} reports skipped"
            );
        }
    }

    #[test]
    fn conditional_patchlist_entries_are_not_directives() {
        // Conditionals inside %patchlist are directives, not
        // entries: the entries under them take the sequential
        // numbers and no file named %if/%endif is demanded.
        let spec = format!(
            "{PATCH_SPEC_HEAD}%description\nFoo.\n%patchlist\n%if 0%{{?suse_version}}\nfix.patch\n%else\nother.patch\n%endif\n%prep\n%setup -q\n%patch0 -p1\n%patch1 -p1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch", "other.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && !has_rule(&rules, Severity::Error, "patch-undefined")
                && !has_rule(&rules, Severity::Error, "source-entry-unresolved"),
            "conditional %patchlist entries number sequentially: {rules:?}"
        );
        // A trigger scriptlet ends a list section: its body is
        // not list entries.
        let spec = format!(
            "{PATCH_SPEC_HEAD}%description\nFoo.\n%patchlist\nfix.patch\n%triggerin -- bar\necho triggered\n%prep\n%setup -q\n%patch0 -p1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && !has_rule(&rules, Severity::Error, "source-entry-unresolved"),
            "%triggerin ends %patchlist: {rules:?}"
        );
    }

    #[test]
    fn whitespace_before_the_colon_is_a_tag() {
        // `Name : foo` is the same tag to rpm: no missing-tag
        // refusal, the AUTO and rust-packaging rules see their
        // values, and Source/Patch entries resolve.
        let spec = "Name : foo\nVersion : AUTO\nSource0 : foo.tar.gz\nPatch0 : fix.patch\nBuildRequires : rust-packaging\n%prep\n%autosetup -p1\n";
        let rules = shape_rules(spec, &["foo.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "spec-name-missing")
                && !has_rule(&rules, Severity::Error, "spec-version-missing")
                && has_rule(&rules, Severity::Error, "spec-version-auto")
                && has_rule(&rules, Severity::Error, "buildrequires-rust-packaging")
                && !has_rule(&rules, Severity::Error, "source-file-unreferenced")
                && !has_rule(&rules, Severity::Error, "source-entry-unresolved")
                && !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "whitespace-before-colon tags read: {rules:?}"
        );
        let rules = shape_rules("Name : foo\nVersion : 1.0\n", &[]);
        assert!(
            !has_rule(&rules, Severity::Error, "spec-name-missing")
                && !has_rule(&rules, Severity::Error, "spec-version-missing"),
            "clean whitespace-before-colon shape: {rules:?}"
        );
    }

    #[test]
    fn patch_sibling_shapes_do_not_false_refuse() {
        // A separate strip count is not a patch number: bare
        // `%patch -p 1` is Patch0, `%autopatch -p 1` is all.
        for prep in ["%patch -p 1", "%autopatch -p 1"] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && !has_rule(&rules, Severity::Error, "patch-undefined"),
                "{prep} applies Patch0: {rules:?}"
            );
        }
        // A commented `%autosetup -N` applies nothing even
        // uncommented, so the refusal stands.
        let spec =
            format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\n# %autosetup -N -p1\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-not-applied"),
            "commented -N still refuses: {rules:?}"
        );
        // A macro body naming %{P:0} and a commented %{P:0} both
        // warn instead of refusing.
        for (label, spec, warning) in [
            (
                "define %{P:0}",
                format!(
                    "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%define apply patch %{{P:0}}\n%prep\n%setup -q\n%apply\n"
                ),
                "patch-macro-mentioned",
            ),
            (
                "commented %{P:0}",
                format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\n# patch %{{P:0}}\n"),
                "patch-commented-out",
            ),
        ] {
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Warning, warning)
                    && !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{label} warns {warning} not errors: {rules:?}"
            );
            assert!(
                !skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("patches-applied")),
                "{label} warns, not skips"
            );
        }
        // Macro and overflow %autopatch numbers report skipped.
        for prep in ["%autopatch %{{n}} -p1", "%autopatch 99999999999 -p1"] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{prep} does not refuse: {rules:?}"
            );
            assert!(
                skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("patches-applied")),
                "{prep} reports skipped"
            );
        }
    }

    #[test]
    fn patch_clustered_short_options_apply() {
        // A flag cluster ending in an argument-taking flag: the
        // rest of the cluster, or the next token, is that flag's
        // argument — never a positional patch number, and a `-P`
        // at the end of a cluster still names its patch.
        let spec =
            format!("{PATCH_SPEC_HEAD}Patch1: fix.patch\n%prep\n%setup -q\n%patch -EP1 -p1\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && !has_rule(&rules, Severity::Error, "patch-undefined"),
            "%patch -EP1 applies Patch1: {rules:?}"
        );
        for prep in ["%patch -Ep 1", "%patch -Eb 1", "%autopatch -qp 1"] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && !has_rule(&rules, Severity::Error, "patch-undefined"),
                "{prep} applies Patch0, its argument is not a number: {rules:?}"
            );
        }
        // A clustered range bound restricts %autopatch exactly
        // like the separate spelling.
        for prep in ["%autopatch -qm1 -p1", "%autopatch -vm1 -p1"] {
            let spec = format!(
                "{PATCH_SPEC_HEAD}Patch0: a.patch\nPatch1: b.patch\n%prep\n%setup -q\n{prep}\n"
            );
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "a.patch", "b.patch"]);
            let count = rules
                .iter()
                .filter(|(sev, rule)| *sev == Severity::Error && *rule == "patch-not-applied")
                .count();
            assert_eq!(count, 1, "only Patch0 below {prep}: {rules:?}");
        }
        // %autosetup clusters read the same way: -N inside a
        // cluster applies nothing, an argument swallowing the N
        // does not.
        let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%autosetup -qN -p1\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-not-applied"),
            "%autosetup -qN applies nothing: {rules:?}"
        );
        let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%autosetup -p1N\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "%autosetup -p1N strip argument is not -N: {rules:?}"
        );
    }

    #[test]
    fn patch_macro_suffixed_number_is_unjudgeable() {
        // Digits then a macro is still a macro patch number: the
        // definition is unjudgeable with hidden definitions, so
        // neither side refuses and the rule reports skipped.
        let spec =
            format!("{PATCH_SPEC_HEAD}Patch1%{{n}}: fix.patch\n%prep\n%setup -q\n%patch1 -p1\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-undefined")
                && !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "Patch1%{{n}}: definition does not refuse: {rules:?}"
        );
        assert!(
            skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                .iter()
                .any(|line| line.contains("patches-applied")),
            "Patch1%{{n}}: definition reports skipped"
        );
        // The application spelling likewise: %{P:1%{n}} names no
        // judgeable number.
        for prep in ["patch %{P:1%{n}}", "patch %{PATCH1%{n}}"] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{prep} does not refuse: {rules:?}"
            );
            assert!(
                skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("patches-applied")),
                "{prep} reports skipped"
            );
        }
    }

    #[test]
    fn patch_punctuation_boundaries_warn_or_apply() {
        // Shell punctuation around a bare application form is a
        // token boundary: a macro body or comment naming it warns
        // instead of refusing.
        for (label, spec) in [
            (
                "define autopatch semicolon",
                format!(
                    "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%define apply %autopatch; echo\n%prep\n%setup -q\n%apply\n"
                ),
            ),
            (
                "define autopatch parentheses",
                format!(
                    "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%define apply (%autopatch)\n%prep\n%setup -q\n%apply\n"
                ),
            ),
            (
                "define autopatch equals",
                format!(
                    "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%define apply=%autopatch\n%prep\n%setup -q\n%apply\n"
                ),
            ),
            (
                "define autopatch quoted",
                format!(
                    "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%define apply '%autopatch'\n%prep\n%setup -q\n%apply\n"
                ),
            ),
        ] {
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Warning, "patch-macro-mentioned")
                    && !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{label} warns: {rules:?}"
            );
        }
        for comment in ["# %autosetup;", "# %autopatch;", "# %patch;"] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\n{comment}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Warning, "patch-commented-out")
                    && !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{comment} warns: {rules:?}"
            );
        }
        // The same punctuation in a script section still applies.
        for prep in ["%autopatch;", "(%patch0 -p1)", "%patch0;"] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && !has_rule(&rules, Severity::Error, "patch-undefined"),
                "{prep} applies Patch0: {rules:?}"
            );
        }
        let spec = format!("{PATCH_SPEC_HEAD}Patch1: fix.patch\n%prep\n%setup -q\n%patch 1;\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && !has_rule(&rules, Severity::Error, "patch-undefined"),
            "%patch 1; applies Patch1: {rules:?}"
        );
    }

    #[test]
    fn patch_compound_shell_commands_apply_or_warn() {
        // Attached shell punctuation ends the command, not the
        // application: `%autopatch;echo` applies like
        // `%autopatch`, in a script, a macro body, and a comment
        // alike, and the command after the separator is not part
        // of the application's option tail.
        for prep in [
            "%autopatch;echo",
            "%autosetup;echo",
            "%autopatch; echo done",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && !has_rule(&rules, Severity::Error, "patch-undefined"),
                "{prep} applies Patch0: {rules:?}"
            );
        }
        // `%patch 1;echo` applies Patch1, never Patch0.
        let spec = format!("{PATCH_SPEC_HEAD}Patch1: fix.patch\n%prep\n%setup -q\n%patch 1;echo\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && !has_rule(&rules, Severity::Error, "patch-undefined"),
            "%patch 1;echo applies Patch1: {rules:?}"
        );
        // Compound script lines apply at every command position.
        for (label, prep) in [
            ("setup then patch", "%setup -q; %patch0 -p1"),
            ("setup then autopatch", "%setup -q; %autopatch -p1"),
            ("echo and patch", "echo done && %patch0 -p1"),
            ("patch or true", "%patch0 -p1 || true"),
            ("grouped patch", "{ %patch0 -p1; }"),
            ("conditional patch", "if true; then %patch0 -p1; fi"),
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && !has_rule(&rules, Severity::Error, "patch-undefined"),
                "{label} applies Patch0: {rules:?}"
            );
        }
        // Two applications on one compound line both apply.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: a.patch\nPatch1: b.patch\n%prep\n%setup -q\n%patch0 -p1; %patch1 -p1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "a.patch", "b.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && !has_rule(&rules, Severity::Error, "patch-undefined"),
            "compound %patch0 and %patch1 both apply: {rules:?}"
        );
        // Macro and comment compound forms warn instead of refusing.
        for (label, spec, warning) in [
            (
                "define autopatch attached",
                format!(
                    "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%define apply %autopatch;echo\n%prep\n%setup -q\n%apply\n"
                ),
                "patch-macro-mentioned",
            ),
            (
                "define compound patch",
                format!(
                    "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%define apply %setup -q; %patch0 -p1\n%prep\n%apply\n"
                ),
                "patch-macro-mentioned",
            ),
            (
                "commented autosetup attached",
                format!(
                    "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\n# %autosetup;echo\n"
                ),
                "patch-commented-out",
            ),
            (
                "commented compound patch",
                format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n# %setup -q; %patch0 -p1\n"),
                "patch-commented-out",
            ),
        ] {
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Warning, warning)
                    && !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{label} warns: {rules:?}"
            );
        }
        // A mention at no command position is not an application,
        // and a comment tail names nothing.
        for prep in ["echo %patch0", "%setup -q # %patch0"] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{prep} applies nothing: {rules:?}"
            );
        }
        // Attached separators after an option tail, pipes, and
        // subshells read the same way, and a redirection file
        // descriptor is not a positional number.
        for prep in [
            "%patch0 -p1;echo",
            "%patch0|cat",
            "(%patch0 -p1)",
            "%patch 2>log",
            "%autopatch 2>log",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && !has_rule(&rules, Severity::Error, "patch-undefined"),
                "{prep} applies Patch0: {rules:?}"
            );
        }
        for prep in ["%patch -P1;echo", "%patch -P 1;echo", "%autopatch -m1;echo"] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch1: fix.patch\n%prep\n%setup -q\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && !has_rule(&rules, Severity::Error, "patch-undefined"),
                "{prep} applies Patch1: {rules:?}"
            );
        }
        // `-N` in the next command does not disable this one, and
        // `-N` in this one still applies nothing.
        let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%autosetup;echo -N\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "%autosetup;echo -N applies Patch0: {rules:?}"
        );
        let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%autosetup -N;echo\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-not-applied"),
            "%autosetup -N;echo applies nothing: {rules:?}"
        );
        // Both commands of a macro body or comment warn.
        for (label, spec, warning) in [
            (
                "define two patches",
                format!(
                    "{PATCH_SPEC_HEAD}Patch0: a.patch\nPatch1: b.patch\n%define apply %patch0 -p1; %patch1 -p1\n%prep\n%apply\n"
                ),
                "patch-macro-mentioned",
            ),
            (
                "commented two patches",
                format!(
                    "{PATCH_SPEC_HEAD}Patch0: a.patch\nPatch1: b.patch\n%prep\n# %patch0 -p1; %patch1 -p1\n"
                ),
                "patch-commented-out",
            ),
        ] {
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "a.patch", "b.patch"]);
            assert!(
                has_rule(&rules, Severity::Warning, warning)
                    && !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{label} warns for both: {rules:?}"
            );
        }
        // The next command's words are not option-tail positionals:
        // `%autopatch -m 1; echo 0` still leaves Patch0 unapplied.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: a.patch\nPatch1: b.patch\n%prep\n%setup -q\n%autopatch -m 1 -p1; echo 0\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "a.patch", "b.patch"]);
        let count = rules
            .iter()
            .filter(|(sev, rule)| *sev == Severity::Error && *rule == "patch-not-applied")
            .count();
        assert_eq!(count, 1, "only Patch0 below the compound range: {rules:?}");
    }

    #[test]
    fn patch_quoted_and_redirected_forms_read_lexically() {
        // A separator or comment character inside quotes or
        // escaped is echo text, not a command boundary: the
        // application after it is an argument and applies
        // nothing.
        for prep in [
            "echo \"; %patch0\"",
            "echo '; %autopatch'",
            "echo \\; %patch0",
            "echo \"# %patch0\"",
            "echo ';' %patch0",
            "echo done >%patch0",
            "echo \"x\\\"; %patch0\"",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{prep} applies nothing: {rules:?}"
            );
        }
        // The same characters quoted or escaped before a real
        // separator do not hide the application after it, and a
        // quoted application at command position still applies.
        for prep in [
            "echo '#'; %patch0 -p1",
            "echo \";\"; %patch0 -p1",
            "echo \\;; %patch0 -p1",
            "echo 'x;y'; %autopatch -p1",
            "'%patch0' -p1",
            "\"%patch0\" -p1",
            "echo 'x\\'; %patch0 -p1",
            "echo \"a'b\"; %patch0 -p1",
            "echo hi >&2; %patch0 -p1",
            ">log %patch0 -p1",
            "2>log %autopatch -p1",
            "%patch0>>log",
            "%patch>2",
            "%patch <2",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && !has_rule(&rules, Severity::Error, "patch-undefined"),
                "{prep} applies Patch0: {rules:?}"
            );
        }
        // A redirection target is consumed by its operator: a
        // numeric, macro, or flag-shaped target is never a
        // positional number, a range bound, or the `-N` flag.
        for (label, spec, files) in [
            (
                "patch redirect numeric",
                format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%patch >2\n"),
                vec!["foo-1.0.tar.gz", "fix.patch"],
            ),
            (
                "patch positional redirect numeric",
                format!("{PATCH_SPEC_HEAD}Patch1: fix.patch\n%prep\n%patch 1 >2\n"),
                vec!["foo-1.0.tar.gz", "fix.patch"],
            ),
            (
                "autopatch redirect numeric",
                format!(
                    "{PATCH_SPEC_HEAD}Patch0: a.patch\nPatch1: b.patch\n%prep\n%autopatch >2\n"
                ),
                vec!["foo-1.0.tar.gz", "a.patch", "b.patch"],
            ),
            (
                "autopatch redirect macro",
                format!(
                    "{PATCH_SPEC_HEAD}Patch0: a.patch\nPatch1: b.patch\n%prep\n%autopatch >%{{log}}\n"
                ),
                vec!["foo-1.0.tar.gz", "a.patch", "b.patch"],
            ),
            (
                "autopatch redirect spaced macro",
                format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%autopatch > %{{log}}\n"),
                vec!["foo-1.0.tar.gz", "fix.patch"],
            ),
            (
                "autosetup redirect flag-shaped",
                format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%autosetup >-N\n"),
                vec!["foo-1.0.tar.gz", "fix.patch"],
            ),
            (
                "autosetup redirect spaced flag-shaped",
                format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%autosetup > -N\n"),
                vec!["foo-1.0.tar.gz", "fix.patch"],
            ),
            (
                "patch append and input redirects",
                format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%patch >>log <input\n"),
                vec!["foo-1.0.tar.gz", "fix.patch"],
            ),
            (
                "autopatch fd dup redirect",
                format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%autopatch 2>&1\n"),
                vec!["foo-1.0.tar.gz", "fix.patch"],
            ),
            (
                "patch fd dup redirect",
                format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%patch >&2\n"),
                vec!["foo-1.0.tar.gz", "fix.patch"],
            ),
        ] {
            let rules = shape_rules(&spec, &files);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && !has_rule(&rules, Severity::Error, "patch-undefined"),
                "{label} applies: {rules:?}"
            );
            assert!(
                !skipped_lines(&spec, &files)
                    .iter()
                    .any(|line| line.contains("patches-applied")),
                "{label} is judgeable"
            );
        }
        // A target after a range bound is not a positional
        // number, and a real `-N` before a redirection still
        // applies nothing.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: a.patch\nPatch1: b.patch\n%prep\n%setup -q\n%autopatch -m 1 >0\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "a.patch", "b.patch"]);
        let count = rules
            .iter()
            .filter(|(sev, rule)| *sev == Severity::Error && *rule == "patch-not-applied")
            .count();
        assert_eq!(
            count, 1,
            "only Patch0 below the redirected range: {rules:?}"
        );
        let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%autosetup -N >log\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-not-applied"),
            "%autosetup -N >log applies nothing: {rules:?}"
        );
    }

    #[test]
    fn patch_continuations_join_by_section() {
        // A generic script continuation joins the next line as
        // an argument to the previous command: no patch runs.
        for prep in [
            "echo applying \\\n%patch0 -p1",
            "%setup -q \\\n%patch0 -p1",
            "# echo \\\n%patch0 -p1",
            "echo applying \\\n%autopatch -p1",
            "echo \"applying\n%patch0 -p1\"",
            "echo 'applying\n%patch0 -p1'",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{prep:?} applies nothing: {rules:?}"
            );
        }
        // An escaped backslash is not a continuation, and a
        // commented application continued onto its flags still
        // warns as a deliberate disable.
        let spec =
            format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\necho applying \\\\\n%patch0 -p1\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "escaped backslash does not join: {rules:?}"
        );
        let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n# %patch0 \\\n-p1\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Warning, "patch-commented-out")
                && !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "continued commented application warns: {rules:?}"
        );
        // A macro body continuation joins the same way, so an
        // application continued onto an echo line is not a
        // macro mention; a definition continued onto its body
        // still warns.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%define apply() %{{expand:\necho \\\n%patch0 -p1\n}}\n%prep\n%setup -q\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-not-applied")
                && !has_rule(&rules, Severity::Warning, "patch-macro-mentioned"),
            "macro body echo continuation mentions nothing: {rules:?}"
        );
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%define apply \\\n%patch0 -p1\n%prep\n%setup -q\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Warning, "patch-macro-mentioned")
                && !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "continued definition warns: {rules:?}"
        );
        // A continuation whose head is only whitespace and
        // the splice backslash leaves no token behind: the
        // indented section on the next line still opens, so
        // the application under it is no script application.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n   \\\n  %description\nFoo \\\n%prep\n%patch0 -p1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "empty continuation keeps the section: {rules:?}"
        );
        // Preamble, prose, and list continuations never swallow
        // the next definition, section, or entry.
        for (label, spec, files) in [
            (
                "preamble tag continuation",
                format!(
                    "{PATCH_SPEC_HEAD}Patch0: a.patch \\\nPatch1: b.patch\n%prep\n%patch0 -p1\n%patch1 -p1\n"
                ),
                vec!["foo-1.0.tar.gz", "a.patch", "b.patch"],
            ),
            (
                "preamble comment continuation",
                format!("{PATCH_SPEC_HEAD}# %patch0 \\\nPatch0: fix.patch\n%prep\n%patch0 -p1\n"),
                vec!["foo-1.0.tar.gz", "fix.patch"],
            ),
            (
                "prose continuation",
                format!(
                    "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%description\nFoo \\\n%prep\n%patch0 -p1\n"
                ),
                vec!["foo-1.0.tar.gz", "fix.patch"],
            ),
            (
                "patchlist entry continuation",
                format!(
                    "{PATCH_SPEC_HEAD}%description\nFoo.\n%patchlist\na.patch \\\nb.patch\n%prep\n%autosetup -p1\n"
                ),
                vec!["foo-1.0.tar.gz", "a.patch", "b.patch"],
            ),
            (
                "preamble apostrophe continuation",
                format!(
                    "{PATCH_SPEC_HEAD}Summary: don't \\\nPatch0: fix.patch\n%prep\n%patch0 -p1\n"
                ),
                vec!["foo-1.0.tar.gz", "fix.patch"],
            ),
            (
                "script comment apostrophe",
                format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n# don't\n%patch0 -p1\n"),
                vec!["foo-1.0.tar.gz", "fix.patch"],
            ),
            (
                "section directive continuation",
                format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep \\\n%patch0 -p1\n"),
                vec!["foo-1.0.tar.gz", "fix.patch"],
            ),
        ] {
            let rules = shape_rules(&spec, &files);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && !has_rule(&rules, Severity::Error, "patch-undefined")
                    && !has_rule(&rules, Severity::Error, "source-entry-unresolved"),
                "{label} swallows nothing: {rules:?}"
            );
        }
    }

    #[test]
    fn macro_numbered_definitions_reference_their_files() {
        // A macro patch/source number cannot be judged, but the
        // definition still names its file: the registry must not
        // refuse the file as unreferenced.
        for definition in ["Patch%{n}: fix.patch", "Patch1%{n}: fix.patch"] {
            let spec = format!("{PATCH_SPEC_HEAD}{definition}\n%prep\n%setup -q\n%patch0 -p1\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-undefined")
                    && !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && !has_rule(&rules, Severity::Error, "source-file-unreferenced")
                    && !has_rule(&rules, Severity::Error, "source-entry-unresolved"),
                "{definition} references fix.patch at registry level: {rules:?}"
            );
            assert!(
                skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("patches-applied")),
                "{definition} reports skipped"
            );
        }
        for definition in ["Source%{n}: extra.tar.gz", "Source1%{n}: extra.tar.gz"] {
            let spec = format!("{PATCH_SPEC_HEAD}{definition}\n%prep\n%setup -q\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "extra.tar.gz"]);
            assert!(
                !has_rule(&rules, Severity::Error, "source-file-unreferenced")
                    && !has_rule(&rules, Severity::Error, "source-entry-unresolved"),
                "{definition} references extra.tar.gz at registry level: {rules:?}"
            );
        }
    }

    #[test]
    fn patchlist_directives_and_trans_scriptlets() {
        // Parser directives inside %patchlist are not entries:
        // %dnl discards its line, %undefine/%bcond_with name no
        // file.
        let spec = format!(
            "{PATCH_SPEC_HEAD}%description\nFoo.\n%patchlist\n%dnl fix.patch\n%undefine fix\n%bcond_with fix\nfix.patch\n%prep\n%setup -q\n%patch0 -p1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && !has_rule(&rules, Severity::Error, "patch-undefined")
                && !has_rule(&rules, Severity::Error, "source-entry-unresolved"),
            "directives in %patchlist are not entries: {rules:?}"
        );
        // A trans scriptlet ends a list section like a trigger
        // scriptlet: its body is not list entries.
        for section in [
            "%preuntrans",
            "%postuntrans",
            "%trigger",
            "%sepolicy",
            "%end",
        ] {
            let spec = format!(
                "{PATCH_SPEC_HEAD}%description\nFoo.\n%patchlist\nfix.patch\n{section}\necho done\n%prep\n%setup -q\n%patch0 -p1\n"
            );
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && !has_rule(&rules, Severity::Error, "source-entry-unresolved"),
                "{section} ends %patchlist: {rules:?}"
            );
        }
    }

    const FILES_SPEC_HEAD: &str =
        "Name: foo\nVersion: 1.0\nSource0: foo-1.0.tar.gz\n%description\nFoo.\n";

    #[test]
    fn forbidden_files_paths_error() {
        for entry in [
            "/usr/man/man1/foo.1.gz",
            "/usr/info/foo.info.gz",
            "/usr/bin/X11/foo",
            "/usr/man",
            "%dir /usr/man/man1",
            "%attr(0644,root,root) /usr/man/man1/foo.1.gz",
            "%config /usr/info/foo.info",
            "%doc /usr/man/man1/foo.1.gz",
            "%ghost /usr/bin/X11/foo",
            "%{_prefix}/man/man1/foo.1.gz",
            "%{?_prefix}/man/man1/foo.1.gz",
            "%{_bindir}/X11/foo",
            "usr/man/man1/foo.1.gz",
            "/usr//man/man1/foo.1.gz",
            "/usr/./man/man1/foo.1.gz",
            "/usr/share/../man/man1/foo.1.gz",
            "/../usr/man/man1/foo.1.gz",
            "/../../usr/info/foo.info.gz",
            "/a/../../usr/man/man1/foo.1.gz",
            "/usr/share/../../usr/man/man1/foo.1.gz",
            "%artifact /usr/man/man1/foo.1.gz",
            "\"/usr/man/man1/foo bar.1.gz\"",
            "%{buildroot}/usr/man/man1/foo.1.gz",
            "%{?with_x:/usr/man/man1/foo.1.gz}",
            "%{?with_x:%{_prefix}/man}/man1/foo.1.gz",
            "%{expand: /usr/man}/foo.1.gz",
            "%missingok /usr/info/foo.info.gz",
        ] {
            let spec = format!("{FILES_SPEC_HEAD}%files\n{entry}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
            assert!(
                has_rule(&rules, Severity::Error, "files-forbidden-path"),
                "{entry} errors: {rules:?}"
            );
        }
        // A spec-local macro definition expands to its value.
        for (define, errors) in [
            ("%define mydir /usr/man", true),
            ("%global mydir /usr/bin/X11", true),
            ("%define mydir %{_prefix}/man", true),
            ("%define mydir /usr/share/man", false),
        ] {
            let spec = format!("{define}\n{FILES_SPEC_HEAD}%files\n%{{mydir}}/man1/foo.1.gz\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
            assert_eq!(
                has_rule(&rules, Severity::Error, "files-forbidden-path"),
                errors,
                "{define}: {rules:?}"
            );
        }
        // Multiply-defined and aliased definitions fail closed
        // or judge by the value they carry.
        for (define, errors, skipped) in [
            (
                "%define mydir /usr/share/man\n%define mydir /usr/man",
                false,
                true,
            ),
            (
                "%define _mandir /usr/man\n%define mydir %{_mandir}",
                false,
                true,
            ),
            ("%define mydir %{?with_x:/usr/man}", true, false),
            (
                "%define _mandir /usr/man\n%define mydir %_mandir",
                false,
                true,
            ),
            ("%define mydir %{?with_x:/usr}/man", true, false),
            (
                "%define mydir %{?with_x:/usr/man:/usr/share/man}",
                true,
                false,
            ),
            (
                "%define _mandir /usr/man\n%define mydir %{?with_x:%_mandir}",
                false,
                true,
            ),
            ("%define mydir %{?with_x:%{_prefix}/man}", true, false),
        ] {
            let spec = format!("{define}\n{FILES_SPEC_HEAD}%files\n%{{mydir}}/man1/foo.1.gz\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
            assert_eq!(
                has_rule(&rules, Severity::Error, "files-forbidden-path"),
                errors,
                "{define}: {rules:?}"
            );
            let skipped_lines = skipped_lines(&spec, &["foo-1.0.tar.gz"]);
            assert_eq!(
                skipped_lines
                    .iter()
                    .any(|line| line.contains("forbidden-files-paths")),
                skipped,
                "{define}: {skipped_lines:?}"
            );
        }
        // A macro value carrying several entries judges each
        // entry it introduces, braced and bare, quoted or not.
        for (define, entry) in [
            ("%define paths /usr/share/foo /usr/man/bar", "%{paths}"),
            (
                "%define paths /usr/share/foo /usr/man/bar",
                "/usr/share/foo %paths",
            ),
            (
                "%define paths \"/usr/share/foo bar\" /usr/man/baz",
                "%{paths}",
            ),
            ("%define paths /usr/share/foo /usr/bin/X11/bar", "%{paths}"),
            // The conditional reference expands to the value.
            ("%define paths /usr/share/foo /usr/man/bar", "%{?paths}"),
            ("%define mydir /usr/man", "%{?mydir}/foo.1.gz"),
            (
                "%define inner /usr/man/bar\n%define paths %{?inner}",
                "%{paths}",
            ),
            ("%define mydir /usr/man", "%{?mydir}"),
        ] {
            let spec = format!("{define}\n{FILES_SPEC_HEAD}%files\n{entry}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
            assert!(
                has_rule(&rules, Severity::Error, "files-forbidden-path"),
                "{define} via {entry} errors: {rules:?}"
            );
        }
        // A quoted entry a macro introduces stays one entry.
        let spec = format!(
            "%define paths \"/usr/share/foo bar\" /usr/share/baz\n{FILES_SPEC_HEAD}%files\n%{{paths}}\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
        assert!(
            !has_rule(&rules, Severity::Error, "files-forbidden-path"),
            "quoted macro entries pass: {rules:?}"
        );
        let skipped = skipped_lines(&spec, &["foo-1.0.tar.gz"]);
        assert!(
            !skipped
                .iter()
                .any(|line| line.contains("forbidden-files-paths")),
            "quoted macro entries judged, not skipped: {skipped:?}"
        );
        // Every definition spelling rpm reads collects:
        // options, brace forms, assignment, continuation.
        for define in [
            "%define -e mydir /usr/man",
            "%define -eg mydir /usr/man",
            "%define-eg mydir /usr/man",
            "%define -g mydir /usr/man",
            "%global -e mydir /usr/man",
            "%{define:mydir /usr/man}",
            "%{global:mydir /usr/man}",
            "%define mydir=/usr/man",
            "%define mydir \\\n /usr/man",
        ] {
            let spec = format!("{define}\n{FILES_SPEC_HEAD}%files\n%{{mydir}}/foo.1.gz\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
            assert!(
                has_rule(&rules, Severity::Error, "files-forbidden-path"),
                "{define} errors: {rules:?}"
            );
        }
        let spec = format!(
            "%define paths /usr/share/foo \\\n /usr/man/bar\n{FILES_SPEC_HEAD}%files\n%{{paths}}\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
        assert!(
            has_rule(&rules, Severity::Error, "files-forbidden-path"),
            "continued definition value errors: {rules:?}"
        );
        // Definitions collect wherever they stand: inside a
        // conditional, beside another definition, after a
        // tag value, before a trailing comment.
        for define in [
            "%{!?mydir:%define mydir /usr/man}",
            "%{!?mydir:%global mydir /usr/man}",
            "%define with_x 1\n%{?with_x:%define mydir /usr/man}",
            "%{define:mydir /usr/man} # comment",
            "%{define:other /usr/share} %{define:mydir /usr/man}",
            "Summary: Foo %{define:mydir /usr/man}",
            "%define paths /usr/share/foo\\\\\n%define mydir /usr/man",
            "%define paths /usr/share/foo\\ \n%define mydir /usr/man",
            // rpm expands macros in comments, and an odd
            // percent run still carries the construct:
            // both define.
            "# %define mydir /usr/man",
            "#%define mydir /usr/man",
            "# %global mydir /usr/man",
            "# %{define:mydir /usr/man}",
            "%%%define mydir /usr/man",
            "# %%%define mydir /usr/man",
            "%%%%%define mydir /usr/man",
        ] {
            let spec = format!("{define}\n{FILES_SPEC_HEAD}%files\n%{{mydir}}/foo.1.gz\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
            assert!(
                has_rule(&rules, Severity::Error, "files-forbidden-path"),
                "{define} errors: {rules:?}"
            );
        }
        // A directive a macro introduces binds the entry
        // after it: an excluded forbidden path is not shipped.
        let spec = format!(
            "%define paths %exclude /usr/man/bar /usr/share/foo\n{FILES_SPEC_HEAD}%files\n%{{paths}}\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
        assert!(
            !has_rule(&rules, Severity::Error, "files-forbidden-path"),
            "macro-introduced %exclude passes: {rules:?}"
        );
        // A macro-introduced directive chain binds exactly as
        // the written chain: no directive form between
        // %exclude and its entry consumes the exclusion, and
        // the same chain without %exclude still errors. Every
        // directive form the written chain accepts is pinned,
        // argument forms (including arguments carrying spaces)
        // and bare forms alike.
        for directive in [
            "%attr(0644,root,root)",
            "%attr(0644, root, root)",
            "%attr",
            "%defattr(-,root,root,-)",
            "%defattr(-, root, root, -)",
            "%defattr",
            "%verify(not md5)",
            "%verify(not size md5 mtime)",
            "%verify",
            "%caps(cap_dac_override=ep)",
            "%caps",
            "%lang(en)",
            "%lang",
            "%config(noreplace)",
            "%config",
            "%dir",
            "%dir(x)",
            "%ghost",
            "%ghost(x)",
            "%artifact",
            "%artifact(x)",
            "%missingok",
            "%missingok(x)",
            "%doc",
            "%license",
            "%readme",
        ] {
            let spec = format!(
                "%define paths %exclude {directive} /usr/man/bar\n{FILES_SPEC_HEAD}%files\n%{{paths}}\n"
            );
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
            assert!(
                !has_rule(&rules, Severity::Error, "files-forbidden-path"),
                "macro-introduced %exclude {directive} passes: {rules:?}"
            );
            let skipped = skipped_lines(&spec, &["foo-1.0.tar.gz"]);
            assert!(
                !skipped
                    .iter()
                    .any(|line| line.contains("forbidden-files-paths")),
                "macro-introduced %exclude {directive} judged, not skipped: {skipped:?}"
            );
            // The written chain judges the same way.
            let spec = format!("{FILES_SPEC_HEAD}%files\n%exclude {directive} /usr/man/bar\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
            assert!(
                !has_rule(&rules, Severity::Error, "files-forbidden-path"),
                "written %exclude {directive} passes: {rules:?}"
            );
        }
        // The whole chain at once, and a %doc chain: the
        // exclusion binds the entry after the chain, and a
        // documentation entry after argument directives is
        // judged as documentation.
        for (define, errors) in [
            (
                "%define paths %exclude %attr(0644,root,root) %config(noreplace) \
                 %verify(not md5) %lang(en) %caps(cap_dac_override=ep) \
                 %defattr(-,root,root,-) %dir %ghost %artifact %missingok /usr/man/bar",
                false,
            ),
            ("%define paths %doc %attr(0644,root,root) README.md", false),
            // A documentation-relative entry a macro
            // introduces binds as the written %doc entry does.
            (
                "%define paths %doc %attr(0644,root,root) usr/man/foo.md",
                false,
            ),
            (
                "%define paths %license %verify(not md5) usr/info/LICENSE",
                false,
            ),
            (
                "%define paths %exclude %verify(not (md5)) /usr/man/bar",
                false,
            ),
            ("%define paths %license %verify(not md5) LICENSE", false),
            // Without %exclude the chain exempts nothing.
            ("%define paths %attr(0644,root,root) /usr/man/bar", true),
            ("%define paths %config(noreplace) /usr/man/bar", true),
            ("%define paths %verify(not md5) /usr/man/bar", true),
            ("%define paths %lang(en) /usr/man/bar", true),
            (
                "%define paths %caps(cap_dac_override=ep) /usr/man/bar",
                true,
            ),
            ("%define paths %defattr(-,root,root,-) /usr/man/bar", true),
            ("%define paths %dir /usr/man/bar", true),
            // The exclusion binds one entry, not the rest of
            // the introduced stream.
            (
                "%define paths %exclude %attr(0644,root,root) /usr/man/bar /usr/info/bar",
                true,
            ),
            // Glued chains bind as the written chain does.
            (
                "%define paths %exclude%attr(0644,root,root)/usr/man/bar",
                false,
            ),
            ("%define paths %exclude/usr/man/bar", false),
            ("%define paths %exclude %verify(not md5)/usr/man/bar", false),
            ("%define paths %attr(0644,root,root)/usr/man/bar", true),
            ("%define paths %dir/usr/man/bar", true),
            ("%define paths %verify(not md5)/usr/man/bar", true),
        ] {
            let spec = format!("{define}\n{FILES_SPEC_HEAD}%files\n%{{paths}}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
            assert_eq!(
                has_rule(&rules, Severity::Error, "files-forbidden-path"),
                errors,
                "{define}: {rules:?}"
            );
        }
        // A directive chain after an entry on the written
        // line binds the entry after it the same way.
        for (entry, errors) in [
            (
                "/usr/share/foo %exclude %attr(0644,root,root) /usr/man/bar",
                false,
            ),
            (
                "/usr/share/foo %exclude %verify(not md5) /usr/man/bar",
                false,
            ),
            ("/usr/share/foo %doc usr/man/bar.md", false),
            ("/usr/share/foo %verify(not md5) /usr/man/bar", true),
            ("/usr/share/foo %exclude /usr/man/bar /usr/info/bar", true),
        ] {
            let spec = format!("{FILES_SPEC_HEAD}%files\n{entry}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
            assert_eq!(
                has_rule(&rules, Severity::Error, "files-forbidden-path"),
                errors,
                "{entry}: {rules:?}"
            );
        }
        // A leading %exclude binds the one entry after it,
        // exactly as a mid-line or macro-introduced chain
        // does: the rest of the written line still judges,
        // in every chain spelling — spaced, argument-carrying,
        // and glued.
        for (entry, errors) in [
            ("%exclude /usr/man/bar /usr/info/bar", true),
            (
                "%exclude %attr(0644,root,root) /usr/man/bar /usr/info/bar",
                true,
            ),
            ("%exclude %verify(not md5) /usr/man/bar /usr/info/bar", true),
            (
                "%attr(0644,root,root) %exclude /usr/man/bar /usr/info/bar",
                true,
            ),
            (
                "%exclude%attr(0644,root,root)/usr/man/bar /usr/info/bar",
                true,
            ),
            ("%exclude/usr/man/bar /usr/info/bar", true),
            ("%exclude %doc usr/man/bar.md /usr/info/bar", true),
            ("%exclude /usr/man/bar /usr/share/foo", false),
            (
                "%exclude%attr(0644,root,root)/usr/man/bar /usr/share/foo",
                false,
            ),
        ] {
            let spec = format!("{FILES_SPEC_HEAD}%files\n{entry}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
            assert_eq!(
                has_rule(&rules, Severity::Error, "files-forbidden-path"),
                errors,
                "{entry}: {rules:?}"
            );
        }
        // The entry a leading %exclude binds may itself be a
        // macro; the written entry after it still judges.
        let spec = format!(
            "%define paths /usr/man/bar\n{FILES_SPEC_HEAD}%files\n%exclude %{{paths}} /usr/info/bar\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
        assert!(
            has_rule(&rules, Severity::Error, "files-forbidden-path"),
            "leading %exclude binds one entry, not the line: {rules:?}"
        );
        // A subpackage %files section judges the same way.
        let spec = format!(
            "{FILES_SPEC_HEAD}%package bar\nSummary: bar\n%files bar\n/usr/info/bar.info\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
        assert!(
            has_rule(&rules, Severity::Error, "files-forbidden-path"),
            "subpackage entry errors: {rules:?}"
        );
    }

    #[test]
    fn allowed_files_paths_pass() {
        for entry in [
            "%{_mandir}/man1/foo.1.gz",
            "%{?_mandir}/man1/foo.1.gz",
            "%{_infodir}/foo.info.gz",
            "%{_bindir}/foo",
            "/usr/share/man/man1/foo.1.gz",
            "/usr/share/info/foo.info.gz",
            "/usr/lib/foo/man/bar",
            "%license LICENSE",
            "%doc %attr(0644,root,root) usr/man/foo.md",
            "%license %verify(not md5) LICENSE",
            "%doc README.md docs/man/foo.md",
            "%exclude /usr/man/man1/foo.1.gz",
            "%{_datadir}/%{name}/man/foo",
            "%dir %{_datadir}/foo",
            "%config(noreplace) %{_sysconfdir}/foo.conf",
            "/opt/foo/usr/man/man1/foo.1.gz",
            "%{_datadir}/usr/man/foo",
            "%{?with_x:%{_datadir}}/man/foo.1.gz",
            "%{?with_x:/usr/share/man}/foo.1.gz",
            "%doc usr/man/foo.md",
            "../usr/man/man1/foo.1.gz",
        ] {
            let spec = format!("{FILES_SPEC_HEAD}%files\n{entry}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
            assert!(
                !has_rule(&rules, Severity::Error, "files-forbidden-path"),
                "{entry} passes: {rules:?}"
            );
            let skipped = skipped_lines(&spec, &["foo-1.0.tar.gz"]);
            assert!(
                !skipped
                    .iter()
                    .any(|line| line.contains("forbidden-files-paths")),
                "{entry} judged, not skipped: {skipped:?}"
            );
        }
        // An even percent run is literal text: the
        // definition spelling after it defines nothing,
        // in a comment or not, and the distro value
        // judges clean.
        for define in [
            "%%define _mandir /usr/man",
            "# %%define _mandir /usr/man",
            "%%%%define _mandir /usr/man",
            "%%{define:_mandir /usr/man}",
        ] {
            let spec = format!("{define}\n{FILES_SPEC_HEAD}%files\n%{{_mandir}}/foo.1.gz\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
            assert!(
                !has_rule(&rules, Severity::Error, "files-forbidden-path"),
                "{define} passes: {rules:?}"
            );
            let skipped = skipped_lines(&spec, &["foo-1.0.tar.gz"]);
            assert!(
                !skipped
                    .iter()
                    .any(|line| line.contains("forbidden-files-paths")),
                "{define} judged, not skipped: {skipped:?}"
            );
        }
        // A literal definition after a closed %expand
        // stands outside it: the expansion result is not
        // rescanned, so nothing defines and the distro
        // value judges clean. A quoted closer inside the
        // expand ends nothing early, and a nested expand
        // closes with its own brace.
        for define in [
            "%{expand:foo} %%define _mandir /usr/man",
            "%{expand:%{foo}} %%define _mandir /usr/man",
            "%{expand:echo '}'} %%define _mandir /usr/man",
            "%{?with_x:%{expand:foo}} %%define _mandir /usr/man",
            "Summary: %{expand:foo} %%define _mandir /usr/man",
            "# %{expand:foo} %%define _mandir /usr/man",
            "%{expand:{a,b}} %%define _mandir /usr/man",
        ] {
            let spec = format!("{define}\n{FILES_SPEC_HEAD}%files\n%{{_mandir}}/foo.1.gz\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
            assert!(
                !has_rule(&rules, Severity::Error, "files-forbidden-path"),
                "{define} passes: {rules:?}"
            );
            let skipped = skipped_lines(&spec, &["foo-1.0.tar.gz"]);
            assert!(
                !skipped
                    .iter()
                    .any(|line| line.contains("forbidden-files-paths")),
                "{define} judged, not skipped: {skipped:?}"
            );
        }
        // Forbidden spellings outside %files are not file entries.
        let spec = format!(
            "{FILES_SPEC_HEAD}%install\ninstall -d %{{buildroot}}/usr/man/man1\n%files\n%{{_bindir}}/foo\n%changelog\n- moved out of /usr/man/man1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
        assert!(
            !has_rule(&rules, Severity::Error, "files-forbidden-path"),
            "outside %files passes: {rules:?}"
        );
    }

    #[test]
    fn unjudgeable_files_shapes_report_skipped() {
        for (label, spec) in [
            ("listfile", format!("{FILES_SPEC_HEAD}%files -f foo.list\n")),
            (
                "macro directive",
                format!("{FILES_SPEC_HEAD}%files\n%foo_files\n"),
            ),
            (
                "macro-led entry",
                format!("{FILES_SPEC_HEAD}%files\n%{{foo_dir}}/man/man1/foo.1.gz\n"),
            ),
            (
                "glued usr segment",
                format!("{FILES_SPEC_HEAD}%files\n%{{_prefix}}%{{?with_x:/man}}/foo.1.gz\n"),
            ),
            (
                "double conditional glued",
                format!("{FILES_SPEC_HEAD}%files\n%{{?with_x:/usr}}%{{?with_y:/man}}/foo.1.gz\n"),
            ),
            (
                "defined called with args",
                format!("%define mydir /usr/man\n{FILES_SPEC_HEAD}%files\n%{{mydir x}}/foo.1.gz\n"),
            ),
            (
                "parametric call",
                format!(
                    "%define mydir(x) /usr/man\n{FILES_SPEC_HEAD}%files\n%{{mydir x}}/foo.1.gz\n"
                ),
            ),
            (
                "x11 glob",
                format!("{FILES_SPEC_HEAD}%files\n/usr/bin/X*/foo\n"),
            ),
            (
                "x11 macro",
                format!("{FILES_SPEC_HEAD}%files\n/usr/bin/%{{x11dir}}/foo\n"),
            ),
            (
                "flexible above literal",
                format!("{FILES_SPEC_HEAD}%files\n%{{foo}}/usr/man/man1/foo.1.gz\n"),
            ),
            (
                "redefined dir macro, double space",
                format!(
                    "%define  _mandir /usr/man\n{FILES_SPEC_HEAD}%files\n%{{_mandir}}/man1/foo.1.gz\n"
                ),
            ),
            (
                "redefined dir macro",
                format!(
                    "%define _mandir /usr/man\n{FILES_SPEC_HEAD}%files\n%{{_mandir}}/man1/foo.1.gz\n"
                ),
            ),
            (
                "include in the preamble",
                format!("%include macros.inc\n{FILES_SPEC_HEAD}%files\n%{{_bindir}}/foo\n"),
            ),
            (
                "load in the preamble",
                format!("%load macros.inc\n{FILES_SPEC_HEAD}%files\n%{{_bindir}}/foo\n"),
            ),
            (
                "shell expansion in a defined value",
                format!(
                    "%define mydir %(echo /usr/man)\n{FILES_SPEC_HEAD}%files\n%{{mydir}}/foo.1.gz\n"
                ),
            ),
            (
                "shell expansion in an entry",
                format!("{FILES_SPEC_HEAD}%files\n%(echo /usr/man)/foo.1.gz\n"),
            ),
            (
                "redefined dir macro, option spelling",
                format!(
                    "%define -e _mandir /usr/man\n{FILES_SPEC_HEAD}%files\n%{{_mandir}}/foo.1.gz\n"
                ),
            ),
            (
                "undefined dir macro",
                format!("%undefine _mandir\n{FILES_SPEC_HEAD}%files\n%{{_mandir}}/foo.1.gz\n"),
            ),
            (
                "redefined dir macro, conditional reference",
                format!(
                    "%define _mandir /usr/man\n{FILES_SPEC_HEAD}%files\n%{{?_mandir}}/foo.1.gz\n"
                ),
            ),
            (
                "macro-introduced unknown call with arguments",
                format!(
                    "%define paths %foo_files(x) /usr/share/foo\n{FILES_SPEC_HEAD}%files\n%{{paths}}\n"
                ),
            ),
            (
                "macro-introduced unknown suffixed macro",
                format!(
                    "%define paths %foo_files.txt /usr/share/foo\n{FILES_SPEC_HEAD}%files\n%{{paths}}\n"
                ),
            ),
            (
                "macro-introduced unknown directive",
                format!(
                    "%define paths %foo_files /usr/share/foo\n{FILES_SPEC_HEAD}%files\n%{{paths}}\n"
                ),
            ),
            (
                "macro-introduced unclosed directive argument",
                format!(
                    "%define paths %exclude %verify(not md5 /usr/man/bar\n{FILES_SPEC_HEAD}%files\n%{{paths}}\n"
                ),
            ),
            (
                "macro-introduced unknown directive after %exclude",
                format!(
                    "%define paths %exclude %foo_files /usr/share/foo\n{FILES_SPEC_HEAD}%files\n%{{paths}}\n"
                ),
            ),
            (
                "parent traversal after a macro segment",
                format!("{FILES_SPEC_HEAD}%files\n%{{foo_dir}}/../usr/man/man1/foo.1.gz\n"),
            ),
            (
                "redefined dir macro in a comment",
                format!(
                    "# %define _mandir /usr/man\n{FILES_SPEC_HEAD}%files\n%{{_mandir}}/foo.1.gz\n"
                ),
            ),
            (
                "redefined dir macro after an escaped percent",
                format!(
                    "%%%define _mandir /usr/man\n{FILES_SPEC_HEAD}%files\n%{{_mandir}}/foo.1.gz\n"
                ),
            ),
            (
                "undefined macro in a comment",
                format!(
                    "%define mydir /usr/man\n# %undefine mydir\n{FILES_SPEC_HEAD}%files\n%{{mydir}}/foo.1.gz\n"
                ),
            ),
            (
                "literal definition inside an expand",
                format!(
                    "%{{expand:%%define _mandir /usr/man}}\n{FILES_SPEC_HEAD}%files\n%{{_mandir}}/foo.1.gz\n"
                ),
            ),
            (
                "literal definition inside a second expand",
                format!(
                    "%{{expand:foo}} %{{expand:%%define _mandir /usr/man}}\n{FILES_SPEC_HEAD}%files\n%{{_mandir}}/foo.1.gz\n"
                ),
            ),
            (
                "literal definition inside an unclosed expand",
                format!(
                    "%{{expand: %%define _mandir /usr/man\n{FILES_SPEC_HEAD}%files\n%{{_mandir}}/foo.1.gz\n"
                ),
            ),
            (
                "literal definition inside a nested expand",
                format!(
                    "%{{?with_x:%{{expand:%%define _mandir /usr/man}}}}\n{FILES_SPEC_HEAD}%files\n%{{_mandir}}/foo.1.gz\n"
                ),
            ),
        ] {
            let skipped = skipped_lines(&spec, &["foo-1.0.tar.gz"]);
            assert!(
                skipped
                    .iter()
                    .any(|line| line.starts_with("skipped: forbidden-files-paths:")),
                "{label} reports skipped: {skipped:?}"
            );
        }
        // An expansion multiplying past the output budget is
        // unjudgeable, braced and bare alike, even when every
        // entry it would introduce is clean.
        for braced in [true, false] {
            let reference = |name: &str| {
                if braced {
                    format!("%{{{name}}}")
                } else {
                    format!("%{name}")
                }
            };
            let mut defines = String::from("%define leaf /usr/share/foo\n");
            let mut previous = "leaf".to_string();
            for level in 1..=4 {
                let name = format!("level{level}");
                defines.push_str(&format!(
                    "%define {name} {}\n",
                    vec![reference(&previous); 16].join(" ")
                ));
                previous = name;
            }
            let spec = format!(
                "{defines}{FILES_SPEC_HEAD}%files\n{}\n",
                reference(&previous)
            );
            let skipped = skipped_lines(&spec, &["foo-1.0.tar.gz"]);
            assert!(
                skipped
                    .iter()
                    .any(|line| line.starts_with("skipped: forbidden-files-paths:")),
                "over-budget expansion (braced={braced}) reports skipped: {skipped:?}"
            );
        }
    }

    #[test]
    fn repeated_embedded_definitions_scan_is_work_bounded() {
        // Repeated parametric definitions with a distant
        // closing paren, and repeated unclosed brace
        // definitions, each rescanning the remaining
        // suffix per opener is quadratic: the scan work is
        // budgeted and past the budget the files scan is
        // unjudgeable instead of reading the unscanned
        // definitions as absent.
        for spelling in ["%define foo( ", "%{define:foo( "] {
            let spec = format!(
                "# {})\n{FILES_SPEC_HEAD}%files\n%{{_bindir}}/foo\n",
                spelling.repeat(32_000)
            );
            let started = std::time::Instant::now();
            let scan = scan_forbidden_files(&spec);
            assert!(!scan.unjudgeable.is_empty(), "{spelling}");
            #[cfg(not(debug_assertions))]
            assert!(
                started.elapsed() < std::time::Duration::from_millis(100),
                "embedded definition scan {spelling} took {:?}",
                started.elapsed()
            );
            #[cfg(debug_assertions)]
            let _ = started;
        }
        // Plausible embedded definitions stay judged,
        // and cheap failed spellings charge only the
        // head they read, never the whole suffix.
        let spec = format!(
            "%define a /usr/share/a %define b /usr/share/b\n{FILES_SPEC_HEAD}%files\n%{{_bindir}}/foo\n"
        );
        assert!(scan_forbidden_files(&spec).unjudgeable.is_empty());
        let spec = format!(
            "# {}\n{FILES_SPEC_HEAD}%files\n%{{_bindir}}/foo\n",
            "%define 1 ".repeat(2_000)
        );
        assert!(scan_forbidden_files(&spec).unjudgeable.is_empty());
        // A `%global` spelling carrying options retries
        // through the `%define` reading in place, without
        // copying the remaining suffix per spelling: a
        // retry that succeeds at an early unmatched brace
        // and a cheap failed retry both stay judged and
        // linear, plain and parametric alike.
        for spelling in ["%global -e foo } ", "%global -e foo(x) } "] {
            let spec = format!(
                "# {}\n{FILES_SPEC_HEAD}%files\n%{{_bindir}}/foo\n",
                spelling.repeat(64_000)
            );
            let started = std::time::Instant::now();
            assert!(
                scan_forbidden_files(&spec).unjudgeable.is_empty(),
                "{spelling}"
            );
            #[cfg(not(debug_assertions))]
            assert!(
                started.elapsed() < std::time::Duration::from_millis(100),
                "global retry scan {spelling} took {:?}",
                started.elapsed()
            );
            #[cfg(debug_assertions)]
            let _ = started;
        }
        for spelling in ["%global 1 ", "%global -e 1 "] {
            let spec = format!(
                "# {}\n{FILES_SPEC_HEAD}%files\n%{{_bindir}}/foo\n",
                spelling.repeat(2_000)
            );
            assert!(
                scan_forbidden_files(&spec).unjudgeable.is_empty(),
                "{spelling}"
            );
        }
        // A retry whose parametric list never closes still
        // scans the suffix for its closer, so that work
        // charges the budget and the scan is unjudgeable
        // instead of running quadratically, glued option
        // spelling included.
        for spelling in ["%global -e foo( ", "%global-e foo( "] {
            let spec = format!(
                "# {}\n{FILES_SPEC_HEAD}%files\n%{{_bindir}}/foo\n",
                spelling.repeat(32_000)
            );
            let started = std::time::Instant::now();
            assert!(
                !scan_forbidden_files(&spec).unjudgeable.is_empty(),
                "{spelling}"
            );
            #[cfg(not(debug_assertions))]
            assert!(
                started.elapsed() < std::time::Duration::from_millis(100),
                "global parametric retry scan {spelling} took {:?}",
                started.elapsed()
            );
            #[cfg(debug_assertions)]
            let _ = started;
        }
    }

    #[test]
    fn forbidden_files_expansion_chain_order() {
        // A chain introducing later definitions expands in
        // one pass, however long: the entry judges by the
        // value at the end of the chain.
        let mut defines = String::new();
        for level in 0..12 {
            defines.push_str(&format!("%define chain{level} %{{chain{}}}\n", level + 1));
        }
        defines.push_str("%define chain12 /usr/man\n");
        let spec = format!("{defines}{FILES_SPEC_HEAD}%files\n%{{chain0}}/foo.1.gz\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
        assert!(
            has_rule(&rules, Severity::Error, "files-forbidden-path"),
            "forward chain errors: {rules:?}"
        );
        // A chain introducing earlier definitions expands
        // one level per pass and past the pass bound is
        // unjudgeable, never a silent pass.
        let mut defines = String::from("%define chain0 /usr/man\n");
        for level in 1..=12 {
            defines.push_str(&format!("%define chain{level} %{{chain{}}}\n", level - 1));
        }
        let spec = format!("{defines}{FILES_SPEC_HEAD}%files\n%{{chain12}}/foo.1.gz\n");
        let skipped = skipped_lines(&spec, &["foo-1.0.tar.gz"]);
        assert!(
            skipped
                .iter()
                .any(|line| line.starts_with("skipped: forbidden-files-paths:")),
            "reverse chain reports skipped: {skipped:?}"
        );
        // A bare reference at a substituted value's tail
        // merges with the text after it: `%foo` before
        // `bar` references `foobar`, never `foo`, in
        // either definition order.
        for defines in [
            "%define foo /usr/man\n%define x %foo\n",
            "%define x %foo\n%define foo /usr/man\n",
        ] {
            let spec = format!("{defines}{FILES_SPEC_HEAD}%files\n%{{x}}bar/foo.1.gz\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
            assert!(
                !has_rule(&rules, Severity::Error, "files-forbidden-path"),
                "merged bare reference names no forbidden path: {rules:?}"
            );
        }
    }

    #[test]
    fn forbidden_files_scan_scales_with_definitions_and_entries() {
        // Thousands of definitions against thousands of
        // entries: each entry expands only the macro it
        // references, so the scan stays near-linear. The
        // bound is generous for a debug build on a shared
        // machine; the quadratic walk it replaces took
        // orders of magnitude longer at this size.
        let mut spec = String::from(FILES_SPEC_HEAD);
        for i in 0..5000 {
            spec.push_str(&format!("%define dir{i} /usr/share/foo{i}\n"));
        }
        spec.push_str("%files\n");
        for i in 0..5000 {
            spec.push_str(&format!("%{{dir{i}}}/file{i}\n"));
        }
        let view = EffectivePackage::new(vec![
            ("foo.spec".to_string(), spec),
            ("foo-1.0.tar.gz".to_string(), String::new()),
        ]);
        let start = std::time::Instant::now();
        let findings = ForbiddenFilesPathsValidator.validate(&view, None, ValidationCtx::default());
        assert!(findings.is_empty(), "{findings:?}");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "forbidden scan took {:?}",
            start.elapsed()
        );
        // One entry referencing thousands of definitions:
        // introduced references derive from each
        // substituted value, so the entry is not rescanned
        // whole per visited macro. The expansion passes
        // the entry budget and reports skipped.
        let mut spec = String::from(FILES_SPEC_HEAD);
        for i in 0..5000 {
            spec.push_str(&format!("%define dir{i} /usr/share/foo{i}\n"));
        }
        spec.push_str("%files\n");
        for i in 0..5000 {
            spec.push_str(&format!("%{{dir{i}}}"));
        }
        spec.push('\n');
        let view = EffectivePackage::new(vec![
            ("foo.spec".to_string(), spec),
            ("foo-1.0.tar.gz".to_string(), String::new()),
        ]);
        let start = std::time::Instant::now();
        let findings = ForbiddenFilesPathsValidator.validate(&view, None, ValidationCtx::default());
        assert!(findings.is_empty(), "{findings:?}");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "many-reference entry took {:?}",
            start.elapsed()
        );
        let skipped = ForbiddenFilesPathsValidator.skipped(&view, None, ValidationCtx::default());
        assert!(
            skipped
                .iter()
                .any(|line| line.starts_with("skipped: forbidden-files-paths:")),
            "over-budget entry reports skipped: {skipped:?}"
        );
    }

    #[test]
    fn spec_shape_name_and_version_errors() {
        let rules = shape_rules("Version: 1.0\nSource0: foo.tar.gz\n", &["foo.tar.gz"]);
        assert!(
            has_rule(&rules, Severity::Error, "spec-name-missing"),
            "{rules:?}"
        );
        let rules = shape_rules("Name:\nVersion: 1.0\n", &[]);
        assert!(
            has_rule(&rules, Severity::Error, "spec-name-missing"),
            "empty Name: {rules:?}"
        );
        let rules = shape_rules("Name: foo\nSource0: foo.tar.gz\n", &["foo.tar.gz"]);
        assert!(
            has_rule(&rules, Severity::Error, "spec-version-missing"),
            "{rules:?}"
        );
        let rules = shape_rules("Name: foo\nVersion:\n", &[]);
        assert!(
            has_rule(&rules, Severity::Error, "spec-version-missing"),
            "empty Version: {rules:?}"
        );
        let rules = shape_rules("Name: foo\nVersion: 1.0-rc1\n", &[]);
        assert!(
            has_rule(&rules, Severity::Error, "spec-version-dash"),
            "{rules:?}"
        );
        let rules = shape_rules("Name: foo\nVersion: 1.0\n", &[]);
        for rule in [
            "spec-name-missing",
            "spec-version-missing",
            "spec-version-dash",
        ] {
            assert!(
                !has_rule(&rules, Severity::Error, rule),
                "clean shape: {rules:?}"
            );
        }
    }

    #[test]
    fn spec_version_auto_needs_the_version_script() {
        let spec = "Name: foo\nVersion: AUTO\nSource0: foo.tar.gz\n";
        let rules = shape_rules(spec, &["foo.tar.gz"]);
        assert!(
            has_rule(&rules, Severity::Error, "spec-version-auto"),
            "AUTO without get_version_number.sh errors: {rules:?}"
        );
        // The legit AUTO package: the script the rule requires must
        // not itself be refused as unreferenced.
        let rules = shape_rules(spec, &["foo.tar.gz", "get_version_number.sh"]);
        assert!(
            !has_rule(&rules, Severity::Error, "spec-version-auto")
                && !has_rule(&rules, Severity::Error, "source-file-unreferenced"),
            "AUTO with its script passes: {rules:?}"
        );
        for exempt in ["config-dist.sh", "get_release_number.sh", "check-build.sh"] {
            let rules = shape_rules(
                "Name: foo\nVersion: 1.0\nSource0: foo.tar.gz\n",
                &["foo.tar.gz", exempt],
            );
            assert!(
                !has_rule(&rules, Severity::Error, "source-file-unreferenced"),
                "{exempt} needs no Source: line: {rules:?}"
            );
        }
    }

    #[test]
    fn spec_version_macro_warns_unless_downgrade_errors() {
        let rules = shape_rules("Name: foo\nVersion: %{upstream_version}\n", &[]);
        assert!(
            has_rule(&rules, Severity::Warning, "spec-version-macro"),
            "macro Version warns: {rules:?}"
        );
        // Release target with a matched base: the downgrade
        // validator errors on the macro, so no second voice.
        let new = EffectivePackage::new(vec![(
            "foo.spec".to_string(),
            "Name: foo\nVersion: %{upstream_version}\n".to_string(),
        )]);
        let base = EffectivePackage::new(vec![(
            "foo.spec".to_string(),
            "Name: foo\nVersion: 1.0\n".to_string(),
        )]);
        let ctx = ValidationCtx {
            target_kind: Some(TargetKind::Release),
            ..ValidationCtx::default()
        };
        let findings = ValidatorRegistry::new().run(&new, Some(&base), ctx);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == "version-downgrade" && f.severity == Severity::Error),
            "downgrade errors on the macro: {findings:?}"
        );
        assert!(
            !findings.iter().any(|f| f.rule == "spec-version-macro"),
            "no duplicate macro warning: {findings:?}"
        );
    }

    #[test]
    fn rust_packaging_buildrequires_errors() {
        for line in [
            "BuildRequires: rust-packaging",
            "BuildRequires: rust-packaging >= 1",
            "BuildRequires: cargo-packaging rust-packaging",
            "BuildRequires: rust-packaging>=1",
            "BuildRequires: rust-packaging=1",
            "BuildRequires: rust-packaging<2",
            "BuildRequires: (rust-packaging or cargo-packaging)",
            "BuildRequires: (rust-packaging>=1 or cargo-packaging)",
            "BuildRequires: rust-packaging,cargo-packaging",
        ] {
            let spec = format!("Name: foo\nVersion: 1.0\n{line}\n");
            let rules = shape_rules(&spec, &[]);
            assert!(
                has_rule(&rules, Severity::Error, "buildrequires-rust-packaging"),
                "{line} errors: {rules:?}"
            );
        }
        for line in [
            "BuildRequires: cargo-packaging",
            "BuildRequires: rust-packaging-foo",
            "BuildRequires: my-rust-packaging",
            "BuildRequires: (rust-packaging-foo or cargo-packaging)",
            "BuildRequires: rust-packagingfoo>=1",
        ] {
            let spec = format!("Name: foo\nVersion: 1.0\n{line}\n");
            let rules = shape_rules(&spec, &[]);
            assert!(
                !has_rule(&rules, Severity::Error, "buildrequires-rust-packaging"),
                "{line} passes: {rules:?}"
            );
        }
    }

    #[test]
    fn invalid_filenames_error() {
        for name in [
            "bad name.tar.gz",
            "-evil.patch",
            "a;b.tar.gz",
            "a|b",
            "a$b",
            "a(b).tar.gz",
            "a*b",
            "a?b",
            "a{b}",
            "a\\b",
            "a#b",
            "a!b",
            "a/b",
            "a\u{1b}b",
        ] {
            let rules = shape_rules(
                "Name: foo\nVersion: 1.0\nSource0: foo.tar.gz\n",
                &["foo.tar.gz", name],
            );
            assert!(
                has_rule(&rules, Severity::Error, "invalid-filename"),
                "{name} is invalid: {rules:?}"
            );
        }
        let rules = shape_rules(
            "Name: foo\nVersion: 1.0\nSource0: foo-1.0.tar.gz\n",
            &["foo-1.0.tar.gz", "_service:download_files:foo.tar.gz"],
        );
        assert!(
            !has_rule(&rules, Severity::Error, "invalid-filename"),
            "ordinary and service names pass: {rules:?}"
        );
    }

    #[test]
    fn http_urls_warn_without_a_downloader() {
        for spec in [
            "Name: foo\nVersion: 1.0\nSource0: http://example.com/foo-1.0.tar.gz\n",
            "Name: foo\nVersion: 1.0\nURL: http://example.com/foo\nSource0: foo-1.0.tar.gz\n",
            "Name: foo\nVersion: 1.0\nSource0: foo-1.0.tar.gz\nPatch0: http://example.com/fix.patch\n%prep\n%autosetup\n",
            "Name: foo\nVersion: 1.0\nSource0: HTTP://example.com/foo-1.0.tar.gz\n",
        ] {
            let rules = shape_rules(spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Warning, "source-url-http"),
                "http warns with no downloader ctx: {spec} {rules:?}"
            );
        }
        let rules = shape_rules(
            "Name: foo\nVersion: 1.0\nURL: https://example.com/foo\nSource0: https://example.com/foo-1.0.tar.gz\n",
            &["foo-1.0.tar.gz"],
        );
        assert!(
            !has_rule(&rules, Severity::Warning, "source-url-http"),
            "https passes: {rules:?}"
        );
    }
    #[test]
    fn buildsystem_tag_alone_does_not_override_explicit_prep() {
        // Explicit %prep without %buildsystem_prep/%autopatch:
        // the tag generates nothing, the patch never applies.
        let spec =
            format!("{PATCH_SPEC_HEAD}BuildSystem: cmake\nPatch0: fix.patch\n%prep\n%setup -q\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-not-applied"),
            "explicit %prep overrides BuildSystem auto-apply: {rules:?}"
        );
        // No %prep at all: the generated prep applies patches.
        let spec = format!("{PATCH_SPEC_HEAD}BuildSystem: cmake\nPatch0: fix.patch\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "generated prep applies: {rules:?}"
        );
        assert!(
            !skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                .iter()
                .any(|line| line.contains("patches-applied")),
            "generated prep is judged, not skipped"
        );
    }

    #[test]
    fn patch_expansion_in_echo_or_comment_applies_nothing() {
        for prep in [
            "echo \"%{P:0}\"",
            "echo %{P:0}",
            "echo \"%{patches}\"",
            "%setup -q # patch %{P:0}",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{prep} applies nothing: {rules:?}"
            );
            assert!(
                !skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("patches-applied")),
                "{prep} is judged, not skipped"
            );
        }
        let spec =
            format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%setup -q\npatch %{{P:0}}\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "hand patch of %{{P:0}} applies: {rules:?}"
        );
    }

    #[test]
    fn macro_body_shell_braces_do_not_exit_the_macro() {
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%define apply() %{{expand:\necho ${{HOME}}\n{{ echo hi; }}\nawk '{{print}}' file\n%patch0 -p1\n}}\n%prep\n%setup -q\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Warning, "patch-macro-mentioned")
                && !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "shell braces keep the macro body open: {rules:?}"
        );
    }

    #[test]
    fn spec_tags_in_prose_or_comments_do_not_count() {
        let spec = "Source0: foo.tar.gz\n%description\nName: foo\nVersion: 1.0\nPatch0: fix.patch\nBuildRequires: rust-packaging\n";
        let rules = shape_rules(spec, &["foo.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "spec-name-missing")
                && has_rule(&rules, Severity::Error, "spec-version-missing"),
            "prose Name:/Version: satisfy nothing: {rules:?}"
        );
        assert!(
            !has_rule(&rules, Severity::Error, "buildrequires-rust-packaging"),
            "prose BuildRequires: is not a tag: {rules:?}"
        );
        assert!(
            has_rule(&rules, Severity::Error, "source-file-unreferenced")
                && !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "prose Patch0: references nothing: {rules:?}"
        );
        let spec = format!(
            "{PATCH_SPEC_HEAD}# BuildRequires: rust-packaging\n# Patch0: fix.patch\n%prep\n%setup -q\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "buildrequires-rust-packaging")
                && has_rule(&rules, Severity::Error, "source-file-unreferenced"),
            "commented tags are not tags: {rules:?}"
        );
    }

    #[test]
    fn bcond_directive_in_lists_is_not_an_entry() {
        let spec = format!(
            "{PATCH_SPEC_HEAD}%description\nFoo.\n%patchlist\n%bcond fix 1\nfix.patch\n%prep\n%patch0 -p1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "source-entry-unresolved")
                && !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "%bcond in %patchlist names no file: {rules:?}"
        );
        let spec = format!(
            "{PATCH_SPEC_HEAD}%description\nFoo.\n%sourcelist\n%bcond extra 1\nextra.tar.gz\n%prep\n%setup -q\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "extra.tar.gz"]);
        assert!(
            !has_rule(&rules, Severity::Error, "source-entry-unresolved"),
            "%bcond in %sourcelist names no file: {rules:?}"
        );
    }

    #[test]
    fn define_scan_matches_direct_reading() {
        // The incremental %define- scan answers exactly as
        // the direct typed reading, glued options, name,
        // and parameter list included.
        for line in [
            "%define",
            "%global",
            "%define-",
            "%define-e",
            "%define-eee",
            "%define-egfoo",
            "%define-egfoo body",
            "%define-egfoo(n:)",
            "%define-egfoo(n:",
            "%define-egfoo(n:) body",
            "%define-1foo",
            "%define- foo",
            "%define-e foo",
            "%define-e -g foo",
            "%define-e -x foo",
            "%define-e -egfoo",
            "%define-eg foo(n:) body",
            "%definefoo",
            "%define foo",
            "%global foo",
            "echo %define-egfoo",
            "%define-e\u{b}foo",
        ] {
            let mut pending = PendingLogical::fresh(line);
            assert_eq!(
                pending.is_define(),
                is_define_line(line),
                "{line:?} scan matches direct reading"
            );
        }
    }

    #[test]
    fn define_scan_splice_rejudges() {
        // The splice backslash settles nothing: the segment
        // it joins can complete or break the spelling.
        let mut pending = PendingLogical::fresh("%define-ee\\");
        pending.pop_continuation();
        let mut pending = pending.append("foo bar");
        assert!(pending.is_define(), "spliced name defines");
        let mut pending = PendingLogical::fresh("%define-efoo\\");
        pending.pop_continuation();
        let mut pending = pending.append("(n: bar");
        assert!(
            !pending.is_define(),
            "spliced unclosed params define nothing"
        );
    }

    #[test]
    fn empty_numbered_definitions_error_like_bare() {
        // Empty Patch0: is an unresolved entry and a patch
        // that never applies; empty Source0: is unresolved.
        let spec = format!("{PATCH_SPEC_HEAD}Patch0:\n%prep\n%setup -q\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
        assert!(
            has_rule(&rules, Severity::Error, "source-entry-unresolved")
                && has_rule(&rules, Severity::Error, "patch-not-applied"),
            "empty Patch0: errors unresolved + not-applied: {rules:?}"
        );
        let spec = format!("{PATCH_SPEC_HEAD}Source0:\n%prep\n%setup -q\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
        assert!(
            has_rule(&rules, Severity::Error, "source-entry-unresolved"),
            "empty Source0: errors unresolved: {rules:?}"
        );
    }

    #[test]
    fn non_numeric_patch_positionals_report_skipped() {
        for prep in ["%patch foo", "%patch $n", "%patch -1", "%autopatch foo"] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "{prep} cannot be judged, not refused: {rules:?}"
            );
            assert!(
                skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("patches-applied")),
                "{prep} reports skipped"
            );
        }
    }

    #[test]
    fn define_open_quote_continuation_joins() {
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%define apply \"echo hi\nthere\"; %patch0 -p1\n%prep\n%setup -q\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Warning, "patch-macro-mentioned")
                && !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "open-quote define continuation joins: {rules:?}"
        );
    }

    #[test]
    fn continuation_splice_is_shell_exact() {
        // Backslash-newline vanishes: a mid-token splice applies.
        let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%pat\\\nch0 -p1\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "mid-token continuation applies: {rules:?}"
        );
        // Backslash-space is an escaped space, not a continuation:
        // the next line is its own command.
        let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\necho foo\\ \n%patch0 -p1\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "backslash-space swallows nothing: {rules:?}"
        );
    }

    #[test]
    fn logical_lines_continuations_scale() {
        // Thousands of backslash continuations and
        // thousands of open-quote continuations: the joined
        // line accumulates in place and each segment scans
        // once, so the patch scan stays near-linear. The
        // bound is generous for a debug build on a shared
        // machine; rescanning the joined line per segment
        // took orders of magnitude longer at this size.
        for (label, opening, segment, closing) in [
            (
                "backslash",
                "echo start \\\n",
                "word more text here \\\n",
                "end\n",
            ),
            (
                "quote",
                "echo \"start\n",
                "word more text here\n",
                "end\"\n",
            ),
            (
                // An unterminated %define- options token
                // grown by continuations: the cached token
                // decides, never a rescan of the whole head
                // per segment.
                "define-options",
                "%define-eeee\\\n",
                "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\\\n",
                "end\n",
            ),
            (
                // A balanced quote inside a closed macro on
                // the head line settles there; the open
                // quote after it still joins by segment.
                "macro-quote",
                "echo %{foo 'a'} \"start\n",
                "word more text here\n",
                "end\"\n",
            ),
        ] {
            let mut spec = format!(
                "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%description\nFoo.\n%prep\n%setup -q\n{opening}"
            );
            for _ in 0..8000 {
                spec.push_str(segment);
            }
            spec.push_str(closing);
            spec.push_str("%patch0 -p1\n");
            let view = EffectivePackage::new(vec![
                ("foo.spec".to_string(), spec),
                ("foo-1.0.tar.gz".to_string(), String::new()),
                ("fix.patch".to_string(), String::new()),
            ]);
            let start = std::time::Instant::now();
            let findings = PatchesAppliedValidator.validate(&view, None, ValidationCtx::default());
            assert!(
                !findings
                    .iter()
                    .any(|finding| finding.rule == "patch-not-applied"),
                "{label} continuations keep the application: {findings:?}"
            );
            assert!(
                start.elapsed() < std::time::Duration::from_secs(10),
                "{label} continuations took {:?}",
                start.elapsed()
            );
        }
    }

    #[test]
    fn http_url_indented_and_subpackage_warn() {
        let spec =
            "Name: foo\nVersion: 1.0\n  URL: http://example.com/foo\nSource0: foo-1.0.tar.gz\n";
        let rules = shape_rules(spec, &["foo-1.0.tar.gz"]);
        assert!(
            has_rule(&rules, Severity::Warning, "source-url-http"),
            "indented URL: warns: {rules:?}"
        );
        let spec = "Name: foo\nVersion: 1.0\nURL: https://example.com/foo\nSource0: foo-1.0.tar.gz\n%package sub\nURL: http://example.com/sub\n";
        let rules = shape_rules(spec, &["foo-1.0.tar.gz"]);
        assert!(
            has_rule(&rules, Severity::Warning, "source-url-http"),
            "subpackage URL: warns: {rules:?}"
        );
    }

    #[test]
    fn heredoc_and_function_bodies_do_not_apply() {
        let spec =
            format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\ncat <<EOF\n%patch0 -p1\nEOF\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-not-applied"),
            "heredoc text applies nothing: {rules:?}"
        );
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\napply_fix() {{\n%patch0 -p1\n}}\n%setup -q\n"
        );
        let findings = shape_findings(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            findings.iter().any(|finding| {
                finding.severity == Severity::Warning
                    && finding.rule == "patch-macro-mentioned"
                    && finding.message
                        == "foo.spec: Patch0: fix.patch is applied only inside a shell function"
            }) && !findings
                .iter()
                .any(|finding| finding.rule == "patch-not-applied"),
            "uncalled function body warns naming the shell function: {findings:?}"
        );
        // The auto form inside a shell function reads the same.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\napply_fix() {{\n%autopatch -p1\n}}\n%setup -q\n"
        );
        let findings = shape_findings(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            findings.iter().any(|finding| {
                finding.rule == "patch-macro-mentioned"
                    && finding.message
                        == "foo.spec: Patch0: fix.patch is applied only inside a shell function"
            }),
            "function auto form warns naming the shell function: {findings:?}"
        );
    }

    #[test]
    fn env_prefix_and_macro_conditional_applications() {
        let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\nFOO=1 %patch0 -p1\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && !skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("patches-applied")),
            "env-prefixed application applies, no skipped: {rules:?}"
        );
        let spec =
            format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%{{?with_foo:%patch0 -p1}}\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("patches-applied")),
            "macro-conditional application reports skipped: {rules:?}"
        );
    }

    #[test]
    fn braced_and_hand_patch_forms() {
        for prep in ["%{patch0} -p1", "%{autopatch} -p1", "%{expand:%patch0} -p1"] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && !skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                        .iter()
                        .any(|line| line.contains("patches-applied")),
                "{prep} applies, no skipped: {rules:?}"
            );
        }
        for prep in ["patch -p1 < fix.patch", "patch -p1 fix.patch"] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                        .iter()
                        .any(|line| line.contains("patches-applied")),
                "{prep} reports skipped, not refused: {rules:?}"
            );
        }
    }

    #[test]
    fn duplicate_findings_report_once() {
        // Commented and macro-mentioned: one warning voice.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%define apply_fix %patch0 -p1\n%prep\n# %patch0 -p1\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        let warnings = rules
            .iter()
            .filter(|(sev, _)| *sev == Severity::Warning)
            .count();
        assert_eq!(warnings, 1, "one warning for one patch: {rules:?}");
        // Duplicate Patch0: definitions: one not-applied error.
        let spec =
            format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\nPatch0: fix.patch\n%prep\n%setup -q\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        let errors = rules
            .iter()
            .filter(|(sev, rule)| *sev == Severity::Error && *rule == "patch-not-applied")
            .count();
        assert_eq!(errors, 1, "duplicate definition, one error: {rules:?}");
        // Identical http sources: one warning.
        let spec = "Name: foo\nVersion: 1.0\nSource0: http://example.com/foo.tar.gz\nSource1: http://example.com/foo.tar.gz\n";
        let rules = shape_rules(spec, &["foo.tar.gz"]);
        let warnings = rules
            .iter()
            .filter(|(sev, rule)| *sev == Severity::Warning && *rule == "source-url-http")
            .count();
        assert_eq!(warnings, 1, "identical http sources warn once: {rules:?}");
    }

    #[test]
    fn spec_less_set_reports_skipped_and_invalid_once() {
        let view = EffectivePackage::new(vec![("bad name.patch".to_string(), String::new())]);
        let registry = ValidatorRegistry::new();
        let findings = registry.run(&view, None, ValidationCtx::default());
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.severity == Severity::Error)
                .count(),
            1,
            "invalid name is the only error: {findings:?}"
        );
        let skipped = registry.skipped(&view, None, ValidationCtx::default());
        for rule in ["patches-applied", "spec-shape", "source-urls"] {
            assert!(
                skipped.iter().any(|line| line.contains(rule)),
                "spec-less set reports {rule} skipped: {skipped:?}"
            );
        }
    }

    #[test]
    fn downgrade_guard_suppresses_missing_auto_and_dash_voices() {
        for (new_version, suppressed) in [
            (None, "spec-version-missing"),
            (Some("AUTO"), "spec-version-auto"),
            (Some("0.9-rc1"), "spec-version-dash"),
        ] {
            let version_line = new_version
                .map(|version| format!("Version: {version}\n"))
                .unwrap_or_default();
            let new = EffectivePackage::new(vec![(
                "foo.spec".to_string(),
                format!("Name: foo\n{version_line}"),
            )]);
            let base = EffectivePackage::new(vec![(
                "foo.spec".to_string(),
                "Name: foo\nVersion: 1.0\n".to_string(),
            )]);
            let ctx = ValidationCtx {
                target_kind: Some(TargetKind::Release),
                ..ValidationCtx::default()
            };
            let findings = ValidatorRegistry::new().run(&new, Some(&base), ctx);
            assert!(
                findings.iter().any(|f| f.rule == "version-downgrade"),
                "downgrade voices {new_version:?}: {findings:?}"
            );
            assert!(
                !findings.iter().any(|f| f.rule == suppressed),
                "no second {suppressed} voice: {findings:?}"
            );
        }
        // An epoch drop is a downgrade even with a newer dashed
        // version: the dash voice stays quiet there too.
        let new = EffectivePackage::new(vec![(
            "foo.spec".to_string(),
            "Name: foo\nVersion: 2.0-rc1\nRelease: 1\n".to_string(),
        )]);
        let base = EffectivePackage::new(vec![(
            "foo.spec".to_string(),
            "Name: foo\nEpoch: 1\nVersion: 1.0\nRelease: 1\n".to_string(),
        )]);
        let ctx = ValidationCtx {
            target_kind: Some(TargetKind::Release),
            ..ValidationCtx::default()
        };
        let findings = ValidatorRegistry::new().run(&new, Some(&base), ctx);
        assert!(
            findings.iter().any(|f| f.rule == "version-downgrade"),
            "epoch drop voices downgrade: {findings:?}"
        );
        assert!(
            !findings.iter().any(|f| f.rule == "spec-version-dash"),
            "no second dash voice on epoch drop: {findings:?}"
        );
        // On an epoch+version tie the release decides the
        // suppression exactly as it decides the guard: a
        // concrete or same-skeleton macro release drop, a
        // missing release, or an unorderable differing
        // spelling is the guard's error alone, while identical
        // spellings, a macro bump, and the build-counter
        // placeholder pass the guard, so the dash voice stands.
        for (new_release, base_release, guard_errors) in [
            (Some("1"), Some("2"), true),
            (None, Some("1"), true),
            (Some(""), Some("1"), true),
            (Some("0%{?dist}"), Some("0%{?dist}"), false),
            (Some("1%{?dist}"), Some("0%{?dist}"), false),
            (Some("0%{?dist}"), Some("1%{?dist}"), true),
            (Some("0%{?dist}"), Some("1"), true),
            (Some("<CI_CNT>.<B_CNT>"), Some("1"), false),
            (Some("1"), Some("<CI_CNT>.<B_CNT>"), false),
            (Some("2"), Some("1"), false),
        ] {
            let spec = |release: Option<&str>| {
                let release_line = release
                    .map(|release| format!("Release: {release}\n"))
                    .unwrap_or_default();
                EffectivePackage::new(vec![(
                    "foo.spec".to_string(),
                    format!("Name: foo\nVersion: 1.0-rc1\n{release_line}"),
                )])
            };
            let findings =
                ValidatorRegistry::new().run(&spec(new_release), Some(&spec(base_release)), ctx);
            assert_eq!(
                findings.iter().any(|f| f.rule == "version-downgrade"),
                guard_errors,
                "guard voice for {new_release:?} vs {base_release:?}: {findings:?}"
            );
            assert_eq!(
                findings.iter().any(|f| f.rule == "spec-version-dash"),
                !guard_errors,
                "dash voice for {new_release:?} vs {base_release:?}: {findings:?}"
            );
        }
    }

    #[test]
    fn credentialed_http_source_redacts_in_warning() {
        let spec =
            "Name: foo\nVersion: 1.0\nSource0: http://user:secretpass@example.com/foo.tar.gz\n";
        let view = EffectivePackage::new(vec![
            ("foo.spec".to_string(), spec.to_string()),
            ("foo.tar.gz".to_string(), String::new()),
        ]);
        let findings = ValidatorRegistry::new().run(&view, None, ValidationCtx::default());
        assert!(
            findings
                .iter()
                .any(|f| f.rule == "source-url-http" && !f.message.contains("secretpass")),
            "credentialed http warning redacts: {findings:?}"
        );
    }

    #[test]
    fn multiple_unjudgeable_reasons_all_report() {
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n%patch%{{n}} -p1\n%include patches.inc\n"
        );
        let skipped = skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        let patch_skips: Vec<&String> = skipped
            .iter()
            .filter(|line| line.contains("patches-applied"))
            .collect();
        assert_eq!(patch_skips.len(), 2, "both reasons report: {skipped:?}");
        assert!(
            patch_skips
                .iter()
                .any(|line| line.contains("macro patch number"))
                && patch_skips.iter().any(|line| line.contains("%include")),
            "exact unjudgeable reasons: {skipped:?}"
        );
    }
    #[test]
    fn brace_expansion_in_macro_body_keeps_body_open() {
        for body in ["echo {a,b}", "echo {1..3}", "if true; then echo {a,b}; fi"] {
            let spec = format!(
                "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%define apply() %{{expand:\n{body}\n%patch0 -p1\n}}\n%prep\n%setup -q\n"
            );
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Warning, "patch-macro-mentioned")
                    && !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "brace expansion {body:?} keeps macro body open: {rules:?}"
            );
        }
    }

    #[test]
    fn non_applying_commands_record_no_patch_expansion() {
        for prep in [
            "cat %{P:0}",
            "head %{P:0}",
            "tail %{P:0}",
            "grep foo %{P:0}",
            "test -f %{P:0}",
            "[ -f %{P:0} ]",
            "true %{P:0}",
            ": %{P:0}",
            "ls %{P:0}",
            "stat %{P:0}",
            "md5sum %{P:0}",
            "cp %{P:0} .",
            "mv %{P:0} x.patch",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-not-applied")
                    && !skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                        .iter()
                        .any(|line| line.contains("patches-applied")),
                "{prep} applies nothing and skips nothing: {rules:?}"
            );
        }
        // An unknown command consuming the expansion cannot be
        // judged: skipped, never a silent pass or a refusal.
        let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\nmytool %{{P:0}}\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("patches-applied")),
            "unknown command reports skipped: {rules:?}"
        );
        // git apply is a hand application: expansion applies,
        // filename reports skipped.
        let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\ngit apply %{{P:0}}\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && !skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("patches-applied")),
            "git apply expansion applies: {rules:?}"
        );
        let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\ngit apply fix.patch\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("patches-applied")),
            "git apply by filename reports skipped: {rules:?}"
        );
    }

    #[test]
    fn heredoc_false_openers_swallow_nothing() {
        for prep in [
            "echo \"<<EOF\"\n%patch0 -p1",
            "echo '<<EOF'\n%patch0 -p1",
            "%setup -q # <<EOF\n%patch0 -p1",
            "x=$((a << EOF))\n%patch0 -p1",
            "cat <<EOF-1\ntext\nEOF-1\n%patch0 -p1",
            "cat <<'E.O.F'\ntext\nE.O.F\n%patch0 -p1",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "heredoc form {prep:?} swallows no application: {rules:?}"
            );
        }
    }

    #[test]
    fn function_definition_forms_warn() {
        for prep in [
            "function apply_fix {\n%patch0 -p1\n}",
            "function apply_fix() {\n%patch0 -p1\n}",
            "apply_fix()\n{\n%patch0 -p1\n}",
            "apply_fix() (\n%patch0 -p1\n)",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n%setup -q\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Warning, "patch-macro-mentioned")
                    && !has_rule(&rules, Severity::Error, "patch-not-applied"),
                "function form {prep:?} warns: {rules:?}"
            );
        }
    }

    #[test]
    fn braced_args_inside_and_nested_expand_apply() {
        for prep in [
            "%{autopatch -p1}",
            "%{expand:%autopatch -p1}",
            "%{patch0 -p1}",
            "%{expand:%patch0 -p1}",
            "%{expand:%{expand:%patch0}} -p1",
            "%{expand: %patch0 -p1}",
            "%{buildsystem_prep}",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && !skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                        .iter()
                        .any(|line| line.contains("patches-applied")),
                "{prep} applies with no skipped: {rules:?}"
            );
        }
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%define apply() %{{expand:%{{expand:%patch0}}}}\n%prep\n%setup -q\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Warning, "patch-macro-mentioned")
                && !has_rule(&rules, Severity::Error, "patch-not-applied"),
            "nested expand in define body warns: {rules:?}"
        );
    }

    #[test]
    fn patch_path_and_prefix_forms() {
        for prep in [
            "/usr/bin/patch -p1 < fix.patch",
            "./patch -p1 < fix.patch",
            "command patch -p1 < fix.patch",
            "sudo patch -p1 < fix.patch",
            "env patch -p1 < fix.patch",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                        .iter()
                        .any(|line| line.contains("patches-applied")),
                "{prep} reports skipped hand patch: {rules:?}"
            );
        }
        for prep in [
            "command %patch0 -p1",
            "command -p %patch0 -p1",
            "sudo %patch0 -p1",
            "env FOO=1 %patch0 -p1",
            "command FOO=1 %patch0 -p1",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && !skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                        .iter()
                        .any(|line| line.contains("patches-applied")),
                "{prep} applies: {rules:?}"
            );
        }
        // The canonical redirected expansion applies.
        let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\npatch -p1 < %{{P:0}}\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && !skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("patches-applied")),
            "patch < expansion applies: {rules:?}"
        );
    }

    #[test]
    fn non_applying_patch_forms_record_no_expansion() {
        // A dry-run/reverse/check/stat/help form, an output
        // redirection target, and `%autosetup -N` apply
        // nothing: the expansion in them is not an application
        // and no skipped line excuses it.
        for prep in [
            "patch --dry-run -p1 < %{P:0}",
            "patch -R -p1 < %{P:0}",
            "patch --reverse -p1 %{P:0}",
            "patch --help %{P:0}",
            "patch -v %{P:0}",
            "patch -vp1 %{P:0}",
            "git apply --check %{P:0}",
            "git apply -R %{P:0}",
            "git apply --stat %{P:0}",
            "git am --abort %{P:0}",
            "quilt push --dry-run %{P:0}",
            "%autosetup -N %{P:0}",
            "patch -p1 > %{P:0}",
            "patch -p1 2> %{P:0}",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                has_rule(&rules, Severity::Error, "patch-not-applied")
                    && !skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                        .iter()
                        .any(|line| line.contains("patches-applied")),
                "{prep} applies nothing and skips nothing: {rules:?}"
            );
        }
        // `quilt import` registers the patch in the series; it
        // does not apply it, so it reports skipped, never a
        // silent pass and never a refusal.
        let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\nquilt import %{{P:0}}\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("patches-applied")),
            "quilt import reports skipped: {rules:?}"
        );
        // A macro-conditional expansion cannot be judged: the
        // conditional may not hold, so it reports skipped with
        // the conditional reason, never applied.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\npatch -p1 < %{{?with_x:%{{P:0}}}}\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("macro-conditional")),
            "conditional expansion reports skipped: {rules:?}"
        );
        // Multibyte text inside a macro conditional is read
        // without slicing inside a character: the conditional
        // still cannot be judged and reports skipped.
        let spec =
            format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\npatch -p1 < %{{?with_x:\u{e9}}}\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("patches-applied")),
            "multibyte conditional reports skipped: {rules:?}"
        );
        // A multibyte character before the patch expansion
        // inside the conditional still reads as conditional.
        let spec = format!(
            "{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\npatch -p1 < %{{?with_x:\u{e9}%{{P:0}}}}\n"
        );
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "patch-not-applied")
                && skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("macro-conditional")),
            "multibyte before conditional expansion reports skipped: {rules:?}"
        );
        // Parenthesised text inside the conditional does not
        // close it: a `)` closes only a `%(` opener, never the
        // `%{` conditional, so the expansion after it is still
        // conditional and reports skipped, never applied. The
        // mirror holds for a `}` inside a nested `%(`.
        for prep in [
            "patch -p1 < %{?with_x:(foo)%{P:0}}",
            "patch -p1 < %{?with_x:%(echo })%{P:0}}",
            // A plain brace group inside the conditional does
            // not close it either: rpm counts plain braces
            // inside `%{}`, so the expansion stays conditional.
            "patch -p1 < %{?with_x:{foo}%{P:0}}",
            // A plain opener matching an ancestor delimiter
            // counts too: rpm counts a plain `{` anywhere
            // inside `%{}`, even nested in `%()`, so the `}`
            // after `foo` balances it and the expansion stays
            // conditional. Two plain openers need both
            // closers before the conditional can end.
            "patch -p1 < %{?with_x:%(echo {)foo}%{P:0}}",
            "patch -p1 < %{?with_x:%(echo {{)foo}}%{P:0}}",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                        .iter()
                        .any(|line| line.contains("macro-conditional")),
                "{prep} conditional expansion reports skipped: {rules:?}"
            );
        }
        // An expansion naming an option value (output file,
        // directory) is not the patch being applied; the hand
        // application by filename still reports skipped.
        for prep in [
            "patch -p1 -o %{P:0} < fix.patch",
            "patch -p1 --output=%{P:0} < fix.patch",
            "git apply --directory=%{P:0} fix.patch",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                        .iter()
                        .any(|line| line.contains("patches-applied")),
                "{prep} option value applies nothing, hand form skips: {rules:?}"
            );
        }
        // The clear applying forms still apply.
        for prep in [
            "patch -p1 %{P:0}",
            "patch -p1 --input=%{P:0}",
            "git apply %{P:0}",
            "quilt push %{P:0}",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}Patch0: fix.patch\n%prep\n{prep}\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
            assert!(
                !has_rule(&rules, Severity::Error, "patch-not-applied")
                    && !skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                        .iter()
                        .any(|line| line.contains("patches-applied")),
                "{prep} applies: {rules:?}"
            );
        }
    }

    #[test]
    fn comment_only_tag_values_name_nothing() {
        let spec = "Name: # foo\nVersion: # 1.0\nSource0: foo-1.0.tar.gz\n";
        let rules = shape_rules(spec, &["foo-1.0.tar.gz"]);
        assert!(
            has_rule(&rules, Severity::Error, "spec-name-missing")
                && has_rule(&rules, Severity::Error, "spec-version-missing"),
            "comment-only Name/Version read missing: {rules:?}"
        );
        // A comment-only BuildSystem: generates no prep section.
        let spec = format!("{PATCH_SPEC_HEAD}BuildSystem: # cmake\nPatch0: fix.patch\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            has_rule(&rules, Severity::Error, "patch-not-applied"),
            "comment-only BuildSystem applies nothing: {rules:?}"
        );
    }

    #[test]
    fn trailing_comment_names_no_build_requirement() {
        for line in [
            "BuildRequires: foo # rust-packaging",
            "BuildRequires: # rust-packaging",
            "BuildRequires: foo#bar # rust-packaging",
        ] {
            let spec = format!("{PATCH_SPEC_HEAD}{line}\n%prep\n%setup -q\n");
            let rules = shape_rules(&spec, &["foo-1.0.tar.gz"]);
            assert!(
                !has_rule(&rules, Severity::Error, "buildrequires-rust-packaging"),
                "{line} fires nothing: {rules:?}"
            );
        }
    }

    #[test]
    fn empty_first_tag_is_not_invisible() {
        let spec = "Name: foo\nVersion:\nVersion: 1.0\nSource0: foo-1.0.tar.gz\n";
        let rules = shape_rules(spec, &["foo-1.0.tar.gz"]);
        assert!(
            has_rule(&rules, Severity::Error, "spec-version-missing"),
            "empty first Version: errors: {rules:?}"
        );
        let spec = "Name:\nName: foo\nVersion: 1.0\nSource0: foo-1.0.tar.gz\n";
        let rules = shape_rules(spec, &["foo-1.0.tar.gz"]);
        assert!(
            has_rule(&rules, Severity::Error, "spec-name-missing"),
            "empty first Name: errors: {rules:?}"
        );
    }

    #[test]
    fn bare_macro_numbered_definition_reports_skipped() {
        let spec = format!("{PATCH_SPEC_HEAD}%define n 0\nPatch%n: fix.patch\n%prep\n%setup -q\n");
        let rules = shape_rules(&spec, &["foo-1.0.tar.gz", "fix.patch"]);
        assert!(
            !has_rule(&rules, Severity::Error, "source-file-unreferenced")
                && skipped_lines(&spec, &["foo-1.0.tar.gz", "fix.patch"])
                    .iter()
                    .any(|line| line.contains("patches-applied")),
            "Patch%n: references its file and reports skipped: {rules:?}"
        );
    }
}

#[cfg(test)]
mod byte_content_tests {
    use super::*;

    fn view(files: &[(&str, &[u8])]) -> EffectivePackage {
        EffectivePackage::new(
            files
                .iter()
                .map(|(name, _)| (name.to_string(), String::new()))
                .collect(),
        )
        .with_file_bytes(
            files
                .iter()
                .map(|(name, bytes)| (name.to_string(), bytes.to_vec())),
        )
    }

    fn rules(files: &[(&str, &[u8])]) -> Vec<&'static str> {
        ByteContentValidator
            .validate(&view(files), None, ValidationCtx::default())
            .iter()
            .filter(|finding| finding.severity == Severity::Error)
            .map(|finding| finding.rule)
            .collect()
    }

    fn skipped(files: &[(&str, &[u8])]) -> Vec<String> {
        ByteContentValidator.skipped(&view(files), None, ValidationCtx::default())
    }

    const UNIFIED: &[u8] = b"--- a/foo.c\n+++ b/foo.c\n@@ -1,2 +1,2 @@\n ctx\n-old\n+new\n";

    #[test]
    fn byte_outcomes_compute_once_per_view() {
        // One computation shared by validate and skipped: the
        // same allocation serves both, so signatures verify
        // once per registry run.
        let package = view(&[("fix.patch", b"".as_slice())]);
        let first = byte_outcomes(&package);
        let findings = ByteContentValidator.validate(&package, None, ValidationCtx::default());
        let skipped = ByteContentValidator.skipped(&package, None, ValidationCtx::default());
        assert!(Arc::ptr_eq(&first, &byte_outcomes(&package)));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
        // The cache is not view identity, and new bytes reset
        // it: outcomes judged over old bytes never survive.
        assert_eq!(package, view(&[("fix.patch", b"".as_slice())]));
        let replaced = package.with_file_bytes([("fix.patch".to_string(), UNIFIED.to_vec())]);
        assert!(
            ByteContentValidator
                .validate(&replaced, None, ValidationCtx::default())
                .is_empty()
        );
    }

    #[test]
    fn empty_and_whitespace_patches_refuse() {
        assert_eq!(rules(&[("fix.patch", b"")]), ["patch-empty"]);
        assert_eq!(rules(&[("fix.patch", b"  \n\t\n")]), ["patch-empty"]);
        assert_eq!(rules(&[("fix.diff", b"")]), ["patch-empty"]);
        assert_eq!(rules(&[("fix.dif", b"")]), ["patch-empty"]);
    }

    #[test]
    fn commit_header_only_patch_refuses() {
        // The upstream named case: a failed quilt run leaving a
        // commit header that modifies nothing.
        let header =
            b"From abc123 Mon Sep 17 00:00:00 2001\nSubject: [PATCH] fix\n\n---\n file | 2 +-\n";
        assert_eq!(rules(&[("fix.patch", header)]), ["patch-non-validating"]);
        assert_eq!(
            rules(&[(
                "fix.patch",
                b"diff --git a/foo b/foo\nindex 123..456 100644\n"
            )]),
            ["patch-non-validating"]
        );
        assert_eq!(
            rules(&[("fix.patch", b"--- a/foo\n+++ b/foo\nno hunk here\n")]),
            ["patch-non-validating"]
        );
    }

    #[test]
    fn plausible_diff_shapes_pass() {
        assert!(rules(&[("fix.patch", UNIFIED)]).is_empty());
        let git = b"diff --git a/foo b/foo\n--- a/foo\n+++ b/foo\n@@ -1 +1 @@\n-a\n+b\n";
        assert!(rules(&[("fix.patch", git)]).is_empty());
        let mode = b"diff --git a/run.sh b/run.sh\nold mode 100644\nnew mode 100755\n";
        assert!(rules(&[("fix.patch", mode)]).is_empty());
        let binary = b"diff --git a/x.bin b/x.bin\nGIT binary patch\nliteral 3\nabc\n";
        assert!(rules(&[("fix.patch", binary)]).is_empty());
        let context =
            b"*** a/foo\n--- b/foo\n***************\n*** 1,3 ****\n  a\n! b\n  c\n--- 1,3 ----\n  a\n! x\n  c\n";
        assert!(rules(&[("fix.patch", context)]).is_empty());
        let normal = b"1c1\n< old\n---\n> new\n";
        assert!(rules(&[("fix.patch", normal)]).is_empty());
    }

    #[test]
    fn header_only_patch_shapes_refuse() {
        // Every diff shape with its body missing or half
        // present modifies nothing and refuses: the binary
        // header without its block, the context banner
        // without ranges or body, half a git pair, half a
        // normal command, a unified hunk with no body, a
        // context-only body, or counts the body breaks.
        for (label, bytes) in [
            ("lone binary header", &b"GIT binary patch\n"[..]),
            (
                "binary header, no block",
                &b"diff --git a/x b/x\nGIT binary patch\nliteral 3\n"[..],
            ),
            (
                "binary block header, next diff",
                &b"GIT binary patch\nliteral 3\ndiff --git a/y b/y\n"[..],
            ),
            ("lone context banner", &b"***************\n"[..]),
            (
                "context range, no body",
                &b"*** a/foo\n--- b/foo\n***************\n*** 1,3 ****\n"[..],
            ),
            (
                "context old body only",
                &b"***************\n*** 1,1 ****\n! b\n"[..],
            ),
            (
                "context context-only",
                &b"***************\n*** 1,1 ****\n  a\n--- 1,1 ----\n  a\n"[..],
            ),
            (
                "rename from only",
                &b"diff --git a/x b/y\nrename from x\n"[..],
            ),
            ("rename to only", &b"diff --git a/x b/y\nrename to y\n"[..]),
            ("copy from only", &b"diff --git a/x b/y\ncopy from x\n"[..]),
            (
                "old mode only",
                &b"diff --git a/x b/x\nold mode 100644\n"[..],
            ),
            (
                "new mode only",
                &b"diff --git a/x b/x\nnew mode 100755\n"[..],
            ),
            ("half normal change", &b"1,3c1,3\n< old\n"[..]),
            ("normal change, no new lines", &b"1c1\n< old\n---\n"[..]),
            ("normal addition, no lines", &b"0a1\n"[..]),
            ("normal deletion, short", &b"1,2d0\n< old\n"[..]),
            (
                "unified hunk, no body",
                &b"--- a/x\n+++ b/x\n@@ -1 +1 @@\n"[..],
            ),
            (
                "unified context only",
                &b"--- a/x\n+++ b/x\n@@ -1 +1 @@\n x\n"[..],
            ),
            (
                "unified counts broken",
                &b"--- a/x\n+++ b/x\n@@ -1,3 +1,3 @@\n-a\n+b\n"[..],
            ),
            (
                "unified zero hunk",
                &b"--- a/x\n+++ b/x\n@@ -0,0 +0,0 @@\n"[..],
            ),
            (
                // A creation whose content hunk is truncated
                // is not the empty file its mode line alone
                // would name.
                "new file, truncated hunk",
                &b"diff --git a/x b/x\nnew file mode 100644\nindex 0000000..1111111\n--- /dev/null\n+++ b/x\n@@ -0,0 +1 @@\n"[..],
            ),
            (
                "deleted file, truncated hunk",
                &b"diff --git a/x b/x\ndeleted file mode 100644\nindex 1111111..0000000\n--- a/x\n+++ /dev/null\n@@ -1 +0,0 @@\n"[..],
            ),
            (
                "new file, binary block truncated",
                &b"diff --git a/x b/x\nnew file mode 100644\nindex 0000000..1111111\nGIT binary patch\nliteral 3\n"[..],
            ),
            (
                "deleted file, old header only",
                &b"diff --git a/x b/x\ndeleted file mode 100644\nindex 1111111..0000000\n--- a/x\n"[..],
            ),
            (
                "new file, header pair only",
                &b"diff --git a/x b/x\nnew file mode 100644\nindex 0000000..1111111\n--- /dev/null\n+++ b/x\n"[..],
            ),
        ] {
            assert_eq!(
                rules(&[("fix.patch", bytes)]),
                ["patch-non-validating"],
                "{label} refuses"
            );
        }
    }

    #[test]
    fn complete_diff_shapes_pass() {
        for (label, bytes) in [
            (
                "rename pair",
                &b"diff --git a/x b/y\nsimilarity index 100%\nrename from x\nrename to y\n"[..],
            ),
            (
                "copy pair",
                &b"diff --git a/x b/y\nsimilarity index 100%\ncopy from x\ncopy to y\n"[..],
            ),
            (
                "new empty file",
                &b"diff --git a/x b/x\nnew file mode 100644\n"[..],
            ),
            (
                "deleted empty file",
                &b"diff --git a/x b/x\ndeleted file mode 100644\n"[..],
            ),
            (
                "new empty file with index",
                &b"diff --git a/x b/x\nnew file mode 100644\nindex 0000000..e69de29\n"[..],
            ),
            (
                "new file with content",
                &b"diff --git a/x b/x\nnew file mode 100644\nindex 0000000..1111111\n--- /dev/null\n+++ b/x\n@@ -0,0 +1 @@\n+new\n"[..],
            ),
            (
                "deleted file with content",
                &b"diff --git a/x b/x\ndeleted file mode 100644\nindex 1111111..0000000\n--- a/x\n+++ /dev/null\n@@ -1 +0,0 @@\n-old\n"[..],
            ),
            (
                "new empty file before next diff",
                &b"diff --git a/x b/x\nnew file mode 100644\ndiff --git a/y b/y\nnew file mode 100644\n"[..],
            ),
            (
                "binary delta block",
                &b"diff --git a/x b/x\nGIT binary patch\ndelta 3\nabc\n"[..],
            ),
            (
                "context addition",
                &b"***************\n*** 0 ****\n--- 1,2 ----\n+ a\n+ b\n"[..],
            ),
            (
                "context deletion",
                &b"***************\n*** 1,2 ****\n- a\n- b\n--- 0 ----\n"[..],
            ),
            ("normal addition", &b"0a1,2\n> a\n> b\n"[..]),
            ("normal deletion", &b"1,2d0\n< a\n< b\n"[..]),
            (
                "context no-newline marker",
                &b"*** a/foo\n--- b/foo\n***************\n*** 1 ****\n! old\n\\ No newline at end of file\n--- 1 ----\n! new\n"[..],
            ),
            (
                "normal no-newline marker",
                &b"1c1\n< old\n\\ No newline at end of file\n---\n> new\n"[..],
            ),
            (
                "unified addition only",
                &b"--- /dev/null\n+++ b/x\n@@ -0,0 +1 @@\n+new\n"[..],
            ),
            (
                "unified deletion only",
                &b"--- a/x\n+++ /dev/null\n@@ -1 +0,0 @@\n-old\n"[..],
            ),
            (
                "combined hunk",
                &b"diff --cc x\n--- a/x\n+++ b/x\n@@@ -1,2 -1,2 +1,2 @@@\n  a\n- b\n -b\n++x\n"[..],
            ),
        ] {
            assert!(rules(&[("fix.patch", bytes)]).is_empty(), "{label} passes");
        }
    }

    /// One central-directory entry plus its end record: the
    /// smallest zip shape the central-directory read judges.
    fn zip_with_flags(flags: u16) -> Vec<u8> {
        let mut zip = Vec::new();
        zip.extend_from_slice(b"PK\x01\x02");
        zip.extend_from_slice(&[0u8; 4]); // versions + disk fields to the flag
        zip.extend_from_slice(&flags.to_le_bytes());
        zip.extend_from_slice(&[0u8; 18]); // method..sizes
        zip.extend_from_slice(&1u16.to_le_bytes()); // name length
        zip.extend_from_slice(&[0u8; 16]); // extra/comment lengths, disk, attrs, offset
        zip.extend_from_slice(b"a");
        let cd_size = zip.len() as u32;
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&[0u8; 4]); // disks
        zip.extend_from_slice(&1u16.to_le_bytes()); // entries on disk
        zip.extend_from_slice(&1u16.to_le_bytes()); // entries total
        zip.extend_from_slice(&cd_size.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes()); // directory offset
        zip.extend_from_slice(&0u16.to_le_bytes()); // comment length
        zip
    }

    #[test]
    fn plain_zip_passes_encrypted_zip_refuses() {
        assert!(rules(&[("src.zip", &zip_with_flags(0))]).is_empty());
        assert_eq!(rules(&[("src.zip", &zip_with_flags(1))]), ["zip-encrypted"]);
        assert_eq!(
            rules(&[("src.zip", &zip_with_flags(0x41))]),
            ["zip-encrypted"]
        );
    }

    #[test]
    fn empty_zip_refuses_malformed_zip_is_unjudged() {
        let mut empty = Vec::new();
        empty.extend_from_slice(b"PK\x05\x06");
        empty.extend_from_slice(&[0u8; 18]);
        assert_eq!(rules(&[("src.zip", &empty)]), ["zip-empty"]);
        assert!(rules(&[("src.zip", b"not a zip at all")]).is_empty());
        let lines = skipped(&[("src.zip", b"not a zip at all")]);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("src.zip"), "{lines:?}");
        // A truncated central directory is unjudged, not a pass.
        let mut truncated = zip_with_flags(0);
        truncated.truncate(10);
        assert_eq!(skipped(&[("src.zip", &truncated)]).len(), 1);
    }

    /// Central-directory entries plus end record, generalising
    /// `zip_with_flags` to named entries with extra fields.
    fn zip_entries(entries: &[(&[u8], u16, &[u8])], comment: &[u8], disk: u16) -> Vec<u8> {
        let mut zip = Vec::new();
        for (name, flags, extra) in entries {
            zip.extend_from_slice(b"PK\x01\x02");
            zip.extend_from_slice(&[0u8; 4]);
            zip.extend_from_slice(&flags.to_le_bytes());
            zip.extend_from_slice(&[0u8; 18]);
            zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
            zip.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            zip.extend_from_slice(&[0u8; 14]);
            zip.extend_from_slice(name);
            zip.extend_from_slice(extra);
        }
        let cd_size = zip.len() as u32;
        let count = entries.len() as u16;
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&disk.to_le_bytes());
        zip.extend_from_slice(&[0u8; 2]);
        zip.extend_from_slice(&count.to_le_bytes());
        zip.extend_from_slice(&count.to_le_bytes());
        zip.extend_from_slice(&cd_size.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        zip.extend_from_slice(comment);
        zip
    }

    #[test]
    fn zip_duplicate_names_are_unjudged_never_a_pass() {
        // The zip crate indexes by name: an encrypted entry
        // behind a plain duplicate is hidden from iteration,
        // so duplicates report unjudged instead of passing.
        let hidden = zip_entries(&[(b"a", 1, b""), (b"a", 0, b"")], b"", 0);
        assert_eq!(skipped(&[("src.zip", &hidden)]).len(), 1);
        let plain_dup = zip_entries(&[(b"a", 0, b""), (b"a", 0, b"")], b"", 0);
        assert_eq!(skipped(&[("src.zip", &plain_dup)]).len(), 1);
        // A visible encrypted duplicate still refuses outright.
        let visible = zip_entries(&[(b"a", 0, b""), (b"a", 1, b"")], b"", 0);
        assert_eq!(rules(&[("src.zip", &visible)]), ["zip-encrypted"]);
    }

    #[test]
    fn zip_aes_comment_multidisk_and_strong_shapes() {
        // AES: method 99 plus the 0x9901 extra field, bit 0 set.
        let aes_extra: &[u8] = &[0x01, 0x99, 7, 0, 2, 0, b'A', b'E', 3, 8, 0];
        let mut aes = zip_entries(&[(b"a", 1, aes_extra)], b"", 0);
        aes[10] = 99;
        assert_eq!(rules(&[("src.zip", &aes)]), ["zip-encrypted"]);
        // Strong-encryption bit alone (nonconforming without
        // bit 0) still refuses.
        assert_eq!(
            rules(&[("src.zip", &zip_with_flags(0x40))]),
            ["zip-encrypted"]
        );
        // A comment carrying a fake end-record signature does
        // not shadow the real record.
        let commented = zip_entries(&[(b"a", 0, b"")], b"PK\x05\x06 fake", 0);
        assert!(rules(&[("src.zip", &commented)]).is_empty());
        // Multi-disk is unjudged, never a pass.
        let multidisk = zip_entries(&[(b"a", 0, b"")], b"", 1);
        assert_eq!(skipped(&[("src.zip", &multidisk)]).len(), 1);
    }

    #[test]
    fn zip64_encrypted_entry_refuses() {
        // Saturated plain end record deferring to the ZIP64
        // locator and record naming one encrypted entry.
        let mut zip = zip_entries(&[(b"a", 1, b"")], b"", 0);
        zip.truncate(zip.len() - 22);
        let cd_size = zip.len() as u64;
        let record = cd_size;
        zip.extend_from_slice(b"PK\x06\x06");
        zip.extend_from_slice(&44u64.to_le_bytes());
        zip.extend_from_slice(&[0u8; 4]);
        zip.extend_from_slice(&[0u8; 8]);
        zip.extend_from_slice(&1u64.to_le_bytes());
        zip.extend_from_slice(&1u64.to_le_bytes());
        zip.extend_from_slice(&cd_size.to_le_bytes());
        zip.extend_from_slice(&0u64.to_le_bytes());
        zip.extend_from_slice(b"PK\x06\x07");
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&record.to_le_bytes());
        zip.extend_from_slice(&1u32.to_le_bytes());
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&[0u8; 4]);
        zip.extend_from_slice(&0xffffu16.to_le_bytes());
        zip.extend_from_slice(&0xffffu16.to_le_bytes());
        zip.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        zip.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(rules(&[("src.zip", &zip)]), ["zip-encrypted"]);
    }

    #[test]
    fn signature_and_keyring_shapes() {
        assert_eq!(rules(&[("src.tar.gz.sig", b"")]), ["signature-empty"]);
        assert_eq!(rules(&[("foo.keyring", b" \n")]), ["keyring-empty"]);
        let truncated = b"-----BEGIN PGP SIGNATURE-----\nabc\n";
        assert_eq!(
            rules(&[("src.tar.gz.asc", truncated)]),
            ["signature-truncated"]
        );
        let armored = b"-----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP SIGNATURE-----\n";
        assert_eq!(
            rules(&[("src.tar.gz.asc", armored)]),
            ["signature-without-keyring"]
        );
        assert_eq!(
            rules(&[("src.tar.gz.sig", b"\x89\x01\x02binary")]),
            ["signature-without-keyring"]
        );
        assert_eq!(
            rules(&[("foo.keyring", b"\x99\x01\x02binary")]),
            ["keyring-unparsable"]
        );
        // A binary .asc beside a keyring is unjudged, never
        // a silent pass; without the keyring the missing
        // half refuses instead (see
        // keyring_count_and_pair_absence_refuse).
        assert_eq!(
            skipped(&[
                ("src.tar.gz.asc", b"\x89\x01\x02".as_slice()),
                ("foo.keyring", ED_KEYRING),
            ])
            .len(),
            1
        );
    }

    #[test]
    fn multi_block_armor_must_close_every_block_in_order() {
        // A keyring or signature file may carry several armor
        // blocks back to back; every block must close, in order.
        // A contains-check for one END passes a truncated last
        // block behind a complete first one.
        let key: &[u8] =
            b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n-----END PGP PUBLIC KEY BLOCK-----\n";
        let sig: &[u8] = b"-----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP SIGNATURE-----\n";
        let mut keyring = key.to_vec();
        keyring.extend_from_slice(key);
        assert_eq!(rules(&[("foo.keyring", &keyring)]), ["keyring-unparsable"]);
        let mut sigs = sig.to_vec();
        sigs.extend_from_slice(sig);
        assert_eq!(
            rules(&[("src.tar.gz.asc", &sigs)]),
            ["signature-without-keyring"]
        );
        let mut mixed = key.to_vec();
        mixed.extend_from_slice(sig);
        assert_eq!(rules(&[("foo.keyring", &mixed)]), ["keyring-unparsable"]);

        let append = |complete: &[u8], tail: &[u8]| {
            let mut bytes = complete.to_vec();
            bytes.extend_from_slice(tail);
            bytes
        };
        let cases: Vec<(&str, Vec<u8>)> = vec![
            // Truncated last block behind complete blocks, both
            // armor types.
            (
                "foo.keyring",
                append(&keyring, b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n"),
            ),
            (
                "src.tar.gz.asc",
                append(&sigs, b"-----BEGIN PGP SIGNATURE-----\nabc\n"),
            ),
            // A complete block of the other type does not close a
            // truncated one, in either textual order.
            (
                "foo.keyring",
                append(b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n", sig),
            ),
            (
                "foo.keyring",
                append(key, b"-----BEGIN PGP SIGNATURE-----\nabc\n"),
            ),
            // Two BEGINs, one END: the first block never closes.
            (
                "src.tar.gz.asc",
                b"-----BEGIN PGP SIGNATURE-----\nabc\n-----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP SIGNATURE-----\n".to_vec(),
            ),
            // An END of the other type does not close the block.
            (
                "src.tar.gz.asc",
                b"-----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP PUBLIC KEY BLOCK-----\n".to_vec(),
            ),
            // Blocks are sequential, never interleaved.
            (
                "foo.keyring",
                b"-----BEGIN PGP SIGNATURE-----\nabc\n-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n-----END PGP SIGNATURE-----\n-----END PGP PUBLIC KEY BLOCK-----\n".to_vec(),
            ),
            // A stray END before, and an extra END after, a
            // complete block are unmatched armor, not a pass.
            (
                "src.tar.gz.asc",
                append(b"-----END PGP SIGNATURE-----\n", sig),
            ),
            (
                "src.tar.gz.asc",
                append(sig, b"-----END PGP SIGNATURE-----\n"),
            ),
        ];
        for (name, bytes) in &cases {
            assert_eq!(
                rules(&[(name, bytes)]),
                ["signature-truncated"],
                "{name}: {}",
                String::from_utf8_lossy(bytes)
            );
        }
    }

    #[test]
    fn partial_and_unknown_armor_prefixes_refuse_or_report_unjudged() {
        // Any `-----BEGIN PGP` / `-----END PGP` prefix that is
        // not a complete known block closing in order is
        // truncated or unmatched armor, never a silent pass
        // behind a complete block or under a type this check
        // does not classify. A complete block of an unclassified
        // type is unjudged, not a pass.
        let sig: &[u8] = b"-----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP SIGNATURE-----\n";
        let append = |complete: &[u8], tail: &[u8]| {
            let mut bytes = complete.to_vec();
            bytes.extend_from_slice(tail);
            bytes
        };
        let refused: Vec<(&str, Vec<u8>)> = vec![
            // A partial header: four dashes on either side.
            (
                "src.tar.gz.asc",
                b"----BEGIN PGP SIGNATURE----\nabc\n----END PGP SIGNATURE----\n".to_vec(),
            ),
            (
                "src.tar.gz.asc",
                b"-----BEGIN PGP SIGNATURE----\nabc\n-----END PGP SIGNATURE-----\n".to_vec(),
            ),
            (
                "src.tar.gz.asc",
                b"----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP SIGNATURE-----\n".to_vec(),
            ),
            // Truncated blocks of types beyond the two classified
            // ones, in the files that plausibly carry them.
            (
                "src.tar.gz.asc",
                b"-----BEGIN PGP MESSAGE-----\nabc\n".to_vec(),
            ),
            (
                "foo.keyring",
                b"-----BEGIN PGP MESSAGE-----\nabc\n".to_vec(),
            ),
            // A partial BEGIN or END header behind a complete
            // block, cut at the type, the dashes, or the keyword.
            ("src.tar.gz.asc", append(sig, b"-----BEGIN PGP SIGN")),
            (
                "src.tar.gz.asc",
                append(sig, b"-----BEGIN PGP SIGNATURE--\n"),
            ),
            ("src.tar.gz.asc", append(sig, b"-----BEGIN PG")),
            (
                "src.tar.gz.asc",
                b"-----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP SIGN".to_vec(),
            ),
            // An unclassified block closed by the wrong END, and
            // one truncated behind a complete block.
            (
                "src.tar.gz.asc",
                b"-----BEGIN PGP MESSAGE-----\nabc\n-----END PGP SIGNATURE-----\n".to_vec(),
            ),
            (
                "src.tar.gz.asc",
                append(sig, b"-----BEGIN PGP MESSAGE-----\nabc\n"),
            ),
            // A clearsigned header with no signature block after
            // it never closes.
            (
                "src.tar.gz.asc",
                b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\ntext\n".to_vec(),
            ),
        ];
        for (name, bytes) in &refused {
            assert_eq!(
                rules(&[(name, bytes)]),
                ["signature-truncated"],
                "{name}: {}",
                String::from_utf8_lossy(bytes)
            );
        }

        // Complete blocks of unclassified types beside a
        // keyring report unjudged: the shape closes, but a
        // message is not a signature. Without the keyring
        // the missing half refuses instead (see
        // keyring_count_and_pair_absence_refuse). A private
        // key block refuses as private key material instead
        // (see private_key_material_refuses).
        let unjudged: Vec<(&str, Vec<u8>)> = vec![(
            "src.tar.gz.asc",
            b"-----BEGIN PGP MESSAGE-----\nabc\n-----END PGP MESSAGE-----\n".to_vec(),
        )];
        for (name, bytes) in &unjudged {
            let files: [(&str, &[u8]); 2] = [(name, bytes), ("foo.keyring", ED_KEYRING)];
            assert!(
                rules(&files).is_empty(),
                "{name}: {}",
                String::from_utf8_lossy(bytes)
            );
            assert_eq!(
                skipped(&files).len(),
                1,
                "{name}: {}",
                String::from_utf8_lossy(bytes)
            );
        }

        // A clearsigned message carries its signature block
        // after the signed-message header and passes.
        let clearsigned = append(
            b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\ntext\n",
            sig,
        );
        assert_eq!(
            rules(&[("src.tar.gz.asc", &clearsigned)]),
            ["signature-without-keyring"]
        );
        assert!(skipped(&[("src.tar.gz.asc", &clearsigned)]).is_empty());
    }

    #[test]
    fn many_armor_blocks_scan_in_one_pass() {
        // Tens of thousands of complete blocks: a scan that
        // re-searches the remainder for every marker is
        // quadratic in the block count, a single pass is not.
        // The count keeps the linear scan instant while a
        // quadratic one would dominate the suite.
        let sig: &[u8] = b"-----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP SIGNATURE-----\n";
        let key: &[u8] =
            b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n-----END PGP PUBLIC KEY BLOCK-----\n";
        let mut bytes = Vec::with_capacity((sig.len() + key.len()) * 20_000);
        for _ in 0..20_000 {
            bytes.extend_from_slice(sig);
            bytes.extend_from_slice(key);
        }
        assert_eq!(rules(&[("foo.keyring", &bytes)]), ["keyring-unparsable"]);
    }

    // Real test vectors, generated with gpg 2.5.24 for a
    // throwaway Ed25519 key (test@example.invalid) and a
    // throwaway RSA-2048 key (rsa@example.invalid) over the
    // payload below. No private key material is checked in.
    const PAYLOAD: &[u8] = b"payload bytes for signature tests\n";
    const ED_KEYRING: &[u8] = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDMEay+T/BYJKwYBBAHaRw8BAQdArbqowzxxrqzTQ3qn6qRSH/FV5s1KfSyd1Ove\niqWVgxi0IlRlc3QgU2lnbmVyIDx0ZXN0QGV4YW1wbGUuaW52YWxpZD6IrwQTFgoA\nVxYhBAMw8XtJolzgyqyQ5QV/D9uJChQjBQJrL5P8GxSAAAAAAAQADm1hbnUyLDIu\nNSsxLjEyLDAsMwIbIwULCQgHAgIiAgYVCgkICwIEFgIDAQIeBwIXgAAKCRAFfw/b\niQoUIxL2AQDTfgQJFAFEdW/cUbPV/IF6hMrMHIp1oZwPL6yOLAdbrQEAkVX69dK4\nby9uc0zojKE8/vY5wgmW55CQxrWsrEXM7AM=\n=3e4j\n-----END PGP PUBLIC KEY BLOCK-----\n";
    const ED_SIG_ASC: &[u8] = b"-----BEGIN PGP SIGNATURE-----\n\niJEEABYKADkWIQQDMPF7SaJc4MqskOUFfw/biQoUIwUCay+T/BsUgAAAAAAEAA5t\nYW51MiwyLjUrMS4xMiwwLDMACgkQBX8P24kKFCNr6AEAxunXbtZ9GMM0d4ye89PX\n75zpF5deReuCPPkdbcxuD+QBAKjTH7QJqNuOqkXLHtyD3VVwMD2KRxpkBGnvqtme\nsIMI\n=Rs19\n-----END PGP SIGNATURE-----\n";
    const ED_SIG_BIN: &[u8] = b"\x88\x91\x04\x00\x16\x0a\x00\x39\x16\x21\x04\x03\x30\xf1\x7b\x49\xa2\x5c\xe0\xca\xac\x90\xe5\x05\x7f\x0f\xdb\x89\x0a\x14\x23\x05\x02\x6b\x2f\x93\xfc\x1b\x14\x80\x00\x00\x00\x00\x04\x00\x0e\x6d\x61\x6e\x75\x32\x2c\x32\x2e\x35\x2b\x31\x2e\x31\x32\x2c\x30\x2c\x33\x00\x0a\x09\x10\x05\x7f\x0f\xdb\x89\x0a\x14\x23\x6b\xe8\x01\x00\xc6\xe9\xd7\x6e\xd6\x7d\x18\xc3\x34\x77\x8c\x9e\xf3\xd3\xd7\xef\x9c\xe9\x17\x97\x5e\x45\xeb\x82\x3c\xf9\x1d\x6d\xcc\x6e\x0f\xe4\x01\x00\xa8\xd3\x1f\xb4\x09\xa8\xdb\x8e\xaa\x45\xcb\x1e\xdc\x83\xdd\x55\x70\x30\x3d\x8a\x47\x1a\x64\x04\x69\xef\xaa\xd9\x9e\xb0\x83\x08";
    const RSA_KEYRING: &[u8] = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQENBGsvlAEBCAC1tAOa6TYAFlxmpHK53VP5wlRp4AVwitKlT8AcFeY9nBWicJGz\nnO2PUuVR5cewICtp6gPxiLjhgLFPWP3uFpGBkk+MHzyz/VydF95WFZ/3xmh5gz6r\nT8LfgFzsKdYJl/vXFOoR8UZ883VxycVnDhGrqYtCBeYdk0V99wOtNGTQGEvIee7e\nf3yng6/hpqfSOoLYU2I0oivABT2IN1W45SsxlrxiJ0br7p82mWvFwMgBj9qR8R9y\ni4E6aIohpoluF/+PKoJcqjn2E1BtbS3XrRLQAOUqmKTc666ZLN/7c1c+KoCVcYHX\nUN80MYYM4vz68JxD+dqzHiFcYDeloOxbuQMRABEBAAG0IFJTQSBTaWduZXIgPHJz\nYUBleGFtcGxlLmludmFsaWQ+iQFuBBMBCABYFiEEjgG0lvwZWvIeoY8Nqwm4jrz3\nm7sFAmsvlAEbFIAAAAAABAAObWFudTIsMi41KzEuMTIsMCwzAxsvBAULCQgHAgIi\nAgYVCgkICwIEFgIDAQIeBwIXgAAKCRCrCbiOvPebu/UaB/45YMvTBcK9ko4llCij\nfW/ACQ9IQyszzaFqsfXQ114UuIf8k38Vv1IgmxL6BhvhkoZv6BYOlCw+4glP5XcN\nwp2Cwwafyezrzp7Pf76IEbPBdQ+ZHdYLWenV/m+ZBG8LngaZzlxO7tKZSD3nYhWB\nosQOOni+62bnvkeVQ261HsB0pyN2mRuDYYjCBUPJoolU75yl/GrDMFCXUMeEw/1v\n8gSBAlzHC++PtvJSDUASIXjDnogOxUKqZ/pcZ0pln220DjEepLZoxHKkH3pBJuJP\nlitpuvKggBGSyqqjYotVl44T7z8mogmpTBau92bFYhhUzXuteSjsQYKBKBaaFB7f\nXQxl\n=6GFQ\n-----END PGP PUBLIC KEY BLOCK-----\n";
    const RSA_SIG_ASC: &[u8] = b"-----BEGIN PGP SIGNATURE-----\n\niQFkBAABCABOFiEEjgG0lvwZWvIeoY8Nqwm4jrz3m7sFAmsvlAEbFIAAAAAABAAO\nbWFudTIsMi41KzEuMTIsMCwzFBxyc2FAZXhhbXBsZS5pbnZhbGlkAAoJEKsJuI68\n95u7i5gH/iBrWACDrU2xwzqzYnvgcGiW/af6z0zktbPbYz7A6z3nl+CXgQBe021O\nEnn6LIKY9exdkSjg/6VU8JzN1pEyVOR8VSuYDGA3YVkVwT+a6V+Mctu2lZ+bOSI0\nTI9CjdYdOioFCylP95WM5L4ecgw7OjcKqY4J85B1KgmoVBLpjR16bSzLp2iBb6OU\nbjemIFPuo8pTCcSFvercF6zV8wEWuecsHE6A//jOaNb1acnG3m2h0RLSQmhPl/tA\nCubT6WV/t6LYMQWj+MA99qf772GOORaMCdlDtJb3HQ5KflJkBQNUmi6zcQGYQc8Q\npXjWTwr96ye1kB/UPMijyZsN3fWPfp0=\n=yQIB\n-----END PGP SIGNATURE-----\n";
    const CLEARSIGNED: &[u8] = b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\npayload bytes for signature tests\n-----BEGIN PGP SIGNATURE-----\n\niJEEARYKADkWIQQDMPF7SaJc4MqskOUFfw/biQoUIwUCay+UARsUgAAAAAAEAA5t\nYW51MiwyLjUrMS4xMiwwLDMACgkQBX8P24kKFCPG7gD8Cj8dhrQBqTZ0i9ysg9Im\nr8QNP1hRjgPg0p6IGzUWFC4BAMXNsaicKvVXIxtXNRrPtXNC3ml9QgS+cVODMDIW\nVSIL\n=gtfs\n-----END PGP SIGNATURE-----\n";

    // Validity vectors, generated with gpg 2.5.25 for
    // throwaway keys created 2020-01-01 signing PAYLOAD at
    // 2020-06-01. Expiry, revocation, and usage changes are
    // dated as each name states: REVPRIM revoked
    // 2020-01-01, REVSUBBEFORE's subkey revoked 2020-02-01,
    // REVPRIMAFTER revoked and USAGEAFTER's sign flag
    // removed 2021-01-01 (its 2020-01-01 self-signature
    // retained beside the newer one), and REVSUB's subkey
    // revoked 2026-12-26. No private key material is
    // checked in.
    const EXPPRIM_KEYRING: &[u8] = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDMEXgvhABYJKwYBBAHaRw8BAQdAen2uGiGsBIIO/AaFQGZnAXS9TE5122J5TVqh\nTfPRZ3e0GUV4cCA8ZXhwQGV4YW1wbGUuaW52YWxpZD6ItQQTFgoAXRsUgAAAAAAE\nAA5tYW51MiwyLjUrMS4xMiwyLDICGwMFCwkIBwICIgIGFQoJCAsCBBYCAwECHgcC\nF4AWIQShQPI1CuiHHFJ1YWLp6BodtlQCZwUCXg0ygAUJAANLwAAKCRDp6BodtlQC\nZ/6+AP9TV4WIJKqsvg9fIa9v6HGZ+VwYgugucNAABNPcEAGbdwEA5mPDm/FQbjEN\nGJ2FhaiG1mcTwsJfUwS+9K+jk2i6xQM=\n=baDb\n-----END PGP PUBLIC KEY BLOCK-----\n";
    const EXPPRIM_SIG: &[u8] = b"-----BEGIN PGP SIGNATURE-----\n\niJEEABYKADkWIQShQPI1CuiHHFJ1YWLp6BodtlQCZwUCXtRFABsUgAAAAAAEAA5t\nYW51MiwyLjUrMS4xMiwyLDIACgkQ6egaHbZUAmfTEAD9EODIhuViKl7BtgRTB3JK\nDCvV0+PT6aKJwCcI79cKw44BAKbddYks/1SrWNxd+iwRbJJFxwOjqjLEUHDJUFRo\nNmoB\n=HtcD\n-----END PGP SIGNATURE-----\n";
    const VALIDATSIG_KEYRING: &[u8] = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDMEXgvhABYJKwYBBAHaRw8BAQdAfFDwWXr4to0Rcm1C2mMwNVw8KYz+X4m/Ed85\nPzQFUrO0GVZhbCA8dmFsQGV4YW1wbGUuaW52YWxpZD6ItQQTFgoAXRsUgAAAAAAE\nAA5tYW51MiwyLjUrMS4xMiwyLDICGwMFCwkIBwICIgIGFQoJCAsCBBYCAwECHgcC\nF4AWIQRQ/aO5wIijI1G1E7O3wdsex/KyqgUCXg0ygAUJAMuhsAAKCRC3wdsex/Ky\nqqkGAQD7sH2cJdLiojE/FKAU3qNqe5suXhfuagckPof27iUD9QEAp3yA4vS890oK\nfMtc61UiS+aczQ4lcEthdK+RFbGr7A4=\n=vAyB\n-----END PGP PUBLIC KEY BLOCK-----\n";
    const VALIDATSIG_SIG: &[u8] = b"-----BEGIN PGP SIGNATURE-----\n\niJAEABYKADkWIQRQ/aO5wIijI1G1E7O3wdsex/KyqgUCXtRFABsUgAAAAAAEAA5t\nYW51MiwyLjUrMS4xMiwyLDIACgkQt8HbHsfysqq6FQD4owK/1RiVYr1x8ELnfk7q\n+GjKYZ+p1qFKQpvotArShgEAz5oObIFYsr1TpsIGssFp8eY/sywWajDLZOUzAEMq\nnAQ=\n=LraK\n-----END PGP SIGNATURE-----\n";
    const EXPSUB_KEYRING: &[u8] = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDMEXgvhABYJKwYBBAHaRw8BAQdA21SAopzaibISdHJoGkkW8mmIeD+vNDWrqtSu\n38l3czu0H0V4cFN1YiA8ZXhwc3ViQGV4YW1wbGUuaW52YWxpZD6IrwQTFgoAVxYh\nBBi6YPImL1DG3CzBoBZubAF/P+xiBQJeC+EAGxSAAAAAAAQADm1hbnUyLDIuNSsx\nLjEyLDIsMgIbAQULCQgHAgIiAgYVCgkICwIEFgIDAQIeBwIXgAAKCRAWbmwBfz/s\nYmO1AQCTM5eaR9bEjWMwGydVBSJObKFRMYSB7cSm98UYHZwZsgEAsCWrHGnOpz9A\nYQzAPZz+XSeBxZoRih4qPvEK7XlQ+Qi4MwReC+EAFgkrBgEEAdpHDwEBB0DGkTRQ\n1OqhsEl9C20amFc69Bjf6Yel+6Rx2bDqgmjtZYkBEQQYFgoAQhsUgAAAAAAEAA5t\nYW51MiwyLjUrMS4xMiwyLDICGwIWIQQYumDyJi9QxtwswaAWbmwBfz/sYgUCXg0y\ngAUJAANLwACBdiAEGRYKAB0WIQToLU4o3Pk91xDqpJCZQJy7GkkSOwUCXgvhAAAK\nCRCZQJy7GkkSO77JAP4n4yevZI+rkfb70vrpwKojR6nOHOtsGrB4naVAtVM7wQD+\nKJJvuiBcou5VL0YcKNtDmpbzY61geExzWxz3cpyFWg4JEBZubAF/P+xiC+AA/3fh\nhrkLfTK3B34QCuwOuNg43NOS3cBRjUpJUIP0m81VAQDKUwxnLc7JTHNBsfh4yxoG\nPIvhr4BxGpS4YtEgYPo3Cw==\n=2hEB\n-----END PGP PUBLIC KEY BLOCK-----\n";
    const EXPSUB_SIG: &[u8] = b"-----BEGIN PGP SIGNATURE-----\n\niJEEABYKADkWIQToLU4o3Pk91xDqpJCZQJy7GkkSOwUCXtRFABsUgAAAAAAEAA5t\nYW51MiwyLjUrMS4xMiwyLDIACgkQmUCcuxpJEjszXQEAytJtqUhPLKaA4/3YLpGp\n1uj6cjp8lGEpMNSvxZH6PSUBALFRKXL9LvwFN1MprYWdeISVGWya3J7q4k5DboOA\nvMsG\n=6QzF\n-----END PGP SIGNATURE-----\n";
    const VALIDSUB_KEYRING: &[u8] = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDMEXgvhABYJKwYBBAHaRw8BAQdA21SAopzaibISdHJoGkkW8mmIeD+vNDWrqtSu\n38l3czu0H0V4cFN1YiA8ZXhwc3ViQGV4YW1wbGUuaW52YWxpZD6IrwQTFgoAVxYh\nBBi6YPImL1DG3CzBoBZubAF/P+xiBQJeC+EAGxSAAAAAAAQADm1hbnUyLDIuNSsx\nLjEyLDIsMgIbAQULCQgHAgIiAgYVCgkICwIEFgIDAQIeBwIXgAAKCRAWbmwBfz/s\nYmO1AQCTM5eaR9bEjWMwGydVBSJObKFRMYSB7cSm98UYHZwZsgEAsCWrHGnOpz9A\nYQzAPZz+XSeBxZoRih4qPvEK7XlQ+Qi4MwReC+EAFgkrBgEEAdpHDwEBB0DGkTRQ\n1OqhsEl9C20amFc69Bjf6Yel+6Rx2bDqgmjtZYkBCwQYFgoAPBYhBBi6YPImL1DG\n3CzBoBZubAF/P+xiBQJeC+EAGxSAAAAAAAQADm1hbnUyLDIuNSsxLjEyLDIsMgIb\nAgCBCRAWbmwBfz/sYnYgBBkWCgAdFiEE6C1OKNz5PdcQ6qSQmUCcuxpJEjsFAl4L\n4QAACgkQmUCcuxpJEju+yQD+J+Mnr2SPq5H2+9L66cCqI0epzhzrbBqweJ2lQLVT\nO8EA/iiSb7ogXKLuVS9GHCjbQ5qW82OtYHhMc1sc93KchVoOIsEBAOKG0rSh8huZ\n+qPQBA7nW/JmldAzDKyDvxajsr0j5Gb9AP952Pzul9HeD5tmFk7A8VeZUEAjkLPe\n75ifB0rxhMzjDA==\n=ut/h\n-----END PGP PUBLIC KEY BLOCK-----\n";
    const VALIDSUB_SIG: &[u8] = b"-----BEGIN PGP SIGNATURE-----\n\niJEEABYKADkWIQToLU4o3Pk91xDqpJCZQJy7GkkSOwUCXtRFABsUgAAAAAAEAA5t\nYW51MiwyLjUrMS4xMiwyLDIACgkQmUCcuxpJEjszXQEAytJtqUhPLKaA4/3YLpGp\n1uj6cjp8lGEpMNSvxZH6PSUBALFRKXL9LvwFN1MprYWdeISVGWya3J7q4k5DboOA\nvMsG\n=6QzF\n-----END PGP SIGNATURE-----\n";
    const REVPRIM_KEYRING: &[u8] = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDMEXgvhABYJKwYBBAHaRw8BAQdAwXjFOTZuo1JMd/NdrQGWF5AUcp6AuqEHsRFp\ns1TsKYSIjwQgFgoANxYhBOHjM3trOOiF8QISyHXe2Ddl4N9UBQJeC+EAFiME4eMz\ne2s46IXxAhLIdd7YN2Xg31QCHQAACgkQdd7YN2Xg31S6CgD9FS5ea0kSSO+TRx3F\nFflUwRSASLsc48eAQT+smI4Cc9ABAMOxHO2BPqVsGOeZidFQapxl3/YMAFBlqSKi\nmHL60ssCtBlSZXYgPHJldkBleGFtcGxlLmludmFsaWQ+iK8EExYKAFcWIQTh4zN7\nazjohfECEsh13tg3ZeDfVAUCXgvhABsUgAAAAAAEAA5tYW51MiwyLjUrMS4xMiwy\nLDICGwMFCwkIBwICIgIGFQoJCAsCBBYCAwECHgcCF4AACgkQdd7YN2Xg31QqwgEA\n2BejEmcyeJhEzdTZ36OZA9DYgB5hpoTt4B9tnHYrmTIA/07w34mzQAMrkL9wlK2z\nd2nG6qy2G03uJv3SsC1B/XME\n=xqZ0\n-----END PGP PUBLIC KEY BLOCK-----\n";
    const REVPRIM_SIG: &[u8] = b"-----BEGIN PGP SIGNATURE-----\n\niJEEABYKADkWIQTh4zN7azjohfECEsh13tg3ZeDfVAUCXtRFABsUgAAAAAAEAA5t\nYW51MiwyLjUrMS4xMiwyLDIACgkQdd7YN2Xg31TtRwEAod0vb0WFNLxKOdQw9ays\ngHdzp+MLhYYH8qaGoHLbl/kA/1Y/+ASgAPv8wv0eFytHCC/FGqMhjliapqlP6H0o\n2rQJ\n=MR5j\n-----END PGP SIGNATURE-----\n";
    const REVSUB_KEYRING: &[u8] = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDMEXgvhABYJKwYBBAHaRw8BAQdA0MEY5WxPGQ+nao4oU11hpoUvgDYybLP5TqwQ\nLxqi1Im0H1JldlN1YiA8cmV2c3ViQGV4YW1wbGUuaW52YWxpZD6IrwQTFgoAVxYh\nBGeXfrdNPqxY/TiMiHz1ISjspMAABQJeC+EAGxSAAAAAAAQADm1hbnUyLDIuNSsx\nLjEyLDIsMgIbAQULCQgHAgIiAgYVCgkICwIEFgIDAQIeBwIXgAAKCRB89SEo7KTA\nAIxCAP9vQvgiEIkHts5opUm7NKkj5rb8UjaSpUO9YUTQqGy9CQEAgGWB87CAQ15H\nf1aNYIzW1mtuJeofsoMDEEP8fy5iXgy4MwReC+EAFgkrBgEEAdpHDwEBB0B4gCp1\nDl+C2/CgPQd20jhlmfMmND56C99ibB4VkM/5noh4BCgWCgAgFiEEZ5d+t00+rFj9\nOIyIfPUhKOykwAAFAmswLrkCHQAACgkQfPUhKOykwABZ0AD5AV06bPrH9dukff9C\nT3+xHWK3mHS5+UV/77kORlaCQk0A/1pBqAjguG3wlzx3P3ElhUV3QanTXtnkfgOR\nl2nUWUcCiQELBBgWCgA8FiEEZ5d+t00+rFj9OIyIfPUhKOykwAAFAl4L4QAbFIAA\nAAAABAAObWFudTIsMi41KzEuMTIsMiwyAhsCAIEJEHz1ISjspMAAdiAEGRYKAB0W\nIQSscMwnfB1AJsftENX/SPntsVwEZgUCXgvhAAAKCRD/SPntsVwEZm93AQCzn/p6\nx7M/Q1Re6TgzPpdjBBaBMZ968Q0uBbXy1pkE8wD/Q31uwI1KtWLXKLiwtl9mIoIT\nVKxqCvQuUPbHzp4PVQ68xgD/YqDzYVMXcqrtAp45Q6Kt5yVfCBbHH/T6VL8j2q/k\nTvEBAKLoxgllorOq1ueq4qfgFQmN/L5tL5GgR0VMHO2ZyusF\n=1U+j\n-----END PGP PUBLIC KEY BLOCK-----\n";
    const REVSUB_SIG: &[u8] = b"-----BEGIN PGP SIGNATURE-----\n\niJEEABYKADkWIQSscMwnfB1AJsftENX/SPntsVwEZgUCXtRFABsUgAAAAAAEAA5t\nYW51MiwyLjUrMS4xMiwyLDIACgkQ/0j57bFcBGaCNQD+JD8Od/Wv9nDRDq8g4vXh\nCkbVhF/5vAkZToxfxExUC8cA/Ahj3/LV197NUXuRSZwwGlQf+Ygqz8gBZgQ6F6CJ\nrJ8L\n=fOgh\n-----END PGP SIGNATURE-----\n";
    const REVPRIMAFTER_KEYRING: &[u8] = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDMEXgvhABYJKwYBBAHaRw8BAQdAxmXEHoyjBRbvvMovsor5L0zaPd0hlPpxMtgr\nMOVlopyIjwQgFgoANxYhBCnb/UQpUtLnWTJpBygqLyMJb2t0BQJf7mYAFiMEKdv9\nRClS0udZMmkHKCovIwlva3QCHQAACgkQKCovIwlva3RJWwD/UAzLPqShT+YEP9LK\nFverEc0i5tFmDwxCy63g8pM6bw8BALoo+6utuleoNpmBd/OaRVSIEB0AdDrL/JKs\nNQS4vxcGtC1SZXYgUHJpbSBBZnRlciA8cmV2cHJpbWFmdGVyQGV4YW1wbGUuaW52\nYWxpZD6IrwQTFgoAVxYhBCnb/UQpUtLnWTJpBygqLyMJb2t0BQJeC+EAGxSAAAAA\nAAQADm1hbnUyLDIuNSsxLjEyLDIsMgIbAwULCQgHAgIiAgYVCgkICwIEFgIDAQIe\nBwIXgAAKCRAoKi8jCW9rdIr7AP9IZqRws017TqlFwl3RPJkjnGPtpelctD+BSXcM\nUSySEAD+N8wJqy3xwVIU6nTgem/Ggz56/I6tsM+3AoEXGF8JSQg=\n=bYJ9\n-----END PGP PUBLIC KEY BLOCK-----\n";
    const REVPRIMAFTER_SIG: &[u8] = b"-----BEGIN PGP SIGNATURE-----\n\niJEEABYKADkWIQQp2/1EKVLS51kyaQcoKi8jCW9rdAUCXtRFABsUgAAAAAAEAA5t\nYW51MiwyLjUrMS4xMiwyLDIACgkQKCovIwlva3SSJwEArcF4ypBNFuV9d5z9A2Dp\n8qi0gM0bhKtzvIA9AGpFQn0A/0BSy79WN3B5XU/oOYqWT+yJL8wdMvxmLIdAdM/O\nLEIK\n=6O/u\n-----END PGP SIGNATURE-----\n";
    const REVSUBBEFORE_KEYRING: &[u8] = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDMEXgvhABYJKwYBBAHaRw8BAQdAdP/uCyVMJU1ScB7kbepO2wkLvmHN9xsjy8AG\nBi8RqIC0LVJldiBTdWIgQmVmb3JlIDxyZXZzdWJiZWZvcmVAZXhhbXBsZS5pbnZh\nbGlkPoivBBMWCgBXFiEETrRTzl2cB0/mb0QUzKixq9rOxpsFAl4L4QAbFIAAAAAA\nBAAObWFudTIsMi41KzEuMTIsMiwyAhsBBQsJCAcCAiICBhUKCQgLAgQWAgMBAh4H\nAheAAAoJEMyosavazsabjVoA/iyCIqrTmIC7Z6LlB3gm2dGNiyP9ZYA/p2r1EuXg\nbfseAQChHzkEsAESrdUcXDJo8ZCJBX08g1ixzr76vpxvif8eDbgzBF4L4QAWCSsG\nAQQB2kcPAQEHQAVz92npo1nE5o4Gnacmj3kMXg67YGigJzKVL7JqtkifiHgEKBYK\nACAWIQROtFPOXZwHT+ZvRBTMqLGr2s7GmwUCXjS/gAIdAAAKCRDMqLGr2s7Gm9/+\nAQDl3w7W9KtPh4fujsaWfsHfQSghjpX4ecO0H12MseSjWQEA2jU2A3KtOXXcUG+t\nRa8DbCqoSZUDPbsAPQjii56P0AiJAQsEGBYKADwWIQROtFPOXZwHT+ZvRBTMqLGr\n2s7GmwUCXgvhABsUgAAAAAAEAA5tYW51MiwyLjUrMS4xMiwyLDICGwIAgQkQzKix\nq9rOxpt2IAQZFgoAHRYhBMyZTU7NBdvTDag6VjaR0Y77TSXDBQJeC+EAAAoJEDaR\n0Y77TSXDAbsA/07BtLOmaty4tN6siLaikDrvIdhS+T7WAfF2EzWl3wIuAQCWgCFJ\nva1iijR+suS4siQL7zfwLLBnZGG1HymIaeoNB5tSAQCie4iA8M9jZAlIxY8F9mmE\ndEGJkpaCinQ4Q744zTJKMgD9HDxZ2bp9ZcvKEszs/h+AVx0qx/GiufFDPwUUJp16\nQQo=\n=zmA/\n-----END PGP PUBLIC KEY BLOCK-----\n";
    const REVSUBBEFORE_SIG: &[u8] = b"-----BEGIN PGP SIGNATURE-----\n\niJEEABYKADkWIQTMmU1OzQXb0w2oOlY2kdGO+00lwwUCXtRFABsUgAAAAAAEAA5t\nYW51MiwyLjUrMS4xMiwyLDIACgkQNpHRjvtNJcM3iAD/a1LEHJC/MlrZkyE69L9H\nLNVrsxf5+7QyHF2l5CNv/QsA/3Wz6geEtJ35uMRnP6WEpFRWhbWBUCoszw70IEqw\nxFoJ\n=ikdG\n-----END PGP SIGNATURE-----\n";
    const USAGEAFTER_KEYRING: &[u8] = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDMEXgvhABYJKwYBBAHaRw8BAQdADDtHg3HWVhGr2cpdsIg1yZxh4j5Qt1yok8BT\nrctCIr60KFVzYWdlIEFmdGVyIDx1c2FnZWFmdGVyQGV4YW1wbGUuaW52YWxpZD6I\nrwQTFgoAVxsUgAAAAAAEAA5tYW51MiwyLjUrMS4xMiwyLDIFCwkIBwICIgIGFQoJ\nCAsCBBYCAwECHgcCF4AWIQQrYW7TCn2lR5lkLvi4wBl3sAorDgUCX+5mAAIbAQAK\nCRC4wBl3sAorDmyPAP0T43IxFRcjQ8+sd++g2t+ctLVHIoz2UuU/QzFFsLnEXAEA\nnLfssjjhWS0BCgqeZf/GiNxgjCn/vPXVNj9BdCy1OQ+IrwQTFgoAVxYhBCthbtMK\nfaVHmWQu+LjAGXewCisOBQJeC+EAGxSAAAAAAAQADm1hbnUyLDIuNSsxLjEyLDIs\nMgIbAwULCQgHAgIiAgYVCgkICwIEFgIDAQIeBwIXgAAKCRC4wBl3sAorDlQlAQCT\ngN5N+sIJcOCgJA8sylN1IRP4TEtG9zoFous1L0HLKQD/ZnMuIE2GON40YQA2joXr\nYXiwpxFGmpm2yZ7I4Imklwk=\n=qjee\n-----END PGP PUBLIC KEY BLOCK-----\n";
    const USAGEAFTER_SIG: &[u8] = b"-----BEGIN PGP SIGNATURE-----\n\niJEEABYKADkWIQQrYW7TCn2lR5lkLvi4wBl3sAorDgUCXtRFABsUgAAAAAAEAA5t\nYW51MiwyLjUrMS4xMiwyLDIACgkQuMAZd7AKKw40mAD/VifK3jezLQjVt+ypj4fS\nk3OGSH3CmbtFO/aLgnwVJqgA+wQ+Pqteu8Pk3S5eRUVqAsy/xj+yZ9PhAHe3Asmi\n2hMA\n=oB/b\n-----END PGP SIGNATURE-----\n";
    const ENCSUB_KEYRING: &[u8] = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQENBF4L4QABCADEg0MzNUoAuQDKcgg9xi4xB88oDLq56obPXWNqiMeFQt46ky11\nDPQASN8f/EkW3T8qKGj29IIHli2qaliOyr7HZhZHg/dJh4H07Bi2oVVfp7KdoNGz\nMivKUR2DRB1P4jCfctWdV9O2kbrrMx//ggBazEFKbwrMurB8eQCnb6ZMtGSekWyP\nw3SfAYIV+kJqgg0KXOnplRSvmuPctPntrz8PI6Nq84ks6fBYWDfLbyYzSE2S3QKf\nK93R7nz14/A8Q/nECUWttCHfxnfsJPVN2WJ5RMMM5TDphqOlhNIfWmoCazkt9vB9\nxmVgKWcSZ8pKlgA2NCHwO6NmWBcKyEKQGowHABEBAAG0H0VuY1N1YiA8ZW5jc3Vi\nQGV4YW1wbGUuaW52YWxpZD6JAW0EEwEIAFcWIQTTwfG9iNquSglfWvdXEV4J2zzr\nbQUCXgvhABsUgAAAAAAEAA5tYW51MiwyLjUrMS4xMiwyLDICGwEFCwkIBwICIgIG\nFQoJCAsCBBYCAwECHgcCF4AACgkQVxFeCds8621Wqwf8CZpEPfrjhYsW/9Y2sxHr\nePLWKpB8tB7CJou0BaRKylAymh4LCTzod03E0LWTcJaxtVLstSykJQepmbrJOiYM\n2EJfp3/PA6ozEe2KFp8zFZ3W/fbVdcYI6AQmwDI72Ds856fwBCFrqTKwMAtU0b98\nBgQIY3lN0M/Uawa7EZbWtjLrh8C8VReGq9aEJZcNd+M18/VpTzQJ/DQxoRUaBGp5\nukw2EmigCV5L5nuXlYRcIYnl6fbRfohKtiWRX/uLJJEigFOiGiQljHTg14cy10D8\nD1EHtrmfHEA2nVjTolzZ/wHs+SZbz8nv8UWYxluvPNB525WKmxLDXwJguW8p7vnm\njrkBDQReC+EAAQgA5yrZhh6sEukJ5MKMnB7TBqaQuUfSbEiOsv1j05MkaHFTmtls\nhz+gf1jR2Iyjsf1PZuHIFMjaQTRkW1Boaoolp6dg3Iv+FuljNfUeC4UodcRRbNhH\n5Q2/2n20cUNJGh0/4fGbobZisdyTAhJI9hyFwI3s+GW72IDPXspBK5hHVj5LAKLg\no2jmtDqrwn8f7Tysdc+i29mbfutOIvg7dhCu7m4C03bML8P4lLn5OicSQsVzEsFu\nZRHtWa987KuM5bPxGotTHAqnibpuv0nlf2JF2f6MWL2Vzl8ZF8R7QNRf7/gijEpK\nlaPEpna0uJyA98MZ3udXiq4kAkVru+aDUgAAbwARAQABiQKIBBgBCAA8GxSAAAAA\nAAQADm1hbnUyLDIuNSsxLjEyLDIsMhYhBNPB8b2I2q5KCV9a91cRXgnbPOttBQJr\nMC7BAhsMAUDAdCAEGQEIAB0WIQTmqnXYtFkj2DAHcHvpBitm8C8J8QUCXgvhAAAK\nCRDpBitm8C8J8ZPdB/4tnO7Da6JxPwWBs3DbfsD2PIfFGNEKl3Jv5fqoGIi4/fmo\nzCvA+L7LY21fQG6ksaOAH0Rz8S7eH3UarL/h0zWUW35mZOmNv0xlDkYE55uPLARz\nODZqMWVVri0MuIDxm/oPVqZSnKI3OMJryRrlv5JZLEHtedI74fQIa9hEvdAHKRoF\ncXfNXeglarmYeEOQVwr8GYBp9/sKnUFE3SL/0knZ1fuPWT9aJFLoJ6Cs380dsGHC\nEbLRBo4wxkfa2PLnwLSzMW+5H+iLtuVrH6WcdSSmx1TeUbsN0lAtX/HM81enTJeh\nw74FZWQr+OBAfS/DaPy+dMPBdR2ZhKRpNtL1xdZACRBXEV4J2zzrbU/kB/9EHC1c\nDlLvKPAgoiCDCjeLeZtUoI/O1Y01nFCqUs3evVAnJGrO4iq0y76ghk1S3BtwoC9Z\n0KU72RZE9tQV03HQ+yM9BNjc4NsU5JBuSOkVyZo2tqdqtBYjElKSFB0205zqOB/D\ng3PlQZC2eI/BLPVHDQUokJ6r0nxSomcfkiM8u8MIM/QdcPeGhIelPJGfZ0kIi0A5\nv8kb512keYPp0L0ZOOoWVxW9AMhC/Lt6WETUGfWWe4MLYzYfz782iUGcX9ptpyE3\n0878legGG312e0zIHJs8IMSxCSmB9M8wC6K95s3zE5MCW+aRfamGlYutpWuGbRfh\nAPj8oMohUGBju6a2\n=BVTC\n-----END PGP PUBLIC KEY BLOCK-----\n";
    const ENCSUB_SIG: &[u8] = b"-----BEGIN PGP SIGNATURE-----\n\niQFPBAABCAA5FiEE5qp12LRZI9gwB3B76QYrZvAvCfEFAl7URQAbFIAAAAAABAAO\nbWFudTIsMi41KzEuMTIsMiwyAAoJEOkGK2bwLwnx1QcIAKtatRLElVmRLYEo/KC2\nK9k4AWJ8RBMRN+q3YGkPFNntqHYO88l6yDvfgZvyiSx8VNBaePgcd/MaXKIkUya5\n+DYNLQT3RXMZOGxfhrmn/Nd743yDtWkc8W3GTAuJpH1gr9JY9+N8B1EU6vHCkMxv\nyDqVfWyppAzHk7PixB3FqdRscRdCy8Vmw5Lp9vZZb8nw++bTE2lurpVnXAOA9Tu4\nBiZkz0gPMW+Q0yAnvngxUVTZ2cRUv4DGT5oVRz37vqBzxxSEd3gHVzN+7Bxc7g8t\nVovxb+E9g+Zha6VWApUWDELC7W71E+iKj4b5WkTPjKzvLX8/DGnth3e2WasKvfF0\nqvA=\n=3YPw\n-----END PGP SIGNATURE-----\n";
    const ENCPRIM_KEYRING: &[u8] = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQENBF4L4QABCACzPhJ5I1GRPl6NhB3A3EToZlxjO5/wUfEefdGwiNPWDYEFtzfF\nI7sn/IUftYVmk+JIT1cZoosn/1AslaOqBsbjYhEgBhA5eThzukOtCXJBkWUElDuS\nchnKPRdsx6oJ4COTJAdF5/Q9DN6y9a9RPSKSrJZlDbr1w5moO5yyb213MvTi55Tq\n1AxgOYQ9iZZ3G2bE99iQb116FEqQiQVjjVmLS8RFXy5RB+RZeg4jyrw4bjE553kK\nuWL8hWVPeIeG39he0L5BuOjCvlavNycEl9VIyAiDw7gqPrc/IW5aQ62Q6TLnIRvj\nUQ/KC/Ohxf/Of8XLcxi9Ml7dHi9Oe1/IP/o1ABEBAAG0GUVuYyA8ZW5jQGV4YW1w\nbGUuaW52YWxpZD6JAW0EEwEIAFcbFIAAAAAABAAObWFudTIsMi41KzEuMTIsMiwy\nBQsJCAcCAiICBhUKCQgLAgQWAgMBAh4HAheAFiEEbLt9BMVGTj8BHYMYP4l71Tv5\nzZMFAmswLsICGw0ACgkQP4l71Tv5zZPhugf+M5xxOqkNls547lygr+NjhMXfGmyb\nR6Pp1QhCeFELUdi7ZbfTT44vJ1puMuAcNISUMck+CjSUqyf6+FlVm2pVJdZJ0/rz\nXx7ry0OaeTTlTZu3f97KFkuk/zfT92Kdy2YV6QtU6KTiIahlcB1/ZAQEpAmOszvU\nHU6c7nSfSxFGavX06UenhY6HE4KOVxnlswdLCmEg6KtseGs4X9kJtbVXTvFKC6Nz\nfRybrv2kStgL8TkI+6I2dhAtFQxOPsjMAaZOiM1mjh0iqR0TRhxLDYRnwKaJ7HrH\nLeBaw3sI96tGXeSPVHS2UI5wAZfNyrz8Gq/gtZKNTMaPmaOcP9AoVSGkFg==\n=3jCO\n-----END PGP PUBLIC KEY BLOCK-----\n";
    const ENCPRIM_SIG: &[u8] = b"-----BEGIN PGP SIGNATURE-----\n\niQFPBAABCAA5FiEEbLt9BMVGTj8BHYMYP4l71Tv5zZMFAl7URQAbFIAAAAAABAAO\nbWFudTIsMi41KzEuMTIsMiwyAAoJED+Je9U7+c2TM6kH/3kxWWT6fdsekRSgNNOU\nFmX/FaxpIIoogX2GUcl5KZWxvAeplkrZs51/6Uq+K+x0BLknx2v899DoaRQv4Oah\nGCgNDjh8B+OFrSn8evqO4z7y4ITtHUjgtIghQ73sBU7KKW3AK92ZY57dINwIEbZ0\neB20FP2KvK/rpWUnR3qnElA8X7J8tG4kLRC6yBtNeD/dwFuYY72aSZPyY/f+k8tU\nstamJBi211CU7NIRqjPgthsgJtF5TC5h6YSqd8Cu49mTGHUENjBgDeHKxzPgYf4a\nm0tG/Bwps4Kuj2ol05qaBg0smz3T0u6njm0zp11PjOz9WfugEgH5FLl4kO4GUq21\nlzo=\n=t6hl\n-----END PGP SIGNATURE-----\n";
    const THIRDPARTY_KEYRING: &[u8] = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDMEXgvhABYJKwYBBAHaRw8BAQdAgThHl/GtPWQM8pcR935n3i/JSlQAQ5/QC/ES\nxP0ELIe0G01haW4gPG1haW5AZXhhbXBsZS5pbnZhbGlkPoivBBMWCgBXFiEED/vF\nfyUWSn4X8ik5ca3lEbk1Q8AFAl4L4QAbFIAAAAAABAAObWFudTIsMi41KzEuMTIs\nMiwyAhsDBQsJCAcCAiICBhUKCQgLAgQWAgMBAh4HAheAAAoJEHGt5RG5NUPA+O8A\n/3EdHGApnKB2NSX+Zz6LQNVCE9eLj/22d7Cf/Ht+F4iJAP4i0LYOcF+WT7PoRaiw\nOrQYTmRHdoszkYL5l4DXCJA+AYh1BBAWCgAdFiEEoFFsQ6JE0RDyAZ/xAKikCJGH\nDCkFAl7URQAACgkQAKikCJGHDCkojwD+Od/8GwQ+vH9o2nPe3/PGcUTmooPDTGxN\nOjfbxTNIRIoA/i2+yjpCmD9DEY2g1fzSUs/kRXPEPGJ/M5ZYtC0VKTUK\n=10cD\n-----END PGP PUBLIC KEY BLOCK-----\n";
    const THIRDPARTY_SIG: &[u8] = b"-----BEGIN PGP SIGNATURE-----\n\niJEEABYKADkWIQQP+8V/JRZKfhfyKTlxreURuTVDwAUCXtRFABsUgAAAAAAEAA5t\nYW51MiwyLjUrMS4xMiwyLDIACgkQca3lEbk1Q8A9qgD+N+HjDQJ0Rl1gx++ahnYm\n8cb4sNuJZDUB+1uW9qfMzFkA/j7QApa/vY78bOzcCh9dW6mntllp+YNTJ2EckiNH\nG8MG\n=Njou\n-----END PGP SIGNATURE-----\n";

    #[test]
    fn signing_component_validity_at_signature_time() {
        // Revoked at or before signing and encryption-only
        // signing components refuse, primary and subkey
        // alike, even though the signature itself verifies
        // cryptographically.
        for (sig, keyring) in [
            (REVPRIM_SIG, REVPRIM_KEYRING),
            (REVSUBBEFORE_SIG, REVSUBBEFORE_KEYRING),
            (ENCPRIM_SIG, ENCPRIM_KEYRING),
            (ENCSUB_SIG, ENCSUB_KEYRING),
        ] {
            let files = [
                ("src.tar.gz", PAYLOAD),
                ("src.tar.gz.asc", sig),
                ("foo.keyring", keyring),
            ];
            assert_eq!(rules(&files), ["signature-invalid"], "{:?}", rules(&files));
        }
        // Expired at signing verifies with a warning, never
        // an error, primary and subkey alike: stock
        // `gpg --verify` exits 0 on a good signature made
        // with a lapsed key.
        for (sig, keyring) in [(EXPPRIM_SIG, EXPPRIM_KEYRING), (EXPSUB_SIG, EXPSUB_KEYRING)] {
            let files = [
                ("src.tar.gz", PAYLOAD),
                ("src.tar.gz.asc", sig),
                ("foo.keyring", keyring),
            ];
            assert!(rules(&files).is_empty(), "{:?}", rules(&files));
            let findings =
                ByteContentValidator.validate(&view(&files), None, ValidationCtx::default());
            assert_eq!(findings.len(), 1, "{findings:?}");
            assert_eq!(findings[0].severity, Severity::Warning);
            assert_eq!(findings[0].rule, "signature-expired-key");
            assert!(skipped(&files).is_empty());
        }
        // Valid at signature time passes: a signing subkey
        // under a certify-only primary, a primary expired
        // only after signing, a primary or subkey revoked
        // only after signing, a sign flag removed only after
        // signing with the older self-signature retained,
        // and a keyring carrying a third-party certification
        // beside the self-signature. Later expiry, revocation,
        // or usage change does not retroactively invalidate
        // a signature made while the component was valid.
        for (sig, keyring) in [
            (VALIDSUB_SIG, VALIDSUB_KEYRING),
            (VALIDATSIG_SIG, VALIDATSIG_KEYRING),
            (REVPRIMAFTER_SIG, REVPRIMAFTER_KEYRING),
            (REVSUB_SIG, REVSUB_KEYRING),
            (USAGEAFTER_SIG, USAGEAFTER_KEYRING),
            (THIRDPARTY_SIG, THIRDPARTY_KEYRING),
        ] {
            let files = [
                ("src.tar.gz", PAYLOAD),
                ("src.tar.gz.asc", sig),
                ("foo.keyring", keyring),
            ];
            assert!(rules(&files).is_empty(), "{:?}", rules(&files));
            assert!(skipped(&files).is_empty());
        }
    }

    #[test]
    fn clearsigned_without_signatures_refuses() {
        // A signature block with no signature packet in it
        // verifies vacuously; it refuses instead of passing.
        let empty: &[u8] = b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\ntext\n-----BEGIN PGP SIGNATURE-----\n\n=twTO\n-----END PGP SIGNATURE-----\n";
        let files = [("notes.asc", empty), ("foo.keyring", ED_KEYRING)];
        assert_eq!(rules(&files), ["signature-unparsable"]);
    }

    #[test]
    fn secret_packet_refusals_never_echo_secret_material() {
        // A dummy secret-key packet (public bytes 0x11,
        // secret bytes 0xaa, not a real key) inside a
        // clearsigned signature block, a detached signature
        // block, or a public key block refuses with a generic
        // message: the pgp parser error debug-echoes the
        // parsed secret parameters, and finding messages flow
        // into reports and logs, so no refusal may embed it.
        const BODY: &str = "\nlFgEZVPxABYJKwYBBAHaRw8BAQdAERERERERERERERERERERERERERERERERERER\nEREREREAAQCqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqhVB\n=kxxE\n";
        let clearsigned = format!(
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\npayload bytes for signature tests\n-----BEGIN PGP SIGNATURE-----\n{BODY}-----END PGP SIGNATURE-----\n"
        )
        .into_bytes();
        let detached =
            format!("-----BEGIN PGP SIGNATURE-----\n{BODY}-----END PGP SIGNATURE-----\n")
                .into_bytes();
        let keyring = format!(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n{BODY}-----END PGP PUBLIC KEY BLOCK-----\n"
        )
        .into_bytes();
        let assert_generic = |files: &[(&str, &[u8])], rule: &str| {
            let findings =
                ByteContentValidator.validate(&view(files), None, ValidationCtx::default());
            assert_eq!(findings.len(), 1, "{findings:?}");
            assert_eq!(findings[0].rule, rule);
            assert!(
                !findings[0].message.contains("secret_params"),
                "{}",
                findings[0].message
            );
            assert!(
                !findings[0].message.contains("Plain("),
                "{}",
                findings[0].message
            );
        };
        assert_generic(
            &[("notes.asc", &clearsigned), ("foo.keyring", ED_KEYRING)],
            "signature-unparsable",
        );
        assert_generic(
            &[
                ("src.tar.gz", PAYLOAD),
                ("src.tar.gz.asc", &detached),
                ("foo.keyring", ED_KEYRING),
            ],
            "signature-unparsable",
        );
        assert_generic(&[("foo.keyring", &keyring)], "keyring-unparsable");
    }

    #[test]
    fn private_key_material_refuses() {
        // Private/secret armor in a keyring or signature
        // file, beside a valid block or alone, is an error
        // finding, never an unjudged skip.
        let private: &[u8] =
            b"-----BEGIN PGP PRIVATE KEY BLOCK-----\nabc\n-----END PGP PRIVATE KEY BLOCK-----\n";
        let mut mixed = ED_KEYRING.to_vec();
        mixed.extend_from_slice(private);
        for (name, bytes) in [
            ("foo.keyring", private.to_vec()),
            ("foo.keyring", mixed),
            ("src.tar.gz.asc", private.to_vec()),
            (
                "foo.keyring",
                b"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n"
                    .to_vec(),
            ),
            (
                "foo.keyring",
                b"untrusted comment: minisign encrypted secret key\nabc\n".to_vec(),
            ),
            (
                "src.tar.gz.minisig",
                b"untrusted comment: minisign secret key\nabc\n".to_vec(),
            ),
        ] {
            assert_eq!(rules(&[(name, &bytes)]), ["private-key-material"], "{name}");
            assert!(skipped(&[(name, &bytes)]).is_empty(), "{name}");
        }
        // A secret-key packet trailing a binary public
        // keyring is material outside the public keys: the
        // parser stops there without an error, the exact
        // length check refuses. The packet here is a
        // synthetic header and body, not key material.
        let mut binary = Vec::new();
        {
            use pgp::composed::Deserializable as _;
            use pgp::ser::Serialize as _;
            let (many, _headers) =
                pgp::composed::SignedPublicKey::from_armor_many(ED_KEYRING).unwrap();
            for key in many {
                key.unwrap().to_writer(&mut binary).unwrap();
            }
        }
        // The binary public keyring parses: the only
        // refusal is the missing signature half.
        assert_eq!(
            rules(&[("foo.keyring", &binary)]),
            ["keyring-without-signature"]
        );
        binary.extend_from_slice(&[0x94, 0x03, 0x04, 0x00, 0x00, 0x00]);
        assert_eq!(rules(&[("foo.keyring", &binary)]), ["keyring-unparsable"]);
    }

    #[test]
    fn detached_signatures_verify_against_the_keyring() {
        // Armored Ed25519, binary Ed25519, and armored RSA
        // detached signatures over the payload all verify.
        for (sig_name, sig, keyring) in [
            ("src.tar.gz.asc", ED_SIG_ASC, ED_KEYRING),
            ("src.tar.gz.sig", ED_SIG_BIN, ED_KEYRING),
            ("src.tar.gz.asc", RSA_SIG_ASC, RSA_KEYRING),
        ] {
            let files = [
                ("src.tar.gz", PAYLOAD),
                (sig_name, sig),
                ("foo.keyring", keyring),
            ];
            assert!(rules(&files).is_empty(), "{sig_name}: {:?}", rules(&files));
            assert!(skipped(&files).is_empty(), "{sig_name}");
        }
        // A keyring concatenating both keys verifies either
        // signature: every armor block is parsed, not only the
        // first.
        let mut multi = ED_KEYRING.to_vec();
        multi.extend_from_slice(RSA_KEYRING);
        let files: [(&str, &[u8]); 3] = [
            ("src.tar.gz", PAYLOAD),
            ("src.tar.gz.asc", RSA_SIG_ASC),
            ("foo.keyring", &multi),
        ];
        assert!(rules(&files).is_empty(), "{:?}", rules(&files));
        // A clearsigned message verifies over its embedded
        // text with no sibling payload file.
        let files = [("notes.asc", CLEARSIGNED), ("foo.keyring", ED_KEYRING)];
        assert!(rules(&files).is_empty(), "{:?}", rules(&files));
    }

    #[test]
    fn keyring_text_around_armor_is_skipped() {
        // The `gpg --list-keys` listing documenting the key
        // before (and text after) the armored block: stock
        // `gpg --import` skips it, and the signature then
        // verifies against the key inside.
        let mut keyring = b"pub   ed25519 2026-01-01 [SC]\n      ABCD\nuid           [ unknown] Test Signer <test@example.invalid>\n\n".to_vec();
        keyring.extend_from_slice(ED_KEYRING);
        keyring.extend_from_slice(b"exported for the package keyring\n");
        let files: [(&str, &[u8]); 3] = [
            ("src.tar.gz", PAYLOAD),
            ("src.tar.gz.asc", ED_SIG_ASC),
            ("foo.keyring", &keyring),
        ];
        assert!(rules(&files).is_empty(), "{:?}", rules(&files));
        assert!(skipped(&files).is_empty());
        // An armor block of another type is not documenting
        // text: a signature block beside the key block, and
        // binary bytes around the armor, still refuse.
        let mut mixed = ED_KEYRING.to_vec();
        mixed.extend_from_slice(ED_SIG_ASC);
        assert_eq!(rules(&[("foo.keyring", &mixed)]), ["keyring-unparsable"]);
        let mut binary = vec![0x94, 0x03, 0x04, 0x00];
        binary.extend_from_slice(ED_KEYRING);
        assert_eq!(rules(&[("foo.keyring", &binary)]), ["keyring-unparsable"]);
        // Control bytes are not documenting text either.
        let mut control = b"listing\x00\x07\n".to_vec();
        control.extend_from_slice(ED_KEYRING);
        assert_eq!(rules(&[("foo.keyring", &control)]), ["keyring-unparsable"]);
        // Text around a signature block stays refused:
        // only the keyring carries documenting text.
        let mut sig = b"signature for src.tar.gz\n".to_vec();
        sig.extend_from_slice(ED_SIG_ASC);
        let files: [(&str, &[u8]); 3] = [
            ("src.tar.gz", PAYLOAD),
            ("src.tar.gz.asc", &sig),
            ("foo.keyring", ED_KEYRING),
        ];
        assert_eq!(rules(&files), ["signature-unparsable"]);
    }

    #[test]
    fn compressed_payload_forms_verify() {
        use std::io::Write as _;
        // A signature over the uncompressed tarball beside
        // only a compressed form of it (the kernel.org
        // convention): every form stock tries verifies over
        // the decompressed stream.
        let mut gz = Vec::new();
        flate2::write::GzEncoder::new(&mut gz, flate2::Compression::default())
            .write_all(PAYLOAD)
            .unwrap();
        let mut bz2 = Vec::new();
        bzip2::write::BzEncoder::new(&mut bz2, bzip2::Compression::default())
            .write_all(PAYLOAD)
            .unwrap();
        let mut xz = Vec::new();
        liblzma::write::XzEncoder::new(&mut xz, 6)
            .write_all(PAYLOAD)
            .unwrap();
        let zst = zstd::encode_all(PAYLOAD, 3).unwrap();
        for (name, compressed) in [
            ("src.tar.gz", &gz),
            ("src.tar.bz2", &bz2),
            ("src.tar.xz", &xz),
            ("src.tar.zst", &zst),
        ] {
            let files: [(&str, &[u8]); 3] = [
                (name, compressed),
                ("src.tar.sign", ED_SIG_BIN),
                ("foo.keyring", ED_KEYRING),
            ];
            assert!(rules(&files).is_empty(), "{name}: {:?}", rules(&files));
            assert!(skipped(&files).is_empty(), "{name}");
            // The loader derivation carries the compressed
            // form, so remote views judge the same bytes.
            assert_eq!(
                signed_payload_names([name, "src.tar.sign", "foo.keyring"]),
                HashSet::from([name.to_string()]),
                "{name}"
            );
        }
        // A tampered compressed form, a corrupt stream, and
        // a second compressed form that does not verify
        // beside one that does all refuse.
        let mut tampered = Vec::new();
        flate2::write::GzEncoder::new(&mut tampered, flate2::Compression::default())
            .write_all(b"tampered payload\n")
            .unwrap();
        let files: [(&str, &[u8]); 3] = [
            ("src.tar.gz", &tampered),
            ("src.tar.sign", ED_SIG_BIN),
            ("foo.keyring", ED_KEYRING),
        ];
        assert_eq!(rules(&files), ["signature-invalid"]);
        let files: [(&str, &[u8]); 3] = [
            ("src.tar.xz", b"not an xz stream".as_slice()),
            ("src.tar.sign", ED_SIG_BIN),
            ("foo.keyring", ED_KEYRING),
        ];
        assert_eq!(rules(&files), ["signature-invalid"]);
        let files: [(&str, &[u8]); 4] = [
            ("src.tar.gz", &gz),
            ("src.tar.xz", &tampered),
            ("src.tar.sign", ED_SIG_BIN),
            ("foo.keyring", ED_KEYRING),
        ];
        assert_eq!(rules(&files), ["signature-invalid"]);
        // The plain file present is judged alone, like
        // stock: a tampered compressed form beside it is
        // not consulted.
        let files: [(&str, &[u8]); 4] = [
            ("src.tar", PAYLOAD),
            ("src.tar.gz", &tampered),
            ("src.tar.sign", ED_SIG_BIN),
            ("foo.keyring", ED_KEYRING),
        ];
        assert!(rules(&files).is_empty(), "{:?}", rules(&files));
        // A second xz stream behind the signed one is
        // judged, not skipped: concatenated streams verify
        // as the whole decompressed stream, and trailing
        // garbage refuses.
        let mut concat = xz.clone();
        concat.extend_from_slice(&xz);
        let files: [(&str, &[u8]); 3] = [
            ("src.tar.xz", &concat),
            ("src.tar.sign", ED_SIG_BIN),
            ("foo.keyring", ED_KEYRING),
        ];
        assert_eq!(rules(&files), ["signature-invalid"]);
        let mut garbage = xz.clone();
        garbage.extend_from_slice(b"GARBAGE");
        let files: [(&str, &[u8]); 3] = [
            ("src.tar.xz", &garbage),
            ("src.tar.sign", ED_SIG_BIN),
            ("foo.keyring", ED_KEYRING),
        ];
        assert_eq!(rules(&files), ["signature-invalid"]);
        // Case-variant spellings of one compressed form are
        // all judged.
        let files: [(&str, &[u8]); 4] = [
            ("SRC.TAR.GZ", &gz),
            ("src.tar.gz", &tampered),
            ("src.tar.sign", ED_SIG_BIN),
            ("foo.keyring", ED_KEYRING),
        ];
        assert_eq!(rules(&files), ["signature-invalid"]);
        // No form present still refuses.
        let files: [(&str, &[u8]); 2] = [("src.tar.sign", ED_SIG_BIN), ("foo.keyring", ED_KEYRING)];
        assert_eq!(rules(&files), ["signature-without-file"]);
    }

    #[test]
    fn old_key_without_key_flags_signs_by_algorithm() {
        // A 2002 DSA keyring (the atool shape): the
        // self-signature and the ElGamal subkey binding
        // carry no key-flags subpacket at all. Usage is
        // inferred from the algorithm like `gpg --verify`:
        // the DSA primary may sign, the ElGamal subkey may
        // not.
        const OLD_KEYRING: &[u8] = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nVersion: GnuPG v1.4.0 (GNU/Linux)\n\nmQGiBD26vZ8RBADxhiag5yHg/j0JsbDBQatKmRiSHHb41kFVeCaD8KpS/Mju5sL6\n5L6+J6Oy8dCw3lQxyGQDf32Y36VAxakFUtuXMXtFi1+zSv7Qc1jj2jjW9LU6aqjE\nVRXn4gNc/nC/X1FNo7x7gxiql4XP/7/I5wHrlA0CjmNYVoGtubYQRTtQawCg6Y5p\nDdAqOhjRqKHLvZm5Ae6YLA8EANkfe7Y98WPsyKwQhtdABjcwcduWMtkmtTcxDJe5\ni/S9LJIowQHdnVYe/9+DTSzxUEKnB0eAJfJjVjZZiV47MqhoEBK6mALPsbO1dX7L\nc1zvBDuXFYxGIon/8mVvLJbtEKM8XWHqZ4nXQyrLfTShNjHgFBjSY6vk1yp3EHgp\npmWWBACSK89tjMwuC0CXj2Y6/wpCMsCTM2ua7EWFJiy+dymBJV2NyuDku+Re3f8E\nvikxLLIU9ZepG8S5ZEyCzr7FJm76wTxT/gFqoSEQiQ8x+Gw8K/cA/BwtlIdROETL\nH3gvzIPX0UqpZT4UwfXeWa64pdLxEMax3CN+PWAu/BOKrBl+KbQjT3NrYXIgTGls\namVibGFkIDxvc2thckBvc2subWluZS5udT6IWQQTEQIAGQUCPbq9nwQLBwMCAxUC\nAwMWAgECHgECF4AACgkQiqrDDnCI78vWMACggiwTN/hX4sJk8ffN3m92do+4+aEA\nnilW3ULXhadQ4M0Woo4Ju8ZLbPCGuQENBD26vaAQBACmW9c8Py0btI9HaAu9Ukn0\n5riDhUbMO0rEOlFnlYowDvf7DnEBxugK1VFO186BHcqjABVQ6DNso43i1DdAzv0G\nyTtymchMbYmKVJnZ4UosOChjCzqCKpebd/8l0UBx/D6YhQw/2+a6fNmimT8ni+5G\n6opuuhfO2uh1lwUSt+dRWwADBQP/bplOnC5i8OqRusOx00d+VtCrQ5PI018w3B1C\nSE+XE4s6kdAy5u1v4qe4d9AZ+0dMYRjjwXXSyKR8FrIHH2WcYrEK7x8WvTXrzVN9\nJ6/zA0jbX6vd3H3HlhrZg3MXcRC2lyg5sJVQnavaOu66csGd/z+k+nSXx2XB9lbe\ne57SUPCIRgQYEQIABgUCPbq9oAAKCRCKqsMOcIjvy4JjAKCRYf/topoEBws5Vn+m\nJiMwpUzwzgCcDLTrpZUQfL9uJjXvMgL12Bh77ls=\n=61Ex\n-----END PGP PUBLIC KEY BLOCK-----\n";
        let keys = parse_pgp_keys(OLD_KEYRING).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(
            primary_state_at(&keys[0], 1_333_390_460),
            Some((true, false))
        );
        assert_eq!(keys[0].public_subkeys.len(), 1);
        assert_eq!(
            subkey_signing_valid_at(&keys[0], &keys[0].public_subkeys[0], 1_333_390_460),
            None
        );
    }

    #[test]
    fn tampered_wrong_key_and_truncated_signatures_refuse() {
        // Tampered payload.
        let files = [
            ("src.tar.gz", b"tampered payload\n".as_slice()),
            ("src.tar.gz.asc", ED_SIG_ASC),
            ("foo.keyring", ED_KEYRING),
        ];
        assert_eq!(rules(&files), ["signature-invalid"]);
        // Signature by a key the keyring does not carry.
        let files = [
            ("src.tar.gz", PAYLOAD),
            ("src.tar.gz.asc", RSA_SIG_ASC),
            ("foo.keyring", ED_KEYRING),
        ];
        assert_eq!(rules(&files), ["signature-invalid"]);
        // Truncated binary signature does not parse.
        let files = [
            ("src.tar.gz", PAYLOAD),
            ("src.tar.gz.sig", &ED_SIG_BIN[..40]),
            ("foo.keyring", ED_KEYRING),
        ];
        assert_eq!(rules(&files), ["signature-unparsable"]);
        // Armored junk in signature shape does not parse.
        let files = [
            ("src.tar.gz", PAYLOAD),
            (
                "src.tar.gz.asc",
                b"-----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP SIGNATURE-----\n".as_slice(),
            ),
            ("foo.keyring", ED_KEYRING),
        ];
        assert_eq!(rules(&files), ["signature-unparsable"]);
        // Tampered clearsigned text.
        let tampered = String::from_utf8_lossy(CLEARSIGNED)
            .replace("payload bytes", "tampered bytes")
            .into_bytes();
        let files: [(&str, &[u8]); 2] = [("notes.asc", &tampered), ("foo.keyring", ED_KEYRING)];
        assert_eq!(rules(&files), ["signature-invalid"]);
    }

    #[test]
    fn keyring_count_and_pair_absence_refuse() {
        // More than one keyring refuses, reported once.
        let files = [
            ("src.tar.gz", PAYLOAD),
            ("src.tar.gz.asc", ED_SIG_ASC),
            ("a.keyring", ED_KEYRING),
            ("b.keyring", RSA_KEYRING),
        ];
        assert_eq!(rules(&files), ["keyring-multiple"]);
        // Half a pair refuses, either way round: a signature
        // with no keyring verifies against nothing, and a
        // keyring with no signature verifies nothing. Every
        // signature suffix is the same half.
        for (name, sig) in [
            ("src.tar.gz.asc", ED_SIG_ASC),
            ("src.tar.gz.sig", ED_SIG_BIN),
            ("src.tar.sign", ED_SIG_BIN),
            (
                "src.tar.gz.minisig",
                b"untrusted comment: signature from minisign secret key\nAAAA\n".as_slice(),
            ),
            ("notes.asc", CLEARSIGNED),
            ("SRC.TAR.GZ.ASC", ED_SIG_ASC),
        ] {
            let files = [("src.tar.gz", PAYLOAD), (name, sig)];
            let findings =
                ByteContentValidator.validate(&view(&files), None, ValidationCtx::default());
            assert_eq!(findings.len(), 1, "{name}: {findings:?}");
            assert_eq!(findings[0].severity, Severity::Error, "{name}");
            assert_eq!(findings[0].rule, "signature-without-keyring", "{name}");
        }
        let files = [("src.tar.gz", PAYLOAD), ("foo.keyring", ED_KEYRING)];
        let findings = ByteContentValidator.validate(&view(&files), None, ValidationCtx::default());
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].severity, Severity::Error);
        assert_eq!(findings[0].rule, "keyring-without-signature");
        // Case-variant keyring spelling is the same half, and
        // several tarballs beside one keyring still report
        // the missing signature once.
        let files = [
            ("src.tar.gz", PAYLOAD),
            ("other.tar.xz", PAYLOAD),
            ("FOO.KEYRING", ED_KEYRING),
        ];
        assert_eq!(rules(&files), ["keyring-without-signature"]);
        // Neither half present is not judged: an unsigned
        // package carries no pair to complete.
        assert!(rules(&[("src.tar.gz", PAYLOAD)]).is_empty());
        // A valid pair beside a second, unsigned tarball
        // passes: which sources upstream signs is not a
        // judgement this byte view carries.
        let files = [
            ("src.tar.gz", PAYLOAD),
            ("src.tar.gz.asc", ED_SIG_ASC),
            ("other.tar.xz", PAYLOAD),
            ("foo.keyring", ED_KEYRING),
        ];
        assert!(rules(&files).is_empty(), "{:?}", rules(&files));
        // The missing signature is a listing fact: it
        // refuses even when the view carries no keyring
        // bytes to parse.
        let view = EffectivePackage::new(vec![
            ("src.tar.gz".to_string(), String::new()),
            ("foo.keyring".to_string(), String::new()),
        ]);
        let findings = ByteContentValidator.validate(&view, None, ValidationCtx::default());
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].severity, Severity::Error);
        assert_eq!(findings[0].rule, "keyring-without-signature");
        assert!(
            ByteContentValidator
                .skipped(&view, None, ValidationCtx::default())
                .is_empty()
        );
        // A keyring already refusing on its own shape or
        // count reports that refusal alone, not the missing
        // signature beside it.
        let files = [("a.keyring", ED_KEYRING), ("b.keyring", RSA_KEYRING)];
        assert_eq!(rules(&files), ["keyring-multiple"]);
        // A keyring whose shape this check cannot classify
        // still refuses on the missing signature alone: the
        // keyring name is half a pair whatever its bytes
        // turn out to carry.
        let message: &[u8] = b"-----BEGIN PGP MESSAGE-----\nabc\n-----END PGP MESSAGE-----\n";
        assert_eq!(
            rules(&[("foo.keyring", message)]),
            ["keyring-without-signature"]
        );
        // The mirror half: a signature with no keyring
        // refuses on the listing alone, even when the
        // signature outcome is unjudged — bytes the view
        // does not carry, a complete block of a type this
        // check does not classify, or an `.asc` carrying no
        // armor at all. The signature name is half a pair
        // whatever its bytes turn out to carry.
        let view = EffectivePackage::new(vec![
            ("src.tar.gz".to_string(), String::new()),
            ("src.tar.gz.asc".to_string(), String::new()),
        ]);
        let findings = ByteContentValidator.validate(&view, None, ValidationCtx::default());
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].severity, Severity::Error);
        assert_eq!(findings[0].rule, "signature-without-keyring");
        assert!(
            ByteContentValidator
                .skipped(&view, None, ValidationCtx::default())
                .is_empty()
        );
        for bytes in [message, b"\x89\x01\x02".as_slice()] {
            let files = [("src.tar.gz.asc", bytes)];
            assert_eq!(rules(&files), ["signature-without-keyring"]);
            assert!(skipped(&files).is_empty());
        }
        // Every signature half refuses, not only the first:
        // a judged signature beside an unjudged one reports
        // the missing keyring for both.
        let files = [
            ("src.tar.gz.asc", ED_SIG_ASC),
            ("other.tar.gz.asc", message),
        ];
        assert_eq!(
            rules(&files),
            ["signature-without-keyring", "signature-without-keyring"]
        );
        assert!(skipped(&files).is_empty());
        // A signature already refusing on its own shape
        // reports that refusal alone, not the missing
        // keyring beside it.
        assert_eq!(rules(&[("src.tar.gz.asc", b"")]), ["signature-empty"]);
        assert_eq!(
            rules(&[(
                "src.tar.gz.asc",
                b"-----BEGIN PGP SIGNATURE-----\nabc\n".as_slice()
            )]),
            ["signature-truncated"]
        );
        assert_eq!(
            rules(&[(
                "src.tar.gz.asc",
                b"-----BEGIN PGP PRIVATE KEY BLOCK-----\nabc\n-----END PGP PRIVATE KEY BLOCK-----\n"
                    .as_slice()
            )]),
            ["private-key-material"]
        );
        // A signature for a file not in the package refuses.
        let files = [("src.tar.gz.asc", ED_SIG_ASC), ("foo.keyring", ED_KEYRING)];
        assert_eq!(rules(&files), ["signature-without-file"]);
        // Signed bytes the view does not carry report skipped.
        let view = EffectivePackage::new(vec![
            ("src.tar.gz".to_string(), String::new()),
            ("src.tar.gz.asc".to_string(), String::new()),
            ("foo.keyring".to_string(), String::new()),
        ])
        .with_file_bytes([
            ("src.tar.gz.asc".to_string(), ED_SIG_ASC.to_vec()),
            ("foo.keyring".to_string(), ED_KEYRING.to_vec()),
        ]);
        let lines = ByteContentValidator.skipped(&view, None, ValidationCtx::default());
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("src.tar.gz"), "{lines:?}");
    }

    #[test]
    fn minisign_signatures_verify_against_the_keyring() {
        // The minisign-verify crate's documented test vector:
        // payload `test`, prehashed Ed25519.
        const KEY: &[u8] =
            b"untrusted comment: minisign public key\nRWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3\n";
        const SIG: &[u8] = b"untrusted comment: signature from minisign secret key\nRUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=\ntrusted comment: timestamp:1633700835\tfile:test\tprehashed\nwLMDjy9FLAuxZ3q4NlEvkgtyhrr0gtTu6KC4KBJdITbbOeAi1zBIYo0v4iTgt8jJpIidRJnp94ABQkJAgAooBQ==\n";
        let files = [
            ("src.tar.gz", b"test".as_slice()),
            ("src.tar.gz.minisig", SIG),
            ("foo.keyring", KEY),
        ];
        assert!(rules(&files).is_empty(), "{:?}", rules(&files));
        let files = [
            ("src.tar.gz", b"tampered".as_slice()),
            ("src.tar.gz.minisig", SIG),
            ("foo.keyring", KEY),
        ];
        assert_eq!(rules(&files), ["signature-invalid"]);
        let files = [
            ("src.tar.gz", b"test".as_slice()),
            ("src.tar.gz.minisig", b"not a minisign signature".as_slice()),
            ("foo.keyring", KEY),
        ];
        assert_eq!(rules(&files), ["signature-unparsable"]);
    }

    #[test]
    fn trailing_and_corrupt_material_refuses() {
        // Junk behind a valid armored signature.
        let mut sig = ED_SIG_ASC.to_vec();
        sig.extend_from_slice(b"trailing junk\n");
        let files: [(&str, &[u8]); 3] = [
            ("src.tar.gz", PAYLOAD),
            ("src.tar.gz.asc", &sig),
            ("foo.keyring", ED_KEYRING),
        ];
        assert_eq!(rules(&files), ["signature-unparsable"]);
        // A second, invalid signature behind a valid first.
        let mut sig = ED_SIG_ASC.to_vec();
        sig.extend_from_slice(RSA_SIG_ASC);
        let files: [(&str, &[u8]); 3] = [
            ("src.tar.gz", PAYLOAD),
            ("src.tar.gz.asc", &sig),
            ("foo.keyring", ED_KEYRING),
        ];
        assert_eq!(rules(&files), ["signature-invalid"]);
        // Binary garbage behind a valid binary signature.
        let mut sig = ED_SIG_BIN.to_vec();
        sig.extend_from_slice(b"\x89\x01\x02garbage");
        let files: [(&str, &[u8]); 3] = [
            ("src.tar.gz", PAYLOAD),
            ("src.tar.gz.sig", &sig),
            ("foo.keyring", ED_KEYRING),
        ];
        assert_eq!(rules(&files), ["signature-unparsable"]);
        // A corrupt second key block refuses the keyring.
        let mut keyring = ED_KEYRING.to_vec();
        keyring.extend_from_slice(
            b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n-----END PGP PUBLIC KEY BLOCK-----\n",
        );
        let files: [(&str, &[u8]); 3] = [
            ("src.tar.gz", PAYLOAD),
            ("src.tar.gz.asc", ED_SIG_ASC),
            ("foo.keyring", &keyring),
        ];
        assert_eq!(rules(&files), ["keyring-unparsable"]);
        // The `.sign` suffix verifies like `.sig`.
        let files = [
            ("src.tar.gz", PAYLOAD),
            ("src.tar.gz.sign", ED_SIG_BIN),
            ("foo.keyring", ED_KEYRING),
        ];
        assert!(rules(&files).is_empty(), "{:?}", rules(&files));
    }

    #[test]
    fn multiple_keyrings_refuse_even_when_unjudged() {
        // First keyring carries no bytes in the view: the
        // multiple-keyring refusal still fires.
        let view = EffectivePackage::new(vec![
            ("src.tar.gz".to_string(), String::new()),
            ("src.tar.gz.asc".to_string(), String::new()),
            ("a.keyring".to_string(), String::new()),
            ("b.keyring".to_string(), String::new()),
        ])
        .with_file_bytes([
            ("src.tar.gz".to_string(), PAYLOAD.to_vec()),
            ("src.tar.gz.asc".to_string(), ED_SIG_ASC.to_vec()),
            ("b.keyring".to_string(), ED_KEYRING.to_vec()),
        ]);
        let findings = ByteContentValidator.validate(&view, None, ValidationCtx::default());
        assert_eq!(
            findings
                .iter()
                .map(|finding| finding.rule)
                .collect::<Vec<_>>(),
            ["keyring-multiple"]
        );
    }

    #[test]
    fn signed_payload_names_derives_listed_payloads_only() {
        // Every detached-signature suffix derives its payload
        // when the payload is listed, case-insensitively, with
        // the payload's own case kept; a signature whose
        // payload is absent, a bare suffix, and a keyring
        // derive nothing.
        let names = [
            "src.tar.gz",
            "src.tar.gz.asc",
            "src.tar.gz.minisig",
            "Other.tar.gz.SIG",
            "Other.tar.gz",
            "missing.tar.gz.sign",
            ".asc",
            "foo.keyring",
            "foo.spec",
        ];
        assert_eq!(
            signed_payload_names(names),
            HashSet::from(["src.tar.gz".to_string(), "Other.tar.gz".to_string()])
        );
        // The payload name is the signature name minus the
        // suffix, matched against the listing exactly.
        assert_eq!(
            signed_file_name("src.tar.gz.minisig"),
            Some("src.tar.gz".to_string())
        );
        assert_eq!(signed_file_name("foo.keyring"), None);
        assert_eq!(signed_file_name(".sig"), None);
    }

    #[test]
    fn loader_carries_signed_payload_bytes() {
        // The production path: a package directory loaded with
        // bytes carries the signed payload beside the signature
        // and keyring, including a spec payload, so local
        // verification judges instead of reporting skipped.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("foo.spec"), PAYLOAD).unwrap();
        std::fs::write(dir.path().join("foo.spec.asc"), ED_SIG_ASC).unwrap();
        std::fs::write(dir.path().join("src.tar.gz"), PAYLOAD).unwrap();
        std::fs::write(dir.path().join("src.tar.gz.asc"), ED_SIG_ASC).unwrap();
        std::fs::write(dir.path().join("foo.keyring"), ED_KEYRING).unwrap();
        let (snapshot, bytes) = PackageSnapshot::from_dir_with_bytes(dir.path()).unwrap();
        assert_eq!(bytes.get("src.tar.gz").map(Vec::as_slice), Some(PAYLOAD));
        assert_eq!(bytes.get("foo.spec").map(Vec::as_slice), Some(PAYLOAD));
        let view =
            EffectivePackage::new(snapshot.files.into_iter().collect()).with_file_bytes(bytes);
        assert!(
            ByteContentValidator
                .validate(&view, None, ValidationCtx::default())
                .is_empty()
        );
        assert!(
            ByteContentValidator
                .skipped(&view, None, ValidationCtx::default())
                .is_empty()
        );
    }

    #[test]
    fn one_block_carrying_several_keys_and_signatures() {
        // `gpg --export --armor k1 k2` puts both keys in one
        // block; a two-signer detached signature puts both
        // packets in one block. Every item is parsed and
        // judged, none dropped after the first.
        const ONE_BLOCK_KEYRING: &[u8] = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDMEay+T/BYJKwYBBAHaRw8BAQdArbqowzxxrqzTQ3qn6qRSH/FV5s1KfSyd1Ove\niqWVgxi0IlRlc3QgU2lnbmVyIDx0ZXN0QGV4YW1wbGUuaW52YWxpZD6IrwQTFgoA\nVxYhBAMw8XtJolzgyqyQ5QV/D9uJChQjBQJrL5P8GxSAAAAAAAQADm1hbnUyLDIu\nNSsxLjEyLDAsMwIbIwULCQgHAgIiAgYVCgkICwIEFgIDAQIeBwIXgAAKCRAFfw/b\niQoUIxL2AQDTfgQJFAFEdW/cUbPV/IF6hMrMHIp1oZwPL6yOLAdbrQEAkVX69dK4\nby9uc0zojKE8/vY5wgmW55CQxrWsrEXM7AOZAQ0Eay+UAQEIALW0A5rpNgAWXGak\ncrndU/nCVGngBXCK0qVPwBwV5j2cFaJwkbOc7Y9S5VHlx7AgK2nqA/GIuOGAsU9Y\n/e4WkYGST4wfPLP9XJ0X3lYVn/fGaHmDPqtPwt+AXOwp1gmX+9cU6hHxRnzzdXHJ\nxWcOEaupi0IF5h2TRX33A600ZNAYS8h57t5/fKeDr+Gmp9I6gthTYjSiK8AFPYg3\nVbjlKzGWvGInRuvunzaZa8XAyAGP2pHxH3KLgTpoiiGmiW4X/48qglyqOfYTUG1t\nLdetEtAA5SqYpNzrrpks3/tzVz4qgJVxgddQ3zQxhgzi/PrwnEP52rMeIVxgN6Wg\n7Fu5AxEAEQEAAbQgUlNBIFNpZ25lciA8cnNhQGV4YW1wbGUuaW52YWxpZD6JAW4E\nEwEIAFgWIQSOAbSW/Bla8h6hjw2rCbiOvPebuwUCay+UARsUgAAAAAAEAA5tYW51\nMiwyLjUrMS4xMiwwLDMDGy8EBQsJCAcCAiICBhUKCQgLAgQWAgMBAh4HAheAAAoJ\nEKsJuI6895u79RoH/jlgy9MFwr2SjiWUKKN9b8AJD0hDKzPNoWqx9dDXXhS4h/yT\nfxW/UiCbEvoGG+GShm/oFg6ULD7iCU/ldw3CnYLDBp/J7OvOns9/vogRs8F1D5kd\n1gtZ6dX+b5kEbwueBpnOXE7u0plIPediFYGixA46eL7rZue+R5VDbrUewHSnI3aZ\nG4NhiMIFQ8miiVTvnKX8asMwUJdQx4TD/W/yBIECXMcL74+28lINQBIheMOeiA7F\nQqpn+lxnSmWfbbQOMR6ktmjEcqQfekEm4k+WK2m68qCAEZLKqqNii1WXjhPvPyai\nCalMFq73ZsViGFTNe615KOxBgoEoFpoUHt9dDGU=\n=SuK1\n-----END PGP PUBLIC KEY BLOCK-----\n";
        const BOTH_SIG_ASC: &[u8] = b"-----BEGIN PGP SIGNATURE-----\n\niKcEABYKAE8WIQQDMPF7SaJc4MqskOUFfw/biQoUIwUCay+a+xsUgAAAAAAEAA5t\nYW51MiwyLjUrMS4xMiwwLDMVHHRlc3RAZXhhbXBsZS5pbnZhbGlkAAoJEAV/D9uJ\nChQjN0sBAKegx+Ffpf09U0LlPPVcVF8GUoeAnZcGSqg1nkyonFNfAP9uatdG4tuw\nYvH303+WnSdwam4Vam6GI0/648r9oydmB4kBZAQAAQgAThYhBI4BtJb8GVryHqGP\nDasJuI6895u7BQJrL5r7GxSAAAAAAAQADm1hbnUyLDIuNSsxLjEyLDAsMxQccnNh\nQGV4YW1wbGUuaW52YWxpZAAKCRCrCbiOvPebu156B/9av8AEcx7M37BV5yl20YdE\nmze/Ab3Cilp+G8Cobatx1SNpD12qks6MJpUudzQyWV8rbWYvJja715gskTdx02j/\nOwZr+hDOM+7OeEv6RfuR/JSypvGHU4s70AJNh2olFKKA68Q4m2D7vRsdpUx5/Zcz\nhDmGItpzdnCPpBAgy3rERWGZB7nmDEwyDYSoJVRvcLXO3wzgcjwsiEdPoxS59fHl\nsAQX1n2UL+rsTR7FPybpMt69VoBAKVXyEa6vEoIdnmRX1XgYOhyWJaJGz5uRTmZj\n2iUCaBajHzGDzeGJGVdx6WgOQAx1GdaMJA017HApwxo024Z4jh/mTP9+65kxOerv\n=/hha\n-----END PGP SIGNATURE-----\n";
        // The second key in the one block verifies.
        let files = [
            ("src.tar.gz", PAYLOAD),
            ("src.tar.gz.asc", RSA_SIG_ASC),
            ("foo.keyring", ONE_BLOCK_KEYRING),
        ];
        assert!(rules(&files).is_empty(), "{:?}", rules(&files));
        // Both packets in the one signature block verify
        // against the one-block keyring.
        let files = [
            ("src.tar.gz", PAYLOAD),
            ("src.tar.gz.asc", BOTH_SIG_ASC),
            ("foo.keyring", ONE_BLOCK_KEYRING),
        ];
        assert!(rules(&files).is_empty(), "{:?}", rules(&files));
        // Against only the first key, the second packet
        // refuses instead of being dropped.
        let files = [
            ("src.tar.gz", PAYLOAD),
            ("src.tar.gz.asc", BOTH_SIG_ASC),
            ("foo.keyring", ED_KEYRING),
        ];
        assert_eq!(rules(&files), ["signature-invalid"]);
    }

    #[test]
    fn minisign_trailing_material_refuses() {
        const KEY: &[u8] =
            b"untrusted comment: minisign public key\nRWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3\n";
        const SIG: &[u8] = b"untrusted comment: signature from minisign secret key\nRUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=\ntrusted comment: timestamp:1633700835\tfile:test\tprehashed\nwLMDjy9FLAuxZ3q4NlEvkgtyhrr0gtTu6KC4KBJdITbbOeAi1zBIYo0v4iTgt8jJpIidRJnp94ABQkJAgAooBQ==\n";
        let mut sig = SIG.to_vec();
        sig.extend_from_slice(b"trailing junk\n");
        let files: [(&str, &[u8]); 3] = [
            ("src.tar.gz", b"test"),
            ("src.tar.gz.minisig", &sig),
            ("foo.keyring", KEY),
        ];
        assert_eq!(rules(&files), ["signature-unparsable"]);
        let mut key = KEY.to_vec();
        key.extend_from_slice(b"trailing junk\n");
        let files: [(&str, &[u8]); 3] = [
            ("src.tar.gz", b"test"),
            ("src.tar.gz.minisig", SIG),
            ("foo.keyring", &key),
        ];
        assert_eq!(rules(&files), ["keyring-unparsable"]);
    }

    #[test]
    fn missing_bytes_report_skipped_never_pass() {
        let view = EffectivePackage::new(vec![
            ("foo.spec".to_string(), "Name: foo\n".to_string()),
            ("fix.patch".to_string(), String::new()),
            ("src.zip".to_string(), String::new()),
        ]);
        assert!(
            ByteContentValidator
                .validate(&view, None, ValidationCtx::default())
                .is_empty()
        );
        let lines = ByteContentValidator.skipped(&view, None, ValidationCtx::default());
        assert_eq!(lines.len(), 2, "{lines:?}");
        // The registry carries the check: a byte-less view
        // surfaces the skips through the registry too.
        let registry = ValidatorRegistry::new();
        let lines = registry.skipped(&view, None, ValidationCtx::default());
        assert!(
            lines.iter().any(|line| line.contains("byte-content")),
            "{lines:?}"
        );
    }

    #[test]
    fn repeated_byte_names_keep_last_and_zip64_directory_reads() {
        let view = EffectivePackage::new(vec![("fix.patch".to_string(), String::new())])
            .with_file_bytes([
                ("fix.patch".to_string(), Vec::new()),
                ("fix.patch".to_string(), UNIFIED.to_vec()),
            ]);
        assert_eq!(view.file_bytes("fix.patch"), Some(UNIFIED));
        assert!(
            ByteContentValidator
                .validate(&view, None, ValidationCtx::default())
                .is_empty()
        );
        // ZIP64: saturated plain fields, locator + record naming
        // one plain central entry.
        let mut zip = zip_with_flags(0);
        let eocd_at = zip.len() - 22;
        zip.truncate(eocd_at);
        let record_at = zip.len();
        zip.extend_from_slice(b"PK\x06\x06");
        zip.extend_from_slice(&44u64.to_le_bytes()); // record size after this field
        zip.extend_from_slice(&[0u8; 4]); // versions
        zip.extend_from_slice(&[0u8; 8]); // disks
        zip.extend_from_slice(&1u64.to_le_bytes()); // entries on disk
        zip.extend_from_slice(&1u64.to_le_bytes()); // entries total
        zip.extend_from_slice(&(eocd_at as u64).to_le_bytes()); // directory size
        zip.extend_from_slice(&0u64.to_le_bytes()); // directory offset
        zip.extend_from_slice(b"PK\x06\x07");
        zip.extend_from_slice(&0u32.to_le_bytes()); // disk with record
        zip.extend_from_slice(&(record_at as u64).to_le_bytes());
        zip.extend_from_slice(&1u32.to_le_bytes()); // total disks
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&[0u8; 4]);
        zip.extend_from_slice(&0xffffu16.to_le_bytes());
        zip.extend_from_slice(&0xffffu16.to_le_bytes());
        zip.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        zip.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        assert!(
            rules(&[("src.zip", &zip)]).is_empty(),
            "{:?}",
            skipped(&[("src.zip", &zip)])
        );
    }

    #[test]
    fn registry_refuses_empty_patch_with_bytes() {
        let view = view(&[
            ("foo.spec", b"Name: foo\nVersion: 1\nPatch0: fix.patch\n"),
            ("fix.patch", b""),
        ]);
        let findings = ValidatorRegistry::new().run(&view, None, ValidationCtx::default());
        assert!(
            findings.iter().any(|finding| finding.rule == "patch-empty"),
            "{findings:?}"
        );
    }
}

#[cfg(test)]
mod baselibs_rust_tests {
    use super::*;

    const SPEC: &str = "Name: foo\nVersion: 1.0\nSource0: foo-1.0.tar.gz\n%package devel\nSummary: devel\n%package -n libfoo1\nSummary: lib\n%changelog\n";

    fn view(files: &[(&str, &str)], bytes: &[(&str, &[u8])]) -> EffectivePackage {
        EffectivePackage::new(
            files
                .iter()
                .map(|(name, content)| (name.to_string(), content.to_string()))
                .collect(),
        )
        .with_file_bytes(
            bytes
                .iter()
                .map(|(name, content)| (name.to_string(), content.to_vec())),
        )
    }

    fn baselibs(spec: &str, conf: Option<&[u8]>) -> (Vec<Finding>, Vec<String>) {
        let files = [("foo.spec", spec), ("baselibs.conf", "")];
        let bytes: Vec<(&str, &[u8])> = conf
            .map(|conf| vec![("baselibs.conf", conf)])
            .unwrap_or_default();
        let view = view(&files, &bytes);
        (
            BaselibsValidator.validate(&view, None, ValidationCtx::default()),
            BaselibsValidator.skipped(&view, None, ValidationCtx::default()),
        )
    }

    #[test]
    fn baselibs_built_packages_and_directives_pass() {
        // Keywords, comments, indented directives, and the
        // package segment of an arch directive are judged as
        // configuration; the plain names are the built packages.
        let conf = b"# 32-bit libraries\narch i586 x86_64\ntargettype 32bit\ntargetname <name>-<targettype>\nfoo\n\t+/etc/foo.conf\n\trequires \"libfoo1-<targettype> = <version>\"\nlibfoo1\nfoo-devel\narch ppc package foo-devel\n";
        let (findings, skipped) = baselibs(SPEC, Some(conf));
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn baselibs_stale_package_refuses_once() {
        let conf = b"foo\nlibgone\nlibgone\narch ppc package alsogone\n";
        let (findings, skipped) = baselibs(SPEC, Some(conf));
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(
            findings
                .iter()
                .all(|f| f.rule == "baselibs-stale-package" && f.severity == Severity::Error)
        );
        assert!(
            findings[0].message.contains("baselibs.conf:2:"),
            "{findings:?}"
        );
        assert!(findings[0].message.contains("libgone"), "{findings:?}");
        assert!(findings[1].message.contains("alsogone"), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn baselibs_every_package_segment_is_judged() {
        // An arch directive carrying two `package` segments
        // judges both: a stale second segment refuses, never
        // silently passes behind the first.
        let (findings, skipped) = baselibs(SPEC, Some(b"arch ppc package foo package libgone\n"));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].message.contains("libgone"), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
        let (findings, skipped) = baselibs(SPEC, Some(b"arch ppc package foo package foo-devel\n"));
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
        // A bare token after a segment is neither a segment
        // nor configuration this check judges: the line is
        // reported skipped, never silently passed, while the
        // segment itself is still judged.
        let (findings, skipped) = baselibs(SPEC, Some(b"arch ppc package foo libgone\n"));
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(skipped[0].contains("baselibs.conf:1:"), "{skipped:?}");
        let (findings, skipped) = baselibs(SPEC, Some(b"arch ppc package libgone tail\n"));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        // A non-plain second segment is reported skipped.
        let (findings, skipped) = baselibs(SPEC, Some(b"arch ppc package foo package <name>\n"));
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
    }

    #[test]
    fn baselibs_bom_first_reference_is_judged() {
        // A UTF-8 BOM is an encoding marker, not part of the
        // first package name: a stale first reference refuses,
        // and a built first reference passes, exactly as
        // without the BOM.
        let (findings, skipped) = baselibs(SPEC, Some("\u{feff}libgone\nfoo\n".as_bytes()));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, "baselibs-stale-package");
        assert!(
            findings[0].message.contains("baselibs.conf:1:"),
            "{findings:?}"
        );
        assert!(findings[0].message.contains("libgone"), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
        let (findings, skipped) = baselibs(SPEC, Some("\u{feff}foo\n".as_bytes()));
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn baselibs_missing_bytes_skip_never_pass_silently() {
        let (findings, skipped) = baselibs(SPEC, None);
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(skipped[0].starts_with("skipped: baselibs:"), "{skipped:?}");
        assert!(skipped[0].contains("no bytes"), "{skipped:?}");
    }

    #[test]
    fn baselibs_exotic_shapes_skip_with_reason() {
        // A placeholder name and a multi-token directive outside
        // the keyword set are unjudged, reported, never refused
        // and never silently passed.
        let conf = b"foo-<targettype>\nrequires \"libfoo1 = <version>\"\n-excluded\n";
        let (findings, skipped) = baselibs(SPEC, Some(conf));
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(skipped.len(), 3, "{skipped:?}");
        assert!(
            skipped
                .iter()
                .all(|line| line.starts_with("skipped: baselibs:")),
            "{skipped:?}"
        );
    }

    #[test]
    fn baselibs_macro_built_names_skip_the_judgement() {
        let spec = "Name: foo%{?flavor}\nVersion: 1.0\n%changelog\n";
        let (findings, skipped) = baselibs(spec, Some(b"bar\n"));
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(skipped[0].contains("macro-named"), "{skipped:?}");
        // No Name: tag: the built set is incomplete, so the
        // reference is skipped, not refused.
        let (findings, skipped) = baselibs("Version: 1.0\n%changelog\n", Some(b"bar\n"));
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(skipped[0].contains("no Name: tag"), "{skipped:?}");
    }

    #[test]
    fn baselibs_non_utf8_skips_with_reason() {
        let (findings, skipped) = baselibs(SPEC, Some(b"foo\xff\n"));
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(skipped[0].contains("not UTF-8"), "{skipped:?}");
    }

    fn stale(files: &[(&str, &str)], bytes: &[(&str, &[u8])]) -> (Vec<Finding>, Vec<String>) {
        let view = view(files, bytes);
        (
            StaleChangesValidator.validate(&view, None, ValidationCtx::default()),
            StaleChangesValidator.skipped(&view, None, ValidationCtx::default()),
        )
    }

    #[test]
    fn stale_changes_refuses_but_built_and_source_mentioned_pass() {
        // A `.changes` naming no built (sub)package and no
        // Source: entry refuses; the main package, a
        // subpackage, and a source-mentioned file pass.
        let (findings, skipped) = stale(
            &[
                ("foo.spec", SPEC),
                ("foo.changes", ""),
                ("foo-devel.changes", ""),
                ("gone.changes", ""),
            ],
            &[],
        );
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, "stale-changes-file");
        assert_eq!(findings[0].severity, Severity::Error);
        assert!(findings[0].message.contains("gone.changes"), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
        let spec =
            "Name: foo\nVersion: 1.0\nSource0: foo-1.0.tar.gz\nSource1: gone.changes\n%changelog\n";
        let (findings, skipped) = stale(
            &[
                ("foo.spec", spec),
                ("foo.changes", ""),
                ("gone.changes", ""),
            ],
            &[],
        );
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
        // No spec: the rule is inapplicable, never a refusal
        // and never a skipped line.
        let (findings, skipped) = stale(&[("gone.changes", "")], &[]);
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn stale_changes_expands_name_macro_and_git_spelling() {
        // `%package -n %{name}-devel` builds foo-devel, bare
        // `%name-devel` expands at the macro boundary, and
        // libfoo++ builds libfoo__.changes in the git
        // spelling.
        for (spec, changes) in [
            (
                "Name: foo\nVersion: 1.0\n%package -n %{name}-devel\nSummary: d\n%changelog\n",
                "foo-devel.changes",
            ),
            (
                "Name: foo\nVersion: 1.0\n%package -n %name-devel\nSummary: d\n%changelog\n",
                "foo-devel.changes",
            ),
            (
                "Name: libfoo++\nVersion: 1.0\n%changelog\n",
                "libfoo__.changes",
            ),
        ] {
            let (findings, skipped) = stale(&[("foo.spec", spec), (changes, "")], &[]);
            assert!(findings.is_empty(), "{changes}: {findings:?}");
            assert!(skipped.is_empty(), "{changes}: {skipped:?}");
        }
        // `%namefoo` is another macro, not the name macro:
        // the built set is unjudged, so the candidate is
        // skipped, never claimed built and never refused.
        let spec = "Name: foo\nVersion: 1.0\n%package -n %namefoo\nSummary: d\n%changelog\n";
        let (findings, skipped) = stale(&[("foo.spec", spec), ("foofoo.changes", "")], &[]);
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0].starts_with("skipped: stale-changes:"),
            "{skipped:?}"
        );
    }

    #[test]
    fn stale_changes_unjudged_inputs_skip_never_pass_or_refuse() {
        // An unread spec (empty content) and a macro-bearing
        // Name leave the built set unjudged.
        for spec in ["", "Name: %{pkgname}\nVersion: 1.0\n%changelog\n"] {
            let (findings, skipped) = stale(&[("foo.spec", spec), ("gone.changes", "")], &[]);
            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(skipped.len(), 1, "{skipped:?}");
            assert!(
                skipped[0].starts_with("skipped: stale-changes:"),
                "{skipped:?}"
            );
        }
        // A multibuild flavour could build the candidate:
        // skipped beside the built name judging normally.
        let (findings, skipped) = stale(
            &[
                ("foo.spec", SPEC),
                ("foo.changes", ""),
                ("foo-flavour.changes", ""),
                ("_multibuild", ""),
            ],
            &[],
        );
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(skipped[0].contains("_multibuild"), "{skipped:?}");
        assert!(skipped[0].contains("foo-flavour.changes"), "{skipped:?}");
    }

    #[test]
    fn stale_changes_product_converter_skips_and_unknown_services_skip() {
        let files = [
            ("foo.spec", SPEC),
            ("foo.changes", ""),
            ("gone.changes", ""),
            ("_service", ""),
        ];
        // A proven product_converter skips the rule outright.
        let service: &[u8] =
            b"<services><service name=\"product_converter\" mode=\"manual\"/></services>";
        let (findings, skipped) = stale(&files, &[("_service", service)]);
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
        // The skip needs no built judgement: an unread spec
        // beside a proven converter is still silent.
        let (findings, skipped) = stale(
            &[("foo.spec", ""), ("gone.changes", ""), ("_service", "")],
            &[("_service", service)],
        );
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
        // No bytes, and malformed bytes, leave the defined
        // set unknown: the candidate is skipped, never
        // refused beside the unknown.
        for bytes in [
            Vec::new(),
            vec![("_service", b"<services><service".as_slice())],
            vec![(
                "_service",
                b"<services><service name=\"product_converter\" mode=\"manual\"/><bogus/></services>"
                    .as_slice(),
            )],
        ] {
            let (findings, skipped) = stale(&files, &bytes);
            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(skipped.len(), 1, "{skipped:?}");
            assert!(skipped[0].contains("product_converter"), "{skipped:?}");
            assert!(skipped[0].contains("gone.changes"), "{skipped:?}");
        }
        // A defined non-converter service judges normally.
        let service: &[u8] = b"<services><service name=\"tar_scm\" mode=\"manual\"/></services>";
        let (findings, skipped) = stale(&files, &[("_service", service)]);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, "stale-changes-file");
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn stale_changes_duplicate_differing_specs_skip() {
        // Duplicate spec copies under one plain name with
        // differing bytes: which copy builds is ambiguous,
        // so a `.changes` one copy builds is skipped, never
        // passed on that copy and never refused on the
        // other. Identical copies judge as one.
        let (findings, skipped) = stale(
            &[
                ("foo.spec", "Name: foo\nVersion: 1.0\n%changelog\n"),
                ("foo.spec", "Name: bar\nVersion: 1.0\n%changelog\n"),
                ("bar.changes", ""),
            ],
            &[],
        );
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(skipped[0].contains("duplicate"), "{skipped:?}");
        let (findings, skipped) = stale(
            &[
                ("foo.spec", "Name: foo\nVersion: 1.0\n%changelog\n"),
                ("foo.spec", "Name: foo\nVersion: 1.0\n%changelog\n"),
                ("foo.changes", ""),
            ],
            &[],
        );
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn stale_changes_and_baselibs_judge_the_redefined_name_macro() {
        // `%global name bar` after `Name: foo` makes
        // `%package -n %{name}-devel` build bar-devel: the
        // valid file passes and the name the original tag
        // would spell refuses, in both consumers of the
        // shared built-package set.
        let spec = "Name: foo\nVersion: 1.0\n%global name bar\n%package -n %{name}-devel\nSummary: devel\n%changelog\n";
        let (findings, skipped) = stale(
            &[
                ("foo.spec", spec),
                ("foo.changes", ""),
                ("bar-devel.changes", ""),
            ],
            &[],
        );
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
        let (findings, skipped) = stale(
            &[
                ("foo.spec", spec),
                ("foo.changes", ""),
                ("foo-devel.changes", ""),
            ],
            &[],
        );
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, "stale-changes-file");
        assert!(skipped.is_empty(), "{skipped:?}");
        let (findings, skipped) = baselibs(spec, Some(b"bar-devel\n"));
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
        let (findings, skipped) = baselibs(spec, Some(b"foo-devel\n"));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, "baselibs-stale-package");
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn stale_changes_without_a_matching_changes_file_only_warns() {
        // Upstream `45-stale-changes` checks `DO_PASS` before
        // the stale loop: with no `.changes` naming a built
        // package it warns and exits successfully, so the
        // only changelog is never refused as stale — a
        // Source:-mentioned stray does not set the
        // prerequisite either. A stray beside a matching
        // file still refuses (covered above), and a matching
        // subpackage file sets the prerequisite on its own.
        let spec = "Name: foo\nVersion: 1.0\n%changelog\n";
        let (findings, skipped) = stale(&[("foo.spec", spec), ("gone.changes", "")], &[]);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].severity, Severity::Warning);
        assert!(findings[0].message.contains("no .changes"), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
        let spec = "Name: foo\nVersion: 1.0\nSource1: gone.changes\n%changelog\n";
        let (findings, skipped) = stale(&[("foo.spec", spec), ("gone.changes", "")], &[]);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].severity, Severity::Warning);
        assert!(skipped.is_empty(), "{skipped:?}");
        let (findings, skipped) = stale(
            &[
                ("foo.spec", SPEC),
                ("foo-devel.changes", ""),
                ("gone.changes", ""),
            ],
            &[],
        );
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, "stale-changes-file");
        assert_eq!(findings[0].severity, Severity::Error);
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn registry_judges_a_stray_changes_file_once() {
        // One registry owner for the stray-`.changes`
        // judgement: the full registry reports gone.changes
        // once as stale, never also as
        // changes-file-belongs-to-package, and a proven
        // product_converter skip is not refused by the other
        // rule either.
        let view = view(
            &[
                ("foo.spec", SPEC),
                ("foo.changes", ""),
                ("gone.changes", ""),
            ],
            &[],
        );
        let findings = ValidatorRegistry::new().run(&view, None, ValidationCtx::default());
        let stray: Vec<&Finding> = findings
            .iter()
            .filter(|finding| {
                finding.rule == "stale-changes-file"
                    || finding.rule == "changes-file-belongs-to-package"
            })
            .collect();
        assert_eq!(stray.len(), 1, "{findings:?}");
        assert_eq!(stray[0].rule, "stale-changes-file");
        let service: &[u8] =
            b"<services><service name=\"product_converter\" mode=\"manual\"/></services>";
        let view = self::view(
            &[
                ("foo.spec", SPEC),
                ("foo.changes", ""),
                ("gone.changes", ""),
                ("_service", ""),
            ],
            &[("_service", service)],
        );
        let findings = ValidatorRegistry::new().run(&view, None, ValidationCtx::default());
        assert!(
            findings.iter().all(|finding| {
                finding.rule != "stale-changes-file"
                    && finding.rule != "changes-file-belongs-to-package"
            }),
            "{findings:?}"
        );
    }

    #[test]
    fn registry_judges_a_missing_stem_changes_file_once() {
        // One registry owner for a missing stem `.changes`:
        // the changelog rule refuses it once; name-target,
        // judging the same stem, does not refuse it again.
        let view = view(&[("foo.spec", SPEC)], &[]);
        let ctx = ValidationCtx {
            target_package: Some("foo"),
            ..ValidationCtx::default()
        };
        let findings = ValidatorRegistry::new().run(&view, None, ctx);
        let missing: Vec<&Finding> = findings
            .iter()
            .filter(|finding| {
                finding.rule == "spec-has-changes-file" || finding.rule == "changes-target-mismatch"
            })
            .collect();
        assert_eq!(missing.len(), 1, "{findings:?}");
        assert_eq!(missing[0].rule, "spec-has-changes-file");
    }

    #[test]
    fn stale_and_baselibs_duplicated_name_skips_never_refuses() {
        // A duplicated unconditional Name: builds whichever
        // tag the build reads last for `%name`, while the
        // parsed name keeps the first: the built set is
        // unjudged, so no `.changes` is refused as stale and
        // no baselibs reference is refused against it.
        let spec = "Name: foo\nName: bar\nVersion: 1.0\n%package -n %{name}-devel\n%changelog\n";
        let (findings, skipped) = stale(
            &[
                ("foo.spec", spec),
                ("foo.changes", ""),
                ("bar-devel.changes", ""),
                ("gone.changes", ""),
            ],
            &[],
        );
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(skipped[0].contains("duplicated"), "{skipped:?}");
        let (findings, skipped) = baselibs(spec, Some(b"bar-devel\n"));
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
    }

    #[test]
    fn stale_changes_conditional_name_skips_never_refuses() {
        // A conditional main `Name:` builds whichever branch
        // holds: the built set is unjudged, so neither
        // branch's `.changes` is refused as stale.
        let spec =
            "%if 0%{?with_bar}\nName: bar\n%else\nName: foo\n%endif\nVersion: 1.0\n%changelog\n";
        let (findings, skipped) = stale(
            &[
                ("foo.spec", spec),
                ("bar.changes", ""),
                ("foo.changes", ""),
                ("gone.changes", ""),
            ],
            &[],
        );
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(skipped[0].contains("conditional"), "{skipped:?}");
        let (findings, skipped) = baselibs(spec, Some(b"foo\n"));
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
    }

    #[test]
    fn stale_changes_macro_source_exempts_its_changes_file() {
        // A macro `Source:` naming a `.changes` file exempts
        // it through the shared glob matcher, as the
        // changelog rule exempted it before the ownership
        // transfer.
        let spec = "Name: foo\nVersion: 1.0\nSource1: %{name}-extra.changes\n%changelog\n";
        let (findings, skipped) = stale(
            &[
                ("foo.spec", spec),
                ("foo.changes", ""),
                ("foo-extra.changes", ""),
            ],
            &[],
        );
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn baselibs_multibuild_flavour_names_skip_candidate_level() {
        // A reference the spec text builds passes under
        // _multibuild; one it does not name is skipped, since
        // a flavour could build it.
        let files = [
            ("foo.spec", SPEC),
            ("baselibs.conf", ""),
            ("_multibuild", ""),
        ];
        let view = view(
            &files,
            &[("baselibs.conf", b"foo\nlibfoo-flavour1\n".as_slice())],
        );
        let findings = BaselibsValidator.validate(&view, None, ValidationCtx::default());
        let skipped = BaselibsValidator.skipped(&view, None, ValidationCtx::default());
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(skipped[0].contains("_multibuild"), "{skipped:?}");
    }

    #[test]
    fn byte_content_does_not_judge_baselibs_or_service() {
        // The byte view carries both files for their own
        // validators; the signature-shape judge must not read
        // them as signature files.
        let view = view(
            &[("foo.spec", SPEC), ("baselibs.conf", ""), ("_service", "")],
            &[
                ("baselibs.conf", b"foo\n".as_slice()),
                ("_service", b"<services/>\n".as_slice()),
            ],
        );
        assert!(
            ByteContentValidator
                .validate(&view, None, ValidationCtx::default())
                .is_empty()
        );
        assert!(
            ByteContentValidator
                .skipped(&view, None, ValidationCtx::default())
                .is_empty()
        );
    }

    fn rust(spec: &str, service: Option<Option<&[u8]>>) -> (Vec<Finding>, Vec<String>) {
        // service: None = no _service file; Some(None) = present
        // without bytes; Some(Some(bytes)) = present with bytes.
        let mut files = vec![("foo.spec", spec)];
        let mut bytes: Vec<(&str, &[u8])> = Vec::new();
        if let Some(content) = service {
            files.push(("_service", ""));
            if let Some(content) = content {
                bytes.push(("_service", content));
            }
        }
        let view = view(&files, &bytes);
        (
            RustServiceValidator.validate(&view, None, ValidationCtx::default()),
            RustServiceValidator.skipped(&view, None, ValidationCtx::default()),
        )
    }

    const RUST_SPEC: &str = "Name: foo\nVersion: 1.0\nBuildRequires: cargo-packaging\n%changelog\n";
    const AUDIT_SERVICE: &[u8] =
        b"<services>\n  <service name=\"cargo_audit\" mode=\"manual\"/>\n</services>\n";

    #[test]
    fn rust_without_service_warns() {
        let (findings, skipped) = rust(RUST_SPEC, None);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, "rust-service-missing");
        assert_eq!(findings[0].severity, Severity::Warning);
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn rust_service_without_audit_passes() {
        // Stock does not judge cargo_audit presence.
        for service in [
            &b"<services><service name=\"cargo_vendor\"><param name=\"update\">true</param></service></services>"[..],
            &b"<services><!-- <service name=\"cargo_audit\"/> --></services>"[..],
            &b"<services/>"[..],
        ] {
            let (findings, skipped) = rust(RUST_SPEC, Some(Some(service)));
            assert!(findings.is_empty(), "{findings:?}");
            assert!(skipped.is_empty(), "{skipped:?}");
        }
    }

    #[test]
    fn rust_vendor_without_update_passes_and_non_true_warns() {
        // A missing update param defaults to true in stock.
        let service = b"<services><service name=\"cargo_vendor\"/></services>";
        let (findings, skipped) = rust(RUST_SPEC, Some(Some(service)));
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
        let service = b"<services><service name=\"cargo_vendor\"><param name=\"update\">false</param></service></services>";
        let (findings, _) = rust(RUST_SPEC, Some(Some(service)));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, "rust-cargo-vendor-update");
        assert_eq!(findings[0].severity, Severity::Warning);
        // update=true, CDATA-spelled, passes clean with audit.
        let service = b"<services><service name=\"cargo_audit\"/><service name=\"cargo_vendor\"><param name=\"update\"><![CDATA[true]]></param></service></services>";
        let (findings, skipped) = rust(RUST_SPEC, Some(Some(service)));
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
        let (findings, _) = rust(RUST_SPEC, Some(Some(AUDIT_SERVICE)));
        assert!(findings.is_empty(), "{findings:?}");
        // A mixed pair: one vendor service updating does not
        // cover the other — any vendor service with update
        // set non-true warns, in either order.
        for service in [
            &b"<services><service name=\"cargo_audit\"/><service name=\"cargo_vendor\"><param name=\"update\">true</param></service><service name=\"cargo_vendor\"><param name=\"update\">false</param></service></services>"[..],
            &b"<services><service name=\"cargo_audit\"/><service name=\"cargo_vendor\"><param name=\"update\">false</param></service><service name=\"cargo_vendor\"><param name=\"update\">true</param></service></services>"[..],
        ] {
            let (findings, _) = rust(RUST_SPEC, Some(Some(service)));
            assert_eq!(findings.len(), 1, "{findings:?}");
            assert_eq!(findings[0].rule, "rust-cargo-vendor-update");
        }
        // Duplicate update params inside one vendor service:
        // update is proven only when every update param is
        // true; a true beside a false warns in either order.
        for service in [
            &b"<services><service name=\"cargo_audit\"/><service name=\"cargo_vendor\"><param name=\"update\">true</param><param name=\"update\">false</param></service></services>"[..],
            &b"<services><service name=\"cargo_audit\"/><service name=\"cargo_vendor\"><param name=\"update\">false</param><param name=\"update\">true</param></service></services>"[..],
        ] {
            let (findings, _) = rust(RUST_SPEC, Some(Some(service)));
            assert_eq!(findings.len(), 1, "{findings:?}");
            assert_eq!(findings[0].rule, "rust-cargo-vendor-update");
        }
        let service = b"<services><service name=\"cargo_audit\"/><service name=\"cargo_vendor\"><param name=\"update\">true</param><param name=\"update\">true</param></service></services>";
        let (findings, skipped) = rust(RUST_SPEC, Some(Some(service)));
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
        // Both updating passes clean.
        let service = b"<services><service name=\"cargo_audit\"/><service name=\"cargo_vendor\"><param name=\"update\">true</param></service><service name=\"cargo_vendor\"><param name=\"update\">true</param></service></services>";
        let (findings, skipped) = rust(RUST_SPEC, Some(Some(service)));
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn rust_inexact_spec_context_skips_instead_of_passing_silently() {
        // parse_spec stops at the inexact context, so a rust
        // BuildRequires in the unread suffix cannot be ruled
        // out: the check reports a per-spec skip, never a
        // silent pass, with or without a _service file.
        let repeated = "'{'".repeat(100);
        let spec = format!(
            "Name: foo\nVersion: 1.0\n%{{expand:{repeated}'}} ; echo '\n}}\nBuildRequires: cargo\n%changelog\n"
        );
        for service in [None, Some(Some(AUDIT_SERVICE))] {
            let (findings, skipped) = rust(&spec, service);
            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(skipped.len(), 1, "{skipped:?}");
            assert!(
                skipped[0].starts_with("skipped: rust-service: foo.spec:"),
                "{skipped:?}"
            );
            assert!(skipped[0].contains("inexact"), "{skipped:?}");
        }
        // A rust requirement in the exact prefix is proven, so
        // it is judged normally even when the suffix is unread.
        let spec = format!(
            "Name: foo\nVersion: 1.0\nBuildRequires: cargo\n%{{expand:{repeated}'}} ; echo '\n}}\n%changelog\n"
        );
        let (findings, skipped) = rust(&spec, None);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, "rust-service-missing");
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn rust_trigger_token_forms() {
        for requires in [
            "rust",
            "cargo >= 1.70",
            "cargo-packaging>=1",
            "(rust or cargo)",
            "pkgconfig, cargo",
        ] {
            let spec = format!("Name: foo\nVersion: 1.0\nBuildRequires: {requires}\n%changelog\n");
            let (findings, _) = rust(&spec, None);
            assert_eq!(findings.len(), 1, "{requires}: {findings:?}");
            assert_eq!(findings[0].rule, "rust-service-missing");
        }
        for requires in ["rust-packaging", "rustc", "cargo-packaging-foo", "gcc"] {
            let spec = format!("Name: foo\nVersion: 1.0\nBuildRequires: {requires}\n%changelog\n");
            let (findings, skipped) = rust(&spec, None);
            assert!(findings.is_empty(), "{requires}: {findings:?}");
            assert!(skipped.is_empty(), "{requires}: {skipped:?}");
        }
    }

    #[test]
    fn rust_service_missing_bytes_skip() {
        let (findings, skipped) = rust(RUST_SPEC, Some(None));
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0].starts_with("skipped: rust-service:"),
            "{skipped:?}"
        );
    }

    #[test]
    fn rust_service_unparsable_refuses() {
        for service in [
            &b"not xml"[..],
            &b"<services><service/></services>"[..],
            &b"<!DOCTYPE services><services/>"[..],
            &b"<services><link/></services>"[..],
            // A duplicated name attribute is refused.
            &b"<services><service name=\"cargo_audit\" name=\"x\"/></services>"[..],
        ] {
            let (findings, _) = rust(RUST_SPEC, Some(Some(service)));
            assert_eq!(findings.len(), 1, "{findings:?}");
            assert_eq!(findings[0].rule, "rust-service-unparsable");
            assert_eq!(findings[0].severity, Severity::Error);
        }
        // No rust requirement: a malformed _service is not this
        // check's judgement.
        let (findings, skipped) = rust(SPEC, Some(Some(b"not xml")));
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    fn service_judgement(
        names: &[&str],
        bytes: Option<&[u8]>,
        listing: ServiceListingKind,
    ) -> ServiceJudgement {
        judge_service_listing(
            names.iter().copied(),
            bytes,
            ServicePolicy::submission(listing),
        )
    }

    #[test]
    fn baselibs_git_spelling_matches_plus_and_underscore() {
        // A spec building `libfoo++` builds the `libfoo__` a
        // baselibs reference names in the git spelling, and
        // the reverse spelling judges the same.
        let spec = "Name: libfoo++\nVersion: 1.0\n%changelog\n";
        let (findings, skipped) = baselibs(spec, Some(b"libfoo__\n"));
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
        let spec = "Name: libfoo__\nVersion: 1.0\n%changelog\n";
        let (findings, skipped) = baselibs(spec, Some(b"libfoo++\n"));
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn rust_exempt_packages_and_rust_cargo_trigger() {
        // The exempt packages upstream names carry no rust
        // sources of their own: no warning without _service,
        // no refusal beside one without cargo_audit.
        for name in [
            "cargo-audit-advisory-db",
            "obs-service-cargo_vendor",
            "obs-service-cargo_audit",
        ] {
            let spec = format!("Name: {name}\nVersion: 1.0\nBuildRequires: cargo\n%changelog\n");
            let (findings, skipped) = rust(&spec, None);
            assert!(findings.is_empty(), "{name}: {findings:?}");
            assert!(skipped.is_empty(), "{name}: {skipped:?}");
            let service = b"<services><service name=\"tar_scm\"/></services>";
            let (findings, skipped) = rust(&spec, Some(Some(service)));
            assert!(findings.is_empty(), "{name}: {findings:?}");
            assert!(skipped.is_empty(), "{name}: {skipped:?}");
        }
        // `rust+cargo` is a rust build requirement.
        let spec = "Name: foo\nVersion: 1.0\nBuildRequires: rust+cargo\n%changelog\n";
        let (findings, _) = rust(spec, None);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, "rust-service-missing");
    }

    #[test]
    fn rust_guarded_or_duplicated_exempt_name_does_not_exempt() {
        for spec in [
            "%if 0
Name: obs-service-cargo_audit
%endif
Name: foo
Version: 1.0
BuildRequires: cargo
%changelog
",
            "Name: obs-service-cargo_audit
Name: foo
Version: 1.0
BuildRequires: cargo
%changelog
",
        ] {
            let (findings, skipped) = rust(spec, None);
            assert_eq!(findings.len(), 1, "{findings:?}");
            assert_eq!(findings[0].rule, "rust-service-missing");
            assert!(skipped.is_empty(), "{skipped:?}");
        }
    }

    fn name_target(files: &[(&str, &str)], target: Option<&str>) -> (Vec<Finding>, Vec<String>) {
        let view = view(files, &[]);
        let ctx = ValidationCtx {
            target_package: target,
            ..ValidationCtx::default()
        };
        (
            NameTargetValidator.validate(&view, None, ctx),
            NameTargetValidator.skipped(&view, None, ctx),
        )
    }

    #[test]
    fn service_modes_allowed_pass_and_server_side_refuses() {
        for mode in SUBMISSION_SERVICE_MODES {
            let bytes = format!("<services><service name=\"tar_scm\" mode=\"{mode}\"/></services>");
            let judgement = service_judgement(
                &["_service"],
                Some(bytes.as_bytes()),
                ServiceListingKind::Obs,
            );
            assert_eq!(judgement.findings, Vec::new(), "{mode}: {judgement:?}");
            assert!(judgement.unknowns.is_empty(), "{mode}: {judgement:?}");
            assert_eq!(
                judgement.defined,
                Some(BTreeSet::from(["tar_scm".to_string()]))
            );
        }
        // Absent mode runs server-side; default/serveronly/
        // trylocal and a case variant are outside the
        // allowlist; MODE= is no mode to OBS.
        for service in [
            "<service name=\"tar_scm\"/>",
            "<service name=\"tar_scm\" mode=\"default\"/>",
            "<service name=\"tar_scm\" mode=\"serveronly\"/>",
            "<service name=\"tar_scm\" mode=\"trylocal\"/>",
            "<service name=\"tar_scm\" mode=\"Manual\"/>",
            "<service name=\"tar_scm\" MODE=\"manual\"/>",
            "<service name=\"tar_scm\" mode=\"\"/>",
        ] {
            let bytes = format!("<services>{service}</services>");
            let judgement = service_judgement(
                &["_service"],
                Some(bytes.as_bytes()),
                ServiceListingKind::Obs,
            );
            assert_eq!(judgement.findings.len(), 1, "{service}: {judgement:?}");
            assert_eq!(judgement.findings[0].rule, "service-mode-not-allowed");
            assert_eq!(judgement.findings[0].severity, Severity::Error);
            assert!(judgement.unknowns.is_empty(), "{service}: {judgement:?}");
        }
    }

    #[test]
    fn service_stray_generated_files_judge_by_listing_kind() {
        let bytes = b"<services><service name=\"download_files\" mode=\"manual\"/></services>";
        // Defined output in an OBS listing passes.
        let judgement = service_judgement(
            &["_service", "_service:download_files:foo.tar.gz"],
            Some(bytes),
            ServiceListingKind::Obs,
        );
        assert_eq!(
            judgement,
            ServiceJudgement {
                defined: Some(BTreeSet::from(["download_files".to_string()])),
                ..ServiceJudgement::default()
            }
        );
        // Undefined, malformed, and no-_service entries stray.
        for (names, bytes) in [
            (
                vec!["_service", "_service:obs_scm:foo.tar.gz"],
                Some(&bytes[..]),
            ),
            (
                vec!["_service", "_service:download_files"],
                Some(&bytes[..]),
            ),
            (vec!["_service", "_service::foo.tar.gz"], Some(&bytes[..])),
            (
                vec!["_service", "_service:download_files:"],
                Some(&bytes[..]),
            ),
            (vec!["_service:tar_scm:foo.tar.gz"], None),
        ] {
            let judgement = service_judgement(&names, bytes, ServiceListingKind::Obs);
            assert_eq!(judgement.findings.len(), 1, "{names:?}: {judgement:?}");
            assert_eq!(
                judgement.findings[0].rule, "generated-service-file-stray",
                "{names:?}"
            );
        }
        // In a git tree even defined output is committed
        // generated output and refuses.
        let judgement = service_judgement(
            &["_service", "_service:download_files:foo.tar.gz"],
            Some(bytes),
            ServiceListingKind::GitTree,
        );
        assert_eq!(judgement.findings.len(), 1, "{judgement:?}");
        assert_eq!(judgement.findings[0].rule, "generated-service-file-stray");
    }

    #[test]
    fn service_unread_or_malformed_never_passes() {
        // Bytes unread: modes and the generated entries are
        // unknown, the defined set unknown.
        let judgement = service_judgement(
            &["_service", "_service:tar_scm:foo.tar.gz"],
            None,
            ServiceListingKind::Obs,
        );
        assert!(judgement.findings.is_empty(), "{judgement:?}");
        assert_eq!(judgement.unknowns.len(), 2, "{judgement:?}");
        assert_eq!(judgement.defined, None);
        // Malformed bytes refuse; the defined set stays
        // unknown beside the refusal and the generated entry
        // is unjudged, never passed or proven stray.
        for bytes in [
            &b""[..],
            b"<services><service",
            b"<services><service name=\"a\" mode=\"manual\"/><bogus/></services>",
            b"<services><service mode=\"manual\"/></services>",
            b"<services><service name=\"a\" mode=\"manual\" mode=\"localonly\"/></services>",
            b"<!DOCTYPE services><services/>",
            b"<notservices/>",
        ] {
            let judgement = service_judgement(
                &["_service", "_service:tar_scm:foo.tar.gz"],
                Some(bytes),
                ServiceListingKind::Obs,
            );
            assert_eq!(judgement.findings.len(), 1, "{bytes:?}: {judgement:?}");
            assert_eq!(judgement.findings[0].rule, "service-file-malformed");
            assert_eq!(judgement.unknowns.len(), 1, "{bytes:?}: {judgement:?}");
            assert_eq!(judgement.defined, None);
        }
        // A commented-out service defines nothing.
        let judgement = service_judgement(
            &["_service", "_service:tar_scm:foo.tar.gz"],
            Some(b"<services><!-- <service name=\"tar_scm\" mode=\"manual\"/> --></services>"),
            ServiceListingKind::Obs,
        );
        assert_eq!(judgement.findings.len(), 1, "{judgement:?}");
        assert_eq!(judgement.findings[0].rule, "generated-service-file-stray");
        // A git tree proves stray beside unread bytes: the
        // stray finding stands and the modes stay unknown.
        let judgement = service_judgement(
            &["_service", "_service:tar_scm:foo.tar.gz"],
            None,
            ServiceListingKind::GitTree,
        );
        assert_eq!(judgement.findings.len(), 1, "{judgement:?}");
        assert_eq!(judgement.findings[0].rule, "generated-service-file-stray");
        assert_eq!(judgement.unknowns.len(), 1, "{judgement:?}");
    }

    #[test]
    fn service_policy_allowlist_is_the_consumers() {
        // A consumer allowlist narrower than the submission
        // one refuses a submission-allowed mode, and the
        // message names the consumer's list.
        let judgement = judge_service_listing(
            ["_service"],
            Some(b"<services><service name=\"tar_scm\" mode=\"manual\"/></services>"),
            ServicePolicy {
                listing: ServiceListingKind::Obs,
                allowed_modes: Some(&["localonly"]),
            },
        );
        assert_eq!(judgement.findings.len(), 1, "{judgement:?}");
        assert!(
            judgement.findings[0]
                .message
                .contains("only localonly are allowed"),
            "{judgement:?}"
        );
    }

    #[test]
    fn service_cargo_vendor_updates_collect_in_order() {
        let judgement = service_judgement(
            &["_service"],
            Some(b"<services><service name=\"cargo_vendor\" mode=\"manual\"><param name=\"update\"> true </param><param name=\"other\">x</param></service><service name=\"cargo_vendor\" mode=\"manual\"><param name=\"update\"/></service></services>"),
            ServiceListingKind::Obs,
        );
        assert!(judgement.findings.is_empty(), "{judgement:?}");
        assert_eq!(judgement.cargo_vendor_updates, vec!["true", ""]);
    }

    #[test]
    fn generated_service_entry_requires_service_and_file() {
        assert_eq!(
            generated_service_entry("_service:obs_scm:foo.spec"),
            Some(("obs_scm", "foo.spec"))
        );
        assert_eq!(generated_service_entry("_service::foo.spec"), None);
        assert_eq!(generated_service_entry("_service:obs_scm:"), None);
        assert_eq!(generated_service_entry("_service:obs_scm"), None);
        assert_eq!(generated_service_entry("foo.spec"), None);
        // The file part may carry further colons.
        assert_eq!(
            generated_service_entry("_service:obs_scm:foo:bar"),
            Some(("obs_scm", "foo:bar"))
        );
    }

    #[test]
    fn service_mode_validator_skips_without_policy_or_bytes() {
        let package = view(
            &[("foo.spec", SPEC), ("_service", "")],
            &[(
                "_service",
                b"<services><service name=\"tar_scm\"/></services>".as_slice(),
            )],
        );
        // No policy in the context: skipped, never a pass,
        // over a view carrying _service.
        assert!(
            ServiceModeValidator
                .validate(&package, None, ValidationCtx::default())
                .is_empty()
        );
        let skipped = ServiceModeValidator.skipped(&package, None, ValidationCtx::default());
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0].starts_with("skipped: service-mode:"),
            "{skipped:?}"
        );
        // With the submission policy the absent mode refuses.
        let ctx = ValidationCtx {
            service_policy: Some(ServicePolicy::submission(ServiceListingKind::Obs)),
            ..ValidationCtx::default()
        };
        let findings = ServiceModeValidator.validate(&package, None, ctx);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, "service-mode-not-allowed");
        assert!(ServiceModeValidator.skipped(&package, None, ctx).is_empty());
        // No _service and no generated entries: nothing to
        // judge, no skip even without a policy.
        let package = view(&[("foo.spec", SPEC)], &[]);
        assert!(
            ServiceModeValidator
                .skipped(&package, None, ValidationCtx::default())
                .is_empty()
        );
        // _service present without bytes under a policy:
        // skipped, never clean.
        let package = view(&[("foo.spec", SPEC), ("_service", "")], &[]);
        assert!(
            ServiceModeValidator
                .validate(&package, None, ctx)
                .is_empty()
        );
        let skipped = ServiceModeValidator.skipped(&package, None, ctx);
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(skipped[0].contains("not read"), "{skipped:?}");
    }

    #[test]
    fn service_listing_only_policy_leaves_modes_unjudged() {
        // A devel listing may carry server-side services: an
        // absent mode and trylocal pass the mode rule, while
        // stray and malformed still refuse.
        let policy = ServicePolicy::listing_only(ServiceListingKind::Obs);
        for bytes in [
            &b"<services><service name=\"tar_scm\"/></services>"[..],
            b"<services><service name=\"tar_scm\" mode=\"trylocal\"/></services>",
        ] {
            let judgement = judge_service_listing(["_service"], Some(bytes), policy);
            assert!(judgement.findings.is_empty(), "{judgement:?}");
            assert!(judgement.unknowns.is_empty(), "{judgement:?}");
        }
        let judgement = judge_service_listing(
            ["_service", "_service:other:foo.tar.gz"],
            Some(b"<services><service name=\"tar_scm\"/></services>"),
            policy,
        );
        assert_eq!(judgement.findings.len(), 1, "{judgement:?}");
        assert_eq!(judgement.findings[0].rule, "generated-service-file-stray");
        let judgement = judge_service_listing(["_service"], Some(b"not xml"), policy);
        assert_eq!(judgement.findings.len(), 1, "{judgement:?}");
        assert_eq!(judgement.findings[0].rule, "service-file-malformed");
    }

    #[test]
    fn service_judgement_dedupes_findings_and_names_empty_allowlist() {
        // The same bad service defined twice and the same
        // stray entry listed twice report once each.
        let judgement = service_judgement(
            &[
                "_service",
                "_service:other:foo.tar.gz",
                "_service:other:foo.tar.gz",
            ],
            Some(b"<services><service name=\"tar_scm\"/><service name=\"tar_scm\"/></services>"),
            ServiceListingKind::Obs,
        );
        assert_eq!(judgement.findings.len(), 2, "{judgement:?}");
        // An empty allowlist refuses every mode and says so.
        let judgement = judge_service_listing(
            ["_service"],
            Some(b"<services><service name=\"tar_scm\" mode=\"manual\"/></services>"),
            ServicePolicy {
                listing: ServiceListingKind::Obs,
                allowed_modes: Some(&[]),
            },
        );
        assert_eq!(judgement.findings.len(), 1, "{judgement:?}");
        assert!(
            judgement.findings[0]
                .message
                .contains("no modes are allowed"),
            "{judgement:?}"
        );
    }

    #[test]
    fn name_target_stem_and_name_must_match() {
        let clean = [
            ("foo.spec", "Name: foo\nVersion: 1.0\n"),
            ("foo.changes", "entry\n"),
        ];
        let (findings, skipped) = name_target(&clean, Some("foo"));
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
        // Foreign Name refuses.
        let files = [
            ("foo.spec", "Name: bar\nVersion: 1.0\n"),
            ("foo.changes", "entry\n"),
        ];
        let (findings, _) = name_target(&files, Some("foo"));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, "name-target-mismatch");
        // No Name tag refuses.
        let files = [("foo.spec", "Version: 1.0\n"), ("foo.changes", "entry\n")];
        let (findings, _) = name_target(&files, Some("foo"));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, "name-target-mismatch");
        // Missing stem spec refuses. A missing stem `.changes`
        // is the changelog rule's judgement, not this one's.
        let files = [("bar.spec", "Name: bar\nVersion: 1.0\n")];
        let (findings, _) = name_target(&files, Some("foo"));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, "spec-target-mismatch");
        let files = [("foo.spec", "Name: foo\nVersion: 1.0\n")];
        let (findings, skipped) = name_target(&files, Some("foo"));
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn name_target_unjudged_inputs_skip_never_pass() {
        // No target named beside a spec: skipped.
        let files = [
            ("foo.spec", "Name: foo\nVersion: 1.0\n"),
            ("foo.changes", "entry\n"),
        ];
        let (findings, skipped) = name_target(&files, None);
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0].starts_with("skipped: name-target:"),
            "{skipped:?}"
        );
        // Macro Name: skipped, never a pass or a refusal.
        let files = [
            (
                "foo.spec",
                "%define pkgname foo\nName: %{pkgname}\nVersion: 1.0\n",
            ),
            ("foo.changes", "entry\n"),
        ];
        let (findings, skipped) = name_target(&files, Some("foo"));
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        // Unread stem spec content (empty in the view): skipped.
        let files = [("foo.spec", ""), ("foo.changes", "entry\n")];
        let (findings, skipped) = name_target(&files, Some("foo"));
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        // Duplicate stem-spec copies with differing bytes:
        // neither copy's Name is claimed.
        let files = [
            ("foo.spec", "Name: bar\nVersion: 1.0\n"),
            ("foo.spec", "Name: foo\nVersion: 1.0\n"),
            ("foo.changes", "entry\n"),
        ];
        let (findings, skipped) = name_target(&files, Some("foo"));
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        // Guarded or duplicated Name: skipped, never judged
        // on the first tag alone.
        for spec in [
            "%if 0
Name: bar
%endif
Name: foo
Version: 1.0
",
            "Name: foo
Name: bar
Version: 1.0
",
        ] {
            let files = [
                ("foo.spec", spec),
                (
                    "foo.changes",
                    "entry
",
                ),
            ];
            let (findings, skipped) = name_target(&files, Some("foo"));
            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(skipped.len(), 1, "{skipped:?}");
            assert!(skipped[0].contains("guarded or duplicated"), "{skipped:?}");
        }
        // Spec-less view: not judged, even with no target.
        let files = [("Dockerfile", "FROM scratch\n")];
        let (findings, skipped) = name_target(&files, None);
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn name_target_case_and_git_spelling_judge() {
        // Case-variant stem spec judges; its Name still names
        // the target exactly.
        let files = [
            ("Foo.SPEC", "Name: foo\nVersion: 1.0\n"),
            ("FOO.CHANGES", "entry\n"),
        ];
        let (findings, skipped) = name_target(&files, Some("foo"));
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
        // The Name tag judges under the same case
        // equivalence as the stem: FOO.SPEC carrying
        // Name: FOO files as foo.
        let files = [
            ("FOO.SPEC", "Name: FOO\nVersion: 1.0\n"),
            ("FOO.changes", "entry\n"),
        ];
        let (findings, skipped) = name_target(&files, Some("foo"));
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
        // Case-variant duplicate stem specs each judge.
        let files = [
            ("foo.spec", "Name: foo\nVersion: 1.0\n"),
            ("Foo.SPEC", "Name: bar\nVersion: 1.0\n"),
            ("foo.changes", "entry\n"),
        ];
        let (findings, _) = name_target(&files, Some("foo"));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, "name-target-mismatch");
        // The git-pool spelling equivalence: libfoo++ files
        // as libfoo__ and the reverse.
        let files = [
            ("libfoo__.spec", "Name: libfoo++\nVersion: 1.0\n"),
            ("libfoo__.changes", "entry\n"),
        ];
        let (findings, skipped) = name_target(&files, Some("libfoo++"));
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
        let (findings, skipped) = name_target(&files, Some("libfoo__"));
        assert!(findings.is_empty(), "{findings:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn forbidden_duplicate_differing_spec_copies_skip() {
        // Duplicate spec copies with differing bytes: which
        // copy builds is unjudged, so the forbidden path in
        // one copy claims no finding and the duplicate
        // reports skipped. Identical copies judge once.
        let dirty = "Name: foo\nVersion: 1.0\n%files\n/usr/man/man1/foo.1.gz\n";
        let clean = "Name: foo\nVersion: 1.0\n%files\n/usr/share/man/man1/foo.1.gz\n";
        let differing = view(&[("foo.spec", dirty), ("foo.spec", clean)], &[]);
        let findings =
            ForbiddenFilesPathsValidator.validate(&differing, None, ValidationCtx::default());
        assert!(findings.is_empty(), "{findings:?}");
        let skipped =
            ForbiddenFilesPathsValidator.skipped(&differing, None, ValidationCtx::default());
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0].starts_with("skipped: forbidden-files-paths: foo.spec:"),
            "{skipped:?}"
        );
        let identical = view(&[("foo.spec", dirty), ("foo.spec", dirty)], &[]);
        let findings =
            ForbiddenFilesPathsValidator.validate(&identical, None, ValidationCtx::default());
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, "files-forbidden-path");
    }

    #[test]
    fn rust_duplicate_differing_and_unread_spec_copies_skip() {
        // Duplicate spec copies with differing bytes: which
        // copy builds is unjudged, so the rust requirement in
        // one copy claims no finding and the duplicate reports
        // skipped. Identical copies judge once.
        let rusty = "Name: foo\nVersion: 1.0\nBuildRequires: cargo\n%changelog\n";
        let plain = "Name: foo\nVersion: 1.0\n%changelog\n";
        let differing = view(&[("foo.spec", rusty), ("foo.spec", plain)], &[]);
        let findings = RustServiceValidator.validate(&differing, None, ValidationCtx::default());
        assert!(findings.is_empty(), "{findings:?}");
        let skipped = RustServiceValidator.skipped(&differing, None, ValidationCtx::default());
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0].starts_with("skipped: rust-service: foo.spec:"),
            "{skipped:?}"
        );
        let identical = view(&[("foo.spec", rusty), ("foo.spec", rusty)], &[]);
        let findings = RustServiceValidator.validate(&identical, None, ValidationCtx::default());
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, "rust-service-missing");
        // Unread spec content (empty in the view): a rust
        // requirement cannot be ruled out, so it reports
        // skipped, never a silent pass.
        let unread = view(&[("foo.spec", "")], &[]);
        let findings = RustServiceValidator.validate(&unread, None, ValidationCtx::default());
        assert!(findings.is_empty(), "{findings:?}");
        let skipped = RustServiceValidator.skipped(&unread, None, ValidationCtx::default());
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0].starts_with("skipped: rust-service: foo.spec:"),
            "{skipped:?}"
        );
    }

    #[test]
    fn forbidden_unread_spec_copy_skips() {
        // Unread spec content (empty in the view): the
        // %files entries are unjudged, reported skipped,
        // never a silent pass.
        let unread = view(&[("foo.spec", "")], &[]);
        let findings =
            ForbiddenFilesPathsValidator.validate(&unread, None, ValidationCtx::default());
        assert!(findings.is_empty(), "{findings:?}");
        let skipped = ForbiddenFilesPathsValidator.skipped(&unread, None, ValidationCtx::default());
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0].starts_with("skipped: forbidden-files-paths: foo.spec:"),
            "{skipped:?}"
        );
    }

    #[test]
    fn baselibs_stale_git_spellings_refuse_once() {
        // The same stale package named in both git-pool
        // spellings is one stale reference, refused once.
        let spec = "Name: foo\nVersion: 1.0\n%changelog\n";
        let (findings, skipped) = baselibs(spec, Some(b"libgone++\nlibgone__\n"));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, "baselibs-stale-package");
        assert!(skipped.is_empty(), "{skipped:?}");
    }
}
