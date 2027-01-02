//! The `changelog` validation/generation layer for `.changes` entries.
//!
//! Validation is deterministic, with no LLM: all rules except entry-needs-detail are
//! exact checks, entry-needs-detail a `needs-detail` heuristic. Generation emits the
//! diff-derived skeleton entry in the file's established shape — one
//! version header (`- Update to version X:`) with the details nested
//! under it as `* ` sub-bullets, never a tarball rename line, never
//! a signal-handling mention — plus the upstream NEWS section
//! extracted from the source tarball — extraction only, never
//! distillation. Validation enforces the same shape on the newest
//! entries: a flat detail bullet after the update line and before
//! its first sub-bullet, a tarball add naming any claimed version
//! that pairs with a drop of the same stem, or a drop pairing with
//! such an add, and any denylisted signal-termination phrasing (a
//! SIGTERM ending the run, in the incident wording or its closest
//! variants, read at word boundaries over a bullet joined with its
//! continuations) are findings, not just format. The output
//! is a draft for
//! a human to complete: the layer never files anything, and never
//! silently emits a bare version-only entry (see
//! [`generate::Generation::needs_detail`]).
//!
//! The rules are owned by the packaging skill where they already
//! exist — format and content in
//! `skills/opensuse-packaging/references/changelog-rules.md`,
//! mechanics in `changelog-entry.md`, the mechanical gates in
//! `changes-lint.sh` / `changes-guard.sh` / `changes-patches.sh` —
//! and this module ports the mechanical parts.

/// The `.changes` parser lives in `opensuse-source-validator`;
/// re-exported so `geectl::changelog::changes` paths compile
/// unchanged. The doc-hidden seam items stay crate-internal.
pub mod changes {
    #[doc(hidden)]
    pub(crate) use opensuse_source_validator::changelog::changes::{
        ARCHIVE_SUFFIXES, added_entry_spans, bullet_marker,
    };
    pub use opensuse_source_validator::changelog::changes::{
        ChangesFile, Entry, Header, NormalizeReport, SEPARATOR_LEN, canonical_changes_ending,
        is_separator, normalize_changes_content, normalize_changes_content_checked, parse_changes,
        parse_header, separator_line, weekday_abbr,
    };
}
/// The file-classification helpers live in
/// `opensuse-source-validator`; re-exported so
/// `geectl::changelog::files` paths compile unchanged.
pub mod files {
    pub use opensuse_source_validator::changelog::files::needs_no_source_line;
}
/// The validation rules live in `opensuse-source-validator`;
/// re-exported so `geectl::changelog::validate` paths compile
/// unchanged. The doc-hidden seam items stay crate-internal.
pub mod validate {
    #[cfg(all(test, target_os = "linux"))]
    #[doc(hidden)]
    pub(crate) use opensuse_source_validator::changelog::validate::proc_fd_listing_error;
    pub use opensuse_source_validator::changelog::validate::{
        ExpectedRefs, Finding, MAX_VALIDATOR_FILE_BYTES, PackageSnapshot, Rule, Skipped,
        ValidateOptions, ValidationOverrides, ValidationReport, parse_expected_bug_ref, system_now,
        validate, validate_with_expected_refs, validate_with_expected_refs_and_overrides,
        validate_with_overrides,
    };
    #[doc(hidden)]
    pub(crate) use opensuse_source_validator::changelog::validate::{
        PreparedValidation, archive_stem, entry_sequence_finding_refuses, is_archive_file,
        is_mechanical_bullet, is_missing_procfs, is_substantive_bullet, is_todo_marker,
        mentions_signal_handling, validate_prepared_with_overrides,
    };
}
pub mod generate;
pub mod news;
pub use crate::spec;
pub mod target;
pub(crate) mod upstream_fetch;
pub use crate::version;

/// The upstream types and detection live in the validator
/// crate; `list_releases` is the geectl fetch adapter.
pub mod upstream {
    pub use super::upstream_fetch::list_releases;
    pub use opensuse_source_validator::changelog::upstream::{
        Release, UpstreamKind, UpstreamReleases, UpstreamSource, detect_source,
    };
}

pub use upstream::{Release, UpstreamReleases, UpstreamSource};
pub use validate::{
    ExpectedRefs, Finding, PackageSnapshot, Rule, Skipped, ValidateOptions, ValidationReport,
};
