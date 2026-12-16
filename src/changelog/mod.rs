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

pub mod changes;
pub mod files;
pub mod generate;
pub mod news;
pub use crate::spec;
pub mod target;
pub mod upstream;
pub mod validate;
pub use crate::version;

pub use upstream::{Release, UpstreamReleases, UpstreamSource};
pub use validate::{
    ExpectedRefs, Finding, PackageSnapshot, Rule, Skipped, ValidateOptions, ValidationReport,
};
