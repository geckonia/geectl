//! The RPM spec text model for openSUSE packaging.
//!
//! Model only, no validation rules: the spec section/tag model
//! with macro-span modelling, the one RPM version ordering and
//! typed EVR, and the mixed-encoding text decoding the model
//! reads through. `opensuse-source-validator` depends on this
//! crate and re-exports it so existing consumer paths compile
//! unchanged; model-only consumers depend on this crate alone.
//! Versioned in lockstep with geectl.
//!
//! - [`spec`]: the spec text model (`parse_spec` / `SpecInfo`),
//!   the exact classification — sections case-insensitive,
//!   conditional and parser directives exact-case, like rpm —
//!   the canonical section name, kind enumeration, macro-definition
//!   parsing, the rpm-provided macro classification
//!   (builtin and macro-file kinds with their literal
//!   expansion properties; refusal policy stays in the
//!   consumer), numbered-tag definitions, the
//!   single-line tag/directive readers (re-exported from
//!   [`document`], one type each), the `Source:`/`Patch:`
//!   value helpers and registered-macro name, bare-name
//!   classification beside the `%`-token form, and the rpm
//!   whitespace / macro-name predicates consumers
//!   judge directive positions by.
//! - [`baselibs`]: the literal `baselibs.conf` grammar —
//!   the `mkbaselibs` directive model (naming, `block!`,
//!   targets, dependency/scriptlet and shaping lines with
//!   their sections and prefixes, unrecognised lines
//!   recorded with their section) and the package-reference
//!   grammar the source check judges, unjudged lines
//!   reported with their reason. Generation, refusal, and
//!   staleness policy stay in the consumers.
//! - [`capability`]: the RPM capability and
//!   rich-dependency grammar (`Capability`,
//!   `MacroCapability`, `RichDependency`); which tree
//!   shapes a consumer judges is consumer policy.
//! - [`preamble`]: the spec preamble macro model — the
//!   lines before the first section header, the definitions
//!   and tags collected from them, bounded fail-closed
//!   expansion of the spec's own macros, and frozen tag
//!   values expanded where the tag stands.
//! - [`document`]: the line-indexed document model over
//!   [`spec`]: every line classified with line number, byte
//!   span, section and conditional context, comment blocks,
//!   and the macro-span contract, plus the single-line
//!   `parse_tag_line` / `parse_directive_line` readers over
//!   the same line types.
//! - [`prjconf`]: the literal prjconf (project
//!   configuration / buildconfig) grammar — line kinds,
//!   conditional recognition, macro definitions, bounded
//!   macro expansion and `%if` condition evaluation,
//!   fail-closed. Directive policy, solver state and
//!   rendering stay in the consumer.
//! - [`version`]: the one RPM version ordering and the typed
//!   EVR parsed fail-closed over it.
//! - [`rpm_file_name`]: the literal
//!   `name-version-release.arch.rpm` file-name grammar, the
//!   source arch carried as a fact for consumer policy.
//! - [`text`]: mixed-encoding text decoding shared with the
//!   model; only the helpers geectl also uses are public API,
//!   the rest is doc-hidden seam.
//!
//! The doc-hidden items in [`version`] (`is_evr_part`,
//! `same_version`, `VersionKey`) are the same kind of seam:
//! the stable surface is the ordering itself
//! (`compare_versions`, `compare_evr`,
//! `compare_dependency_evr`, `Evr`, and the token helpers),
//! not the grouping key or component predicate
//! the changelog and validator internals share.
//!
//! The remaining doc-hidden items in [`spec`] are the
//! scanner state machine the validator drives character by
//! character; they are a seam between these two crates, not
//! stable API, because the stable surface over that model is
//! [`document`] — freezing raw scan mechanics would invite
//! consumers to reimplement the scans instead of reading the
//! classified document.
//!
//! # Example
//!
//! Parse a spec's tags and file lists; macros stay as written:
//!
//! ```
//! use opensuse_spec_model::spec::parse_spec;
//!
//! let info = parse_spec(
//!     "\
//! Name: foo
//! Version: 1.2.3
//! Source0: foo-%{version}.tar.gz
//! Patch0: fix.patch
//!
//! %package devel
//! ",
//! );
//! assert_eq!(info.name.as_deref(), Some("foo"));
//! assert_eq!(info.version.as_deref(), Some("1.2.3"));
//! assert_eq!(info.sources, ["foo-%{version}.tar.gz"]);
//! assert_eq!(info.patches, ["fix.patch"]);
//! assert_eq!(info.subpackages, ["foo-devel"]);
//! ```

pub mod baselibs;
pub mod capability;
pub mod document;
pub mod preamble;
pub mod prjconf;
pub mod rpm_file_name;
pub mod spec;
pub mod text;
pub mod version;
