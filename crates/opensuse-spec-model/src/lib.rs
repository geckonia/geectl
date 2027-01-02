//! The RPM spec text model for openSUSE packaging. Model only, no validation
//! rules: section/tag model with macro spans, the one RPM version ordering and
//! typed EVR, mixed-encoding decoding. `opensuse-source-validator` re-exports
//! this crate so consumer paths compile unchanged; model-only consumers depend
//! on it alone. Versioned in lockstep with geectl.
//!
//! Modules: [`spec`] (`parse_spec`/`SpecInfo`, exact classification, macro
//! definitions, numbered tags, `Source:`/`Patch:` helpers); [`baselibs`]
//! (literal `baselibs.conf` grammar); [`capability`]
//! (capability/rich-dependency grammar); [`preamble`] (preamble macros, bounded
//! fail-closed expansion, frozen tag values); [`document`] (line-indexed model
//! over [`spec`], single-line readers); [`prjconf`] (literal prjconf grammar,
//! bounded `%if` evaluation); [`version`] (the one ordering, typed EVR);
//! [`rpm_file_name`] (literal file-name grammar); [`text`] (mixed-encoding
//! decoding, doc-hidden seam beyond geectl-shared helpers). Generation,
//! refusal, staleness and judged-shape policy stay in consumers. Doc-hidden
//! items are seams, not stable API: in [`version`] the ordering is the surface;
//! in [`spec`] the scanner state machine is a two-crate seam, the stable
//! surface being [`document`].
//!
//! # Example
//!
//! Parse a spec's tags and file lists; macros stay as written:
//!
//! ```
//! use opensuse_spec_model::spec::parse_spec;
//! let text = "Name: foo\nVersion: 1.2.3\nSource0: foo-%{version}.tar.gz\n";
//! let info = parse_spec(&format!("{text}Patch0: fix.patch\n\n%package devel\n"));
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
