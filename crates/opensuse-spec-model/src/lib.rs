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
//!   the line-level model lint-shaped consumers walk
//!   (`parse_tag_line` / `parse_directive_line` /
//!   `scan_spec_lines`, with line numbers, comments,
//!   conditional and macro-body context, and the canonical
//!   section classification), and the `Source:`/`Patch:` value
//!   helpers; the macro-span scanner internals stay doc-hidden
//!   seam items for the validator, not stable API.
//! - [`version`]: the one RPM version ordering and the typed
//!   EVR parsed fail-closed over it.
//! - [`text`]: mixed-encoding text decoding shared with the
//!   model; only the helpers geectl also uses are public API,
//!   the rest is doc-hidden seam.

pub mod spec;
pub mod text;
pub mod version;
