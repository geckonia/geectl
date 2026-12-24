//! Typed source-package validation for openSUSE packaging.
//!
//! Pure checks over typed inputs, with fetching behind injected
//! traits; see the crate README. Versioned in lockstep with
//! geectl, which re-exports this crate as `geectl::validators`
//! and `geectl::changelog` so existing consumers compile
//! unchanged.
//!
//! - [`changelog`]: the `.changes` validation rules.
//! - [`error`]: the crate error type the seams return.
//! - [`validators`]: the validator registry and the
//!   fetching seams it judges through.
//! - [`text`]: mixed-encoding text decoding shared with the
//!   checks; only the two helpers geectl also uses are public
//!   API, the rest is crate-internal.
//! - [`spec`]: the spec text model (`parse_spec` / `SpecInfo`)
//!   the checks judge; scanner internals are doc-hidden seam
//!   items for geectl, not stable API.
//! - [`version`]: the one RPM version ordering and the typed
//!   EVR parsed fail-closed over it.

pub mod changelog;
pub mod error;
pub mod spec;
pub mod text;
pub mod validators;
pub mod version;

#[doc(hidden)]
pub mod support;
