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
//! - [`document`], [`text`], [`spec`] and [`version`]: the
//!   spec model in `opensuse-spec-model`, re-exported here so
//!   existing paths compile unchanged. The model's stable
//!   surface is the classification, document, and value
//!   helpers; its scanner internals stay doc-hidden seam
//!   items for this crate, not stable API.

pub mod changelog;
#[doc(hidden)]
pub mod check;
pub use opensuse_spec_model::document;
pub mod error;
pub use opensuse_spec_model::spec;
pub use opensuse_spec_model::text;
pub mod validators;
pub use opensuse_spec_model::version;

#[doc(hidden)]
pub mod support;
