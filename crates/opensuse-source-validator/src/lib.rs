//! Typed source-package validation for openSUSE packaging.
//!
//! Pure checks over typed inputs, with fetching behind injected
//! traits; see the crate README. Versioned in lockstep with
//! geectl, which re-exports this crate as `geectl::validators`
//! and `geectl::changelog` so existing consumers compile
//! unchanged.
//!
//! - [`changelog`]: the `.changes` parsers and, with the
//!   `registry` feature, the validation rules over them.
//! - [`error`]: the crate error type the seams return.
//! - [`baselibs`], [`capability`], [`document`],
//!   [`preamble`], [`prjconf`], [`rpm_file_name`], [`spec`],
//!   [`text`] and [`version`]: the spec model in
//!   `opensuse-spec-model`, re-exported here so existing paths
//!   compile unchanged. The model's stable
//!   surface is the classification, document, and value
//!   helpers; its scanner internals stay doc-hidden seam
//!   items for this crate, not stable API.
//!
#![cfg_attr(
    feature = "registry",
    doc = "- [`validators`]: the validator registry and the fetching seams it judges through."
)]
//!
//! The `registry` feature (on by default) carries the
//! validator registry, the changelog rules, both standalone
//! binaries, and the signature/archive/XML dependency tree
//! behind them. A grammar-only consumer — the stock
//! `.changes` heading grammar in `changelog::stock`, the
//! `.changes` parser, the spec-model re-exports — sets
//! `default-features = false` and links none of that tree;
//! the registry example lives on the `validators` module.

pub mod changelog;
#[cfg(feature = "registry")]
#[doc(hidden)]
pub mod check;
pub use opensuse_spec_model::baselibs;
pub use opensuse_spec_model::capability;
pub use opensuse_spec_model::document;
pub use opensuse_spec_model::preamble;
pub use opensuse_spec_model::prjconf;
pub mod error;
pub use opensuse_spec_model::rpm_file_name;
pub use opensuse_spec_model::spec;
pub use opensuse_spec_model::text;
#[cfg(feature = "registry")]
pub mod validators;
pub use opensuse_spec_model::version;

#[cfg(feature = "registry")]
#[doc(hidden)]
pub mod support;
