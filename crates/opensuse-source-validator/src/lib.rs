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
//! // No submission target is known, so that rule reports skipped.
//! assert!(skipped.iter().any(|line| line.contains("version-downgrade")));
//! ```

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
