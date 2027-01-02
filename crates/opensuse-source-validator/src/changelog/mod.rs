//! The `.changes` layer: the parsers (the canonical
//! validation parser in [`changes`], the stock heading
//! grammar in [`stock`]) and, with the `registry` feature,
//! the rules over a package snapshot and the
//! upstream-release types the upstream-releases rule judges.
//! Generation and fetching stay in geectl.

pub mod changes;
pub mod files;
pub mod stock;
#[cfg(feature = "registry")]
pub mod upstream;
#[cfg(feature = "registry")]
pub mod validate;
pub use crate::spec;
pub use crate::version;

#[cfg(feature = "registry")]
pub use upstream::{Release, UpstreamReleases, UpstreamSource};
#[cfg(feature = "registry")]
pub use validate::{
    ExpectedRefs, Finding, PackageSnapshot, Rule, Skipped, ValidateOptions, ValidationOverrides,
    ValidationReport, system_now, validate_with_expected_refs_and_overrides,
    validate_with_overrides,
};
