//! The `.changes` validation layer: the rules over a package
//! snapshot, the `.changes` parser, and the upstream-release
//! types the upstream-releases rule judges. Generation and
//! fetching stay in geectl.

pub mod changes;
pub mod files;
pub mod stock;
pub mod upstream;
pub mod validate;
pub use crate::spec;
pub use crate::version;

pub use upstream::{Release, UpstreamReleases, UpstreamSource};
pub use validate::{
    ExpectedRefs, Finding, PackageSnapshot, Rule, Skipped, ValidateOptions, ValidationReport,
    system_now,
};
