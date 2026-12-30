//! The public `ValidationCtx` literal shape: a downstream
//! consumer constructs it with every field named, no
//! `..Default::default()`. Adding a field breaks that literal
//! (E0063), so the shape is pinned here from outside the crate,
//! the way a consumer sees it; run configuration that is not
//! part of the context rides on the registry instead.

#![cfg(feature = "registry")]

use opensuse_source_validator::validators::ValidationCtx;

#[test]
fn validation_ctx_complete_literal_names_every_field() {
    let ctx = ValidationCtx {
        target_kind: None,
        target_package: None,
        downloader: None,
        committed: None,
        changelog: None,
        changelog_entries: None,
        service_policy: None,
    };
    assert!(ctx.target_kind.is_none());
    assert!(ctx.target_package.is_none());
    assert!(ctx.downloader.is_none());
    assert!(ctx.committed.is_none());
    assert!(ctx.changelog.is_none());
    assert!(ctx.changelog_entries.is_none());
    assert!(ctx.service_policy.is_none());
}

#[test]
fn registry_purpose_defaults_to_submission_and_is_configuration() {
    use opensuse_source_validator::validators::{ValidationPurpose, ValidatorRegistry};

    assert_eq!(
        ValidatorRegistry::new().purpose(),
        ValidationPurpose::Submission
    );
    assert_eq!(
        ValidatorRegistry::new()
            .with_purpose(ValidationPurpose::LocalBuild)
            .purpose(),
        ValidationPurpose::LocalBuild
    );
}
