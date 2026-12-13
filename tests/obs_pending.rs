//! The published `is_pending_code` entry point, judged from outside the
//! crate: this imports `geectl::obs::is_pending_code` the way a consumer
//! does, so it fails to compile if the re-export ever stops being public.

use geectl::obs::is_pending_code;

#[test]
fn is_pending_code_is_public_and_judges_pending_codes() {
    assert!(is_pending_code("building"));
    assert!(!is_pending_code("succeeded"));
}
