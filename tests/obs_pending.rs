//! The published `is_pending_code` entry point, judged from outside the
//! crate: this imports `geectl::obs::is_pending_code` the way a consumer
//! does, so it fails to compile if the re-export ever stops being public.
//!
//! The cases below are explicit inputs to the public function, not a
//! second copy of the classifier test: the waiting set is listed
//! literally, so the public contract (these codes are pending, those
//! are not) is pinned even if the internal set ever changes.

// Integration tests drive the binary and the process environment directly,
// outside the library env seam.
#![allow(clippy::disallowed_methods)]
use geectl::obs::is_pending_code;

#[test]
fn is_pending_code_is_public_and_judges_pending_codes() {
    // Every waiting code is pending through the public entry point.
    for code in [
        "blocked",
        "scheduled",
        "scheduling",
        "dispatching",
        "building",
        "signing",
        "finished",
    ] {
        assert!(
            is_pending_code(code),
            "{code} is a waiting code, so it is pending"
        );
    }
    // Terminal codes are not pending.
    for code in [
        "succeeded",
        "failed",
        "unresolvable",
        "broken",
        "excluded",
        "unknown",
    ] {
        assert!(
            !is_pending_code(code),
            "{code} is not a waiting code, so it is not pending"
        );
    }
}
