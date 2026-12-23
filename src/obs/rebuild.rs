//! The rebuild decision: whether a broken package cell is worth
//! re-triggering, as one typed verdict over the build leaves.
//!
//! The criteria compose the primitives a consumer would otherwise
//! re-derive over raw history: the current build code
//! ([`ObsClient::build_status`]), the job history
//! ([`ObsClient::job_history`]), and the build log tail
//! ([`ObsClient::build_log`]). A cell is worth rebuilding when it
//! is `failed` or `broken`, its consecutive failures since the
//! last non-failure are below the caller's threshold, or — at or
//! above the threshold — its log tail carries the stuck-job
//! marker. Jobs whose reason is `meta change` neither count as
//! failures nor end the run: a meta change re-schedules the
//! package without judging its sources.
//!
//! Two cells never rebuild. An `unresolvable` cell cannot start
//! until its dependencies resolve, so a re-trigger only repeats
//! the solver failure. A cell already pending (`scheduled`,
//! `building`, or any other in-flight code
//! [`is_pending_code`] names) is already on its way: re-triggering
//! it duplicates the queued work instead of advancing it. Every
//! other code — `succeeded`, `disabled`, `excluded`, an unknown
//! code, or no status at all — also skips: the decision fails
//! closed and only a proven `failed`/`broken` cell rebuilds.
//!
//! The threshold is the caller's policy, never a baked-in
//! constant: [`RebuildPolicy`] carries it, and this module only
//! applies it.

use std::num::NonZeroU32;

use super::build::{BuildLogQuery, JobHistoryEntry, is_pending_code};
use super::client::ObsClient;
use crate::error::{ErrorKind, GeectlError};

/// The log line a worker leaves when it kills a job it judges
/// stuck. Its presence in the log tail is the stuck evidence the
/// decision reads at or above the failure threshold.
pub const STUCK_LOG_MARKER: &str = "Job seems to be stuck here, killed.";

/// How much of the log tail the composed decision reads for the
/// stuck marker: the last 4 KiB, where the kill line lands.
const STUCK_LOG_TAIL_BYTES: i64 = 4096;

/// The first job-history window the composed decision fetches,
/// capped so a large caller threshold does not turn into a large
/// first read. The window doubles while it cannot decide.
const INITIAL_HISTORY_LIMIT_CAP: u32 = 1024;

/// The caller's rebuild policy. The threshold is supplied by the
/// caller; no default is baked in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RebuildPolicy {
    /// Rebuild while the consecutive failures since the last
    /// non-failure are strictly below this count. At or above
    /// it, only stuck-log evidence rebuilds.
    pub failure_threshold: NonZeroU32,
}

impl RebuildPolicy {
    /// A policy rebuilding below `failure_threshold` consecutive
    /// failures.
    pub const fn new(failure_threshold: NonZeroU32) -> Self {
        Self { failure_threshold }
    }
}

/// Why a cell is worth rebuilding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RebuildReason {
    /// The consecutive failures are below the caller's
    /// threshold: the failure may still be transient.
    BelowFailureThreshold {
        /// Consecutive failures since the last non-failure,
        /// `meta change` jobs aside.
        consecutive_failures: u32,
        /// The caller's threshold the count is below.
        failure_threshold: u32,
    },
    /// The count reached the threshold, but the log tail carries
    /// [`STUCK_LOG_MARKER`]: the last job was killed as stuck,
    /// not judged on its sources.
    StuckLog {
        /// Consecutive failures observed since the last
        /// non-failure, `meta change` jobs aside. From
        /// [`ObsClient::rebuild_decision`] this is a lower
        /// bound: the fetch stops once the threshold is proven.
        consecutive_failures: u32,
        /// The caller's threshold the count reached.
        failure_threshold: u32,
    },
}

/// Why a cell is not rebuilt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RebuildSkipReason {
    /// The cell is `unresolvable`: it cannot start until its
    /// dependencies resolve.
    Unresolvable,
    /// The cell is already in flight under this code
    /// (`scheduled`, `building`, ...): re-triggering it would
    /// duplicate the queued work.
    AlreadyPending {
        /// The in-flight build code.
        code: String,
    },
    /// The cell is not `failed` or `broken` under this code
    /// (`succeeded`, `disabled`, an unknown code, ...): nothing
    /// to rebuild, or nothing proven broken.
    NotBroken {
        /// The current build code.
        code: String,
    },
    /// No build status is known for the cell.
    NoStatus,
    /// The consecutive failures reached the caller's threshold
    /// and the log tail carries no stuck evidence.
    FailureThresholdReached {
        /// Consecutive failures observed since the last
        /// non-failure, `meta change` jobs aside. From
        /// [`ObsClient::rebuild_decision`] this is a lower
        /// bound: the fetch stops once the threshold is proven.
        consecutive_failures: u32,
        /// The caller's threshold the count reached.
        failure_threshold: u32,
    },
}

/// The rebuild verdict for one package cell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RebuildDecision {
    /// Re-trigger the cell; the reason carries the evidence.
    Rebuild {
        /// Why the cell is worth rebuilding.
        reason: RebuildReason,
    },
    /// Leave the cell alone; the reason says why.
    Skip {
        /// Why the cell is not rebuilt.
        reason: RebuildSkipReason,
    },
}

impl RebuildDecision {
    /// Whether the verdict is to re-trigger the cell.
    pub fn should_rebuild(&self) -> bool {
        matches!(self, RebuildDecision::Rebuild { .. })
    }
}

/// The current-code classification both decision forms share:
/// only a proven `failed`/`broken` cell is eligible.
enum CurrentCode {
    Eligible,
    Skip(RebuildSkipReason),
}

fn classify_current_code(current_code: Option<&str>) -> CurrentCode {
    match current_code {
        None => CurrentCode::Skip(RebuildSkipReason::NoStatus),
        Some("unresolvable") => CurrentCode::Skip(RebuildSkipReason::Unresolvable),
        Some(code) if is_pending_code(code) => {
            CurrentCode::Skip(RebuildSkipReason::AlreadyPending {
                code: code.to_string(),
            })
        }
        Some("failed" | "broken") => CurrentCode::Eligible,
        Some(code) => CurrentCode::Skip(RebuildSkipReason::NotBroken {
            code: code.to_string(),
        }),
    }
}

/// Consecutive failures at the head of `history` (newest first,
/// as [`ObsClient::job_history`] returns it), and whether a
/// non-failure ended the run inside the slice. `meta change`
/// jobs neither count nor end the run. Without the terminator
/// the count is a lower bound over a truncated history.
fn consecutive_failures(history: &[JobHistoryEntry]) -> (u32, bool) {
    let mut count: u32 = 0;
    for entry in history {
        if entry.reason.as_deref() == Some("meta change") {
            continue;
        }
        if entry.code == "failed" {
            count = count.saturating_add(1);
        } else {
            return (count, true);
        }
    }
    (count, false)
}

/// Decide from evidence the caller already holds: the cell's
/// current build code, its job history newest first (as
/// [`ObsClient::job_history`] returns it), and its log tail when
/// read. The history and log are only read for an eligible
/// `failed`/`broken` cell, and the log only at or above the
/// threshold, so a caller may pass an empty history and no log
/// for a cell the current code already skips. The count is exact
/// over the supplied history; a caller passing a truncated
/// history owns the truncation — [`ObsClient::rebuild_decision`]
/// fetches enough history to decide.
pub fn rebuild_decision(
    current_code: Option<&str>,
    history: &[JobHistoryEntry],
    log_tail: Option<&str>,
    policy: &RebuildPolicy,
) -> RebuildDecision {
    if let CurrentCode::Skip(reason) = classify_current_code(current_code) {
        return RebuildDecision::Skip { reason };
    }
    let failure_threshold = policy.failure_threshold.get();
    let (consecutive_failures, _) = consecutive_failures(history);
    if consecutive_failures < failure_threshold {
        return RebuildDecision::Rebuild {
            reason: RebuildReason::BelowFailureThreshold {
                consecutive_failures,
                failure_threshold,
            },
        };
    }
    if log_tail.is_some_and(|log| log.contains(STUCK_LOG_MARKER)) {
        return RebuildDecision::Rebuild {
            reason: RebuildReason::StuckLog {
                consecutive_failures,
                failure_threshold,
            },
        };
    }
    RebuildDecision::Skip {
        reason: RebuildSkipReason::FailureThresholdReached {
            consecutive_failures,
            failure_threshold,
        },
    }
}

impl ObsClient<'_> {
    /// The composed rebuild decision for `package` in
    /// `repository`/`arch`: read the current code, and only for
    /// an eligible `failed`/`broken` cell the job history, and
    /// only at or above the threshold the log tail. An
    /// `unresolvable` or already-pending cell skips on the
    /// current code alone, with no history or log read, so
    /// asking twice never re-triggers queued work.
    ///
    /// The history fetch widens until the count is decided: a
    /// window full of failures and `meta change` jobs below the
    /// threshold proves nothing about the older jobs behind it,
    /// so the window doubles and re-reads. A count below the
    /// threshold is therefore exact; a count at or above it is
    /// the observed lower bound, as the fetch stops once the
    /// threshold is proven. Requires OBS credentials.
    pub fn rebuild_decision(
        &self,
        project: &str,
        package: &str,
        repository: &str,
        arch: &str,
        policy: &RebuildPolicy,
    ) -> Result<RebuildDecision, GeectlError> {
        let current_code = self.build_status(project, package, repository, arch)?;
        if let CurrentCode::Skip(reason) = classify_current_code(current_code.as_deref()) {
            return Ok(RebuildDecision::Skip { reason });
        }
        let failure_threshold = policy.failure_threshold.get();
        let mut limit = failure_threshold
            .saturating_add(1)
            .min(INITIAL_HISTORY_LIMIT_CAP);
        let consecutive_failures = loop {
            let history =
                self.job_history(project, repository, arch, Some(package), Some(limit), None)?;
            let (count, terminated) = consecutive_failures(&history);
            let exhausted = history.len() < limit as usize;
            if terminated || exhausted || count >= failure_threshold {
                break count;
            }
            // The window is full of failures and meta changes
            // below the threshold: older jobs decide the count.
            limit = limit.checked_mul(2).ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "cannot decide a rebuild for {project}/{package} ({repository}/{arch}): \
                         the job history is too large to count below the failure threshold"
                    ),
                )
            })?;
        };
        if consecutive_failures < failure_threshold {
            return Ok(RebuildDecision::Rebuild {
                reason: RebuildReason::BelowFailureThreshold {
                    consecutive_failures,
                    failure_threshold,
                },
            });
        }
        let log = self.build_log(
            project,
            package,
            repository,
            arch,
            &BuildLogQuery {
                start: Some(-STUCK_LOG_TAIL_BYTES),
                ..BuildLogQuery::default()
            },
        )?;
        if log
            .as_ref()
            .is_some_and(|log| log.text.contains(STUCK_LOG_MARKER))
        {
            return Ok(RebuildDecision::Rebuild {
                reason: RebuildReason::StuckLog {
                    consecutive_failures,
                    failure_threshold,
                },
            });
        }
        Ok(RebuildDecision::Skip {
            reason: RebuildSkipReason::FailureThresholdReached {
                consecutive_failures,
                failure_threshold,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::obs::test_support::{FakeHttp, basic_credentials};

    fn policy(threshold: u32) -> RebuildPolicy {
        RebuildPolicy::new(NonZeroU32::new(threshold).unwrap())
    }

    fn entry(code: &str, reason: Option<&str>) -> JobHistoryEntry {
        JobHistoryEntry {
            repository: None,
            arch: None,
            package: "foo".to_string(),
            rev: None,
            srcmd5: None,
            versrel: None,
            bcnt: None,
            readytime: None,
            starttime: None,
            endtime: None,
            code: code.to_string(),
            uri: None,
            workerid: None,
            hostarch: None,
            reason: reason.map(str::to_string),
            verifymd5: None,
        }
    }

    fn failed() -> JobHistoryEntry {
        entry("failed", Some("source change"))
    }

    #[test]
    fn below_threshold_rebuilds_and_meta_change_neither_counts_nor_ends() {
        // Newest first: a meta-change failure and a meta-change
        // success sit inside the run; only the two real failures
        // count, and the older success ends the run.
        let history = vec![
            failed(),
            entry("failed", Some("meta change")),
            entry("succeeded", Some("meta change")),
            failed(),
            entry("succeeded", Some("source change")),
            failed(),
        ];
        assert_eq!(
            rebuild_decision(Some("failed"), &history, None, &policy(3)),
            RebuildDecision::Rebuild {
                reason: RebuildReason::BelowFailureThreshold {
                    consecutive_failures: 2,
                    failure_threshold: 3,
                },
            }
        );
        // A broken cell with no recorded job rebuilds the same
        // way: zero failures is below any threshold.
        assert_eq!(
            rebuild_decision(Some("broken"), &[], None, &policy(1)),
            RebuildDecision::Rebuild {
                reason: RebuildReason::BelowFailureThreshold {
                    consecutive_failures: 0,
                    failure_threshold: 1,
                },
            }
        );
    }

    #[test]
    fn at_threshold_only_stuck_log_rebuilds() {
        let history = vec![failed(), failed(), failed()];
        assert_eq!(
            rebuild_decision(Some("failed"), &history, None, &policy(3)),
            RebuildDecision::Skip {
                reason: RebuildSkipReason::FailureThresholdReached {
                    consecutive_failures: 3,
                    failure_threshold: 3,
                },
            }
        );
        assert_eq!(
            rebuild_decision(
                Some("failed"),
                &history,
                Some("building...\nJob seems to be stuck here, killed.\n"),
                &policy(3)
            ),
            RebuildDecision::Rebuild {
                reason: RebuildReason::StuckLog {
                    consecutive_failures: 3,
                    failure_threshold: 3,
                },
            }
        );
        // The caller's threshold is the policy: the same history
        // is below a threshold of four, no log needed.
        assert!(rebuild_decision(Some("failed"), &history, None, &policy(4)).should_rebuild());
    }

    #[test]
    fn unresolvable_pending_and_not_broken_skip_on_current_code() {
        let stuck = Some(STUCK_LOG_MARKER);
        assert_eq!(
            rebuild_decision(Some("unresolvable"), &[], stuck, &policy(3)),
            RebuildDecision::Skip {
                reason: RebuildSkipReason::Unresolvable,
            }
        );
        for code in [
            "scheduled",
            "scheduling",
            "dispatching",
            "building",
            "blocked",
            "signing",
            "finished",
        ] {
            assert_eq!(
                rebuild_decision(Some(code), &[], stuck, &policy(3)),
                RebuildDecision::Skip {
                    reason: RebuildSkipReason::AlreadyPending {
                        code: code.to_string(),
                    },
                },
                "{code}"
            );
        }
        for code in ["succeeded", "disabled", "excluded", "banana"] {
            assert_eq!(
                rebuild_decision(Some(code), &[], stuck, &policy(3)),
                RebuildDecision::Skip {
                    reason: RebuildSkipReason::NotBroken {
                        code: code.to_string(),
                    },
                },
                "{code}"
            );
        }
        assert_eq!(
            rebuild_decision(None, &[], stuck, &policy(3)),
            RebuildDecision::Skip {
                reason: RebuildSkipReason::NoStatus,
            }
        );
    }

    const STATUS_URL: &str = "https://api.opensuse.org/build/home:test/standard/x86_64/foo/_status";
    const LOG_URL: &str =
        "https://api.opensuse.org/build/home:test/standard/x86_64/foo/_log?nostream=1&start=-4096";

    fn history_url(limit: u32) -> String {
        format!(
            "https://api.opensuse.org/build/home:test/standard/x86_64/_jobhistory?package=foo&limit={limit}"
        )
    }

    fn status(code: &str) -> String {
        format!("<status package=\"foo\" code=\"{code}\"/>")
    }

    /// Job history wire form, oldest first; `endtime` orders the
    /// parsed entries newest first.
    fn history_wire(entries: &[(&str, &str)]) -> String {
        let mut body = String::from("<jobhistlist>");
        for (index, (code, reason)) in entries.iter().enumerate() {
            body.push_str(&format!(
                "<jobhist package=\"foo\" code=\"{code}\" reason=\"{reason}\" endtime=\"{}\"/>",
                1000 + index
            ));
        }
        body.push_str("</jobhistlist>");
        body
    }

    #[test]
    fn client_pending_and_unresolvable_read_no_history_or_log() {
        for (code, reason) in [
            (
                "scheduled",
                RebuildSkipReason::AlreadyPending {
                    code: "scheduled".to_string(),
                },
            ),
            ("unresolvable", RebuildSkipReason::Unresolvable),
        ] {
            let http = FakeHttp::new().with_get(STATUS_URL, &status(code));
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            assert_eq!(
                client
                    .rebuild_decision("home:test", "foo", "standard", "x86_64", &policy(3))
                    .unwrap(),
                RebuildDecision::Skip { reason }
            );
            assert_eq!(http.get_calls().len(), 1);
            assert!(http.get_bytes_calls().is_empty());
        }
    }

    #[test]
    fn client_below_threshold_reads_no_log() {
        let http = FakeHttp::new()
            .with_get(STATUS_URL, &status("failed"))
            .with_get(
                &history_url(4),
                &history_wire(&[("succeeded", "source change"), ("failed", "source change")]),
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .rebuild_decision("home:test", "foo", "standard", "x86_64", &policy(3))
                .unwrap(),
            RebuildDecision::Rebuild {
                reason: RebuildReason::BelowFailureThreshold {
                    consecutive_failures: 1,
                    failure_threshold: 3,
                },
            }
        );
        assert!(http.get_bytes_calls().is_empty());
    }

    #[test]
    fn client_at_threshold_reads_log_tail_for_stuck_marker() {
        let history = history_wire(&[
            ("failed", "source change"),
            ("failed", "source change"),
            ("failed", "source change"),
        ]);
        let http = FakeHttp::new()
            .with_get(STATUS_URL, &status("failed"))
            .with_get(&history_url(4), &history)
            .with_get_bytes(LOG_URL, b"tail\nJob seems to be stuck here, killed.\n");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .rebuild_decision("home:test", "foo", "standard", "x86_64", &policy(3))
                .unwrap(),
            RebuildDecision::Rebuild {
                reason: RebuildReason::StuckLog {
                    consecutive_failures: 3,
                    failure_threshold: 3,
                },
            }
        );
        assert_eq!(http.get_bytes_calls().len(), 1);

        // No log at all is no stuck evidence: the threshold skip
        // stands.
        let http = FakeHttp::new()
            .with_get(STATUS_URL, &status("failed"))
            .with_get(&history_url(4), &history)
            .with_get_bytes_error_sequence(LOG_URL, &[ErrorKind::NotFound]);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .rebuild_decision("home:test", "foo", "standard", "x86_64", &policy(3))
                .unwrap(),
            RebuildDecision::Skip {
                reason: RebuildSkipReason::FailureThresholdReached {
                    consecutive_failures: 3,
                    failure_threshold: 3,
                },
            }
        );
    }

    #[test]
    fn client_widens_history_window_full_of_meta_changes() {
        // Threshold two: the first window (limit three) is all
        // meta changes, which decide nothing; the widened window
        // reaches the two failures and the older success.
        let http = FakeHttp::new()
            .with_get(STATUS_URL, &status("failed"))
            .with_get(
                &history_url(3),
                &history_wire(&[
                    ("failed", "meta change"),
                    ("failed", "meta change"),
                    ("failed", "meta change"),
                ]),
            )
            .with_get(
                &history_url(6),
                &history_wire(&[
                    ("succeeded", "source change"),
                    ("failed", "source change"),
                    ("failed", "source change"),
                    ("failed", "meta change"),
                    ("failed", "meta change"),
                    ("failed", "meta change"),
                ]),
            )
            .with_get_bytes(LOG_URL, b"plain failure tail\n");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .rebuild_decision("home:test", "foo", "standard", "x86_64", &policy(2))
                .unwrap(),
            RebuildDecision::Skip {
                reason: RebuildSkipReason::FailureThresholdReached {
                    consecutive_failures: 2,
                    failure_threshold: 2,
                },
            }
        );
        let urls: Vec<String> = http.get_calls().into_iter().map(|(url, _)| url).collect();
        assert!(urls.contains(&history_url(3)), "{urls:?}");
        assert!(urls.contains(&history_url(6)), "{urls:?}");
    }
}
