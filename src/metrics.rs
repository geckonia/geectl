//! Observability counters: process-wide totals for the operations a
//! run performs, readable as one snapshot.
//!
//! The counters are plain atomic totals with fixed names and no
//! labels: a label per host, path, or package would grow without
//! bound and carry request coordinates into a diagnostic surface
//! that never names them. The store is in-memory only — a process
//! restart resets it — and recording is one relaxed atomic
//! increment, so a counter never synchronizes with, or blocks, the
//! operation it counts.
//!
//! [`Counters`] is the store type; the process-wide instance the
//! library records into is [`global`], and [`snapshot`] reads it.
//! Library operations always record into the global store — a
//! caller-built [`Counters`] receives only the `record_*` calls
//! made on it directly, never the totals of operations the
//! caller runs, so isolated per-operation totals are not
//! obtainable from a private store. The binary prints the global
//! snapshot as one `metrics ...` line on the debug channel when a
//! command finishes (see [`CountersSnapshot::debug_line`]); stdout
//! never carries it.

use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};

/// The counter store: one atomic total per counted operation.
///
/// The HTTP counters cover every request the transport sends —
/// OBS, Gitea, mirror, and event-stream traffic alike, since all of
/// it funnels through the same executors in [`crate::http`]. The
/// cache counters cover the local-build package cache (the same
/// hits and misses the per-build cache statistics report, summed
/// over the process).
#[derive(Debug, Default)]
pub struct Counters {
    http_requests: AtomicU64,
    http_retries: AtomicU64,
    http_errors: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
}

/// One read of every counter, as plain values.
///
/// Field names are the counter names: snake_case, no labels, the
/// same spelling in the serialized form and in
/// [`CountersSnapshot::debug_line`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct CountersSnapshot {
    /// HTTP attempts sent. Each sent retry is a request, so this
    /// counts attempts, not calls. An attempt that failed before
    /// it was sent (an invalid URL, DNS, the connection, the
    /// proxy, the TLS handshake) counts nowhere here.
    pub http_requests: u64,
    /// Sent HTTP attempts beyond the first sent attempt in a
    /// retry loop: the subset of `http_requests` the retry
    /// policy re-issued onto the wire.
    pub http_retries: u64,
    /// HTTP calls that returned an error, after any retries: one
    /// per call through the retry executor, the single-attempt
    /// executor, a mirror download chain, or an event-stream
    /// open, including a call refused before sending (the
    /// transport guard, an invalid byte cap, a mirror chain
    /// error after a successful hop). A call that failed an
    /// attempt and then succeeded counts in `http_retries`, not
    /// here. Credential resolution before a call runs is not an
    /// HTTP call and counts nowhere.
    pub http_errors: u64,
    /// Local-build package-cache hits: a cached package (or the
    /// preinstall image) reused without a download.
    pub cache_hits: u64,
    /// Local-build package-cache misses: a package (or the
    /// preinstall image) the cache did not hold a usable copy of,
    /// so a download was attempted. The miss counts whether the
    /// download then succeeds or not, like the per-build
    /// statistics it mirrors.
    pub cache_misses: u64,
}

impl CountersSnapshot {
    /// The snapshot as the debug channel's summary line:
    /// `metrics http_requests=<n> http_retries=<n> ...`, one
    /// `name=value` pair per counter in field order. Values only —
    /// no host, path, or package name ever reaches the line.
    pub fn debug_line(&self) -> String {
        format!(
            "metrics http_requests={} http_retries={} http_errors={} cache_hits={} cache_misses={}",
            self.http_requests,
            self.http_retries,
            self.http_errors,
            self.cache_hits,
            self.cache_misses
        )
    }
}

/// Increment one counter, saturating at `u64::MAX`: a wrapped total
/// would read as a small number for a process that counted past
/// the ceiling.
fn increment(counter: &AtomicU64) {
    let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        Some(value.saturating_add(1))
    });
}

impl Counters {
    /// An empty store: every counter at zero.
    pub const fn new() -> Self {
        Counters {
            http_requests: AtomicU64::new(0),
            http_retries: AtomicU64::new(0),
            http_errors: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
        }
    }

    /// Record one HTTP attempt sent. `retry` marks a sent
    /// attempt beyond the first sent attempt in a retry loop,
    /// counted in both `http_requests` and `http_retries`. A
    /// request that fails before it is sent (credentials
    /// refused, transport guard, an invalid URL, DNS, the
    /// connection, the proxy, the TLS handshake) records
    /// nothing: no attempt reached the wire.
    pub fn record_http_request(&self, retry: bool) {
        increment(&self.http_requests);
        if retry {
            increment(&self.http_retries);
        }
    }

    /// Record one HTTP call returning an error to its caller.
    pub fn record_http_error(&self) {
        increment(&self.http_errors);
    }

    /// Record one package-cache hit.
    pub fn record_cache_hit(&self) {
        increment(&self.cache_hits);
    }

    /// Record one package-cache miss.
    pub fn record_cache_miss(&self) {
        increment(&self.cache_misses);
    }

    /// Read every counter. The values are read one by one, so a
    /// snapshot taken while other threads record is a close
    /// approximation, never a torn value: each counter is exact at
    /// the moment it is read.
    pub fn snapshot(&self) -> CountersSnapshot {
        CountersSnapshot {
            http_requests: self.http_requests.load(Ordering::Relaxed),
            http_retries: self.http_retries.load(Ordering::Relaxed),
            http_errors: self.http_errors.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
        }
    }
}

/// The process-wide store the library records into.
static GLOBAL: Counters = Counters::new();

/// The process-wide counter store.
pub fn global() -> &'static Counters {
    &GLOBAL
}

/// The process-wide counters, as one snapshot.
pub fn snapshot() -> CountersSnapshot {
    GLOBAL.snapshot()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fresh_store_snapshots_zero() {
        assert_eq!(Counters::new().snapshot(), CountersSnapshot::default());
    }

    #[test]
    fn recording_counts_each_counter() {
        let counters = Counters::new();
        counters.record_http_request(false);
        counters.record_http_request(true);
        counters.record_http_request(true);
        counters.record_http_error();
        counters.record_cache_hit();
        counters.record_cache_hit();
        counters.record_cache_miss();
        assert_eq!(
            counters.snapshot(),
            CountersSnapshot {
                http_requests: 3,
                http_retries: 2,
                http_errors: 1,
                cache_hits: 2,
                cache_misses: 1,
            }
        );
    }

    #[test]
    fn counters_saturate_instead_of_wrapping() {
        let counters = Counters::new();
        counters.http_requests.store(u64::MAX, Ordering::Relaxed);
        counters.record_http_request(false);
        assert_eq!(counters.snapshot().http_requests, u64::MAX);
    }

    #[test]
    fn the_debug_line_names_every_counter() {
        let snapshot = CountersSnapshot {
            http_requests: 4,
            http_retries: 1,
            http_errors: 2,
            cache_hits: 3,
            cache_misses: 5,
        };
        assert_eq!(
            snapshot.debug_line(),
            "metrics http_requests=4 http_retries=1 http_errors=2 cache_hits=3 cache_misses=5"
        );
    }

    #[test]
    fn the_snapshot_serializes_with_counter_names() {
        let counters = Counters::new();
        counters.record_http_request(true);
        let value = serde_json::to_value(counters.snapshot()).unwrap();
        assert_eq!(value["http_requests"], 1);
        assert_eq!(value["http_retries"], 1);
        assert_eq!(value["http_errors"], 0);
        assert_eq!(value["cache_hits"], 0);
        assert_eq!(value["cache_misses"], 0);
    }

    #[test]
    fn concurrent_recording_loses_no_increment() {
        let counters = Counters::new();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                crate::env::spawn_scoped(scope, || {
                    for _ in 0..1_000 {
                        counters.record_http_request(true);
                        counters.record_cache_hit();
                    }
                });
            }
        });
        let snapshot = counters.snapshot();
        assert_eq!(snapshot.http_requests, 8_000);
        assert_eq!(snapshot.http_retries, 8_000);
        assert_eq!(snapshot.cache_hits, 8_000);
    }
}
