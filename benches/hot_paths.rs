//! Criterion benchmarks for the parsing and decision paths a run
//! exercises per package, per request, and per response: spec and
//! `.changes` parsing, the OBS XML meta and request-collection
//! parsers (the public surface over the internal XML scanner), URL
//! sanitizing and encoding, and the retry decision.
//!
//! Fixtures are generated deterministically at bench setup — no
//! corpus files — and each fixture is parsed once before timing,
//! so a fixture that stops parsing fails the bench instead of
//! timing an error path. Run with `cargo bench`; compile-check
//! with `cargo bench --no-run`.

// Benchmarks sit outside the library env seam.
#![allow(clippy::disallowed_methods)]
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use geectl::changelog::changes::parse_changes;
use geectl::error::{ErrorKind, RetryAfterSignal};
use geectl::http::{RETRY_POLICY, cadence_retry_delay, is_retryable_method};
use geectl::obs::{parse_project_meta, parse_request_collection};
use geectl::spec::parse_spec;
use geectl::url::{encode_path_segment, sanitize_url_for_error};
use std::fmt::Write as _;
use std::hint::black_box;
use std::time::Duration;

/// A large spec: hundreds of dependency lines, subpackages, and
/// sources before the `%changelog` stop.
fn spec_fixture() -> String {
    let mut spec = String::from(
        "Name:           example\n\
         Version:        1.2.3\n\
         Release:        1%{?dist}\n\
         Summary:        Example package\n\
         License:        Apache-2.0\n\
         URL:            https://example.org/example\n\
         Source0:        https://example.org/example-1.2.3.tar.gz\n",
    );
    for i in 0..40 {
        let _ = writeln!(spec, "Source{i}:        example-{i}.patch-data");
        let _ = writeln!(spec, "Patch{i}:         example-fix-{i}.patch");
    }
    for i in 0..300 {
        let _ = writeln!(spec, "BuildRequires:  pkgconfig(libexample{i}) >= 1.{i}");
    }
    for i in 0..100 {
        let _ = writeln!(spec, "Requires:       libexample{i} >= 1.{i}");
        let _ = writeln!(spec, "Provides:       example-capability-{i} = 1.2.3");
    }
    spec.push_str("\n%description\nExample package description.\n");
    for i in 0..50 {
        let _ = writeln!(
            spec,
            "\n%package sub{i}\nSummary:        Subpackage {i}\nRequires:       example = 1.2.3\n\n%description sub{i}\nSubpackage {i} description."
        );
    }
    spec.push_str("\n%changelog\n* Mon Jan 01 2024 Example <example@example.org> - 1.2.3-1\n- Initial package.\n");
    spec
}

/// A long `.changes` file: 200 entries with headers and bodies.
fn changes_fixture() -> String {
    let separator = "-".repeat(67);
    let mut changes = String::new();
    for i in (0..200).rev() {
        let _ = writeln!(
            changes,
            "{separator}\nMon Jan  1 00:00:00 UTC 2024 - Example <example@example.org>\n\n- Update to version 1.2.{i}:\n  * Fix the example handling (bsc#1000{i}).\n  * Refresh the example patches.\n"
        );
    }
    changes
}

/// A project meta document with many repositories, paths, and
/// persons: the shape a large project's meta read parses.
fn project_meta_fixture() -> String {
    let mut meta = String::from(
        "<project name=\"example:project\"><title>Example</title>\
         <description>The example project</description>",
    );
    for i in 0..50 {
        let _ = write!(meta, "<person userid=\"user{i}\" role=\"maintainer\"/>");
    }
    for i in 0..40 {
        let _ = write!(
            meta,
            "<repository name=\"repo{i}\"><arch>x86_64</arch><arch>aarch64</arch>\
             <path project=\"example:base{i}\" repository=\"standard\"/>\
             <path project=\"example:project\" repository=\"snapshot\"/></repository>"
        );
    }
    meta.push_str("</project>");
    meta
}

/// A request-search collection page: 200 submit requests.
fn request_collection_fixture() -> String {
    let mut collection = String::from("<collection matches=\"200\">");
    for i in 0..200 {
        let _ = write!(
            collection,
            "<request id=\"{}\" creator=\"user{i}\"><action type=\"submit\">\
             <source project=\"home:user{i}\" package=\"example{i}\"/>\
             <target project=\"example:project\" package=\"example{i}\"/></action>\
             <state name=\"new\" who=\"user{i}\" when=\"2024-01-01T00:00:00\"/></request>",
            1_000_000 + i
        );
    }
    collection.push_str("</collection>");
    collection
}

fn bench_parsers(c: &mut Criterion) {
    let spec = spec_fixture();
    assert_eq!(parse_spec(&spec).name.as_deref(), Some("example"));
    let mut group = c.benchmark_group("parse");
    group.throughput(Throughput::Bytes(spec.len() as u64));
    group.bench_function("spec", |b| b.iter(|| parse_spec(black_box(&spec))));

    let changes = changes_fixture();
    assert_eq!(parse_changes(&changes).entries.len(), 200);
    group.throughput(Throughput::Bytes(changes.len() as u64));
    group.bench_function("changes", |b| b.iter(|| parse_changes(black_box(&changes))));

    let meta = project_meta_fixture();
    assert_eq!(parse_project_meta(&meta).unwrap().repositories.len(), 40);
    group.throughput(Throughput::Bytes(meta.len() as u64));
    group.bench_function("obs_project_meta_xml", |b| {
        b.iter(|| parse_project_meta(black_box(&meta)).unwrap())
    });

    let collection = request_collection_fixture();
    assert_eq!(parse_request_collection(&collection).unwrap().len(), 200);
    group.throughput(Throughput::Bytes(collection.len() as u64));
    group.bench_function("obs_request_collection_xml", |b| {
        b.iter(|| parse_request_collection(black_box(&collection)).unwrap())
    });
    group.finish();
}

fn bench_request_paths(c: &mut Criterion) {
    let mut group = c.benchmark_group("request");
    // The retry decision processes no bytes, so it runs
    // before any byte throughput is set on the group: a
    // throughput set for a neighbouring bench would report
    // a meaningless GiB/s for a branch decision.
    // The cadence admission over each Retry-After shape, the
    // method gate, and the backoff computation.
    group.bench_function("retry_decision", |b| {
        b.iter(|| {
            let floor = Duration::from_secs(5);
            let mut total = Duration::ZERO;
            for signal in [
                RetryAfterSignal::Absent,
                RetryAfterSignal::Wait(Duration::from_secs(10)),
                RetryAfterSignal::Wait(Duration::from_secs(3600)),
                RetryAfterSignal::Unusable,
            ] {
                if let Some(delay) =
                    cadence_retry_delay(black_box(signal), ErrorKind::RateLimited, floor)
                {
                    total += delay;
                }
            }
            for method in ["GET", "PUT", "POST", "DELETE"] {
                if is_retryable_method(black_box(method)) {
                    total += RETRY_POLICY.backoff_for(2);
                }
            }
            total
        })
    });

    let url = "https://user:secret@api.example.org/source/example:project/example?rev=0123456789abcdef&expand=1&token=secret";
    assert!(!sanitize_url_for_error(url).contains("secret"));
    group.throughput(Throughput::Bytes(url.len() as u64));
    group.bench_function("sanitize_url_for_error", |b| {
        b.iter(|| sanitize_url_for_error(black_box(url)))
    });

    let segment = "example:project/with spaces+plus&and=equals";
    group.throughput(Throughput::Bytes(segment.len() as u64));
    group.bench_function("encode_path_segment", |b| {
        b.iter(|| encode_path_segment(black_box(segment)))
    });
    group.finish();
}

criterion_group!(benches, bench_parsers, bench_request_paths);
criterion_main!(benches);
