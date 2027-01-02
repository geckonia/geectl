//! Differential oracle: `rpmspec --parse` (librpm, evaluated)
//! against the as-written document model.
//!
//! Test-only, no FFI, no new dependency. Skips only when
//! `rpmspec` is not on PATH, so environments without rpm
//! still pass; the `test` CI job installs rpm and sets
//! `GEECTL_RPMSPEC_EXPECTED`, and there a missing
//! `rpmspec` fails instead of skipping, so the oracle
//! cannot silently stop gating. It pins the boundary:
//!
//! - rpm evaluates: macros expand, `%if` resolves to the
//!   taken branch, comments vanish, unknown tags and
//!   NBSP whitespace are hard errors.
//! - the model keeps source fidelity: both conditional
//!   branches, comments, as-written values.
//!
//! Normalisation: only preamble tag names at conditional
//! depth zero are compared as multisets, because those
//! are the tags both readings must agree on. Conditional
//! tags are rpm-evaluated state, not model state.

// Integration test: rpmspec child + temp file, no env seam in this crate.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use opensuse_spec_model::document::parse_document;

fn rpmspec_parse(spec: &str) -> Option<(bool, String)> {
    // rpmspec --parse takes a file, not stdin. Only a
    // missing rpmspec skips, and only where the oracle is
    // not expected: a leg that installs rpm sets
    // GEECTL_RPMSPEC_EXPECTED, and there a missing rpmspec
    // panics instead of silently skipping the oracle.
    // Every other failure is a harness bug and panics.
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "spec-model-oracle-{}-{}.spec",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, spec).expect("write oracle spec");
    let out = Command::new("rpmspec").arg("--parse").arg(&path).output();
    let _ = std::fs::remove_file(&path);
    let out = match out {
        Ok(out) => out,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            assert!(
                !std::env::var_os("GEECTL_RPMSPEC_EXPECTED").is_some_and(|v| !v.is_empty()),
                "GEECTL_RPMSPEC_EXPECTED is set but rpmspec is not on PATH: \
                 the differential oracle must run in this leg, not skip"
            );
            return None;
        }
        Err(e) => panic!("rpmspec present but unusable: {e}"),
    };
    Some((
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    ))
}

fn model_preamble_tags(spec: &str) -> BTreeMap<String, usize> {
    let doc = parse_document(spec);
    let mut counts = BTreeMap::new();
    for (line, tag) in doc.tags() {
        if line.in_preamble() && line.macro_depth == 0 && line.conditional_depth() == 0 {
            *counts.entry(tag.name.to_ascii_lowercase()).or_insert(0) += 1;
        }
    }
    counts
}

fn rpm_preamble_tags(parsed: &str) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for line in parsed.lines() {
        if line.starts_with('%') {
            break;
        }
        if let Some((name, _)) = line.split_once(':') {
            let name = name.trim().trim_end_matches(|c: char| c.is_ascii_digit());
            let name = name.split('(').next().unwrap_or(name);
            if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphabetic()) {
                *counts.entry(name.to_ascii_lowercase()).or_insert(0) += 1;
            }
        }
    }
    counts
}

const BASIC: &str = "\
Name: probe
Version: 1.0
Release: 1
Summary: Probe %{name}
License: MIT
Source0: %{name}-%{version}.tar.gz
Patch1: fix.patch
BuildRequires: gcc
Requires(post): /bin/true
%description
Desc.
";

#[test]
fn preamble_tags_agree_with_rpmspec() {
    let Some((ok, parsed)) = rpmspec_parse(BASIC) else {
        eprintln!("rpmspec not on PATH; oracle skipped");
        return;
    };
    assert!(ok, "rpmspec rejected the basic spec: {parsed}");
    assert_eq!(model_preamble_tags(BASIC), rpm_preamble_tags(&parsed));
}

#[test]
fn conditional_is_evaluated_by_rpm_kept_by_model() {
    let spec = "\
Name: probe
Version: 1.0
Release: 1
Summary: x
License: MIT
%if 0
BuildRequires: never-dep
%else
BuildRequires: always-dep
%endif
%description
d
";
    let doc = parse_document(spec);
    let guarded: Vec<_> = doc
        .tags()
        .filter(|(line, _)| line.conditional_depth() > 0)
        .map(|(_, tag)| tag.value)
        .collect();
    assert_eq!(guarded, ["never-dep", "always-dep"]);
    let Some((ok, parsed)) = rpmspec_parse(spec) else {
        return;
    };
    assert!(ok, "rpmspec rejected the conditional spec: {parsed}");
    assert!(parsed.contains("always-dep"), "{parsed}");
    assert!(!parsed.contains("never-dep"), "{parsed}");
}

#[test]
fn unknown_tag_and_nbsp_are_rpm_errors_not_model_errors() {
    // The model is grammar, not validity: tag validity is
    // the consumer's judgement. rpm hard-errors on both
    // shapes; that divergence is intentional source
    // fidelity, recorded here so it cannot drift silently.
    for spec in [
        "Name: probe\nVersion: 1.0\nRelease: 1\nSummary: x\nLicense: MIT\nBogusTag: nope\n%description\nd\n",
        "Name:\u{a0}probe\nVersion: 1.0\nRelease: 1\nSummary: x\nLicense: MIT\n%description\nd\n",
    ] {
        assert!(model_preamble_tags(spec).contains_key("name"));
        let Some((ok, parsed)) = rpmspec_parse(spec) else {
            return;
        };
        assert!(!ok, "rpmspec unexpectedly accepted: {spec:?}: {parsed}");
    }
}
