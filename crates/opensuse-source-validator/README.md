# opensuse-source-validator

Typed source-package validation for openSUSE packaging: the
`.changes` validation rules and the validator registry, over the
spec model in `opensuse-spec-model` (re-exported here)
(copyright-holder, changelog, source-files, byte-content,
baselibs, stale-changes, rust-service, service-mode, patches-applied,
spec-shape, forbidden-files-paths, name-target, version-downgrade,
and the fetching source-url check behind injected traits).

Pure checks over typed inputs (`EffectivePackage` /
`PackageSnapshot` in, `Finding`s out); network fetching stays in
the caller behind the `UrlDownloader` / `CommittedFiles` seams.
Versioned in lockstep with geectl, which re-exports this crate as
`geectl::validators` / `geectl::changelog`.

## Features

The `registry` feature is on by default: the validator
registry, the changelog rules and upstream-release types,
both standalone binaries, and the signature/archive/XML
dependency tree behind them. Existing consumers compile
unchanged.

A grammar-only consumer — the stock `.changes` heading
grammar (`changelog::stock`), the `.changes` parser, the
spec-model re-exports — depends on the crate with
`default-features = false` and links none of that tree:
the only direct dependencies left are the spec model and
`time`.

## Example

Run the built-in registry over an in-memory file set. Content
rides only for `.spec` and `.changes` files; other files are
present by name. Findings carry a severity and a rule; rules
that could not run report through `skipped`, never as a pass:

```rust
use opensuse_source_validator::validators::{
    EffectivePackage, Severity, ValidationCtx, ValidatorRegistry,
};

let package = EffectivePackage::new(vec![
    (
        "foo.spec".to_string(),
        "Name: foo\nVersion: 1.0\nSource0: foo-1.0.tar.gz\n\n%changelog\n"
            .to_string(),
    ),
    (
        "foo.changes".to_string(),
        format!(
            "{}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n",
            "-".repeat(67)
        ),
    ),
]);
let registry = ValidatorRegistry::new();
let findings = registry.run(&package, None, ValidationCtx::default());
for finding in &findings {
    println!("{}", finding.render());
}
let skipped = registry.skipped(&package, None, ValidationCtx::default());
for line in &skipped {
    println!("{line}");
}
// foo-1.0.tar.gz is not in the file set: the sole finding.
assert_eq!(findings.len(), 1);
assert_eq!(findings[0].severity, Severity::Error);
assert_eq!(findings[0].rule, "source-entry-unresolved");
assert!(findings[0].render().contains("source-entry-unresolved"));
// No base to compare against, so that rule reports skipped.
assert!(skipped.iter().any(|line| line.contains("version-downgrade")));
```

## Standalone check

`opensuse-source-check` runs the registry over a local package
directory before submission — no geectl, OBS client, or auth:

    opensuse-source-check [--base DIR] [--entries N] [--force]
                          [--allow-history-rewrite]
                          [--target tumbleweed|release] DIR

Findings print one per line; rules that could not run print as
`skipped: ...`. Exit status: 0 clean, 1 error findings, 2 usage
or read failure. No network, no auth: URL sources are not
downloaded, and referenced archives are not read or
digest-checked, so a clean pass does not establish that they
can be read or match upstream. For downloadable HTTP(S)
sources this is reported as skipped; a plain local archive
source emits no such notice.
`-V`/`--version` prints the version and `-h`/`--help` the usage
text, each as the sole argument. The man page is
`man/opensuse-source-check.1` in this crate and ships in the
Linux and Windows geectl release tarballs beside the binaries;
there is no macOS tarball.

## OBS source service

`source_validator` is the OBS source service entry over the
same registry, installed as
`/usr/lib/obs/service/source_validator` beside
`obs/source_validator.service` from this crate, so
`_service` entries naming `source_validator` run it
unchanged. The runner invokes it in the package directory with
`--outdir DIR` and no parameters; it validates the sources
in place, writes nothing, prints findings and `skipped:`
lines one per line, and exits 0 clean / 1 on error findings, an
unreadable or spec-less package directory, or a refused
argument. No network, no auth, no base package: URL sources
are not downloaded and referenced archives are not read or
digest-checked, so a clean pass does not establish that they
can be read or match upstream. For downloadable HTTP(S)
sources this is reported as skipped; a plain local archive
source emits no such notice. Base-comparison rules report as
skipped. The man page is
`man/source_validator.1`; the binary, both man pages and
the service definition ship in the Linux geectl release
tarballs. The Windows tarball carries
`opensuse-source-check.exe` and its man page, not the
service files. There is no macOS tarball.
