# opensuse-source-validator

Typed source-package validation for openSUSE packaging: the
`.changes` validation rules and the validator registry, over the
spec model in `opensuse-spec-model` (re-exported here)
(copyright-holder, changelog, source-files, version-downgrade, and
the fetching source-url check behind injected traits).

Pure checks over typed inputs (`EffectivePackage` /
`PackageSnapshot` in, `Finding`s out); network fetching stays in
the caller behind the `UrlDownloader` / `CommittedFiles` seams.
Versioned in lockstep with geectl, which re-exports this crate as
`geectl::validators` / `geectl::changelog`.

## Standalone check

`opensuse-source-check` runs the registry over a local package
directory before submission — no geectl, OBS client, or auth:

    opensuse-source-check [--base DIR] [--entries N] [--force]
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
geectl release tarballs beside both binaries.
This is the packager-facing pre-submission check, not a
server-side service.
