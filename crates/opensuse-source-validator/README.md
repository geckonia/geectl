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
