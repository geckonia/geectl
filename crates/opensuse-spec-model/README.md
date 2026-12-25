# opensuse-spec-model

The RPM spec text model for openSUSE packaging: the spec
section/tag model (`spec`, with exact classification — sections
case-insensitive, conditional and parser directives exact-case,
like rpm — the canonical section name, and numbered-tag
definitions), the line-indexed document model with comment
blocks, conditional context, and the macro-span contract plus
the single-line tag/directive readers over the same line types
(`document`, re-exported from `spec`), the one RPM version
ordering and typed EVR (`version`), and the mixed-encoding
text decoding the model reads through (`text`).

Model only, no validation rules: `opensuse-source-validator`
depends on this crate and re-exports it, so model-only consumers
(buildcrab, rpmcrab) need not pull the checks. Versioned in
lockstep with geectl.
