# opensuse-spec-model

The RPM spec text model for openSUSE packaging: the spec
section/tag model (`spec`, with exact case-insensitive section,
conditional, and parser-directive classification and numbered-tag
definitions), the line-indexed document model with comment blocks,
conditional context, and the macro-span contract (`document`), the
one RPM version ordering and typed EVR (`version`), and the
mixed-encoding text decoding the model reads through (`text`).

Model only, no validation rules: `opensuse-source-validator`
depends on this crate and re-exports it, so model-only consumers
(buildcrab, rpmcrab) need not pull the checks. Versioned in
lockstep with geectl.
