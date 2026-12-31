# opensuse-spec-model

The RPM spec text model for openSUSE packaging: the spec
section/tag model (`spec`, with exact classification — sections
case-insensitive, conditional and parser directives exact-case,
like rpm — the canonical section name, and numbered-tag
definitions), the preamble macro model with bounded
fail-closed expansion and frozen tag values (`preamble`), the
line-indexed document model with comment
blocks, conditional context, and the macro-span contract plus
the single-line tag/directive readers over the same line types
(`document`, re-exported from `spec`), the capability and
rich-dependency grammar (`capability`, macro-bearing leaves
recorded unexpanded as their own node), the literal prjconf
grammar — line kinds, conditional recognition, macro
definitions, bounded macro expansion and `%if` condition
evaluation, fail-closed (`prjconf`) — the one RPM version
ordering and typed EVR (`version`), the literal RPM
file-name grammar (`rpm_file_name`), the mixed-encoding
text decoding the model reads through (`text`), and the
literal `baselibs.conf` grammar (`baselibs`: the
`mkbaselibs` directive model and the package-reference
grammar, with unrecognised/unjudged lines recorded;
generation, refusal, and staleness policy stay in the
consumers).

Model only, no validation rules: `opensuse-source-validator`
depends on this crate and re-exports it, so model-only consumers
(buildcrab, rpmcrab) need not pull the checks. Versioned in
lockstep with geectl.

## Example

Parse a spec's tags and file lists; macros stay as written:

```rust
use opensuse_spec_model::spec::parse_spec;

let info = parse_spec(
    "\
Name: foo
Version: 1.2.3
Source0: foo-%{version}.tar.gz
Patch0: fix.patch

%package devel
",
);
assert_eq!(info.name.as_deref(), Some("foo"));
assert_eq!(info.version.as_deref(), Some("1.2.3"));
assert_eq!(info.sources, ["foo-%{version}.tar.gz"]);
assert_eq!(info.patches, ["fix.patch"]);
assert_eq!(info.subpackages, ["foo-devel"]);
```
