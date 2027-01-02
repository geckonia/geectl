# `changelog` — `.changes` validation and generation

`changelog validate`, `changelog generate` and `changelog identity` work on a package directory on disk,
before filing, and file nothing. `commit` runs the changelog gate on the
staged `.changes` entries, before anything is filed.

## Commands

```sh
geectl changelog validate <dir> [--target-project P --target-package PKG] [--entries N] [--git-ref REF]
geectl changelog generate <dir> [--target-project P --target-package PKG] [--author 'Name <email>'] [--write]
geectl changelog identity [<dir>]
```

`dir` defaults to `.`. The target flags pass as a pair.
`--git-ref REF` reads the package from that git ref instead of the
working tree (the ref's top-level files; `_service` from the ref
too), so CI and review tooling can validate a commit rather than
the checkout. The NEWS lookup needs the tarball on disk, so it is
skipped with a ref — entry-needs-detail still runs, without the news note.
`--author` wins over the identity chain for `generate`; without it the author resolves from the config `[identity]` section, then `VC_REALNAME`/`VC_MAILADDR`, then the OBS account (a missing credential for the named instance falls through to git only when nothing is configured anywhere — anything set anywhere is a misconfiguration and fails closed naming the alias variables; a half-set or malformed credential and an authentication failure are errors; any other failing lookup falls through to git, warning on stderr), then git identity, refusing when none yields an identity. `identity` prints that resolved author. `changelog` accepts `--live` and runs locally regardless; `--write` is the explicit local-write flag, and the global `--live` counts as `--write`: a live `generate` rewrites the package's `.changes` file.

## Rules

Validation runs over a package snapshot (file name → text) plus an
optional target snapshot. A `.changes` snapshot is the normalized
form of the file (see below); target reads run through the
authenticated client (`list_files`, plus `cat` for `.spec` and a
byte fetch for `.changes`, normalized at load like the local
files): an OBS target resolves credentials (strictly with
`--instance`) before the fetch, and a missing credential fails
closed. A target that
does not exist is a new package: the target-relative rules are
skipped. Any other fetch failure is a hard error.

Versions order by RPM comparison (`rpmvercmp`, the ordering OBS
itself uses): `1.0` and `1.0.0` are different releases (`1.0 <
1.0.0`), a `-rc.1` sorts after its release (`1.0.1-rc.1 >
1.0.1`), and an upstream release `v1.2` does not match a spec
`1.2.0` (`1.2 < 1.2.0`, after stripping the prose `v`).

- spec-has-changes-file — every spec has a matching `<stem>.changes` file. (The
  reverse — every `.changes` file matching a subpackage or a
  `Source:` — is changes-file-belongs-to-package.)
- submission-carries-entry — at least one `.changes` differs from the target's (target
  only).
- spec-has-changelog — every spec carries a `%changelog` section.
- patches-mentioned-in-changelog — a patch added or removed vs the target is named literally on
  a `+`/`-` line of the `.changes` diff (LCS diff). Exempt when the
  filename matches a `Source:` value in either spec (glob;
  `%{...}` is a wildcard, over the value's basename).
- entry-sequence — `.changes` headers parse and run strictly descending, old
  entries included (the source validator checks every header, so a
  foreign-style old header is repaired, not tolerated); the commit
  gate applies entry-sequence only to the entries the commit adds, so an old
  entry's entry-sequence finding is frozen history there and never refuses the
  commit, except a descending-order entry-sequence whose pair's upper entry is
  added (the finding names the upper entry's line); a
  duplicated header (a short `* Day Mon DD YYYY Name` line matching
  the entry's own header, same date and author) is a finding; the
  newest local entry is newer than the target's newest (target
  only).
- changes-file-belongs-to-package — every `.changes` file matches a subpackage (`%package` in
  the spec) or a `Source:` (glob; `%{...}` is a wildcard, over the
  value's basename).
- files-referenced-in-spec — every file in the directory is referenced in the spec as a
  `Source:` or `Patch:` (glob; `%{...}` is a wildcard); files needing
  no entry are the shared exemption set in `crates/opensuse-source-validator/src/changelog/files.rs`.
- version-tag — `Version:` is present and a single token.
- entry-needs-detail — a bare `Update to <version>` entry with no other substantive
  line is a finding, whether or not the upstream NEWS section for
  the new version exists. A line that only names a file, dependency,
  or license operation counts as non-substantive. When a NEWS section
  was found, the finding names it as the material to distill; without
  one, the finding asks for a summary anyway. A leftover `TODO`
  slot is also an entry-needs-detail finding.
  An entry whose body is only URLs is also a finding: every
  non-blank body line must hold nothing but URLs (an optional
  bullet marker stripped, one layer of angle brackets and one
  layer of parentheses stripped in turn, at the line level and
  again for each URL token; schemes `http`/`https` only,
  case-insensitive; a bare domain is not a URL), and any
  human-readable line alongside the URLs passes. The update
  line is any recognised update phrasing (`Update to`, `Update`,
  `Upgrade to`, `Bump to`, bulleted or not) — the prefix must be
  a whole word, and a bare `Update` only names an update line
  when the next token looks like a version (`Update 2.0` fires,
  `Update the docs` does not). It is not a URL,
  so an update line plus only links fires exactly the bare-update
  finding, links not counting as detail. A leftover `TODO`
  slot fires its own finding and
  suppresses both others, so an entry carries at most one entry-needs-detail
  finding. A degenerate empty bullet line (`- ` or `1. ` alone)
  is ignored by both checks: it is neither a URL nor other
  detail, so a body of URLs plus one empty bullet is still only
  URLs.
- license-matches-spec — the license tokens in the newest entry match the spec
  `License:` (normalised: `GPLv3` → `GPL-3.0`, `-only`/`-or-later`
  stripped; a token must carry a letter and a digit, or be a known
  short name). A license change claimed in the entry while the spec
  `License:` is unchanged vs the target is also a finding (a line
  stating there is no change counts as no claim). The reverse is
  also a finding: a spec `License:` changed vs the target with an
  entry that never mentions a license change (by word or by a known
  license id).
- changes-file-format — the newest N entries (default 1) pass the format lint
  (bullets `- ` at indent 0, `* ` nested at indent 2; the header day
  space-padded, `Jul  9` not `Jul 09`; no request numbers, staging
  orders, review status, or branch/scratch project names), the file ends
  with a newline and at most one blank line closing the last entry
  (that blank line is optional at EOF in a fresh file, and inherited
  exactly as the target carries it — never trimmed into an unrelated
  deletion hunk, never added as one either), a newest entry carries
  at most ~20
  non-blank body lines, and the submission carries at most N new
  entries vs the target; history is preserved — the target's text
  survives as the exact suffix of the local text, up to the
  whole-file normalization `generate --write` applies and the
  canonical ending a prepend writes (excess blank lines collapse to
  the one closing blank, a missing final newline is added). An
  edited, re-headed, reordered or removed older entry, a dropped
  preamble, and a dropped or added closing blank line are all the
  one finding. A deliberate rewrite — a typo fix, an added bug
  reference, a header the source validator itself rejects, a pruned
  tail — passes only as a recorded decision:
  `--allow-history-rewrite` on any leaf that judges a submission
  (`changelog validate`, `local-build precommit`, `request file` /
  `refile` / `file-multi-action` / `accept`, `pull-request submit` /
  `merge` / `validate`, `opensuse-source-check --base` — one flag,
  one recorded override), or `history_rewrite_allowed` in the
  recorded `ValidationOverrides`, skips the finding with a reason
  instead of refusing. A leaf arm that judges no tree refuses the
  flag rather than recording a decision nothing judges: a Gitea
  `pull-request submit`, a `--no-forward` `request accept` or
  Gitea `pull-request merge`, and a `request file-multi-action`
  filing with no submit action. A local build allows
  it the same way, like a downgrade: it files nothing. The lint also checks shape and
  content, not just format: a version update's detail bullets nest as
  `* ` sub-bullets under the update line (a flat detail bullet after
  the update line and before its first sub-bullet is a finding; once
  the group has sub-bullets, a flat bullet starts a new group, and a
  second update line — or a component update line — starts a new
  group of its own); a tarball add
  naming any version the entry claims — the main update line, a
  second one, or a component update (`Update bar to 3.0`, whose
  claimed version must be dotted, so a prose timeout claims
  nothing) — that pairs with a drop of the same stem, or a drop
  pairing with such an add, is packaging noise; a lone add naming
  a claimed version is a real source addition, not bookkeeping.
  Any denylisted signal-termination
  phrasing (a SIGTERM ending the run, in the incident wording — `a
  SIGTERM cuts the run off the same way` — or its closest
  documenting variants) is a finding — signal handling is fixed,
  never documented. The denylist is a plain case-insensitive
  substring match at word boundaries, read over a bullet joined
  with its continuation lines (a 67-col wrap splits the phrasing
  across lines): it catches repeats of the known-bad phrasing,
  not rewordings, and content judgement stays with the entry
  author and review, not the validator.
- bug-references — bug references: a `bnc#` reference (use `boo#`/`bsc#`),
  incomplete CVE ids, a bare `CVE(s)` or
  security claim with no full id, and a CVE named as not fixed /
  not affected with no fix statement elsewhere in the entry. When
  the caller supplies expected ids (`--expect-cve` / `--expect-bug`,
  or `validate_with_expected_refs` with `ExpectedRefs`), every
  expected CVE and bug reference must be mentioned in the new
  entries, across all `.changes` files — one finding per missing id,
  on the newest entry's header line of the first file that
  contributes new entries. A new entry is one the submission
  demonstrably adds: an entry above the first local entry whose
  header matches a target entry's header, so a citation in edited
  old history never satisfies the check. When no local entry header
  matches any target header, every local entry is a candidate and
  the set is reconciled against the net growth (local count minus
  target count): while the candidates exceed the growth, the
  bottom-most entry whose body matches a target entry's body is
  dropped — exactly, or near, keeping at least half of the shorter
  body's lines, where a line counts as shared when it is identical
  or near-identical (the same CVE/bug ids — leading zeros
  stripped, so CVE-2026-012345 is CVE-2026-12345 — sharing at
  least half of the shorter line's words), so a re-headed old entry
  with a typo fix in one bullet — even on the sole CVE-bearing
  bullet of a one-line body — is dropped too, and so is one whose
  body is reworded while keeping the line's substance, and neither
  can supply a citation while a genuinely new entry past the
  growth still counts.
  One target entry explains at most one dropped candidate, so duplicated bodies cannot shield a re-headed entry; a target entry retained in the local file is reserved before matching, so a genuinely new entry repeating its body counts instead of being dropped — a retained entry cannot also explain a drop. A genuinely new entry whose body is identical to a removed target entry's body is dropped conservatively instead. Two entries
  sharing one header can hide an added entry behind the boundary;
  the finding then lands at the fallback location instead of
  passing. In local-only mode the searched set is the newest
  `--entries` entries of each file. With no new entry at all
  the finding sits at line 0 (file level) of the first `.changes`
  file, one per missing id. Without expected ids the completeness
  half does not run.
- upstream-releases — upstream-release coverage (target only): every upstream
  release strictly between the target and the checkout `Version:`
  is named in the new entries — the reconciled added set, as in
  bug-references, so a re-headed old entry naming a crossed release
  in its body does not satisfy the coverage; a prerelease between them counts
  only when the target or the checkout version is itself a
  prerelease, and a release dated after the new one does not
  count; a version heading the new entries
  describe that the target's `.changes` already does is a finding;
  a checkout version older than the target's is a finding. The
  release list is fetched from the forge or registry the spec's
  Source0, URL, or `_service` obs_scm url names (GitHub, GitLab,
  PyPI, npm, crates.io). The fetch sends an identifying
  `User-Agent` and asks for JSON; it runs once, for the first
  spec's upstream, and every spec pair is ranged against that
  list, within a request budget of 30. A pair whose Version cannot
  be read skips the rule with the reason naming the Version. A
  version heading needs a dotted version (`Update to 1.2:`); a
  dotless version counts only as a mention under such a line. A snapshot version and a new version that
  is not an upstream release skip the rule; with no version change
  the rule does not run.
- entry-author-matches-submitter — the newest entry's author matches the resolved submitter
  identity (the identity chain `changelog identity` prints:
  config `[identity]`, then `VC_REALNAME`/`VC_MAILADDR`, then the
  OBS account, then git identity). The email identifies the
  submitter: matching emails pass whatever the name spelling;
  without an email on either side the whole author lines compare.
  With no identity resolved the rule is skipped with a reason.
- spec-change-coverage — spec-change coverage (target only): when the `Version:` tag
  is unchanged, a spec change that alters the built package needs
  coverage in the new entries (the reconciled added set: an entry past the net growth still counts when a target entry was removed) — a `Requires:`/`BuildRequires:`
  floor, a `%check` section, or `baselibs.conf` (by presence: the
  snapshot carries other files by name only, so a modified
  `baselibs.conf` is invisible). Covered when the new entries name
  the dependency, the `%check` section, or `baselibs.conf`, or name
  dependencies, checks, or 32-bit libraries generically. A version
  bump is the coverage for a version change; with no new entries
  submission-carries-entry already reports the missing entry.
- entry-claims-match-diff — entry claims against the diff (target only): a new entry's
  update line must name the spec's `Version:`, and a version bump
  needs a `Version:` change behind it; a patch the entry says is
  added or dropped must be added or dropped in the file list, and
  a patch named with no verb must exist in the package directory
  or the spec. The CVE direction is out of scope: the snapshot
  carries patch files by name only, never content, so no
  deterministic check can tell what a patch fixes. The new entries are the reconciled added set: a claim past the net growth is still checked when a target entry was removed.

Rules skipped for lack of a target are listed in the report with the reason, as is entry-author-matches-submitter when no submitter identity resolves. upstream-releases's upstream fetch runs only when a target is given and some pair needs a release list (a same-version, downgrade, or snapshot validate needs none); a failed fetch skips upstream-releases with the reason, never fails the validate. `validate` exits 0 with verdict
`pass`, or 24 (`validation_failed`) with one
`file:line: <rule>: message` line per finding in the error context.

## Generation

`generate` emits the diff-derived skeleton entry in the file's established
shape: one version header (`- Update to version X:`) with the details
nested under it as `* ` sub-bullets — patch add/drop lines, source
add/remove lines, `Requires:` / `BuildRequires:` add/drop lines, and the
license line, each with an explicit `TODO` reason slot for a gap the diff
leaves. A tarball rename between the two versions is recorded by the
version line alone and never listed — the rename compares by the one
RPM ordering, so RPM-equal versions (`v2.0` and `2.0`) are the same
release, there is no version line, and the tarball change is listed.
A `-m` message naming signal
handling is refused outright. A packaging-only change has no version
line and no header to nest under, so its lines stay flat first-level
bullets. Source add/remove lines never list `_link`: a branch package
carries it where the target does not, and the link is OBS linkage, not
a source change; `_service`, `_constraints` and `_multibuild` are
genuine package content and stay listed. With no target, a documented
base version covers its snapshot-suffixed spec version (documented
`2.0`, spec `2.0+git...`), so a hotfix stays a flat bullet instead of
re-emitting the version header; a further numeric component (`2.0.1`)
is a different release and still heads the entry. The upstream NEWS
section for the new version, extracted from the source tarball on disk, arrives as a `TODO` highlights slot (up to 15 lines,
wrapped at 67 columns) — the human distills it; the slot counts as
non-substantive.

`needs_detail` is set when news exists, the version changed, and the
draft has no substantive line beyond the version line (mechanical
file/dependency/license lines count as non-substantive). `--write`
prepends the draft into the package's `.changes` file
and refuses a draft with unfilled `TODO` slots or a needs-detail
flag, exit 24. The write normalizes the whole file — trailing
whitespace stripped, CRLF→LF, legacy encodings transcoded to
UTF-8, a BOM stripped — atomically (temp file in the same directory,
then rename, keeping the destination's permissions and syncing the
directory after the rename). `--write` also refuses when the
destination `.changes` file is a symlink, when the file cannot be
read (only a missing file reads as empty), or when the file has
bytes no known encoding decodes; the guessed encoding is named on
the debug channel. A file decoded from a guessed single-byte
encoding is transcoded on the guess and the write warns about it,
naming the encoding.

## NEWS extraction

`find_tarball` prefers `Source0`, then a tarball carrying the
version, then a sole tarball. Extraction uses the `tar` CLI
(`tar -tf` / `tar -xOf`, 30 s timeout, 1 MiB output cap per stream). Archive
paths and member names starting with `-` are passed as operands
(`--` before the member; `./`-prefix on the archive path).
The section is the text under
the heading naming the version, up to the next version heading or a
heading of equal or higher level; deeper subheadings (`### Added`
under `## 2.0`) stay inside the section. A file with no version
headings yields an empty section. A lookup failure is
an error value.

## Scope

This layer validates and generates `.changes` entries; filing, OBS mutation, and commit wiring live in their own layers. all rules except entry-needs-detail are exact; entry-needs-detail is a deterministic heuristic — the NEWS section only changes its message, never whether it fires. Old entries change through the whole-file normalization: `--write` normalizes the whole file (trailing whitespace, CRLF→LF, legacy encodings to UTF-8, BOM stripped) and changes-file-format compares the inherited history after that normalization, so a difference normalization alone explains counts as no finding; anything beyond it is a history rewrite and needs the recorded override.
