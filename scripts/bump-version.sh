#!/usr/bin/env bash
# Move every release-version surface to a new version in one step.
#
# Usage: scripts/bump-version.sh X.Y.Z
#
# The version surfaces in this repo are: the [package] versions in
# Cargo.toml, crates/opensuse-source-validator/Cargo.toml and
# crates/opensuse-spec-model/Cargo.toml (both crates version in
# lockstep with geectl), the opensuse-source-validator dependency
# requirement in Cargo.toml, the opensuse-spec-model dependency
# requirement in the validator manifest, all three packages'
# entries in Cargo.lock, the man pages
# under man/, which stamp the version in their `.TH` header, and the
# OBS package `_service` under packaging/obs/, which names the release
# tag in the tar_scm revision and the release tarball in the
# cargo_vendor/cargo_audit srcdirs (README.md and docs/ carry no
# version string — verified by grepping for the current version before
# writing this script; the standalone check's man page under
# crates/opensuse-source-validator/man/ likewise carries no version
# string, so it needs no rewrite here and the stale-version check
# below fails if one is ever added). The script rewrites the
# manifest surfaces, the `_service` names, and regenerates the
# pages, then verifies the result, so a half-applied bump fails
# here rather than riding along
# in a version-bump PR.
set -euo pipefail

# No leading zeros: Cargo rejects them, and only after the tree is edited.
semver='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'

new="${1:-}"
if ! [[ "$new" =~ $semver ]]; then
  echo "usage: $0 X.Y.Z" >&2
  exit 2
fi

cd "$(git rev-parse --show-toplevel)"

# Standalone robustness: the tree must be clean before the bump.
# (In the release workflow the checkout is fresh, so the precondition
# is a no-op there; it protects a developer running the script by hand.)
if [ -n "$(git status --porcelain)" ]; then
  echo "refusing to bump: the tree has uncommitted changes" >&2
  exit 1
fi

# One EXIT cleanup for the whole script: it removes every tempfile
# the script creates and, on any nonzero exit, restores the two
# version surfaces. EXIT (not ERR) is what makes explicit `exit 1`
# validation failures restore too — ERR never fires for an explicit
# exit, so a post-edit drift/mismatch/stale failure restores the
# tree instead of leaving it dirty. Installed after the clean-tree
# precondition: a failure before this point has edited nothing,
# so there is nothing to restore.
subst_tmp=""
stale_tmp=""
gen_tmp=""
cleanup() {
  local rc=$?
  if [ -n "$subst_tmp" ]; then rm -f "$subst_tmp"; fi
  if [ -n "$stale_tmp" ]; then rm -f "$stale_tmp"; fi
  if [ -n "$gen_tmp" ]; then rm -rf "$gen_tmp"; fi
  if [ "$rc" -ne 0 ]; then
    # One file at a time: a single checkout naming a surface that is
    # not in the index (no Cargo.lock yet, say) restores neither.
    git checkout -- Cargo.toml 2>/dev/null || true
    git checkout -- crates/opensuse-source-validator/Cargo.toml 2>/dev/null || true
    git checkout -- crates/opensuse-spec-model/Cargo.toml 2>/dev/null || true
    git checkout -- Cargo.lock 2>/dev/null || true
    git checkout -- packaging/obs/_service 2>/dev/null || true
    # The regenerated pages are restored the same way. The tree was
    # clean at entry (see the precondition above), so any untracked
    # file under man/ was created by this run and is removed with it.
    git checkout -- man/ 2>/dev/null || true
    git clean -f man/ 2>/dev/null || true
  fi
}
trap cleanup EXIT

# Tolerant [package] version read: spaces around `=` and a trailing
# comment are allowed. A workspace-inherited version
# (`version.workspace = true`) yields nothing and fails closed below.
manifest_version() {
  sed -n '/^\[package\]/,/^\[/s/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$1" | head -1
}

# The workspace package's version in Cargo.lock: its entry carries
# no source, unlike a registry copy of the same name a dependency
# may pull in at an older version.
locked_version() { # package-name
  awk -v want="$1" '
    /^\[\[package\]\]/ { name = ""; version = ""; source = "" }
    /^name = "/ { name = $0; sub(/^name = "/, "", name); sub(/"$/, "", name) }
    /^version = "/ { version = $0; sub(/^version = "/, "", version); sub(/"$/, "", version) }
    /^source = "/ { source = $0 }
    /^$/ { if (name == want && source == "") print version }
    END { if (name == want && source == "") print version }
  ' Cargo.lock | head -1
}

old=$(manifest_version Cargo.toml)
if ! [[ "$old" =~ $semver ]]; then
  echo "no X.Y.Z [package] version found in Cargo.toml (got '$old')" >&2
  exit 1
fi
validator_old=$(manifest_version crates/opensuse-source-validator/Cargo.toml)
if [ "$validator_old" != "$old" ]; then
  echo "validator crate version '$validator_old' is not in lockstep with geectl '$old'" >&2
  exit 1
fi
spec_model_old=$(manifest_version crates/opensuse-spec-model/Cargo.toml)
if [ "$spec_model_old" != "$old" ]; then
  echo "spec-model crate version '$spec_model_old' is not in lockstep with geectl '$old'" >&2
  exit 1
fi

# Numeric X.Y.Z comparison (10# keeps leading zeros decimal); portable,
# unlike sort -V. Prints 1 when the first version is strictly newer
# than the second, else 0.
semver_newer() { # newer older
  local a1 a2 a3 b1 b2 b3
  IFS=. read -r a1 a2 a3 <<<"$1"
  IFS=. read -r b1 b2 b3 <<<"$2"
  if ((10#$a1 != 10#$b1)); then
    echo $((10#$a1 > 10#$b1))
  elif ((10#$a2 != 10#$b2)); then
    echo $((10#$a2 > 10#$b2))
  else
    echo $((10#$a3 > 10#$b3))
  fi
}

if [ "$(semver_newer "$new" "$old")" -ne 1 ]; then
  echo "refusing to move $old to $new: the version only moves forward" >&2
  exit 1
fi

# In-place edit without GNU sed -i; `cat >` keeps the file's mode.
subst() { # sed-script file
  local tmp
  tmp=$(mktemp)
  # Registered with the script-wide EXIT cleanup, not a trap of its
  # own (which would replace it): a failure mid-call still removes
  # the tempfile, and so does any later failure.
  subst_tmp="$tmp"
  sed "$1" "$2" >"$tmp"
  cat "$tmp" >"$2"
  rm -f "$tmp"
  subst_tmp=""
}

old_re=${old//./\\.}
new_re=${new//./\\.}

subst "/^\[package\]/,/^\[/s/^\([[:space:]]*version[[:space:]]*=[[:space:]]*\)\"$old_re\".*/\1\"$new\"/" Cargo.toml
subst "/^\[package\]/,/^\[/s/^\([[:space:]]*version[[:space:]]*=[[:space:]]*\)\"$old_re\".*/\1\"$new\"/" crates/opensuse-source-validator/Cargo.toml
subst "s/^\(opensuse-source-validator[[:space:]]*=[[:space:]]*{[[:space:]]*version[[:space:]]*=[[:space:]]*\)\"$old_re\"/\1\"$new\"/" Cargo.toml
subst "/^\[package\]/,/^\[/s/^\([[:space:]]*version[[:space:]]*=[[:space:]]*\)\"$old_re\".*/\1\"$new\"/" crates/opensuse-spec-model/Cargo.toml
subst "s/^\(opensuse-spec-model[[:space:]]*=[[:space:]]*{[[:space:]]*version[[:space:]]*=[[:space:]]*\)\"$old_re\"/\1\"$new\"/" crates/opensuse-source-validator/Cargo.toml

# -p for all three workspace packages re-resolves only their lock
# entries; dependencies stay put. The old version pins each name
# to the workspace package's lock entry: a dependency on an older
# published copy of a workspace crate puts a second, registry
# entry of the same name in the lock, and a bare name is then
# ambiguous. Anything more (a newer cargo rewriting the lock
# format, say) does not belong in a version bump.
cargo update -p "geectl@$old" -p "opensuse-source-validator@$old" -p "opensuse-spec-model@$old" --quiet
# Compare against HEAD, not the worktree: a staged pre-existing edit
# would otherwise evade the check. The root manifest moves exactly
# two lines (its [package] version and the validator dependency
# requirement), the validator manifest two (its [package] version
# and the spec-model dependency requirement), and the spec-model
# manifest one. In the lockfile only the three workspace entries'
# version lines move, plus the version-qualified dependency
# references to a workspace crate whose name a registry copy also
# carries; anything more does not belong in a version bump.
toml_diff=$(git diff HEAD --numstat -- Cargo.toml | cut -f1-2)
validator_toml_diff=$(git diff HEAD --numstat -- crates/opensuse-source-validator/Cargo.toml | cut -f1-2)
spec_model_toml_diff=$(git diff HEAD --numstat -- crates/opensuse-spec-model/Cargo.toml | cut -f1-2)
lock_diff=$(git diff HEAD --numstat -- Cargo.lock | cut -f1-2)
lock_stray=$(git diff HEAD -U0 -- Cargo.lock | grep -E '^[+-]' | grep -vE '^(\+\+\+|---)' | grep -vE "^[+-](version = \"($old_re|$new_re)\"| \"opensuse-(source-validator|spec-model) ($old_re|$new_re)\",)$" || true)
if [ "$toml_diff" != "$(printf '2\t2')" ] || [ "$validator_toml_diff" != "$(printf '2\t2')" ] || [ "$spec_model_toml_diff" != "$(printf '1\t1')" ] || [ -n "$lock_stray" ]; then
  echo "version surfaces changed beyond the version lines (Cargo.toml=$toml_diff crates/opensuse-source-validator/Cargo.toml=$validator_toml_diff crates/opensuse-spec-model/Cargo.toml=$spec_model_toml_diff Cargo.lock=$lock_diff):" >&2
  git diff HEAD -- Cargo.toml crates/opensuse-source-validator/Cargo.toml crates/opensuse-spec-model/Cargo.toml Cargo.lock >&2
  exit 1
fi

# The OBS `_service` names the release tag and the release tarball,
# so it is a version surface too — rewritten, never edited by hand:
# the tar_scm revision and both srcdirs move to the new version.
# Its current version is read from the file itself, not from the
# manifest: the file is the source of truth for its own content.
# The pin tracks the manifest's release line — a _service ahead of
# the manifest is refused below, never silently rewound. (The
# stale-version check below cannot see the srcdir form: the version
# there is followed by `.tar.zst`, which the check's ERE requires to
# be a non-dot; the verification after the man pages covers it
# explicitly.)
service_old=$(sed -n 's/.*<param name="revision">v\([0-9][0-9.]*\)<\/param>.*/\1/p' packaging/obs/_service)
if ! [[ "$service_old" =~ $semver ]]; then
  echo "no X.Y.Z tar_scm revision found in packaging/obs/_service (got '$service_old')" >&2
  exit 1
fi
# Forward-only, mirroring the manifest arm above: the _service pins
# the manifest's release line, so a _service ahead of the manifest
# (hand-edited to a newer tag while the manifest lags) must refuse,
# never be silently rewound to the bump target.
if [ "$(semver_newer "$service_old" "$old")" -eq 1 ]; then
  echo "refusing to rewind _service $service_old to $new: the _service only moves forward with the manifest (manifest is $old)" >&2
  exit 1
fi
service_old_re=${service_old//./\\.}
subst "s|<param name=\"revision\">v$service_old_re</param>|<param name=\"revision\">v$new</param>|" packaging/obs/_service
# Anchored to the full srcdir param: a global tarball-name
# substitution could rewrite a non-srcdir occurrence (a header
# comment naming the tarball, say).
subst "s|<param name=\"srcdir\">geectl-$service_old_re\\.tar\\.zst</param>|<param name=\"srcdir\">geectl-$new.tar.zst</param>|g" packaging/obs/_service

# The man pages stamp the version in their `.TH` header, so they are
# a version surface too — regenerated, never edited: the generator is
# the single source of truth for their content (the assets-drift job
# fails if the committed pages differ from a fresh generation).
# Generate into a temp dir and copy only the pages over; the
# completions carry no version string and stay untouched. This runs
# after the manifest edits, so the generator builds against the new
# version.
gen_tmp=$(mktemp -d)
cargo run --locked --quiet --features gen --bin geectl-gen -- "$gen_tmp"
cp "$gen_tmp"/man/*.1 man/
# Prune pages the generator no longer produces, mirroring the
# generator pruning of stale pages: a removed leaf leaves no orphan
# page behind.
for page in man/*.1; do
  [ -f "$gen_tmp/man/$(basename "$page")" ] || rm -f "$page"
done

# Verify every surface carries the new version, and that no other
# tracked file still carries the old one.
manifest=$(manifest_version Cargo.toml)
validator_manifest=$(manifest_version crates/opensuse-source-validator/Cargo.toml)
requirement=$(sed -n 's/^opensuse-source-validator[[:space:]]*=[[:space:]]*{[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' Cargo.toml | head -1)
locked=$(locked_version geectl)
validator_locked=$(locked_version opensuse-source-validator)
spec_model_manifest=$(manifest_version crates/opensuse-spec-model/Cargo.toml)
spec_model_requirement=$(sed -n 's/^opensuse-spec-model[[:space:]]*=[[:space:]]*{[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' crates/opensuse-source-validator/Cargo.toml | head -1)
spec_model_locked=$(locked_version opensuse-spec-model)
if [ "$manifest" != "$new" ] || [ "$validator_manifest" != "$new" ] || [ "$requirement" != "$new" ] || [ "$locked" != "$new" ] || [ "$validator_locked" != "$new" ] || [ "$spec_model_manifest" != "$new" ] || [ "$spec_model_requirement" != "$new" ] || [ "$spec_model_locked" != "$new" ]; then
  echo "version mismatch after bump: Cargo.toml=$manifest validator Cargo.toml=$validator_manifest requirement=$requirement Cargo.lock geectl=$locked validator=$validator_locked spec-model Cargo.toml=$spec_model_manifest spec-model requirement=$spec_model_requirement Cargo.lock spec-model=$spec_model_locked (expected $new)" >&2
  exit 1
fi
# The `_service` must name the new tag and the new tarball in both
# srcdirs; the stale check below cannot see the srcdir form (see
# above), so this check is the one that covers it.
service_revision=$(sed -n 's/.*<param name="revision">\(v[^<]*\)<\/param>.*/\1/p' packaging/obs/_service)
# Per-service anchored checks: each service block must carry exactly
# one srcdir naming the new tarball. A file-wide count passes with
# two vendor srcdirs and zero audit entries, false-fails a minified
# single-line layout (grep -c counts lines, not occurrences), and the
# dots in the version are regex wildcards unless matched fixed-string.
# The file is split at service boundaries first — a newline before
# each `<service ` and after each `</service>` — so a minified layout
# splits into one service per line while every param stays whole
# (splitting at every `>` would sever each param from its text).
# The block is then selected with awk, not a sed range: BSD sed does
# not end a range on its start line, so a minified service (open and
# close on one line) would run on into the next service. Occurrences
# are counted with index, not grep -c, so two srcdirs on one minified
# line count as two.
service_srcdir_count() { # service-name
  sed -e 's|<service |\n<service |g' -e 's|</service>|</service>\n|g' packaging/obs/_service \
    | awk -v name="$1" -v needle="<param name=\"srcdir\">geectl-$new.tar.zst</param>" '
      function count_occurrences(str, n,   c, i) {
        c = 0
        while ((i = index(str, n)) > 0) { c++; str = substr(str, i + length(n)) }
        return c
      }
      index($0, "<service name=\"" name "\"") > 0 { in_service = 1 }
      in_service { total += count_occurrences($0, needle) }
      in_service && index($0, "</service>") > 0 { in_service = 0 }
      END { print total + 0 }
    '
}
vendor_srcdirs=$(service_srcdir_count cargo_vendor)
audit_srcdirs=$(service_srcdir_count cargo_audit)
if [ "$service_revision" != "v$new" ] || [ "$vendor_srcdirs" != "1" ] || [ "$audit_srcdirs" != "1" ]; then
  echo "version mismatch in packaging/obs/_service: revision=$service_revision cargo_vendor srcdirs=$vendor_srcdirs cargo_audit srcdirs=$audit_srcdirs (expected v$new and 1 each)" >&2
  exit 1
fi

# git grep exits 1 on no match (clean) and 0 on a match (stale), but
# 2-plus on a real error (bad pathspec, corrupt index): only exit 1
# is tolerated, anything else fails loudly.
stale_tmp=$(mktemp)
stale_rc=0
# The old version must match as a whole token, not a substring: a
# plain -F search also matches longer versions that merely contain
# it (a 10.x release contains the 0.x string). The ERE requires a
# non-digit, non-dot (or a line edge) on both sides, so a v-prefixed
# or quoted occurrence still matches while the longer one does not.
# Scoped to release surfaces: .github/, src/ and tests/ carry other
# tools' and fixture versions, not geectl's.
git grep -E -l "(^|[^0-9.])$old_re([^0-9.]|$)" -- ':!Cargo.lock' ':!Cargo.toml' ':!crates/opensuse-source-validator/Cargo.toml' ':!crates/opensuse-spec-model/Cargo.toml' ':!.github/' ':!src/' ':!tests/' ':!crates/opensuse-source-validator/src/' ':!crates/opensuse-spec-model/src/' >"$stale_tmp" || stale_rc=$?
if [ "$stale_rc" -gt 1 ]; then
  echo "stale-version check failed (git grep exit $stale_rc)" >&2
  exit 1
fi
if [ -s "$stale_tmp" ]; then
  echo "old version $old still appears in:" >&2
  cat "$stale_tmp" >&2
  exit 1
fi
