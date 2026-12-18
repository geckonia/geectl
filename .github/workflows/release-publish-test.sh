#!/usr/bin/env bash
# Tests the crates.io publish step in release.yml: the step is
# extracted from the workflow and run with mock curl/cargo/sleep.
# Run: bash .github/workflows/release-publish-test.sh
# (also run from the `test` job in .github/workflows/test.yml).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

# Extract the publish step's run block, dedented, with the version
# expression replaced by a fixture version.
awk '
  /^      - name: Publish to crates\.io$/ { in_step = 1; next }
  in_step && /^        run: \|$/ { in_run = 1; next }
  in_run && /^          / { sub(/^          /, ""); print; next }
  in_run && /^$/ { print; next }
  in_run { exit }
' "${SCRIPT_DIR}/release.yml" \
  | sed "s/\${{ needs.check-version.outputs.version }}/9.9.9/" \
  > "${TMP}/publish-step.sh"
grep -q 'cargo publish --locked' "${TMP}/publish-step.sh" || {
  echo "FAIL: could not extract the publish step from release.yml" >&2
  exit 1
}

mkdir -p "${TMP}/bin"
# Mock curl: each call pops the first "<code> <exit>" line from
# $CURL_SEQUENCE, prints the code, and exits with the given status.
cat > "${TMP}/bin/curl" <<'EOF'
#!/usr/bin/env bash
line="$(head -n 1 "${CURL_SEQUENCE}")"
sed -i.bak '1d' "${CURL_SEQUENCE}"
printf '%s' "${line%% *}"
exit "${line##* }"
EOF
cat > "${TMP}/bin/cargo" <<'EOF'
#!/usr/bin/env bash
echo "$*" >> "${CARGO_LOG}"
EOF
cat > "${TMP}/bin/sleep" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "${TMP}/bin/curl" "${TMP}/bin/cargo" "${TMP}/bin/sleep"

failures=0
# run_case <name> <sequence> <expected-exit: zero|nonzero> <expected-cargo-calls>
run_case() {
  local name="$1" sequence="$2" expected_exit="$3" expected_cargo="$4"
  printf '%s\n' "${sequence}" > "${TMP}/sequence"
  : > "${TMP}/cargo.log"
  local status=0
  CURL_SEQUENCE="${TMP}/sequence" CARGO_LOG="${TMP}/cargo.log" \
    CARGO_REGISTRY_TOKEN="test-token" \
    PATH="${TMP}/bin:${PATH}" \
    bash "${TMP}/publish-step.sh" > "${TMP}/out" 2>&1 || status=$?
  local cargo_calls
  cargo_calls="$(grep -c . "${TMP}/cargo.log" || true)"
  local ok=1
  if [ "${expected_exit}" = zero ] && [ "${status}" -ne 0 ]; then ok=0; fi
  if [ "${expected_exit}" = nonzero ] && [ "${status}" -eq 0 ]; then ok=0; fi
  if [ "${cargo_calls}" != "${expected_cargo}" ]; then ok=0; fi
  if [ "${ok}" -eq 1 ]; then
    echo "ok: ${name}"
  else
    echo "FAIL: ${name} (exit ${status}, cargo calls ${cargo_calls})" >&2
    cat "${TMP}/out" >&2
    failures=1
  fi
}

# A failed transfer that already printed 404 is not a confirmed
# 404: it retries, and exhaustion never publishes.
run_case "truncated 404 exhausts without publishing" \
  $'404 18\n404 18\n404 18' nonzero 0
# A failed transfer that printed 200 does not skip either; the
# confirmed 200 on the next attempt does.
run_case "truncated 200 then confirmed 200 skips" \
  $'200 18\n200 0' zero 0
run_case "confirmed 404 publishes" \
  $'404 0' zero 1
run_case "confirmed 200 skips" \
  $'200 0' zero 0
run_case "5xx retries then confirmed 404 publishes" \
  $'503 0\n500 0\n404 0' zero 1
run_case "403 fails without publishing" \
  $'403 0' nonzero 0
run_case "timeout exhausts without publishing" \
  $'000 28\n000 28\n000 28' nonzero 0

# Nothing may dispatch on an HTTP status printed by a failed curl
# transfer: no `|| true`/`|| :` after an http_code capture, and no
# status compare/dispatch inside a [ ]/[[ ]]/test/case/(( )) (the
# capture must come first so its exit status can be checked),
# in `$( )` or backquote form. Comment stripping is quote-,
# ANSI-C-quote- and backquote-aware, with the quote state
# carried across lines: a `#` inside a quoted header value or
# a multiline quoted string is data, not a comment, and must
# not delete the rest of the line before matching; a `#`
# comment inside a `$( )` or backquote capture is stripped
# like one at the top level, so it cannot hide between `||`
# and `true`. A quoted or escaped `true`/`:` after `||`
# normalises to the plain form before matching.
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
for guard_root in .github tests scripts; do
  [ -d "${REPO_ROOT}/${guard_root}" ] || {
    echo "FAIL: guard root ${guard_root} is missing" >&2
    exit 1
  }
done
# shellcheck disable=SC2016 # awk program, not shell expansion
curl_guard_scan() {
  awk '
    # Quote state is global and carried across lines: single,
    # ANSI-C, double, backquote, and the $( )/${ } depth
    # stack. It resets at each new file.
    function strip_comment(line,   out, i, c, n, prev) {
      out = ""
      for (i = 1; i <= length(line); i++) {
        c = substr(line, i, 1); n = substr(line, i + 1, 1)
        if (ansi) {
          # $'\'' is an escaped quote, not the end of the
          # string: a backslash escapes the next character.
          if (c == "\\") { out = out c n; i++; continue }
          out = out c
          if (c == "\047") ansi = 0
          continue
        }
        if (single) {
          out = out c
          if (c == "\047") single = 0
          continue
        }
        if (backquote) {
          # Quotes inside the capture protect a `#` header
          # value; an unquoted `#` comments out the rest of
          # the line, as at the top level.
          if (bq_ansi) {
            if (c == "\\") { out = out c n; i++; continue }
            out = out c
            if (c == "\047") bq_ansi = 0
            else if (c == "`") { backquote = 0; bq_ansi = 0 }
            continue
          }
          if (bq_single) {
            out = out c
            if (c == "\047") bq_single = 0
            else if (c == "`") { backquote = 0; bq_single = 0 }
            continue
          }
          if (bq_double) {
            if (c == "\\" && (n == "$" || n == "`" || n == "\\" || n == "\"")) {
              out = out c n; i++; continue
            }
            out = out c
            if (c == "\"") bq_double = 0
            else if (c == "`") { backquote = 0; bq_double = 0 }
            continue
          }
          if (c == "\\" && (n == "$" || n == "`" || n == "\\")) {
            out = out c n; i++; continue
          }
          if (c == "$" && n == "\047") {
            bq_ansi = 1; out = out c n; i++; continue
          }
          if (c == "#") {
            prev = (i == 1) ? "" : substr(line, i - 1, 1)
            if (prev == "" || prev ~ /[ \t;|&()<>]/) break
          }
          out = out c
          if (c == "`") backquote = 0
          else if (c == "\047") bq_single = 1
          else if (c == "\"") bq_double = 1
          continue
        }
        if (double) {
          if (c == "\\" && (n == "\"" || n == "\\" || n == "$" || n == "`")) {
            out = out c n; i++; continue
          }
          if (c == "$" && n == "(") {
            depth++; parens[depth] = 0; braces[depth] = 0; saved[depth] = 1
            double = 0; out = out c n; i++; continue
          }
          out = out c
          if (c == "\"") double = 0
          continue
        }
        if (c == "\\") { out = out c n; i++; continue }
        if (c == "$" && n == "\047") { ansi = 1; out = out c n; i++; continue }
        if (c == "\047") { single = 1; out = out c; continue }
        if (c == "\"") { double = 1; out = out c; continue }
        if (c == "`" && depth == 0) { backquote = 1; out = out c; continue }
        if (c == "$" && n == "(") {
          depth++; parens[depth] = 0; braces[depth] = 0; saved[depth] = 0
          out = out c n; i++; continue
        }
        if (c == "$" && n == "{") {
          depth++; parens[depth] = 0; braces[depth] = 1; saved[depth] = 0
          out = out c n; i++; continue
        }
        if (depth > 0 && braces[depth] > 0) {
          if (c == "{") braces[depth]++
          else if (c == "}") {
            braces[depth]--
            if (braces[depth] == 0) { double = saved[depth]; depth-- }
          }
          out = out c; continue
        }
        if (depth > 0) {
          if (c == "#") {
            prev = (i == 1) ? "" : substr(line, i - 1, 1)
            if (prev == "" || prev ~ /[ \t;|&()<>]/) break
          }
          if (c == "(") parens[depth]++
          else if (c == ")") {
            if (parens[depth] > 0) parens[depth]--
            else { double = saved[depth]; depth-- }
          }
          out = out c; continue
        }
        if (c == "#") {
          prev = (i == 1) ? "" : substr(line, i - 1, 1)
          if (prev == "" || prev ~ /[ \t;|&()<>]/) break
        }
        out = out c
      }
      return out
    }
    FILENAME != file {
      if (line != "") print file ":" start ":" line
      file = FILENAME; line = ""
      single = 0; ansi = 0; double = 0; backquote = 0; depth = 0
      bq_single = 0; bq_ansi = 0; bq_double = 0
    }
    {
      if (line == "") start = FNR
      $0 = strip_comment($0)
      if ($0 ~ /^[[:space:]]*$/) next
      cont = ($0 ~ /(\\|\|\||&&|[^|]\|)[[:space:]]*$/) \
        || single || ansi || double || backquote || depth > 0
      sub(/\\[[:space:]]*$/, "")
      line = line $0
      if (cont) next
      print FILENAME ":" start ":" line
      line = ""
    }
    END { if (line != "") print file ":" start ":" line }
  ' "$@" \
    | awk '{
        # A quoted or escaped true/: after || masks the exit
        # status exactly like the plain form: normalise it
        # before matching.
        gsub(/\|\|[[:space:]]*\$?["\047\\]?t["\047\\]?r["\047\\]?u["\047\\]?e["\047]?/, "|| true")
        gsub(/\|\|[[:space:]]*\$?["\047\\]?:["\047]?/, "|| :")
        print
      }' \
    | grep -vE ':[0-9]+:[[:space:]]*#' \
    | grep -E \
        -e '(http_code|response_code).*\|\|[[:space:]]*(true|:)([[:space:]);&`"}]|$)' \
        -e '(\[\[?|\(\()[[:space:]]*(-[a-zA-Z][[:space:]]+)?"?(\$\(|`)(curl|status)' \
        -e '(^|[^[:alnum:]_])(case|test)[[:space:]]+(-[a-zA-Z][[:space:]]+)?"?(\$\(|`)(curl|status)' \
        -e '\$\((curl|status)[^)]*\|\|[[:space:]]*(true|:)([[:space:]);&`"}]|$)' \
        -e '\$\((curl|status).*)"?[[:space:]]*\|\|[[:space:]]*(true|:)' \
        -e '`(curl|status)[^`]*\|\|[[:space:]]*(true|:)([[:space:]);&`"}]|$)' \
    || true
}

# The guard itself: planted shapes it must catch and shapes it
# must leave alone, including a `#` inside a quoted header
# value on both sides of the dispatch.
guard_case() {
  local name="$1" expected="$2" content="$3"
  printf '%s\n' "${content}" > "${TMP}/guard-case.sh"
  local hits
  hits="$(curl_guard_scan "${TMP}/guard-case.sh")"
  if { [ "${expected}" = hit ] && [ -n "${hits}" ]; } ||
     { [ "${expected}" = miss ] && [ -z "${hits}" ]; }; then
    echo "ok: guard ${name}"
  else
    echo "FAIL: guard ${name} (expected ${expected}, hits: ${hits})" >&2
    failures=1
  fi
}
# shellcheck disable=SC2016 # planted shapes, not shell expansion
guard_case "catches plain || true" hit \
  'code=$(curl -w "%{http_code}" https://x || true)'
# shellcheck disable=SC2016
guard_case "catches || true after a quoted hash header" hit \
  'code=$(curl -H "X: #y" -w "%{http_code}" https://x || true)'
# shellcheck disable=SC2016
guard_case "catches || true after a single-quoted hash header" hit \
  "code=\$(curl -H 'X: #y' -w '%{http_code}' https://x || true)"
# shellcheck disable=SC2016
guard_case "catches || true in a quoted capture with a hash header" hit \
  'code="$(curl -H "X: #y" -w "%{http_code}" https://x || true)"'
# shellcheck disable=SC2016
guard_case "catches || true in a backquote capture with a hash header" hit \
  'code=`curl -H "X: #y" -w "%{http_code}" https://x || true`'
# shellcheck disable=SC2016
guard_case "catches || true after a multiline quoted hash header" hit \
  "$(printf 'code="$(curl -H "X:\n#y" -w "%%{http_code}" https://x || true)"')"
# shellcheck disable=SC2016
guard_case "catches || true after a multiline single-quoted hash header" hit \
  "$(printf "code=\$(curl -H 'X:\n#y' -w '%%{http_code}' https://x || true)")"
# shellcheck disable=SC2016
guard_case "catches || true in a multiline backquote capture" hit \
  "$(printf 'code=`curl -H "X: #y" -w "%%{http_code}" https://x\n|| true`')"
# shellcheck disable=SC2016
guard_case "leaves || code=000 in a backquote capture" miss \
  'code=`curl -H "X: #y" -w "%{http_code}" https://x` || code=000'
# shellcheck disable=SC2016
guard_case "leaves || code=000 after a multiline quoted hash header" miss \
  "$(printf 'code="$(curl -H "X:\n#y" -w "%%{http_code}" https://x)" || code=000')"
# shellcheck disable=SC2016
guard_case "leaves || code=000 with a hash header" miss \
  'code=$(curl -H "X: #y" -w "%{http_code}" https://x) || code=000'
# shellcheck disable=SC2016
guard_case "leaves a trailing comment naming the bad shape" miss \
  'code=$(curl -w "%{http_code}" https://x) || code=000 # never || true'
# shellcheck disable=SC2016
guard_case "leaves a full-line comment naming the bad shape" miss \
  '# code=$(curl -w "%{http_code}" https://x || true)'
# shellcheck disable=SC2016
guard_case "catches backquote dispatch in brackets" hit \
  '[ "`curl -w \"%{http_code}\" https://x`" = 404 ]'
# shellcheck disable=SC2016
guard_case "catches backquote dispatch in case" hit \
  'case `curl -w "%{http_code}" https://x` in 404) echo y;; esac'
# shellcheck disable=SC2016
guard_case "catches backquote dispatch in double brackets" hit \
  '[[ `curl -w "%{http_code}" https://x` = 200 ]]'
# shellcheck disable=SC2016
guard_case "catches dispatch behind a test flag" hit \
  'test -n "$(curl -w "%{http_code}" https://x)"'
# shellcheck disable=SC2016
guard_case "catches dispatch behind a bracket flag" hit \
  '[ -n "`curl -w \"%{http_code}\" https://x`" ]'
# shellcheck disable=SC2016
guard_case "catches arithmetic dispatch" hit \
  '(( $(curl -w "%{http_code}" https://x) == 404 ))'
# shellcheck disable=SC2016
guard_case "catches backquote arithmetic dispatch" hit \
  '(( `curl -w "%{http_code}" https://x` == 404 ))'
# shellcheck disable=SC2016
guard_case "catches a comment between || and true in a capture" hit \
  "$(printf 'code=$(curl -w "%%{http_code}" https://x || # mask\ntrue)')"
# shellcheck disable=SC2016
guard_case "catches a comment between || and true in backquotes" hit \
  "$(printf 'code=`curl -w "%%{http_code}" https://x || # mask\ntrue`')"
# shellcheck disable=SC2016
guard_case "catches a comment line between || and true in a capture" hit \
  "$(printf 'code=$(curl -w "%%{http_code}" https://x ||\n# mask\ntrue)')"
# shellcheck disable=SC2016
guard_case "catches || true after an ANSI-C hash header" hit \
  "curl -w \"%{http_code}\" -H \$'X: \\' #y' https://x || true"
# shellcheck disable=SC2016
guard_case "catches || true after an ANSI-C hash header in backquotes" hit \
  "code=\`curl -H \$'X: \\' #y' -w \"%{http_code}\" https://x || true\`"
# shellcheck disable=SC2016
guard_case "catches single-quoted true" hit \
  "code=\$(curl -w \"%{http_code}\" https://x || 'true')"
# shellcheck disable=SC2016
guard_case "catches double-quoted true" hit \
  'code=$(curl -w "%{http_code}" https://x || "true")'
# shellcheck disable=SC2016
guard_case "catches escaped true" hit \
  'code=$(curl -w "%{http_code}" https://x || \true)'
# shellcheck disable=SC2016
guard_case "catches backslash-split true" hit \
  'code=$(curl -w "%{http_code}" https://x || tr\ue)'
# shellcheck disable=SC2016
guard_case "catches ANSI-C-quoted true" hit \
  "code=\$(curl -w \"%{http_code}\" https://x || \$'true')"
# shellcheck disable=SC2016
guard_case "catches single-quoted colon" hit \
  "code=\$(curl -w \"%{http_code}\" https://x || ':')"
# shellcheck disable=SC2016
guard_case "leaves || code=000 with an ANSI-C hash header" miss \
  "code=\$(curl -H \$'X: #y' -w \"%{http_code}\" https://x) || code=000"
# shellcheck disable=SC2016
guard_case "leaves a capture comment naming the bad shape" miss \
  "$(printf 'code=$(curl -w "%%{http_code}" https://x || code=000 # never || true\n)')"

guard_files=()
while IFS= read -r -d '' guard_file; do
  guard_files+=("${guard_file}")
done < <(
  find "${REPO_ROOT}/.github" "${REPO_ROOT}/tests" \
      "${REPO_ROOT}/scripts" \
      \( -name '*.yml' -o -name '*.yaml' -o -name '*.sh' \) \
      ! -path "${SCRIPT_DIR}/release-publish-test.sh" -print0
)
[ "${#guard_files[@]}" -gt 0 ] || {
  echo "FAIL: guard found no files to scan" >&2
  exit 1
}
guard_hits="$(curl_guard_scan "${guard_files[@]}")"
if [ -n "${guard_hits}" ]; then
  printf '%s\n' "${guard_hits}" >&2
  echo "FAIL: a script discards curl's exit status (see above)" >&2
  failures=1
else
  echo "ok: no script discards curl's exit status"
fi

exit "${failures}"
