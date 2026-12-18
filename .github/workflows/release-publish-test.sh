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

# Nothing may dispatch on an HTTP status printed by a failed
# curl transfer: the capture must come first so its exit
# status can be checked (`|| code=000`), and only then may
# the variable dispatch. The guard is
# scripts/check-curl-status.py: a tokenizer locates capture
# spans in comment-stripped logical lines and flags a status
# capture masked inside the capture, a dispatch construct
# containing one, and masking outside it. Its self-test
# carries the planted shapes it must catch and the shapes it
# must leave alone. The scan covers every workflow, test, and
# script, since the lockfile and provision scripts capture
# HTTP statuses the same way.
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
for guard_root in .github tests scripts; do
  [ -d "${REPO_ROOT}/${guard_root}" ] || {
    echo "FAIL: guard root ${guard_root} is missing" >&2
    exit 1
  }
done
python3 "${REPO_ROOT}/scripts/check-curl-status.py" --self-test || failures=1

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
guard_status=0
guard_hits="$(python3 "${REPO_ROOT}/scripts/check-curl-status.py" "${guard_files[@]}")" ||
  guard_status=$?
if [ "${guard_status}" -gt 1 ]; then
  echo "FAIL: curl-status guard errored (exit ${guard_status})" >&2
  failures=1
elif [ -n "${guard_hits}" ]; then
  printf '%s\n' "${guard_hits}" >&2
  echo "FAIL: a script discards curl's exit status (see above)" >&2
  failures=1
else
  echo "ok: no script discards curl's exit status"
fi

exit "${failures}"
