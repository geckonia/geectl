#!/usr/bin/env bash
# Guard fixtures for gitea provision/teardown: a non-numeric
# readiness timeout and an unshaped token file path refuse before
# any container side effect. No containers, no network.
set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
failures=0
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
# Stub runtimes at the front of PATH: a guard regression must
# never reach a real docker/podman (teardown would list/remove
# the default-named container there).
mkdir "$tmp/bin"
for runtime in docker podman; do
    printf '#!/bin/sh\nexit 42\n' >"$tmp/bin/$runtime"
    chmod +x "$tmp/bin/$runtime"
done
expect_refuse() {
    local label="$1"; shift
    local out rc
    # Isolated environment every case: ambient GITEA_*/CONTAINER
    # state (or the real default token file) can never be the
    # thing a guard case deletes. The default token path is a
    # sentinel inside $tmp; a case may override it explicitly.
    out="$(env -i PATH="$tmp/bin:$PATH" HOME="$tmp" TMPDIR="$tmp" \
        GITEA_TOKEN_FILE="$tmp/.gitea-token-guard" "$@" 2>&1)" && rc=0 || rc=$?
    if [ "$rc" -eq 0 ]; then
        echo "FAIL $label: exited 0" >&2; failures=$((failures + 1)); return
    fi
    case "$out" in
        *"must be a number"*|*"TOKEN_FILE"*) ;;
        *) echo "FAIL $label: refused for the wrong reason: $out" >&2
           failures=$((failures + 1)) ;;
    esac
    case "$out" in
        *$'\n'PWNED$'\n'*|PWNED$'\n'*) echo "FAIL $label: timeout arithmetic executed" >&2
                 failures=$((failures + 1)) ;;
    esac
    echo "ok $label"
}
printf 'sentinel\n' >"$tmp/.gitea-token-guard"
# shellcheck disable=SC2016 # the injection spelling is literal
expect_refuse "readiness timeout injection" \
    READINESS_TIMEOUT_SECONDS='a[$(echo PWNED >&2)]' \
    bash "$SCRIPT_DIR/provision.sh"
if [ "$(cat "$tmp/.gitea-token-guard" 2>/dev/null)" != "sentinel" ]; then
    echo "FAIL timeout validation deleted the token sentinel" >&2
    failures=$((failures + 1))
fi
printf 'do not delete\n' >"$tmp/evil-name"
expect_refuse "provision token path shape" \
    GITEA_TOKEN_FILE="$tmp/evil-name" bash "$SCRIPT_DIR/provision.sh"
[ -f "$tmp/evil-name" ] || { echo "FAIL provision deleted foreign file" >&2; failures=$((failures + 1)); }
expect_refuse "teardown token path shape" \
    GITEA_TOKEN_FILE="$tmp/evil-name" bash "$SCRIPT_DIR/teardown.sh"
[ -f "$tmp/evil-name" ] || { echo "FAIL teardown deleted foreign file" >&2; failures=$((failures + 1)); }
printf 'x%.0s' $(seq 1 5000) >"$tmp/.gitea-token-big"
expect_refuse "provision oversized existing token file" \
    GITEA_TOKEN_FILE="$tmp/.gitea-token-big" bash "$SCRIPT_DIR/provision.sh"
[ -f "$tmp/.gitea-token-big" ] || { echo "FAIL provision deleted oversized file" >&2; failures=$((failures + 1)); }
expect_refuse "teardown oversized existing token file" \
    GITEA_TOKEN_FILE="$tmp/.gitea-token-big" bash "$SCRIPT_DIR/teardown.sh"
[ -f "$tmp/.gitea-token-big" ] || { echo "FAIL teardown deleted oversized file" >&2; failures=$((failures + 1)); }
printf 'x%.0s' $(seq 1 5000) >"$tmp/.gitea-token-unreadable"
chmod 000 "$tmp/.gitea-token-unreadable"
expect_refuse "provision unreadable oversized token file" \
    GITEA_TOKEN_FILE="$tmp/.gitea-token-unreadable" bash "$SCRIPT_DIR/provision.sh"
[ -f "$tmp/.gitea-token-unreadable" ] || { echo "FAIL provision deleted unreadable oversized file" >&2; failures=$((failures + 1)); }
expect_refuse "teardown unreadable oversized token file" \
    GITEA_TOKEN_FILE="$tmp/.gitea-token-unreadable" bash "$SCRIPT_DIR/teardown.sh"
[ -f "$tmp/.gitea-token-unreadable" ] || { echo "FAIL teardown deleted unreadable oversized file" >&2; failures=$((failures + 1)); }
chmod 600 "$tmp/.gitea-token-unreadable"
printf 'target sentinel\n' >"$tmp/token-target"
ln -s "$tmp/token-target" "$tmp/.gitea-token-link"
expect_refuse "teardown symlinked token file" \
    GITEA_TOKEN_FILE="$tmp/.gitea-token-link" bash "$SCRIPT_DIR/teardown.sh"
if [ "$(cat "$tmp/token-target" 2>/dev/null)" != "target sentinel" ] \
    || [ ! -L "$tmp/.gitea-token-link" ]; then
    echo "FAIL teardown removed symlinked token file or its target" >&2
    failures=$((failures + 1))
fi
# Uppercase LOCALHOST is loopback (DNS is case-insensitive, the
# Rust harness bound): populate-fixtures must pass URL validation
# and refuse only on the missing token file.
expect_refuse "populate uppercase localhost" \
    GEECTL_GITEA_URL="http://LOCALHOST:3001" \
    GEECTL_GITEA_TOKEN_FILE="$tmp/missing-token" \
    bash "$SCRIPT_DIR/populate-fixtures.sh"
if [ "$failures" -ne 0 ]; then
    echo "$failures gitea guard failure(s)" >&2
    exit 1
fi
echo "gitea provision guards ok"
