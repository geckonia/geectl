#!/usr/bin/env bash
# Consumer harness: one local OBS + one disposable Gitea, seeded.
#
# Reuses the existing provisioning verbatim (tests/live/provision.sh,
# tests/gitea/provision.sh and their teardowns) and adds only what a
# consumer outside this repo's test suite was missing: a joint
# up/down, non-colliding default ports, a deterministic seed
# (seed.py), and an env-file contract. See README.md in this
# directory for the design and the bounds.
#
# Usage:
#   bash tests/consumer-harness/harness.sh up
#   bash tests/consumer-harness/harness.sh seed   # re-seed a running stack
#   bash tests/consumer-harness/harness.sh down
#
# Overrides (all optional):
#   CONSUMER_HARNESS_OBS_PORT    default 3120 (live tests use 3000/3001)
#   CONSUMER_HARNESS_GITEA_PORT  default 3121
#   CONSUMER_HARNESS_PROJECT     compose project, default geectl-consumer
#   CONSUMER_HARNESS_ENV_FILE    default tests/consumer-harness/.env.local
#   GEECTL_BIN                   geectl binary for seeding; default
#                                target/debug/geectl, built if missing
#   CONTAINER                    Gitea runtime (podman/docker), passed
#                                through to tests/gitea/provision.sh
#   OBS_SOURCE_DIR               OBS checkout, default tests/live/obs-consumer
#
# The instances are loopback-only and ephemeral; the env file is
# written 0600 and carries the OBS development-default credentials
# plus the Gitea token file path (never the token itself).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
OBS_PORT="${CONSUMER_HARNESS_OBS_PORT:-3120}"
GITEA_PORT="${CONSUMER_HARNESS_GITEA_PORT:-3121}"
PROJECT="${CONSUMER_HARNESS_PROJECT:-geectl-consumer}"
ENV_FILE="${CONSUMER_HARNESS_ENV_FILE:-$SCRIPT_DIR/.env.local}"
OBS_SOURCE_DIR="${OBS_SOURCE_DIR:-$REPO_DIR/tests/live/obs-consumer}"
OBS_URL="http://127.0.0.1:$OBS_PORT"
GITEA_URL="http://127.0.0.1:$GITEA_PORT"

fail() {
    echo "consumer-harness: $*" >&2
    exit 1
}

validate_port() {
    case "$2" in
        ''|*[!0-9]*) fail "$1 must be a number, got: $2" ;;
    esac
    if [ "$2" -lt 1024 ] || [ "$2" -gt 65535 ]; then
        fail "$1 must be in 1024-65535, got: $2"
    fi
}

validate_inputs() {
    validate_port CONSUMER_HARNESS_OBS_PORT "$OBS_PORT"
    validate_port CONSUMER_HARNESS_GITEA_PORT "$GITEA_PORT"
    [ "$OBS_PORT" != "$GITEA_PORT" ] || fail "OBS and Gitea ports must differ"
    case "$PROJECT" in
        ''|*[!a-z0-9_-]*) fail "CONSUMER_HARNESS_PROJECT must match [a-z0-9_-]+, got: $PROJECT" ;;
    esac
}

port_in_use() {
    python3 - "$1" <<'PYEOF'
import socket
import sys

sock = socket.socket()
sock.settimeout(2)
try:
    sys.exit(0 if sock.connect_ex(("127.0.0.1", int(sys.argv[1]))) == 0 else 1)
finally:
    sock.close()
PYEOF
}

geectl_bin() {
    if [ -n "${GEECTL_BIN:-}" ]; then
        [ -x "$GEECTL_BIN" ] || fail "GEECTL_BIN is not executable: $GEECTL_BIN"
        printf '%s\n' "$GEECTL_BIN"
        return
    fi
    local bin="$REPO_DIR/target/debug/geectl"
    if [ ! -x "$bin" ]; then
        echo "Building geectl for seeding (cargo build --locked --bin geectl)..." >&2
        (cd "$REPO_DIR" && cargo build --locked --bin geectl) >&2
    fi
    printf '%s\n' "$bin"
}

seed() {
    local bin seed_json
    bin="$(geectl_bin)"
    seed_json="$(python3 "$SCRIPT_DIR/seed.py" --obs-url "$OBS_URL" --geectl "$bin")"
    printf '%s\n' "$seed_json"
    # The env file is the consumer contract: source it, then point
    # the consumer at GEECTL_OBS_URL / GEECTL_GITEA_URL. Written
    # atomically at 0600; the Gitea token stays in its own 0600 file.
    local request_id tmp_env
    request_id="$(printf '%s' "$seed_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["request_id"])')"
    tmp_env="$(mktemp "$(dirname "$ENV_FILE")/.env.local.XXXXXX")"
    chmod 600 "$tmp_env"
    {
        printf '# geectl consumer harness (local instances only; see tests/consumer-harness/README.md)\n'
        printf 'GEECTL_OBS_URL=%s\n' "$OBS_URL"
        printf 'GEECTL_LIVE_URL=%s\n' "$OBS_URL"
        printf 'GEECTL_OBS_USERNAME=Admin\n'
        printf 'GEECTL_OBS_PASSWORD=opensuse\n'
        printf 'GEECTL_GITEA_URL=%s\n' "$GITEA_URL"
        printf 'GEECTL_GITEA_TOKEN_FILE=%s\n' "$REPO_DIR/tests/gitea/.gitea-token"
        printf 'CONSUMER_HARNESS_OBS_PORT=%s\n' "$OBS_PORT"
        printf 'CONSUMER_HARNESS_GITEA_PORT=%s\n' "$GITEA_PORT"
        printf 'CONSUMER_HARNESS_PROJECT=%s\n' "$PROJECT"
        printf 'CONSUMER_HARNESS_SEED_PROJECTS=consumer-home,consumer-devel,consumer-target\n'
        printf 'CONSUMER_HARNESS_SEED_PACKAGES=consumer-pkg-a,consumer-pkg-b,consumer-pkg-c\n'
        printf 'CONSUMER_HARNESS_SR_ID=%s\n' "$request_id"
    } >"$tmp_env"
    mv "$tmp_env" "$ENV_FILE"
    echo "Consumer harness env written to $ENV_FILE (OBS $OBS_URL, Gitea $GITEA_URL, seed SR $request_id)"
}

up() {
    validate_inputs
    # Fail closed on a busy port: whatever answers there is not this
    # harness's stack, and seeding it would write foreign state.
    if port_in_use "$OBS_PORT"; then
        fail "port $OBS_PORT already answers; refusing to provision over a foreign stack (set CONSUMER_HARNESS_OBS_PORT or tear it down)"
    fi
    if port_in_use "$GITEA_PORT"; then
        fail "port $GITEA_PORT already answers; refusing to provision over a foreign stack (set CONSUMER_HARNESS_GITEA_PORT or tear it down)"
    fi
    # tests/gitea/provision.sh removes any stale container named
    # geectl-gitea-live before starting. That name is global, so a
    # running one may belong to another stack: refuse instead of
    # letting the provision script delete it.
    local runtime="${CONTAINER:-}"
    if [ -z "$runtime" ] && command -v podman >/dev/null 2>&1; then
        runtime="podman"
    fi
    if [ -n "$runtime" ] && "$runtime" container exists geectl-gitea-live 2>/dev/null; then
        fail "container geectl-gitea-live already exists; it may belong to another stack, refusing to replace it (tear that stack down first)"
    fi
    COMPOSE_PROJECT_NAME="$PROJECT" FRONTEND_PORT="$OBS_PORT" \
        OBS_SOURCE_DIR="$OBS_SOURCE_DIR" \
        bash "$REPO_DIR/tests/live/provision.sh"
    GITEA_PORT="$GITEA_PORT" GITEA_NETWORK="${PROJECT}_default" \
        bash "$REPO_DIR/tests/gitea/provision.sh"
    seed
}

down() {
    validate_inputs
    local status=0
    # Both teardowns run even if the first fails; the exit code
    # reports any failure instead of hiding the second stack.
    GITEA_PORT="$GITEA_PORT" bash "$REPO_DIR/tests/gitea/teardown.sh" || status=1
    COMPOSE_PROJECT_NAME="$PROJECT" OBS_SOURCE_DIR="$OBS_SOURCE_DIR" \
        bash "$REPO_DIR/tests/live/teardown.sh" || status=1
    rm -f "$ENV_FILE"
    if [ "$status" -ne 0 ]; then
        fail "teardown reported a failure; check for leftover containers"
    fi
    echo "Consumer harness torn down (OBS checkout left at $OBS_SOURCE_DIR for reuse)."
}

case "${1:-}" in
    up) up ;;
    seed) validate_inputs; seed ;;
    down) down ;;
    *) echo "usage: harness.sh up|seed|down" >&2; exit 2 ;;
esac
