#!/usr/bin/env bash
# Consumer harness: one local OBS + one disposable Gitea, seeded.
#
# Reuses the existing provisioning (tests/live/provision.sh,
# tests/gitea/provision.sh and their teardowns) and adds only what a
# consumer outside this repo's test suite was missing: a joint
# up/down, non-colliding default ports, per-stack Gitea
# container/volume/token names so parallel stacks cannot delete each
# other, a deterministic seed (seed.py, including one git-backed
# scmsync package), and an env-file contract. With
# CONSUMER_HARNESS_WORKER=1 the OBS stack also runs the privileged
# build worker and the seed proves a succeeded build. See README.md
# in this directory for the design and the bounds.
#
# Usage:
#   bash tests/consumer-harness/harness.sh up
#   bash tests/consumer-harness/harness.sh seed   # re-seed a running stack
#   bash tests/consumer-harness/harness.sh down
#
# `up` is not idempotent over its own running stack (it refuses a
# busy port and its own existing Gitea container); `seed` is the
# re-seed path, `down` then `up` the restart path.
#
# Overrides (all optional):
#   CONSUMER_HARNESS_OBS_PORT    default 3120 (live tests use 3000/3001)
#   CONSUMER_HARNESS_GITEA_PORT  default 3121
#   CONSUMER_HARNESS_PROJECT     compose project, default geectl-consumer
#   CONSUMER_HARNESS_ENV_FILE    default tests/consumer-harness/.env.local
#   CONSUMER_HARNESS_GITEA_CONTAINER  default <project>-gitea
#   CONSUMER_HARNESS_GITEA_VOLUME     default <project>-gitea-data
#   CONSUMER_HARNESS_GITEA_TOKEN_FILE default tests/gitea/.gitea-token-<project>
#   CONSUMER_HARNESS_WORKER      1 runs the build worker + build proof
#   CONSUMER_HARNESS_ARCH        build arch, default the host arch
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
GITEA_CONTAINER="${CONSUMER_HARNESS_GITEA_CONTAINER:-$PROJECT-gitea}"
GITEA_VOLUME="${CONSUMER_HARNESS_GITEA_VOLUME:-$PROJECT-gitea-data}"
GITEA_TOKEN_FILE="${CONSUMER_HARNESS_GITEA_TOKEN_FILE:-$REPO_DIR/tests/gitea/.gitea-token-$PROJECT}"
WORKER="${CONSUMER_HARNESS_WORKER:-0}"
ARCH="${CONSUMER_HARNESS_ARCH:-$(uname -m)}"
# The scmsync bridge name for this stack: the OBS backend fetches
# the git fixture from the Gitea container by this name on the
# compose network. It follows the container name, so a parallel
# stack's bridge never points at this stack's Gitea.
SCMSYNC_BASE="http://$GITEA_CONTAINER:3000"

fail() {
    echo "consumer-harness: $*" >&2
    exit 1
}

validate_port() {
    case "$2" in
        ''|*[!0-9]*) fail "$1 must be a number, got: $2" ;;
    esac
    if [ "${#2}" -gt 5 ] || [ "$2" -lt 1024 ] || [ "$2" -gt 65535 ]; then
        fail "$1 must be in 1024-65535, got: $2"
    fi
}

validate_name() {
    case "$2" in
        ''|*[!A-Za-z0-9_.-]*) fail "$1 must match [A-Za-z0-9_.-]+, got: $2" ;;
    esac
}

validate_inputs() {
    validate_port CONSUMER_HARNESS_OBS_PORT "$OBS_PORT"
    validate_port CONSUMER_HARNESS_GITEA_PORT "$GITEA_PORT"
    [ "$OBS_PORT" != "$GITEA_PORT" ] || fail "OBS and Gitea ports must differ"
    case "$PROJECT" in
        ''|*[!a-z0-9_-]*) fail "CONSUMER_HARNESS_PROJECT must match [a-z0-9_-]+, got: $PROJECT" ;;
    esac
    validate_name CONSUMER_HARNESS_GITEA_CONTAINER "$GITEA_CONTAINER"
    validate_name CONSUMER_HARNESS_GITEA_VOLUME "$GITEA_VOLUME"
    # The container name is the scmsync bridge hostname: a dotted,
    # pure-numeric, or hex name is an address spelling to a
    # resolver, not this stack's Gitea (seed.py refuses it too,
    # but only after provisioning).
    if [[ "$GITEA_CONTAINER" == *.* ]]; then
        fail "CONSUMER_HARNESS_GITEA_CONTAINER must be a single label, got: $GITEA_CONTAINER"
    fi
    if [[ "$GITEA_CONTAINER" =~ ^[0-9]+$ || "$GITEA_CONTAINER" =~ ^0[xX][0-9a-fA-F]+$ ]]; then
        fail "CONSUMER_HARNESS_GITEA_CONTAINER must not be a numeric/hex IP spelling, got: $GITEA_CONTAINER"
    fi
    case "$WORKER" in
        0|1) ;;
        *) fail "CONSUMER_HARNESS_WORKER must be 0 or 1, got: $WORKER" ;;
    esac
    case "$ARCH" in
        ''|*[!A-Za-z0-9_]*) fail "CONSUMER_HARNESS_ARCH must match [A-Za-z0-9_]+, got: $ARCH" ;;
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

# Every runtime that could hold this stack's Gitea container: the
# explicit CONTAINER plus docker and podman when present. Provision
# derives its runtime from the OBS engine when CONTAINER is unset,
# so checking only one runtime (or none, on a docker-only host)
# would let it delete a container the guard never saw.
runtimes() {
    local seen=" " runtime
    for runtime in "${CONTAINER:-}" docker podman; do
        [ -n "$runtime" ] || continue
        case "$seen" in
            *" $runtime "*) continue ;;
        esac
        seen="$seen$runtime "
        if command -v "$runtime" >/dev/null 2>&1; then
            printf '%s\n' "$runtime"
        fi
    done
}

obs_project_exists() {
    local runtime
    while IFS= read -r runtime; do
        if [ -n "$("$runtime" ps -a -q --filter "label=com.docker.compose.project=$PROJECT" 2>/dev/null)" ]; then
            return 0
        fi
    done <<EOF
$(runtimes)
EOF
    return 1
}

gitea_container_exists() {
    local runtime
    while IFS= read -r runtime; do
        if "$runtime" container exists "$GITEA_CONTAINER" 2>/dev/null; then
            return 0
        fi
    done <<EOF
$(runtimes)
EOF
    return 1
}

guard_gitea_names() {
    local runtime
    while IFS= read -r runtime; do
        if "$runtime" container exists "$GITEA_CONTAINER" 2>/dev/null; then
            fail "container $GITEA_CONTAINER already exists on $runtime; refusing to replace it (tear that stack down first, or set CONSUMER_HARNESS_GITEA_CONTAINER)"
        fi
        if "$runtime" volume exists "$GITEA_VOLUME" 2>/dev/null; then
            fail "volume $GITEA_VOLUME already exists on $runtime; refusing to delete it (tear that stack down first, or set CONSUMER_HARNESS_GITEA_VOLUME)"
        fi
    done <<EOF
$(runtimes)
EOF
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
    local seed_args=(
        --obs-url "$OBS_URL" --geectl "$bin"
        --gitea-url "$GITEA_URL"
        --gitea-token-file "$GITEA_TOKEN_FILE"
        --scmsync-base "$SCMSYNC_BASE"
    )
    if [ "$WORKER" = "1" ]; then
        seed_args+=(
            --worker-arch "$ARCH"
            --prjconf-file "$SCRIPT_DIR/prjconf"
        )
    fi
    seed_json="$(python3 "$SCRIPT_DIR/seed.py" "${seed_args[@]}")"
    printf '%s\n' "$seed_json"
    # The env file is the consumer contract: source it, then point
    # the consumer at GEECTL_OBS_URL / GEECTL_GITEA_URL. Written
    # atomically at 0600; the Gitea token stays in its own 0600
    # file. Values are %q-quoted so a repo path with spaces still
    # sources, and the tmp file is removed on any failure.
    local request_id git_head tmp_env
    request_id="$(printf '%s' "$seed_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["request_id"])')"
    git_head="$(printf '%s' "$seed_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["git"]["head"])')"
    case "$request_id" in
        ''|*[!0-9]*) fail "seed returned a non-numeric request id: $request_id" ;;
    esac
    case "$git_head" in
        ''|*[!0-9a-f]*) fail "seed returned a non-hex git head: $git_head" ;;
    esac
    case "${#git_head}" in
        40|64) ;;
        *) fail "seed returned a git head of unexpected length: $git_head" ;;
    esac
    tmp_env="$(mktemp "$(dirname "$ENV_FILE")/.env.local.XXXXXX")"
    local tmp_env_quoted
    printf -v tmp_env_quoted '%q' "$tmp_env"
    # shellcheck disable=SC2064 # expand the quoted path now, not at trap time
    trap "rm -f $tmp_env_quoted" EXIT
    chmod 600 "$tmp_env"
    {
        printf '# geectl consumer harness (local instances only; see tests/consumer-harness/README.md)\n'
        printf 'GEECTL_OBS_URL=%q\n' "$OBS_URL"
        printf 'GEECTL_LIVE_URL=%q\n' "$OBS_URL"
        printf 'GEECTL_OBS_USERNAME=%q\n' "Admin"
        printf 'GEECTL_OBS_PASSWORD=%q\n' "opensuse"
        printf 'GEECTL_GITEA_URL=%q\n' "$GITEA_URL"
        printf 'GEECTL_GITEA_TOKEN_FILE=%q\n' "$GITEA_TOKEN_FILE"
        printf 'SCMSYNC_GITEA_URL=%q\n' "$SCMSYNC_BASE"
        printf 'CONSUMER_HARNESS_OBS_PORT=%q\n' "$OBS_PORT"
        printf 'CONSUMER_HARNESS_GITEA_PORT=%q\n' "$GITEA_PORT"
        printf 'CONSUMER_HARNESS_PROJECT=%q\n' "$PROJECT"
        printf 'CONSUMER_HARNESS_GITEA_CONTAINER=%q\n' "$GITEA_CONTAINER"
        printf 'CONSUMER_HARNESS_GITEA_VOLUME=%q\n' "$GITEA_VOLUME"
        printf 'CONSUMER_HARNESS_SEED_PROJECTS=%q\n' "consumer-home,consumer-devel,consumer-target"
        printf 'CONSUMER_HARNESS_SEED_PACKAGES=%q\n' "consumer-pkg-a,consumer-pkg-b,consumer-pkg-c"
        printf 'CONSUMER_HARNESS_GIT_PACKAGE=%q\n' "consumer-devel/consumer-pkg-git"
        printf 'CONSUMER_HARNESS_GIT_REPO=%q\n' "geectl/consumer-pkg-git"
        printf 'CONSUMER_HARNESS_GIT_HEAD=%q\n' "$git_head"
        printf 'CONSUMER_HARNESS_WORKER=%q\n' "$WORKER"
        if [ "$WORKER" = "1" ]; then
            printf 'CONSUMER_HARNESS_BUILD_REPOSITORY=%q\n' "consumer-devel/standard/$ARCH"
        fi
        printf 'CONSUMER_HARNESS_SR_ID=%q\n' "$request_id"
    } >"$tmp_env"
    mv "$tmp_env" "$ENV_FILE"
    trap - EXIT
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
    # This stack's own Gitea names, checked on every runtime that
    # could hold them, before provisioning anything: provision
    # removes the named stale container/volume, and that must never
    # be another stack's instance.
    guard_gitea_names
    if [ "$WORKER" = "1" ]; then
        LIVE_WORKER=1 LIVE_ENABLE_DOD=1 COMPOSE_PROJECT_NAME="$PROJECT" \
            FRONTEND_PORT="$OBS_PORT" OBS_SOURCE_DIR="$OBS_SOURCE_DIR" \
            bash "$REPO_DIR/tests/live/provision.sh"
    else
        COMPOSE_PROJECT_NAME="$PROJECT" FRONTEND_PORT="$OBS_PORT" \
            OBS_SOURCE_DIR="$OBS_SOURCE_DIR" \
            bash "$REPO_DIR/tests/live/provision.sh"
    fi
    GITEA_PORT="$GITEA_PORT" GITEA_NETWORK="${PROJECT}_default" \
        GITEA_CONTAINER_NAME="$GITEA_CONTAINER" \
        GITEA_VOLUME_NAME="$GITEA_VOLUME" \
        GITEA_TOKEN_FILE="$GITEA_TOKEN_FILE" \
        bash "$REPO_DIR/tests/gitea/provision.sh"
    seed
}

down() {
    validate_inputs
    local status=0
    # Ownership gate: only tear a stack down when this harness
    # plausibly brought it up -- its env file exists, or its own
    # containers exist. A `down` after an `up` that refused over a
    # foreign stack must not delete that stack, and is a no-op.
    # The OBS teardown additionally verifies checkout ownership
    # itself before any down -v.
    if [ -f "$ENV_FILE" ] || gitea_container_exists; then
        GITEA_CONTAINER_NAME="$GITEA_CONTAINER" \
            GITEA_VOLUME_NAME="$GITEA_VOLUME" \
            GITEA_TOKEN_FILE="$GITEA_TOKEN_FILE" \
            bash "$REPO_DIR/tests/gitea/teardown.sh" || status=1
    else
        echo "consumer-harness: no env file and no $GITEA_CONTAINER container; skipping Gitea teardown (nothing of this stack to remove)"
    fi
    if [ -f "$ENV_FILE" ] || obs_project_exists; then
        COMPOSE_PROJECT_NAME="$PROJECT" OBS_SOURCE_DIR="$OBS_SOURCE_DIR" \
            bash "$REPO_DIR/tests/live/teardown.sh" || status=1
    else
        echo "consumer-harness: no env file and no $PROJECT containers; skipping OBS teardown (nothing of this stack to remove)"
    fi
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
