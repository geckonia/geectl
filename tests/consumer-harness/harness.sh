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
#   CONSUMER_HARNESS_ENV_FILE    default
#                                tests/consumer-harness/.env.local.<project>
#                                (per project, like the Gitea names,
#                                so parallel stacks in one checkout do
#                                not overwrite each other's env/owner)
#   GEECTL_BIN                   geectl binary for seeding; default
#                                target/debug/geectl, built if missing
#   CONTAINER                    Gitea runtime (podman/docker), passed
#                                through to tests/gitea/provision.sh
#   CONSUMER_HARNESS_GITEA_CONTAINER / _VOLUME / _TOKEN_FILE
#                                Gitea names, defaulting to
#                                <project>-gitea / <project>-gitea-data
#                                / .gitea-token.<project> beside this
#                                script, so parallel stacks (distinct
#                                project + ports) never share or
#                                delete each other's Gitea. The
#                                container name is the scmsync bridge
#                                hostname on the OBS network:
#                                http://<name>:3000.
#   CONSUMER_HARNESS_SCMSYNC_BASE  backend-facing Gitea base,
#                                default http://<gitea-container>:3000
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
ENV_FILE="${CONSUMER_HARNESS_ENV_FILE:-$SCRIPT_DIR/.env.local.$PROJECT}"
OBS_SOURCE_DIR="${OBS_SOURCE_DIR:-$REPO_DIR/tests/live/obs-consumer}"
OBS_URL="http://127.0.0.1:$OBS_PORT"
GITEA_URL="http://127.0.0.1:$GITEA_PORT"
# Bridge hostname must be DNS-valid: underscores (legal in compose
# project names) become hyphens in the container name.
GITEA_CONTAINER="${CONSUMER_HARNESS_GITEA_CONTAINER:-${PROJECT//_/-}-gitea}"
GITEA_VOLUME="${CONSUMER_HARNESS_GITEA_VOLUME:-$PROJECT-gitea-data}"
GITEA_TOKEN_FILE="${CONSUMER_HARNESS_GITEA_TOKEN_FILE:-$SCRIPT_DIR/.gitea-token.$PROJECT}"
# Ownership marker: written by `up` after the foreign-state guards
# pass, before provisioning. `down` only tears the Gitea names down
# when this marker exists, so a `down` after a refused `up` (or with
# no `up` at all) never deletes another stack's container/volume.
OWNER_FILE="${ENV_FILE}.owner"
OWNER_CONTENT="$PROJECT $GITEA_CONTAINER $GITEA_VOLUME"
SCMSYNC_BASE="${CONSUMER_HARNESS_SCMSYNC_BASE:-http://$GITEA_CONTAINER:3000}"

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
    local name
    for name in "$GITEA_CONTAINER" "$GITEA_VOLUME"; do
        case "$name" in
            ''|[!A-Za-z0-9]*|*[!A-Za-z0-9_.-]*)
                fail "Gitea container/volume names must match ^[A-Za-z0-9][A-Za-z0-9_.-]*\$, got: $name" ;;
        esac
    done
    [ -n "$GITEA_TOKEN_FILE" ] && [ ! -d "$GITEA_TOKEN_FILE" ] \
        || fail "CONSUMER_HARNESS_GITEA_TOKEN_FILE must name a file path, got: $GITEA_TOKEN_FILE"
}

port_in_use() {
    # Listening OR merely bound counts as in use: connect alone
    # misses a bound-not-listening socket, and provisioning over it
    # would fail (or worse, race) later. A bind probe without
    # SO_REUSEADDR fails on any existing bind, including TIME_WAIT;
    # that is fail-closed (pick another port), never a false free.
    python3 - "$1" <<'PYEOF'
import socket
import sys

port = int(sys.argv[1])
sock = socket.socket()
sock.settimeout(2)
try:
    if sock.connect_ex(("127.0.0.1", port)) == 0:
        sys.exit(0)
finally:
    sock.close()
probe = socket.socket()
try:
    probe.bind(("127.0.0.1", port))
except OSError:
    sys.exit(0)
finally:
    probe.close()
sys.exit(1)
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
    # Never overwrite another stack's env file: if an ownership
    # marker sits beside it naming different project/names, refuse.
    if [ -f "$OWNER_FILE" ] && [ "$(cat "$OWNER_FILE")" != "$OWNER_CONTENT" ]; then
        fail "ownership marker $OWNER_FILE belongs to another stack ($(cat "$OWNER_FILE")); refusing to seed over it (set CONSUMER_HARNESS_ENV_FILE)"
    fi
    local bin seed_json
    bin="$(geectl_bin)"
    seed_json="$(python3 "$SCRIPT_DIR/seed.py" --obs-url "$OBS_URL" --geectl "$bin" \
        --gitea-url "$GITEA_URL" \
        --gitea-token-file "$GITEA_TOKEN_FILE" \
        --scmsync-base "$SCMSYNC_BASE")"
    printf '%s\n' "$seed_json"
    # The env file is the consumer contract: source it, then point
    # the consumer at GEECTL_OBS_URL / GEECTL_GITEA_URL. Written
    # atomically at 0600; the Gitea token stays in its own 0600 file.
    local request_id git_head tmp_env
    request_id="$(printf '%s' "$seed_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["request_id"])')"
    git_head="$(printf '%s' "$seed_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["git"]["head"])')"
    case "$git_head" in
        ''|*[!0-9a-f]*) fail "seed returned a non-hex git head: $git_head" ;;
    esac
    case "$request_id" in
        ''|*[!0-9]*) fail "seed returned a non-numeric request id: $request_id" ;;
    esac
    tmp_env="$(mktemp "$(dirname "$ENV_FILE")/.env.local.XXXXXX")"
    # The tmp env carries the dev password: never leave it behind on
    # a write failure (the .env.local.* gitignore pattern is the
    # second line of defence).
    trap 'rm -f "$tmp_env"' EXIT RETURN
    chmod 600 "$tmp_env"
    {
        printf '# geectl consumer harness (local instances only; see tests/consumer-harness/README.md)\n'
        printf 'GEECTL_OBS_URL=%q\n' "$OBS_URL"
        printf 'GEECTL_LIVE_URL=%q\n' "$OBS_URL"
        printf 'GEECTL_OBS_USERNAME=%q\n' "Admin"
        printf 'GEECTL_OBS_PASSWORD=%q\n' "opensuse"
        printf 'GEECTL_GITEA_URL=%q\n' "$GITEA_URL"
        printf 'GEECTL_GITEA_TOKEN_FILE=%q\n' "$GITEA_TOKEN_FILE"
        printf 'CONSUMER_HARNESS_OBS_PORT=%q\n' "$OBS_PORT"
        printf 'CONSUMER_HARNESS_GITEA_PORT=%q\n' "$GITEA_PORT"
        printf 'CONSUMER_HARNESS_PROJECT=%q\n' "$PROJECT"
        printf 'CONSUMER_HARNESS_GITEA_CONTAINER=%q\n' "$GITEA_CONTAINER"
        printf 'CONSUMER_HARNESS_SEED_PROJECTS=%q\n' "consumer-home,consumer-devel,consumer-target"
        printf 'CONSUMER_HARNESS_SEED_PACKAGES=%q\n' "consumer-pkg-a,consumer-pkg-b,consumer-pkg-c"
        printf 'CONSUMER_HARNESS_SR_ID=%q\n' "$request_id"
        printf 'CONSUMER_HARNESS_GIT_PROJECT=consumer-devel\n'
        printf 'CONSUMER_HARNESS_GIT_PACKAGE=consumer-pkg-git\n'
        printf 'CONSUMER_HARNESS_GIT_REPO=geectl/consumer-pkg-git\n'
        printf 'CONSUMER_HARNESS_GIT_HEAD=%s\n' "$git_head"
    } >"$tmp_env"
    mv "$tmp_env" "$ENV_FILE"
    trap - EXIT RETURN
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
    # tests/gitea/provision.sh removes any stale container/volume
    # with the names it is given before starting. Those names are
    # namespaced per project, but an existing one may still belong
    # to another stack (same project, other checkout/host user):
    # refuse instead of letting provision delete it. Check EVERY
    # runtime that could hold it -- CONTAINER if set, plus docker
    # and podman when present and reachable -- because provision
    # derives its runtime from the OBS engine when CONTAINER is
    # unset, which need not be the runtime a naive check picks. An
    # unreachable runtime cannot be the one provision deletes
    # through (it would fail before any removal), so it is skipped.
    if [ -f "$OWNER_FILE" ]; then
        fail "ownership marker $OWNER_FILE already exists ($(cat "$OWNER_FILE")); a stack already owns this env file -- down it first or set CONSUMER_HARNESS_PROJECT/ENV_FILE"
    fi
    local runtime seen=" "
    for runtime in "${CONTAINER:-}" docker podman; do
        [ -n "$runtime" ] || continue
        case "$seen" in *" $runtime "*) continue ;; esac
        seen="$seen$runtime "
        command -v "$runtime" >/dev/null 2>&1 || continue
        "$runtime" info >/dev/null 2>&1 || continue
        # List-based existence: an inspect error must not read as
        # absence. If listing itself fails on a reachable runtime,
        # refuse (fail closed) rather than provision blind.
        local containers volumes
        containers="$("$runtime" container ls -a --format '{{.Names}}' 2>/dev/null)" \
            || fail "cannot list containers on $runtime; refusing to provision blind"
        volumes="$("$runtime" volume ls --format '{{.Name}}' 2>/dev/null)" \
            || fail "cannot list volumes on $runtime; refusing to provision blind"
        if grep -qxF "$GITEA_CONTAINER" <<<"$containers"; then
            fail "container $GITEA_CONTAINER already exists on $runtime; it may belong to another stack, refusing to replace it (tear that stack down or set CONSUMER_HARNESS_PROJECT)"
        fi
        if grep -qxF "$GITEA_VOLUME" <<<"$volumes"; then
            fail "volume $GITEA_VOLUME already exists on $runtime; it may belong to another stack, refusing to replace it (tear that stack down or set CONSUMER_HARNESS_PROJECT)"
        fi
    done
    # Guards passed: this stack owns the names from here on, even if
    # provisioning then fails partway (down must still clean up).
    (umask 077 && printf '%s\n' "$OWNER_CONTENT" >"$OWNER_FILE")
    COMPOSE_PROJECT_NAME="$PROJECT" FRONTEND_PORT="$OBS_PORT" \
        OBS_SOURCE_DIR="$OBS_SOURCE_DIR" \
        bash "$REPO_DIR/tests/live/provision.sh"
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
    # Both teardowns run even if the first fails; the exit code
    # reports any failure instead of hiding the second stack. The
    # Gitea teardown is ownership-gated on the marker `up` writes:
    # without it this harness never brought the names up (e.g. `up`
    # refused over a foreign container), and deleting them would
    # destroy another stack. The OBS teardown verifies ownership
    # itself and always runs.
    local owned=0
    if [ -f "$OWNER_FILE" ] && [ "$(cat "$OWNER_FILE")" = "$OWNER_CONTENT" ]; then
        owned=1
        GITEA_PORT="$GITEA_PORT" \
            GITEA_CONTAINER_NAME="$GITEA_CONTAINER" \
            GITEA_VOLUME_NAME="$GITEA_VOLUME" \
            GITEA_TOKEN_FILE="$GITEA_TOKEN_FILE" \
            bash "$REPO_DIR/tests/gitea/teardown.sh" || status=1
    elif [ -f "$OWNER_FILE" ]; then
        echo "consumer-harness: ownership marker $OWNER_FILE names another stack ($(cat "$OWNER_FILE")); skipping Gitea teardown and leaving env/marker intact" >&2
        status=1
    else
        echo "consumer-harness: no ownership marker ($OWNER_FILE); skipping Gitea teardown for $GITEA_CONTAINER (not brought up by this harness)" >&2
    fi
    COMPOSE_PROJECT_NAME="$PROJECT" OBS_SOURCE_DIR="$OBS_SOURCE_DIR" \
        bash "$REPO_DIR/tests/live/teardown.sh" || status=1
    # Env/marker are removed only for an owned stack whose teardown
    # succeeded: on failure they stay so a retry down can still
    # prove ownership and finish the job.
    if [ "$owned" -eq 1 ] && [ "$status" -eq 0 ]; then
        rm -f "$ENV_FILE" "$OWNER_FILE"
    fi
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
