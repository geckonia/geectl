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
# busy port, its ownership marker, and its own existing Gitea
# container); `seed` is the re-seed path, `down` then `up` the
# restart path. `down` only tears down a stack whose ownership
# marker `up` wrote beside the env file: without a matching marker
# it deletes nothing, so a `down` after a refused `up` (or with no
# `up` at all) never destroys a foreign stack.
#
# Overrides (all optional):
#   CONSUMER_HARNESS_OBS_PORT    default 3120 (live tests use 3000/3001)
#   CONSUMER_HARNESS_GITEA_PORT  default 3121
#   CONSUMER_HARNESS_PROJECT     compose project, default geectl-consumer
#                                ([a-z0-9-]: the Gitea container name
#                                derived from it is a DNS label)
#   CONSUMER_HARNESS_ENV_FILE    default
#                                tests/consumer-harness/.env.local.<project>
#                                (per project, like the Gitea names,
#                                so parallel stacks in one checkout do
#                                not overwrite each other's env/marker)
#   CONSUMER_HARNESS_GITEA_CONTAINER  default <project>-gitea
#   CONSUMER_HARNESS_GITEA_VOLUME     default <project>-gitea-data
#   CONSUMER_HARNESS_GITEA_TOKEN_FILE default tests/gitea/.gitea-token-<project>
#   CONSUMER_HARNESS_WORKER      exactly 0 or 1; 1 runs the build
#                                worker + build proof, 0 (default)
#                                never does, whatever LIVE_* the
#                                ambient environment carries
#   CONSUMER_HARNESS_ARCH        build arch, default the host arch
#   GEECTL_BIN                   geectl binary for seeding; default
#                                target/debug/geectl, built if missing
#   CONTAINER                    Gitea runtime (docker or podman),
#                                passed through to
#                                tests/gitea/provision.sh
#   OBS_SOURCE_DIR               OBS checkout, default tests/live/obs-consumer
#
# Ambient environment is not trusted at this boundary: COMPOSE,
# DOCKER_HOST/CONTAINER_HOST, and DOCKER_CONTEXT/
# CONTAINER_CONNECTION are cleared before the first
# probe, so probes, provisions, and teardowns share one local
# daemon view and surrounding CI tooling cannot retarget the
# stack at a remote daemon. The OBS provision additionally runs
# with LIVE_WORKER/LIVE_ENABLE_DOD set exactly from
# CONSUMER_HARNESS_WORKER (unset when it is 0) and the cache
# opt-ins (LIVE_CACHE, DOD_CACHE), the obs-build tarball pair,
# and the readiness/lock timeouts stripped; the Gitea provision
# runs with the fixture user pinned and ambient
# password/email/GITHUB_ENV stripped. The instances are
# loopback-only and ephemeral; the env file is written 0600 and
# carries the OBS
# development-default credentials plus the Gitea token file path
# (never the token itself).
set -euo pipefail

# Ambient daemon/compose overrides never retarget this stack:
# clear them before the first runtime probe so the name and
# ownership probes, both provisions, and both teardowns all see
# the same local daemon environment. (The provision subprocesses
# below also strip them explicitly; this makes the whole
# lifecycle consistent, not only provisioning.)
unset COMPOSE DOCKER_HOST CONTAINER_HOST DOCKER_CONTEXT \
    CONTAINER_CONNECTION

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
OBS_PORT="${CONSUMER_HARNESS_OBS_PORT:-3120}"
GITEA_PORT="${CONSUMER_HARNESS_GITEA_PORT:-3121}"
PROJECT="${CONSUMER_HARNESS_PROJECT:-geectl-consumer}"
ENV_FILE="${CONSUMER_HARNESS_ENV_FILE:-$SCRIPT_DIR/.env.local.$PROJECT}"
OBS_SOURCE_DIR="${OBS_SOURCE_DIR:-$REPO_DIR/tests/live/obs-consumer}"
OBS_URL="http://127.0.0.1:$OBS_PORT"
GITEA_URL="http://127.0.0.1:$GITEA_PORT"
GITEA_CONTAINER="${CONSUMER_HARNESS_GITEA_CONTAINER:-$PROJECT-gitea}"
GITEA_VOLUME="${CONSUMER_HARNESS_GITEA_VOLUME:-$PROJECT-gitea-data}"
GITEA_TOKEN_FILE="${CONSUMER_HARNESS_GITEA_TOKEN_FILE:-$REPO_DIR/tests/gitea/.gitea-token-$PROJECT}"
WORKER="${CONSUMER_HARNESS_WORKER:-0}"
ARCH="${CONSUMER_HARNESS_ARCH:-$(uname -m)}"
# Ownership marker: written by `up` after the foreign-state guards
# pass, before provisioning, and completed with the runtime that
# holds the Gitea container once provisioned. `down` only tears
# the stack down when this marker names this project/container/
# volume, so a `down` after a refused `up` never deletes another
# stack's container, volume, or compose project.
OWNER_FILE="${ENV_FILE}.owner"
OWNER_CONTENT="$PROJECT $GITEA_CONTAINER $GITEA_VOLUME"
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
    if [ "${#2}" -gt 5 ] || [ "$((10#$2))" -lt 1024 ] || [ "$((10#$2))" -gt 65535 ]; then
        fail "$1 must be in 1024-65535, got: $2"
    fi
    # Normalised spelling: 03120 and 3120 are one port, and the
    # equality check and every consumer below see the number,
    # not the spelling.
    printf '%s\n' "$((10#$2))"
}

validate_inputs() {
    OBS_PORT="$(validate_port CONSUMER_HARNESS_OBS_PORT "$OBS_PORT")"
    GITEA_PORT="$(validate_port CONSUMER_HARNESS_GITEA_PORT "$GITEA_PORT")"
    OBS_URL="http://127.0.0.1:$OBS_PORT"
    GITEA_URL="http://127.0.0.1:$GITEA_PORT"
    [ "$OBS_PORT" != "$GITEA_PORT" ] || fail "OBS and Gitea ports must differ"
    # Length bounds fail here, not late at provision: the project
    # derives the Gitea container name (<project>-gitea, one DNS
    # label of at most 63 chars), so the project caps at 57.
    if [ "${#PROJECT}" -gt 57 ]; then
        fail "CONSUMER_HARNESS_PROJECT must be at most 57 chars (the derived Gitea container name is a DNS label), got: $PROJECT"
    fi
    if [ "${#GITEA_CONTAINER}" -gt 63 ]; then
        fail "CONSUMER_HARNESS_GITEA_CONTAINER must be at most 63 chars (one DNS label), got: $GITEA_CONTAINER"
    fi
    if [ "${#GITEA_VOLUME}" -gt 128 ]; then
        fail "CONSUMER_HARNESS_GITEA_VOLUME must be at most 128 chars, got: $GITEA_VOLUME"
    fi
    # No underscore: the project names the Gitea container, which
    # is a DNS label on the compose network, and foo_bar/foo-bar
    # would otherwise collide on one container name.
    case "$PROJECT" in
        ''|[!a-z0-9]*|*[!a-z0-9-]*|*-)
            fail "CONSUMER_HARNESS_PROJECT must match ^[a-z0-9]([a-z0-9-]*[a-z0-9])?\$, got: $PROJECT" ;;
    esac
    # The container name is the scmsync bridge hostname: one DNS
    # label. A dotted or underscored name is not a hostname, and a
    # pure-numeric or hex name is an address spelling to a
    # resolver, not this stack's Gitea (seed.py refuses it too,
    # but only after provisioning).
    case "$GITEA_CONTAINER" in
        ''|[!A-Za-z0-9]*|*[!A-Za-z0-9-]*|*-)
            fail "CONSUMER_HARNESS_GITEA_CONTAINER must be a single DNS label, got: $GITEA_CONTAINER" ;;
    esac
    if [[ "$GITEA_CONTAINER" =~ ^[0-9]+$ || "$GITEA_CONTAINER" =~ ^0[xX][0-9a-fA-F]+$ ]]; then
        fail "CONSUMER_HARNESS_GITEA_CONTAINER must not be a numeric/hex IP spelling, got: $GITEA_CONTAINER"
    fi
    case "$GITEA_VOLUME" in
        ''|[!A-Za-z0-9]*|*[!A-Za-z0-9_.-]*)
            fail "CONSUMER_HARNESS_GITEA_VOLUME must match ^[A-Za-z0-9][A-Za-z0-9_.-]*\$, got: $GITEA_VOLUME" ;;
    esac
    case "$WORKER" in
        0|1) ;;
        *) fail "CONSUMER_HARNESS_WORKER must be 0 or 1, got: $WORKER" ;;
    esac
    case "$ARCH" in
        ''|*[!A-Za-z0-9_]*) fail "CONSUMER_HARNESS_ARCH must match [A-Za-z0-9_]+, got: $ARCH" ;;
    esac
    # CONTAINER names an executable the guard and provision run:
    # only the two runtimes this harness knows, never an ambient
    # binary path.
    case "${CONTAINER:-}" in
        ''|docker|podman) ;;
        *) fail "CONTAINER must be docker or podman, got: $CONTAINER" ;;
    esac
    [ ! -d "$ENV_FILE" ] || fail "CONSUMER_HARNESS_ENV_FILE names a directory: $ENV_FILE"
    [ ! -d "$GITEA_TOKEN_FILE" ] || fail "CONSUMER_HARNESS_GITEA_TOKEN_FILE names a directory: $GITEA_TOKEN_FILE"
    # The token file is removed and rewritten by provision and
    # removed by teardown: only the harness shape may name it, so
    # a mistyped override cannot delete an unrelated file.
    case "$(basename "$GITEA_TOKEN_FILE")" in
        .gitea-token|.gitea-token-*) ;;
        *) fail "CONSUMER_HARNESS_GITEA_TOKEN_FILE basename must be .gitea-token or .gitea-token-<stack>, got: $GITEA_TOKEN_FILE" ;;
    esac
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

# Every runtime that could hold this stack's Gitea container: the
# explicit CONTAINER (yielded even when its binary is missing, so
# the guard refuses instead of skipping it) plus docker and podman
# when present. Provision derives its runtime from the OBS engine
# when CONTAINER is unset, so checking only one runtime (or none,
# on a docker-only host) would let it delete a container the guard
# never saw.
runtimes() {
    local seen=" " runtime
    for runtime in "${CONTAINER:-}" docker podman; do
        [ -n "$runtime" ] || continue
        case "$seen" in
            *" $runtime "*) continue ;;
        esac
        seen="$seen$runtime "
        if [ "$runtime" = "${CONTAINER:-}" ] || command -v "$runtime" >/dev/null 2>&1; then
            printf '%s\n' "$runtime"
        fi
    done
}

# List container or volume names on one runtime, list-based on
# both runtimes (`container exists`/`volume exists` are
# podman-only; on docker the unknown subcommand reads as absence
# and the guard never fires). Prints the names; returns 2 when an
# unexplicit runtime is unreachable (it cannot be the runtime
# provision deletes through: provision derives the OBS engine,
# which answers, and an unreachable explicit CONTAINER fails
# here). A listing failure on a reachable runtime refuses:
# provisioning blind is how a foreign container gets deleted.
list_names() {
    local runtime="$1" kind="$2" names
    if ! command -v "$runtime" >/dev/null 2>&1; then
        if [ "$runtime" = "${CONTAINER:-}" ]; then
            fail "CONTAINER=$runtime but no $runtime binary on PATH; refusing to provision blind"
        fi
        return 2
    fi
    if ! "$runtime" info >/dev/null 2>&1; then
        if [ "$runtime" = "${CONTAINER:-}" ]; then
            fail "CONTAINER=$runtime is not reachable ($runtime info failed); refusing to provision blind"
        fi
        echo "consumer-harness: $runtime is not reachable; skipping it in the foreign-state guard" >&2
        return 2
    fi
    if [ "$kind" = container ]; then
        names="$("$runtime" container ls -a --format '{{.Names}}' 2>/dev/null)" \
            || fail "cannot list containers on $runtime; refusing to provision blind"
    else
        names="$("$runtime" volume ls --format '{{.Name}}' 2>/dev/null)" \
            || fail "cannot list volumes on $runtime; refusing to provision blind"
    fi
    printf '%s\n' "$names"
}

guard_gitea_names() {
    local runtime names rc
    while IFS= read -r runtime; do
        rc=0
        names="$(list_names "$runtime" container)" || rc=$?
        [ "$rc" -eq 2 ] && continue
        [ "$rc" -eq 0 ] || fail "foreign-state guard could not list $runtime; refusing to provision blind"
        if grep -qxF "$GITEA_CONTAINER" <<<"$names"; then
            fail "container $GITEA_CONTAINER already exists on $runtime; refusing to replace it (tear that stack down first, or set CONSUMER_HARNESS_GITEA_CONTAINER)"
        fi
        rc=0
        names="$(list_names "$runtime" volume)" || rc=$?
        [ "$rc" -eq 0 ] || fail "foreign-state guard could not list $runtime volumes; refusing to provision blind"
        if grep -qxF "$GITEA_VOLUME" <<<"$names"; then
            fail "volume $GITEA_VOLUME already exists on $runtime; refusing to delete it (tear that stack down first, or set CONSUMER_HARNESS_GITEA_VOLUME)"
        fi
    done <<EOF
$(runtimes)
EOF
}

# Which runtime holds the Gitea container after provisioning: the
# guard proved neither held the name before, so exactly one must
# hold it now. Prints the runtime, "ambiguous" when both do (a
# foreign same-named container appeared during provisioning), or
# nothing when neither does.
detect_gitea_runtime() {
    local runtime names rc found=""
    while IFS= read -r runtime; do
        rc=0
        names="$(list_names "$runtime" container)" || rc=$?
        [ "$rc" -eq 2 ] && continue
        [ "$rc" -eq 0 ] || fail "cannot list $runtime to record the Gitea runtime; refusing to seed"
        if grep -qxF "$GITEA_CONTAINER" <<<"$names"; then
            if [ -n "$found" ]; then
                printf 'ambiguous\n'
                return
            fi
            found="$runtime"
        fi
    done <<EOF
$(runtimes)
EOF
    printf '%s\n' "$found"
}

# OBS compose-project state for down: 0 present, 1 absent on every
# runtime that could hold it, 2 unknown. An installed but
# unreachable runtime (or a failed listing) makes absence
# unproven even when another runtime lists empty: the stack may
# live on the unreachable one, and down must keep the ownership
# marker rather than orphan it. The live teardown verifies
# checkout ownership itself; this only decides whether a partial
# `up` left anything for it to remove.
obs_project_state() {
    local runtime names rc listed=0 unknown=0
    while IFS= read -r runtime; do
        if ! command -v "$runtime" >/dev/null 2>&1; then
            [ "$runtime" = "${CONTAINER:-}" ] && unknown=1
            continue
        fi
        if ! "$runtime" info >/dev/null 2>&1; then
            unknown=1
            continue
        fi
        rc=0
        names="$("$runtime" ps -a --format '{{.Names}}' \
            --filter "label=com.docker.compose.project=$PROJECT" 2>/dev/null)" || rc=$?
        if [ "$rc" -ne 0 ]; then
            unknown=1
            continue
        fi
        listed=1
        if [ -n "$names" ]; then
            return 0
        fi
    done <<EOF
$(runtimes)
EOF
    if [ "$unknown" -eq 1 ]; then
        return 2
    fi
    if [ "$listed" -eq 1 ]; then
        return 1
    fi
    return 2
}

# The marker's runtime field, when the marker names this stack:
# docker, podman, ambiguous, or empty (partial up, before the
# runtime was recorded). Returns 1 when there is no marker, 2
# when the marker names another stack.
owner_runtime() {
    [ -f "$OWNER_FILE" ] || return 1
    local content
    content="$(cat "$OWNER_FILE")"
    case "$content" in
        "$OWNER_CONTENT") printf '\n' ;;
        "$OWNER_CONTENT docker") printf 'docker\n' ;;
        "$OWNER_CONTENT podman") printf 'podman\n' ;;
        "$OWNER_CONTENT ambiguous") printf 'ambiguous\n' ;;
        *) return 2 ;;
    esac
}

write_owner_marker() {
    # Atomic exclusive create (noclobber): two concurrent `up`s of
    # the same stack both pass the guards, but only one writes the
    # marker; the other refuses here, before provisioning.
    if ! (umask 077; set -C; printf '%s\n' "$OWNER_CONTENT" >"$OWNER_FILE") 2>/dev/null; then
        if [ -f "$OWNER_FILE" ]; then
            fail "ownership marker $OWNER_FILE already exists ($(cat "$OWNER_FILE" 2>/dev/null)); a stack already owns this env file -- down it first or set CONSUMER_HARNESS_PROJECT/ENV_FILE"
        fi
        fail "cannot write ownership marker $OWNER_FILE (env-file directory missing or unwritable?)"
    fi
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
    # marker sits beside it naming a different stack, refuse, and
    # an existing env file with no marker at all is not ours to
    # replace either.
    local rc=0
    owner_runtime >/dev/null || rc=$?
    if [ "$rc" -eq 2 ]; then
        fail "ownership marker $OWNER_FILE belongs to another stack ($(cat "$OWNER_FILE")); refusing to seed over it (set CONSUMER_HARNESS_ENV_FILE)"
    fi
    if [ "$rc" -eq 1 ] && [ -e "$ENV_FILE" ]; then
        fail "env file $ENV_FILE already exists with no ownership marker; refusing to overwrite it (move it aside or set CONSUMER_HARNESS_ENV_FILE)"
    fi
    local bin seed_json
    bin="$(geectl_bin)"
    local seed_args=(
        --obs-url "$OBS_URL" --geectl "$bin"
        --gitea-url "$GITEA_URL"
        --gitea-token-file "$GITEA_TOKEN_FILE"
        --gitea-container "$GITEA_CONTAINER"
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
    # A pre-existing env file is another stack's (or the
    # operator's): refuse before provisioning, not at seed time
    # after the stack is up. The marker case refuses below too.
    if [ -e "$ENV_FILE" ] && [ ! -f "$OWNER_FILE" ]; then
        fail "env file $ENV_FILE already exists with no ownership marker; refusing to provision over it (move it aside or set CONSUMER_HARNESS_ENV_FILE)"
    fi
    # Fail closed on a busy port: whatever answers there is not this
    # harness's stack, and seeding it would write foreign state.
    if port_in_use "$OBS_PORT"; then
        fail "port $OBS_PORT already answers; refusing to provision over a foreign stack (set CONSUMER_HARNESS_OBS_PORT or tear it down)"
    fi
    if port_in_use "$GITEA_PORT"; then
        fail "port $GITEA_PORT already answers; refusing to provision over a foreign stack (set CONSUMER_HARNESS_GITEA_PORT or tear it down)"
    fi
    # This stack's own Gitea names, checked list-based on every
    # runtime that could hold them, before provisioning anything:
    # provision removes the named stale container/volume, and that
    # must never be another stack's instance.
    guard_gitea_names
    # Guards passed: this stack owns the names from here on, even
    # if provisioning then fails partway (down must still clean
    # up). The marker write is the concurrent-up lock.
    write_owner_marker
    # Ambient LIVE_*/cache opt-ins never decide this stack: the
    # worker and DoD flags are exactly CONSUMER_HARNESS_WORKER,
    # unset when it is 0, and the cache overrides are stripped.
    local live_env=(-u LIVE_CACHE -u DOD_CACHE -u DOD_CACHE_DIR
        -u COMPOSE -u DOCKER_HOST -u CONTAINER_HOST
        -u OBS_BUILD_TARBALL_URL -u OBS_BUILD_TARBALL_SHA256
        -u READINESS_TIMEOUT_SECONDS -u PROVISION_LOCK_TIMEOUT_SECONDS)
    if [ "$WORKER" = "1" ]; then
        live_env+=(LIVE_WORKER=1 LIVE_ENABLE_DOD=1)
    else
        live_env+=(-u LIVE_WORKER -u LIVE_ENABLE_DOD)
    fi
    env "${live_env[@]}" COMPOSE_PROJECT_NAME="$PROJECT" \
        FRONTEND_PORT="$OBS_PORT" OBS_SOURCE_DIR="$OBS_SOURCE_DIR" \
        bash "$REPO_DIR/tests/live/provision.sh"
    env -u GITHUB_ENV -u GITEA_PASSWORD -u GITEA_EMAIL \
        -u READINESS_TIMEOUT_SECONDS -u COMPOSE \
        -u DOCKER_HOST -u CONTAINER_HOST \
        GITEA_USER=geectl \
        GITEA_PORT="$GITEA_PORT" GITEA_NETWORK="${PROJECT}_default" \
        GITEA_CONTAINER_NAME="$GITEA_CONTAINER" \
        GITEA_VOLUME_NAME="$GITEA_VOLUME" \
        GITEA_TOKEN_FILE="$GITEA_TOKEN_FILE" \
        bash "$REPO_DIR/tests/gitea/provision.sh"
    # Record which runtime holds the container, so down removes
    # it from that runtime only, never a same-named foreign
    # container on the other one.
    local runtime
    runtime="$(detect_gitea_runtime)"
    case "$runtime" in
        docker|podman)
            (umask 077 && printf '%s %s\n' "$OWNER_CONTENT" "$runtime" >"$OWNER_FILE")
            ;;
        ambiguous)
            (umask 077 && printf '%s ambiguous\n' "$OWNER_CONTENT" >"$OWNER_FILE")
            fail "container $GITEA_CONTAINER exists on both runtimes after provisioning; refusing to seed or later delete either (inspect by hand, then remove $OWNER_FILE)"
            ;;
        *)
            fail "container $GITEA_CONTAINER not found on any runtime after provisioning; refusing to seed"
            ;;
    esac
    seed
}

down() {
    validate_inputs
    local status=0 runtime rc=0
    runtime="$(owner_runtime)" || rc=$?
    if [ "$rc" -eq 1 ]; then
        echo "consumer-harness: no ownership marker ($OWNER_FILE); nothing of this stack to tear down, deleting nothing"
        if [ -f "$ENV_FILE" ]; then
            echo "consumer-harness: env file $ENV_FILE has no ownership marker; leaving it intact" >&2
        fi
        return 0
    fi
    if [ "$rc" -eq 2 ]; then
        fail "ownership marker $OWNER_FILE names another stack ($(cat "$OWNER_FILE")); refusing to tear down and leaving env/marker intact"
    fi
    # Both teardowns run even if the first fails; the exit code
    # reports any failure instead of hiding the second stack.
    if [ "$runtime" = "ambiguous" ]; then
        echo "consumer-harness: container $GITEA_CONTAINER exists on both runtimes; skipping Gitea teardown rather than deleting a possibly foreign container" >&2
        status=1
    elif [ -n "$runtime" ]; then
        CONTAINER="$runtime" \
            GITEA_CONTAINER_NAME="$GITEA_CONTAINER" \
            GITEA_VOLUME_NAME="$GITEA_VOLUME" \
            GITEA_TOKEN_FILE="$GITEA_TOKEN_FILE" \
            bash "$REPO_DIR/tests/gitea/teardown.sh" || status=1
    else
        # Partial up (marker before the runtime was recorded): the
        # guard proved the names absent when up started, so the
        # teardown checks both runtimes for what provision left.
        env -u CONTAINER \
            GITEA_CONTAINER_NAME="$GITEA_CONTAINER" \
            GITEA_VOLUME_NAME="$GITEA_VOLUME" \
            GITEA_TOKEN_FILE="$GITEA_TOKEN_FILE" \
            bash "$REPO_DIR/tests/gitea/teardown.sh" || status=1
    fi
    rc=0
    obs_project_state || rc=$?
    if [ "$rc" -eq 2 ]; then
        echo "consumer-harness: cannot prove whether $PROJECT containers exist (a runtime is unreachable); skipping OBS teardown and keeping env/marker" >&2
        status=1
    elif [ "$rc" -eq 1 ]; then
        echo "consumer-harness: no $PROJECT containers on any runtime; skipping OBS teardown (partial up left nothing to remove)"
    else
        COMPOSE_PROJECT_NAME="$PROJECT" OBS_SOURCE_DIR="$OBS_SOURCE_DIR" \
            bash "$REPO_DIR/tests/live/teardown.sh" || status=1
    fi
    # Env/marker are removed only when teardown succeeded: on
    # failure they stay so a retry down can still prove ownership
    # and finish the job.
    if [ "$status" -ne 0 ]; then
        fail "teardown reported a failure; env/marker kept for a retry down, check for leftover containers"
    fi
    rm -f "$ENV_FILE" "$OWNER_FILE"
    echo "Consumer harness torn down (OBS checkout left at $OBS_SOURCE_DIR for reuse)."
}

case "${1:-}" in
    up) up ;;
    seed) validate_inputs; seed ;;
    down) down ;;
    *) echo "usage: harness.sh up|seed|down" >&2; exit 2 ;;
esac
