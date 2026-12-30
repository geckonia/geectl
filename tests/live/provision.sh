#!/usr/bin/env bash
# Provision a live OBS instance for geectl's live tests.
#
# What it does:
#   1. Clones the OBS source (depth 1) if it is not already present
#      and installs the pinned obs-build release tarball into
#      `src/backend/build` (the Build Perl modules the backend
#      daemons need; the OBS submodule pin predates the apk
#      backend, the release carries it). The clone tracks OBS
#      master, not a release, on purpose: production
#      api.opensuse.org deploys master (its /about revision is
#      2.11~alpha.<date>.<master commit>), and the fixture needs
#      master-only features a release (2.10.x) does not carry —
#      the scmsync frontend (the e2e-flow bridge and the scmsync
#      harness) and bs_dodup's apk download-on-demand (the apk
#      baseline). Tracking master is also the drift check: the
#      live job is a required status check against the server
#      geectl actually talks to.
#      The source is needed twice: the backend runs its development
#      start script from the mounted checkout, and the frontend image
#      is built from `src/api`. There is no published prebuilt frontend
#      server image — the OBS project builds it from source, and so do we.
#   2. Starts the database and cache, waits for the database.
#   3. Builds the frontend image (with the BuildKit GitHub Actions
#      cache when LIVE_CACHE=1 — see docker-compose.cache.yml).
#   4. Runs `rake dev:bootstrap` in a one-off frontend container. That
#      creates the database and seeds it, including the Admin user
#      (`Admin` / `opensuse` — the OBS development default, published in
#      the OBS repo's `src/api/db/seeds.rb`). The instance is ephemeral
#      and loopback-only; those credentials are never real.
#   5. Starts the backend and frontend, then polls `GET /about` until
#      the API answers, and probes the backend source server until it
#      answers. /about needs only the frontend and the database, while
#      project writes go to the backend — /about alone does not prove
#      a write will work.
#   6. Prints the base URL for the harness (`GEECTL_LIVE_URL`).
#
# The worker is not started by default: no API test builds a
# package, and the worker needs a privileged container. Jobs that
# prove build results opt in with LIVE_WORKER=1 (see below), which
# loads docker-compose.worker.yml and starts one worker.
#
# Usage:
#   OBS_SOURCE_DIR=/path/to/open-build-service bash tests/live/provision.sh
#   (defaults to <repo>/tests/live/obs; cloned if missing)
#   COMPOSE="podman compose" bash tests/live/provision.sh
#   (overrides the default: `podman compose` when podman answers
#   through its own compose provider, else `docker compose`;
#   see tests/live/compose-engine.sh)
#   LIVE_CACHE=1 bash tests/live/provision.sh
#   (loads docker-compose.cache.yml, the CI-only BuildKit cache for
#   the frontend image build; local runs leave it unset. Every
#   boolean opt-in here -- LIVE_CACHE, LIVE_WORKER,
#   LIVE_ENABLE_DOD, DOD_CACHE -- is exactly 1 to enable and
#   unset/0 to disable; any other value refuses before any side
#   effect, so an ambient LIVE_WORKER=0 can never start the
#   privileged worker.)
#   COMPOSE_PROJECT_NAME=geectl-live-2 FRONTEND_PORT=3001 \
#     OBS_SOURCE_DIR=tests/live/obs-2 bash tests/live/provision.sh
#   (a second stack on port 3001: its own containers, volumes, and
#   database, sharing nothing with the first stack but the host. The
#   cross-instance live test needs both stacks up. The second stack
#   gets its own OBS checkout: the two backends mount the checkout,
#   and sharing one between two running backends is unproven.)
#   LIVE_WORKER=1 LIVE_ENABLE_DOD=1 bash tests/live/provision.sh
#   (also start the privileged build worker -- one worker, one job,
#   single host arch -- so build-result legs can be proven locally.
#   LIVE_ENABLE_DOD=1 lets the scheduler resolve a download-on-demand
#   repository for the build. Off by default.)
#   PROVISION_LOCK_TIMEOUT_SECONDS=30 bash tests/live/provision.sh
#   (how long to wait when another provision.sh run is already
#   working on the same checkout; default 1800)
#
# Exit code is non-zero if any step fails. The instance is left running
# on failure for inspection; `tests/live/teardown.sh` removes it. A
# retry after a failure refuses to clean the checkout while the
# left-running containers still mount it — tear down first.
# Two runs on the same checkout are serialized by a lock (see
# PROVISION_LOCK_TIMEOUT_SECONDS below): the second waits for the
# first instead of racing its clone and cleanup.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OBS_SOURCE_DIR="${OBS_SOURCE_DIR:-$SCRIPT_DIR/obs}"
# Compose treats a relative bind-mount source without a leading `./`
# as a named volume, so a relative OBS_SOURCE_DIR (the second stack's
# `tests/live/obs-2` in CI) fails provisioning with "refers to
# undefined volume". Resolve it against the current directory here,
# before any compose invocation reads it.
# A Windows absolute path (D:/...) is absolute too: the
# matrix runs the provision scripts under Git Bash on Windows,
# where OBS_SOURCE_DIR is set in that form.
case "$OBS_SOURCE_DIR" in
    /*|[A-Za-z]:[\/]*) ;;
    *) OBS_SOURCE_DIR="$PWD/$OBS_SOURCE_DIR" ;;
esac
# Resolve symlinks in the parent directory (macOS /tmp is a symlink
# to /private/tmp): a symlinked spelling would mint a different
# provision lock and a different in-use comparison for the same
# checkout. The checkout itself may not exist yet, so only the
# parent is resolved here; the checkout is resolved again once it
# exists, before the cleanup. cd -P, not plain cd: a plain cd
# resolves .. logically first, which can land in a different
# directory when a path component is a symlink.
obs_parent="$(cd -P "$(dirname "$OBS_SOURCE_DIR")" 2>/dev/null && pwd -P || true)"
if [ -n "$obs_parent" ]; then
    OBS_SOURCE_DIR="$obs_parent/$(basename "$OBS_SOURCE_DIR")"
fi
# Boolean opt-ins are exactly 1, validated before anything is
# cloned, built, or started: a stray ambient value (0, false, yes)
# must neither enable a privileged/cache leg nor be silently
# read as intent.
for opt_in in LIVE_CACHE LIVE_WORKER LIVE_ENABLE_DOD DOD_CACHE; do
    case "${!opt_in:-}" in
        ''|0|1) ;;
        *)
            echo "$opt_in must be exactly 1 to enable or unset/0 to disable; got '${!opt_in}'" >&2
            exit 1
            ;;
    esac
done
OBS_REPO="https://github.com/openSUSE/open-build-service.git"
# The obs-build (suse-build) release installed into
# src/backend/build. OBS master pins that submodule to a commit
# without the apk backend (no Build/Apk.pm), so bs_dodup rejects
# apk repositories; the dated release tarball carries it. The pin
# is a release, not a git clone, and it does not rot silently:
# the maintenance workflow's pin-bump job (the obs-build entry
# in .github/workflows/maintenance.yml, shared pin-bump action)
# checks weekly for a newer dated tag and
# opens a bump PR rewriting the version + sha256 below as a pair.
# The URL and sha256 are overridable as a pair for offline
# mirrors and for the fixture tests; a mismatched pair fails the
# checksum check.
OBS_BUILD_VERSION="20261221"
OBS_BUILD_TARBALL_URL="${OBS_BUILD_TARBALL_URL:-https://github.com/openSUSE/obs-build/archive/refs/tags/${OBS_BUILD_VERSION}.tar.gz}"
OBS_BUILD_TARBALL_SHA256="${OBS_BUILD_TARBALL_SHA256:-ab9ec380efc94e68a3d9c4931e45ac18caa0cc55440853a1c6c90a94c90c2214}"
# Compose command resolution (see tests/live/compose-engine.sh):
# an explicit COMPOSE wins; otherwise the probe is engine-backed
# (`compose ps` lists the project stack through the engine API), preferring
# podman when it answers, else docker. `compose version` only
# prints the provider version and a provider binary on PATH proves
# nothing about the engine, so neither selects an engine. CI pins
# `docker compose` in live.yml, so it never depends on the runner
# image's toolset.
# shellcheck source=compose-engine.sh
. "$SCRIPT_DIR/compose-engine.sh"
COMPOSE_FILE="$SCRIPT_DIR/docker-compose.yml"
if [ -z "${COMPOSE:-}" ]; then
    COMPOSE="$(resolve_compose_command "$COMPOSE_FILE")"
fi
# CI-only frontend build cache (see docker-compose.cache.yml): when
# LIVE_CACHE=1, the cache override file is added to every
# compose invocation. It only affects the frontend build
# (cache_from/cache_to); all other commands behave identically.
# Local runs leave LIVE_CACHE unset and never load the file,
# so podman and plain docker runs are unchanged.
COMPOSE_FILES=(-f "$COMPOSE_FILE")
# Podman-only user mapping (see docker-compose.podman.yml): under
# rootless podman the frontend runs with `userns_mode: keep-id`,
# so it writes the bind-mounted OBS checkout as the checkout's
# owner. Only when the compose command runs on podman: docker
# rejects `keep-id`, and CI pins `docker compose`, so the docker
# path never loads this file. The check matches the executable
# basename, so `/usr/bin/podman compose` and the standalone
# `podman-compose` count as podman too.
if compose_is_podman "$COMPOSE"; then
    COMPOSE_FILES+=(-f "$SCRIPT_DIR/docker-compose.podman.yml")
fi
if [ "${LIVE_CACHE:-}" = "1" ]; then
    COMPOSE_FILES+=(-f "$SCRIPT_DIR/docker-compose.cache.yml")
    echo "Frontend build cache enabled (LIVE_CACHE=1)."
fi
# Opt-in build worker (see docker-compose.worker.yml): loaded only
# when LIVE_WORKER=1, so default runs never start a privileged
# container. The worker entry scripts live beside this script; the
# override mounts that directory read-only.
if [ "${LIVE_WORKER:-}" = "1" ]; then
    export WORKER_HARNESS_DIR="$SCRIPT_DIR"
    COMPOSE_FILES+=(-f "$SCRIPT_DIR/docker-compose.worker.yml")
    echo "Build worker enabled (LIVE_WORKER=1)."
fi
# CI-only download-on-demand payload cache (see
# docker-compose.dod-cache.yml): when DOD_CACHE=1, the backend's
# fixture :full directory is served from DOD_CACHE_DIR (default
# ./dod-cache, next to this file) — bind-mounted at the colon-free
# /srv/obs/dod-cache and linked into place once the backend is up —
# so the fetched RPMs and the parsed metadata survive the container.
# Local runs leave DOD_CACHE unset and never load the file, so podman
# and plain docker runs are unchanged.
if [ "${DOD_CACHE:-}" = "1" ]; then
    COMPOSE_FILES+=(-f "$SCRIPT_DIR/docker-compose.dod-cache.yml")
    # The link into the backend and the fixture script agree on the
    # arch through FIXTURE_ARCH: default it to the host arch here so
    # a manual run on any arch links the repository the fixture
    # creates, instead of silently linking the x86_64 default. The
    # cache directory defaults to ./dod-cache next to this file.
    export FIXTURE_ARCH="${FIXTURE_ARCH:-$(uname -m)}"
# FIXTURE_ARCH flows into chown paths and the :full link target in
# the backend container below, so it must be a bare arch name:
# anything else (a slash, a space, a shell metacharacter) would
# escape the intended path.
case "$FIXTURE_ARCH" in
    ''|*[!A-Za-z0-9_]*)
        echo "FIXTURE_ARCH must match ^[A-Za-z0-9_]+$: got '$FIXTURE_ARCH'" >&2
        exit 1
        ;;
esac
    export DOD_CACHE_DIR="${DOD_CACHE_DIR:-$SCRIPT_DIR/dod-cache}"
    echo "Download-on-demand cache enabled (DOD_CACHE=1)."
fi
FRONTEND_PORT="${FRONTEND_PORT:-3000}"
# The port is interpolated into the compose mapping and the base
# URL: digits only, bounded, normalised (03120 is 3120).
case "$FRONTEND_PORT" in
    ''|*[!0-9]*)
        echo "FRONTEND_PORT must be a port number (1-65535); got '$FRONTEND_PORT'" >&2
        exit 1
        ;;
esac
if [ "${#FRONTEND_PORT}" -gt 5 ] || [ "$((10#$FRONTEND_PORT))" -lt 1 ] || [ "$((10#$FRONTEND_PORT))" -gt 65535 ]; then
    echo "FRONTEND_PORT must be a port number (1-65535); got '$FRONTEND_PORT'" >&2
    exit 1
fi
FRONTEND_PORT="$((10#$FRONTEND_PORT))"
BASE_URL="http://127.0.0.1:${FRONTEND_PORT}"
# A timeout reaches bash arithmetic ($((SECONDS + VAR))), where a
# non-numeric value is evaluated, not compared: digits only,
# bounded, normalised before any arithmetic. Prints the number.
validate_timeout_seconds() {
    case "$2" in
        ''|*[!0-9]*)
            echo "$1 must be a number of seconds (1-86400); got '$2'" >&2
            exit 1
            ;;
    esac
    if [ "${#2}" -gt 5 ] || [ "$((10#$2))" -lt 1 ] || [ "$((10#$2))" -gt 86400 ]; then
        echo "$1 must be a number of seconds (1-86400); got '$2'" >&2
        exit 1
    fi
    printf '%s\n' "$((10#$2))"
}
READINESS_TIMEOUT_SECONDS="$(validate_timeout_seconds READINESS_TIMEOUT_SECONDS "${READINESS_TIMEOUT_SECONDS:-600}")"
PROVISION_LOCK_TIMEOUT_SECONDS="$(validate_timeout_seconds PROVISION_LOCK_TIMEOUT_SECONDS "${PROVISION_LOCK_TIMEOUT_SECONDS:-1800}")"

# Fail fast on missing prerequisites: without git the clone fails
# late, and without curl the readiness loop spins until the
# timeout (set -e does not fire inside `until` conditions). The
# obs-build tarball install below also needs awk and a sha256
# tool; check them here, before anything is downloaded.
for cmd in git curl tar awk; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "required command not found: $cmd" >&2
        exit 1
    fi
done
if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
    echo "required command not found: sha256sum (or shasum -a 256)" >&2
    exit 1
fi
# The compose command is a word list (e.g. `docker compose`), so
# check the first word.
compose_bin="${COMPOSE%% *}"
# The compose engine command is the engine command for inspection
# (see compose_inspect_command in compose-engine.sh): the guard
# must list and inspect the same endpoint compose uses, and a
# standalone provider binary (podman-compose) has no inspect
# subcommand, so the native engine is used for it.
# shellcheck disable=SC2086
read -ra compose_engine_cmd <<<"$(compose_inspect_command "$COMPOSE")"
if ! command -v "$compose_bin" >/dev/null 2>&1; then
    echo "required command not found: $compose_bin (COMPOSE=$COMPOSE)" >&2
    exit 1
fi
# The binary existing is not enough: an explicit COMPOSE can name an
# engine whose socket is dead, and the failure would only surface at
# the first `up`, after the clone. Probe the resolved command the
# same way the selection probe does and fail fast.
if ! compose_engine_answers "$COMPOSE" "$COMPOSE_FILE"; then
    echo "compose command '$COMPOSE' does not reach its engine (is the podman/docker socket up?)" >&2
    exit 1
fi
# The provision lock lives in provision-lock.sh, shared with
# teardown.sh so a provision and a teardown on one checkout
# are serialized through the whole lifecycle.
source "$SCRIPT_DIR/provision-lock.sh"

# Whether podman unshare works (cached): it is the only way to look
# inside a mapped-uid directory the invoking user cannot read, and
# to remove files it owns. A podman without a working unshare is
# treated as no podman at all for the cleanup below.
podman_unshare_probed=""
podman_unshare_ok=""

podman_unshare_usable() {
    if [ -n "$podman_unshare_probed" ]; then
        [ "$podman_unshare_ok" = "1" ]
        return
    fi
    podman_unshare_probed=1
    if command -v podman >/dev/null 2>&1 && podman unshare true >/dev/null 2>&1; then
        podman_unshare_ok=1
    else
        podman_unshare_ok=0
    fi
    [ "$podman_unshare_ok" = "1" ]
}

# Resolve a directory through symlinks (pwd -P), falling back to
# the given spelling when it cannot be resolved (missing, or
# unreadable without podman). Callers that must know the true
# location use resolve_dir_or_fail instead. cd -P, not plain cd: a
# plain cd resolves .. logically first, which can land in a
# different directory when a path component is a symlink.
resolve_dir() {
    local dir="$1"
    local resolved
    if resolved="$(cd -P "$dir" 2>/dev/null && pwd -P)" && [ -n "$resolved" ]; then
        printf '%s\n' "$resolved"
    else
        printf '%s\n' "$dir"
    fi
}

# Resolve a state directory through symlinks, failing when it
# cannot be resolved at all: an unresolvable directory has no
# proven location inside the checkout, so nothing under it may be
# removed.
resolve_dir_or_fail() {
    local dir="$1"
    local resolved
    if resolved="$(cd -P "$dir" 2>/dev/null && pwd -P)" && [ -n "$resolved" ]; then
        printf '%s\n' "$resolved"
        return 0
    fi
    if podman_unshare_usable; then
        if resolved="$(podman unshare sh -c 'cd -P "$1" && pwd -P' _ "$dir" 2>/dev/null)" && [ -n "$resolved" ]; then
            printf '%s\n' "$resolved"
            return 0
        fi
    fi
    return 1
}

# True when a bind-mount source is the checkout, a directory inside
# it, or a parent of it (a mount of a parent exposes the checkout).
# A bind of / mounts everything, including the checkout: the
# "$src"/* pattern below becomes //*, which matches nothing, so the
# root source is handled explicitly.
path_mounts_checkout() {
    local src="$1"
    local checkout="$2"
    if [ "$src" = "/" ]; then
        return 0
    fi
    case "$src" in
        "$checkout"|"$checkout"/*) return 0 ;;
    esac
    case "$checkout" in
        "$src"|"$src"/*) return 0 ;;
    esac
    return 1
}

# Refuse to touch the checkout while any running container mounts
# it — this project's containers, another project's, or one started
# by hand. A failed provision leaves its containers running (see the
# header), so a retry that cleaned here would pull the pid file out
# from under a live frontend. The check queries the compose engine
# first and then the other engine if it is installed, each on the
# endpoint that engine would actually use (see below): a listing
# failure leaves the mount state unknown, and an unknown mount state
# refuses the cleanup — except a docker daemon that is down, which
# provably has no running containers. A container that stops between
# the listing and its inspect is skipped only once its disappearance
# is confirmed by a fresh listing: a failed inspect on a container
# that is still running refuses instead.
# The listing must query the actual endpoint: the chosen engine is
# listed with the ambient environment (the same endpoint compose
# uses), while a secondary engine is listed on the local endpoint —
# only a local daemon can mount the local checkout. A secondary
# docker listing follows the ambient context when it is local and
# the default context otherwise (a remote context's containers
# cannot mount this checkout), and a secondary podman listing drops
# CONTAINER_HOST for the same reason.
docker_context_is_local() {
    # $1: context name, or empty for the current context. A context
    # whose endpoint cannot be read (old docker, no contexts) is
    # treated as local: the listing then runs as before.
    local host
    if [ -z "${1:-}" ] && [ -n "${DOCKER_HOST:-}" ]; then
        # DOCKER_HOST overrides the current context: a remote
        # endpoint means ambient docker is not local, whatever the
        # context says, while a local socket means it is.
        case "$DOCKER_HOST" in
            unix://*|npipe://*|tcp://localhost|tcp://localhost:*|tcp://127.0.0.1|tcp://127.0.0.1:*) return 0 ;;
            *) return 1 ;;
        esac
    fi
    if [ -n "${1:-}" ]; then
        host="$(docker --context "$1" context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null || true)"
    else
        host="$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null || true)"
    fi
    case "$host" in
        unix://*|npipe://*|tcp://localhost|tcp://localhost:*|tcp://127.0.0.1|tcp://127.0.0.1:*|"") return 0 ;;
        *) return 1 ;;
    esac
}

# Resolve a live container's mount source for the in-use check.
# Prints the physical path and returns 0; returns 1 when the source
# exists but cannot be resolved (refuse: it may mount the checkout);
# returns 2 when the source does not exist at all. A deleted bind
# source cannot be the checkout, which exists, nor contain it, so it
# is skipped rather than refused. cd -P cannot resolve a file, so a
# file source (a container bind-mounting a single file) resolves
# through its parent directory with the final component kept. A
# symlink source is canonicalised first, so a link to a file inside
# the checkout is followed instead of missed.
resolve_mount_source() {
    local src="$1" parent base resolved resolved_parent
    if [ ! -e "$src" ] && [ ! -L "$src" ]; then
        # Absence is conclusive only when the ancestors are
        # searchable: a source below an unreadable ancestor reports
        # [ -e ] false although it exists, and treating it as
        # deleted would miss a live mount of the checkout.
        if ! path_ancestors_searchable "$src"; then
            return 1
        fi
        return 2
    fi
    # A symlink resolves to its target: a symlink outside the
    # checkout pointing at a file inside it must be followed, or
    # the mount is missed. A dangling link resolves to its target
    # path (readlink -f succeeds on a dangling final component),
    # so a dangling link to inside the checkout still refuses —
    # the safe direction, since the container mounted a file that
    # existed at mount time — while a dangling link to outside,
    # or under a missing parent, is skipped like a deleted source.
    if [ -L "$src" ]; then
        # An unresolvable symlink is not proof of absence: readlink
        # fails on a loop or an unreadable ancestor, and the mount
        # may still point into the checkout. Refuse instead of
        # skipping it like a deleted source.
        if ! src="$(readlink -f "$src" 2>/dev/null)" || [ -z "$src" ]; then
            return 1
        fi
    fi
    if [ -d "$src" ]; then
        if ! resolved="$(resolve_dir_or_fail "$src")"; then
            return 1
        fi
        printf '%s\n' "$resolved"
        return 0
    fi
    parent="$(dirname "$src")"
    base="$(basename "$src")"
    if ! resolved_parent="$(resolve_dir_or_fail "$parent")"; then
        return 1
    fi
    printf '%s\n' "$resolved_parent/$base"
    return 0
}

check_checkout_not_in_use() {
    local engine candidate
    local engines=()
    local ids inspect_out entry device vol vol_driver vol_type vol_o container_id src resolved_src checkout_resolved mount_rc
    local ps_out still_running
    local -a ps_cmd engine_cmd
    engines=("$compose_bin")
    for candidate in docker podman; do
        if [ "$candidate" != "$compose_bin" ]; then
            engines+=("$candidate")
        fi
    done
    if [ ! -e "$OBS_SOURCE_DIR" ]; then
        # Distinguish a missing destination from an inaccessible
        # one: [ ! -e ] is true for both, and an inaccessible
        # checkout (an unreadable ancestor) may exist and hold a
        # container's mount, so it must not be treated as absent.
        # Only a path whose parent is searchable is proven missing;
        # an unsearchable parent refuses.
        local parent_dir
        parent_dir="$(dirname "$OBS_SOURCE_DIR")"
        if [ -e "$parent_dir" ] && [ -x "$parent_dir" ]; then
            # No checkout yet: there is no state to clean, and no
            # container can mount a directory that does not exist — a
            # bind mount either creates its host path or fails to
            # start, so a running container implies the checkout
            # exists. The clone below creates it, so there is nothing
            # to check here. (A checkout that exists as a file, or an
            # unresolvable directory, still falls through to the strict
            # resolve below and is refused. A dangling symlink also
            # takes this branch, but the clone into its path fails
            # loudly before any state is touched.)
            return 0
        fi
        echo "cannot tell whether OBS_SOURCE_DIR $OBS_SOURCE_DIR exists (its parent $parent_dir is not searchable); refusing to provision a checkout whose state cannot be told" >&2
        exit 1
    fi
    if ! checkout_resolved="$(resolve_dir_or_fail "$OBS_SOURCE_DIR")"; then
        echo "cannot resolve OBS checkout $OBS_SOURCE_DIR; refusing to clean state in a directory with no proven location" >&2
        exit 1
    fi
    for engine in "${engines[@]}"; do
        command -v "$engine" >/dev/null 2>&1 || continue
        # One effective engine endpoint: the command (with any
        # context or environment override) used for the listing is
        # the same command used for container inspection and volume
        # inspection, so a listing can never describe a different
        # endpoint than the inspect that follows it. A secondary
        # engine is listed on the local endpoint only — only a
        # local daemon can mount the local checkout — and the
        # compose engine runs on the ambient endpoint (the same
        # endpoint compose uses).
        # The compose engine keeps its flags (e.g. --context work);
        # a secondary engine starts as its bare name and the branch
        # below overrides it with its local endpoint.
        if [ "$engine" = "$compose_bin" ]; then
            engine_cmd=("${compose_engine_cmd[@]}")
        else
            engine_cmd=("$engine")
        fi
        if [ "$engine" != "$compose_bin" ]; then
            if [ "$engine" = "docker" ]; then
                if docker_context_is_local; then
                    engine_cmd=(docker)
                elif docker_context_is_local default; then
                    engine_cmd=(docker --context default)
                else
                    echo "warning: no local docker daemon found; skipping docker in-use check" >&2
                    continue
                fi
            elif [ -n "${CONTAINER_HOST:-}" ]; then
                engine_cmd=(env -u CONTAINER_HOST podman)
            else
                engine_cmd=(podman)
            fi
        fi
        ps_cmd=("${engine_cmd[@]}")
        if ! ps_out="$("${ps_cmd[@]}" ps -q 2>&1)"; then
            # A failed listing does not establish absence, not even
            # for a local daemon that cannot be reached: containers
            # can outlive the API service (podman containers survive
            # a dead podman socket, docker containers survive with
            # live-restore), so a cannot-connect failure leaves the
            # mount state unknown. Preserve the checkout.
            echo "cannot list running $engine containers; refusing to clean $OBS_SOURCE_DIR without knowing whether it is in use" >&2
            exit 1
        fi
        ids="$ps_out"
        [ -n "$ids" ] || continue
        # Word-splitting $ids is intended: container ids contain no
        # whitespace.
        # shellcheck disable=SC2086
        for container_id in $ids; do
            # shellcheck disable=SC2154
            # (provision_scratch_dir is assigned in the sourced
            # provision-lock.sh)
            inspect_out="$provision_scratch_dir/inspect.out"
            if ! "${engine_cmd[@]}" inspect --format '{{range .Mounts}}{{if eq .Type "bind"}}{{.Source}}{{printf "\x00"}}{{else if eq .Type "volume"}}volume:{{.Name}}{{printf "\x00"}}{{end}}{{end}}' "$container_id" >"$inspect_out" 2>/dev/null; then
                if ! still_running="$("${ps_cmd[@]}" ps -q 2>/dev/null)"; then
                    echo "cannot inspect container $container_id ($engine) and cannot re-list containers; refusing to clean $OBS_SOURCE_DIR without knowing whether it is in use" >&2
                    exit 1
                fi
                if grep -qx "$container_id" <<<"$still_running"; then
                    echo "cannot inspect running container $container_id ($engine); refusing to clean $OBS_SOURCE_DIR without knowing whether it mounts it" >&2
                    exit 1
                fi
                echo "container $container_id ($engine) stopped during the in-use check; skipping it" >&2
                continue
            fi
            # NUL-separated entries: a mount source containing a
            # newline would split into two operands under a
            # line-delimited read, so the checkout would never match
            # and the in-use container would be missed. The output
            # goes to a file in the provision scratch directory
            # (removed with the lock on release) because a bash variable
            # cannot hold NUL bytes.
            # Every record must be NUL-terminated: an unterminated
            # trailing record would be silently dropped by the
            # reader below, and with it the mount it names.
            if ! assert_nul_terminated "$inspect_out"; then
                echo "inspect output for container $container_id ($engine) has an unterminated NUL record; refusing to clean $OBS_SOURCE_DIR without knowing whether it is in use" >&2
                exit 1
            fi
            while IFS= read -r -d '' entry; do
                [ -n "$entry" ] || continue
                case "$entry" in
                    volume:*)
                        # A volume mount can be a bind in disguise:
                        # a volume created with driver_opts
                        # device=<path>, o=bind mounts that host
                        # path. Resolve the device the same way as a
                        # bind source; a volume with no device (a
                        # plain named volume) mounts nothing
                        # host-side. A failed volume inspect refuses
                        # the run: the device is then unknown.
                        # A network volume is not a local bind: its
                        # device names a remote path (server:/export),
                        # never the local checkout. Only a volume
                        # whose driver is local and whose type is
                        # bind (or unset) mounts a host path; any
                        # other type (nfs, cifs, ...) or a non-local
                        # driver is skipped, not resolved.
                        vol="${entry#volume:}"
                        if ! device="$("${engine_cmd[@]}" volume inspect --format '{{.Options.device}}' "$vol" 2>/dev/null)"; then
                            echo "cannot inspect volume $vol of running container $container_id ($engine); refusing to clean $OBS_SOURCE_DIR without knowing whether it mounts it" >&2
                            exit 1
                        fi
                        if ! vol_driver="$("${engine_cmd[@]}" volume inspect --format '{{.Driver}}' "$vol" 2>/dev/null)"; then
                            echo "cannot inspect volume $vol of running container $container_id ($engine); refusing to clean $OBS_SOURCE_DIR without knowing whether it mounts it" >&2
                            exit 1
                        fi
                        if ! vol_type="$("${engine_cmd[@]}" volume inspect --format '{{index .Options "type"}}' "$vol" 2>/dev/null)"; then
                            echo "cannot inspect volume $vol of running container $container_id ($engine); refusing to clean $OBS_SOURCE_DIR without knowing whether it mounts it" >&2
                            exit 1
                        fi
                        if ! vol_o="$("${engine_cmd[@]}" volume inspect --format '{{index .Options "o"}}' "$vol" 2>/dev/null)"; then
                            echo "cannot inspect volume $vol of running container $container_id ($engine); refusing to clean $OBS_SOURCE_DIR without knowing whether it mounts it" >&2
                            exit 1
                        fi
                        case "$vol_driver" in
                            ""|local) ;;
                            *) continue ;;
                        esac
                        # Linux ignores the filesystem type on a
                        # bind mount: a volume with o=bind (or
                        # o=rbind for a recursive bind) bind-mounts
                        # its device whatever type names it (none,
                        # nfs, ...), so the option tokens are
                        # checked before the type — only a volume
                        # with no bind option falls back to the
                        # type (bind, or unset). The options are
                        # comma-separated, so each is matched with
                        # its commas.
                        case ",$vol_o," in
                            *,bind,*|*,rbind,*) ;;
                            *)
                                case "$vol_type" in
                                    ""|bind) ;;
                                    *) continue ;;
                                esac
                                ;;
                        esac
                        case "$device" in
                            /*) src="$device" ;;
                            ""|"<no value>") continue ;;
                            *)
                                echo "volume $vol of running container $container_id ($engine) has a relative device path ($device); refusing to clean $OBS_SOURCE_DIR without knowing whether it mounts it" >&2
                                exit 1
                                ;;
                        esac
                        ;;
                    *) src="$entry" ;;
                esac
                # Resolve strictly: resolve_dir falls back to the raw
                # spelling when a source cannot be resolved, which
                # would miss a live mount below an unreadable
                # ancestor — the mapped-uid scenario this PR is
                # about. An existing but unresolvable mount source
                # of a live container refuses the run; a deleted
                # bind source cannot be the checkout, and a file
                # bind resolves through its parent directory.
                mount_rc=0
                resolved_src="$(resolve_mount_source "$src")" || mount_rc=$?
                if [ "$mount_rc" -eq 2 ]; then
                    continue
                fi
                if [ "$mount_rc" -ne 0 ]; then
                    echo "cannot resolve mount source $src of running container $container_id ($engine); refusing to clean $OBS_SOURCE_DIR without knowing whether it mounts it" >&2
                    exit 1
                fi
                if path_mounts_checkout "$resolved_src" "$checkout_resolved" || path_mounts_checkout "$src" "$OBS_SOURCE_DIR"; then
                    echo "checkout $OBS_SOURCE_DIR is in use by running container $container_id ($engine), which mounts $src; stop it first (tests/live/teardown.sh with the same COMPOSE_PROJECT_NAME and OBS_SOURCE_DIR) and retry" >&2
                    exit 1
                fi
            done <"$inspect_out"
            rm -f -- "$inspect_out"
        done
    done
}

# True when every ancestor of $1, except $1 itself, is searchable,
# so a host stat of $1 is conclusive: a missing $1 is then absent,
# not hidden behind an unreadable directory. Returns false when an
# ancestor cannot be searched (the target may or may not exist below
# it). A missing ancestor ends the walk as absent: nothing below it
# can exist.
path_ancestors_searchable() {
    local target="$1"
    local rest part prefix
    prefix="/"
    rest="${target#/}"
    while [ -n "$rest" ]; do
        # The last component is the target itself, whose own
        # searchability does not affect the stat.
        if [ "${rest#*/}" = "$rest" ]; then
            break
        fi
        part="${rest%%/*}"
        rest="${rest#*/}"
        [ -n "$part" ] || continue
        prefix="$prefix$part"
        if [ ! -e "$prefix" ] && [ ! -L "$prefix" ]; then
            return 0
        fi
        if [ ! -x "$prefix" ]; then
            return 1
        fi
        prefix="$prefix/"
    done
    return 0
}

# Ask the user namespace whether a path exists. Prints exactly one
# word — present, absent, or unknown — and returns 0 when the probe
# ran; returns 1 when the probe could not run, 2 when it answered
# something unrecognised. Absence is reported only when the parent
# is provably present: a namespace shell that cannot traverse an
# ancestor reports [ -e ] false for a path that exists, so that case
# is unknown, not absent: the parent must be present AND traversable
# — [ -e ] alone is true for a directory the shell cannot search, so
# a path below an untraversable parent would be misreported absent.
# Both existence probes in this script (the
# state-directory probe and the leftover-file probe) share this
# helper so the traversal-failure distinction cannot drift between
# them.
probe_path_in_namespace() {
    local path="$1"
    local answer
    if ! answer="$(podman unshare sh -c 'if [ -e "$1" ] || [ -L "$1" ]; then printf present; elif d=$(dirname "$1"); [ -e "$d" ] && [ -x "$d" ]; then printf absent; else printf unknown; fi' _ "$path" 2>/dev/null)"; then
        return 1
    fi
    case "$answer" in
        present|absent|unknown)
            printf '%s\n' "$answer"
            return 0
            ;;
        *)
            printf '%s\n' "$answer"
            return 2
            ;;
    esac
}

# Classify a state directory for discovery: absent, readable, or
# unreadable (exists but the invoking user cannot list it, e.g.
# mapped-uid ownership from a rootless podman run). A dangling
# symlink, or a directory whose existence cannot be determined at
# all, fails the run: neither may be silently treated as absent.
# Sets DIR_STATUS.
sphinx_dir_status() {
    local dir="$1"
    if [ -L "$dir" ] && [ ! -e "$dir" ]; then
        echo "state directory $dir is a dangling symlink; refusing to clean a directory that cannot be resolved" >&2
        exit 1
    fi
    if [ -e "$dir" ] || [ -L "$dir" ]; then
        if [ -r "$dir" ] && [ -x "$dir" ]; then
            DIR_STATUS=readable
        else
            DIR_STATUS=unreadable
        fi
        return 0
    fi
    # Host stat says absent — conclusive only when every ancestor
    # is searchable; otherwise the directory may exist below an
    # unreadable ancestor.
    if path_ancestors_searchable "$dir"; then
        DIR_STATUS=absent
        return 0
    fi
    if podman_unshare_usable; then
        # The test's exit code alone cannot tell absence from an
        # unshare failure: both exit non-zero. Ask for a marker so
        # a failed probe fails the run instead of silently
        # treating the directory as absent. A successful namespace
        # shell can still lack traversal permission (an ancestor
        # owned by an unmapped uid): then [ -e ] is false even
        # though the directory exists, so absence is reported only
        # when the parent is provably present and traversable —
        # otherwise the answer is unknown and the run fails.
        local answer probe_rc=0
        answer="$(probe_path_in_namespace "$dir")" || probe_rc=$?
        if [ "$probe_rc" -eq 1 ]; then
            echo "cannot tell whether state directory $dir exists (podman unshare failed); remove the state by hand or make the checkout readable" >&2
            exit 1
        fi
        if [ "$probe_rc" -eq 2 ]; then
            echo "cannot tell whether state directory $dir exists (podman unshare gave an unexpected answer: $answer); remove the state by hand or make the checkout readable" >&2
            exit 1
        fi
        case "$answer" in
            present) DIR_STATUS=unreadable ;;
            absent) DIR_STATUS=absent ;;
            unknown)
                echo "cannot tell whether state directory $dir exists (an ancestor is not traversable inside the user namespace); remove the state by hand or make the checkout readable" >&2
                exit 1
                ;;
            *)
                echo "cannot tell whether state directory $dir exists (podman unshare gave an unexpected answer: $answer); remove the state by hand or make the checkout readable" >&2
                exit 1
                ;;
        esac
        return 0
    fi
    echo "cannot tell whether state directory $dir exists (an ancestor is not searchable) and podman unshare is unavailable; remove the state by hand or make the checkout readable" >&2
    exit 1
}

# Fail the run unless a state directory resolves to exactly the
# expected location inside the checkout. Containment alone is not
# enough: a development directory symlinked to its production
# sibling (both inside the checkout) would pass a containment check
# and let the cleanup delete production state. The expected location
# is the resolved checkout plus the relative path the caller passes.
# Sets VERIFIED_DIR to the resolved directory on success, so the
# removal can anchor to it instead of re-resolving the pathname.
verify_within_checkout() {
    local dir="$1"
    local expected_rel="$2"
    local resolved expected
    expected="$resolved_checkout/$expected_rel"
    if ! resolved="$(resolve_dir_or_fail "$dir")"; then
        echo "cannot resolve state directory $dir; refusing to clean a directory with no proven location inside the checkout" >&2
        exit 1
    fi
    if [ "$resolved" != "$expected" ]; then
        echo "state directory $dir resolves to $resolved, expected $expected inside the checkout $resolved_checkout; refusing to clean a redirected state directory" >&2
        exit 1
    fi
    VERIFIED_DIR="$resolved"
}

# The Sphinx RT indexes this stack owns. Read from the generated
# development config (src/api/config/development.sphinx.conf) when
# it exists, so an index OBS adds is picked up; otherwise the known
# set for the OBS version the harness runs, verified against a
# generated config. Only files of these indexes are index state:
# the cleanup must not remove unrelated files that merely share a
# suffix or a chunk shape.
sphinx_index_names=()

load_sphinx_index_names() {
    local config="$OBS_SOURCE_DIR/src/api/config/development.sphinx.conf"
    local name
    sphinx_index_names=()
    if [ -r "$config" ]; then
        while IFS= read -r name; do
            # Index names are identifiers: a config line naming
            # an index with glob characters would act as a
            # pattern in the case match below, not a literal name.
            case "$name" in
                ''|*[!A-Za-z0-9_]*) continue ;;
            esac
            sphinx_index_names+=("$name")
        done < <(grep '^index ' "$config" 2>/dev/null | awk '{print $2}' || true)
    fi
    if [ "${#sphinx_index_names[@]}" -eq 0 ]; then
        sphinx_index_names=(bs_request_core package_core project_core bs_request package project)
    fi
}

is_known_sphinx_index() {
    local candidate="$1" name
    for name in "${sphinx_index_names[@]}"; do
        if [ "$candidate" = "$name" ]; then
            return 0
        fi
    done
    return 1
}

# True when the filename is a Sphinx RT chunk file:
# <index>.<chunk-id>.<ext>, where the chunk id is entirely digits.
# A glob like *.[0-9]*.spa also matches notes.2draft.spa and
# notes.1.saved.spa, whose penultimate component merely starts with
# a digit — those are not chunks and must survive the cleanup.
# The index is matched exactly, after the recognized suffixes are
# removed: a punctuation suffix does not extend ownership, so
# package-backup.2.spa is not a chunk of index package (and
# package_core-backup.2.spa is not one of package_core) — a backup
# file must survive like any other unrelated file.
is_chunk_file() {
    local base="${1##*/}" without_ext chunk_id index_name
    # The documented shape is exactly <index>.<chunk-id>.<ext>:
    # a name with more components (bs_request_core.5.6.spa) is not
    # a chunk, even when its last-but-one component is all digits
    # and its first names an owned index.
    case "$base" in
        *.*.*.*) return 1 ;;
    esac
    without_ext="${base%.*}"
    chunk_id="${without_ext##*.}"
    case "$chunk_id" in
        *[!0-9]*|"") return 1 ;;
    esac
    # The name before the chunk id must be an index this stack
    # owns: notes.2.spa is shaped like a chunk but "notes" is not
    # an index, so it must survive like notes.2draft.spa does.
    index_name="${base%%.*}"
    is_known_sphinx_index "$index_name"
}

# True when the filename is a binlog file: binlog.<number>, where the
# number is entirely digits, or one of the known non-numeric binlog
# names (binlog.meta, binlog.lock — Sphinx keeps its binlog metadata
# and lock alongside the numbered segments). binlog.[0-9]* still
# matches binlog.1.saved, whose numbered component merely starts
# with a digit — that is not a binlog file.
is_binlog_file() {
    local base="${1##*/}" num
    case "$base" in
        binlog.meta|binlog.lock) return 0 ;;
        binlog.*) num="${base#binlog.}" ;;
        *) return 1 ;;
    esac
    case "$num" in
        *[!0-9]*|"") return 1 ;;
    esac
    return 0
}

# True when the filename is a Sphinx index state file:
# <index>.<ext> where <index> is one of this stack's indexes and
# <ext> is one of lock, kill, ram, meta. A dotted name such as
# notes.2draft.meta is not an index file, and neither is a dot-free
# name that is not an index: notes.meta and backup.ram would
# otherwise be swept up by the generic *.meta/*.ram globs although
# they are not index state. The index is matched exactly: a
# punctuation suffix does not extend ownership, so
# package-backup.meta is not state of index package and must
# survive. A longer identifier (bs_request_core2) is likewise a
# different name and is not owned — and so is a stem that merely
# starts with an index name: package<tab>backup is a different
# file from index package, not its state, whatever follows the
# index name. Only the exact index name is owned; anything else,
# including a control character in the stem, survives.
is_index_state_file() {
    local base="${1##*/}" name
    case "$base" in
        *.lock|*.kill|*.ram|*.meta) ;;
        *) return 1 ;;
    esac
    name="${base%.*}"
    case "$name" in
        *.*|"") return 1 ;;
    esac
    if is_known_sphinx_index "$name"; then
        return 0
    fi
    return 1
}

# True when a discovered candidate may be removed. Chunk- and
# binlog-shaped names are accepted only when their numeric component
# is entirely digits (or the name is a known binlog file,
# binlog.meta or binlog.lock); index state files (*.lock, *.kill,
# *.ram, *.meta) are accepted only when the name is a single-word
# index name. Every other name passes through unchanged.
# Both discovery paths (host glob and namespace find) share this
# gate so a digit-prefixed non-chunk cannot slip through either.
accept_discovered_file() {
    local base="${1##*/}"
    case "$base" in
        *.spa|*.spd|*.spe|*.sph|*.spi|*.spk|*.spm|*.spp|*.sps)
            is_chunk_file "$1" ;;
        binlog.*)
            is_binlog_file "$1" ;;
        *.lock|*.kill|*.ram|*.meta)
            is_index_state_file "$1" ;;
        *)
            return 0 ;;
    esac
}

# List the daemon-state files in one state directory into the
# global stale_sphinx array. Readable directories are globbed on
# the host; unreadable ones are listed through podman unshare,
# where the invoking user is root and can read them. A directory
# that cannot be listed either way fails the run instead of
# silently contributing nothing.
discover_state_in_dir() {
    local dir="$1"
    local expected_rel="$2"
    shift 2
    local pattern match resolved
    sphinx_dir_status "$dir"
    if [ "$DIR_STATUS" = "absent" ]; then
        return 0
    fi
    verify_within_checkout "$dir" "$expected_rel"
    if [ "$DIR_STATUS" = "readable" ]; then
        shopt -s nullglob
        for pattern in "$@"; do
            # The pattern is a fixed filename glob from this script,
            # not user input; the unquoted expansion is the glob.
            # A pattern with no wildcard (the single pid file) is a
            # literal path: nullglob leaves it as-is whether the
            # file exists or not, so only add it when it is there.
            # shellcheck disable=SC2086
            for match in "$dir"/$pattern; do
                if { [ -e "$match" ] || [ -L "$match" ]; } && accept_discovered_file "$match"; then
                    stale_sphinx+=("$match")
                fi
            done
        done
        shopt -u nullglob
        return 0
    fi
    # Unreadable from the host: list through the user namespace.
    if ! podman_unshare_usable; then
        echo "cannot list state directory $dir (permission denied) and podman unshare is unavailable; remove the state by hand or make the checkout readable" >&2
        exit 1
    fi
    if ! resolved="$(resolve_dir_or_fail "$dir")"; then
        echo "cannot resolve state directory $dir; refusing to clean a directory with no proven location inside the checkout" >&2
        exit 1
    fi
    local find_args=("$resolved" -maxdepth 1 "(")
    local first=1
    for pattern in "$@"; do
        if [ "$first" = "1" ]; then
            first=0
        else
            find_args+=(-o)
        fi
        find_args+=(-name "$pattern")
    done
    # NUL-delimited output: a filename with a newline would be split
    # into two deletion operands by a line-delimited read. The output
    # goes to a file in the provision scratch directory (removed with
    # the lock on release) because a bash variable cannot hold NUL bytes,
    # and the loop reads it in the current shell so its appends to
    # stale_sphinx survive (a pipeline would run the loop in a
    # subshell).
    find_args+=(")" -print0)
    local find_out="$provision_scratch_dir/discover.out"
    if ! podman unshare find "${find_args[@]}" >"$find_out" 2>/dev/null; then
        echo "cannot list state directory $dir through podman unshare" >&2
        exit 1
    fi
    while IFS= read -r -d '' match; do
        [ -n "$match" ] || continue
        if accept_discovered_file "$match"; then
            stale_sphinx+=("$match")
        fi
    done <"$find_out"
    rm -f -- "$find_out"
}

# True when a path exists — as a file, a directory, or a dangling
# symlink. The host test is conclusive only when the parent
# directory is searchable; otherwise the user namespace is asked,
# and a run that cannot tell fails instead of reporting absent.
entry_exists() {
    local path="$1"
    local parent answer
    if [ -e "$path" ] || [ -L "$path" ]; then
        return 0
    fi
    parent="$(dirname "$path")"
    if [ -x "$parent" ]; then
        return 1
    fi
    if ! podman_unshare_usable; then
        echo "cannot tell whether $path still exists (its parent is not searchable) and podman unshare is unavailable; remove the state by hand or make the checkout readable" >&2
        exit 1
    fi
    local probe_rc=0
    answer="$(probe_path_in_namespace "$path")" || probe_rc=$?
    if [ "$probe_rc" -eq 1 ]; then
        echo "cannot tell whether $path still exists (podman unshare failed)" >&2
        exit 1
    fi
    if [ "$probe_rc" -eq 2 ]; then
        echo "cannot tell whether $path still exists (podman unshare gave an unexpected answer: $answer)" >&2
        exit 1
    fi
    case "$answer" in
        present) return 0 ;;
        absent) return 1 ;;
        unknown)
            echo "cannot tell whether $path still exists (an ancestor is not traversable inside the user namespace)" >&2
            exit 1
            ;;
        *)
            echo "cannot tell whether $path still exists (podman unshare gave an unexpected answer: $answer)" >&2
            exit 1
            ;;
    esac
}

# Re-check every discovered state file for existence, into the
# global remaining array. Uses entry_exists, so a dangling symlink
# counts as remaining and an unverifiable entry fails the run.
collect_remaining() {
    remaining=()
    local stale_file
    for stale_file in "${stale_sphinx[@]}"; do
        if entry_exists "$stale_file"; then
            remaining+=("$stale_file")
        fi
    done
}

# Remove stale state files anchored to their verified state
# directory. The discovery lists full pathnames, but a parent
# replaced between discovery and removal would redirect a
# pathname-based rm to another location, so each state directory is
# re-verified immediately before its files are removed and the files
# are removed by basename from inside the resolved directory (the cd
# pins the verified directory by inode). A file whose parent is not
# one of the known state directories refuses the run instead of
# being removed by pathname.
remove_stale_anchored() {
    local state_dir expected_rel verified_dir resolved_state_dir
    local stale_file parent
    local -a basenames
    local found=0
    for state_dir in "$sphinx_log_dir" "$sphinx_index_dir" "$sphinx_binlog_dir"; do
        case "$state_dir" in
            "$sphinx_log_dir") expected_rel="src/api/log" ;;
            "$sphinx_index_dir") expected_rel="src/api/db/sphinx/development" ;;
            "$sphinx_binlog_dir") expected_rel="src/api/tmp/binlog/development" ;;
            *) echo "unknown state directory $state_dir" >&2; exit 1 ;;
        esac
        # The discovery may yield the resolved spelling (the
        # unshare discovery resolves symlinks), while the state dir
        # is spelled unresolved: compare the parent against both,
        # so a symlinked checkout with unreadable state dirs does
        # not refuse after removing the readable ones.
        # resolve_dir_or_fail handles unreadable dirs via unshare;
        # a failure here just means no resolved spelling to match
        # (the verification below still refuses before removal).
        resolved_state_dir="$(resolve_dir_or_fail "$state_dir" 2>/dev/null || true)"
        basenames=()
        for stale_file in "$@"; do
            parent="$(dirname "$stale_file")"
            if [ "$parent" = "$state_dir" ]; then
                basenames+=("$(basename "$stale_file")")
                found=$((found + 1))
            elif [ -n "$resolved_state_dir" ] && [ "$parent" = "$resolved_state_dir" ]; then
                basenames+=("$(basename "$stale_file")")
                found=$((found + 1))
            fi
        done
        [ "${#basenames[@]}" -gt 0 ] || continue
        verify_within_checkout "$state_dir" "$expected_rel"
        verified_dir="$VERIFIED_DIR"
        # Enter the directory and prove it is still the verified
        # one: cd pins the directory by inode, and pwd -P reports
        # the entered directory's physical path — an ancestor
        # replaced between verification and entry lands the cd
        # elsewhere, the check fails, and nothing is removed (the
        # leftover check below then fails the run instead of
        # deleting from the wrong directory).
        (
            cd "$verified_dir" || exit 1
            entered="$(pwd -P)"
            if [ "$entered" != "$verified_dir" ]; then
                echo "state directory $state_dir resolved to $entered after entering it, expected $verified_dir; refusing to remove from a directory that moved" >&2
                exit 1
            fi
            rm -f -- "${basenames[@]}"
        ) || true
    done
    if [ "$found" -ne "$#" ]; then
        echo "stale sphinx file outside the known state directories; refusing to remove by pathname" >&2
        exit 1
    fi
}

# The user-namespace retry of remove_stale_anchored: the same
# per-directory re-verification and basename removal, run as root in
# the namespace. The directory is passed as $1 and the basenames as
# the remaining arguments (shifted off inside the namespace shell,
# which is POSIX sh, so no bash ${@:2}).
remove_stale_anchored_unshare() {
    local state_dir expected_rel verified_dir resolved_state_dir
    local stale_file parent
    local -a basenames
    local found=0
    for state_dir in "$sphinx_log_dir" "$sphinx_index_dir" "$sphinx_binlog_dir"; do
        case "$state_dir" in
            "$sphinx_log_dir") expected_rel="src/api/log" ;;
            "$sphinx_index_dir") expected_rel="src/api/db/sphinx/development" ;;
            "$sphinx_binlog_dir") expected_rel="src/api/tmp/binlog/development" ;;
            *) echo "unknown state directory $state_dir" >&2; exit 1 ;;
        esac
        # The discovery may yield the resolved spelling (the
        # unshare discovery resolves symlinks), while the state dir
        # is spelled unresolved: compare the parent against both,
        # so a symlinked checkout with unreadable state dirs does
        # not refuse after removing the readable ones.
        # resolve_dir_or_fail handles unreadable dirs via unshare;
        # a failure here just means no resolved spelling to match
        # (the verification below still refuses before removal).
        resolved_state_dir="$(resolve_dir_or_fail "$state_dir" 2>/dev/null || true)"
        basenames=()
        for stale_file in "$@"; do
            parent="$(dirname "$stale_file")"
            if [ "$parent" = "$state_dir" ]; then
                basenames+=("$(basename "$stale_file")")
                found=$((found + 1))
            elif [ -n "$resolved_state_dir" ] && [ "$parent" = "$resolved_state_dir" ]; then
                basenames+=("$(basename "$stale_file")")
                found=$((found + 1))
            fi
        done
        [ "${#basenames[@]}" -gt 0 ] || continue
        verify_within_checkout "$state_dir" "$expected_rel"
        verified_dir="$VERIFIED_DIR"
        # Same check inside the namespace shell: cd pins the
        # directory by inode and pwd -P proves the entered
        # directory is the verified one (see above).
        podman unshare sh -c 'd="$1"; shift; cd "$d" || exit 1; entered=$(pwd -P); if [ "$entered" != "$d" ]; then echo "state directory $d resolved to $entered after entering it; refusing to remove from a directory that moved" >&2; exit 1; fi; rm -f -- "$@"' _ "$verified_dir" "${basenames[@]}" || true
    done
    if [ "$found" -ne "$#" ]; then
        echo "stale sphinx file outside the known state directories; refusing to remove by pathname" >&2
        exit 1
    fi
}

acquire_provision_lock
# Record the engine this provision resolved, so teardown.sh and
# provision-fixture.sh reuse it instead of re-selecting one: a
# stack provisioned under Docker must not be torn down by a Podman
# `down -v` that succeeds on an empty project, and the fixture
# must exec into the backend that serves the API it curls. Recorded
# under the lifecycle lock, after the fail-fast validation above: a
# competing provision must not overwrite the record before
# acquiring the lock (even if it later refuses), and a failed
# re-provision must not overwrite a good record with a dead
# engine's command. Best-effort: a failed write warns and
# provisioning continues.
record_compose_engine "$SCRIPT_DIR" "$COMPOSE"
check_checkout_not_in_use

# The OBS source checkout. A depth-1 clone is enough: the backend runs
# from the checkout and the frontend builds from it; history is never
# needed. The destination is never removed: no status check can prove
# a directory holds no operator work (a shallow, clean checkout can
# still hold unpushed commits, ignored files, or untracked files a
# status listing hides), so only the operator removes it. A missing
# checkout is cloned into disposable private staging next to the
# destination and published with one atomic rename, so an interrupted
# clone leaves staging behind — never a partial checkout at the
# destination — and a later run removes the leftover staging and
# retries. A directory at the destination without src/api is left
# alone and fails loudly instead of being deleted.
# True when a git remote URL names the OBS repo, in any of the
# spellings a clone can carry: HTTPS with or without the .git suffix,
# and the SSH form. The origin check compares spellings otherwise,
# so an SSH clone of the same repo would be refused as foreign.
is_obs_origin() {
    local url="${1%.git}"
    case "$url" in
        https://github.com/openSUSE/open-build-service|git@github.com:openSUSE/open-build-service) return 0 ;;
    esac
    return 1
}

if [ ! -d "$OBS_SOURCE_DIR/src/api" ]; then
    # The destination is not a usable checkout. It is never removed
    # (see above): only the operator removes a directory here. The
    # clone below goes to disposable private staging instead.
    if [ -e "$OBS_SOURCE_DIR" ] || [ -L "$OBS_SOURCE_DIR" ]; then
        echo "OBS_SOURCE_DIR $OBS_SOURCE_DIR exists but has no src/api (an interrupted clone?); remove it by hand or point OBS_SOURCE_DIR elsewhere" >&2
        exit 1
    fi
    # Private staging is a sibling of the destination (same
    # filesystem, so the publication below is one atomic rename).
    # mktemp makes it private (0700) and unguessable; the checksum
    # in the name ties leftovers to this checkout. Leftovers from
    # interrupted runs are removed first: the lock is held, so no
    # other run on this checkout can be cloning into one. Only
    # staging directories this script created are removed: a
    # leftover is owned when it carries the marker file the run
    # writes right after mktemp (a sibling file named after the
    # staging directory, holding that name). A sibling matching
    # the checksum prefix without a marker is unknown — an
    # operator directory, or a leftover from before markers —
    # and is preserved. The marker is a sibling file, not a file
    # inside staging: git clone refuses a non-empty destination.
    # Orphan markers (a marker whose staging directory is gone)
    # are removed with the leftovers — but only when the marker is
    # verified as this run's own (see the loop below): an unrelated
    # marker is never this run's to delete.
    staging_parent="$(dirname "$OBS_SOURCE_DIR")"
    staging_prefix=".geectl-live-staging-$(printf '%s' "$(physical_checkout_path)" | cksum | awk '{print $1}')-"
    for leftover in "$staging_parent/$staging_prefix"*; do
        if [ -d "$leftover" ] && [ ! -L "$leftover" ]; then
            leftover_marker="$staging_parent/.geectl-live-staging-marker-${leftover##*/}"
            if [ -f "$leftover_marker" ] && [ ! -L "$leftover_marker" ] && [ "$(cat "$leftover_marker" 2>/dev/null)" = "${leftover##*/}" ]; then
                rm -rf -- "$leftover" "$leftover_marker"
            fi
        fi
    done
    for orphan_marker in "$staging_parent"/.geectl-live-staging-marker-*; do
        # Only a marker this run owns is removed: its name must
        # start with this checkout's staging prefix, it must be a
        # regular file (not a symlink), and its contents must name
        # the staging directory it refers to — the same proof the
        # leftover loop above requires. Any other marker (an
        # operator's note, another tool's file, a symlink, a
        # marker whose contents do not match its name) is
        # unverified and is preserved, whatever it points at.
        [ -f "$orphan_marker" ] && [ ! -L "$orphan_marker" ] || continue
        orphan_name="${orphan_marker##*/}"
        orphan_name="${orphan_name#.geectl-live-staging-marker-}"
        case "$orphan_name" in
            "$staging_prefix"*) ;;
            *) continue ;;
        esac
        [ "$(cat "$orphan_marker" 2>/dev/null)" = "$orphan_name" ] || continue
        if [ ! -e "$staging_parent/$orphan_name" ] && [ ! -L "$staging_parent/$orphan_name" ]; then
            rm -f -- "$orphan_marker"
        fi
    done
    if ! staging="$(mktemp -d "$staging_parent/${staging_prefix}XXXXXX")"; then
        echo "cannot create private staging directory under $staging_parent; refusing to clone without somewhere to stage it" >&2
        exit 1
    fi
    staging_marker="$staging_parent/.geectl-live-staging-marker-${staging##*/}"
    if ! printf '%s\n' "${staging##*/}" > "$staging_marker"; then
        rm -rf -- "$staging"
        echo "cannot record the staging directory under $staging_parent; refusing to clone without a marked staging directory" >&2
        exit 1
    fi
    echo "Cloning OBS source (depth 1) into $OBS_SOURCE_DIR ..."
    # Windows cannot check out the whole OBS tree: it holds files
    # with `:` (and `?`) in their names under dist/t, src/api/test
    # and src/backend/t, which NTFS forbids, so a full checkout
    # fails. Check out only what provisioning needs: the API and
    # backend sources, the backend start script, the API schemas
    # the `public/schema` symlink points at, and the root
    # `.ruby-version` the API's own symlink points at. The test
    # fixtures and test data stay out; the backend and frontend
    # never read them.
    clone_ok=1
    case "$(uname -s)" in
        MINGW*|MSYS*|CYGWIN*)
            # Limit the checkout by pathspec instead of sparse
            # checkout: on the Windows runner's git the sparse
            # patterns are accepted (`sparse-checkout list` shows
            # them, core.sparseCheckout is true) but the checkout
            # still materialises the whole tree, including the
            # NTFS-illegal names. A pathspec checkout never visits
            # the excluded paths at all. src/api/spec stays out
            # too: its VCR cassette paths exceed the Windows
            # 260-character limit, and the server never reads
            # them. Long paths are enabled as well, so a long path
            # anywhere else does not fail the checkout.
            git -c core.longpaths=true clone --depth 1 --single-branch --no-checkout "$OBS_REPO" "$staging" || clone_ok=0
            if [ "$clone_ok" -eq 1 ]; then
                git -c core.longpaths=true -C "$staging" checkout HEAD -- . \
                    ':!src/api/test' ':!src/backend/t' ':!dist' ':!src/api/spec' || clone_ok=0
            fi
            ;;
        *)
            git clone --depth 1 --single-branch "$OBS_REPO" "$staging" || clone_ok=0
            ;;
    esac
    if [ "$clone_ok" -eq 0 ]; then
        rm -rf -- "$staging" "$staging_marker"
        echo "clone of $OBS_REPO failed; staged checkout removed, $OBS_SOURCE_DIR untouched" >&2
        exit 1
    fi
    # Publish only a complete clone: the checkout must have
    # materialised src/api and HEAD.
    if [ ! -d "$staging/src/api" ] || ! git -C "$staging" rev-parse --verify -q HEAD >/dev/null 2>&1; then
        rm -rf -- "$staging" "$staging_marker"
        echo "staged clone has no src/api or HEAD; staged checkout removed, $OBS_SOURCE_DIR untouched" >&2
        exit 1
    fi
    if [ -e "$OBS_SOURCE_DIR" ] || [ -L "$OBS_SOURCE_DIR" ]; then
        rm -rf -- "$staging" "$staging_marker"
        echo "OBS_SOURCE_DIR $OBS_SOURCE_DIR appeared while cloning; refusing to publish over it (staged checkout removed)" >&2
        exit 1
    fi
    # The staging directory mktemp made is mode 0700, while a
    # direct clone creates the checkout 0755. The backend reads the
    # bind-mounted checkout as obsrun (non-root), so a 0700 checkout
    # root is unreadable to it and the backend never comes up
    # ("backend did not come up within 600s", Permission denied on
    # every backend file). Set the mode on the owned staging
    # directory before publication, so the published checkout has
    # the mode a direct clone would have — and a directory racing
    # into the destination is never chmodded (see below).
    chmod 0755 "$staging"
    # Publication is a rename onto a missing path. mv does not
    # rename onto an existing directory: it moves the staged
    # checkout inside it instead, so a directory appearing in
    # the window after the check above leaves the clone nested
    # inside the destination. Detect that, remove the nested
    # copy, and refuse — the destination is not ours to publish
    # over, and its mode is left exactly as it was.
    if ! mv "$staging" "$OBS_SOURCE_DIR"; then
        rm -rf -- "$staging" "$staging_marker"
        echo "cannot publish staged clone to $OBS_SOURCE_DIR; staged checkout removed" >&2
        exit 1
    fi
    nested_staging="$OBS_SOURCE_DIR/${staging##*/}"
    if [ -d "$nested_staging" ]; then
        rm -rf -- "${nested_staging:?}" "$staging_marker"
        echo "OBS_SOURCE_DIR $OBS_SOURCE_DIR appeared while publishing; refusing to publish over it (staged checkout removed)" >&2
        exit 1
    fi
    if [ ! -d "$OBS_SOURCE_DIR/src/api" ]; then
        rm -f -- "$staging_marker"
        echo "published clone has no src/api at $OBS_SOURCE_DIR; remove it by hand or point OBS_SOURCE_DIR elsewhere" >&2
        exit 1
    fi
    # Publication succeeded: the marker served its purpose (a later
    # run must not treat the published checkout as staging) and is
    # removed. Only remove the marker this run wrote: the content
    # must still name the staging directory.
    if [ -f "$staging_marker" ] && [ "$(cat "$staging_marker" 2>/dev/null)" = "${staging##*/}" ]; then
        rm -f -- "$staging_marker"
    fi
else
    # A reused checkout is trusted on src/api alone once it proves
    # it is the OBS repo and a complete checkout (see below). A
    # foreign tree with src/api would otherwise get its sphinx state
    # deleted, BSConfig.pm appended, and the obs-build tarball
    # installed into src/backend/build. A
    # non-git directory (an extracted tarball) is still accepted. A
    # .git entry that is not a readable checkout is refused, not
    # treated as a tarball.
    if [ -e "$OBS_SOURCE_DIR/.git" ] || [ -L "$OBS_SOURCE_DIR/.git" ]; then
        if ! git -C "$OBS_SOURCE_DIR" rev-parse --git-dir >/dev/null 2>&1; then
            echo "OBS_SOURCE_DIR $OBS_SOURCE_DIR has a .git entry but it is not a readable git checkout; remove it or point OBS_SOURCE_DIR elsewhere" >&2
            exit 1
        fi
        origin="$(git -C "$OBS_SOURCE_DIR" remote get-url origin 2>/dev/null || true)"
        if ! is_obs_origin "$origin"; then
            echo "OBS_SOURCE_DIR $OBS_SOURCE_DIR is a git checkout of ${origin:-<no origin remote>}, not the OBS repo ($OBS_REPO); remove it or point OBS_SOURCE_DIR elsewhere" >&2
            exit 1
        fi
        # A checkout with src/api is reusable only when it is
        # complete: an interrupted clone can already contain
        # src/api while files are still missing, and using it
        # would fail later in confusing ways. HEAD must resolve
        # and no tracked file may be missing from the worktree.
        # Staged deletions are allowed only for the paths the
        # Windows pathspec clone deliberately leaves out of the
        # index (and the worktree), so they read as staged
        # deletions while the checkout is complete.
        # --untracked-files=no: only tracked deletions matter,
        # and listing untracked files would scan unreadable
        # state directories.
        if ! git -C "$OBS_SOURCE_DIR" rev-parse --verify -q HEAD >/dev/null 2>&1; then
            echo "OBS_SOURCE_DIR $OBS_SOURCE_DIR has src/api but no HEAD; it is an incomplete checkout (an interrupted clone?); remove it by hand or point OBS_SOURCE_DIR elsewhere" >&2
            exit 1
        fi
        if ! status="$(git -C "$OBS_SOURCE_DIR" status --porcelain --untracked-files=no 2>/dev/null)"; then
            echo "cannot tell whether OBS_SOURCE_DIR $OBS_SOURCE_DIR is missing files; remove it by hand or point OBS_SOURCE_DIR elsewhere" >&2
            exit 1
        fi
        if grep -q '^ D ' <<<"$status"; then
            echo "OBS_SOURCE_DIR $OBS_SOURCE_DIR is missing tracked files from its worktree (an interrupted clone?); remove it by hand or point OBS_SOURCE_DIR elsewhere" >&2
            exit 1
        fi
        # Staged deletions are allowed only for the paths the
        # Windows pathspec clone deliberately leaves out:
        # src/api/test, src/backend/t, dist, src/api/spec. Any
        # other staged deletion is a file the checkout never
        # materialised — an interrupted clone accepted as
        # complete.
        staged_ok=1
        while IFS= read -r line; do
            case "$line" in
                'D'*)
                    deleted_path="${line:3}"
                    case "$deleted_path" in
                        src/api/test|src/api/test/*|src/backend/t|src/backend/t/*|dist|dist/*|src/api/spec|src/api/spec/*) ;;
                        *) staged_ok=0 ;;
                    esac
                    ;;
            esac
        done <<<"$status"
        if [ "$staged_ok" -eq 0 ]; then
            echo "OBS_SOURCE_DIR $OBS_SOURCE_DIR has staged deletions outside the paths the Windows checkout leaves out (src/api/test, src/backend/t, dist, src/api/spec); it is an incomplete checkout (an interrupted clone?); remove it by hand or point OBS_SOURCE_DIR elsewhere" >&2
            exit 1
        fi
    fi
    echo "Using existing OBS source at $OBS_SOURCE_DIR"
fi
# The backend runs its Perl daemons from the checkout, and they
# need the Build modules in src/backend/build (openSUSE/obs-build):
# a plain clone leaves that submodule directory empty and every
# backend daemon dies at startup with "Can't locate Build.pm", and
# the submodule commit OBS pins has no apk backend, so bs_dodup
# rejects apk repositories ("unknown type 'apk'"). Install the
# pinned obs-build release tarball there instead of initialising
# the submodule: download, verify the pinned sha256, extract to a
# staging directory beside the destination (same filesystem, so
# the final rename cannot degrade into a recursive copy), verify
# the apk backend files, then swap it in: the old tree is moved
# aside first and restored if the final rename fails, so no
# failure leaves a partial tree or loses the previous install.
# Every provision re-installs, so a reused checkout (fresh clone,
# old submodule checkout, or a previous tarball install) always
# ends up with exactly the pinned release, and any failure
# refuses the provision rather than starting a fixture whose apk
# baseline cannot build.
obs_build_dir="$OBS_SOURCE_DIR/src/backend/build"
obs_build_parent="$OBS_SOURCE_DIR/src/backend"
if [ -L "$OBS_SOURCE_DIR/src" ] || [ -L "$obs_build_parent" ] || [ -L "$obs_build_dir" ]; then
    echo "$obs_build_dir (or a parent of it) is a symlink; refusing to replace a redirected Build tree" >&2
    exit 1
fi
echo "Installing obs-build $OBS_BUILD_VERSION release tarball into $obs_build_dir ..."
# Cleanup for the installation step only, on any exit — selected
# error, a set -e failure (hash command, mkdir, chmod), or an
# interruption between moving the old tree aside and renaming
# the new one in (the old tree is restored then). The trap
# chains the provision lock's EXIT trap instead of replacing
# it: release_provision_lock still runs, and the exit status is
# preserved. On success the lock trap is restored below.
obs_build_tmp=""
obs_build_tree=""
obs_build_previous=""
obs_build_installed=0
obs_build_backup_reported=0
# Print the first required apk-backend file missing under $1,
# or nothing when the layout is complete. The same check
# verifies the extracted staging tree and, after the install
# rename, the installed tree: mv onto a directory that
# reappeared at the destination succeeds by nesting the new
# tree inside it (build/tree.XXXXXX/Build.pm), so a rename
# exit code alone never proves the layout landed.
obs_build_missing_file() {
    local apk_file
    for apk_file in Build.pm Build/Apk.pm Build/Apkrepo.pm configs/alpine.conf; do
        if [ ! -f "$1/$apk_file" ]; then
            printf '%s\n' "$apk_file"
            return 0
        fi
    done
    return 1
}
# Restore the moved-aside previous tree to the destination.
# Refuses an occupied destination: mv into a recreated
# directory succeeds by nesting the previous tree inside it,
# which reads as restored while the layout is wrong. The
# previous tree's staging name is unique, so a directory
# recreated in the check-to-rename window is still detected
# (the nested copy is moved back into staging) instead of
# being mistaken for a restored tree. Returns non-zero when
# the previous tree was not restored; it then remains at
# $obs_build_previous for the caller to report and retain.
restore_obs_build_previous() {
    if [ -z "$obs_build_previous" ] \
            || { [ ! -e "$obs_build_previous" ] && [ ! -L "$obs_build_previous" ]; }; then
        return 1
    fi
    if [ -e "$obs_build_dir" ] || [ -L "$obs_build_dir" ]; then
        return 1
    fi
    if ! mv "$obs_build_previous" "$obs_build_dir"; then
        return 1
    fi
    if [ -e "$obs_build_dir/${obs_build_previous##*/}" ] \
            || [ -L "$obs_build_dir/${obs_build_previous##*/}" ]; then
        # Nested into a directory recreated during the rename:
        # move the previous tree back into staging. If even
        # that fails, it survives nested and its path is
        # updated so the caller reports where it actually is.
        if ! mv "$obs_build_dir/${obs_build_previous##*/}" "$obs_build_previous"; then
            obs_build_previous="$obs_build_dir/${obs_build_previous##*/}"
        fi
        return 1
    fi
    obs_build_previous=""
    return 0
}
cleanup_obs_build_install() {
    local rc=$?
    trap - EXIT
    # The previous tree lives at $obs_build_tmp/previous.*, a
    # child of the private staging directory: there is no
    # separate reservation directory to empty (an rmdir
    # failure there stranded it under set -e), and the staging
    # directory is retained only when restoration fails. An
    # occupied destination is never restored into.
    if [ -n "$obs_build_previous" ] && [ ! -e "$obs_build_dir" ] && [ ! -L "$obs_build_dir" ] \
            && { [ -e "$obs_build_previous" ] || [ -L "$obs_build_previous" ]; }; then
        if ! restore_obs_build_previous; then
            if [ "$obs_build_backup_reported" -eq 0 ]; then
                echo "cannot restore the previous Build tree; it is left at $obs_build_previous" >&2
                obs_build_backup_reported=1
            fi
            if [ "$rc" -eq 0 ]; then
                rc=1
            fi
        fi
    fi
    if [ -n "$obs_build_tmp" ]; then
        if [ "$obs_build_installed" -eq 1 ] || [ -z "$obs_build_previous" ] \
                || { [ ! -e "$obs_build_previous" ] && [ ! -L "$obs_build_previous" ]; }; then
            rm -rf -- "$obs_build_tmp" || true
        else
            # Restoration failed (or a conflicting destination
            # blocks it): the backup is the only copy and is
            # never recursively deleted. Prune the tarball and
            # extracted tree so the retained staging directory
            # holds only the previous tree. When restoration was
            # skipped because a destination already exists (a
            # conflicting file, or the new tree renamed in just
            # before an interruption), the retained backup is
            # reported here too: no surviving previous tree is
            # left behind silently.
            if [ "$obs_build_backup_reported" -eq 0 ]; then
                echo "the previous Build tree is left at $obs_build_previous" >&2
                if [ "$rc" -eq 0 ]; then
                    rc=1
                fi
            fi
            rm -rf -- "$obs_build_tree" "$obs_build_tmp/obs-build.tar.gz" || true
        fi
    fi
    release_provision_lock
    exit "$rc"
}
trap cleanup_obs_build_install EXIT
# A checkout with src/api may still lack src/backend. Create it
# (and src, if that is missing too); a directory created here
# under a restrictive umask would be 0700 and the backend's
# non-root user could not traverse the bind mount, so a newly
# created directory gets world execute. An existing directory's
# mode is the operator's and is never changed.
obs_build_src_existed=1
[ -d "$OBS_SOURCE_DIR/src" ] || obs_build_src_existed=0
obs_build_backend_existed=1
[ -d "$obs_build_parent" ] || obs_build_backend_existed=0
if ! mkdir -p "$obs_build_parent"; then
    echo "cannot create $obs_build_parent; refusing to provision without the apk backend" >&2
    exit 1
fi
if [ "$obs_build_src_existed" -eq 0 ]; then
    chmod a+x "$OBS_SOURCE_DIR/src"
fi
if [ "$obs_build_backend_existed" -eq 0 ]; then
    chmod a+x "$obs_build_parent"
fi
if [ -L "$OBS_SOURCE_DIR/src" ] || [ -L "$obs_build_parent" ] || [ -L "$obs_build_dir" ]; then
    echo "$obs_build_dir (or a parent of it) is a symlink; refusing to replace a redirected Build tree" >&2
    exit 1
fi
if ! obs_build_tmp="$(mktemp -d "$obs_build_parent/.obs-build-install.XXXXXX")"; then
    echo "cannot stage the obs-build $OBS_BUILD_VERSION tree beside $obs_build_dir; refusing to provision without the apk backend" >&2
    exit 1
fi
# This download runs on every provision: a small bounded retry
# budget (curl --retry covers transient 408/429/5xx and timeouts)
# so one GitHub hiccup does not fail the required live job.
if ! curl -fsSL --retry 3 --retry-delay 5 --connect-timeout 10 --max-time 300 \
        -o "$obs_build_tmp/obs-build.tar.gz" "$OBS_BUILD_TARBALL_URL"; then
    echo "cannot download obs-build $OBS_BUILD_VERSION tarball from $OBS_BUILD_TARBALL_URL; refusing to provision without the apk backend" >&2
    exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
    obs_build_sha256="$(sha256sum "$obs_build_tmp/obs-build.tar.gz" | awk '{print $1}')"
else
    obs_build_sha256="$(shasum -a 256 "$obs_build_tmp/obs-build.tar.gz" | awk '{print $1}')"
fi
if [ "$obs_build_sha256" != "$OBS_BUILD_TARBALL_SHA256" ]; then
    echo "obs-build $OBS_BUILD_VERSION tarball sha256 is $obs_build_sha256, expected $OBS_BUILD_TARBALL_SHA256; refusing to provision with an unverified Build tree" >&2
    exit 1
fi
# The extracted tree gets a unique staging name: if a
# directory reappears at the destination during the install
# rename, mv nests the tree inside it under this name, which
# is then provably provision's own copy to remove (the same
# nested-staging detection the clone publication above uses).
if ! obs_build_tree="$(mktemp -d "$obs_build_tmp/tree.XXXXXX")"; then
    echo "cannot stage the obs-build $OBS_BUILD_VERSION tree beside $obs_build_dir; refusing to provision without the apk backend" >&2
    exit 1
fi
if ! tar -xzf "$obs_build_tmp/obs-build.tar.gz" -C "$obs_build_tree" --strip-components=1; then
    echo "cannot extract obs-build $OBS_BUILD_VERSION tarball; refusing to provision without the apk backend" >&2
    exit 1
fi
if obs_build_missing="$(obs_build_missing_file "$obs_build_tree")"; then
    echo "obs-build $OBS_BUILD_VERSION tarball has no $obs_build_missing; refusing to provision without the apk backend" >&2
    exit 1
fi
# mktemp makes the staging directory 0700 and a restrictive umask
# narrows the extracted modes the same way; the backend reads the
# bind-mounted checkout as obsrun (non-root), so the whole tree
# gets world read (and execute where the tarball carries it).
chmod -R a+rX "$obs_build_tree"
# The download took time: re-verify no symlink redirected the
# destination meanwhile, then move the old tree aside (a rename
# beside the destination, never a delete) and rename the
# verified tree in, restoring the old tree if that fails.
if [ -L "$OBS_SOURCE_DIR/src" ] || [ -L "$obs_build_parent" ] || [ -L "$obs_build_dir" ]; then
    echo "$obs_build_dir (or a parent of it) is a symlink; refusing to replace a redirected Build tree" >&2
    exit 1
fi
if [ -e "$obs_build_dir" ]; then
    # Move the old tree to a uniquely named child of the
    # private (mktemp 0700) staging directory: no reservation
    # directory to empty, so no rmdir failure can strand one
    # beside the destination, and the name cannot be
    # pre-planted inside the private dir. The unique name is
    # what lets a restore detect nesting into a recreated
    # destination directory (see restore_obs_build_previous).
    obs_build_previous="$obs_build_tmp/previous.$$.${RANDOM}"
    if ! mv "$obs_build_dir" "$obs_build_previous"; then
        obs_build_previous=""
        echo "cannot move the existing Build tree at $obs_build_dir aside; refusing to provision without the apk backend" >&2
        exit 1
    fi
fi
# Refuse an occupied destination: a directory recreated at
# $obs_build_dir after the move-aside would make mv nest the
# new tree inside it and still return 0, and the success path
# would then delete the previous tree. The previous tree is
# not restored into the occupied destination either; the
# EXIT trap retains and reports it.
if [ -e "$obs_build_dir" ] || [ -L "$obs_build_dir" ]; then
    echo "cannot install the obs-build $OBS_BUILD_VERSION tree at $obs_build_dir: the destination reappeared after the previous tree moved aside; refusing to provision without the apk backend" >&2
    exit 1
fi
if ! mv "$obs_build_tree" "$obs_build_dir"; then
    echo "cannot install the obs-build $OBS_BUILD_VERSION tree at $obs_build_dir; refusing to provision without the apk backend" >&2
    if [ -n "$obs_build_previous" ] && ! restore_obs_build_previous; then
        echo "cannot restore the previous Build tree; it is left at $obs_build_previous" >&2
        obs_build_backup_reported=1
    fi
    exit 1
fi
# Verify the install before recording it: a directory
# recreated during the rename makes mv nest the tree inside
# it (build/tree.XXXXXX/Build.pm) and return 0. The nested
# copy carries the unique staging name, so it is detected
# unconditionally — a recreated directory already holding
# the four required files (a concurrent extraction of some
# other release) would pass a layout check against the
# unpinned tree — removed as provision's own copy, and the
# conflicting directory left alone. The installed layout is
# verified too. Either failure retains and reports the
# previous tree via the EXIT trap, never deletes it as
# superseded.
if [ -e "$obs_build_dir/${obs_build_tree##*/}" ] \
        || [ -L "$obs_build_dir/${obs_build_tree##*/}" ]; then
    rm -rf -- "${obs_build_dir:?}/${obs_build_tree##*/}" || true
    echo "cannot install the obs-build $OBS_BUILD_VERSION tree at $obs_build_dir: the destination reappeared during the install rename; refusing to provision without the apk backend" >&2
    exit 1
fi
if obs_build_missing="$(obs_build_missing_file "$obs_build_dir")"; then
    echo "cannot install the obs-build $OBS_BUILD_VERSION tree at $obs_build_dir: installed tree has no $obs_build_missing; refusing to provision without the apk backend" >&2
    exit 1
fi
obs_build_installed=1
# The new tree is confirmed installed, so the previous tree is
# superseded: remove the whole staging directory holding it.
if rm -rf -- "$obs_build_tmp"; then
    obs_build_previous=""
    obs_build_tmp=""
else
    echo "warning: cannot remove the obs-build staging directory $obs_build_tmp" >&2
    obs_build_previous=""
    obs_build_tmp=""
fi
trap release_provision_lock EXIT
echo "obs-build $OBS_BUILD_VERSION installed (sha256 $obs_build_sha256)"
# Log the exact OBS commit so a scheduled failure is actionable: the
# instance tracks OBS master, and the HEAD SHA says which master. A
# valid reuse need not be a git checkout (e.g. an extracted tarball),
# so log the HEAD only when there is one instead of printing git's
# fatal message with an empty SHA.
if head_sha="$(git -C "$OBS_SOURCE_DIR" rev-parse HEAD 2>/dev/null)"; then
    echo "OBS source HEAD: $head_sha"
else
    echo "OBS source HEAD: (not a git checkout)"
fi

# A reused OBS checkout carries the search daemon's runtime state
# from the previous stack run: the thinking-sphinx pid file in
# src/api/log, the real-time index files in
# src/api/db/sphinx/development, and the binlog in
# src/api/tmp/binlog/development (see the generated
# src/api/config/development.sphinx.conf). The pid file is the fatal one: the
# frontend starts searchd through thinking-sphinx, which treats a
# pid file naming a live pid as a running daemon and never execs a
# new one — and a pid recycled by the fresh container makes the
# start fall through to Process.wait(nil) and kill the frontend
# before the API comes up. The index files describe the previous
# run's database, which teardown removed with the volumes, so they
# are stale too. That includes flushed disk chunks: a FLUSH RTINDEX
# only saves the RAM chunk (.ram/.meta), while numbered disk chunks
# (<index>.<chunk-id>.spa and siblings) appear when the RAM chunk
# grows past rt_mem_limit, and they survive teardown in the checkout
# like every other file there. Remove only the daemon state
# (pid/lock/kill/ram/meta/binlog/chunks); the running daemon rebuilds
# what it needs, and nothing else in the checkout is touched. Only
# numbered chunk files are removed: the patterns below require the
# numeric chunk id, so a non-chunk file with a chunk extension is
# left alone. The chunk extensions are the set Sphinx 2.2.11 in the
# frontend image writes (spa spd spe sph spi spk spm spp sps). A fresh
# clone has none of these files, so this is a no-op there. The stack
# is down at this point only when teardown ran: a failed provision
# leaves its containers running, so the lock and the in-use check
# above refuse the retry until the stack is torn down. Only the
# configured development pid file is removed (see
# src/api/config/development.sphinx.conf: pid_file =
# .../log/development.sphinx.pid): a *.sphinx.pid glob would also
# match other Rails environments. Every state directory is resolved
# through symlinks and verified to resolve to exactly the expected
# location inside the checkout, so a symlinked parent such as
# src/api/log — or a development directory symlinked to its
# production sibling — cannot redirect the deletion. Directories the
# invoking user cannot list (mapped-uid
# ownership from a rootless podman run) are discovered through
# podman unshare instead of silently contributing nothing, and a
# file that still exists afterwards — including a dangling symlink,
# which -e alone misses — fails the provision here instead of
# killing the frontend later on a recycled pid.
if ! resolved_checkout="$(resolve_dir_or_fail "$OBS_SOURCE_DIR")"; then
    echo "cannot resolve OBS checkout $OBS_SOURCE_DIR; refusing to clean state in a directory with no proven location" >&2
    exit 1
fi
load_sphinx_index_names
sphinx_log_dir="$OBS_SOURCE_DIR/src/api/log"
sphinx_index_dir="$OBS_SOURCE_DIR/src/api/db/sphinx/development"
sphinx_binlog_dir="$OBS_SOURCE_DIR/src/api/tmp/binlog/development"
stale_sphinx=()
remaining=()
DIR_STATUS=""
discover_state_in_dir "$sphinx_log_dir" "src/api/log" "development.sphinx.pid"
discover_state_in_dir "$sphinx_index_dir" "src/api/db/sphinx/development" "*.lock" "*.kill" "*.ram" "*.meta" "binlog.[0-9]*" \
    "*.[0-9]*.spa" "*.[0-9]*.spd" "*.[0-9]*.spe" "*.[0-9]*.sph" "*.[0-9]*.spi" \
    "*.[0-9]*.spk" "*.[0-9]*.spm" "*.[0-9]*.spp" "*.[0-9]*.sps"
discover_state_in_dir "$sphinx_binlog_dir" "src/api/tmp/binlog/development" "binlog.[0-9]*" "binlog.meta" "binlog.lock"
if [ "${#stale_sphinx[@]}" -gt 0 ]; then
    # Recheck immediately before removing: the checkout was prepared
    # (clone, submodules) after the first in-use check, and a stack
    # could have started mounting it in between. The lock is still
    # held here, so this recheck is serialized against other
    # provision runs.
    check_checkout_not_in_use
    echo "Removing stale sphinx daemon state ..."
    # Rootless podman runs the containers as a mapped uid, so files
    # the daemon created can be owned by that uid and unremovable
    # by the invoking user; a plain rm then fails, and with set -e
    # that would abort provisioning. Retry leftovers through the
    # user namespace, where the invoking user is root. If files
    # still remain, fail here with the names and the fix instead of
    # letting the frontend die later on the recycled pid.
    remove_stale_anchored "${stale_sphinx[@]}"
    collect_remaining
    if [ "${#remaining[@]}" -gt 0 ] && podman_unshare_usable; then
        echo "Retrying ${#remaining[@]} files through podman unshare ..."
        remove_stale_anchored_unshare "${remaining[@]}"
        collect_remaining
    fi
    if [ "${#remaining[@]}" -gt 0 ]; then
        echo "cannot remove stale sphinx daemon state (check ownership):" >&2
        printf '  %s\n' "${remaining[@]}" >&2
        if command -v podman >/dev/null 2>&1; then
            echo "remove them by hand, or fix ownership first (e.g. podman unshare chown -R 0:0 on the checkout)" >&2
        else
            echo "remove them by hand" >&2
        fi
        exit 1
    fi
fi

# Download-on-demand is off in the development backend: the backend
# config template sets no `enable_download_on_demand`, so the
# scheduler never writes a doddata entry for a download-on-demand
# repository and the download-on-demand daemon has nothing to fetch.
# Jobs that need a repository resolved opt in with LIVE_ENABLE_DOD=1,
# which writes the flag into the backend config before the backend
# starts. The backend start script copies the template only when
# BSConfig.pm is missing, so creating it here is safe; the write is
# idempotent for a reused checkout.
if [ "${LIVE_ENABLE_DOD:-}" = "1" ]; then
    bsconfig="$OBS_SOURCE_DIR/src/backend/BSConfig.pm"
    if [ ! -f "$bsconfig" ]; then
        cp "$OBS_SOURCE_DIR/src/backend/BSConfig.pm.template" "$bsconfig"
    fi
    if ! grep -q '^our \$enable_download_on_demand = 1;' "$bsconfig"; then
        if grep -q '^our \$enable_download_on_demand' "$bsconfig"; then
            echo "conflicting enable_download_on_demand setting in $bsconfig:" >&2
            grep '^our \$enable_download_on_demand' "$bsconfig" >&2
            exit 1
        fi
        printf '%s\n' 'our $enable_download_on_demand = 1;' >> "$bsconfig"
    fi
    echo "Download-on-demand enabled in the backend config."
fi

export OBS_SOURCE_DIR
CONTAINER_USERID="$(id -u)"
export CONTAINER_USERID
export FRONTEND_PORT

# A second stack gets its own compose project (its own containers
# and volumes) through COMPOSE_PROJECT_NAME: compose reads it from
# the environment, so every invocation below picks it up without a
# flag. Unset means the default directory-derived project, as before.
if [ -n "${COMPOSE_PROJECT_NAME:-}" ]; then
    export COMPOSE_PROJECT_NAME
    echo "Compose project: $COMPOSE_PROJECT_NAME"
fi

# The database and cache first: the bootstrap and the backend both need
# the database up, and the frontend will not boot without it.
echo "Starting database and cache ..."
$COMPOSE "${COMPOSE_FILES[@]}" up -d db cache

echo "Waiting for the database ..."
deadline=$((SECONDS + 300))
until $COMPOSE "${COMPOSE_FILES[@]}" exec -T db mysqladmin ping --silent >/dev/null 2>&1; do
    if [ "$SECONDS" -ge "$deadline" ]; then
        echo "database did not come up within 300s" >&2
        $COMPOSE "${COMPOSE_FILES[@]}" logs db | tail -30 >&2
        exit 1
    fi
    sleep 5
done
echo "Database is up."

# The frontend image is built from the OBS source (there is no published
# prebuilt frontend server image). This is the slow step.
echo "Building the frontend image ..."
$COMPOSE "${COMPOSE_FILES[@]}" build frontend

# Bootstrap in a one-off frontend container (not the long-running one):
# it creates the database and seeds it, including the Admin user. It
# runs with the database and cache already up, and without the backend
# (bootstrap touches only the database).
echo "Bootstrapping the OBS database (creates it and seeds the Admin user) ..."
$COMPOSE "${COMPOSE_FILES[@]}" run --rm --no-deps \
    -e RAILS_ENV=development frontend \
    bundle exec rake dev:bootstrap

# Now the long-running services. The database exists, so the frontend
# boots instead of exiting on a missing database.
echo "Starting backend and frontend ..."
$COMPOSE "${COMPOSE_FILES[@]}" up -d backend frontend
if [ "${LIVE_WORKER:-}" = "1" ]; then
    echo "Starting build worker ..."
    $COMPOSE "${COMPOSE_FILES[@]}" up -d worker
    # The backend image's development sign keyring is owned by the
    # frontend user, but signd runs as root: under rootless podman
    # the ownership mapping leaves gpg-agent unable to use the
    # secret key, every build sticks in `signing`, and the sign
    # log shows "No secret key". Hand the keyring and phrases to
    # root (the signd user) and migrate the legacy secring into
    # gpg-agent's private-keys store, so signing works; proven by
    # a build reaching `succeeded` instead of sticking in
    # `signing`.
    $COMPOSE "${COMPOSE_FILES[@]}" exec -T backend sh -c \
        'chown -R root:root /root/.gnupg /root/.phrases && chmod 700 /root/.gnupg && gpg --homedir /root/.gnupg --batch --list-secret-keys >/dev/null'
fi

# The lock stays held through the readiness probes below: a
# teardown starting now would tear the stack down while provision
# is still proving it up. The in-use check protects later runs,
# but teardown has no such check — it only verifies ownership —
# so releasing here would let it race the probes. The EXIT trap
# releases the lock when the script ends.

# Download-on-demand cache: link the mounted payload into the place
# the backend expects it. The payload is bind-mounted at the
# colon-free /srv/obs/dod-cache (see docker-compose.dod-cache.yml);
# the backend reads it at .../:full, which compose cannot mount
# directly because the path contains colons. The project, repository
# and arch here must agree with
# tests/local_build_e2e/provision-fixture.sh. A real directory at the
# link location is refused: silently linking over backend state would
# hide it. The guard fires for any non-symlink, not only a directory.
# The directories this step creates are handed to the backend runtime
# user (obsrun): the backend daemons run as obsrun and create this
# tree themselves on the non-cache path. A root-owned arch directory
# makes the repserver's dirty touch (:schedulerstate.dirty, on the
# notify path for every source write) die with Permission denied,
# which aborts the notify eval before the scheduler event is written, so
# the scheduler never learns of the project and the daemon never
# rechecks. The same handoff unblocks the scheduler's :schedulerstate
# store once it processes the repository. The mounted payload
# directory is handed over the same way: the download-on-demand
# daemon runs as obsrun and writes its doddata and doddata.cookie
# into :full, and a runner- or root-owned mount makes that write
# fail the same way. The restore re-creates the mount runner-owned
# on every run, so the handoff runs here, after the backend is up,
# rather than once in the workflow.
if [ "${DOD_CACHE:-}" = "1" ]; then
    dod_full="/srv/obs/build/geectl:e2e/standard/${FIXTURE_ARCH}/:full"
    $COMPOSE "${COMPOSE_FILES[@]}" exec -T backend sh -c 'd="$(dirname "$1")"; mkdir -p "$d"; p="$(dirname "$d")"; chown obsrun "$d" "$p" "$(dirname "$p")"; chown obsrun /srv/obs/dod-cache; if [ -e "$1" ] && [ ! -L "$1" ]; then echo "unexpected non-symlink at $1; refusing to link the download-on-demand cache over it" >&2; exit 1; fi; ln -sfn /srv/obs/dod-cache "$1"' _ "$dod_full"
fi

# Readiness: the public /about endpoint answers 200 only once the
# frontend can serve, which needs the database. It says nothing about
# the backend (probed separately below).
echo "Waiting for the API at $BASE_URL/about ..."
deadline=$((SECONDS + READINESS_TIMEOUT_SECONDS))
# Explicit 200 check (curl -f without -L returns 0 on a 3xx) and
# per-attempt bounds (a single hung curl must not exceed the
# outer deadline: the deadline is only checked between probes).
while true; do
    readiness_code="$(curl --noproxy '*' -sS -o /dev/null -w "%{http_code}" --connect-timeout 5 --max-time 10 "$BASE_URL/about" 2>/dev/null)" || readiness_code=000
    if [ "$readiness_code" = "200" ]; then
        break
    fi
    if [ "$SECONDS" -ge "$deadline" ]; then
        echo "API did not come up within ${READINESS_TIMEOUT_SECONDS}s" >&2
        $COMPOSE "${COMPOSE_FILES[@]}" logs frontend | tail -50 >&2
        exit 1
    fi
    sleep 10
done

# Readiness, backend: project writes go to the backend source
# server (bs_srcserver), a separate process from the frontend, and
# they fail until it answers. Its port is not published, so probe it
# from inside the frontend container over the compose network: any
# HTTP response means the source server is listening (a 404 would
# do); only a refused connection means it is not up yet.
echo "Waiting for the backend source server ..."
deadline=$((SECONDS + READINESS_TIMEOUT_SECONDS))
until $COMPOSE "${COMPOSE_FILES[@]}" exec -T frontend ruby -r net/http -e 'begin; Net::HTTP.get_response(URI("http://backend:5352/source")); rescue StandardError; exit(1); end' >/dev/null 2>&1; do
    if [ "$SECONDS" -ge "$deadline" ]; then
        echo "backend did not come up within ${READINESS_TIMEOUT_SECONDS}s" >&2
        $COMPOSE "${COMPOSE_FILES[@]}" logs backend | tail -50 >&2
        exit 1
    fi
    sleep 10
done
echo "Backend is up."

# The development backend does not start the download-on-demand
# daemon: with LIVE_ENABLE_DOD=1 the scheduler writes doddata
# entries, and bs_dodup fetches the repository metadata and base
# RPMs. Fail closed when it does not stay up: exec -d returns once
# spawned, so a daemon dying at once would otherwise surface only
# as a build timeout minutes later. The lock file proves option
# parsing, log open and lock acquisition; it survives a dead
# daemon, so the process is checked too.
if [ "${LIVE_ENABLE_DOD:-}" = "1" ]; then
    echo "Starting download-on-demand daemon ..."
    $COMPOSE "${COMPOSE_FILES[@]}" exec -d backend \
        /obs/src/backend/bs_dodup --logfile /srv/obs/log/bs_dodup.log
    dodup_deadline=$((SECONDS + 60))
    until $COMPOSE "${COMPOSE_FILES[@]}" exec -T backend sh -c \
        'test -f /srv/obs/run/bs_dodup.lock && ps aux | grep -q "[b]s_dodup"'; do
        if [ "$SECONDS" -ge "$dodup_deadline" ]; then
            echo "bs_dodup did not start within 60s" >&2
            $COMPOSE "${COMPOSE_FILES[@]}" logs backend | tail -30 >&2
            exit 1
        fi
        sleep 5
    done
    echo "Download-on-demand daemon is running."
fi

echo "Live OBS instance is up."
echo "Base URL: $BASE_URL"
echo "Run the live tests with: GEECTL_LIVE_URL=$BASE_URL cargo test --locked --test live"
