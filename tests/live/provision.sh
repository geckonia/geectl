#!/usr/bin/env bash
# Provision a live OBS instance for geectl's scheduled live tests.
#
# What it does:
#   1. Clones the OBS source (depth 1) if it is not already present,
#      and initialises its `src/backend/build` submodule (the Build
#      Perl modules the backend daemons need).
#      The source is needed twice: the backend runs its development
#      start script from the mounted checkout, and the frontend image
#      is built from `src/api`. There is no published prebuilt frontend
#      server image — the OBS project builds it from source, and so do we.
#   2. Starts the database and cache, waits for the database.
#   3. Builds the frontend image (with the BuildKit GitHub Actions
#      cache when LIVE_CACHE is set — see docker-compose.cache.yml).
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
# The worker is deliberately not started: no test builds a package, and
# the worker needs a privileged container.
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
#   the frontend image build; local runs leave it unset)
#   COMPOSE_PROJECT_NAME=geectl-live-2 FRONTEND_PORT=3001 \
#     OBS_SOURCE_DIR=tests/live/obs-2 bash tests/live/provision.sh
#   (a second stack on port 3001: its own containers, volumes, and
#   database, sharing nothing with the first stack but the host. The
#   cross-instance live test needs both stacks up. The second stack
#   gets its own OBS checkout: the two backends mount the checkout,
#   and sharing one between two running backends is unproven.)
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
# exists, before the cleanup.
obs_parent="$(cd "$(dirname "$OBS_SOURCE_DIR")" 2>/dev/null && pwd -P || true)"
if [ -n "$obs_parent" ]; then
    OBS_SOURCE_DIR="$obs_parent/$(basename "$OBS_SOURCE_DIR")"
fi
OBS_REPO="https://github.com/openSUSE/open-build-service.git"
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
# LIVE_CACHE is set, the cache override file is added to every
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
if [ -n "${LIVE_CACHE:-}" ]; then
    COMPOSE_FILES+=(-f "$SCRIPT_DIR/docker-compose.cache.yml")
    echo "Frontend build cache enabled (LIVE_CACHE is set)."
fi
# CI-only download-on-demand payload cache (see
# docker-compose.dod-cache.yml): when DOD_CACHE is set, the backend's
# fixture :full directory is served from DOD_CACHE_DIR (default
# ./dod-cache, next to this file) — bind-mounted at the colon-free
# /srv/obs/dod-cache and linked into place once the backend is up —
# so the fetched RPMs and the parsed metadata survive the container.
# Local runs leave DOD_CACHE unset and never load the file, so podman
# and plain docker runs are unchanged.
if [ -n "${DOD_CACHE:-}" ]; then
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
    echo "Download-on-demand cache enabled (DOD_CACHE is set)."
fi
FRONTEND_PORT="${FRONTEND_PORT:-3000}"
BASE_URL="http://127.0.0.1:${FRONTEND_PORT}"
READINESS_TIMEOUT_SECONDS="${READINESS_TIMEOUT_SECONDS:-600}"
PROVISION_LOCK_TIMEOUT_SECONDS="${PROVISION_LOCK_TIMEOUT_SECONDS:-1800}"

# Fail fast on missing prerequisites: without git the clone fails
# late, and without curl the readiness loop spins until the
# timeout (set -e does not fire inside `until` conditions).
for cmd in git curl; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "required command not found: $cmd" >&2
        exit 1
    fi
done
# The compose command is a word list (e.g. `docker compose`), so
# check the first word.
compose_bin="${COMPOSE%% *}"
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
# Record the engine this provision resolved, so teardown.sh and
# provision-fixture.sh reuse it instead of re-selecting one: a
# stack provisioned under Docker must not be torn down by a Podman
# `down -v` that succeeds on an empty project, and the fixture
# must exec into the backend that serves the API it curls. Recorded
# only after the fail-fast above: a failed re-provision must not
# overwrite a good record with a dead engine's command.
# Best-effort: a failed write warns and provisioning continues.
record_compose_engine "$SCRIPT_DIR" "$COMPOSE"

# Provision lock and in-use guard for the cleanup below. Two runs
# on the same checkout must not race the clone or the cleanup, and a
# retry after a failed provision must not unlink state a
# still-running stack owns: the lock serializes the starts, and the
# in-use check refuses the cleanup while any running container
# mounts the checkout. The lock is a directory under
# ${TMPDIR:-/tmp}, named by a checksum of the checkout path so each
# checkout has its own; it is held from here until the long-running
# services are up (after that the in-use check is what protects the
# checkout — a later run sees the running containers and refuses).
# A lock whose holder pid is dead is stale and is stolen; a live
# holder is waited on up to PROVISION_LOCK_TIMEOUT_SECONDS. The lock
# is released by an EXIT trap, so a failing run never leaves it held.
provision_lock_dir="${TMPDIR:-/tmp}/geectl-live-provision-$(printf '%s' "$OBS_SOURCE_DIR" | cksum | awk '{print $1}').lock"
provision_lock_held=""

release_provision_lock() {
    if [ -n "$provision_lock_held" ]; then
        trap - EXIT
        rm -rf -- "$provision_lock_dir"
        provision_lock_held=""
    fi
}

acquire_provision_lock() {
    local deadline=$((SECONDS + PROVISION_LOCK_TIMEOUT_SECONDS))
    local lock_pid waited_without_pid=0
    while true; do
        if mkdir "$provision_lock_dir" 2>/dev/null; then
            printf '%s\n' "$$" > "$provision_lock_dir/pid"
            provision_lock_held=1
            trap release_provision_lock EXIT
            return 0
        fi
        if [ ! -d "$provision_lock_dir" ]; then
            echo "cannot create provision lock directory $provision_lock_dir" >&2
            exit 1
        fi
        if lock_pid="$(cat "$provision_lock_dir/pid" 2>/dev/null)" && [ -n "$lock_pid" ]; then
            waited_without_pid=0
            if kill -0 "$lock_pid" 2>/dev/null; then
                if [ "$SECONDS" -ge "$deadline" ]; then
                    echo "another provision.sh is already running for $OBS_SOURCE_DIR (pid $lock_pid, lock $provision_lock_dir); giving up after ${PROVISION_LOCK_TIMEOUT_SECONDS}s" >&2
                    exit 1
                fi
                sleep 5
                continue
            fi
            echo "Removing stale provision lock for dead pid $lock_pid ..."
            rm -rf -- "$provision_lock_dir"
            continue
        fi
        # No readable pid: the holder is between mkdir and writing
        # its pid, or it died in that window. Wait a bounded time
        # for the pid to appear, then treat the lock as stale.
        waited_without_pid=$((waited_without_pid + 5))
        if [ "$waited_without_pid" -ge 60 ]; then
            echo "Removing provision lock with no holder pid ..."
            rm -rf -- "$provision_lock_dir"
            waited_without_pid=0
            continue
        fi
        sleep 5
    done
}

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
# location use resolve_dir_or_fail instead.
resolve_dir() {
    local dir="$1"
    local resolved
    if resolved="$(cd "$dir" 2>/dev/null && pwd -P)" && [ -n "$resolved" ]; then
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
    if resolved="$(cd "$dir" 2>/dev/null && pwd -P)" && [ -n "$resolved" ]; then
        printf '%s\n' "$resolved"
        return 0
    fi
    if podman_unshare_usable; then
        if resolved="$(podman unshare sh -c 'cd "$1" && pwd -P' _ "$dir" 2>/dev/null)" && [ -n "$resolved" ]; then
            printf '%s\n' "$resolved"
            return 0
        fi
    fi
    return 1
}

# True when a bind-mount source is the checkout, a directory inside
# it, or a parent of it (a mount of a parent exposes the checkout).
path_mounts_checkout() {
    local src="$1"
    local checkout="$2"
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
# first (a failure there is fatal: without a container list the
# checkout cannot be proven free) and then the other engine if it
# is installed (a failure there only warns: that engine's daemon is
# most likely down, so it has no running containers — and the chosen
# engine's check already covers every stack this script can start).
# A container that stops between the listing and its inspect is
# skipped: it no longer holds the checkout.
check_checkout_not_in_use() {
    local engine candidate
    local engines=()
    local ids mounts container_id src resolved_src checkout_resolved
    engines=("$compose_bin")
    for candidate in docker podman; do
        if [ "$candidate" != "$compose_bin" ]; then
            engines+=("$candidate")
        fi
    done
    checkout_resolved="$(resolve_dir "$OBS_SOURCE_DIR")"
    for engine in "${engines[@]}"; do
        command -v "$engine" >/dev/null 2>&1 || continue
        if ! ids="$("$engine" ps -q 2>/dev/null)"; then
            if [ "$engine" = "$compose_bin" ]; then
                echo "cannot list running $engine containers; refusing to clean $OBS_SOURCE_DIR without knowing whether it is in use" >&2
                exit 1
            fi
            echo "warning: cannot list running $engine containers; skipping that engine's in-use check" >&2
            continue
        fi
        [ -n "$ids" ] || continue
        # Word-splitting $ids is intended: container ids contain no
        # whitespace.
        # shellcheck disable=SC2086
        for container_id in $ids; do
            if ! mounts="$("$engine" inspect --format '{{range .Mounts}}{{if eq .Type "bind"}}{{.Source}}{{printf "\n"}}{{end}}{{end}}' "$container_id" 2>/dev/null)"; then
                echo "warning: cannot inspect running container $container_id ($engine); assuming it stopped and skipping it" >&2
                continue
            fi
            while IFS= read -r src; do
                [ -n "$src" ] || continue
                resolved_src="$(resolve_dir "$src")"
                if path_mounts_checkout "$resolved_src" "$checkout_resolved" || path_mounts_checkout "$src" "$OBS_SOURCE_DIR"; then
                    echo "checkout $OBS_SOURCE_DIR is in use by running container $container_id ($engine), which mounts $src; stop it first (tests/live/teardown.sh with the same COMPOSE_PROJECT_NAME and OBS_SOURCE_DIR) and retry" >&2
                    exit 1
                fi
            done <<<"$mounts"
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
        # treating the directory as absent.
        local answer
        answer="$(podman unshare sh -c 'if [ -e "$1" ] || [ -L "$1" ]; then printf present; else printf absent; fi' _ "$dir" 2>/dev/null)" || {
            echo "cannot tell whether state directory $dir exists (podman unshare failed); remove the state by hand or make the checkout readable" >&2
            exit 1
        }
        case "$answer" in
            present) DIR_STATUS=unreadable ;;
            absent) DIR_STATUS=absent ;;
            *)
                echo "cannot tell whether state directory $dir exists (podman unshare gave an unexpected answer); remove the state by hand or make the checkout readable" >&2
                exit 1
                ;;
        esac
        return 0
    fi
    echo "cannot tell whether state directory $dir exists (an ancestor is not searchable) and podman unshare is unavailable; remove the state by hand or make the checkout readable" >&2
    exit 1
}

# Fail the run unless a state directory resolves to a location
# inside the checkout: a symlinked parent must not redirect the
# deletion outside it.
verify_within_checkout() {
    local dir="$1"
    local resolved
    if ! resolved="$(resolve_dir_or_fail "$dir")"; then
        echo "cannot resolve state directory $dir; refusing to clean a directory with no proven location inside the checkout" >&2
        exit 1
    fi
    case "$resolved" in
        "$resolved_checkout"|"$resolved_checkout"/*) ;;
        *)
            echo "state directory $dir resolves to $resolved, outside the checkout $resolved_checkout; refusing to clean outside the checkout" >&2
            exit 1
            ;;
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
    shift
    local pattern match resolved
    sphinx_dir_status "$dir"
    if [ "$DIR_STATUS" = "absent" ]; then
        return 0
    fi
    verify_within_checkout "$dir"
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
                if [ -e "$match" ] || [ -L "$match" ]; then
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
    find_args+=(")" -print)
    local found
    if ! found="$(podman unshare find "${find_args[@]}" 2>/dev/null)"; then
        echo "cannot list state directory $dir through podman unshare" >&2
        exit 1
    fi
    while IFS= read -r match; do
        [ -n "$match" ] || continue
        stale_sphinx+=("$match")
    done <<<"$found"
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
    answer="$(podman unshare sh -c 'if [ -e "$1" ] || [ -L "$1" ]; then printf yes; else printf no; fi' _ "$path" 2>/dev/null)" || {
        echo "cannot tell whether $path still exists (podman unshare failed)" >&2
        exit 1
    }
    case "$answer" in
        yes) return 0 ;;
        no) return 1 ;;
        *)
            echo "cannot tell whether $path still exists (podman unshare gave an unexpected answer)" >&2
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

acquire_provision_lock
check_checkout_not_in_use

# The OBS source checkout. A depth-1 clone is enough: the backend runs
# from the checkout and the frontend builds from it; history is never
# needed. An interrupted clone leaves a directory with a `.git` but no
# checkout; that is a partial clone, not a reusable one, so remove it
# and re-clone rather than failing on the non-empty destination. Only
# a clone of the OBS repo itself may be removed: an operator-misconfigured
# OBS_SOURCE_DIR could point at an unrelated git checkout, so the
# remote is verified before anything is deleted. A directory that is
# neither a checkout nor a clone is left alone and fails loudly instead
# of being deleted.
if [ ! -d "$OBS_SOURCE_DIR/src/api" ]; then
    if [ -d "$OBS_SOURCE_DIR/.git" ]; then
        origin="$(git -C "$OBS_SOURCE_DIR" remote get-url origin 2>/dev/null || true)"
        if [ "$origin" = "$OBS_REPO" ]; then
            echo "Removing partial OBS clone at $OBS_SOURCE_DIR ..."
            rm -rf -- "$OBS_SOURCE_DIR"
        else
            echo "OBS_SOURCE_DIR $OBS_SOURCE_DIR is a git checkout of ${origin:-<no origin remote>}, not the OBS repo ($OBS_REPO); remove it or point OBS_SOURCE_DIR elsewhere" >&2
            exit 1
        fi
    elif [ -e "$OBS_SOURCE_DIR" ]; then
        echo "OBS_SOURCE_DIR $OBS_SOURCE_DIR exists but is not an OBS checkout (no src/api, no .git); remove it or point OBS_SOURCE_DIR elsewhere" >&2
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
            git -c core.longpaths=true clone --depth 1 --single-branch --no-checkout "$OBS_REPO" "$OBS_SOURCE_DIR"
            git -c core.longpaths=true -C "$OBS_SOURCE_DIR" checkout HEAD -- . \
                ':!src/api/test' ':!src/backend/t' ':!dist' ':!src/api/spec'
            ;;
        *)
            git clone --depth 1 --single-branch "$OBS_REPO" "$OBS_SOURCE_DIR"
            ;;
    esac
else
    echo "Using existing OBS source at $OBS_SOURCE_DIR"
fi
# The backend runs its Perl daemons from the checkout, and they need
# the Build modules, which live in the `src/backend/build` submodule
# (openSUSE/obs-build): a plain clone leaves that directory empty
# and every backend daemon dies at startup with "Can't locate
# Build.pm". Initialise it whenever the source is a git checkout —
# a fresh clone or a reused one from before this step existed.
if git -C "$OBS_SOURCE_DIR" rev-parse --git-dir >/dev/null 2>&1; then
    echo "Initialising OBS submodules ..."
    git -C "$OBS_SOURCE_DIR" submodule update --init --depth 1
fi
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
# through symlinks and verified to stay inside the checkout, so a
# symlinked parent such as src/api/log cannot redirect the deletion
# outside it. Directories the invoking user cannot list (mapped-uid
# ownership from a rootless podman run) are discovered through
# podman unshare instead of silently contributing nothing, and a
# file that still exists afterwards — including a dangling symlink,
# which -e alone misses — fails the provision here instead of
# killing the frontend later on a recycled pid.
resolved_checkout="$(resolve_dir "$OBS_SOURCE_DIR")"
sphinx_log_dir="$OBS_SOURCE_DIR/src/api/log"
sphinx_index_dir="$OBS_SOURCE_DIR/src/api/db/sphinx/development"
sphinx_binlog_dir="$OBS_SOURCE_DIR/src/api/tmp/binlog/development"
stale_sphinx=()
remaining=()
DIR_STATUS=""
discover_state_in_dir "$sphinx_log_dir" "development.sphinx.pid"
discover_state_in_dir "$sphinx_index_dir" "*.lock" "*.kill" "*.ram" "*.meta" "binlog.*" \
    "*.[0-9]*.spa" "*.[0-9]*.spd" "*.[0-9]*.spe" "*.[0-9]*.sph" "*.[0-9]*.spi" \
    "*.[0-9]*.spk" "*.[0-9]*.spm" "*.[0-9]*.spp" "*.[0-9]*.sps"
discover_state_in_dir "$sphinx_binlog_dir" "binlog.*"
if [ "${#stale_sphinx[@]}" -gt 0 ]; then
    echo "Removing stale sphinx daemon state ..."
    # Rootless podman runs the containers as a mapped uid, so files
    # the daemon created can be owned by that uid and unremovable
    # by the invoking user; a plain rm then fails, and with set -e
    # that would abort provisioning. Retry leftovers through the
    # user namespace, where the invoking user is root. If files
    # still remain, fail here with the names and the fix instead of
    # letting the frontend die later on the recycled pid.
    rm -f -- "${stale_sphinx[@]}" || true
    collect_remaining
    if [ "${#remaining[@]}" -gt 0 ] && podman_unshare_usable; then
        echo "Retrying ${#remaining[@]} files through podman unshare ..."
        podman unshare rm -f -- "${remaining[@]}" || true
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
# Jobs that need a repository resolved opt in with LIVE_ENABLE_DOD,
# which writes the flag into the backend config before the backend
# starts. The backend start script copies the template only when
# BSConfig.pm is missing, so creating it here is safe; the write is
# idempotent for a reused checkout.
if [ -n "${LIVE_ENABLE_DOD:-}" ]; then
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
export CONTAINER_USERID="$(id -u)"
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

# The long-running services are up, so the containers now mount the
# checkout and the in-use check protects it for any later run:
# release the start lock here instead of holding it through the
# readiness probes.
release_provision_lock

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
if [ -n "${DOD_CACHE:-}" ]; then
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
until [ "$(curl -sS -o /dev/null -w "%{http_code}" --connect-timeout 5 --max-time 10 "$BASE_URL/about" 2>/dev/null)" = "200" ]; do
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

echo "Live OBS instance is up."
echo "Base URL: $BASE_URL"
echo "Run the live tests with: GEECTL_LIVE_URL=$BASE_URL cargo test --locked --test live"
