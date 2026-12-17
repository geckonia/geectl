#!/usr/bin/env bash
# Tear down the live OBS instance provisioned by `provision.sh`.
#
# Removes the containers and their volumes (`down -v`), so the next
# provision starts from a fresh database. The OBS source checkout is
# left in place for reuse (re-cloning and rebuilding the frontend on
# every run would waste the time this script exists to save); delete
# it by hand if you want a fully clean slate.
#
# Usage:
#   OBS_SOURCE_DIR=/path/to/open-build-service bash tests/live/teardown.sh
#   (defaults to <repo>/tests/live/obs, matching provision.sh)
#   COMPOSE="podman compose" bash tests/live/teardown.sh
#   COMPOSE_PROJECT_NAME=geectl-live-2 OBS_SOURCE_DIR=/path/to/open-build-service-2 bash tests/live/teardown.sh
#   (tears down the second stack: the project name selects its own
#   containers and volumes)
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
# Compose command resolution (see tests/live/compose-engine.sh):
# an explicit COMPOSE wins; otherwise reuse the engine provision
# recorded for this project, so teardown runs against the engine
# that provisioned the stack; only with no record does the probe
# run (engine-backed, preferring podman when it answers). CI pins
# `docker compose` in live.yml, so it never depends on the runner
# image's toolset. A stack provisioned under a different engine
# (e.g. Docker, before the record existed) is pinned explicitly:
# COMPOSE="docker compose" bash tests/live/teardown.sh.
# No podman override file is loaded here: `down` creates no
# containers, so the `userns_mode` in docker-compose.podman.yml
# plays no role in teardown.
# shellcheck source=compose-engine.sh
. "$SCRIPT_DIR/compose-engine.sh"
COMPOSE_FILE="$SCRIPT_DIR/docker-compose.yml"
if [ -z "${COMPOSE:-}" ]; then
    recorded="$(recorded_compose_engine "$SCRIPT_DIR" || true)"
    if [ -n "$recorded" ]; then
        COMPOSE="$recorded"
        echo "Compose command (recorded at provision): $COMPOSE"
    else
        COMPOSE="$(resolve_compose_command "$COMPOSE_FILE")"
    fi
fi

export OBS_SOURCE_DIR

# The second stack's project name (see provision.sh): it selects
# that stack's containers and volumes for `down -v`.
if [ -n "${COMPOSE_PROJECT_NAME:-}" ]; then
    export COMPOSE_PROJECT_NAME
    echo "Compose project: $COMPOSE_PROJECT_NAME"
fi

# Verify the target before acting: `down -v` on an engine with no
# such project succeeds vacuously, so a stack provisioned under the
# other engine would be left in place while teardown reports
# success. Check the other engine for ANY containers
# unconditionally: a stopped leftover on this engine must not mask
# a stack on the other one, and a stopped stack there still owns
# the project's volumes, so it refuses just like a running one.
# (Stopped leftovers on this engine are removed by `down -v` below.
# No containers on either engine is fine: teardown is idempotent
# and `down -v` still removes the project's volumes.) A listing
# failure whose engine still answers is a refusal, not an empty
# result: the stopped state is unknown (see
# compose_project_containers).
other="$(other_engine_command "$COMPOSE")"
if ! other_containers="$(compose_project_containers "$other" "$COMPOSE_FILE")"; then
    echo "could not list containers for project ${COMPOSE_PROJECT_NAME:-live} on $other; the all-containers listing failed while the engine still answers, so stopped containers may exist — set COMPOSE to the engine that provisioned it (e.g. COMPOSE=\"$other\") and run teardown again" >&2
    exit 1
fi
if [ -n "$other_containers" ]; then
    echo "project ${COMPOSE_PROJECT_NAME:-live} has containers on $other; it was provisioned under a different engine — set COMPOSE to the engine that provisioned it (e.g. COMPOSE=\"$other\") and run teardown again" >&2
    exit 1
fi

$COMPOSE -f "$COMPOSE_FILE" down -v
echo "Live OBS instance torn down (containers and volumes removed)."
echo "OBS source left at $OBS_SOURCE_DIR for reuse."
