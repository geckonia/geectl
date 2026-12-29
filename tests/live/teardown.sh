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

# Physical, not logical: a relative checkout label is resolved
# against this directory with cd -P, and on macOS the logical
# spelling (/tmp/...) traverses the /private symlink first, so
# `..` components land in a different tree and a matching label
# refuses. provision.sh resolves the OBS parent physical for the
# same reason.
SCRIPT_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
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

# The provision lock is shared with provision.sh (same file, same
# protocol): acquiring it here serializes this teardown against a
# provision on the same checkout, through lifecycle completion
# (the lock is released by the EXIT trap when down -v finishes).
source "$SCRIPT_DIR/provision-lock.sh"

# The second stack's project name (see provision.sh): it selects
# that stack's containers and volumes for `down -v`.
if [ -n "${COMPOSE_PROJECT_NAME:-}" ]; then
    export COMPOSE_PROJECT_NAME
    echo "Compose project: $COMPOSE_PROJECT_NAME"
fi

# Verify the project to tear down is this checkout's stack before
# removing anything: list its containers (running or stopped — a
# stopped service still mounts the checkout). Ownership is proved
# from first startup, per container: every container carries a
# geectl-live.checkout label with the checkout it was started
# from, and every /obs bind is checked. A container whose label
# names another checkout, or whose /obs bind resolves elsewhere,
# makes the project mixed and refuses the teardown — and a
# container that proves nothing (no label, no /obs bind) refuses
# it too, so one matching container cannot authorize a
# project-wide down -v over other unverified containers. A
# db/cache-only failed start (no /obs binds at all) is still
# cleaned: its labels prove ownership. A project with no
# containers cannot be verified, so it is refused too — remove its
# volumes by hand once the project name is confirmed.
acquire_provision_lock

# Verify the target before acting: `down -v` on an engine with no
# such project succeeds vacuously, so a stack provisioned under the
# other engine would be left in place while teardown reports
# success. Check the other engine for ANY containers
# unconditionally: a stopped leftover on this engine must not mask
# a stack on the other one, and a stopped stack there still owns
# the project's volumes, so it refuses just like a running one.
# (Stopped leftovers on this engine are removed by `down -v` below.
# A project with no containers cannot be verified against the
# checkout, so it is refused too — remove its volumes by hand once
# the project name is confirmed.)
# This check runs under the provision lock (acquired above): a
# provision on the same checkout or project cannot start between
# the check and `down -v`, so the listing cannot go stale while
# waiting for the lock. The listing status is handled explicitly:
# a failed listing is not an empty project. An unavailable
# provider is told apart from a working provider failing to list:
# when the other engine is not installed there is nothing to
# check — its binary cannot have provisioned a stack this
# teardown could mistake — so the check is skipped with a note,
# and the same holds when the binary is there but no Compose
# provider answers behind it (`--help` fails). `--help` probes
# the provider, not the engine's liveness: it passes whenever a
# provider is discoverable, even when the engine behind it cannot
# list — the CI runner's Podman discovers the docker-compose
# plugin, so `--help` passes, but no podman socket answers, so
# both listings fail. A failed listing after a passed `--help`
# therefore does not by itself prove a stack exists; it proves
# the compose path cannot verify. For a podman other-engine the
# second witness is podman storage: `podman ps -a` reads local
# storage without a socket, so a listing filtered by the compose
# project label proves whether the project lives there. Empty
# storage proves the other engine holds nothing, so teardown
# proceeds — that is what lets CI proceed, where the runner's
# podman storage is empty. A project container in storage, or a
# storage listing that itself fails, refuses. Docker has no
# daemonless storage listing, so a docker other-engine that
# fails to list refuses outright. The project name for the
# filter is COMPOSE_PROJECT_NAME when set, else the compose
# file's directory basename, lowercased with characters outside
# [a-z0-9_-] stripped — compose's own derivation for an unset
# name (a set name is used verbatim: compose rejects an invalid
# one rather than normalising it).
other="$(other_engine_command "$COMPOSE")"
other_bin="${other%% *}"
read -ra other_cmd <<<"$other"
if ! command -v "$other_bin" >/dev/null 2>&1; then
    echo "note: $other is not installed; cannot check whether the project lives on the other engine — proceeding with $COMPOSE"
elif ! "${other_cmd[@]}" --help >/dev/null 2>&1; then
    echo "note: $other has no Compose provider; cannot check whether the project lives on the other engine — proceeding with $COMPOSE"
elif ! other_containers="$(compose_project_containers "$other" "$COMPOSE_FILE")"; then
    # The compose path cannot verify the other engine. A podman
    # other-engine gets a second chance from storage (see above);
    # any other engine, or a storage check that cannot prove
    # emptiness, refuses.
    if [ -n "${COMPOSE_PROJECT_NAME:-}" ]; then
        project_name="$COMPOSE_PROJECT_NAME"
    else
        project_name="$(basename "$(dirname "$COMPOSE_FILE")" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9_-')"
    fi
    if [ "$other_bin" = "podman" ] && [ -n "$project_name" ] \
        && storage_containers="$(podman ps -a -q --filter "label=com.docker.compose.project=${project_name}" 2>/dev/null)"; then
        if [ -z "$storage_containers" ]; then
            echo "note: $other cannot list containers, but podman storage holds no container for project $project_name; proceeding with $COMPOSE"
        else
            echo "project $project_name has containers in podman storage, but $other cannot list them; refusing to tear down a project that cannot be verified against the other engine" >&2
            exit 1
        fi
    else
        echo "cannot list containers on $other; refusing to tear down a project that cannot be verified against the other engine" >&2
        exit 1
    fi
elif [ -n "$other_containers" ]; then
    echo "project ${COMPOSE_PROJECT_NAME:-live} has containers on $other; it was provisioned under a different engine — set COMPOSE to the engine that provisioned it (e.g. COMPOSE=\"$other\") and run teardown again" >&2
    exit 1
fi

# The engine command is the engine command for inspection (see
# compose_inspect_command in compose-engine.sh): inspect is an
# engine command, not a compose subcommand, and must hit the same
# endpoint ps/down use — and a standalone provider binary
# (podman-compose) has no inspect subcommand, so the native engine
# is used for it.
# shellcheck disable=SC2086
read -ra engine_cmd <<<"$(compose_inspect_command "$COMPOSE")"
# List the project's containers through the shared helper, not a
# direct `ps -a -q`: standalone providers (podman-compose) reject
# `-a`, and the helper falls back to plain `ps -q`, which lists
# every container there, stopped ones included (see
# compose_project_containers). A failed listing refuses
# explicitly, like an empty one: without a listing there is no
# project to verify against the checkout.
if ! project_containers="$(compose_project_containers "$COMPOSE" "$COMPOSE_FILE")"; then
    echo "cannot list containers for compose project ${COMPOSE_PROJECT_NAME:-<default>}; refusing to run down -v without a project listing to verify against $OBS_SOURCE_DIR" >&2
    exit 1
fi
if [ -z "$project_containers" ]; then
    echo "no containers found for compose project ${COMPOSE_PROJECT_NAME:-<default>}; refusing to run down -v without a project to verify against $OBS_SOURCE_DIR" >&2
    exit 1
fi
checkout_resolved="$(cd -P "$OBS_SOURCE_DIR" 2>/dev/null && pwd -P || printf '%s\n' "$OBS_SOURCE_DIR")"
# Word-splitting $project_containers is intended: container ids
# contain no whitespace.
# shellcheck disable=SC2086
for container_id in $project_containers; do
    # Every container must prove it belongs to this checkout: one
    # matching container must not authorise a project-wide down -v
    # over other unverified containers. A container proves itself
    # with a matching checkout label or a matching /obs bind; a
    # container with neither refuses the teardown even when the
    # rest of the project is proven.
    proved=0
    # The label is the checkout the container was started from
    # (provision exports an absolute OBS_SOURCE_DIR, so labels are
    # absolute in practice). A label naming another checkout
    # refuses. A relative label is resolved against the directory
    # holding the compose file, not the caller's working directory:
    # a relative label is a path in the compose file's world (the
    # ${OBS_SOURCE_DIR:-./obs} default), so the working directory
    # must not decide what it names. An absent label (a container
    # started before the label existed, or by hand) is skipped and
    # the /obs binds below decide.
    # A failed label inspect refuses like a failed mounts inspect:
    # swallowing it would treat the container as unlabeled and let
    # a bind-less foreign container in an otherwise-proven project
    # slip through.
    if ! label="$("${engine_cmd[@]}" inspect --format '{{index .Config.Labels "geectl-live.checkout"}}' "$container_id" 2>/dev/null)"; then
        echo "cannot inspect container $container_id; refusing to tear down a project that cannot be verified" >&2
        exit 1
    fi
    if [ -n "$label" ] && [ "$label" != "<no value>" ]; then
        case "$label" in
            /*|[A-Za-z]:[\/]*) label_path="$label" ;;
            *) label_path="$SCRIPT_DIR/$label" ;;
        esac
        resolved_label="$(cd -P "$label_path" 2>/dev/null && pwd -P || printf '%s\n' "$label")"
        if [ "$resolved_label" != "$checkout_resolved" ]; then
            echo "container $container_id belongs to checkout $label, not $OBS_SOURCE_DIR; refusing to tear down a mixed project" >&2
            exit 1
        fi
        proved=1
    fi
    # NUL-delimited /obs bind sources (and volume names for /obs
    # volume mounts, resolved below): a source may contain a
    # newline, so a line-delimited inspect would split it into
    # fragments. The inspect writes to a file (a shell variable
    # cannot hold NUL bytes) so a failed inspect refuses instead of
    # silently contributing no binds.
    mounts_tmp="$(mktemp)"
    if ! "${engine_cmd[@]}" inspect --format '{{range .Mounts}}{{if and (eq .Type "bind") (eq .Destination "/obs")}}{{.Source}}{{printf "\x00"}}{{else if and (eq .Type "volume") (eq .Destination "/obs")}}volume:{{.Name}}{{printf "\x00"}}{{end}}{{end}}' "$container_id" >"$mounts_tmp" 2>/dev/null; then
        echo "cannot inspect container $container_id; refusing to tear down a project that cannot be verified" >&2
        rm -f "$mounts_tmp"
        exit 1
    fi
    # Every record must be NUL-terminated: an unterminated
    # trailing record would be silently dropped by the reader
    # below, and with it the bind it names.
    if ! assert_nul_terminated "$mounts_tmp"; then
        echo "inspect output for container $container_id has an unterminated NUL record; refusing to tear down a project that cannot be verified" >&2
        rm -f "$mounts_tmp"
        exit 1
    fi
    while IFS= read -r -d '' src; do
        [ -n "$src" ] || continue
        case "$src" in
            volume:*)
                # A volume mount of /obs can be a bind in disguise:
                # a volume created with driver_opts device=<path>,
                # o=bind mounts that host path. Resolve the device
                # the same way as a bind source: a device inside
                # this checkout proves the container, a device
                # elsewhere refuses it. A plain named volume mounts
                # nothing host-side and proves nothing.
                vol="${src#volume:}"
                if ! device="$("${engine_cmd[@]}" volume inspect --format '{{.Options.device}}' "$vol" 2>/dev/null)"; then
                    echo "cannot inspect volume $vol of container $container_id; refusing to tear down a project that cannot be verified" >&2
                    rm -f "$mounts_tmp"
                    exit 1
                fi
                if ! vol_driver="$("${engine_cmd[@]}" volume inspect --format '{{.Driver}}' "$vol" 2>/dev/null)"; then
                    echo "cannot inspect volume $vol of container $container_id; refusing to tear down a project that cannot be verified" >&2
                    rm -f "$mounts_tmp"
                    exit 1
                fi
                if ! vol_type="$("${engine_cmd[@]}" volume inspect --format '{{index .Options "type"}}' "$vol" 2>/dev/null)"; then
                    echo "cannot inspect volume $vol of container $container_id; refusing to tear down a project that cannot be verified" >&2
                    rm -f "$mounts_tmp"
                    exit 1
                fi
                if ! vol_o="$("${engine_cmd[@]}" volume inspect --format '{{index .Options "o"}}' "$vol" 2>/dev/null)"; then
                    echo "cannot inspect volume $vol of container $container_id; refusing to tear down a project that cannot be verified" >&2
                    rm -f "$mounts_tmp"
                    exit 1
                fi
                case "$vol_driver" in
                    ""|local) ;;
                    *) continue ;;
                esac
                # Linux ignores the filesystem type on a bind
                # mount: a volume with o=bind (or o=rbind for a
                # recursive bind) bind-mounts its device whatever
                # type names it (none, nfs, ...), so the option
                # tokens are checked before the type — only a volume
                # with no bind option falls back to the type (bind,
                # or unset). The options are comma-separated, so
                # each is matched with its commas.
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
                        echo "volume $vol of container $container_id has a relative device path ($device); refusing to tear down a project that cannot be verified" >&2
                        rm -f "$mounts_tmp"
                        exit 1
                        ;;
                esac
                ;;
        esac
        resolved_src="$(cd -P "$src" 2>/dev/null && pwd -P || printf '%s\n' "$src")"
        case "$resolved_src" in
            "$checkout_resolved"|"$checkout_resolved"/*) proved=1 ;;
            *)
                echo "container $container_id binds /obs from $src, not $OBS_SOURCE_DIR; refusing to tear down a mixed project" >&2
                rm -f "$mounts_tmp"
                exit 1
                ;;
        esac
    done <"$mounts_tmp"
    rm -f "$mounts_tmp"
    if [ "$proved" -eq 0 ]; then
        echo "container $container_id does not prove it belongs to $OBS_SOURCE_DIR (no matching checkout label, no /obs bind); refusing to tear down a project with an unverified container" >&2
        exit 1
    fi
done


# The worker override is always loaded for `down`: a stack
# provisioned with LIVE_WORKER must lose its worker with the
# project, not leave it as an orphan. Loading it when no worker
# exists removes nothing extra. WORKER_HARNESS_DIR only satisfies
# the override's mount interpolation; down creates no containers.
WORKER_HARNESS_DIR="$SCRIPT_DIR" $COMPOSE -f "$COMPOSE_FILE" \
    -f "$SCRIPT_DIR/docker-compose.worker.yml" down -v
echo "Live OBS instance torn down (containers and volumes removed)."
echo "OBS source left at $OBS_SOURCE_DIR for reuse."
