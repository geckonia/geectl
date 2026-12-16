#!/usr/bin/env bash
# Shared compose-engine selection for the live OBS scripts.
#
# provision.sh, teardown.sh and provision-fixture.sh all need the
# same answer — which compose engine runs this stack — and they must
# agree: a stack provisioned under one engine is torn down and
# fixture-loaded under that same engine, never whichever engine a
# fresh probe prefers. The selection lives here so the three scripts
# cannot drift apart again.
#
# Three rules:
#   1. An explicit COMPOSE wins untouched. CI pins `docker compose`,
#      and an operator pins an engine for a stack provisioned under
#      it — the probe never overrides that.
#   2. The automatic probe is ENGINE-BACKED: `compose ls` lists
#      projects through the engine API, so it proves the engine
#      answers. `compose version` only prints the provider version,
#      and a provider binary on PATH proves nothing about the
#      engine, so neither selects an engine. Prefer podman when it
#      answers, else docker; when neither answers, fall back to
#      `docker compose` and let the caller's prerequisite check fail
#      loudly.
#   3. provision records the resolved engine for the project
#      (tests/live/.compose-engine-<project>); teardown and the
#      fixture reuse the record instead of re-selecting. When there
#      is no record, they verify the target before acting: teardown
#      refuses when the other engine holds the project, and the
#      fixture refuses when the backend is not on this engine.
#
# This file defines functions only and has no side effects when
# sourced, so the shell tests can source it with stubbed engines.
# It is sourced with an absolute path (each script's SCRIPT_DIR or
# REPO_ROOT), never from PATH.

# resolve_compose_command — print the compose command to use.
resolve_compose_command() {
    if [ -n "${COMPOSE:-}" ]; then
        printf '%s\n' "$COMPOSE"
        return 0
    fi
    if podman compose ls >/dev/null 2>&1; then
        printf '%s\n' "podman compose"
    elif docker compose ls >/dev/null 2>&1; then
        printf '%s\n' "docker compose"
    else
        printf '%s\n' "docker compose"
    fi
}

# compose_engine_answers — true when a compose command reaches its
# engine: `compose ls` lists projects through the engine API, so it
# fails when the engine is down even though the binary exists. $1 is
# the compose command (a word list, split on purpose, as in
# compose_project_containers). Used by provision.sh's fail-fast
# check: an explicit COMPOSE naming a dead engine must fail before
# the clone, not at the first `up`.
compose_engine_answers() {
    # shellcheck disable=SC2086
    $1 ls >/dev/null 2>&1
}

# compose_engine — print `podman` or `docker` for a compose command.
# Matches the executable BASENAME of the first word, so
# `/usr/bin/podman compose` and the standalone `podman-compose`
# both count as podman (the keep-id override applies to both), while
# `docker compose`, `/usr/bin/docker compose` and `docker-compose`
# count as docker.
compose_engine() {
    local first base
    first="${1%% *}"
    base="${first##*/}"
    case "$base" in
        podman|podman-compose) printf '%s\n' "podman" ;;
        *) printf '%s\n' "docker" ;;
    esac
}

# compose_is_podman — true when a compose command runs on podman.
compose_is_podman() {
    [ "$(compose_engine "$1")" = "podman" ]
}

# compose_engine_state_file — print the path of the record for a
# project: tests/live/.compose-engine-<project>. $1 is the tests/live
# directory; the project is COMPOSE_PROJECT_NAME, defaulting to
# `live` (compose's directory-derived default for this file).
compose_engine_state_file() {
    printf '%s/.compose-engine-%s\n' "$1" "${COMPOSE_PROJECT_NAME:-live}"
}

# record_compose_engine — record the resolved engine for a project,
# so teardown and the fixture reuse it. $1 is the tests/live
# directory, $2 the compose command. Best-effort: a failed write
# warns and the caller continues (teardown and the fixture fall back
# to selection plus the target check).
record_compose_engine() {
    local live_dir="$1" compose="$2" state_file
    state_file="$(compose_engine_state_file "$live_dir")"
    if ! printf '%s\n' "$compose" > "$state_file" 2>/dev/null; then
        echo "warning: could not record the compose engine in $state_file; teardown and the fixture will re-select it" >&2
    fi
}

# recorded_compose_engine — print the recorded engine for a project,
# or return 1 when there is no record. $1 is the tests/live
# directory.
recorded_compose_engine() {
    local live_dir="$1" state_file recorded
    state_file="$(compose_engine_state_file "$live_dir")"
    if [ -f "$state_file" ]; then
        recorded="$(cat "$state_file" 2>/dev/null)"
        if [ -n "$recorded" ]; then
            printf '%s\n' "$recorded"
            return 0
        fi
    fi
    return 1
}

# other_engine_command — print the other engine's default compose
# command for a compose command (`podman compose` <-> `docker compose`).
other_engine_command() {
    if compose_is_podman "$1"; then
        printf '%s\n' "docker compose"
    else
        printf '%s\n' "podman compose"
    fi
}

# compose_project_containers — print the container ids of a project
# on an engine (empty when the engine has no such project, or when
# the engine is unavailable). $1 is the compose command, $2 the
# compose file, $3 an optional service: with a service, only its
# RUNNING containers (exec needs a running container); without one,
# ALL containers of the project (teardown removes stopped ones too).
compose_project_containers() {
    local compose="$1" compose_file="$2" service="${3:-}"
    # The compose command is a word list (e.g. `podman compose`),
    # so it is deliberately unquoted here, as in the scripts.
    # shellcheck disable=SC2086
    if [ -n "$service" ]; then
        $compose -f "$compose_file" ps -q "$service" 2>/dev/null || true
    else
        # shellcheck disable=SC2086
        $compose -f "$compose_file" ps -q -a 2>/dev/null || true
    fi
}
