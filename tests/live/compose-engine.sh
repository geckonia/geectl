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
#   2. The automatic probe is ENGINE-BACKED: `compose -f <file> ps`
#      lists the project's containers through the engine API, so it
#      proves the engine answers. `compose version` only prints the
#      provider version, and a provider binary on PATH proves nothing
#      about the engine, so neither selects an engine. `compose ls`
#      is NOT the probe: `podman-compose` 1.6.0 has no `ls`
#      subcommand (main gained one after 1.6.0), so it fails on a
#      live engine for providers the scripts support. Plain `ps`
#      (no flags) is the probe every provider implements. Prefer
#      podman when it answers, else docker; when neither answers,
#      fall back to `docker compose` and let the caller's
#      prerequisite check fail loudly.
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

# compose_engine_probe — true when a compose command reaches its
# engine: `compose -f <file> ps` lists the project's containers
# through the engine API, so it fails when the engine is down even
# though the binary exists. $1 is the compose command (a word list,
# split on purpose, as in compose_project_containers); $2 is a
# compose file that exists. Plain `ps` (no flags) is used because
# it is the probe every provider implements: `ls` is not
# (`podman-compose` 1.6.0 has none), and `-a` is rejected by
# `podman-compose`.
compose_engine_probe() {
    local compose="$1" compose_file="$2"
    # shellcheck disable=SC2086
    $compose -f "$compose_file" ps >/dev/null 2>&1
}

# resolve_compose_command — print the compose command to use. $1 is
# a compose file that exists (the probe target).
resolve_compose_command() {
    local compose_file="$1"
    if [ -n "${COMPOSE:-}" ]; then
        printf '%s\n' "$COMPOSE"
        return 0
    fi
    if compose_engine_probe "podman compose" "$compose_file"; then
        printf '%s\n' "podman compose"
    elif compose_engine_probe "docker compose" "$compose_file"; then
        printf '%s\n' "docker compose"
    else
        printf '%s\n' "docker compose"
    fi
}

# compose_engine_answers — true when a compose command reaches its
# engine. $1 is the compose command (a word list, split on purpose,
# as in compose_project_containers); $2 is a compose file that
# exists. The probe is `compose -f <file> ps` (see
# compose_engine_probe): it fails when the engine is down even
# though the binary exists, and every provider implements it,
# including the standalone `podman-compose`/`docker-compose`
# binaries (the probe needs no `ls` subcommand). Used by
# provision.sh's fail-fast check: an explicit COMPOSE naming a dead
# engine must fail before the clone, not at the first `up`.
compose_engine_answers() {
    compose_engine_probe "$1" "$2"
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

# compose_inspect_command — print the engine command to use for
# inspection (`ps`, `inspect`, `volume inspect`) for a compose
# command. Inspection is an engine command, not a compose
# subcommand, and must hit the same endpoint the compose command
# uses: the compose command without its trailing "compose" word,
# so engine flags (e.g. --context) are preserved. A standalone
# provider binary (`podman-compose`, `docker-compose`) has no
# inspect subcommand, so for a single-word provider the native
# engine binary is used instead (a directory prefix is kept, so
# `/usr/bin/podman-compose` inspects through `/usr/bin/podman`).
# Callers read the words back into an array:
#   read -ra engine_cmd <<<"$(compose_inspect_command "$COMPOSE")"
compose_inspect_command() {
    local -a words
    # shellcheck disable=SC2086
    read -ra words <<<"$1"
    if [ "${#words[@]}" -eq 0 ]; then
        return 1
    fi
    if [ "${#words[@]}" -lt 2 ]; then
        # A single-word COMPOSE has no trailing "compose" word to
        # drop; the engine is the binary itself, unless it is a
        # standalone provider.
        case "${words[0]}" in
            *-compose) printf '%s\n' "${words[0]%-compose}" ;;
            *) printf '%s\n' "${words[0]}" ;;
        esac
        return 0
    fi
    local IFS=' '
    printf '%s\n' "${words[*]:0:$((${#words[@]} - 1))}"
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

# compose_project_containers — print the ids of ALL of a project's
# containers on an engine, running or stopped (empty when the engine
# has no container for the project). Returns 1 when no listing
# succeeded: the all-containers listing failed and no fallback
# listing that answers the all-containers question succeeded.
# A failed listing is not an empty project, whether the engine
# still answers the plain listing or answers neither listing. The caller must refuse
# instead of trusting an empty result, unless its storage check
# proves the engine empty (podman). A missing provider is told
# apart by the caller, not here: teardown probes the provider with
# `--help` (and the binary's presence) before calling, and when the
# listing fails it consults the engine's storage (podman) to tell
# an engine holding nothing from one that cannot be verified — so
# a return of 1 here means 'cannot verify', and the caller decides
# whether that refuses or proceeds.
# $1 is the compose command, $2 the compose file.
# All, not running-only: teardown refuses when the other engine
# holds the project at all, and a stopped stack there still owns
# the project's volumes, so it must be seen. No provider offers a
# single running-only listing: `podman-compose` runs `podman ps -a`
# underneath, so its plain `ps -q` already lists stopped containers,
# and it rejects both `-a` and a service argument outright. The
# docker-family providers list all containers with `ps -a -q`, so
# try that first. A plain-`ps` fallback is the all-containers
# listing only under a podman-family provider (`podman-compose`,
# including when it hides behind `podman compose` as the selected
# provider): a docker-family plain listing is running-only, so it
# never falls back. The fallback runs only when a podman-family
# provider rejects `-a`: a failure whose
# stderr matches a specific rejection form with the flag in the
# rejected-argument position (`unknown flag: -a`, cobra's `unknown
# shorthand flag: 'a' in -a`, `unrecognized arguments: -a` as
# podman-compose prints it, getopt's `invalid option -- 'a'`, Go's
# `flag provided but not defined: -a`, clap's `unexpected argument
# '-a' found`). Any other `-a` failure is transient — the stopped
# state is unknown — so the function fails (exit 1) without
# consulting the plain listing at all: its running-only result
# would not answer the all-containers question. A bare word such as `unrecognized` in an
# unrelated daemon error is not a rejection, nor is the word and the
# flag on one line with the flag only in an echoed command (e.g.
# `unrecognized response from daemon: compose ps -a -q`), nor the
# word on one line and the flag only on the next. An engine that
# answers neither listing fails (return 1): a present provider
# failing to list is not an empty project. A missing provider
# never reaches this function (the caller probes first), and an
# engine holding nothing is proven empty by the caller's storage
# check, not by this function. Listings are captured, not
# streamed: a provider
# that prints ids and then fails (a dying engine can fail
# mid-listing) must not leak partial ids into the result. A service
# argument is refused: no listing can prove one service is up (see
# compose_service_running).
compose_project_containers() {
    local compose="$1" compose_file="$2" listing err_file diag_lines
    if [ -n "${3:-}" ]; then
        echo "compose_project_containers no longer takes a service; use compose_service_running to check one service" >&2
        return 1
    fi
    # mktemp is checked explicitly: the caller uses this function in
    # a conditional, so errexit cannot be relied on, and an empty
    # redirection target would prevent the all-containers probe from
    # running — the plain probe failing too would then report success
    # for a listing that was never performed.
    err_file="$(mktemp)" || return 1
    # The compose command is a word list (e.g. `podman compose`),
    # so it is deliberately unquoted here, as in the scripts.
    # shellcheck disable=SC2086
    if listing="$($compose -f "$compose_file" ps -a -q 2>"$err_file")"; then
        rm -f "$err_file"
        [ -n "$listing" ] && printf '%s\n' "$listing"
        return 0
    fi
    # The provider rejects `-a` only when one stderr line matches a
    # specific rejection form with the flag in the rejected-argument
    # position: the diagnostic phrase names the flag directly
    # (`unknown flag: -a`, cobra's `unknown shorthand flag: 'a' in
    # -a`, `unrecognized arguments: -a` as podman-compose prints it,
    # getopt's `invalid option -- 'a'`, Go's `flag provided but not
    # defined: -a`, clap's `unexpected argument '-a' found`). The
    # match requires the COMPLETE rejected argument: a longer
    # argument that merely starts with it (`-a-long`, `another`) is
    # a different argument, so the argument must be followed by an
    # actual argument boundary — end of line, whitespace, or a single
    # trailing punctuation mark (`, . ; : ! ? ) ] }`) followed by
    # whitespace or end of line (`-a.foo` is a different argument:
    # the dot continues it, so punctuation alone is not a boundary)
    # — and quotes must match where the form quotes the argument
    # (`'-a` or `'a"` is not a rejection). Two independent substrings
    # on one line are not a rejection: a daemon error such as
    # `unrecognized response from daemon: compose ps -a -q` carries
    # the word and the flag, but the flag sits in the echoed command,
    # not in the rejected argument — and a bare word names no flag at
    # all. The match is case-sensitive on the flag, so `-A` is not
    # `-a` (the phrases allow a capital initial); `|| true` keeps the
    # assignment safe under `set -e`.
    diag_lines="$(grep -E '(unknown|Unknown) flag: -a([[:space:]]|$|[][,.;:!?)}]([[:space:]]|$))|(unknown|Unknown) shorthand flag: ('\''a'\''|"a")([[:space:]]|$|[][,.;:!?)}]([[:space:]]|$))|(unrecognized|Unrecognized) arguments?: ('\''-a'\''|"-a"|-a)([[:space:]]|$|[][,.;:!?)}]([[:space:]]|$))|(unrecognized|Unrecognized) option:? ('\''-a'\''|"-a"|-a)([[:space:]]|$|[][,.;:!?)}]([[:space:]]|$))|(invalid|Invalid) option -- ('\''a'\''|"a"|a)([[:space:]]|$|[][,.;:!?)}]([[:space:]]|$))|(invalid|Invalid) option: ('\''-a'\''|"-a"|-a)([[:space:]]|$|[][,.;:!?)}]([[:space:]]|$))|(flag|Flag) provided but not defined: ('\''-a'\''|"-a"|-a)([[:space:]]|$|[][,.;:!?)}]([[:space:]]|$))|(no|No) such option: ('\''-a'\''|"-a"|-a)([[:space:]]|$|[][,.;:!?)}]([[:space:]]|$))|(unexpected|Unexpected) argument ('\''-a'\''|"-a"|-a) found' "$err_file" || true)"
    if [ -n "$diag_lines" ]; then
        # The provider rejects `-a`. Fall back to its plain listing
        # only for a podman-family provider, whose plain listing
        # already lists stopped containers. A docker-family plain
        # listing is running-only, so a rejection there proves
        # nothing about the stopped state: fail below instead, as
        # no listing that answers the all-containers question
        # succeeded. A failed fallback means the engine answered
        # neither listing: the listing failed, so return 1
        # and let the caller refuse rather than trust an empty
        # result from a present provider.
        if compose_is_podman "$compose"; then
            rm -f "$err_file"
            # shellcheck disable=SC2086
            if listing="$($compose -f "$compose_file" ps -q 2>/dev/null)"; then
                [ -n "$listing" ] && printf '%s\n' "$listing"
                return 0
            fi
            return 1
        fi
    fi
    rm -f "$err_file"
    # The all-containers listing failed for another reason. The
    # stopped state is unknown either way: whether the plain
    # listing still answers (a transient failure) or the engine
    # answers neither listing (a present provider failing to
    # list). Fail so the caller refuses instead of trusting an
    # empty result, unless its storage check proves the engine
    # empty (podman). The caller tells a missing provider apart
    # before calling, with the `--help` probe.
    return 1
}


# compose_service_running — true when a service's container is
# running on an engine: `compose exec -T <service> true` succeeds
# only then. exec is the portable per-service probe: `ps -q
# <service>` is rejected by `podman-compose`, and `ps -q` lists
# stopped containers there too, so no listing can prove a service
# is up. $1 is the compose command, $2 the compose file, $3 the
# service. Runs `true` in the container; it has no other effect.
compose_service_running() {
    local compose="$1" compose_file="$2" service="${3:-}"
    # The compose command is a word list (e.g. `podman compose`),
    # so it is deliberately unquoted here, as in the scripts.
    # shellcheck disable=SC2086
    $compose -f "$compose_file" exec -T "$service" true >/dev/null 2>&1
}
