#!/usr/bin/env bash
# Stubbed-command tests for the shared compose-engine helper and for
# the engine selection / recording / verification in the live scripts.
#
# What this covers:
#   - the engine probe is engine-backed (`compose -f <file> ps`
#     through the engine API): a provider that prints its version
#     without reaching the engine does NOT select that engine;
#     `ls` is never the probe: `podman-compose` 1.6.0 has no `ls`
#     subcommand, so plain `ps` is the probe every provider
#     implements;
#   - a provider binary on PATH (docker-compose / podman-compose)
#     does NOT select an engine either;
#   - an explicit COMPOSE wins untouched;
#   - the podman keep-id override is loaded for every podman
#     spelling (`podman compose`, `/usr/bin/podman compose`,
#     `podman-compose`) and never for a Docker override;
#   - a standalone `docker-compose` is a live engine too: it answers
#     the probe, provisions (without keep-id) and fails fast when
#     dead, like the standalone `podman-compose`;
#   - provision records the resolved engine per project, teardown
#     reuses the record, and both teardown and the fixture refuse
#     when the stack lives on the other engine instead of acting on
#     an empty project;
#   - the project listing is all containers, running or stopped
#     (`ps -a -q`, falling back to `ps -q` only for providers whose
#     diagnostic matches a specific rejection form with `-a` in the
#     rejected-argument position; a transient failure fails instead
#     of trusting the running-only listing (gh-1259), even when the
#     stderr merely contains a matched word such as `unrecognized`
#     (gh-1260), or the word and the flag on different lines, or
#     both on one line with the flag only in an echoed command, or
#     the flag only as a prefix of a longer argument (`-a-long`, `-a.foo`,
#     `another`);
#     the fixture's per-service check
#     is an exec probe, because `ps -q <service>` is rejected by
#     podman-compose and its `ps -q` lists stopped containers too.
#
# Run from anywhere: bash tests/live/test_compose_engine.sh
# No real podman/docker/curl is invoked: stub engines answer
# `ls`/`version`/`ps`/`up`/`down`/`exec` from STUB_* env vars, and a
# stub curl answers the fixture's PUTs and buildinfo/buildconfig
# reads. The fake OBS checkout is a bare git repo with src/api so
# provision.sh never clones.
#
# The end-to-end scenarios run the real provision.sh / teardown.sh /
# provision-fixture.sh, so they write the real per-project record
# files under tests/live/.compose-engine-<project> for the test
# projects (COMPOSE_PROJECT_NAME is always geectl-live-test-*, never
# a real stack name); the trap removes them again.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
LIVE_DIR="$REPO_ROOT/tests/live"
HELPER="$LIVE_DIR/compose-engine.sh"
PROVISION_SH="$LIVE_DIR/provision.sh"
TEARDOWN_SH="$LIVE_DIR/teardown.sh"
FIXTURE_SH="$REPO_ROOT/tests/local_build_e2e/provision-fixture.sh"

TEMP_ROOT="$(mktemp -d)"
STUBS="$TEMP_ROOT/stubs"
SCENARIO_DIR="$TEMP_ROOT/scenario"
mkdir -p "$STUBS" "$SCENARIO_DIR"
CALL_LOG="$SCENARIO_DIR/call.log"
: > "$CALL_LOG"

FAILURES=0
SCENARIOS=0

cleanup() {
    # Remove the test projects' record files from the real tests/live.
    rm -f "$LIVE_DIR"/.compose-engine-geectl-live-test-*
    chmod -R u+w "$TEMP_ROOT" 2>/dev/null || true
    rm -rf "$TEMP_ROOT"
}
trap cleanup EXIT

scenario() {
    SCENARIOS=$((SCENARIOS + 1))
    echo "--- scenario: $1"
}

fail() {
    FAILURES=$((FAILURES + 1))
    echo "FAIL: $1" >&2
}

expect_eq() {
    local got="$1" want="$2" label="$3"
    if [ "$got" != "$want" ]; then
        fail "$label: got '$got', want '$want'"
    fi
}

expect_contains() {
    local haystack="$1" needle="$2" label="$3"
    case "$haystack" in
        *"$needle"*) ;;
        *) fail "$label: '$haystack' does not contain '$needle'" ;;
    esac
}

expect_not_contains() {
    local haystack="$1" needle="$2" label="$3"
    case "$haystack" in
        *"$needle"*) fail "$label: '$haystack' contains '$needle'" ;;
    esac
}

# Reset every per-scenario knob to a fail-closed default, then the
# scenario sets the ones it needs. Call at the start of each scenario.
reset_scenario_env() {
    unset COMPOSE CONTAINER
    # The real gitea provision runs in Part C: ambient GITEA_*
    # state must not retarget it, and its token file is the
    # scenario's, never the developer's real default token.
    unset GITEA_CONTAINER_NAME GITEA_VOLUME_NAME GITEA_USER \
        GITEA_PASSWORD GITEA_EMAIL GITEA_NETWORK GITEA_PORT
    export GITEA_TOKEN_FILE="$SCENARIO_DIR/.gitea-token"
    # Same for the other ambient inputs the real live/gitea/
    # fixture scripts read: GITHUB_ENV would collect stub
    # credentials into the CI environment, a garbage timeout
    # would fail scenarios for an ambient reason, and daemon
    # overrides would retarget the stubbed runtimes.
    unset GITHUB_ENV READINESS_TIMEOUT_SECONDS \
        PROVISION_LOCK_TIMEOUT_SECONDS LIVE_WORKER LIVE_ENABLE_DOD \
        LIVE_CACHE DOD_CACHE DOD_CACHE_DIR FRONTEND_PORT \
        OBS_BUILD_VERSION OBS_REPO FIXTURE_ARCH \
        FIXTURE_POLL_TIMEOUT_SECONDS \
        FIXTURE_DOD_RECHECK_TIMEOUT_SECONDS \
        GEECTL_LIVE_OBS_USERNAME GEECTL_LIVE_OBS_PASSWORD \
        DOCKER_HOST CONTAINER_HOST DOCKER_CONTEXT \
        CONTAINER_CONNECTION
    export STUB_PODMAN_PS_EXIT=1 STUB_PODMAN_VERSION=1
    export STUB_DOCKER_PS_EXIT=1 STUB_DOCKER_VERSION=1
    export STUB_PODMAN_PS="$SCENARIO_DIR/podman.ps"
    export STUB_DOCKER_PS="$SCENARIO_DIR/docker.ps"
    export STUB_PODMAN_PS_ALL="$SCENARIO_DIR/podman.ps-all"
    export STUB_DOCKER_PS_ALL="$SCENARIO_DIR/docker.ps-all"
    export STUB_PODMANCOMPOSE_PS="$SCENARIO_DIR/podman-compose.ps"
    export STUB_DOCKERCOMPOSE_PS="$SCENARIO_DIR/docker-compose.ps"
    export STUB_DOCKERCOMPOSE_PS_ALL="$SCENARIO_DIR/docker-compose.ps-all"
    : > "$STUB_PODMAN_PS"; : > "$STUB_DOCKER_PS"
    : > "$STUB_PODMAN_PS_ALL"; : > "$STUB_DOCKER_PS_ALL"
    : > "$STUB_PODMANCOMPOSE_PS"
    : > "$STUB_DOCKERCOMPOSE_PS"; : > "$STUB_DOCKERCOMPOSE_PS_ALL"
    export STUB_PODMAN_EXEC_EXIT=0 STUB_DOCKER_EXEC_EXIT=0
    export STUB_PODMANCOMPOSE_EXEC_EXIT=0
    export STUB_PODMANCOMPOSE_PS_EXIT=0
    export STUB_DOCKERCOMPOSE_EXEC_EXIT=0
    export STUB_DOCKERCOMPOSE_PS_EXIT=0
    # The -a exit code defaults to the plain one in the stub, so a
    # scenario that forced a failure (A10f) must not leak into the
    # next one: unset it here.
    unset STUB_PODMAN_PS_ALL_EXIT STUB_DOCKER_PS_ALL_EXIT STUB_DOCKERCOMPOSE_PS_ALL_EXIT
    unset STUB_PODMAN_PS_ALL_ERR STUB_DOCKER_PS_ALL_ERR
    export STUB_PODMAN_CONTAINERS="$SCENARIO_DIR/podman.containers"
    export STUB_DOCKER_CONTAINERS="$SCENARIO_DIR/docker.containers"
    export STUB_PODMAN_VOLUMES="$SCENARIO_DIR/podman.volumes"
    export STUB_DOCKER_VOLUMES="$SCENARIO_DIR/docker.volumes"
    : > "$STUB_PODMAN_CONTAINERS"; : > "$STUB_DOCKER_CONTAINERS"
    : > "$STUB_PODMAN_VOLUMES"; : > "$STUB_DOCKER_VOLUMES"
    unset STUB_PODMAN_CONTAINER_LS_EXIT STUB_DOCKER_CONTAINER_LS_EXIT
    unset STUB_PODMAN_VOLUME_LS_EXIT STUB_DOCKER_VOLUME_LS_EXIT
    unset STUB_PODMAN_INFO_EXIT STUB_DOCKER_INFO_EXIT
    : > "$CALL_LOG"
    rm -f "$SCENARIO_DIR/cookie.count"
    rm -f "$LIVE_DIR"/.compose-engine-geectl-live-test-*
    rm -f "$GITEA_TOKEN_FILE"
    rm -f "$STUBS/docker-compose" "$STUBS/podman-compose"
    export SCENARIO_DIR CALL_LOG
}

# --- Stub engines -----------------------------------------------------
# One stub per engine; behaviour is driven by STUB_* env vars so each
# scenario can dial the exact failure it wants to prove.
#   STUB_<ENGINE>_PS_EXIT / _VERSION: exit code of `compose ps` / `version`
#   STUB_<ENGINE>_PS: file whose contents `compose ps` prints
#   STUB_<ENGINE>_PS_ALL(_EXIT): file / exit code for `compose ps -a`
#   STUB_<ENGINE>_PS_ALL_ERR: stderr for `compose ps -a`, so a
#     scenario can model a provider rejecting `-a` (or a transient
#     failure) with the exact diagnostic the helper must judge.
#   STUB_<ENGINE>_EXEC_EXIT: exit code of `compose exec -T <service> <cmd>`
#   STUB_<STANDALONE>_PS(_ALL)(_EXIT) / _EXEC_EXIT: the same knobs
#   for the standalone stubs (STUB_PODMANCOMPOSE_* / STUB_DOCKERCOMPOSE_*).
#   STUB_<ENGINE>_ENGINE_PS_EXIT: exit code of bare `<engine> ps -q`
#     (the in-use listing provision.sh runs against the engine
#     directly, not through compose; defaults to 0 — the compose
#     probe's exit code must not decide it, see B4)
#   STUB_<ENGINE>_ENGINE_PS: file whose contents bare `ps -q` prints
#   STUB_<ENGINE>_INSPECT_LABEL: checkout path the label inspect
#     answers (default `<no value>`, i.e. no label)
#   STUB_<ENGINE>_INSPECT_MOUNT: /obs bind source the mounts inspect
#     answers as one NUL-terminated record (default: none)
#   STUB_<ENGINE>_INSPECT_EXIT: exit code of bare `inspect`
#   STUB_<ENGINE>_CONTAINERS / _VOLUMES: files whose contents
#     `container ls -a` / `volume ls` print (one name per line;
#     empty by default, i.e. no stale instance)
#   STUB_<ENGINE>_CONTAINER_LS_EXIT / _VOLUME_LS_EXIT / _INFO_EXIT:
#     exit codes of those listings and of bare `info` (default 0)
# (The stub engines answer `ls` too, but no script probes with it:
# `ls` is not implemented by every provider the scripts support.)
# `compose exec -T <service> <cmd>` answers the commands the live
# scripts use: `date +%s` returns a fixed epoch, the doddata cookie
# advances on the second read (so a recheck lands), everything else
# (mysqladmin ping, ruby probe, tee) exits 0. All other compose
# subcommands log and exit 0.
write_stub_engine() {
    local engine="$1" upper="$2"
    cat > "$STUBS/$engine" <<EOF
#!/usr/bin/env bash
# Stub $engine for test_compose_engine.sh; see the test header.
set -uo pipefail
log() { printf '%s %s\n' "$engine" "\$*" >> "\${CALL_LOG:-/dev/null}"; }
case "\${1:-}" in
    compose)
        shift
        log "compose \$*"
        while [ "\${1:-}" = "-f" ] && [ \$# -ge 2 ]; do shift 2; done
        case "\${1:-}" in
            ls) exit "\${STUB_${upper}_LS:-1}" ;;
            version)
                printf 'Docker Compose version 5.8.1\n'
                exit "\${STUB_${upper}_VERSION:-0}"
                ;;
            ps)
                # ps -a lists all containers (running and stopped);
                # plain ps lists the running ones. The exit code of
                # the -a listing defaults to the plain one, so a
                # scenario dials the listing with STUB_*_PS_EXIT and
                # only sets STUB_*_PS_ALL_EXIT to force a failure.
                case "\$*" in
                    *-a*)
                        a_err="\${STUB_${upper}_PS_ALL_ERR:-}"
                        if [ -n "\$a_err" ]; then printf '%s\n' "\$a_err" >&2; fi
                        cat "\${STUB_${upper}_PS_ALL:-/dev/null}" 2>/dev/null || true
                        exit "\${STUB_${upper}_PS_ALL_EXIT:-\${STUB_${upper}_PS_EXIT:-0}}"
                        ;;
                    *)
                        cat "\${STUB_${upper}_PS:-/dev/null}" 2>/dev/null || true
                        exit "\${STUB_${upper}_PS_EXIT:-0}"
                        ;;
                esac
                ;;
            exec)
                shift
                args=("\$@")
                # An empty service is not a container: real engines
                # reject exec with no service, so the probe fails
                # instead of answering for nothing.
                if [ "\${args[0]:-}" = "-T" ] && [ -z "\${args[1]:-}" ]; then exit 1; fi
                cmd="\${args[*]:2}"
                case "\$cmd" in
                    "date +%s") printf '1000\n' ;;
                    *doddata.cookie*)
                        count_file="\${SCENARIO_DIR:-/tmp}/cookie.count"
                        n="\$(cat "\$count_file" 2>/dev/null || echo 0)"
                        n=\$((n + 1))
                        printf '%s\n' "\$n" > "\$count_file"
                        if [ "\$n" -le 1 ]; then printf '1000\n'; else printf '1001\n'; fi
                        ;;
                    *) : ;;
                esac
                exit "\${STUB_${upper}_EXEC_EXIT:-0}"
                ;;
            *) : ;;
        esac
        ;;
    pull|run|stop|rm|logs)
        log "\$*"
        ;;
    container)
        # `container ls -a --format ...`: the list-based existence
        # check in the gitea scripts. Names come from
        # STUB_<ENGINE>_CONTAINERS; a forced exit models an
        # unreachable engine, which must refuse, never read as
        # "no stale instance".
        log "\$*"
        case "\${2:-}" in
            ls)
                cat "\${STUB_${upper}_CONTAINERS:-/dev/null}" 2>/dev/null || true
                exit "\${STUB_${upper}_CONTAINER_LS_EXIT:-0}"
                ;;
            *)
                echo "stub $engine: unexpected arguments: \$*" >&2
                exit 1
                ;;
        esac
        ;;
    volume)
        log "\$*"
        case "\${2:-}" in
            ls)
                cat "\${STUB_${upper}_VOLUMES:-/dev/null}" 2>/dev/null || true
                exit "\${STUB_${upper}_VOLUME_LS_EXIT:-0}"
                ;;
            *) : ;;
        esac
        ;;
    info)
        log "\$*"
        exit "\${STUB_${upper}_INFO_EXIT:-0}"
        ;;
    network)
        shift
        log "network \$*"
        case "\${1:-}" in
            inspect) exit "\${STUB_NETWORK_EXISTS:-0}" ;;
            *) : ;;
        esac
        ;;
    exec)
        shift
        log "exec \$*"
        case "\$*" in
            *generate-access-token*) printf 'Access token was successfully created: testtoken1234567890\n' ;;
        esac
        ;;
    ps)
        # Bare <engine> ps -q: the in-use listing provision.sh runs
        # against the engine directly (not through compose). Its exit
        # code is separate from the compose probe's: a failed compose
        # probe must not fail this listing (B4).
        log "\$*"
        cat "\${STUB_${upper}_ENGINE_PS:-/dev/null}" 2>/dev/null || true
        exit "\${STUB_${upper}_ENGINE_PS_EXIT:-0}"
        ;;
    inspect)
        # Bare <engine> inspect: teardown's label and mounts
        # verification. The label query answers the checkout the
        # container was started from; the mounts query answers one
        # /obs bind source as a single NUL-terminated record.
        log "\$*"
        case "\$*" in
            *Config.Labels*) printf '%s\n' "\${STUB_${upper}_INSPECT_LABEL:-<no value>}" ;;
            *.Mounts*)
                if [ -n "\${STUB_${upper}_INSPECT_MOUNT:-}" ]; then
                    printf '%s\0' "\${STUB_${upper}_INSPECT_MOUNT}"
                fi
                ;;
        esac
        exit "\${STUB_${upper}_INSPECT_EXIT:-0}"
        ;;
    *)
        echo "stub $engine: unexpected arguments: \$*" >&2
        exit 1
        ;;
esac
EOF
    chmod +x "$STUBS/$engine"
}
write_stub_engine podman PODMAN
write_stub_engine docker DOCKER

# Stub provider binaries: their mere presence on PATH must not select
# an engine. Created per scenario by make_provider; absent by default.
make_provider() {
    cat > "$STUBS/$1" <<'EOF'
#!/usr/bin/env bash
printf 'Docker Compose version 5.8.1\n'
EOF
    chmod +x "$STUBS/$1"
}

# Standalone podman-compose stub: models the real 1.6.0 binary —
# no `ls` subcommand (main gained one after 1.6.0), `ps` takes no
# service argument and no `-a` flag and lists stopped containers
# too, `exec -T` answers per service. `ps` and the provisioning
# subcommands answer. Created per scenario by
# make_standalone_podman_compose; absent by default
# (reset_scenario_env removes it).
make_standalone_podman_compose() {
    cat > "$STUBS/podman-compose" <<'EOF'
#!/usr/bin/env bash
# Standalone podman-compose stub for test_compose_engine.sh.
# Models 1.6.0: no `ls`; `ps` rejects `-a` and service arguments
# and lists stopped containers too; `exec` answers per service.
# Logs calls like the CLI stubs (CALL_LOG).
set -uo pipefail
log() { printf '%s %s\n' "podman-compose" "$*" >> "${CALL_LOG:-/dev/null}"; }
# Log the full argv first (like the CLI stubs): the -f files are part
# of the call the scenarios assert on.
log "$*"
while [ "${1:-}" = "-f" ] && [ $# -ge 2 ]; do shift 2; done
case "${1:-}" in
    ls) echo "podman-compose: unknown subcommand: ls" >&2; exit 1 ;;
    ps)
        # Plain `ps -q` lists every container of the project,
        # stopped ones included; `-a` and service arguments are
        # rejected by the real binary.
        case "$*" in
            "ps -q"|"ps --quiet"|"ps")
                cat "${STUB_PODMANCOMPOSE_PS:-/dev/null}" 2>/dev/null || true
                exit "${STUB_PODMANCOMPOSE_PS_EXIT:-0}" ;;
            *)
                echo "podman-compose: error: unrecognized arguments: -a" >&2; exit 2 ;;
        esac
        ;;
    exec)
        # An empty service is not a container: the real binary
        # rejects `exec` with no service.
        if [ "${2:-}" = "-T" ] && [ -z "${3:-}" ]; then exit 1; fi
        exit "${STUB_PODMANCOMPOSE_EXEC_EXIT:-0}" ;;
    version) printf 'podman-compose version 1.6.0\n'; exit 0 ;;
    # A standalone provider has no engine-only subcommands: inspect
    # and volume are engine commands, not compose subcommands, so
    # reaching them here means the caller used the provider binary
    # instead of the native engine — fail loudly, never answer.
    inspect|volume) echo "podman-compose: unknown subcommand: $1" >&2; exit 1 ;;
    *) : ;;
esac
EOF
    chmod +x "$STUBS/podman-compose"
}

# Standalone docker-compose stub: models the real binary — `ls`
# lists projects; `ps -a` lists all containers, plain `ps` the
# running ones; `exec -T` answers per service. `ps` and the
# provisioning subcommands answer. Created per scenario by
# make_standalone_docker_compose; absent by default
# (reset_scenario_env removes it).
make_standalone_docker_compose() {
    cat > "$STUBS/docker-compose" <<'EOF'
#!/usr/bin/env bash
# Standalone docker-compose stub for test_compose_engine.sh.
# Models the real binary: `ls` lists projects; `ps -a` lists all
# containers, plain `ps` the running ones; `exec` answers per service.
# Logs calls like the CLI stubs (CALL_LOG).
set -uo pipefail
log() { printf '%s %s\n' "docker-compose" "$*" >> "${CALL_LOG:-/dev/null}"; }
# Log the full argv first (like the CLI stubs): the -f files are part
# of the call the scenarios assert on.
log "$*"
while [ "${1:-}" = "-f" ] && [ $# -ge 2 ]; do shift 2; done
case "${1:-}" in
    ls)
        # v2 lists projects; print the table header like the real binary.
        printf 'NAME\tSTATUS\tCONFIG FILES\n'
        exit 0
        ;;
    ps)
        # `ps -a` lists all containers (running and stopped);
        # plain `ps` lists the running ones. The exit code of
        # the -a listing defaults to the plain one, so a
        # scenario dials the listing with STUB_DOCKERCOMPOSE_PS_EXIT
        # and only sets STUB_DOCKERCOMPOSE_PS_ALL_EXIT to force a
        # failure.
        case "$*" in
            *-a*)
                cat "${STUB_DOCKERCOMPOSE_PS_ALL:-/dev/null}" 2>/dev/null || true
                exit "${STUB_DOCKERCOMPOSE_PS_ALL_EXIT:-${STUB_DOCKERCOMPOSE_PS_EXIT:-0}}"
                ;;
            *)
                cat "${STUB_DOCKERCOMPOSE_PS:-/dev/null}" 2>/dev/null || true
                exit "${STUB_DOCKERCOMPOSE_PS_EXIT:-0}"
                ;;
        esac
        ;;
    exec)
        # An empty service is not a container: the real binary
        # rejects `exec` with no service.
        if [ "${2:-}" = "-T" ] && [ -z "${3:-}" ]; then exit 1; fi
        exit "${STUB_DOCKERCOMPOSE_EXEC_EXIT:-0}" ;;
    version) printf 'Docker Compose version 2.39.0\n'; exit 0 ;;
    *) : ;;
esac
EOF
    chmod +x "$STUBS/docker-compose"
}

# Stub curl: PUTs consume stdin and succeed; a buildinfo read returns
# a resolved <bdep> body; a buildconfig read succeeds; -w prints 200;
# a file:// download copies the local fixture directly, so no real
# curl runs and the suite depends neither on where curl lives on
# PATH nor on the fixture file's name.
cat > "$STUBS/curl" <<'EOF'
#!/usr/bin/env bash
# Stub curl for test_compose_engine.sh; see the test header.
set -uo pipefail
body=""
outfile=""
file_url=""
want_code=0
prev=""
for arg in "$@"; do
    case "$prev" in
        -o) outfile="$arg"; prev="" ;;
        -w) want_code=1; prev="" ;;
        *) case "$arg" in
            -o|-w) prev="$arg" ;;
            file://*) file_url="$arg" ;;
            *_buildinfo*) body='<buildinfo><bdep name="x"/></buildinfo>' ;;
        esac ;;
    esac
done
if [ -n "$file_url" ]; then
    if [ -z "$outfile" ] || ! cp "${file_url#file://}" "$outfile"; then
        echo "stub curl: cannot copy $file_url to ${outfile:-<no -o target>}" >&2
        exit 22
    fi
    exit 0
fi
case "$*" in
    *"@-"*) [ -t 0 ] || cat >/dev/null ;;
esac
if [ -n "$outfile" ]; then
    printf '%s' "$body" > "$outfile"
fi
if [ "$want_code" -eq 1 ]; then
    printf '200'
fi
exit 0
EOF
chmod +x "$STUBS/curl"

# Stubs first on PATH: every compose/curl call in the scenarios below
# hits the stubs, never a real engine.
export PATH="$STUBS:$PATH"

# The helper under test.
# shellcheck source=compose-engine.sh
. "$HELPER"

# --- Part A: helper unit tests ----------------------------------------

scenario "A1 podman probe answers, docker answers -> podman"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0
expect_eq "$(resolve_compose_command "$LIVE_DIR/docker-compose.yml")" "podman compose" "A1 resolve"

scenario "A2 podman version ok but probe fails, docker answers -> docker"
# A plugin-only provider prints its
# version without reaching the Podman socket, so `version` must not
# select podman; the failed probe must fall through to docker.
reset_scenario_env
export STUB_PODMAN_PS_EXIT=1 STUB_PODMAN_VERSION=0 STUB_DOCKER_PS_EXIT=0
expect_eq "$(resolve_compose_command "$LIVE_DIR/docker-compose.yml")" "docker compose" "A2 resolve"

scenario "A3 docker-compose on PATH, podman probe fails -> docker"
# A provider binary on PATH proves nothing about the engine: with
# podman's probe failing it must not short-circuit to podman.
reset_scenario_env
make_provider docker-compose
export STUB_PODMAN_PS_EXIT=1 STUB_DOCKER_PS_EXIT=0
expect_eq "$(resolve_compose_command "$LIVE_DIR/docker-compose.yml")" "docker compose" "A3 resolve"

scenario "A4 podman-compose on PATH, no engine answers -> docker fallback"
reset_scenario_env
make_provider podman-compose
export STUB_PODMAN_PS_EXIT=1 STUB_DOCKER_PS_EXIT=1
expect_eq "$(resolve_compose_command "$LIVE_DIR/docker-compose.yml")" "docker compose" "A4 resolve"

scenario "A5 no engine answers, no provider on PATH -> docker fallback"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=1 STUB_DOCKER_PS_EXIT=1
expect_eq "$(resolve_compose_command "$LIVE_DIR/docker-compose.yml")" "docker compose" "A5 resolve"

scenario "A6 explicit COMPOSE wins untouched"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0
COMPOSE="docker compose"
expect_eq "$(resolve_compose_command "$LIVE_DIR/docker-compose.yml")" "docker compose" "A6a explicit docker"
COMPOSE="/usr/bin/podman compose"
expect_eq "$(resolve_compose_command "$LIVE_DIR/docker-compose.yml")" "/usr/bin/podman compose" "A6b explicit podman path"

scenario "A7 keep-id decision matches the executable basename"
# podman spellings get the override; docker spellings do not.
for cmd in "podman compose" "/usr/bin/podman compose" "podman-compose"; do
    compose_is_podman "$cmd" || fail "A7 '$cmd' should count as podman"
done
for cmd in "docker compose" "/usr/bin/docker compose" "docker-compose"; do
    if compose_is_podman "$cmd"; then
        fail "A7 '$cmd' should not count as podman"
    fi
done
expect_eq "$(compose_engine "podman compose")" "podman" "A7a engine podman"
expect_eq "$(compose_engine "/usr/bin/podman compose")" "podman" "A7b engine podman path"
expect_eq "$(compose_engine "podman-compose")" "podman" "A7c engine podman-compose"
expect_eq "$(compose_engine "docker compose")" "docker" "A7d engine docker"
expect_eq "$(compose_engine "/usr/bin/docker compose")" "docker" "A7e engine docker path"
expect_eq "$(compose_engine "docker-compose")" "docker" "A7f engine docker-compose"

scenario "A9 inspect command is the native engine, never the provider"
# inspect is an engine command, not a compose subcommand: the
# command for it drops the trailing "compose" word (flags kept),
# and a standalone provider binary (podman-compose) maps to its
# native engine — it has no inspect subcommand of its own.
expect_eq "$(compose_inspect_command "podman compose")" "podman" "A9a podman compose"
expect_eq "$(compose_inspect_command "docker --context work compose")" "docker --context work" "A9b docker context flags"
expect_eq "$(compose_inspect_command "podman-compose")" "podman" "A9c standalone podman-compose"
expect_eq "$(compose_inspect_command "docker-compose")" "docker" "A9d standalone docker-compose"
expect_eq "$(compose_inspect_command "/usr/bin/podman compose")" "/usr/bin/podman" "A9e podman path"
expect_eq "$(compose_inspect_command "/usr/bin/podman-compose")" "/usr/bin/podman" "A9f standalone podman-compose path"
expect_eq "$(compose_inspect_command "podman")" "podman" "A9g bare engine"
if compose_inspect_command "" >/dev/null 2>&1; then
    fail "A9h empty input must fail"
fi

scenario "A8 record and read back per project"
reset_scenario_env
export COMPOSE_PROJECT_NAME=geectl-live-test-a8
record_compose_engine "$LIVE_DIR" "podman compose"
expect_eq "$(recorded_compose_engine "$LIVE_DIR")" "podman compose" "A8a read back"
export COMPOSE_PROJECT_NAME=geectl-live-test-other
if recorded_compose_engine "$LIVE_DIR" >/dev/null 2>&1; then
    fail "A8b other project must have no record"
fi
export COMPOSE_PROJECT_NAME=geectl-live-test-a8
record_compose_engine "$LIVE_DIR" "docker compose"
expect_eq "$(recorded_compose_engine "$LIVE_DIR")" "docker compose" "A8c overwrite"
: > "$(compose_engine_state_file "$LIVE_DIR")"
if recorded_compose_engine "$LIVE_DIR" >/dev/null 2>&1; then
    fail "A8d empty record must not read back"
fi

scenario "A9 other-engine command"
expect_eq "$(other_engine_command "podman compose")" "docker compose" "A9a podman->docker"
expect_eq "$(other_engine_command "docker compose")" "podman compose" "A9b docker->podman"
expect_eq "$(other_engine_command "/usr/bin/podman compose")" "docker compose" "A9c podman path->docker"
expect_eq "$(other_engine_command "podman-compose")" "docker compose" "A9d podman-compose->docker"

scenario "A10 project container listing is all containers"
# The listing is running-or-stopped on every provider: docker via
# `ps -a -q`, podman-compose via plain `ps -q` (it rejects `-a`
# and a service argument, and lists stopped containers too).
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0
printf 'abc123\n' > "$STUB_DOCKER_PS_ALL"
expect_eq "$(compose_project_containers "docker compose" "$LIVE_DIR/docker-compose.yml")" "abc123" "A10a docker -a lists"
expect_eq "$(compose_project_containers "podman compose" "$LIVE_DIR/docker-compose.yml")" "" "A10b podman empty"
printf 'def456\n' > "$STUB_PODMAN_PS_ALL"
expect_eq "$(compose_project_containers "podman compose" "$LIVE_DIR/docker-compose.yml")" "def456" "A10c podman -a lists"
# A missing engine fails the listing: no listing ever succeeded,
# so there is nothing trustworthy to report. Teardown tells a
# missing binary apart before calling, with the `command -v` and
# `--help` probes, and refuses on a failed listing for its own
# engine; a present engine that fails to list still fails, see
# A18 and A10h.
if out="$(compose_project_containers "no-such-engine compose" "$LIVE_DIR/docker-compose.yml" 2>/dev/null)"; then
    fail "A10d a missing engine must fail the listing"
fi
expect_eq "$out" "" "A10d missing engine prints nothing"
# A service argument is no longer accepted: the listing cannot
# prove one service is up (podman-compose rejects it), so the
# helper refuses it loudly instead of silently ignoring it.
if compose_project_containers "docker compose" "$LIVE_DIR/docker-compose.yml" backend >/dev/null 2>&1; then
    fail "A10e a service argument must fail"
fi
# When `ps -a` fails because a podman-family provider rejects the
# flag, the helper falls back to plain `ps`: that is the
# all-containers listing under podman-compose (and under `podman
# compose` when the provider behind it is podman-compose-like). A
# docker-family provider never falls back — its plain listing is
# running-only (see A28). The rejection must match a specific form
# with `-a` in the rejected-argument position (here cobra's quoted
# 'a'); a bare diagnostic word does not fall back (A19/A20/A21).
export STUB_PODMAN_PS_ALL_EXIT=1
export STUB_PODMAN_PS_ALL_ERR="unknown shorthand flag: 'a' in -a"
printf 'fed789\n' > "$STUB_PODMAN_PS"
expect_eq "$(compose_project_containers "podman compose" "$LIVE_DIR/docker-compose.yml")" "fed789" "A10f -a failure falls back to ps"
expect_contains "$(cat "$CALL_LOG")" "podman compose -f $LIVE_DIR/docker-compose.yml ps -a -q" "A10f tried -a first"
expect_contains "$(cat "$CALL_LOG")" "podman compose -f $LIVE_DIR/docker-compose.yml ps -q" "A10f fell back to -q"
# Standalone podman-compose: `-a` is rejected, plain `ps -q`
# lists every container, stopped ones included.
make_standalone_podman_compose
printf 'c0ffee\n' > "$STUB_PODMANCOMPOSE_PS"
expect_eq "$(compose_project_containers "podman-compose" "$LIVE_DIR/docker-compose.yml")" "c0ffee" "A10g podman-compose lists all"
# Both listings failing with the engine answering neither is a
# failed listing, not an empty project: a present provider that
# fails to list must refuse, exactly like a transient failure
# (see A18). The all-listing stderr is cleared here so this is a
# plain neither-answers failure, not a rejection fallback. (An
# earlier both-fail-returns-1 reddened CI on 6cf45fe and 17e9f30
# because then the helper was the only thing telling a missing
# provider apart. Teardown now probes the provider with `--help`
# before calling, so a missing provider never reaches the helper
# -- see scenario_other_engine_no_provider in test_teardown.sh --
# and when the listing fails on a podman other-engine it proves
# emptiness from podman storage instead: the runner's podman
# discovers the docker-compose plugin, so `--help` passes there,
# but no socket answers, so both listings fail -- see
# scenario_other_engine_podman_storage_empty in test_teardown.sh.
# CI pins `docker compose`, so its other engine is podman compose.)
export STUB_DOCKER_PS_EXIT=1 STUB_DOCKER_PS_ALL_EXIT=1
unset STUB_DOCKER_PS_ALL_ERR
: > "$STUB_DOCKER_PS"; : > "$STUB_DOCKER_PS_ALL"
if out="$(compose_project_containers "docker compose" "$LIVE_DIR/docker-compose.yml" 2>/dev/null)"; then
    fail "A10h both listings failing must fail the listing"
fi
expect_eq "$out" "" "A10h both listings failing prints nothing"
# A podman-family provider that rejects `-a` and then fails the
# plain fallback has no successful listing either: it fails, like
# the both-failures case above -- the fallback succeeding is what
# makes the `-a` rejection survivable (see A10f/A24/A25).
export STUB_PODMAN_PS_ALL_EXIT=1 STUB_PODMAN_PS_EXIT=1
export STUB_PODMAN_PS_ALL_ERR="unknown shorthand flag: 'a' in -a"
if out="$(compose_project_containers "podman compose" "$LIVE_DIR/docker-compose.yml" 2>/dev/null)"; then
    fail "A10i -a rejection with a failing fallback must fail the listing"
fi
expect_eq "$out" "" "A10i no output on failure"

scenario "A18 transient all-listing failure fails instead of trusting the running-only listing"
reset_scenario_env
export STUB_DOCKER_PS_EXIT=0 STUB_DOCKER_PS_ALL_EXIT=1
export STUB_DOCKER_PS_ALL_ERR="Cannot connect to the Docker daemon"
# The running-only listing answers with a container, so a fallback
# would have returned it as if it were the whole project.
printf 'run999\n' > "$STUB_DOCKER_PS"
if out="$(compose_project_containers "docker compose" "$LIVE_DIR/docker-compose.yml" 2>/dev/null)"; then
    fail "A18 transient failure must fail"
fi
expect_eq "$out" "" "A18 no output on failure"

scenario "A19 unrelated stderr matching a bare word is transient, not a -a rejection"
reset_scenario_env
export STUB_DOCKER_PS_EXIT=0 STUB_DOCKER_PS_ALL_EXIT=1
export STUB_DOCKER_PS_ALL_ERR="unrecognized response from daemon"
# The plain listing answers empty, so the old bare-word match would
# have fallen back to it and reported an empty project while the
# stopped state stayed unknown.
if out="$(compose_project_containers "docker compose" "$LIVE_DIR/docker-compose.yml" 2>/dev/null)"; then
    fail "A19 unrelated stderr must fail"
fi
expect_eq "$out" "" "A19 no output on failure"
expect_contains "$(cat "$CALL_LOG")" "docker compose -f $LIVE_DIR/docker-compose.yml ps -a -q" "A19 tried -a first"

scenario "A20 multiline stderr matching on different lines is transient, not a -a rejection"
reset_scenario_env
export STUB_DOCKER_PS_EXIT=0 STUB_DOCKER_PS_ALL_EXIT=1
export STUB_DOCKER_PS_ALL_ERR=$'unrecognized response from daemon\ncommand: compose ps -a -q'
# The diagnostic word is on one line and the `-a` token only on the
# next (the echoed command): no single line ties the rejection to
# the flag, so the old two-grep match would have fallen back to the
# empty plain listing and reported an empty project while the
# stopped state stayed unknown.
if out="$(compose_project_containers "docker compose" "$LIVE_DIR/docker-compose.yml" 2>/dev/null)"; then
    fail "A20 cross-line stderr must fail"
fi
expect_eq "$out" "" "A20 no output on failure"
expect_contains "$(cat "$CALL_LOG")" "docker compose -f $LIVE_DIR/docker-compose.yml ps -a -q" "A20 tried -a first"

scenario "A21 same-line daemon error naming -a only in an echoed command is transient, not a -a rejection"
reset_scenario_env
export STUB_DOCKER_PS_EXIT=0 STUB_DOCKER_PS_ALL_EXIT=1
export STUB_DOCKER_PS_ALL_ERR="unrecognized response from daemon: compose ps -a -q"
# The line carries both the diagnostic word and the `-a` token, but
# the flag sits in the echoed command, not in the rejected-argument
# position: `unrecognized` reports a daemon error, it does not
# reject an option. The plain listing answers empty, so a fallback
# would have reported an empty project while the stopped state
# stayed unknown.
if out="$(compose_project_containers "docker compose" "$LIVE_DIR/docker-compose.yml" 2>/dev/null)"; then
    fail "A21 same-line daemon error must fail"
fi
expect_eq "$out" "" "A21 no output on failure"
expect_contains "$(cat "$CALL_LOG")" "docker compose -f $LIVE_DIR/docker-compose.yml ps -a -q" "A21 tried -a first"

scenario "A22 a longer argument starting with the rejected option is transient, not a -a rejection"
reset_scenario_env
export STUB_DOCKER_PS_EXIT=0 STUB_DOCKER_PS_ALL_EXIT=1
export STUB_DOCKER_PS_ALL_ERR="invalid option -- another"
# `another` starts with `a` but is a different argument: the provider
# never rejected `-a`, so the plain listing answers empty and the
# helper must fail instead of falling back to it.
if out="$(compose_project_containers "docker compose" "$LIVE_DIR/docker-compose.yml" 2>/dev/null)"; then
    fail "A22 prefix argument must fail"
fi
expect_eq "$out" "" "A22 no output on failure"
expect_contains "$(cat "$CALL_LOG")" "docker compose -f $LIVE_DIR/docker-compose.yml ps -a -q" "A22 tried -a first"

scenario "A23 a hyphen-continued flag is transient, not a -a rejection"
reset_scenario_env
export STUB_DOCKER_PS_EXIT=0 STUB_DOCKER_PS_ALL_EXIT=1
export STUB_DOCKER_PS_ALL_ERR="unknown flag: -a-long"
# `-a-long` is a different flag from `-a`: the hyphen continues the
# argument, so the provider never rejected `-a` and the helper must
# fail instead of falling back to the empty plain listing.
if out="$(compose_project_containers "docker compose" "$LIVE_DIR/docker-compose.yml" 2>/dev/null)"; then
    fail "A23 hyphen-continued flag must fail"
fi
expect_eq "$out" "" "A23 no output on failure"
expect_contains "$(cat "$CALL_LOG")" "docker compose -f $LIVE_DIR/docker-compose.yml ps -a -q" "A23 tried -a first"

scenario "A24 podman cobra rejection of -a falls back to the plain listing"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_PODMAN_PS_ALL_EXIT=1
export STUB_PODMAN_PS_ALL_ERR="unknown flag: -a"
printf 'fed790\n' > "$STUB_PODMAN_PS"
expect_eq "$(compose_project_containers "podman compose" "$LIVE_DIR/docker-compose.yml")" "fed790" "A24 -a rejection falls back to ps"
expect_contains "$(cat "$CALL_LOG")" "podman compose -f $LIVE_DIR/docker-compose.yml ps -a -q" "A24 tried -a first"
expect_contains "$(cat "$CALL_LOG")" "podman compose -f $LIVE_DIR/docker-compose.yml ps -q" "A24 fell back to -q"

scenario "A25 podman getopt rejection of -a falls back to the plain listing"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_PODMAN_PS_ALL_EXIT=1
export STUB_PODMAN_PS_ALL_ERR="invalid option -- 'a'"
printf 'fed791\n' > "$STUB_PODMAN_PS"
expect_eq "$(compose_project_containers "podman compose" "$LIVE_DIR/docker-compose.yml")" "fed791" "A25 -a rejection falls back to ps"
expect_contains "$(cat "$CALL_LOG")" "podman compose -f $LIVE_DIR/docker-compose.yml ps -a -q" "A25 tried -a first"
expect_contains "$(cat "$CALL_LOG")" "podman compose -f $LIVE_DIR/docker-compose.yml ps -q" "A25 fell back to -q"

scenario "A26 a dot-continued flag is transient, not a -a rejection"
reset_scenario_env
export STUB_DOCKER_PS_EXIT=0 STUB_DOCKER_PS_ALL_EXIT=1
export STUB_DOCKER_PS_ALL_ERR="unknown flag: -a.foo"
# `-a.foo` is a different argument from `-a`: the dot continues the
# argument, so the provider never rejected `-a` and the helper must
# fail instead of falling back to the empty plain listing.
if out="$(compose_project_containers "docker compose" "$LIVE_DIR/docker-compose.yml" 2>/dev/null)"; then
    fail "A26 dot-continued flag must fail"
fi
expect_eq "$out" "" "A26 no output on failure"
expect_contains "$(cat "$CALL_LOG")" "docker compose -f $LIVE_DIR/docker-compose.yml ps -a -q" "A26 tried -a first"

scenario "A27 mktemp failure fails the listing instead of reporting success"
reset_scenario_env
export STUB_DOCKER_PS_EXIT=1 STUB_DOCKER_PS_ALL_EXIT=1
mkdir -p "$SCENARIO_DIR/broken-mktemp"
printf '#!/bin/sh
exit 1
' > "$SCENARIO_DIR/broken-mktemp/mktemp"
chmod +x "$SCENARIO_DIR/broken-mktemp/mktemp"
# mktemp is checked explicitly: the caller uses the helper in a
# conditional, so errexit cannot be relied on, and an empty
# redirection target would prevent the all-containers probe from
# running — the plain probe failing too would then report success
# for a listing that was never performed.
if out="$(PATH="$SCENARIO_DIR/broken-mktemp:$PATH" compose_project_containers "docker compose" "$LIVE_DIR/docker-compose.yml" 2>/dev/null)"; then
    fail "A27 mktemp failure must fail the listing"
fi
expect_eq "$out" "" "A27 no output on failure"

scenario "A28 a docker rejection of -a does not fall back to the running-only listing"
reset_scenario_env
export STUB_DOCKER_PS_EXIT=0 STUB_DOCKER_PS_ALL_EXIT=1
export STUB_DOCKER_PS_ALL_ERR="unknown flag: -a"
# The plain listing answers with a container, so a fallback would
# have returned it as if it were the whole project — but a
# docker-family plain listing is running-only, so the rejection
# proves nothing about the stopped state and the helper must fail
# instead of falling back to it.
printf 'fed792\n' > "$STUB_DOCKER_PS"
if out="$(compose_project_containers "docker compose" "$LIVE_DIR/docker-compose.yml" 2>/dev/null)"; then
    fail "A28 docker rejection must fail"
fi
expect_eq "$out" "" "A28 no output on failure"
expect_contains "$(cat "$CALL_LOG")" "docker compose -f $LIVE_DIR/docker-compose.yml ps -a -q" "A28 tried -a first"

scenario "A11 podman override bounds keep-id (gh-1252)"
# An unbounded keep-id consumes the whole subuid range, so a second
# --userns=auto stack fails; the bound is pinned here so a later edit
# cannot silently drop it. The bound is a count of mapped uids, not
# a floor under the frontend uid: keep-id maps the invoking user's
# uid 1:1 at any size (see docker-compose.podman.yml).
grep -q 'userns_mode: keep-id:size=1024' "$LIVE_DIR/docker-compose.podman.yml" \
    || fail "A11 override must carry keep-id:size=1024"

# --- Part B: end-to-end provision / teardown / fixture -------------

make_fake_checkout() {
    local dir="$1"
    mkdir -p "$dir/src/api" "$dir/src/backend"
    # The commit must not be empty: git tracks no empty directory.
    : > "$dir/src/api/.gitkeep"
    git -C "$dir" init -q
    # A reused checkout must prove it is the OBS repo and complete:
    # provision.sh refuses a git checkout with a foreign (or no)
    # origin, and one whose HEAD does not resolve — so the fake
    # checkout carries the OBS origin and a commit.
    git -C "$dir" remote add origin https://github.com/openSUSE/open-build-service.git
    git -C "$dir" -c user.name=test -c user.email=test@example.com add -A
    git -C "$dir" -c user.name=test -c user.email=test@example.com -c commit.gpgsign=false commit -qm "fake checkout"
}

# A stub podman reachable by an absolute path, so the
# COMPOSE="/usr/bin/podman compose" spelling can be exercised
# end-to-end without touching the real /usr/bin/podman.
mkdir -p "$TEMP_ROOT/usrbin"
cp "$STUBS/podman" "$TEMP_ROOT/usrbin/podman"
chmod +x "$TEMP_ROOT/usrbin/podman"

# The obs-build release tarball provision.sh installs, as a
# fixture: same shape (top-level dir, Build modules, alpine
# config), served over file:// with its real sha256 through the
# URL/sha256 overrides provision.sh accepts.
mkdir -p "$TEMP_ROOT/pinned-tree-fixture/Build" "$TEMP_ROOT/pinned-tree-fixture/configs"
printf 'fixture\n' > "$TEMP_ROOT/pinned-tree-fixture/Build.pm"
printf 'fixture\n' > "$TEMP_ROOT/pinned-tree-fixture/Build/Apk.pm"
printf 'fixture\n' > "$TEMP_ROOT/pinned-tree-fixture/Build/Apkrepo.pm"
printf 'fixture\n' > "$TEMP_ROOT/pinned-tree-fixture/configs/alpine.conf"
tar -czf "$TEMP_ROOT/pinned-tree-fixture.tar.gz" -C "$TEMP_ROOT" pinned-tree-fixture
if command -v sha256sum >/dev/null 2>&1; then
    FIXTURE_OBS_BUILD_SHA256="$(sha256sum "$TEMP_ROOT/pinned-tree-fixture.tar.gz" | awk '{print $1}')"
else
    FIXTURE_OBS_BUILD_SHA256="$(shasum -a 256 "$TEMP_ROOT/pinned-tree-fixture.tar.gz" | awk '{print $1}')"
fi

run_provision() {
    # $1 = project name; env COMPOSE (optional) and STUB_* already set.
    env OBS_SOURCE_DIR="$SCENARIO_DIR/checkout" \
        OBS_BUILD_TARBALL_URL="file://$TEMP_ROOT/pinned-tree-fixture.tar.gz" \
        OBS_BUILD_TARBALL_SHA256="$FIXTURE_OBS_BUILD_SHA256" \
        COMPOSE_PROJECT_NAME="$1" \
        ${COMPOSE+COMPOSE="$COMPOSE"} \
        bash "$PROVISION_SH" >"$SCENARIO_DIR/prov.out" 2>"$SCENARIO_DIR/prov.err"
}

provision_record() {
    # $1 = project name; reads the record the provision just wrote.
    COMPOSE_PROJECT_NAME="$1" recorded_compose_engine "$LIVE_DIR" 2>/dev/null || echo ""
}

scenario "B1 provision under podman records podman, loads keep-id"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0
make_fake_checkout "$SCENARIO_DIR/checkout"
run_provision geectl-live-test-b1
prov_status=$?
if [ "$prov_status" -ne 0 ]; then
    fail "B1 provision exited $prov_status: $(cat "$SCENARIO_DIR/prov.err")"
fi
expect_eq "$(provision_record geectl-live-test-b1)" "podman compose" "B1 record"
expect_contains "$(cat "$CALL_LOG")" "docker-compose.podman.yml" "B1 keep-id override loaded"

scenario "B2 explicit docker override records docker, never loads keep-id"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0
export COMPOSE="docker compose"
make_fake_checkout "$SCENARIO_DIR/checkout"
run_provision geectl-live-test-b2
prov_status=$?
if [ "$prov_status" -ne 0 ]; then
    fail "B2 provision exited $prov_status: $(cat "$SCENARIO_DIR/prov.err")"
fi
expect_eq "$(provision_record geectl-live-test-b2)" "docker compose" "B2 record"
expect_not_contains "$(cat "$CALL_LOG")" "docker-compose.podman.yml" "B2 keep-id override must not load"

scenario "B3 /usr/bin/podman compose records the path, loads keep-id"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0
export COMPOSE="$TEMP_ROOT/usrbin/podman compose"
make_fake_checkout "$SCENARIO_DIR/checkout"
run_provision geectl-live-test-b3
prov_status=$?
if [ "$prov_status" -ne 0 ]; then
    fail "B3 provision exited $prov_status: $(cat "$SCENARIO_DIR/prov.err")"
fi
expect_eq "$(provision_record geectl-live-test-b3)" "$TEMP_ROOT/usrbin/podman compose" "B3 record"
expect_contains "$(cat "$CALL_LOG")" "docker-compose.podman.yml" "B3 keep-id override loaded"

scenario "B4 podman version ok but probe fails -> docker provision"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=1 STUB_PODMAN_VERSION=0 STUB_DOCKER_PS_EXIT=0
make_fake_checkout "$SCENARIO_DIR/checkout"
run_provision geectl-live-test-b4
prov_status=$?
if [ "$prov_status" -ne 0 ]; then
    fail "B4 provision exited $prov_status: $(cat "$SCENARIO_DIR/prov.err")"
fi
expect_eq "$(provision_record geectl-live-test-b4)" "docker compose" "B4 record"
expect_not_contains "$(cat "$CALL_LOG")" "docker-compose.podman.yml" "B4 keep-id override must not load"

run_teardown() {
    # $1 = project name; env COMPOSE (optional) and STUB_* already set.
    env OBS_SOURCE_DIR="$SCENARIO_DIR/checkout" \
        COMPOSE_PROJECT_NAME="$1" \
        ${COMPOSE+COMPOSE="$COMPOSE"} \
        bash "$TEARDOWN_SH" >"$SCENARIO_DIR/down.out" 2>"$SCENARIO_DIR/down.err"
}

scenario "B5 teardown reuses the recorded engine"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0
# The container proves itself with a label naming this checkout.
export STUB_PODMAN_INSPECT_LABEL="$SCENARIO_DIR/checkout"
# The container is running, so it appears in both listings — and
# teardown verifies through compose_project_containers
# (`ps -a -q` first, which the stub answers from
# STUB_PODMAN_PS_ALL, so it must be listed there too.
printf 'abc123\n' > "$STUB_PODMAN_PS"
printf 'abc123\n' > "$STUB_PODMAN_PS_ALL"
printf 'podman compose\n' > "$LIVE_DIR/.compose-engine-geectl-live-test-b5"
run_teardown geectl-live-test-b5
down_status=$?
if [ "$down_status" -ne 0 ]; then
    fail "B5 teardown exited $down_status: $(cat "$SCENARIO_DIR/down.err")"
fi
expect_contains "$(cat "$CALL_LOG")" "podman compose -f $LIVE_DIR/docker-compose.yml -f $LIVE_DIR/docker-compose.worker.yml down -v" "B5 down ran on podman with the worker override"
expect_contains "$(cat "$SCENARIO_DIR/down.out")" "recorded at provision" "B5 recorded engine announced"

scenario "B6 teardown refuses when the other engine holds the project"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0
printf 'def456\n' > "$STUB_DOCKER_PS_ALL"
run_teardown geectl-live-test-b6
down_status=$?
if [ "$down_status" -eq 0 ]; then
    fail "B6 teardown must refuse, but exited 0"
fi
expect_contains "$(cat "$SCENARIO_DIR/down.err")" "docker compose" "B6 refusal names docker"
expect_not_contains "$(cat "$CALL_LOG")" "down -v" "B6 down must not run"

# A project with no containers cannot be verified against the
# checkout, so teardown refuses instead of running down -v on an
# unverified project name (same rule as test_teardown.sh's `empty`
# scenario: a wrong or stale COMPOSE_PROJECT_NAME must not remove
# another stack's volumes).
scenario "B7 teardown with no containers anywhere refuses without a project to verify"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0
run_teardown geectl-live-test-b7
down_status=$?
if [ "$down_status" -eq 0 ]; then
    fail "B7 teardown must refuse, but exited 0"
fi
expect_contains "$(cat "$SCENARIO_DIR/down.err")" "no containers found" "B7 refusal names the missing containers"
expect_not_contains "$(cat "$CALL_LOG")" "down -v" "B7 down must not run"

run_fixture() {
    # $1 = project name; env COMPOSE (optional) and STUB_* already set.
    env GEECTL_LIVE_URL=http://127.0.0.1:3000 \
        COMPOSE_PROJECT_NAME="$1" \
        ${COMPOSE+COMPOSE="$COMPOSE"} \
        bash "$FIXTURE_SH" >"$SCENARIO_DIR/fix.out" 2>"$SCENARIO_DIR/fix.err"
}

scenario "B8 fixture reuses the recorded engine and completes"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0
printf 'abc123\n' > "$STUB_PODMAN_PS"
printf 'podman compose\n' > "$LIVE_DIR/.compose-engine-geectl-live-test-b8"
run_fixture geectl-live-test-b8
fix_status=$?
if [ "$fix_status" -ne 0 ]; then
    fail "B8 fixture exited $fix_status: $(cat "$SCENARIO_DIR/fix.err")"
fi
expect_contains "$(cat "$SCENARIO_DIR/fix.out")" "is ready" "B8 fixture ready"
expect_contains "$(cat "$CALL_LOG")" "podman compose -f $LIVE_DIR/docker-compose.yml exec -T backend date" "B8 exec went through podman"

scenario "B9 fixture refuses when the backend lives on the other engine"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0
export STUB_PODMAN_EXEC_EXIT=1 STUB_DOCKER_EXEC_EXIT=0
run_fixture geectl-live-test-b9
fix_status=$?
if [ "$fix_status" -eq 0 ]; then
    fail "B9 fixture must refuse, but exited 0"
fi
expect_contains "$(cat "$SCENARIO_DIR/fix.err")" "docker compose" "B9 refusal names docker"
expect_not_contains "$(cat "$CALL_LOG")" "exec -T backend date" "B9 no exec before the refusal"

scenario "A12 engine-answers probe"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0
compose_engine_answers "podman compose" "$LIVE_DIR/docker-compose.yml" || fail "A12a podman answering"
export STUB_PODMAN_PS_EXIT=1
if compose_engine_answers "podman compose" "$LIVE_DIR/docker-compose.yml"; then
    fail "A12b podman dead must not answer"
fi
export STUB_DOCKER_PS_EXIT=0
compose_engine_answers "docker compose" "$LIVE_DIR/docker-compose.yml" || fail "A12c docker answering"

scenario "A13 standalone podman-compose answers the ps probe"
reset_scenario_env
make_standalone_podman_compose
# The stub models 1.6.0, which has no `ls` (main gained one after
# 1.6.0): prove the stub shape, then prove the probe does not need it.
if podman-compose ls >/dev/null 2>&1; then
    fail "A13a podman-compose 1.6.0 must not implement ls"
fi
compose_engine_answers "podman-compose" "$LIVE_DIR/docker-compose.yml" || fail "A13b podman-compose must answer the ps probe"
compose_is_podman "podman-compose" || fail "A13c podman-compose counts as podman"

scenario "A14 service running is an exec probe"
# `ps -q <service>` is rejected by podman-compose and its `ps -q`
# lists stopped containers too, so only exec proves a service is up.
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0
compose_service_running "podman compose" "$LIVE_DIR/docker-compose.yml" backend || fail "A14a podman exec success means running"
export STUB_PODMAN_EXEC_EXIT=1
if compose_service_running "podman compose" "$LIVE_DIR/docker-compose.yml" backend; then
    fail "A14b podman exec failure means not running"
fi
export STUB_DOCKER_EXEC_EXIT=1
if compose_service_running "docker compose" "$LIVE_DIR/docker-compose.yml" backend; then
    fail "A14c docker exec failure means not running"
fi
export STUB_DOCKER_EXEC_EXIT=0
compose_service_running "docker compose" "$LIVE_DIR/docker-compose.yml" backend || fail "A14d docker exec success means running"
make_standalone_podman_compose
export STUB_PODMANCOMPOSE_EXEC_EXIT=255
if compose_service_running "podman-compose" "$LIVE_DIR/docker-compose.yml" backend; then
    fail "A14e podman-compose exec failure means not running"
fi
export STUB_PODMANCOMPOSE_EXEC_EXIT=0
compose_service_running "podman-compose" "$LIVE_DIR/docker-compose.yml" backend || fail "A14f podman-compose exec success means running"
# A two-argument call exercises the ${3:-} guard: with no service the
# exec has nothing to probe and must fail, not die on an unbound $3
# (the script runs under `set -u`). The exec exit is reset first:
# A14b left it at 1, which would fail the call for the wrong reason.
export STUB_PODMAN_EXEC_EXIT=0
if compose_service_running "podman compose" "$LIVE_DIR/docker-compose.yml"; then
    fail "A14g a two-argument call must fail (no service to probe)"
fi
if compose_service_running "podman-compose" "$LIVE_DIR/docker-compose.yml"; then
    fail "A14h a two-argument podman-compose call must fail (no service to probe)"
fi

scenario "A15 standalone podman-compose probe fails when its engine is dead"
# The standalone stub's `ps` exits 1 here, proving the probe
# (and provision's fail-fast) fails when that provider's engine
# is dead; B10 covers that path only for `podman compose`.
reset_scenario_env
make_standalone_podman_compose
export STUB_PODMANCOMPOSE_PS_EXIT=1
if compose_engine_answers "podman-compose" "$LIVE_DIR/docker-compose.yml"; then
    fail "A15a podman-compose dead engine must not answer"
fi
export STUB_PODMANCOMPOSE_PS_EXIT=0
compose_engine_answers "podman-compose" "$LIVE_DIR/docker-compose.yml" || fail "A15b podman-compose live engine must answer"

scenario "A16 standalone docker-compose answers the ps probe"
reset_scenario_env
make_standalone_docker_compose
# The real binary has `ls` (v2): prove the stub shape, then prove
# the probe does not need it.
expect_contains "$(docker-compose ls)" "NAME" "A16a docker-compose ls lists projects"
compose_engine_answers "docker-compose" "$LIVE_DIR/docker-compose.yml" || fail "A16b docker-compose must answer the ps probe"
if compose_is_podman "docker-compose"; then
    fail "A16c docker-compose must not count as podman"
fi
# A two-argument call exercises the ${3:-} guard on this provider
# too: with no service the exec must fail, not die on an unbound $3.
if compose_service_running "docker-compose" "$LIVE_DIR/docker-compose.yml"; then
    fail "A16d a two-argument call must fail (no service to probe)"
fi
compose_service_running "docker-compose" "$LIVE_DIR/docker-compose.yml" backend || fail "A16e docker-compose exec success means running"
export STUB_DOCKERCOMPOSE_EXEC_EXIT=1
if compose_service_running "docker-compose" "$LIVE_DIR/docker-compose.yml" backend; then
    fail "A16f docker-compose exec failure means not running"
fi

scenario "B10 provision fails fast when the resolved engine is dead"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=1 STUB_DOCKER_PS_EXIT=0
export COMPOSE="podman compose"
make_fake_checkout "$SCENARIO_DIR/checkout"
run_provision geectl-live-test-b10
prov_status=$?
if [ "$prov_status" -eq 0 ]; then
    fail "B10 provision must fail, but exited 0"
fi
expect_contains "$(cat "$SCENARIO_DIR/prov.err")" "does not reach its engine" "B10 fail-fast message"
expect_not_contains "$(cat "$CALL_LOG")" "up -d" "B10 no provisioning attempted"
# A failed provision must not overwrite the engine record: there is
# no record for this project after the failure.
if [ -f "$LIVE_DIR/.compose-engine-geectl-live-test-b10" ]; then
    fail "B10 record must not be written on a failed provision"
fi

scenario "B11 provision under standalone podman-compose records it, loads keep-id"
reset_scenario_env
make_standalone_podman_compose
export COMPOSE="podman-compose"
# Force the guard to inspect a running container: the bare podman
# listing answers one container whose mounts point elsewhere, so
# the run proceeds — but the inspect must go to the native engine
# (`podman inspect`), never to the standalone provider, which has
# no inspect subcommand (its stub fails loudly on it).
printf 'abc123\n' > "$SCENARIO_DIR/podman.engine.ps"
export STUB_PODMAN_ENGINE_PS="$SCENARIO_DIR/podman.engine.ps"
printf 'unrelated\n' > "$SCENARIO_DIR/unrelated"
export STUB_PODMAN_INSPECT_MOUNT="$SCENARIO_DIR/unrelated"
make_fake_checkout "$SCENARIO_DIR/checkout"
run_provision geectl-live-test-b11
prov_status=$?
if [ "$prov_status" -ne 0 ]; then
    fail "B11 provision exited $prov_status: $(cat "$SCENARIO_DIR/prov.err")"
fi
expect_eq "$(provision_record geectl-live-test-b11)" "podman-compose" "B11 record"
expect_contains "$(cat "$CALL_LOG")" "docker-compose.podman.yml" "B11 keep-id override loaded"
expect_contains "$(cat "$CALL_LOG")" "podman inspect" "B11 inspect uses the native engine"
expect_not_contains "$(cat "$CALL_LOG")" "podman-compose inspect" "B11 inspect must not hit the standalone provider"

scenario "B12 teardown refuses when the other engine runs the stack even if this engine has a leftover"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0
printf 'abc123\n' > "$STUB_PODMAN_PS_ALL"
printf 'def456\n' > "$STUB_DOCKER_PS_ALL"
run_teardown geectl-live-test-b12
down_status=$?
if [ "$down_status" -eq 0 ]; then
    fail "B12 teardown must refuse, but exited 0"
fi
expect_contains "$(cat "$SCENARIO_DIR/down.err")" "docker compose" "B12 refusal names docker"
expect_not_contains "$(cat "$CALL_LOG")" "down -v" "B12 down must not run"

scenario "B13 teardown refuses when the other engine holds only a stopped stack"
# The Low from the rescan: the old running-only check missed a
# stopped stack on the other engine, so teardown reported success
# while the stack's volumes stayed behind. The running-only file
# stays empty here on purpose: only the all-containers listing
# holds the stopped stack.
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0
printf 'def456\n' > "$STUB_DOCKER_PS_ALL"
run_teardown geectl-live-test-b13
down_status=$?
if [ "$down_status" -eq 0 ]; then
    fail "B13 teardown must refuse, but exited 0"
fi
expect_contains "$(cat "$SCENARIO_DIR/down.err")" "docker compose" "B13 refusal names docker"
expect_not_contains "$(cat "$CALL_LOG")" "down -v" "B13 down must not run"

scenario "B14 fixture proceeds when the backend exec answers even if ps lists nothing"
# The fixture no longer consults the listing: a provider whose
# `ps` prints nothing (or that rejects the old service argument)
# must not block a running backend.
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0
printf 'podman compose\n' > "$LIVE_DIR/.compose-engine-geectl-live-test-b14"
run_fixture geectl-live-test-b14
fix_status=$?
if [ "$fix_status" -ne 0 ]; then
    fail "B14 fixture exited $fix_status: $(cat "$SCENARIO_DIR/fix.err")"
fi
expect_contains "$(cat "$SCENARIO_DIR/fix.out")" "is ready" "B14 fixture ready"

scenario "B15 fixture refuses when the backend exec fails on both engines"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0
export STUB_PODMAN_EXEC_EXIT=1 STUB_DOCKER_EXEC_EXIT=1
run_fixture geectl-live-test-b15
fix_status=$?
if [ "$fix_status" -eq 0 ]; then
    fail "B15 fixture must refuse, but exited 0"
fi
expect_contains "$(cat "$SCENARIO_DIR/fix.err")" "provision the stack first" "B15 refusal says provision first"
expect_not_contains "$(cat "$CALL_LOG")" "exec -T backend date" "B15 no exec before the refusal"

scenario "B16 provision under standalone docker-compose records it, never loads keep-id"
reset_scenario_env
make_standalone_docker_compose
export COMPOSE="docker-compose"
make_fake_checkout "$SCENARIO_DIR/checkout"
run_provision geectl-live-test-b16
prov_status=$?
if [ "$prov_status" -ne 0 ]; then
    fail "B16 provision exited $prov_status: $(cat "$SCENARIO_DIR/prov.err")"
fi
expect_eq "$(provision_record geectl-live-test-b16)" "docker-compose" "B16 record"
expect_not_contains "$(cat "$CALL_LOG")" "docker-compose.podman.yml" "B16 keep-id override must not load"

scenario "B17 provision fails fast when standalone docker-compose names a dead engine"
reset_scenario_env
make_standalone_docker_compose
export STUB_DOCKERCOMPOSE_PS_EXIT=1
export COMPOSE="docker-compose"
make_fake_checkout "$SCENARIO_DIR/checkout"
run_provision geectl-live-test-b17
prov_status=$?
if [ "$prov_status" -eq 0 ]; then
    fail "B17 provision must fail, but exited 0"
fi
expect_contains "$(cat "$SCENARIO_DIR/prov.err")" "does not reach its engine" "B17 fail-fast message"
expect_not_contains "$(cat "$CALL_LOG")" "up -d" "B17 no provisioning attempted"

scenario "B18 teardown refuses when the other engine's all-listing fails transiently"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0
export STUB_DOCKER_PS_ALL_EXIT=1 STUB_DOCKER_PS_ALL_ERR="Cannot connect to the Docker daemon"
# The other engine's running-only listing answers empty, so a
# fallback to it would have let teardown proceed while a stopped
# leftover hid on the other engine.
run_teardown geectl-live-test-b18
down_status=$?
if [ "$down_status" -eq 0 ]; then
    fail "B18 teardown must refuse, but exited 0"
fi
expect_contains "$(cat "$SCENARIO_DIR/down.err")" "cannot list containers" "B18 refusal names the failed listing"
expect_not_contains "$(cat "$CALL_LOG")" "down -v" "B18 down must not run"

scenario "B19 teardown refuses when the other engine's -a failure is an unrelated daemon error"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0
export STUB_DOCKER_PS_ALL_EXIT=1 STUB_DOCKER_PS_ALL_ERR="unrecognized response from daemon"
# The stderr contains the bare word `unrecognized` but never names
# `-a`, so it is a transient failure, not a provider rejecting the
# flag: the other engine's running-only listing answers empty, and
# teardown must refuse rather than tear down on an unknown stopped
# state.
run_teardown geectl-live-test-b19
down_status=$?
if [ "$down_status" -eq 0 ]; then
    fail "B19 teardown must refuse, but exited 0"
fi
expect_contains "$(cat "$SCENARIO_DIR/down.err")" "cannot list containers" "B19 refusal names the failed listing"
expect_not_contains "$(cat "$CALL_LOG")" "down -v" "B19 down must not run"

scenario "B20 teardown refuses when the other engine's -a failure matches only across lines"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0
export STUB_DOCKER_PS_ALL_EXIT=1 STUB_DOCKER_PS_ALL_ERR=$'unrecognized response from daemon\ncommand: compose ps -a -q'
# The stderr matches the two halves on different lines, so it is a
# transient failure, not a provider rejecting the flag: the other
# engine's running-only listing answers empty, and teardown must
# refuse rather than tear down on an unknown stopped state.
run_teardown geectl-live-test-b20
down_status=$?
if [ "$down_status" -eq 0 ]; then
    fail "B20 teardown must refuse, but exited 0"
fi
expect_contains "$(cat "$SCENARIO_DIR/down.err")" "cannot list containers" "B20 refusal names the failed listing"
expect_not_contains "$(cat "$CALL_LOG")" "down -v" "B20 down must not run"

scenario "B21 teardown refuses when the other engine's -a failure is a same-line daemon error naming -a in an echoed command"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0
export STUB_DOCKER_PS_ALL_EXIT=1 STUB_DOCKER_PS_ALL_ERR="unrecognized response from daemon: compose ps -a -q"
# The diagnostic word and the flag share one line, but the flag is
# in the echoed command, not in the rejected-argument position, so
# it is a transient failure, not a provider rejecting `-a`: the
# other engine's running-only listing answers empty, and teardown
# must refuse rather than tear down on an unknown stopped state.
run_teardown geectl-live-test-b21
down_status=$?
if [ "$down_status" -eq 0 ]; then
    fail "B21 teardown must refuse, but exited 0"
fi
expect_contains "$(cat "$SCENARIO_DIR/down.err")" "cannot list containers" "B21 refusal names the failed listing"
expect_not_contains "$(cat "$CALL_LOG")" "down -v" "B21 down must not run"

scenario "B22 teardown refuses when the other engine's -a failure names a longer argument starting with the option"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0
export STUB_DOCKER_PS_ALL_EXIT=1 STUB_DOCKER_PS_ALL_ERR="invalid option -- another"
# `another` is not `-a`: a transient failure, not a provider rejecting
# the flag, so the other engine's running-only listing answers empty
# and teardown must refuse rather than tear down on an unknown
# stopped state.
run_teardown geectl-live-test-b22
down_status=$?
if [ "$down_status" -eq 0 ]; then
    fail "B22 teardown must refuse, but exited 0"
fi
expect_contains "$(cat "$SCENARIO_DIR/down.err")" "cannot list containers" "B22 refusal names the failed listing"
expect_not_contains "$(cat "$CALL_LOG")" "down -v" "B22 down must not run"

scenario "B23 teardown refuses when the other engine's -a failure names a hyphen-continued flag"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0
export STUB_DOCKER_PS_ALL_EXIT=1 STUB_DOCKER_PS_ALL_ERR="unknown flag: -a-long"
# `-a-long` is not `-a`: a transient failure, not a provider rejecting
# the flag, so the other engine's running-only listing answers empty
# and teardown must refuse rather than tear down on an unknown
# stopped state.
run_teardown geectl-live-test-b23
down_status=$?
if [ "$down_status" -eq 0 ]; then
    fail "B23 teardown must refuse, but exited 0"
fi
expect_contains "$(cat "$SCENARIO_DIR/down.err")" "cannot list containers" "B23 refusal names the failed listing"
expect_not_contains "$(cat "$CALL_LOG")" "down -v" "B23 down must not run"

scenario "B24 teardown refuses when the other engine's -a failure names a dot-continued flag"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0
export STUB_DOCKER_PS_ALL_EXIT=1 STUB_DOCKER_PS_ALL_ERR="unknown flag: -a.foo"
# `-a.foo` is not `-a`: a transient failure, not a provider rejecting
# the flag, so the other engine's running-only listing answers empty
# and teardown must refuse rather than tear down on an unknown
# stopped state.
run_teardown geectl-live-test-b24
down_status=$?
if [ "$down_status" -eq 0 ]; then
    fail "B24 teardown must refuse, but exited 0"
fi
expect_contains "$(cat "$SCENARIO_DIR/down.err")" "cannot list containers" "B24 refusal names the failed listing"
expect_not_contains "$(cat "$CALL_LOG")" "down -v" "B24 down must not run"

scenario "B25 teardown refuses when the other engine is docker and rejects -a"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0
export STUB_DOCKER_PS_ALL_EXIT=1 STUB_DOCKER_PS_ALL_ERR="unknown flag: -a"
# The other engine is docker here (the default resolution picks
# podman): its plain listing is running-only, so the `-a`
# rejection is not a fallback trigger — the stopped state is
# unknown while the engine answers, and teardown must refuse
# rather than trust the running-only result.
run_teardown geectl-live-test-b25
down_status=$?
if [ "$down_status" -eq 0 ]; then
    fail "B25 teardown must refuse, but exited 0"
fi
expect_contains "$(cat "$SCENARIO_DIR/down.err")" "cannot list containers" "B25 refusal names the failed listing"
expect_not_contains "$(cat "$CALL_LOG")" "down -v" "B25 down must not run"

# --- Part C: gitea runtime derivation --------------------------------
# The gitea provision runs the real script with stubbed runtimes:
# podman/docker answer stop/rm/volume/pull/run/network/exec, and the
# stub curl answers the health check. The token file lands in
# the scenario dir (GITEA_TOKEN_FILE, reset per scenario); the
# real default token file is never touched.
run_gitea() {
    # $1 = network name (empty for no network); env CONTAINER
    # (optional) and STUB_* already set.
    env GITEA_PORT=3199 GITEA_NETWORK="$1" \
        ${CONTAINER+CONTAINER="$CONTAINER"} \
        bash "$REPO_ROOT/tests/gitea/provision.sh" >"$SCENARIO_DIR/gitea.out" 2>"$SCENARIO_DIR/gitea.err"
}

scenario "G1 gitea joins the OBS network on the recorded engine"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0 STUB_NETWORK_EXISTS=0
printf 'docker compose\n' > "$LIVE_DIR/.compose-engine-geectl-live-test-gitea"
run_gitea geectl-live-test-gitea_default
gitea_status=$?
if [ "$gitea_status" -ne 0 ]; then
    fail "G1 gitea exited $gitea_status: $(cat "$SCENARIO_DIR/gitea.err")"
fi
expect_contains "$(cat "$CALL_LOG")" "docker run -d --name geectl-gitea-live" "G1 docker runs gitea"
expect_not_contains "$(cat "$CALL_LOG")" "podman run -d" "G1 podman must not run gitea"

scenario "G2 gitea without a record probes the engine"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0 STUB_NETWORK_EXISTS=0
run_gitea geectl-live-test-gitea_default
gitea_status=$?
if [ "$gitea_status" -ne 0 ]; then
    fail "G2 gitea exited $gitea_status: $(cat "$SCENARIO_DIR/gitea.err")"
fi
expect_contains "$(cat "$CALL_LOG")" "podman run -d --name geectl-gitea-live" "G2 podman runs gitea"

scenario "G3 gitea fails fast when the network does not exist"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0 STUB_NETWORK_EXISTS=1
run_gitea geectl-live-test-gitea_default
gitea_status=$?
if [ "$gitea_status" -eq 0 ]; then
    fail "G3 gitea must fail, but exited 0"
fi
expect_contains "$(cat "$SCENARIO_DIR/gitea.err")" "does not exist on" "G3 fail-fast message"
expect_not_contains "$(cat "$CALL_LOG")" "run -d" "G3 no container started"
expect_not_contains "$(cat "$CALL_LOG")" "pull" "G3 no image pull before the refusal"
expect_not_contains "$(cat "$CALL_LOG")" "stop" "G3 no cleanup before the refusal"

scenario "G4 explicit CONTAINER wins over the recorded engine"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0 STUB_NETWORK_EXISTS=0
export CONTAINER="podman"
printf 'docker compose\n' > "$LIVE_DIR/.compose-engine-geectl-live-test-gitea"
run_gitea geectl-live-test-gitea_default
gitea_status=$?
if [ "$gitea_status" -ne 0 ]; then
    fail "G4 gitea exited $gitea_status: $(cat "$SCENARIO_DIR/gitea.err")"
fi
expect_contains "$(cat "$CALL_LOG")" "podman run -d --name geectl-gitea-live" "G4 podman runs gitea"
expect_not_contains "$(cat "$CALL_LOG")" "docker run -d" "G4 docker must not run gitea"

scenario "G5 gitea removes exactly its stale container and volume"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0 STUB_NETWORK_EXISTS=0
printf 'geectl-gitea-live\nother-stack-gitea\n' > "$STUB_DOCKER_CONTAINERS"
printf 'geectl-gitea-data\nother-stack-gitea-data\n' > "$STUB_DOCKER_VOLUMES"
printf 'docker compose\n' > "$LIVE_DIR/.compose-engine-geectl-live-test-gitea"
run_gitea geectl-live-test-gitea_default
gitea_status=$?
if [ "$gitea_status" -ne 0 ]; then
    fail "G5 gitea exited $gitea_status: $(cat "$SCENARIO_DIR/gitea.err")"
fi
expect_contains "$(cat "$CALL_LOG")" "docker stop geectl-gitea-live" "G5 stale container stopped"
expect_contains "$(cat "$CALL_LOG")" "docker rm geectl-gitea-live" "G5 stale container removed"
expect_contains "$(cat "$CALL_LOG")" "docker volume rm geectl-gitea-data" "G5 stale volume removed"
expect_not_contains "$(cat "$CALL_LOG")" "other-stack" "G5 foreign names untouched"
expect_contains "$(cat "$CALL_LOG")" "docker run -d --name geectl-gitea-live" "G5 docker runs gitea"

scenario "G6 gitea refuses when the container listing fails"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0 STUB_NETWORK_EXISTS=0
export STUB_DOCKER_CONTAINER_LS_EXIT=1
printf 'docker compose\n' > "$LIVE_DIR/.compose-engine-geectl-live-test-gitea"
run_gitea geectl-live-test-gitea_default
gitea_status=$?
if [ "$gitea_status" -eq 0 ]; then
    fail "G6 gitea must refuse, but exited 0"
fi
expect_contains "$(cat "$SCENARIO_DIR/gitea.err")" "cannot list containers" "G6 refusal names the failed listing"
expect_not_contains "$(cat "$CALL_LOG")" "run -d" "G6 no container started"
expect_not_contains "$(cat "$CALL_LOG")" "pull" "G6 no image pull before the refusal"
expect_not_contains "$(cat "$CALL_LOG")" "stop" "G6 no cleanup before the refusal"

scenario "G7 gitea refuses when the volume listing fails"
reset_scenario_env
export STUB_PODMAN_PS_EXIT=0 STUB_DOCKER_PS_EXIT=0 STUB_NETWORK_EXISTS=0
export STUB_DOCKER_VOLUME_LS_EXIT=1
printf 'docker compose\n' > "$LIVE_DIR/.compose-engine-geectl-live-test-gitea"
run_gitea geectl-live-test-gitea_default
gitea_status=$?
if [ "$gitea_status" -eq 0 ]; then
    fail "G7 gitea must refuse, but exited 0"
fi
expect_contains "$(cat "$SCENARIO_DIR/gitea.err")" "cannot list volumes" "G7 refusal names the failed listing"
expect_not_contains "$(cat "$CALL_LOG")" "run -d" "G7 no container started"
expect_not_contains "$(cat "$CALL_LOG")" "pull" "G7 no image pull before the refusal"

# --- Summary ----------------------------------------------------------
echo "---"
echo "$SCENARIOS scenarios, $FAILURES failures"
if [ "$FAILURES" -ne 0 ]; then
    exit 1
fi
echo "test_compose_engine: ok"
