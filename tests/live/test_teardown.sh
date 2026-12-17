#!/usr/bin/env bash
# Fixtures for tests/live/teardown.sh: project ownership from first
# startup, all /obs binds checked, partial / mixed / empty stacks.
#
# The compose engine and the container inspect are stubbed (no real
# containers, no network). Each scenario lists its containers in
# containers.ps, their /obs bind sources in containers.mounts
# ("<cid> <source>", NUL-delimited on output) and their
# geectl-live.checkout labels in containers.labels ("<cid> <value>").
# The provision lock is real (per-scenario /tmp dir, released by the
# teardown's own EXIT trap).
#
# Usage: bash tests/live/test_teardown.sh
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEARDOWN="$SCRIPT_DIR/teardown.sh"
TEMP_ROOT="$(mktemp -d)"
trap 'rm -rf "$TEMP_ROOT"' EXIT
SCENARIOS=0
FAILURES=0
CURRENT_SCENARIO=""
FAILED=0

fail() {
    echo "FAIL: $CURRENT_SCENARIO: $*" >&2
    FAILED=1
}

pass() {
    echo "PASS: $CURRENT_SCENARIO"
}

# --- stubbed externals ------------------------------------------------
write_stubs() {
    mkdir -p "$STUBS"
    cat > "$STUBS/podman" <<'STUB_EOF'
#!/usr/bin/env bash
# Stub podman: compose ps lists scenario containers, inspect answers
# /obs bind sources (NUL-delimited), /obs volume mounts
# (volume:<name>) and geectl-live.checkout labels from the scenario
# files, compose down logs the call.
set -uo pipefail
case "${1:-}" in
    compose)
        shift
        # `--help` answers whether a Compose provider is behind
        # the engine (teardown's provider-availability probe): it
        # succeeds unless the scenario models a missing provider
        # with containers.podman-help-fail.
        case "$*" in
            *--help*)
                if [ -f "$SCENARIO_DIR/containers.podman-help-fail" ]; then
                    echo "stub podman compose: no compose provider" >&2
                    exit 1
                fi
                exit 0
                ;;
        esac
        sub=""
        for arg in "$@"; do
            case "$arg" in
                ps|down) sub="$arg" ;;
            esac
        done
        case "$sub" in
            ps)
                if [ -f "$SCENARIO_DIR/containers.podman-ps-fail" ]; then
                    echo "stub podman compose: simulated ps failure" >&2
                    exit 1
                fi
                cat "$SCENARIO_DIR/containers.ps" 2>/dev/null || true
                ;;
            down) printf 'podman compose %s\n' "$*" >> "$CALL_LOG" ;;
            *) echo "stub podman compose: unexpected: $*" >&2; exit 1 ;;
        esac
        ;;
    inspect)
        shift
        fmt=""; req=""; prev=""
        for arg in "$@"; do
            if [ "$prev" = "--format" ]; then fmt="$arg"; fi
            prev="$arg"; req="$arg"
        done
        if [ -f "$SCENARIO_DIR/containers.inspect-fail" ] && grep -qx "$req" "$SCENARIO_DIR/containers.inspect-fail" 2>/dev/null; then
            echo "stub podman inspect: simulated failure for $req" >&2
            exit 1
        fi
        # A label-only failure: the mounts inspect for the same
        # container still succeeds, so only a label-inspect
        # failure that refuses (rather than treating the container
        # as unlabeled) is caught.
        case "$fmt" in
            *".Config.Labels"*)
                if [ -f "$SCENARIO_DIR/containers.inspect-fail-label" ] && grep -qx "$req" "$SCENARIO_DIR/containers.inspect-fail-label" 2>/dev/null; then
                    echo "stub podman inspect: simulated label failure for $req" >&2
                    exit 1
                fi
                ;;
        esac
        case "$fmt" in
            *".Config.Labels"*)
                found=0
                while read -r cid val; do
                    if [ "$cid" = "$req" ]; then printf '%s\n' "$val"; found=1; break; fi
                done < "$SCENARIO_DIR/containers.labels" 2>/dev/null || true
                [ "$found" -eq 1 ] || printf '<no value>\n'
                ;;
            *".Mounts"*)
                # The mounts template must terminate each record
                # with a single-backslash NUL: a double-backslash
                # template prints literal \x00 text, and a template
                # without the terminator prints records no reader
                # can split.
                if printf '%s' "$fmt" | grep -qF '\\x00'; then
                    echo "stub podman inspect: template has a double-backslash NUL terminator: $fmt" >&2
                    exit 1
                fi
                if ! printf '%s' "$fmt" | grep -qF '\x00'; then
                    echo "stub podman inspect: template lacks a NUL record terminator: $fmt" >&2
                    exit 1
                fi
                while read -r cid src; do
                    if [ "$cid" = "$req" ]; then
                        if [ -f "$SCENARIO_DIR/containers.mounts-unterminated" ] && grep -qx "$req" "$SCENARIO_DIR/containers.mounts-unterminated" 2>/dev/null; then
                            # The old double-backslash template printed
                            # literal \x00 text instead of NUL bytes: no
                            # record is NUL-terminated.
                            printf '%s\\x00' "$src"
                        else
                            printf '%s\0' "$src"
                        fi
                    fi
                done < "$SCENARIO_DIR/containers.mounts" 2>/dev/null || true
                while read -r cid vol; do
                    if [ "$cid" = "$req" ]; then
                        if [ -f "$SCENARIO_DIR/containers.mounts-unterminated" ] && grep -qx "$req" "$SCENARIO_DIR/containers.mounts-unterminated" 2>/dev/null; then
                            printf 'volume:%s\\x00' "$vol"
                        else
                            printf 'volume:%s\0' "$vol"
                        fi
                    fi
                done < "$SCENARIO_DIR/containers.volumes" 2>/dev/null || true
                # The engines append one newline after the formatted
                # result, so a mount-less container yields a lone
                # newline and every other output ends NUL-newline.
                printf '\n'
                ;;
            *) echo "stub podman inspect: unexpected format: $fmt" >&2; exit 1 ;;
        esac
        ;;
    volume)
        # volume inspect --format ... <name>: answer per format.
        # .Options.device prints the device from
        # containers.volume-devices (nothing for a plain named
        # volume). .Driver prints the driver from
        # containers.volume-drivers, defaulting to local. The type
        # ({{index .Options "type"}}) prints the type from
        # containers.volume-types, defaulting to bind when the
        # volume has a device and empty otherwise. The options
        # ({{index .Options "o"}}) print the mount options from
        # containers.volume-o, empty when the volume has none.
        shift
        req=""
        fmt=""
        prev=""
        for arg in "$@"; do
            if [ "$prev" = "--format" ]; then
                fmt="$arg"
            fi
            prev="$arg"
            req="$arg"
        done
        case "$fmt" in
            *".Options.device"*)
                while read -r vol dev; do
                    if [ "$vol" = "$req" ]; then
                        printf '%s\n' "$dev"
                    fi
                done < "$SCENARIO_DIR/containers.volume-devices" 2>/dev/null || true
                ;;
            *".Driver"*)
                while read -r vol drv; do
                    if [ "$vol" = "$req" ]; then
                        printf '%s\n' "$drv"
                        exit 0
                    fi
                done < "$SCENARIO_DIR/containers.volume-drivers" 2>/dev/null || true
                printf 'local\n'
                ;;
            *type*)
                while read -r vol typ; do
                    if [ "$vol" = "$req" ]; then
                        printf '%s\n' "$typ"
                        exit 0
                    fi
                done < "$SCENARIO_DIR/containers.volume-types" 2>/dev/null || true
                if grep -q "^$req " "$SCENARIO_DIR/containers.volume-devices" 2>/dev/null; then
                    printf 'bind\n'
                else
                    printf '\n'
                fi
                ;;
            *'"o"'*)
                while read -r vol o; do
                    if [ "$vol" = "$req" ]; then
                        printf '%s\n' "$o"
                        exit 0
                    fi
                done < "$SCENARIO_DIR/containers.volume-o" 2>/dev/null || true
                printf '\n'
                ;;
            *) printf '\n' ;;
        esac
        ;;
    ps)
        # Bare `podman ps` reads local storage without a socket
        # (teardown's storage fallback when the compose listing
        # fails): answer the project-filtered listing from
        # containers.podman-storage-ps, failing when
        # containers.podman-storage-ps-fail exists. The call must
        # carry a project-label filter: an unfiltered listing
        # would answer a different question than the fallback
        # asks. The filter value itself is not modelled: the stub
        # answers whatever the scenario file holds, as podman
        # storage would for the filtered project.
        case "$*" in
            *"--filter label=com.docker.compose.project="*)
                ;;
            *)
                echo "stub podman ps: expected a project-label filter: $*" >&2
                exit 1
                ;;
        esac
        if [ -f "$SCENARIO_DIR/containers.podman-storage-ps-fail" ]; then
            echo "stub podman ps: simulated storage failure" >&2
            exit 1
        fi
        cat "$SCENARIO_DIR/containers.podman-storage-ps" 2>/dev/null || true
        ;;
    *) echo "stub podman: unexpected arguments: $*" >&2; exit 1 ;;
esac
STUB_EOF
    chmod +x "$STUBS/podman"
    # Stub docker: the other engine for the teardown fixtures, and
    # the primary engine for the podman-storage scenarios.
    # `compose ps` answers from containers.docker-ps (empty by
    # default: the other engine holds nothing), and fails when
    # containers.docker-ps-fail exists (both listings: the engine
    # answers neither), or only the `-a` listing when
    # containers.docker-ps-all-fail exists (a transient failure:
    # the plain listing still answers). `compose down` logs the
    # call. `inspect` answers labels and mounts like the podman
    # stub, so a docker-primary scenario can verify its stack;
    # `volume` is not modelled (no scenario mounts an /obs volume
    # on docker) and fails loudly if reached.
    cat > "$STUBS/docker" <<'STUB_EOF'
#!/usr/bin/env bash
# Stub docker for test_teardown.sh: see the test header.
set -uo pipefail
case "${1:-}" in
    compose)
        shift
        # `--help` answers whether a Compose provider is behind
        # the engine (teardown's provider-availability probe): it
        # succeeds unless the scenario models a missing provider
        # with containers.docker-help-fail.
        case "$*" in
            *--help*)
                if [ -f "$SCENARIO_DIR/containers.docker-help-fail" ]; then
                    echo "stub docker compose: no compose provider" >&2
                    exit 1
                fi
                exit 0
                ;;
        esac
        sub=""
        for arg in "$@"; do
            case "$arg" in
                ps|down) sub="$arg" ;;
            esac
        done
        case "$sub" in
            ps)
                case "$*" in
                    *-a*)
                        if [ -f "$SCENARIO_DIR/containers.docker-ps-all-fail" ]; then
                            echo "stub docker compose: simulated ps -a failure" >&2
                            exit 1
                        fi
                        ;;
                esac
                if [ -f "$SCENARIO_DIR/containers.docker-ps-fail" ]; then
                    echo "stub docker compose: simulated ps failure" >&2
                    exit 1
                fi
                cat "$SCENARIO_DIR/containers.docker-ps" 2>/dev/null || true
                ;;
            down) printf 'docker compose %s\n' "$*" >> "$CALL_LOG" ;;
            *) echo "stub docker compose: unexpected: $*" >&2; exit 1 ;;
        esac
        ;;
    inspect)
        shift
        fmt=""; req=""; prev=""
        for arg in "$@"; do
            if [ "$prev" = "--format" ]; then fmt="$arg"; fi
            prev="$arg"; req="$arg"
        done
        if [ -f "$SCENARIO_DIR/containers.inspect-fail" ] && grep -qx "$req" "$SCENARIO_DIR/containers.inspect-fail" 2>/dev/null; then
            echo "stub docker inspect: simulated failure for $req" >&2
            exit 1
        fi
        # A label-only failure: the mounts inspect for the same
        # container still succeeds, so only a label-inspect
        # failure that refuses (rather than treating the container
        # as unlabeled) is caught.
        case "$fmt" in
            *".Config.Labels"*)
                if [ -f "$SCENARIO_DIR/containers.inspect-fail-label" ] && grep -qx "$req" "$SCENARIO_DIR/containers.inspect-fail-label" 2>/dev/null; then
                    echo "stub docker inspect: simulated label failure for $req" >&2
                    exit 1
                fi
                ;;
        esac
        case "$fmt" in
            *".Config.Labels"*)
                found=0
                while read -r cid val; do
                    if [ "$cid" = "$req" ]; then printf '%s\n' "$val"; found=1; break; fi
                done < "$SCENARIO_DIR/containers.labels" 2>/dev/null || true
                [ "$found" -eq 1 ] || printf '<no value>\n'
                ;;
            *".Mounts"*)
                # The mounts template must terminate each record
                # with a single-backslash NUL: a double-backslash
                # template prints literal \x00 text, and a template
                # without the terminator prints records no reader
                # can split.
                if printf '%s' "$fmt" | grep -qF '\\x00'; then
                    echo "stub docker inspect: template has a double-backslash NUL terminator: $fmt" >&2
                    exit 1
                fi
                if ! printf '%s' "$fmt" | grep -qF '\x00'; then
                    echo "stub docker inspect: template lacks a NUL record terminator: $fmt" >&2
                    exit 1
                fi
                while read -r cid src; do
                    if [ "$cid" = "$req" ]; then
                        if [ -f "$SCENARIO_DIR/containers.mounts-unterminated" ] && grep -qx "$req" "$SCENARIO_DIR/containers.mounts-unterminated" 2>/dev/null; then
                            # The old double-backslash template printed
                            # literal \x00 text instead of NUL bytes: no
                            # record is NUL-terminated.
                            printf '%s\\x00' "$src"
                        else
                            printf '%s\0' "$src"
                        fi
                    fi
                done < "$SCENARIO_DIR/containers.mounts" 2>/dev/null || true
                while read -r cid vol; do
                    if [ "$cid" = "$req" ]; then
                        if [ -f "$SCENARIO_DIR/containers.mounts-unterminated" ] && grep -qx "$req" "$SCENARIO_DIR/containers.mounts-unterminated" 2>/dev/null; then
                            printf 'volume:%s\\x00' "$vol"
                        else
                            printf 'volume:%s\0' "$vol"
                        fi
                    fi
                done < "$SCENARIO_DIR/containers.volumes" 2>/dev/null || true
                # The engines append one newline after the formatted
                # result, so a mount-less container yields a lone
                # newline and every other output ends NUL-newline.
                printf '\n'
                ;;
            *) echo "stub docker inspect: unexpected format: $fmt" >&2; exit 1 ;;
        esac
        ;;
    *) echo "stub docker: unexpected arguments: $*" >&2; exit 1 ;;
esac
STUB_EOF
    chmod +x "$STUBS/docker"
}

# Standalone podman-compose stub: the real binary has no engine-only
# subcommands (inspect, volume) and no `ls`; `ps` and `down`
# answer. Created per scenario; absent by default.
make_standalone_podman_compose() {
    cat > "$STUBS/podman-compose" <<'STUB_EOF'
#!/usr/bin/env bash
# Standalone podman-compose stub for test_teardown.sh: inspect and
# volume are engine commands, not compose subcommands, so reaching
# them here means the caller used the provider binary instead of
# the native engine — fail loudly, never answer.
set -uo pipefail
printf 'podman-compose %s\n' "$*" >> "${CALL_LOG:-/dev/null}"
while [ "${1:-}" = "-f" ] && [ $# -ge 2 ]; do shift 2; done
case "${1:-}" in
    ps)
        # The real podman-compose rejects `-a`: its `ps` runs
        # `podman ps -a` underneath, so plain `ps -q` already lists
        # every container, stopped ones included. A caller that
        # requires `ps -a -q` fails against this provider.
        case "$*" in
            *-a*) echo "podman-compose: error: unrecognized arguments: -a" >&2; exit 1 ;;
            *) cat "$SCENARIO_DIR/containers.ps" 2>/dev/null || true ;;
        esac
        ;;
    down) printf 'podman-compose compose %s\n' "$*" >> "${CALL_LOG:-/dev/null}" ;;
    inspect|volume|ls) echo "podman-compose: unknown subcommand: $1" >&2; exit 1 ;;
    version) printf 'podman-compose version 1.0.0\n' ;;
    *) echo "stub podman-compose: unexpected: $*" >&2; exit 1 ;;
esac
STUB_EOF
    chmod +x "$STUBS/podman-compose"
}

# --- scenario setup ---------------------------------------------------
setup_scenario() {
    CURRENT_SCENARIO="$1"
    SCENARIOS=$((SCENARIOS + 1))
    FAILED=0
    unset TEARDOWN_COMPOSE
    unset TEARDOWN_PROJECT
    WORK="$TEMP_ROOT/$CURRENT_SCENARIO"
    mkdir -p "$WORK/obs" "$WORK/foreign" "$WORK/stubs" "$WORK/scenario"
    CHECKOUT="$WORK/obs"
    CHECKOUT_RESOLVED="$(cd "$CHECKOUT" && pwd -P)"
    FOREIGN="$WORK/foreign"
    FOREIGN_RESOLVED="$(cd "$FOREIGN" && pwd -P)"
    STUBS="$WORK/stubs"
    SCENARIO_DIR="$WORK/scenario"
    CALL_LOG="$WORK/calls.log"
    : > "$CALL_LOG"
    : > "$SCENARIO_DIR/containers.ps"
    : > "$SCENARIO_DIR/containers.mounts"
    : > "$SCENARIO_DIR/containers.labels"
    : > "$SCENARIO_DIR/containers.docker-ps"
    : > "$SCENARIO_DIR/containers.podman-storage-ps"
    write_stubs
}

run_teardown() {
    local out_file="$WORK/teardown.out"
    # TEARDOWN_COMPOSE overrides the compose command for one
    # scenario (e.g. the standalone podman-compose scenario);
    # unset by setup_scenario, so the default holds elsewhere.
    env -i PATH="$STUBS:/usr/bin:/bin" HOME="$WORK" \
        OBS_SOURCE_DIR="$CHECKOUT" COMPOSE="${TEARDOWN_COMPOSE:-podman compose}" \
        COMPOSE_PROJECT_NAME="${TEARDOWN_PROJECT:-}" \
        SCENARIO_DIR="$SCENARIO_DIR" CALL_LOG="$CALL_LOG" \
        bash "$TEARDOWN" >"$out_file" 2>&1
    TEARDOWN_RC=$?
    TEARDOWN_OUT="$(cat "$out_file")"
}

expect_rc() {
    if [ "$TEARDOWN_RC" -ne "$1" ]; then
        fail "exit $TEARDOWN_RC, expected $1 (output: $TEARDOWN_OUT)"
        return 1
    fi
    return 0
}

expect_out_contains() {
    case "$TEARDOWN_OUT" in
        *"$1"*) return 0 ;;
        *) fail "output lacks '$1' (output: $TEARDOWN_OUT)"; return 1 ;;
    esac
}

expect_log_contains() {
    if grep -qF "$1" "$CALL_LOG" 2>/dev/null; then return 0; fi
    fail "call log lacks '$1'"
    return 1
}

expect_log_absent() {
    if grep -qF "$1" "$CALL_LOG" 2>/dev/null; then
        fail "call log unexpectedly contains '$1'"
        return 1
    fi
    return 0
}

# Containers for a scenario: ids in containers.ps, and (for the
# labelled ones) their geectl-live.checkout label in containers.labels.
set_containers() {
    : > "$SCENARIO_DIR/containers.ps"
    : > "$SCENARIO_DIR/containers.labels"
    for cid in "$@"; do
        printf '%s\n' "$cid" >> "$SCENARIO_DIR/containers.ps"
        printf '%s %s\n' "$cid" "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.labels"
    done
}

# Relative path from $1 (base) to $2 (target), pure bash: the
# relative-label scenario needs a label that names the checkout from
# the compose file's directory, whatever the checkout root is.
relpath() {
    local base="$1" target="$2"
    local -a bparts tparts
    IFS=/ read -r -a bparts <<< "${base#/}"
    IFS=/ read -r -a tparts <<< "${target#/}"
    local i=0 rel="" j
    while [ "$i" -lt "${#bparts[@]}" ] && [ "$i" -lt "${#tparts[@]}" ] && [ "${bparts[$i]}" = "${tparts[$i]}" ]; do
        i=$((i + 1))
    done
    j="$i"
    while [ "$j" -lt "${#bparts[@]}" ]; do
        rel="$rel../"
        j=$((j + 1))
    done
    while [ "$i" -lt "${#tparts[@]}" ]; do
        rel="$rel${tparts[$i]}/"
        i=$((i + 1))
    done
    printf '%s\n' "${rel%/}"
}

# --- scenarios --------------------------------------------------------
scenario_full_stack() {
    setup_scenario full-stack
    set_containers db cache backend frontend
    printf 'backend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    printf 'frontend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    run_teardown
    expect_rc 0 || return
    expect_log_contains "down -v" || return
    pass
}

scenario_partial_db_cache() {
    setup_scenario partial-db-cache
    # A failed start with only db/cache: no /obs binds at all, but
    # the labels prove the stack belongs to this checkout, so the
    # teardown must clean it instead of refusing.
    set_containers db cache
    run_teardown
    expect_rc 0 || return
    expect_log_contains "down -v" || return
    pass
}

scenario_partial_no_label() {
    setup_scenario partial-no-label
    # db/cache only and no labels (started before the label
    # existed): nothing proves ownership, so refuse.
    printf 'db\ncache\n' > "$SCENARIO_DIR/containers.ps"
    run_teardown
    expect_rc 1 || return
    expect_out_contains "does not prove it belongs to" || return
    expect_log_absent "down -v" || return
    pass
}

scenario_mixed_mount() {
    setup_scenario mixed-mount
    set_containers db cache backend frontend
    printf 'backend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    printf 'frontend %s\n' "$FOREIGN_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    run_teardown
    expect_rc 1 || return
    expect_out_contains "binds /obs from" || return
    expect_log_absent "down -v" || return
    pass
}

scenario_mixed_label() {
    setup_scenario mixed-label
    set_containers db cache backend frontend
    # The db container's label names the foreign checkout.
    printf 'db %s\n' "$FOREIGN_RESOLVED" > "$SCENARIO_DIR/containers.labels.tmp"
    grep -v '^db ' "$SCENARIO_DIR/containers.labels" >> "$SCENARIO_DIR/containers.labels.tmp"
    mv "$SCENARIO_DIR/containers.labels.tmp" "$SCENARIO_DIR/containers.labels"
    printf 'backend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    printf 'frontend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    run_teardown
    expect_rc 1 || return
    expect_out_contains "belongs to checkout" || return
    expect_log_absent "down -v" || return
    pass
}

scenario_empty() {
    setup_scenario empty
    run_teardown
    expect_rc 1 || return
    expect_out_contains "no containers found" || return
    expect_log_absent "down -v" || return
    pass
}

scenario_foreign_only() {
    setup_scenario foreign-only
    set_containers db cache backend frontend
    printf 'backend %s\n' "$FOREIGN_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    printf 'frontend %s\n' "$FOREIGN_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    # Labels name the foreign checkout too.
    : > "$SCENARIO_DIR/containers.labels"
    for cid in db cache backend frontend; do
        printf '%s %s\n' "$cid" "$FOREIGN_RESOLVED" >> "$SCENARIO_DIR/containers.labels"
    done
    run_teardown
    expect_rc 1 || return
    expect_log_absent "down -v" || return
    pass
}

scenario_inspect_fail() {
    setup_scenario inspect-fail
    set_containers db cache backend frontend
    printf 'backend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    printf 'frontend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    printf 'backend\n' > "$SCENARIO_DIR/containers.inspect-fail"
    run_teardown
    expect_rc 1 || return
    expect_out_contains "cannot inspect container backend" || return
    expect_log_absent "down -v" || return
    pass
}

scenario_label_inspect_fail() {
    # The label inspect fails but the mounts inspect succeeds: the
    # container must still refuse, not be treated as unlabeled and
    # torn down on its binds alone (a bind-less foreign container
    # in an otherwise-proven project would slip through).
    setup_scenario label-inspect-fail
    set_containers db cache backend frontend
    printf 'backend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    printf 'frontend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    printf 'backend\n' > "$SCENARIO_DIR/containers.inspect-fail-label"
    run_teardown
    expect_rc 1 || return
    expect_out_contains "cannot inspect container backend" || return
    expect_log_absent "down -v" || return
    pass
}

scenario_unlabeled_bindless_extra() {
    # One matching container must not authorise the rest: an
    # unlabeled container with no /obs bind in an otherwise proven
    # project still refuses the teardown.
    setup_scenario unlabeled-bindless-extra
    set_containers db cache backend frontend
    printf 'backend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    printf 'frontend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    printf 'stray\n' >> "$SCENARIO_DIR/containers.ps"
    run_teardown
    expect_rc 1 || return
    expect_out_contains "does not prove it belongs to" || return
    expect_log_absent "down -v" || return
    pass
}

scenario_relative_label() {
    # A label naming the checkout by a path relative to the compose
    # file's directory proves ownership: it is resolved against
    # SCRIPT_DIR, not the caller's working directory.
    setup_scenario relative-label
    set_containers db cache backend frontend
    local rel
    rel="$(relpath "$SCRIPT_DIR" "$CHECKOUT_RESOLVED")"
    : > "$SCENARIO_DIR/containers.labels"
    for cid in db cache backend frontend; do
        printf '%s %s\n' "$cid" "$rel" >> "$SCENARIO_DIR/containers.labels"
    done
    run_teardown
    expect_rc 0 || return
    expect_log_contains "down -v" || return
    pass
}

scenario_mounts_unterminated() {
    # The mounts inspect prints literal \x00 text instead of NUL
    # bytes (the old double-backslash template): no record is
    # NUL-terminated, so the run refuses instead of reading a
    # truncated mount list.
    setup_scenario mounts-unterminated
    set_containers db cache backend frontend
    printf 'backend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    printf 'frontend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    printf 'backend\n' > "$SCENARIO_DIR/containers.mounts-unterminated"
    run_teardown
    expect_rc 1 || return
    expect_out_contains "unterminated NUL record" || return
    expect_log_absent "down -v" || return
    pass
}

scenario_volume_bind_foreign() {
    # A matching label does not authorise a foreign /obs volume
    # bind: a container mounting /obs through a local bind volume
    # from another checkout refuses the teardown.
    setup_scenario volume-bind-foreign
    set_containers db cache backend frontend
    printf 'backend volforeign\n' > "$SCENARIO_DIR/containers.volumes"
    printf 'volforeign %s\n' "$FOREIGN_RESOLVED" > "$SCENARIO_DIR/containers.volume-devices"
    run_teardown
    expect_rc 1 || return
    expect_out_contains "binds /obs from" || return
    expect_log_absent "down -v" || return
    pass
}

scenario_volume_bind_checkout() {
    # A volume bind of /obs from this checkout proves the
    # container: a container with no label, mounting /obs through
    # a local bind volume from this checkout, is torn down.
    setup_scenario volume-bind-checkout
    set_containers db cache backend frontend
    # The backend container has no label: only its /obs volume
    # bind can prove it.
    grep -v '^backend ' "$SCENARIO_DIR/containers.labels" > "$SCENARIO_DIR/containers.labels.tmp"
    mv "$SCENARIO_DIR/containers.labels.tmp" "$SCENARIO_DIR/containers.labels"
    printf 'backend volcheckout\n' > "$SCENARIO_DIR/containers.volumes"
    printf 'volcheckout %s\n' "$CHECKOUT_RESOLVED" > "$SCENARIO_DIR/containers.volume-devices"
    run_teardown
    expect_rc 0 || return
    expect_log_contains "down -v" || return
    pass
}

scenario_volume_bind_type_none() {
    # A Docker local bind volume (type=none, o=bind) mounting /obs
    # from another checkout refuses, like a bind source does.
    setup_scenario volume-bind-type-none
    set_containers db cache backend frontend
    printf 'backend volbind\n' > "$SCENARIO_DIR/containers.volumes"
    printf 'volbind %s\n' "$FOREIGN_RESOLVED" > "$SCENARIO_DIR/containers.volume-devices"
    printf 'volbind none\n' > "$SCENARIO_DIR/containers.volume-types"
    printf 'volbind bind\n' > "$SCENARIO_DIR/containers.volume-o"
    run_teardown
    expect_rc 1 || return
    expect_out_contains "binds /obs from" || return
    expect_log_absent "down -v" || return
    pass
}

scenario_volume_bind_type_none_rbind() {
    # A recursive bind volume (type=none, o=rbind) mounting /obs
    # from another checkout refuses too: rbind is a bind, and the
    # old `*,bind,*` match skipped `,rbind,`.
    setup_scenario volume-bind-type-none-rbind
    set_containers db cache backend frontend
    printf 'backend volrbind\n' > "$SCENARIO_DIR/containers.volumes"
    printf 'volrbind %s\n' "$FOREIGN_RESOLVED" > "$SCENARIO_DIR/containers.volume-devices"
    printf 'volrbind none\n' > "$SCENARIO_DIR/containers.volume-types"
    printf 'volrbind rbind\n' > "$SCENARIO_DIR/containers.volume-o"
    run_teardown
    expect_rc 1 || return
    expect_out_contains "binds /obs from" || return
    expect_log_absent "down -v" || return
    pass
}

scenario_volume_bind_type_nfs_rbind() {
    # A bind option wins over the filesystem type: Linux ignores
    # the type on a bind mount, so a volume with type=nfs but
    # o=rbind still bind-mounts its device — mounting /obs from
    # another checkout refuses the teardown.
    setup_scenario volume-bind-type-nfs-rbind
    set_containers db cache backend frontend
    printf 'backend volnfsbind\n' > "$SCENARIO_DIR/containers.volumes"
    printf 'volnfsbind %s\n' "$FOREIGN_RESOLVED" > "$SCENARIO_DIR/containers.volume-devices"
    printf 'volnfsbind nfs\n' > "$SCENARIO_DIR/containers.volume-types"
    printf 'volnfsbind rbind\n' > "$SCENARIO_DIR/containers.volume-o"
    run_teardown
    expect_rc 1 || return
    expect_out_contains "binds /obs from" || return
    expect_log_absent "down -v" || return
    pass
}

scenario_standalone_podman_compose() {
    # Teardown under a standalone podman-compose provision: the
    # compose calls (ps, down) go through the provider, but the
    # container inspect must go to the native engine (`podman
    # inspect`) — the provider has no inspect subcommand, and its
    # stub fails loudly on it.
    setup_scenario standalone-podman-compose
    make_standalone_podman_compose
    TEARDOWN_COMPOSE="podman-compose"
    set_containers db cache backend frontend
    printf 'backend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    printf 'frontend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    run_teardown
    expect_rc 0 || return
    # The stub rejects `-a`, so the scenario only passes when
    # the listing falls back to plain `ps -q`: pin the attempt,
    # so a caller that never tries `-a` passes vacuously.
    expect_log_contains "ps -a -q" || return
    expect_log_contains "podman-compose compose down -v" || return
    expect_log_absent "podman-compose inspect" || return
    pass
}

scenario_other_engine_listing_fails() {
    # A transiently failed other-engine listing must refuse
    # explicitly, not look empty: the all-containers listing fails
    # while the plain listing still answers, so the stopped state
    # is unknown and the listing status is checked before down -v.
    # (An engine answering neither listing refuses too, see
    # scenario_other_engine_answers_neither.)
    setup_scenario other-engine-listing-fails
    set_containers db cache backend frontend
    printf 'backend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    printf 'frontend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    : > "$SCENARIO_DIR/containers.docker-ps-all-fail"
    run_teardown
    expect_rc 1 || return
    expect_out_contains "cannot list containers on docker compose" || return
    expect_log_absent "down -v" || return
    pass
}

scenario_other_engine_answers_neither() {
    # When the other engine answers neither listing after its
    # `--help` passed, the provider IS there but the listing
    # failed: that is not an empty project, so teardown refuses
    # rather than proceed on an unverified engine. (A missing
    # provider is told apart by the `--help` probe itself, see
    # scenario_other_engine_no_provider.)
    setup_scenario other-engine-answers-neither
    set_containers db cache backend frontend
    printf 'backend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    printf 'frontend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    : > "$SCENARIO_DIR/containers.docker-ps-fail"
    run_teardown
    expect_rc 1 || return
    expect_out_contains "cannot list containers on docker compose" || return
    expect_log_absent "down -v" || return
    pass
}

scenario_other_engine_no_provider() {
    # A genuinely provider-less other engine: the binary is
    # installed but no Compose provider answers behind it, so its
    # `--help` fails (and its listings would fail too). Teardown
    # proceeds with a note instead of refusing on an engine that
    # cannot hold a stack. (This is NOT the CI shape: the runner's
    # podman has a discoverable docker-compose plugin, so `--help`
    # passes there and the listings fail for lack of a socket --
    # that case proceeds via the podman storage check, see
    # scenario_other_engine_podman_storage_empty.) A provider that
    # IS there but fails to list still refuses, see
    # scenario_other_engine_listing_fails.
    setup_scenario other-engine-no-provider
    set_containers db cache backend frontend
    printf 'backend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    printf 'frontend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    : > "$SCENARIO_DIR/containers.docker-help-fail"
    : > "$SCENARIO_DIR/containers.docker-ps-fail"
    run_teardown
    expect_rc 0 || return
    expect_out_contains "has no Compose provider" || return
    expect_log_contains "down -v" || return
    pass
}

scenario_other_engine_podman_storage_empty() {
    # The CI shape, mirrored: the other engine is podman compose
    # with a discoverable provider, so `--help` passes, but no
    # podman socket answers, so both listings fail. Podman storage
    # is empty, so the storage fallback proves the other engine
    # holds nothing and teardown proceeds instead of refusing.
    # COMPOSE_PROJECT_NAME is unset here, as in the e2e teardown,
    # so the filter name is derived from the compose file's
    # directory: live.
    setup_scenario other-engine-podman-storage-empty
    TEARDOWN_COMPOSE="docker compose"
    set_containers db cache backend frontend
    printf 'db\ncache\nbackend\nfrontend\n' > "$SCENARIO_DIR/containers.docker-ps"
    printf 'backend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    printf 'frontend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    : > "$SCENARIO_DIR/containers.podman-ps-fail"
    run_teardown
    expect_rc 0 || return
    expect_out_contains "holds no container for project live" || return
    expect_log_contains "down -v" || return
    pass
}

scenario_other_engine_podman_storage_holds_project() {
    # The listing fails on a podman other-engine, but storage
    # proves the project lives there: a stale container from an
    # earlier podman provision. Teardown refuses rather than run
    # `down -v` on the primary while the other engine still holds
    # the project. COMPOSE_PROJECT_NAME is set here, as in the
    # live-job teardown, so the filter uses it verbatim.
    setup_scenario other-engine-podman-storage-holds-project
    TEARDOWN_COMPOSE="docker compose"
    TEARDOWN_PROJECT="geectl-live"
    set_containers db cache backend frontend
    printf 'db\ncache\nbackend\nfrontend\n' > "$SCENARIO_DIR/containers.docker-ps"
    printf 'backend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    printf 'frontend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    : > "$SCENARIO_DIR/containers.podman-ps-fail"
    printf 'stale123\n' > "$SCENARIO_DIR/containers.podman-storage-ps"
    run_teardown
    expect_rc 1 || return
    expect_out_contains "has containers in podman storage" || return
    expect_log_absent "down -v" || return
    pass
}

scenario_other_engine_podman_storage_unavailable() {
    # The listing fails on a podman other-engine and the storage
    # listing itself fails, so emptiness cannot be proven either
    # way: teardown refuses.
    setup_scenario other-engine-podman-storage-unavailable
    TEARDOWN_COMPOSE="docker compose"
    set_containers db cache backend frontend
    printf 'db\ncache\nbackend\nfrontend\n' > "$SCENARIO_DIR/containers.docker-ps"
    printf 'backend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    printf 'frontend %s\n' "$CHECKOUT_RESOLVED" >> "$SCENARIO_DIR/containers.mounts"
    : > "$SCENARIO_DIR/containers.podman-ps-fail"
    : > "$SCENARIO_DIR/containers.podman-storage-ps-fail"
    run_teardown
    expect_rc 1 || return
    expect_out_contains "cannot list containers on podman compose" || return
    expect_log_absent "down -v" || return
    pass
}

# --- runner -----------------------------------------------------------
for scenario in \
    scenario_full_stack \
    scenario_partial_db_cache \
    scenario_partial_no_label \
    scenario_mixed_mount \
    scenario_mixed_label \
    scenario_empty \
    scenario_foreign_only \
    scenario_inspect_fail \
    scenario_label_inspect_fail \
    scenario_unlabeled_bindless_extra \
    scenario_relative_label \
    scenario_mounts_unterminated \
    scenario_volume_bind_foreign \
    scenario_volume_bind_checkout \
    scenario_volume_bind_type_none \
    scenario_volume_bind_type_none_rbind \
    scenario_volume_bind_type_nfs_rbind \
    scenario_standalone_podman_compose \
    scenario_other_engine_listing_fails \
    scenario_other_engine_answers_neither \
    scenario_other_engine_no_provider \
    scenario_other_engine_podman_storage_empty \
    scenario_other_engine_podman_storage_holds_project \
    scenario_other_engine_podman_storage_unavailable \
; do
    # setup_scenario resets FAILED, so after a run FAILED != 0 means
    # this scenario recorded a failure; a non-zero exit with FAILED
    # still 0 is a broken scenario, not a pass.
    if ! "$scenario"; then
        [ "$FAILED" -ne 0 ] || fail "$scenario: exited non-zero without a recorded failure"
    fi
    if [ "$FAILED" -ne 0 ]; then
        FAILURES=$((FAILURES + 1))
    fi
done

echo "teardown fixtures: $SCENARIOS scenarios, $FAILURES failures"
[ "$FAILURES" -eq 0 ]
