#!/usr/bin/env bash
# Regression fixtures for the sphinx-state cleanup in
# tests/live/provision.sh (plusky CR on geckonia/geectl#1245).
#
# Runs provision.sh end to end against a fake OBS checkout with
# stubbed externals (compose engine, curl, podman unshare) — no
# containers, no network, no real OBS checkout. Each scenario builds
# its own checkout, stubs, and temp dir, runs the script, and
# asserts on the exit code, the checkout contents, and the stub
# call log.
#
# The stub podman models the user namespace faithfully enough for
# the cleanup's permission logic: `podman unshare` runs its command
# with the fake checkout's directories temporarily opened, then
# restores every directory mode, so host-side operations before and
# after see the restricted modes a mapped-uid run leaves behind.
# File modes are not restored (only directory modes matter to the
# script: unlinking and listing depend on the parent directory).
#
# Run from anywhere:
#   bash tests/live/test_provision_cleanup.sh
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
PROVISION_SH="$REPO_ROOT/tests/live/provision.sh"

TEMP_ROOT="$(mktemp -d)"
# shellcheck disable=SC2329
# (cleanup_temp is invoked via the EXIT trap below.)
cleanup_temp() {
    # chmod -R opens one level per pass when directories are
    # unreadable, so repeat until the whole tree is open.
    for _ in 1 2 3 4 5 6 7 8; do
        chmod -R u+rwX "$TEMP_ROOT" 2>/dev/null && break
    done
    rm -rf "$TEMP_ROOT"
}
trap cleanup_temp EXIT

FAILURES=0
SCENARIOS=0
UNSHARE_MODE=ok
LOCK_TIMEOUT=10

fail() {
    echo "FAIL: $*" >&2
    FAILURES=$((FAILURES + 1))
}

# --- stub binaries -------------------------------------------------

write_stubs() {
    cat > "$STUBS/podman" <<'STUB_EOF'
#!/usr/bin/env bash
# Stub podman for the provision cleanup fixtures: answers ps and
# inspect from the scenario files, runs compose commands as no-ops
# (logging them), and models `unshare` by opening the fake
# checkout's directories for the command, then restoring them.
set -uo pipefail
stat_mode() {
    stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1" 2>/dev/null
}
walk_dirs() {
    local dir="$1" mode entry
    mode="$(stat_mode "$dir")" || return 0
    printf '%s %s\n' "$mode" "$dir" >> "$modes_file"
    chmod u+rwx "$dir" 2>/dev/null || true
    for entry in "$dir"/* "$dir"/.[!.]*; do
        if { [ -e "$entry" ] || [ -L "$entry" ]; } && [ -d "$entry" ] && [ ! -L "$entry" ]; then
            walk_dirs "$entry"
        fi
    done
}
case "${1:-}" in
    ps)
        cat "$SCENARIO_DIR/containers.ps" 2>/dev/null || true
        ;;
    inspect)
        # Last argument is the container id; print only its sources.
        req=""
        for req in "$@"; do :; done
        while read -r cid src; do
            if [ "$cid" = "$req" ]; then
                printf '%s\n' "$src"
            fi
        done < "$SCENARIO_DIR/containers.mounts" 2>/dev/null || true
        ;;
    compose)
        shift
        printf 'podman compose %s\n' "$*" >> "$CALL_LOG"
        ;;
    unshare)
        shift
        printf 'podman unshare %s\n' "$*" >> "$CALL_LOG"
        if [ "${UNSHARE_MODE:-ok}" = "fail" ]; then
            echo "stub podman unshare: simulated failure" >&2
            exit 1
        fi
        # fail-exists breaks only the existence probe (the `printf
        # present` marker): the unshare probe itself still works,
        # so this models a namespace helper dying mid-run rather
        # than a wholly missing podman.
        if [ "${UNSHARE_MODE:-ok}" = "fail-exists" ] && [ "${1:-}" = "sh" ]; then
            case "${3:-}" in
                *printf\ present*)
                    echo "stub podman unshare: simulated existence-probe failure" >&2
                    exit 1
                    ;;
            esac
        fi
        modes_file="$(mktemp)"
        walk_dirs "$FIXTURE_CHECKOUT"
        "$@"
        rc=$?
        lines=()
        while IFS= read -r line; do lines+=("$line"); done < "$modes_file"
        i=$((${#lines[@]} - 1))
        while [ "$i" -ge 0 ]; do
            line="${lines[$i]}"
            chmod "${line%% *}" "${line#* }" 2>/dev/null || true
            i=$((i - 1))
        done
        rm -f "$modes_file"
        exit "$rc"
        ;;
    *)
        echo "stub podman: unexpected arguments: $*" >&2
        exit 1
        ;;
esac
STUB_EOF
    cat > "$STUBS/docker" <<'STUB_EOF'
#!/usr/bin/env bash
# Stub docker: no containers in any fixture.
set -uo pipefail
case "${1:-}" in
    ps|inspect) ;;
    *) echo "stub docker: unexpected arguments: $*" >&2; exit 1 ;;
esac
STUB_EOF
    cat > "$STUBS/curl" <<'STUB_EOF'
#!/usr/bin/env bash
# Stub curl: the readiness probe always sees a 200.
printf '200'
STUB_EOF
    chmod +x "$STUBS/podman" "$STUBS/docker" "$STUBS/curl"
}

# --- scenario setup ------------------------------------------------

setup_scenario() {
    SCENARIO_NAME="$1"
    SCENARIOS=$((SCENARIOS + 1))
    WORK="$TEMP_ROOT/$SCENARIO_NAME"
    mkdir -p "$WORK/obs" "$WORK/tmp" "$WORK/stubs" "$WORK/scenario"
    CHECKOUT="$WORK/obs"
    CHECKOUT_RESOLVED="$(cd "$CHECKOUT" && pwd -P)"
    STUBS="$WORK/stubs"
    SCENARIO_DIR="$WORK/scenario"
    CALL_LOG="$WORK/calls.log"
    : > "$CALL_LOG"
    : > "$SCENARIO_DIR/containers.ps"
    : > "$SCENARIO_DIR/containers.mounts"
    UNSHARE_MODE=ok
    LOCK_TIMEOUT=10
    write_stubs
    # Fake OBS checkout: just enough that provision.sh treats it as
    # a reusable checkout (src/api present, a git repo).
    mkdir -p "$CHECKOUT/src/api/log" "$CHECKOUT/src/api/db/sphinx/development" \
        "$CHECKOUT/src/api/tmp/binlog/development" "$CHECKOUT/src/backend"
    git init -q "$CHECKOUT"
}

# The daemon state a reused checkout carries.
make_stale_state() {
    printf '12345\n' > "$CHECKOUT/src/api/log/development.sphinx.pid"
    printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/bs_request_core.lock"
    printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/bs_request_core.kill"
    printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/bs_request_core.ram"
    printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/bs_request_core.meta"
    printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/binlog.001"
    printf 'x' > "$CHECKOUT/src/api/tmp/binlog/development/binlog.001"
}

# Flushed RT disk chunks, exactly as Sphinx 2.2.11 in the frontend
# image writes them after a RAM chunk overflows rt_mem_limit:
# <index>.<chunk-id> with one file per chunk extension. Chunk 3 on
# project_core pins that the id is not always 0; notes.spa pins that
# a non-chunk file with a chunk extension is left alone.
make_chunk_files() {
    for ext in spa spd spe sph spi spk spm spp sps; do
        printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/package_core.0.$ext"
        printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/project_core.3.$ext"
    done
    printf 'notes\n' > "$CHECKOUT/src/api/db/sphinx/development/notes.spa"
}

chunk_files() {
    for ext in spa spd spe sph spi spk spm spp sps; do
        printf '%s\n' "$CHECKOUT/src/api/db/sphinx/development/package_core.0.$ext"
        printf '%s\n' "$CHECKOUT/src/api/db/sphinx/development/project_core.3.$ext"
    done
}

# Files the cleanup must never touch.
make_unrelated_files() {
    printf '99999\n' > "$CHECKOUT/src/api/log/production.sphinx.pid"
    printf 'log\n' > "$CHECKOUT/src/api/log/development.log"
    printf 'keep\n' > "$CHECKOUT/src/api/db/sphinx/development/keep.txt"
    printf 'notes\n' > "$CHECKOUT/src/api/tmp/binlog/development/notes.txt"
}

stale_files() {
    printf '%s\n' \
        "$CHECKOUT/src/api/log/development.sphinx.pid" \
        "$CHECKOUT/src/api/db/sphinx/development/bs_request_core.lock" \
        "$CHECKOUT/src/api/db/sphinx/development/bs_request_core.kill" \
        "$CHECKOUT/src/api/db/sphinx/development/bs_request_core.ram" \
        "$CHECKOUT/src/api/db/sphinx/development/bs_request_core.meta" \
        "$CHECKOUT/src/api/db/sphinx/development/binlog.001" \
        "$CHECKOUT/src/api/tmp/binlog/development/binlog.001"
}

unrelated_files() {
    printf '%s\n' \
        "$CHECKOUT/src/api/log/production.sphinx.pid" \
        "$CHECKOUT/src/api/log/development.log" \
        "$CHECKOUT/src/api/db/sphinx/development/keep.txt" \
        "$CHECKOUT/src/api/tmp/binlog/development/notes.txt"
}

# Re-open restricted directories (same one-level-per-pass trick as
# the trap) so assertions can stat the checkout.
reopen_checkout() {
    for _ in 1 2 3 4 5 6 7 8; do
        chmod -R u+rwX "$CHECKOUT" 2>/dev/null && break
    done
}

lock_name() {
    printf 'geectl-live-provision-%s.lock' "$(printf '%s' "$CHECKOUT_RESOLVED" | cksum | awk '{print $1}')"
}

# --- running provision.sh ------------------------------------------

run_provision() {
    PROVISION_OUT="$WORK/provision.out"
    PROVISION_RC=0
    env -i PATH="$STUBS:/usr/bin:/bin" HOME="$HOME" \
        OBS_SOURCE_DIR="$CHECKOUT" COMPOSE="podman compose" \
        TMPDIR="$WORK/tmp" PROVISION_LOCK_TIMEOUT_SECONDS="$LOCK_TIMEOUT" \
        FIXTURE_CHECKOUT="$CHECKOUT" SCENARIO_DIR="$SCENARIO_DIR" \
        CALL_LOG="$CALL_LOG" UNSHARE_MODE="$UNSHARE_MODE" \
        "$@" timeout 120 bash "$PROVISION_SH" > "$PROVISION_OUT" 2>&1 || PROVISION_RC=$?
}

# --- assertions ------------------------------------------------------

expect_rc() {
    if [ "$PROVISION_RC" != "$1" ]; then
        fail "$SCENARIO_NAME: exit $PROVISION_RC, expected $1 (see $PROVISION_OUT)"
        return 1
    fi
    return 0
}

expect_gone() {
    if [ -e "$1" ] || [ -L "$1" ]; then
        fail "$SCENARIO_NAME: $1 still exists"
        return 1
    fi
    return 0
}

expect_present() {
    if [ ! -e "$1" ] && [ ! -L "$1" ]; then
        fail "$SCENARIO_NAME: $1 is missing"
        return 1
    fi
    return 0
}

expect_all_gone() {
    local f rc=0
    while IFS= read -r f; do
        expect_gone "$f" || rc=1
    done <<<"$1"
    return "$rc"
}

expect_all_present() {
    local f rc=0
    while IFS= read -r f; do
        expect_present "$f" || rc=1
    done <<<"$1"
    return "$rc"
}

expect_log_contains() {
    if ! grep -Fq -- "$1" "$CALL_LOG"; then
        fail "$SCENARIO_NAME: call log lacks '$1'"
        return 1
    fi
    return 0
}

expect_log_lacks() {
    if grep -Fq -- "$1" "$CALL_LOG"; then
        fail "$SCENARIO_NAME: call log unexpectedly contains '$1'"
        return 1
    fi
    return 0
}

expect_out_contains() {
    if ! grep -Fq -- "$1" "$PROVISION_OUT"; then
        fail "$SCENARIO_NAME: output lacks '$1'"
        return 1
    fi
    return 0
}

expect_out_lacks() {
    if grep -Fq -- "$1" "$PROVISION_OUT"; then
        fail "$SCENARIO_NAME: output unexpectedly contains '$1'"
        return 1
    fi
    return 0
}

pass() {
    echo "PASS: $SCENARIO_NAME"
}

# --- scenarios -------------------------------------------------------

scenario_reused_clean() {
    setup_scenario reused-clean
    make_stale_state
    make_unrelated_files
    run_provision
    expect_rc 0 || return
    expect_all_gone "$(stale_files)" || return
    expect_all_present "$(unrelated_files)" || return
    expect_log_contains "up -d backend frontend" || return
    expect_out_contains "Removing stale sphinx daemon state" || return
    pass
}

scenario_flushed_chunks() {
    setup_scenario flushed-chunks
    make_stale_state
    make_unrelated_files
    make_chunk_files
    run_provision
    expect_rc 0 || return
    expect_all_gone "$(stale_files)" || return
    expect_all_gone "$(chunk_files)" || return
    expect_all_present "$(unrelated_files)" || return
    expect_present "$CHECKOUT/src/api/db/sphinx/development/notes.spa" || return
    expect_log_contains "up -d backend frontend" || return
    expect_out_contains "Removing stale sphinx daemon state" || return
    pass
}

scenario_active_same_project() {
    setup_scenario active-same-project
    make_stale_state
    printf 'abc123\n' > "$SCENARIO_DIR/containers.ps"
    printf 'abc123 %s\n' "$CHECKOUT_RESOLVED" > "$SCENARIO_DIR/containers.mounts"
    run_provision
    expect_rc 1 || return
    expect_all_present "$(stale_files)" || return
    expect_log_lacks "up -d backend frontend" || return
    expect_out_contains "is in use by running container abc123" || return
    pass
}

scenario_active_other_project() {
    setup_scenario active-other-project
    make_stale_state
    printf 'other123\n' > "$SCENARIO_DIR/containers.ps"
    printf 'other123 %s\n' "$CHECKOUT_RESOLVED" > "$SCENARIO_DIR/containers.mounts"
    run_provision COMPOSE_PROJECT_NAME=geectl-live-2
    expect_rc 1 || return
    expect_all_present "$(stale_files)" || return
    expect_log_lacks "up -d backend frontend" || return
    expect_out_contains "is in use by running container other123" || return
    pass
}

scenario_unreadable_retry() {
    setup_scenario unreadable-retry
    make_stale_state
    make_unrelated_files
    make_chunk_files
    chmod 000 "$CHECKOUT/src/api/log" "$CHECKOUT/src/api/db/sphinx/development"
    run_provision
    expect_rc 0 || return
    reopen_checkout
    expect_all_gone "$(stale_files)" || return
    expect_all_gone "$(chunk_files)" || return
    expect_all_present "$(unrelated_files)" || return
    expect_present "$CHECKOUT/src/api/db/sphinx/development/notes.spa" || return
    expect_log_contains "podman unshare find" || return
    expect_log_contains "podman unshare rm" || return
    pass
}

scenario_unreadable_no_unshare() {
    setup_scenario unreadable-no-unshare
    make_stale_state
    chmod 111 "$CHECKOUT/src/api/log"
    UNSHARE_MODE=fail
    run_provision
    expect_rc 1 || return
    reopen_checkout
    expect_present "$CHECKOUT/src/api/log/development.sphinx.pid" || return
    expect_out_contains "cannot list state directory" || return
    pass
}

scenario_unresolvable_no_unshare() {
    setup_scenario unresolvable-no-unshare
    make_stale_state
    chmod 000 "$CHECKOUT/src/api/log"
    UNSHARE_MODE=fail
    run_provision
    expect_rc 1 || return
    reopen_checkout
    expect_present "$CHECKOUT/src/api/log/development.sphinx.pid" || return
    expect_out_contains "cannot resolve state directory" || return
    pass
}

scenario_unshare_exists_fails() {
    setup_scenario unshare-exists-fails
    make_stale_state
    chmod 000 "$CHECKOUT/src/api"
    UNSHARE_MODE=fail-exists
    run_provision
    expect_rc 1 || return
    reopen_checkout
    expect_present "$CHECKOUT/src/api/log/development.sphinx.pid" || return
    expect_out_contains "cannot tell whether state directory" || return
    pass
}

scenario_symlink_escape() {
    setup_scenario symlink-escape
    make_stale_state
    mkdir -p "$WORK/outside-log"
    printf 'sentinel\n' > "$WORK/outside-log/development.sphinx.pid"
    rm -rf "$CHECKOUT/src/api/log"
    ln -s "$WORK/outside-log" "$CHECKOUT/src/api/log"
    run_provision
    expect_rc 1 || return
    expect_present "$WORK/outside-log/development.sphinx.pid" || return
    expect_out_contains "outside the checkout" || return
    pass
}

scenario_dangling_remains() {
    setup_scenario dangling-remains
    make_stale_state
    rm -f "$CHECKOUT/src/api/log/development.sphinx.pid"
    ln -s /nonexistent-target "$CHECKOUT/src/api/log/development.sphinx.pid"
    chmod 555 "$CHECKOUT/src/api/log"
    UNSHARE_MODE=fail
    run_provision
    expect_rc 1 || return
    reopen_checkout
    expect_present "$CHECKOUT/src/api/log/development.sphinx.pid" || return
    expect_out_contains "cannot remove stale sphinx daemon state" || return
    expect_out_contains "$CHECKOUT/src/api/log/development.sphinx.pid" || return
    pass
}

scenario_stale_lock() {
    setup_scenario stale-lock
    make_stale_state
    mkdir -p "$WORK/tmp/$(lock_name)"
    # A pid that is already dead: start a sleeper and wait for it.
    # (sleep 1, not a fraction: macOS sleep takes whole seconds.)
    sleep 1 &
    dead_pid=$!
    wait "$dead_pid" 2>/dev/null || true
    printf '%s\n' "$dead_pid" > "$WORK/tmp/$(lock_name)/pid"
    run_provision
    expect_rc 0 || return
    expect_out_contains "stale provision lock" || return
    if [ -e "$WORK/tmp/$(lock_name)" ]; then
        fail "$SCENARIO_NAME: lock directory was not released"
        return
    fi
    expect_log_contains "up -d backend frontend" || return
    pass
}

scenario_live_lock() {
    setup_scenario live-lock
    make_stale_state
    mkdir -p "$WORK/tmp/$(lock_name)"
    sleep 60 &
    live_pid=$!
    printf '%s\n' "$live_pid" > "$WORK/tmp/$(lock_name)/pid"
    LOCK_TIMEOUT=5
    run_provision
    rc=$PROVISION_RC
    kill "$live_pid" 2>/dev/null || true
    wait "$live_pid" 2>/dev/null || true
    PROVISION_RC=$rc
    expect_rc 1 || return
    expect_out_contains "already running" || return
    expect_log_lacks "up -d backend frontend" || return
    pass
}

scenario_no_state() {
    setup_scenario no-state
    run_provision
    expect_rc 0 || return
    expect_out_lacks "Removing stale sphinx daemon state" || return
    expect_log_contains "up -d backend frontend" || return
    pass
}

scenario_dangling_log_dir() {
    setup_scenario dangling-log-dir
    rm -rf "$CHECKOUT/src/api/log"
    ln -s "$WORK/nowhere" "$CHECKOUT/src/api/log"
    run_provision
    expect_rc 1 || return
    expect_out_contains "dangling symlink" || return
    pass
}

scenario_reused_clean
scenario_flushed_chunks
scenario_active_same_project
scenario_active_other_project
scenario_unreadable_retry
scenario_unreadable_no_unshare
scenario_unresolvable_no_unshare
scenario_unshare_exists_fails
scenario_symlink_escape
scenario_dangling_remains
scenario_stale_lock
scenario_live_lock
scenario_no_state
scenario_dangling_log_dir

echo "provision cleanup fixtures: $SCENARIOS scenarios, $FAILURES failures"
if [ "$FAILURES" -gt 0 ]; then
    exit 1
fi
exit 0
