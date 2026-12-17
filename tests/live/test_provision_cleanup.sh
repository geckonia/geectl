#!/usr/bin/env bash
# Regression fixtures for the sphinx-state cleanup in
# tests/live/provision.sh.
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
# Prerequisites, checked up front before the scenarios run:
# - GNU or uutils `timeout` (coreutils) as /usr/bin/timeout or
#   /bin/timeout:
#   each run is bounded by `timeout 120` in run_provision below,
#   which runs with PATH=$STUBS:/usr/bin:/bin, so a timeout
#   elsewhere on PATH does not count.
# - A non-root caller: several scenarios chmod directories 000/555
#   to model a mapped-uid checkout the caller cannot read, and
#   those bits deny nothing to root, so as root the scenarios
#   would pass or fail for the wrong reason.
#
# Run from anywhere:
#   bash tests/live/test_provision_cleanup.sh
set -uo pipefail

# Fixture prerequisites: fail fast with a diagnosis instead of
# letting every scenario fail for an environmental reason. The
# timeout check probes /usr/bin/timeout and /bin/timeout directly,
# the non-stub part of the PATH run_provision runs with (see the
# header), and verifies GNU or uutils provenance: a timeout from
# any other implementation would not be one the header promises.
# (The GitHub ubuntu-latest runner ships uutils coreutils, not
# GNU.) Probing literal paths
# means no PATH lookup stands between the check and the binary
# run_provision will use, and a shell function named timeout cannot
# stand in for it (run_provision's `env -i` would strip such a
# function anyway).
# The version probe reads through a herestring, not a pipe: with
# `set -o pipefail`, `grep -q` can close a pipe early and the
# probe's exit code would race with the match.
timeout_bin=""
for timeout_candidate in /usr/bin/timeout /bin/timeout; do
    [ -x "$timeout_candidate" ] || continue
    timeout_version="$(LC_ALL=C "$timeout_candidate" --version 2>/dev/null)" || true
    if grep -qE 'GNU coreutils|uutils coreutils' <<< "$timeout_version"; then
        timeout_bin="$timeout_candidate"
        break
    fi
done
if [ -z "$timeout_bin" ]; then
    echo "test_provision_cleanup.sh: GNU or uutils timeout (coreutils) is required as /usr/bin/timeout or /bin/timeout, but no usable one was found" >&2
    for timeout_candidate in /usr/bin/timeout /bin/timeout; do
        if [ -x "$timeout_candidate" ]; then
            timeout_version="$(LC_ALL=C "$timeout_candidate" --version 2>/dev/null)" || true
            echo "  $timeout_candidate: present and executable, first version line: ${timeout_version%%$'\n'*}" >&2
        elif [ -e "$timeout_candidate" ]; then
            echo "  $timeout_candidate: present but not executable" >&2
        else
            echo "  $timeout_candidate: missing" >&2
        fi
    done
    exit 1
fi
if [ "$EUID" -eq 0 ]; then
    echo "test_provision_cleanup.sh: do not run as root: the chmod 000/555 scenarios rely on permission bits denying the caller, and root bypasses them" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
PROVISION_SH="$REPO_ROOT/tests/live/provision.sh"
# OBS_REPO here must match the constant in provision.sh; the fake
# checkouts claim it so the reuse-branch origin check passes.
FIXTURE_OBS_REPO="https://github.com/openSUSE/open-build-service.git"

TEMP_ROOT="$(mktemp -d)"
# Isolate HOME and git configuration for the whole fixture run:
# developer hooks, signing settings, and user config must not
# affect the real git calls below (init, config, commit).
FIXTURE_HOME="$TEMP_ROOT/fixture-home"
mkdir -p "$FIXTURE_HOME"
export HOME="$FIXTURE_HOME"
export GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL="$FIXTURE_HOME/gitconfig"
: > "$GIT_CONFIG_GLOBAL"
export XDG_CONFIG_HOME="$FIXTURE_HOME/xdg"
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
STUB_CURL_DELAY=0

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
    local dir="$1" mode entry rel
    # Directories listed in unshare-keep-closed stay closed: the
    # namespace shell can stat them but not traverse them, which is
    # the case the existence probe must report as unknown, not
    # absent. Paths are relative to the fixture checkout.
    rel="${dir#$FIXTURE_CHECKOUT}"
    rel="${rel#/}"
    if [ -n "$rel" ] && [ -f "$SCENARIO_DIR/unshare-keep-closed" ] && grep -qx "$rel" "$SCENARIO_DIR/unshare-keep-closed" 2>/dev/null; then
        return 0
    fi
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
        # A scenario that provides containers.ps-fail models a
        # daemon-down listing: ps prints the engine's real
        # cannot-connect output and exits 1, instead of listing
        # any containers.
        if [ -f "$SCENARIO_DIR/containers.ps-fail" ]; then
            cat "$SCENARIO_DIR/containers.ps-fail"
            exit 1
        fi
        # The first listing answers from containers.ps; later
        # listings answer from containers.ps-after when the scenario
        # provides one (a container that stopped between the listing
        # and its inspect), else repeat containers.ps.
        ps_count_file="$SCENARIO_DIR/ps.count"
        ps_count=0
        if [ -f "$ps_count_file" ]; then
            ps_count="$(cat "$ps_count_file")"
        fi
        printf '%s\n' "$((ps_count + 1))" > "$ps_count_file"
        if [ "$ps_count" -gt 0 ] && [ -f "$SCENARIO_DIR/containers.ps-after" ]; then
            cat "$SCENARIO_DIR/containers.ps-after" 2>/dev/null || true
        else
            cat "$SCENARIO_DIR/containers.ps" 2>/dev/null || true
        fi
        ;;
    inspect)
        # Last argument is the container id; print its mount sources
        # NUL-separated (a source may contain a newline), with volume
        # mounts as volume:<name>. An id listed in
        # containers.inspect-fail fails the inspect (a running
        # container the script cannot list the mounts of).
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
        if [ -f "$SCENARIO_DIR/containers.inspect-fail" ] && grep -qx "$req" "$SCENARIO_DIR/containers.inspect-fail" 2>/dev/null; then
            echo "stub podman inspect: simulated failure for $req" >&2
            exit 1
        fi
        # The mounts template must terminate each record with a
        # single-backslash NUL: a double-backslash template prints
        # literal \x00 text, and a template without the terminator
        # prints records no reader can split. The stub refuses the
        # inspect outright, so a template regression fails every
        # scenario with a container instead of passing silently.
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
                if [ -f "$SCENARIO_DIR/containers.inspect-unterminated" ] && grep -qx "$req" "$SCENARIO_DIR/containers.inspect-unterminated" 2>/dev/null; then
                    # The old double-backslash template printed
                    # literal \x00 text instead of NUL bytes: no
                    # record is NUL-terminated.
                    printf '%s\\x00' "$src"
                else
                    printf '%s\0' "$src"
                fi
            fi
        done < "$SCENARIO_DIR/containers.mounts" 2>/dev/null || true
        # Raw NUL-separated records (cid + source) for sources that
        # themselves contain a newline: containers.mounts-nul holds
        # "<cid> <source>\0" records.
        while IFS= read -r -d '' rec; do
            cid="${rec%% *}"; src="${rec#* }"
            if [ "$cid" = "$req" ]; then
                printf '%s\0' "$src"
            fi
        done < "$SCENARIO_DIR/containers.mounts-nul" 2>/dev/null || true
        while read -r cid vol; do
            if [ "$cid" = "$req" ]; then
                printf 'volume:%s\0' "$vol"
            fi
        done < "$SCENARIO_DIR/containers.volumes" 2>/dev/null || true
        # The engines append one newline after the formatted
        # result, so a mount-less container yields a lone newline
        # and every other output ends NUL-newline.
        printf '\n'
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
    compose)
        shift
        printf 'podman compose %s\n' "$*" >> "$CALL_LOG"
        # The backend/frontend start brackets the window the start
        # lock is held through: timestamp it so the
        # concurrent-waiters scenario can prove the two runs did not
        # overlap. STUB_UP_DELAY widens the window (seconds).
        # provision.sh always passes -f flags before the
        # subcommand, so match the trailing words, not the whole
        # argument list.
        case "$*" in
            *"up -d backend frontend")
                printf 'compose-up-start %s\n' "$(date +%s)" >> "$CALL_LOG"
                sleep "${STUB_UP_DELAY:-0}" 2>/dev/null || true
                printf 'compose-up-end %s\n' "$(date +%s)" >> "$CALL_LOG"
                ;;
        esac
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
# Stub docker: engine flags before the subcommand (e.g. --context
# work) are skipped, so a COMPOSE like "docker --context work
# compose" dispatches like the real engine; every ps/inspect/
# compose invocation is logged so a scenario can prove the guard
# used the flagged engine command. ps/inspect/compose are
# forwarded to the podman stub, which answers from the scenario
# files: a log-only ps would list no containers, so no inspect
# would ever run through a flagged engine.
set -uo pipefail
orig_args="$*"
while [ $# -gt 0 ]; do
    case "$1" in
        --context|--host|-H)
            # A trailing flag without a value would make shift 2
            # fail with $# unchanged and spin this loop forever.
            if [ "$#" -lt 2 ]; then
                echo "stub docker: flag $1 without a value" >&2
                exit 1
            fi
            shift 2
            ;;
        --context=*|--host=*) shift ;;
        *) break ;;
    esac
done
case "${1:-}" in
    ps|inspect|volume)
        printf 'docker %s\n' "$orig_args" >> "$CALL_LOG"
        exec podman "$@"
        ;;
    compose)
        printf 'docker %s\n' "$orig_args" >> "$CALL_LOG"
        exec podman "$@"
        ;;
    context)
        printf 'unix:///var/run/docker.sock\n'
        ;;
    *) echo "stub docker: unexpected arguments: $*" >&2; exit 1 ;;
esac
STUB_EOF
    cat > "$STUBS/curl" <<'STUB_EOF'
#!/usr/bin/env bash
# Stub curl: the readiness probe always sees a 200. STUB_CURL_DELAY
# widens the readiness window (seconds) so a scenario can prove the
# start lock is still held while the probes run.
sleep "${STUB_CURL_DELAY:-0}" 2>/dev/null || true
printf '200'
STUB_EOF
    cat > "$STUBS/git" <<'STUB_EOF'
#!/usr/bin/env bash
# Stub git: every call runs the real git except clone, which
# materialises a fake OBS checkout (no network, no real OBS repo).
# The clone destination is the last argument.
set -uo pipefail
if [ "${1:-}" = "clone" ]; then
    if [ -f "$SCENARIO_DIR/git.clone-fail" ]; then
        echo "stub git clone: simulated failure" >&2
        exit 1
    fi
    if [ -f "$SCENARIO_DIR/git.clone-race" ] && [ -n "${FIXTURE_CHECKOUT:-}" ]; then
        # The destination appears while the clone is in flight:
        # an operator (or another process) created it mid-clone.
        mkdir -p "$FIXTURE_CHECKOUT"
    fi
    dest=""
    for arg in "$@"; do
        dest="$arg"
    done
    mkdir -p "$dest/src/api/log" "$dest/src/api/db/sphinx/development" \
        "$dest/src/api/tmp/binlog/development" "$dest/src/backend"
    /usr/bin/git init -q "$dest"
    printf 'fixture\n' > "$dest/README"
    /usr/bin/git -C "$dest" config user.email "fixture@example.invalid"
    /usr/bin/git -C "$dest" config user.name "Fixture"
    /usr/bin/git -C "$dest" add README
    /usr/bin/git -C "$dest" commit -qm "init"
    printf 'git clone %s\n' "$*" >> "$CALL_LOG"
    exit 0
fi
exec /usr/bin/git "$@"
STUB_EOF
    chmod +x "$STUBS/podman" "$STUBS/docker" "$STUBS/curl" "$STUBS/git"
}

# --- scenario setup ------------------------------------------------

setup_scenario() {
    SCENARIO_NAME="$1"
    SCENARIOS=$((SCENARIOS + 1))
    WORK="$TEMP_ROOT/$SCENARIO_NAME"
    mkdir -p "$WORK/obs" "$WORK/tmp" "$WORK/stubs" "$WORK/scenario"
    mkdir -p "$WORK/fixture-home/xdg"
    : > "$WORK/fixture-home/gitconfig"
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
    STUB_UP_DELAY=0
    STUB_CURL_DELAY=0
    # Each scenario gets its own provision output: run_provision
    # defaults PROVISION_OUT only when it is unset, so a stale value
    # would point failure messages at the previous scenario's file.
    PROVISION_OUT=""
    write_stubs
    # Fake OBS checkout: just enough that provision.sh treats it as
    # a reusable checkout (src/api present, a git repo).
    mkdir -p "$CHECKOUT/src/api/log" "$CHECKOUT/src/api/db/sphinx/development" \
        "$CHECKOUT/src/api/tmp/binlog/development" "$CHECKOUT/src/backend"
    git init -q "$CHECKOUT"
    git -C "$CHECKOUT" remote add origin "$FIXTURE_OBS_REPO"
    # A complete checkout: one tracked file at the root, committed,
    # so the reuse branch's HEAD/status checks pass. Root-tracked on
    # purpose: scenarios chmod src/api and its state directories,
    # and a tracked file under them would read as a worktree deletion.
    printf 'fixture\n' > "$CHECKOUT/README"
    git -C "$CHECKOUT" config user.email "fixture@example.invalid"
    git -C "$CHECKOUT" config user.name "Fixture"
    git -C "$CHECKOUT" add README
    git -C "$CHECKOUT" commit -qm "init"
}

# The daemon state a reused checkout carries.
make_stale_state() {
    printf '12345\n' > "$CHECKOUT/src/api/log/development.sphinx.pid"
    printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/bs_request_core.lock"
    printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/bs_request_core.kill"
    printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/bs_request_core.ram"
    printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/bs_request_core.meta"
    printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/binlog.001"
    printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/binlog.123"
    printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/binlog.meta"
    printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/binlog.lock"
    printf 'x' > "$CHECKOUT/src/api/tmp/binlog/development/binlog.001"
    printf 'x' > "$CHECKOUT/src/api/tmp/binlog/development/binlog.123"
    printf 'x' > "$CHECKOUT/src/api/tmp/binlog/development/binlog.meta"
    printf 'x' > "$CHECKOUT/src/api/tmp/binlog/development/binlog.lock"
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
        printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/bs_request_core.12.$ext"
    done
    printf 'notes\n' > "$CHECKOUT/src/api/db/sphinx/development/notes.spa"
    # A chunk-shaped file of a non-index name: the id is numeric,
    # but "notes" is not an index, so it must survive like the
    # digit-prefixed non-chunks below.
    printf 'notes\n' > "$CHECKOUT/src/api/db/sphinx/development/notes.2.spa"
    # Digit-prefixed non-chunks: the penultimate component merely
    # starts with a digit, so these are not chunk files and must
    # survive the cleanup.
    printf 'notes\n' > "$CHECKOUT/src/api/db/sphinx/development/notes.2draft.spa"
    printf 'notes\n' > "$CHECKOUT/src/api/db/sphinx/development/notes.1.saved.spa"
    printf 'notes\n' > "$CHECKOUT/src/api/db/sphinx/development/notes.2draft.spp"
    # Dotted names with a generic suffix are not index state files
    # and must survive: the *.meta/*.lock glob would otherwise sweep
    # them up.
    printf 'notes\n' > "$CHECKOUT/src/api/db/sphinx/development/notes.2draft.meta"
    # Multi-component names are not chunks even when the first
    # component names an owned index and the last-but-one is
    # numeric: the documented shape is exactly
    # <index>.<chunk-id>.<ext>.
    printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/bs_request_core.5.6.spa"
    printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/bs_request_core.foo.5.spa"
    printf 'notes\n' > "$CHECKOUT/src/api/db/sphinx/development/notes.1.saved.lock"
    printf 'x\n' > "$CHECKOUT/src/api/db/sphinx/development/binlog.1.saved"
    # A digit-prefixed non-binlog in the binlog directory must also
    # survive: the binlog patterns must not sweep it up.
    printf 'x\n' > "$CHECKOUT/src/api/tmp/binlog/development/binlog.1.saved"
}

# Digit-prefixed non-chunk/non-binlog files that must survive.
non_chunk_files() {
    printf '%s\n' \
        "$CHECKOUT/src/api/db/sphinx/development/notes.2.spa" \
        "$CHECKOUT/src/api/db/sphinx/development/notes.2draft.spa" \
        "$CHECKOUT/src/api/db/sphinx/development/notes.1.saved.spa" \
        "$CHECKOUT/src/api/db/sphinx/development/notes.2draft.spp" \
        "$CHECKOUT/src/api/db/sphinx/development/notes.2draft.meta" \
        "$CHECKOUT/src/api/db/sphinx/development/bs_request_core.5.6.spa" \
        "$CHECKOUT/src/api/db/sphinx/development/bs_request_core.foo.5.spa" \
        "$CHECKOUT/src/api/db/sphinx/development/notes.1.saved.lock" \
        "$CHECKOUT/src/api/db/sphinx/development/binlog.1.saved" \
        "$CHECKOUT/src/api/tmp/binlog/development/binlog.1.saved"
}

chunk_files() {
    for ext in spa spd spe sph spi spk spm spp sps; do
        printf '%s\n' "$CHECKOUT/src/api/db/sphinx/development/package_core.0.$ext"
        printf '%s\n' "$CHECKOUT/src/api/db/sphinx/development/project_core.3.$ext"
        printf '%s\n' "$CHECKOUT/src/api/db/sphinx/development/bs_request_core.12.$ext"
    done
}

# Files the cleanup must never touch.
make_unrelated_files() {
    printf '99999\n' > "$CHECKOUT/src/api/log/production.sphinx.pid"
    printf 'log\n' > "$CHECKOUT/src/api/log/development.log"
    printf 'keep\n' > "$CHECKOUT/src/api/db/sphinx/development/keep.txt"
    # Dot-free names with an index suffix that are not index
    # state: the *.meta/*.ram globs would otherwise sweep them up.
    printf 'notes\n' > "$CHECKOUT/src/api/db/sphinx/development/notes.meta"
    printf 'x\n' > "$CHECKOUT/src/api/db/sphinx/development/backup.ram"
    printf 'notes\n' > "$CHECKOUT/src/api/tmp/binlog/development/notes.txt"
    printf 'x\n' > "$CHECKOUT/src/api/tmp/binlog/development/binlog.abc"
}

stale_files() {
    printf '%s\n' \
        "$CHECKOUT/src/api/log/development.sphinx.pid" \
        "$CHECKOUT/src/api/db/sphinx/development/bs_request_core.lock" \
        "$CHECKOUT/src/api/db/sphinx/development/bs_request_core.kill" \
        "$CHECKOUT/src/api/db/sphinx/development/bs_request_core.ram" \
        "$CHECKOUT/src/api/db/sphinx/development/bs_request_core.meta" \
        "$CHECKOUT/src/api/db/sphinx/development/binlog.001" \
        "$CHECKOUT/src/api/db/sphinx/development/binlog.123" \
        "$CHECKOUT/src/api/db/sphinx/development/binlog.meta" \
        "$CHECKOUT/src/api/db/sphinx/development/binlog.lock" \
        "$CHECKOUT/src/api/tmp/binlog/development/binlog.001" \
        "$CHECKOUT/src/api/tmp/binlog/development/binlog.123" \
        "$CHECKOUT/src/api/tmp/binlog/development/binlog.meta" \
        "$CHECKOUT/src/api/tmp/binlog/development/binlog.lock"
}

unrelated_files() {
    printf '%s\n' \
        "$CHECKOUT/src/api/log/production.sphinx.pid" \
        "$CHECKOUT/src/api/log/development.log" \
        "$CHECKOUT/src/api/db/sphinx/development/keep.txt" \
        "$CHECKOUT/src/api/db/sphinx/development/notes.meta" \
        "$CHECKOUT/src/api/db/sphinx/development/backup.ram" \
        "$CHECKOUT/src/api/tmp/binlog/development/notes.txt" \
        "$CHECKOUT/src/api/tmp/binlog/development/binlog.abc"
}

# Re-open restricted directories (same one-level-per-pass trick as
# the trap) so assertions can stat the checkout.
reopen_checkout() {
    for _ in 1 2 3 4 5 6 7 8; do
        chmod -R u+rwX "$CHECKOUT" 2>/dev/null && break
    done
}

# The provision lock lives in /tmp (not $TMPDIR): the lock name is
# a checksum of the physical checkout path, so the fixtures
# pre-create it there.
lock_name() {
    printf 'geectl-live-provision-%s.lock' "$(printf '%s' "$CHECKOUT_RESOLVED" | cksum | awk '{print $1}')"
}

# The private staging directory provision.sh clones into: a sibling
# of the checkout, named by the same path checksum as the lock.
staging_prefix() {
    printf '.geectl-live-staging-%s-' "$(printf '%s' "$CHECKOUT_RESOLVED" | cksum | awk '{print $1}')"
}

# The project lock project_lock_dir mints for a COMPOSE_FILE in $1
# (the dir-basename path of compose_project_name). provision.sh
# hardcodes COMPOSE_FILE to tests/live, so this path is exercised
# on the function directly, not through run_provision.
project_lock_for_compose_dir() {
    env -u COMPOSE_PROJECT_NAME OBS_SOURCE_DIR="$CHECKOUT" COMPOSE_FILE="$1/docker-compose.yml" \
        bash -c 'source "$0" && project_lock_dir' "$SCRIPT_DIR/provision-lock.sh"
}
# --- running provision.sh ------------------------------------------

run_provision() {
    PROVISION_OUT="${PROVISION_OUT:-$WORK/provision.out}"
    PROVISION_RC=0
    env -i PATH="$STUBS:/usr/bin:/bin" HOME="$WORK/fixture-home" \
        GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$WORK/fixture-home/gitconfig" \
        XDG_CONFIG_HOME="$WORK/fixture-home/xdg" \
        OBS_SOURCE_DIR="$CHECKOUT" COMPOSE="podman compose" \
        TMPDIR="$WORK/tmp" PROVISION_LOCK_TIMEOUT_SECONDS="$LOCK_TIMEOUT" \
        FIXTURE_CHECKOUT="$CHECKOUT" SCENARIO_DIR="$SCENARIO_DIR" \
        CALL_LOG="$CALL_LOG" UNSHARE_MODE="$UNSHARE_MODE" \
        STUB_UP_DELAY="${STUB_UP_DELAY:-0}" \
        STUB_CURL_DELAY="${STUB_CURL_DELAY:-0}" \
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
    expect_all_present "$(non_chunk_files)" || return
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
    expect_all_present "$(non_chunk_files)" || return
    expect_present "$CHECKOUT/src/api/db/sphinx/development/notes.spa" || return
    expect_log_contains "podman unshare find" || return
    expect_log_contains "rm -f --" || return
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
    expect_out_contains "redirected state directory" || return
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
    mkdir -p "/tmp/$(lock_name)"
    # A pid that is already dead: start a sleeper and wait for it.
    # (sleep 1, not a fraction: macOS sleep takes whole seconds.)
    sleep 1 &
    dead_pid=$!
    wait "$dead_pid" 2>/dev/null || true
    printf '%s\n' "$dead_pid" > "/tmp/$(lock_name)/pid"
    run_provision
    expect_rc 0 || return
    expect_out_contains "Removing stale checkout lock for dead pid" || return
    if [ -e "/tmp/$(lock_name)" ]; then
        fail "$SCENARIO_NAME: lock directory was not released"
        return
    fi
    expect_log_contains "up -d backend frontend" || return
    rm -rf "/tmp/$(lock_name)"
    pass
}

scenario_stale_lock_file() {
    # A stale lock FILE (the current format: the pid in the file
    # itself, not an old-format directory with a pid subfile) is
    # stolen and the run proceeds — the file steal path, not just
    # the directory one.
    setup_scenario stale-lock-file
    make_stale_state
    # A pid that is already dead: start a sleeper and wait for it.
    # (sleep 1, not a fraction: macOS sleep takes whole seconds.)
    sleep 1 &
    dead_pid=$!
    wait "$dead_pid" 2>/dev/null || true
    printf '%s\n' "$dead_pid" > "/tmp/$(lock_name)"
    run_provision
    expect_rc 0 || return
    expect_out_contains "Removing stale checkout lock for dead pid" || return
    if [ -e "/tmp/$(lock_name)" ]; then
        fail "$SCENARIO_NAME: lock file was not released"
        return
    fi
    expect_log_contains "up -d backend frontend" || return
    rm -f "/tmp/$(lock_name)"
    pass
}

scenario_live_lock() {
    setup_scenario live-lock
    make_stale_state
    mkdir -p "/tmp/$(lock_name)"
    sleep 60 &
    live_pid=$!
    printf '%s\n' "$live_pid" > "/tmp/$(lock_name)/pid"
    LOCK_TIMEOUT=5
    run_provision
    rc=$PROVISION_RC
    kill "$live_pid" 2>/dev/null || true
    wait "$live_pid" 2>/dev/null || true
    PROVISION_RC=$rc
    rm -rf "/tmp/$(lock_name)"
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

scenario_mount_source_deleted() {
    # A running container whose bind source was deleted mounts
    # nothing that exists, so it cannot mount the checkout: the run
    # proceeds instead of refusing on an unresolvable source.
    setup_scenario mount-source-deleted
    make_stale_state
    printf 'c1\n' > "$SCENARIO_DIR/containers.ps"
    printf 'c1 %s\n' "$WORK/gone" > "$SCENARIO_DIR/containers.mounts"
    run_provision
    expect_rc 0 || return
    expect_all_gone "$(stale_files)" || return
    pass
}

scenario_mount_source_file() {
    # A running container bind-mounting a single file (like the
    # freshcrab-m8 config mounts) is resolved through the file's
    # parent directory and does not block the cleanup.
    setup_scenario mount-source-file
    make_stale_state
    printf 'some config\n' > "$WORK/somefile"
    printf 'c1\n' > "$SCENARIO_DIR/containers.ps"
    printf 'c1 %s\n' "$WORK/somefile" > "$SCENARIO_DIR/containers.mounts"
    run_provision
    expect_rc 0 || return
    expect_all_gone "$(stale_files)" || return
    pass
}

scenario_probe_parent_untraversable() {
    # The immediate parent of the state directory exists but is not
    # traversable in the namespace: the probe must answer unknown
    # (refuse), not absent (proceed). The stub keeps the parent
    # closed; without that the harness cannot model the case.
    setup_scenario probe-parent-untraversable
    make_stale_state
    chmod 000 "$CHECKOUT/src/api/db/sphinx"
    printf 'src/api/db/sphinx\n' > "$SCENARIO_DIR/unshare-keep-closed"
    run_provision
    expect_rc 1 || return
    reopen_checkout
    expect_present "$CHECKOUT/src/api/db/sphinx/development/bs_request_core.lock" || return
    expect_out_contains "cannot tell whether state directory" || return
    pass
}

scenario_reuse_ssh_origin() {
    # A reused checkout whose origin is the OBS repo in SSH spelling
    # is the same repo as the HTTPS spelling and must be accepted.
    setup_scenario reuse-ssh-origin
    make_stale_state
    git -C "$CHECKOUT" remote set-url origin "git@github.com:openSUSE/open-build-service.git"
    run_provision
    expect_rc 0 || return
    expect_all_gone "$(stale_files)" || return
    pass
}

scenario_concurrent_waiters_tmpdirs() {
    # Like concurrent-waiters, but the two runs use different
    # TMPDIRs: the old TMPDIR-derived lock let them proceed
    # independently (overlapping starts), while the /tmp lock
    # serializes them. This discriminates the relocation; the plain
    # concurrent-waiters scenario cannot (both runs share TMPDIR).
    setup_scenario concurrent-waiters-tmpdirs
    make_stale_state
    LOCK_TIMEOUT=30
    STUB_UP_DELAY=2
    mkdir -p "$WORK/tmp1" "$WORK/tmp2"
    mkdir -p "/tmp/$(lock_name)"
    sleep 1 &
    dead_pid=$!
    wait "$dead_pid" 2>/dev/null || true
    printf '%s\n' "$dead_pid" > "/tmp/$(lock_name)/pid"
    (PROVISION_OUT="$WORK/provision1.out"; run_provision TMPDIR="$WORK/tmp1"; printf '%s' "$PROVISION_RC" > "$WORK/rc1") &
    p1=$!
    (PROVISION_OUT="$WORK/provision2.out"; run_provision TMPDIR="$WORK/tmp2"; printf '%s' "$PROVISION_RC" > "$WORK/rc2") &
    p2=$!
    wait "$p1"; wait "$p2"
    rc1="$(cat "$WORK/rc1")"
    rc2="$(cat "$WORK/rc2")"
    rm -rf "/tmp/$(lock_name)"
    if [ "$rc1" != 0 ]; then
        fail "$SCENARIO_NAME: first run exited $rc1, expected 0 (see $WORK/provision1.out)"
        return
    fi
    if [ "$rc2" != 0 ]; then
        fail "$SCENARIO_NAME: second run exited $rc2, expected 0 (see $WORK/provision2.out)"
        return
    fi
    # The two backend/frontend starts must not overlap: the second
    # run waited for the first to release the lock.
    starts=()
    ends=()
    while IFS= read -r line; do
        case "$line" in
            compose-up-start*) starts+=("${line#compose-up-start }") ;;
            compose-up-end*) ends+=("${line#compose-up-end }") ;;
        esac
    done < "$CALL_LOG"
    if [ "${#starts[@]}" -ne 2 ] || [ "${#ends[@]}" -ne 2 ]; then
        fail "$SCENARIO_NAME: expected 2 up windows in the call log, got ${#starts[@]} starts and ${#ends[@]} ends"
        return
    fi
    if [ "${ends[0]}" -le "${starts[1]}" ] || [ "${ends[1]}" -le "${starts[0]}" ]; then
        reopen_checkout
        expect_all_gone "$(stale_files)" || return
        pass
    else
        fail "$SCENARIO_NAME: backend/frontend starts overlapped (${starts[0]}-${ends[0]} vs ${starts[1]}-${ends[1]}): the second run did not wait for the lock"
        return
    fi
}

scenario_concurrent_waiters() {
    setup_scenario concurrent-waiters
    make_stale_state
    LOCK_TIMEOUT=30
    STUB_UP_DELAY=2
    # A stale lock (dead pid): the two runs race to steal it, and
    # the loser must wait for the winner instead of deleting the
    # winner's newly acquired lock.
    mkdir -p "/tmp/$(lock_name)"
    sleep 1 &
    dead_pid=$!
    wait "$dead_pid" 2>/dev/null || true
    printf '%s\n' "$dead_pid" > "/tmp/$(lock_name)/pid"
    (PROVISION_OUT="$WORK/provision1.out"; run_provision; printf '%s' "$PROVISION_RC" > "$WORK/rc1") &
    p1=$!
    (PROVISION_OUT="$WORK/provision2.out"; run_provision; printf '%s' "$PROVISION_RC" > "$WORK/rc2") &
    p2=$!
    wait "$p1"; wait "$p2"
    rc1="$(cat "$WORK/rc1")"
    rc2="$(cat "$WORK/rc2")"
    rm -rf "/tmp/$(lock_name)"
    if [ "$rc1" != 0 ]; then
        fail "$SCENARIO_NAME: first run exited $rc1, expected 0 (see $WORK/provision1.out)"
        return
    fi
    if [ "$rc2" != 0 ]; then
        fail "$SCENARIO_NAME: second run exited $rc2, expected 0 (see $WORK/provision2.out)"
        return
    fi
    # The two backend/frontend starts must not overlap: the second
    # run waited for the first to release the lock.
    starts=()
    ends=()
    while IFS= read -r line; do
        case "$line" in
            compose-up-start*) starts+=("${line#compose-up-start }") ;;
            compose-up-end*) ends+=("${line#compose-up-end }") ;;
        esac
    done < "$CALL_LOG"
    if [ "${#starts[@]}" -ne 2 ] || [ "${#ends[@]}" -ne 2 ]; then
        fail "$SCENARIO_NAME: expected 2 up windows in the call log, got ${#starts[@]} starts and ${#ends[@]} ends"
        return
    fi
    if [ "${ends[0]}" -le "${starts[1]}" ] || [ "${ends[1]}" -le "${starts[0]}" ]; then
        reopen_checkout
        expect_all_gone "$(stale_files)" || return
        pass
    else
        fail "$SCENARIO_NAME: backend/frontend starts overlapped (${starts[0]}-${ends[0]} vs ${starts[1]}-${ends[1]}): the second run did not wait for the lock"
        return
    fi
}

scenario_inspect_fails_running() {
    setup_scenario inspect-fails-running
    make_stale_state
    printf 'abc123\n' > "$SCENARIO_DIR/containers.ps"
    printf 'abc123 %s\n' "$CHECKOUT_RESOLVED" > "$SCENARIO_DIR/containers.mounts"
    printf 'abc123\n' > "$SCENARIO_DIR/containers.inspect-fail"
    run_provision
    expect_rc 1 || return
    expect_all_present "$(stale_files)" || return
    expect_log_lacks "up -d backend frontend" || return
    expect_out_contains "cannot inspect running container abc123" || return
    pass
}

scenario_inspect_fails_stopped() {
    setup_scenario inspect-fails-stopped
    make_stale_state
    printf 'abc123\n' > "$SCENARIO_DIR/containers.ps"
    printf 'abc123\n' > "$SCENARIO_DIR/containers.inspect-fail"
    : > "$SCENARIO_DIR/containers.ps-after"
    run_provision
    expect_rc 0 || return
    expect_all_gone "$(stale_files)" || return
    expect_log_contains "up -d backend frontend" || return
    expect_out_contains "stopped during the in-use check" || return
    pass
}

scenario_daemon_down_podman() {
    setup_scenario daemon-down-podman
    make_stale_state
    # Real podman 6.2.1 output for a dead socket (probed live):
    # the capital-C line plus the socket line. The listing fails,
    # but the daemon is provably down, so provision warns and skips
    # the check instead of refusing — and still cleans the stale
    # state. (The docker listing fails with the same stub output;
    # it is skipped the same way.)
    printf 'Cannot connect to Podman. Please verify your connection to the Podman service.\nError: unable to connect to Podman socket: dial unix /run/user/1000/podman/podman.sock: connect: no such file or directory\n' > "$SCENARIO_DIR/containers.ps-fail"
    run_provision
    expect_rc 0 || return
    expect_all_gone "$(stale_files)" || return
    expect_log_contains "up -d backend frontend" || return
    expect_out_contains "podman daemon is down" || return
    pass
}

scenario_daemon_down_docker() {
    setup_scenario daemon-down-docker
    make_stale_state
    # Real docker output for a down daemon. Provision runs under
    # docker here; the podman listing fails with the same stub
    # output and is skipped the same way.
    printf 'Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?\n' > "$SCENARIO_DIR/containers.ps-fail"
    run_provision COMPOSE="docker compose"
    expect_rc 0 || return
    expect_all_gone "$(stale_files)" || return
    expect_log_contains "up -d backend frontend" || return
    expect_out_contains "docker daemon is down" || return
    pass
}

scenario_production_sentinel_symlink() {
    setup_scenario production-sentinel-symlink
    make_stale_state
    mkdir -p "$CHECKOUT/src/api/db/sphinx/production"
    printf 'sentinel\n' > "$CHECKOUT/src/api/db/sphinx/production/bs_request_core.lock"
    rm -rf "$CHECKOUT/src/api/db/sphinx/development"
    ln -s "$CHECKOUT/src/api/db/sphinx/production" "$CHECKOUT/src/api/db/sphinx/development"
    run_provision
    expect_rc 1 || return
    expect_present "$CHECKOUT/src/api/db/sphinx/production/bs_request_core.lock" || return
    expect_out_contains "expected $CHECKOUT_RESOLVED/src/api/db/sphinx/development" || return
    pass
}

scenario_newline_filename() {
    setup_scenario newline-filename
    make_stale_state
    make_chunk_files
    newline_file="$CHECKOUT/src/api/db/sphinx/development/bs_request_core"$'\n'"evil.lock"
    printf 'x' > "$newline_file"
    chmod 000 "$CHECKOUT/src/api/db/sphinx/development"
    run_provision
    expect_rc 0 || return
    reopen_checkout
    expect_gone "$newline_file" || return
    expect_all_gone "$(stale_files)" || return
    expect_all_gone "$(chunk_files)" || return
    expect_log_contains "podman unshare find" || return
    pass
}

scenario_inaccessible_ancestor() {
    setup_scenario inaccessible-ancestor
    make_stale_state
    chmod 000 "$CHECKOUT/src/api/db"
    UNSHARE_MODE=fail
    run_provision
    expect_rc 1 || return
    reopen_checkout
    expect_present "$CHECKOUT/src/api/log/development.sphinx.pid" || return
    expect_out_contains "cannot tell whether state directory" || return
    pass
}

scenario_mount_source_newline() {
    # A running container mounts the checkout through a path
    # containing a newline: line-split inspect output would never
    # match it, so the in-use container would be missed (fail-open).
    setup_scenario $'mount-newline\nsource'
    printf 'c1\n' > "$SCENARIO_DIR/containers.ps"
    printf 'c1 %s\0' "$CHECKOUT_RESOLVED" > "$SCENARIO_DIR/containers.mounts-nul"
    run_provision
    expect_rc 1 || return
    expect_out_contains "is in use by running container c1" || return
    pass
}

scenario_volume_device_mount() {
    setup_scenario volume-device-mount
    make_stale_state
    printf 'abc123\n' > "$SCENARIO_DIR/containers.ps"
    printf 'abc123 vol1\n' > "$SCENARIO_DIR/containers.volumes"
    printf 'vol1 %s\n' "$CHECKOUT_RESOLVED" > "$SCENARIO_DIR/containers.volume-devices"
    run_provision
    expect_rc 1 || return
    expect_all_present "$(stale_files)" || return
    expect_log_lacks "up -d backend frontend" || return
    expect_out_contains "is in use by running container abc123" || return
    pass
}

scenario_volume_named_no_device() {
    setup_scenario volume-named-no-device
    make_stale_state
    printf 'abc123\n' > "$SCENARIO_DIR/containers.ps"
    printf 'abc123 volplain\n' > "$SCENARIO_DIR/containers.volumes"
    # No volume-devices entry: a plain named volume has no device
    # path, so the run proceeds.
    run_provision
    expect_rc 0 || return
    expect_all_gone "$(stale_files)" || return
    pass
}

scenario_volume_network() {
    # A volume whose type is nfs names a remote path, not a local
    # bind: even though its device looks like a path, it cannot be
    # the local checkout, so the run proceeds.
    setup_scenario volume-network
    make_stale_state
    printf 'abc123\n' > "$SCENARIO_DIR/containers.ps"
    printf 'abc123 volnfs\n' > "$SCENARIO_DIR/containers.volumes"
    printf 'volnfs server:/export\n' > "$SCENARIO_DIR/containers.volume-devices"
    printf 'volnfs nfs\n' > "$SCENARIO_DIR/containers.volume-types"
    run_provision
    expect_rc 0 || return
    expect_all_gone "$(stale_files)" || return
    pass
}

scenario_volume_nonlocal_driver() {
    # A volume whose driver is not local is a plugin volume: its
    # device semantics are unknown, so it is skipped, not resolved
    # as a local bind.
    setup_scenario volume-nonlocal-driver
    make_stale_state
    printf 'abc123\n' > "$SCENARIO_DIR/containers.ps"
    printf 'abc123 volplug\n' > "$SCENARIO_DIR/containers.volumes"
    printf 'volplug %s\n' "$CHECKOUT_RESOLVED" > "$SCENARIO_DIR/containers.volume-devices"
    printf 'volplug vieux/sshfs\n' > "$SCENARIO_DIR/containers.volume-drivers"
    run_provision
    expect_rc 0 || return
    expect_all_gone "$(stale_files)" || return
    pass
}

scenario_reuse_foreign_origin() {
    setup_scenario reuse-foreign-origin
    make_stale_state
    git -C "$CHECKOUT" remote set-url origin "https://github.com/example/other.git"
    run_provision
    expect_rc 1 || return
    reopen_checkout
    expect_all_present "$(stale_files)" || return
    expect_out_contains "not the OBS repo" || return
    pass
}

scenario_lock_no_pid() {
    # A lock directory with no pid file: the holder is between
    # mkdir and writing its pid, or died in that window. The run
    # waits for the pid to appear (bounded by the configured
    # deadline), then treats the lock as stale, steals it, and
    # proceeds.
    setup_scenario lock-no-pid
    make_stale_state
    LOCK_TIMEOUT=10
    mkdir -p "/tmp/$(lock_name)"
    run_provision
    expect_rc 0 || return
    expect_all_gone "$(stale_files)" || return
    rm -rf "/tmp/$(lock_name)"
    pass
}

scenario_mount_source_file_inside() {
    # A running container bind-mounting a file INSIDE the checkout
    # mounts the checkout: the run refuses instead of cleaning.
    # (The positive direction of resolve_mount_source's file branch;
    # mount-source-file only tests a file outside the checkout.)
    setup_scenario mount-source-file-inside
    make_stale_state
    printf 'inside\n' > "$CHECKOUT/inner-file"
    printf 'c1\n' > "$SCENARIO_DIR/containers.ps"
    printf 'c1 %s\n' "$CHECKOUT/inner-file" > "$SCENARIO_DIR/containers.mounts"
    run_provision
    expect_rc 1 || return
    expect_all_present "$(stale_files)" || return
    expect_out_contains "is in use by running container c1" || return
    pass
}

scenario_reuse_dangling_gitlink() {
    # A .git entry that is a dangling symlink is not a readable
    # checkout: the reuse branch refuses instead of treating the
    # tree as a tarball.
    setup_scenario reuse-dangling-gitlink
    make_stale_state
    rm -rf "$CHECKOUT/.git"
    ln -s "$WORK/nonexistent-gitdir" "$CHECKOUT/.git"
    run_provision
    expect_rc 1 || return
    reopen_checkout
    expect_all_present "$(stale_files)" || return
    expect_out_contains "not a readable git checkout" || return
    pass
}

scenario_fresh_clone() {
    # A missing checkout is a fresh clone, not a refusal: the
    # in-use check is skipped and the script clones (the git stub
    # materialises a fake checkout, no network).
    setup_scenario fresh-clone
    rm -rf "$CHECKOUT"
    run_provision
    expect_rc 0 || return
    expect_out_contains "Cloning OBS source" || return
    [ -d "$CHECKOUT/src/api" ] || { fail "fresh clone did not materialise src/api"; return; }
    # The published checkout must be traversable by the backend's
    # non-root user: staging is mktemp 0700, and the rename must not
    # publish that mode (CI: backend never came up, Permission
    # denied on every backend file). A direct clone is 0755.
    mode="$(stat -c %a "$CHECKOUT" 2>/dev/null || stat -f %Lp "$CHECKOUT")"
    [ "$mode" = "755" ] || { fail "fresh clone published mode $mode, expected 755"; return; }
    pass
}

scenario_fresh_clone_inaccessible_parent() {
    # A checkout path below an unreadable parent is not a fresh
    # clone: the path may exist and hold a container's mount, so
    # the in-use check refuses instead of treating it as absent.
    setup_scenario fresh-clone-inaccessible-parent
    local parent="$WORK/parent"
    mkdir -p "$parent"
    CHECKOUT="$parent/obs"
    CHECKOUT_RESOLVED="$CHECKOUT"
    chmod 000 "$parent"
    run_provision
    chmod 700 "$parent"
    expect_rc 1 || return
    expect_out_contains "not searchable" || return
    pass
}

scenario_staging_leftover() {
    # A leftover staging directory from an interrupted run is
    # removed and the clone retried: the destination is published
    # from fresh staging, and the leftover's files never land in it.
    setup_scenario staging-leftover
    rm -rf "$CHECKOUT"
    mkdir -p "$WORK/$(staging_prefix)oldjunk"
    printf 'junk\n' > "$WORK/$(staging_prefix)oldjunk/sentinel.txt"
    run_provision
    expect_rc 0 || return
    expect_gone "$WORK/$(staging_prefix)oldjunk/sentinel.txt" || return
    for d in "$WORK"/.geectl-live-staging-*; do
        if [ -e "$d" ] || [ -L "$d" ]; then
            fail "$SCENARIO_NAME: staging directory $d left behind"
            return
        fi
    done
    [ -d "$CHECKOUT/src/api" ] || { fail "$SCENARIO_NAME: staged clone was not published"; return; }
    expect_log_contains "git clone" || return
    pass
}

scenario_clone_fails() {
    # A failed clone leaves no destination and no staging behind:
    # the next run can retry from scratch.
    setup_scenario clone-fails
    rm -rf "$CHECKOUT"
    : > "$SCENARIO_DIR/git.clone-fail"
    run_provision
    expect_rc 1 || return
    expect_gone "$CHECKOUT" || return
    for d in "$WORK"/.geectl-live-staging-*; do
        if [ -e "$d" ] || [ -L "$d" ]; then
            fail "$SCENARIO_NAME: staging directory $d left behind after a failed clone"
            return
        fi
    done
    expect_out_contains "clone of " || return
    pass
}

scenario_clone_race_destination() {
    # The destination appearing while a clone is in flight is
    # refused, not published over: the staged checkout is removed
    # and the destination left in place.
    setup_scenario clone-race-destination
    rm -rf "$CHECKOUT"
    : > "$SCENARIO_DIR/git.clone-race"
    run_provision
    expect_rc 1 || return
    expect_present "$CHECKOUT" || return
    for d in "$WORK"/.geectl-live-staging-*; do
        if [ -e "$d" ] || [ -L "$d" ]; then
            fail "$SCENARIO_NAME: staging directory $d left behind"
            return
        fi
    done
    expect_out_contains "appeared while cloning" || return
    pass
}

scenario_destination_partial() {
    # A directory at the destination without src/api is never
    # removed: an interrupted clone (or an operator checkout) is
    # refused and left in place for the operator to remove.
    setup_scenario destination-partial
    local source="$WORK/source"
    mkdir -p "$source/src/api/log"
    printf 'x\n' > "$source/src/api/log/.keep"
    git init -q "$source"
    git -C "$source" config user.email "fixture@example.invalid"
    git -C "$source" config user.name "Fixture"
    git -C "$source" add -A
    git -C "$source" commit -qm "init"
    rm -rf "$CHECKOUT"
    git clone -q --depth 1 --single-branch "file://$source" "$CHECKOUT"
    git -C "$CHECKOUT" remote set-url origin "$FIXTURE_OBS_REPO"
    rm -rf "$CHECKOUT/src"
    run_provision
    expect_rc 1 || return
    expect_present "$CHECKOUT/.git" || return
    expect_out_contains "remove it by hand" || return
    pass
}

scenario_destination_no_checkout_clone() {
    # A real --no-checkout clone at the destination: it has no
    # src/api, so the reuse branch refuses it as an unusable
    # destination (before ever reaching the deletion checks),
    # not removed.
    setup_scenario destination-no-checkout-clone
    local source="$WORK/source"
    mkdir -p "$source/src/api/log"
    printf 'x\n' > "$source/src/api/log/.keep"
    git init -q "$source"
    git -C "$source" config user.email "fixture@example.invalid"
    git -C "$source" config user.name "Fixture"
    git -C "$source" add -A
    git -C "$source" commit -qm "init"
    rm -rf "$CHECKOUT"
    git clone -q --no-checkout "file://$source" "$CHECKOUT"
    git -C "$CHECKOUT" remote set-url origin "$FIXTURE_OBS_REPO"
    run_provision
    expect_rc 1 || return
    expect_present "$CHECKOUT/.git" || return
    expect_out_contains "remove it by hand" || return
    pass
}

scenario_windows_complete() {
    # A complete Windows-style pathspec checkout: staged deletions
    # only under the four paths the pathspec leaves out
    # (src/api/test, src/backend/t, dist, src/api/spec) — the reuse
    # branch accepts it as a complete checkout.
    setup_scenario windows-complete
    local source="$WORK/source"
    mkdir -p "$source/src/api/log" "$source/src/api/test" "$source/src/backend/t" "$source/dist" "$source/src/api/spec"
    printf 'x\n' > "$source/src/api/log/.keep"
    printf 'x\n' > "$source/src/api/test/t1"
    printf 'x\n' > "$source/src/backend/t/t1"
    printf 'x\n' > "$source/dist/d1"
    printf 'x\n' > "$source/src/api/spec/s1"
    git init -q "$source"
    git -C "$source" config user.email "fixture@example.invalid"
    git -C "$source" config user.name "Fixture"
    git -C "$source" add -A
    git -C "$source" commit -qm "init"
    rm -rf "$CHECKOUT"
    git clone -q --no-checkout "file://$source" "$CHECKOUT"
    git -C "$CHECKOUT" remote set-url origin "$FIXTURE_OBS_REPO"
    git -C "$CHECKOUT" checkout HEAD -- . ':!src/api/test' ':!src/backend/t' ':!dist' ':!src/api/spec'
    run_provision
    expect_rc 0 || return
    expect_out_contains "Using existing OBS source" || return
    expect_gone "$CHECKOUT/src/api/test/t1" || return
    pass
}

scenario_windows_interrupted() {
    # An interrupted Windows-style pathspec checkout: a staged
    # deletion outside the four excluded paths (a file the checkout
    # never materialised) is refused as incomplete, even though
    # src/api is present and HEAD resolves.
    setup_scenario windows-interrupted
    local source="$WORK/source"
    mkdir -p "$source/src/api/log" "$source/src/api/test" "$source/src/backend/t" "$source/dist" "$source/src/api/spec"
    printf 'x\n' > "$source/src/api/log/.keep"
    printf 'x\n' > "$source/src/api/test/t1"
    printf 'x\n' > "$source/src/backend/t/t1"
    printf 'x\n' > "$source/dist/d1"
    printf 'x\n' > "$source/src/api/spec/s1"
    git init -q "$source"
    git -C "$source" config user.email "fixture@example.invalid"
    git -C "$source" config user.name "Fixture"
    git -C "$source" add -A
    git -C "$source" commit -qm "init"
    rm -rf "$CHECKOUT"
    git clone -q --no-checkout "file://$source" "$CHECKOUT"
    git -C "$CHECKOUT" remote set-url origin "$FIXTURE_OBS_REPO"
    git -C "$CHECKOUT" checkout HEAD -- . ':!src/api/test' ':!src/backend/t' ':!dist' ':!src/api/spec'
    git -C "$CHECKOUT" rm -q --cached src/api/log/.keep
    run_provision
    expect_rc 1 || return
    expect_present "$CHECKOUT/.git" || return
    expect_out_contains "staged deletions outside" || return
    pass
}

scenario_interrupted_clone_with_src_api() {
    # An interrupted clone that already contains src/api: files the
    # checkout never materialised read as worktree deletions, so
    # the reuse branch refuses instead of using a partial tree.
    setup_scenario interrupted-clone-with-src-api
    local source="$WORK/source"
    mkdir -p "$source/src/api/log"
    printf 'x\n' > "$source/src/api/log/.keep"
    git init -q "$source"
    git -C "$source" config user.email "fixture@example.invalid"
    git -C "$source" config user.name "Fixture"
    git -C "$source" add -A
    git -C "$source" commit -qm "init"
    rm -rf "$CHECKOUT"
    git clone -q --depth 1 --single-branch "file://$source" "$CHECKOUT"
    git -C "$CHECKOUT" remote set-url origin "$FIXTURE_OBS_REPO"
    rm -rf "$CHECKOUT/src/api/log"
    run_provision
    expect_rc 1 || return
    expect_present "$CHECKOUT/.git" || return
    expect_out_contains "missing tracked files" || return
    pass
}

scenario_mount_source_root() {
    # A running container mounting / mounts everything, including
    # the checkout: the run refuses instead of cleaning.
    setup_scenario mount-source-root
    make_stale_state
    printf 'c1\n' > "$SCENARIO_DIR/containers.ps"
    printf 'c1 /\n' > "$SCENARIO_DIR/containers.mounts"
    run_provision
    expect_rc 1 || return
    expect_all_present "$(stale_files)" || return
    expect_out_contains "is in use by running container c1" || return
    pass
}

scenario_mount_source_unresolvable() {
    # A mount source the script cannot resolve (a symlink loop)
    # is not proof of absence: the run refuses instead of
    # treating it as a deleted source.
    setup_scenario mount-source-unresolvable
    make_stale_state
    ln -s "$WORK/loop" "$WORK/loop"
    printf 'c1\n' > "$SCENARIO_DIR/containers.ps"
    printf 'c1 %s\n' "$WORK/loop" > "$SCENARIO_DIR/containers.mounts"
    run_provision
    expect_rc 1 || return
    expect_all_present "$(stale_files)" || return
    expect_out_contains "cannot resolve mount source" || return
    pass
}

scenario_inspect_unterminated() {
    # The inspect template prints literal \x00 text instead of NUL
    # bytes (the old double-backslash template): no record is
    # NUL-terminated, so the run refuses instead of reading a
    # truncated mount list.
    setup_scenario inspect-unterminated
    make_stale_state
    printf 'c1\n' > "$SCENARIO_DIR/containers.ps"
    printf 'c1 %s\n' "$CHECKOUT_RESOLVED" > "$SCENARIO_DIR/containers.mounts"
    printf 'c1\n' > "$SCENARIO_DIR/containers.inspect-unterminated"
    run_provision
    expect_rc 1 || return
    expect_all_present "$(stale_files)" || return
    expect_out_contains "unterminated NUL record" || return
    pass
}

scenario_volume_bind_type_none() {
    # A Docker local bind volume (type=none, o=bind) mounts a host
    # path: when its device is the checkout, the run refuses.
    setup_scenario volume-bind-type-none
    make_stale_state
    printf 'abc123\n' > "$SCENARIO_DIR/containers.ps"
    printf 'abc123 volbind\n' > "$SCENARIO_DIR/containers.volumes"
    printf 'volbind %s\n' "$CHECKOUT_RESOLVED" > "$SCENARIO_DIR/containers.volume-devices"
    printf 'volbind none\n' > "$SCENARIO_DIR/containers.volume-types"
    printf 'volbind bind\n' > "$SCENARIO_DIR/containers.volume-o"
    run_provision
    expect_rc 1 || return
    expect_all_present "$(stale_files)" || return
    expect_out_contains "is in use by running container abc123" || return
    pass
}

scenario_volume_type_none_no_bind() {
    # type=none without o=bind is not a bind volume: the run proceeds.
    setup_scenario volume-type-none-no-bind
    make_stale_state
    printf 'abc123\n' > "$SCENARIO_DIR/containers.ps"
    printf 'abc123 volnb\n' > "$SCENARIO_DIR/containers.volumes"
    printf 'volnb %s\n' "$CHECKOUT_RESOLVED" > "$SCENARIO_DIR/containers.volume-devices"
    printf 'volnb none\n' > "$SCENARIO_DIR/containers.volume-types"
    printf 'volnb defaults\n' > "$SCENARIO_DIR/containers.volume-o"
    run_provision
    expect_rc 0 || return
    expect_all_gone "$(stale_files)" || return
    pass
}

scenario_engine_context_flags() {
    # The guard lists and inspects through the compose engine with
    # its flags: COMPOSE="docker --context work compose" must list
    # and inspect on --context work, not on the default context.
    setup_scenario engine-context-flags
    make_stale_state
    printf 'unrelated\n' > "$WORK/unrelated"
    printf 'c1\n' > "$SCENARIO_DIR/containers.ps"
    printf 'c1 %s\n' "$WORK/unrelated" > "$SCENARIO_DIR/containers.mounts"
    run_provision COMPOSE="docker --context work compose"
    expect_rc 0 || return
    expect_all_gone "$(stale_files)" || return
    expect_log_contains "--context work ps" || return
    expect_log_contains "--context work inspect" || return
    pass
}

scenario_concurrent_three_waiters() {
    # Three runs racing a stale lock: all succeed, and no two
    # backend/frontend starts overlap — the losers wait for the
    # winner instead of deleting the winner's lock.
    setup_scenario concurrent-three-waiters
    make_stale_state
    LOCK_TIMEOUT=30
    STUB_UP_DELAY=2
    mkdir -p "/tmp/$(lock_name)"
    sleep 1 &
    dead_pid=$!
    wait "$dead_pid" 2>/dev/null || true
    printf '%s\n' "$dead_pid" > "/tmp/$(lock_name)/pid"
    (PROVISION_OUT="$WORK/provision1.out"; run_provision; printf '%s' "$PROVISION_RC" > "$WORK/rc1") &
    p1=$!
    (PROVISION_OUT="$WORK/provision2.out"; run_provision; printf '%s' "$PROVISION_RC" > "$WORK/rc2") &
    p2=$!
    (PROVISION_OUT="$WORK/provision3.out"; run_provision; printf '%s' "$PROVISION_RC" > "$WORK/rc3") &
    p3=$!
    wait "$p1"; wait "$p2"; wait "$p3"
    rc1="$(cat "$WORK/rc1")"
    rc2="$(cat "$WORK/rc2")"
    rc3="$(cat "$WORK/rc3")"
    rm -rf "/tmp/$(lock_name)"
    if [ "$rc1" != 0 ]; then
        fail "$SCENARIO_NAME: first run exited $rc1, expected 0 (see $WORK/provision1.out)"
        return
    fi
    if [ "$rc2" != 0 ]; then
        fail "$SCENARIO_NAME: second run exited $rc2, expected 0 (see $WORK/provision2.out)"
        return
    fi
    if [ "$rc3" != 0 ]; then
        fail "$SCENARIO_NAME: third run exited $rc3, expected 0 (see $WORK/provision3.out)"
        return
    fi
    # The three backend/frontend starts must not overlap: the stub
    # logs start then end for each run in order, so the i-th start
    # pairs with the i-th end, and each start must not precede the
    # previous end (equal timestamps are the same second, not
    # overlap).
    starts=()
    ends=()
    while IFS= read -r line; do
        case "$line" in
            compose-up-start*) starts+=("${line#compose-up-start }") ;;
            compose-up-end*) ends+=("${line#compose-up-end }") ;;
        esac
    done < "$CALL_LOG"
    if [ "${#starts[@]}" -ne 3 ] || [ "${#ends[@]}" -ne 3 ]; then
        fail "$SCENARIO_NAME: expected 3 up windows in the call log, got ${#starts[@]} starts and ${#ends[@]} ends"
        return
    fi
    prev_end=0
    i=0
    while [ "$i" -lt 3 ]; do
        if [ "${starts[$i]}" -lt "$prev_end" ]; then
            fail "$SCENARIO_NAME: backend/frontend starts overlapped (start ${starts[$i]} before previous end $prev_end)"
            return
        fi
        prev_end="${ends[$i]}"
        i=$((i + 1))
    done
    reopen_checkout
    expect_all_gone "$(stale_files)" || return
    pass
}

scenario_lock_held_through_readiness() {
    # The start lock is held through the readiness probes: while
    # the first run is still proving the API up, its checkout lock
    # still exists — a teardown starting then must wait, not race
    # the probes.
    setup_scenario lock-held-through-readiness
    make_stale_state
    LOCK_TIMEOUT=30
    STUB_CURL_DELAY=5
    (PROVISION_OUT="$WORK/provision.out"; run_provision; printf '%s' "$PROVISION_RC" > "$WORK/rc") &
    p=$!
    # Wait until the backend/frontend start finished (the run is
    # now in the readiness probes), then prove the lock is held.
    waited=0
    while [ "$waited" -lt 20 ]; do
        if grep -q "compose-up-end" "$CALL_LOG" 2>/dev/null; then
            break
        fi
        sleep 1
        waited=$((waited + 1))
    done
    if ! grep -q "compose-up-end" "$CALL_LOG" 2>/dev/null; then
        fail "$SCENARIO_NAME: backend/frontend start never finished"
        kill "$p" 2>/dev/null || true
        wait "$p" 2>/dev/null || true
        return
    fi
    if ! kill -0 "$p" 2>/dev/null; then
        fail "$SCENARIO_NAME: provision finished before the readiness window could be checked"
        wait "$p" 2>/dev/null || true
        return
    fi
    if [ ! -e "/tmp/$(lock_name)" ]; then
        fail "$SCENARIO_NAME: checkout lock released before readiness finished"
        wait "$p" 2>/dev/null || true
        return
    fi
    wait "$p"
    rc="$(cat "$WORK/rc")"
    if [ "$rc" != 0 ]; then
        fail "$SCENARIO_NAME: provision exited $rc, expected 0 (see $WORK/provision.out)"
        return
    fi
    pass
}

scenario_project_lock_normalized() {
    # The project lock is keyed by the compose-normalized project
    # name: COMPOSE_PROJECT_NAME=Foo and =foo must mint the same
    # lock file, or two spellings of one project run unsynchronised.
    setup_scenario project-lock-normalized
    make_stale_state
    LOCK_TIMEOUT=30
    STUB_CURL_DELAY=5
    local expected_lock
    expected_lock="/tmp/geectl-live-project-$(printf '%s' 'foo' | cksum | awk '{print $1}').lock"
    rm -f "$expected_lock"
    (PROVISION_OUT="$WORK/provision.out"; run_provision COMPOSE_PROJECT_NAME="Foo"; printf '%s' "$PROVISION_RC" > "$WORK/rc") &
    p=$!
    # Wait until the run holds the project lock for the normalized
    # name, then prove it is still running under it.
    waited=0
    while [ "$waited" -lt 20 ]; do
        if [ -e "$expected_lock" ]; then
            break
        fi
        sleep 1
        waited=$((waited + 1))
    done
    if [ ! -e "$expected_lock" ]; then
        fail "$SCENARIO_NAME: project lock for normalized name 'foo' never appeared"
        kill "$p" 2>/dev/null || true
        wait "$p" 2>/dev/null || true
        return
    fi
    if ! kill -0 "$p" 2>/dev/null; then
        fail "$SCENARIO_NAME: provision finished before the project lock could be checked"
        wait "$p" 2>/dev/null || true
        return
    fi
    wait "$p"
    rc="$(cat "$WORK/rc")"
    if [ "$rc" != 0 ]; then
        fail "$SCENARIO_NAME: provision exited $rc, expected 0 (see $WORK/provision.out)"
        return
    fi
    # The dir-basename path normalizes the same way: a compose dir
    # named 'My.App' and one named 'myapp' are one compose project
    # (compose-go NormalizeProjectName drops invalid characters),
    # and a leading underscore is stripped ('_obs' is 'obs').
    mkdir -p "$WORK/My.App" "$WORK/_obs"
    lock="$(project_lock_for_compose_dir "$WORK/My.App")"
    expected="/tmp/geectl-live-project-$(printf '%s' 'myapp' | cksum | awk '{print $1}').lock"
    if [ "$lock" != "$expected" ]; then
        fail "$SCENARIO_NAME: compose dir 'My.App' minted $lock, expected $expected"
        return
    fi
    lock="$(project_lock_for_compose_dir "$WORK/_obs")"
    expected="/tmp/geectl-live-project-$(printf '%s' 'obs' | cksum | awk '{print $1}').lock"
    if [ "$lock" != "$expected" ]; then
        fail "$SCENARIO_NAME: compose dir '_obs' minted $lock, expected $expected"
        return
    fi
    pass
}

scenario_config_index_names() {
    # Index names come from the generated development config: a
    # custom index listed there is cleaned, while a non-index name
    # sharing a suffix survives.
    setup_scenario config-index-names
    mkdir -p "$CHECKOUT/src/api/config"
    printf 'index custom_core\nindex package_core\n' > "$CHECKOUT/src/api/config/development.sphinx.conf"
    printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/custom_core.meta"
    printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/custom_core.ram"
    printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/package_core.meta"
    printf 'notes\n' > "$CHECKOUT/src/api/db/sphinx/development/notes.meta"
    run_provision
    expect_rc 0 || return
    expect_gone "$CHECKOUT/src/api/db/sphinx/development/custom_core.meta" || return
    expect_gone "$CHECKOUT/src/api/db/sphinx/development/custom_core.ram" || return
    expect_gone "$CHECKOUT/src/api/db/sphinx/development/package_core.meta" || return
    expect_present "$CHECKOUT/src/api/db/sphinx/development/notes.meta" || return
    pass
}

# A scenario must end in pass(); a scenario that exits non-zero
# without recording a failure (a broken helper, a bad setup step)
# would otherwise pass uncounted, so the runner counts it here.
# A scenario that already recorded failures (expect_* calls fail())
# is not counted twice.
for scenario in \
    scenario_reused_clean \
    scenario_flushed_chunks \
    scenario_active_same_project \
    scenario_active_other_project \
    scenario_unreadable_retry \
    scenario_unreadable_no_unshare \
    scenario_unresolvable_no_unshare \
    scenario_unshare_exists_fails \
    scenario_symlink_escape \
    scenario_dangling_remains \
    scenario_stale_lock \
    scenario_stale_lock_file \
    scenario_live_lock \
    scenario_no_state \
    scenario_dangling_log_dir \
    scenario_concurrent_waiters \
    scenario_mount_source_deleted \
    scenario_mount_source_file \
    scenario_probe_parent_untraversable \
    scenario_reuse_ssh_origin \
    scenario_concurrent_waiters_tmpdirs \
    scenario_inspect_fails_running \
    scenario_inspect_fails_stopped \
    scenario_production_sentinel_symlink \
    scenario_newline_filename \
    scenario_inaccessible_ancestor \
    scenario_mount_source_newline \
    scenario_volume_device_mount \
    scenario_volume_named_no_device \
    scenario_volume_network \
    scenario_volume_nonlocal_driver \
    scenario_reuse_foreign_origin \
    scenario_lock_no_pid \
    scenario_mount_source_file_inside \
    scenario_reuse_dangling_gitlink \
    scenario_fresh_clone \
    scenario_fresh_clone_inaccessible_parent \
    scenario_staging_leftover \
    scenario_clone_fails \
    scenario_clone_race_destination \
    scenario_destination_partial \
    scenario_destination_no_checkout_clone \
    scenario_windows_complete \
    scenario_windows_interrupted \
    scenario_interrupted_clone_with_src_api \
    scenario_mount_source_root \
    scenario_mount_source_unresolvable \
    scenario_inspect_unterminated \
    scenario_volume_bind_type_none \
    scenario_volume_type_none_no_bind \
    scenario_engine_context_flags \
    scenario_concurrent_three_waiters \
    scenario_lock_held_through_readiness \
    scenario_project_lock_normalized \
    scenario_config_index_names \
    scenario_daemon_down_podman \
    scenario_daemon_down_docker \
; do
    failures_before=$FAILURES
    if ! "$scenario"; then
        [ "$FAILURES" -gt "$failures_before" ] || fail "$scenario: exited non-zero without a recorded failure"
    fi
    # A failed scenario's provision output is the diagnosis, and
    # the EXIT trap deletes it: print it now, while it still
    # exists. $WORK/provision.out is the usual capture; the
    # concurrent-waiters scenarios capture provision1.out and
    # provision2.out instead.
    if [ "$FAILURES" -gt "$failures_before" ]; then
        for provision_out in "$WORK"/provision*.out; do
            [ -s "$provision_out" ] || continue
            printf -- '--- provision output for %s (%s) ---\n' "$scenario" "$provision_out" >&2
            cat "$provision_out" >&2
        done
    fi
done

echo "provision cleanup fixtures: $SCENARIOS scenarios, $FAILURES failures"
if [ "$FAILURES" -gt 0 ]; then
    exit 1
fi
exit 0
