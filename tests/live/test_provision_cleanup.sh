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
# start lock is still held while the probes run. A file://
# download (the fixture tarball, see run_provision) is logged and
# copied directly from the local path: no real curl runs, so the
# suite depends neither on where curl lives on PATH nor on the
# fixture file's name. Arm curl.obsbuild-fail in the scenario
# dir to fail the download.
outfile=""
file_url=""
prev=""
for arg in "$@"; do
    case "$prev" in
        -o) outfile="$arg"; prev="" ;;
        *) case "$arg" in
            -o) prev="-o" ;;
            file://*) file_url="$arg" ;;
        esac ;;
    esac
done
if [ -n "$file_url" ]; then
    printf 'curl %s\n' "$*" >> "$CALL_LOG"
    if [ -f "$SCENARIO_DIR/curl.obsbuild-fail" ]; then
        echo "stub curl: simulated obs-build download failure" >&2
        exit 22
    fi
    if [ -z "$outfile" ] || ! cp "${file_url#file://}" "$outfile"; then
        echo "stub curl: cannot copy $file_url to ${outfile:-<no -o target>}" >&2
        exit 22
    fi
    exit 0
fi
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
        # It is private (0700): a racing destination must keep its
        # mode — provision must never chmod a directory it does
        # not own.
        mkdir -p "$FIXTURE_CHECKOUT"
        chmod 0700 "$FIXTURE_CHECKOUT"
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
    cat > "$STUBS/mv" <<'STUB_EOF'
#!/usr/bin/env bash
# Stub mv: delegates to /bin/mv, except that the first obs-build
# install rename (destination src/backend/build) fails when the
# scenario arms it ($SCENARIO_DIR/mv.fail-obsbuild-install): the
# restore rename of the old tree to the same destination must
# still go through, so the failure fires once per scenario
# (mv.fail-count records it). Also, the first rename of a
# stale lock file pauses when the scenario arms it
# ($SCENARIO_DIR/mv.pause-on-stale-rename): the rename waits until
# $SCENARIO_DIR/mv.resume appears (bounded, so a test that never
# resumes it still finishes). That forces the interleaving the
# lock race needs: a second waiter validates the same dead pid and
# acquires the live lock while the first waiter's rename is held.
# The pause fires once per scenario (mv.pause-count records it).
set -uo pipefail
# The first non-option argument is the rename source and the
# last is the destination: the stale-lock rename is recognised
# by its `.stale.<pid>` suffix.
first_arg=""
last_arg=""
for arg in "$@"; do
    case "$arg" in
        -*) ;;
        *)
            [ -n "$first_arg" ] || first_arg="$arg"
            last_arg="$arg"
            ;;
    esac
done
# Directory-conflict variants: a directory reappears at
# src/backend/build after the old tree moved aside
# ($SCENARIO_DIR/mv.recreate-dir-after-move-aside, created by
# the move-aside rename itself), or during the install rename
# ($SCENARIO_DIR/mv.recreate-dir-on-install, created just
# before the real mv runs, so mv nests the new tree inside
# it). Both plant a conflict-marker so scenarios can prove
# the conflicting directory was left alone.
if [ -n "${SCENARIO_DIR:-}" ] && [ -f "$SCENARIO_DIR/mv.recreate-dir-after-move-aside" ]; then
    case "$first_arg" in
        */src/backend/build)
            case "$last_arg" in
                */previous|*/previous.*|*/.obs-build-previous.*)
                    /bin/mv "$@" || exit $?
                    mkdir -p "$first_arg"
                    printf 'conflict\n' > "$first_arg/conflict-marker"
                    exit 0
                    ;;
            esac
            ;;
    esac
fi
if [ -n "${SCENARIO_DIR:-}" ] && [ -f "$SCENARIO_DIR/mv.recreate-dir-on-install" ]; then
    case "$first_arg" in
        */.obs-build-install.*/tree|*/.obs-build-install.*/tree.*)
            case "$last_arg" in
                */src/backend/build)
                    mkdir -p "$last_arg"
                    printf 'conflict\n' > "$last_arg/conflict-marker"
                    exec /bin/mv "$@"
                    ;;
            esac
            ;;
    esac
fi
# Populated variant of the install-rename conflict: the
# directory recreated during the install rename already
# holds the four required apk-backend files (a concurrent
# manual extraction of some other release), so a layout
# check alone passes against the unpinned tree while the
# verified tree nests inside it.
if [ -n "${SCENARIO_DIR:-}" ] && [ -f "$SCENARIO_DIR/mv.recreate-populated-dir-on-install" ]; then
    case "$first_arg" in
        */.obs-build-install.*/tree|*/.obs-build-install.*/tree.*)
            case "$last_arg" in
                */src/backend/build)
                    mkdir -p "$last_arg/Build" "$last_arg/configs"
                    printf 'conflict\n' > "$last_arg/conflict-marker"
                    printf 'unpinned\n' > "$last_arg/Build.pm"
                    printf 'unpinned\n' > "$last_arg/Build/Apk.pm"
                    printf 'unpinned\n' > "$last_arg/Build/Apkrepo.pm"
                    printf 'unpinned\n' > "$last_arg/configs/alpine.conf"
                    exec /bin/mv "$@"
                    ;;
            esac
            ;;
    esac
fi
# Restore-nesting variant: a directory reappears at the
# destination during the restore rename itself
# ($SCENARIO_DIR/mv.recreate-dir-on-restore), so the real mv
# nests the previous tree inside it and returns 0.
if [ -n "${SCENARIO_DIR:-}" ] && [ -f "$SCENARIO_DIR/mv.recreate-dir-on-restore" ]; then
    case "$first_arg" in
        */previous|*/previous.*|*/.obs-build-previous.*)
            case "$last_arg" in
                */src/backend/build)
                    mkdir -p "$last_arg"
                    printf 'conflict\n' > "$last_arg/conflict-marker"
                    exec /bin/mv "$@"
                    ;;
            esac
            ;;
    esac
fi
# Restore-failure variant: the rename of the moved-aside old
# tree back to src/backend/build fails when the scenario arms
# it ($SCENARIO_DIR/mv.fail-obsbuild-restore).
if [ -n "${SCENARIO_DIR:-}" ] && [ -f "$SCENARIO_DIR/mv.fail-obsbuild-restore" ]; then
    case "$first_arg" in
        */previous|*/previous.*|*/.obs-build-previous.*)
            case "$last_arg" in
                */src/backend/build)
                    echo "stub mv: simulated obs-build restore rename failure" >&2
                    exit 1
                    ;;
            esac
            ;;
    esac
fi
# Exit-between-renames variant: after the old tree has been
# moved aside, the provision process is terminated before the
# install rename ($SCENARIO_DIR/mv.kill-after-move-aside), so
# only the EXIT trap can restore the old tree. The sleep after
# the signal lets the parent register it while it still waits
# on this stub.
if [ -n "${SCENARIO_DIR:-}" ] && [ -f "$SCENARIO_DIR/mv.kill-after-move-aside" ]; then
    case "$first_arg" in
        */src/backend/build)
            case "$last_arg" in
                */previous|*/previous.*|*/.obs-build-previous.*)
                    /bin/mv "$@" || exit $?
                    # Combined variant: a directory also
                    # reappears at the destination before the
                    # termination, so the EXIT trap must not
                    # restore into the occupied directory.
                    if [ -f "$SCENARIO_DIR/mv.recreate-dir-on-kill-after-move-aside" ]; then
                        mkdir -p "$first_arg"
                        printf 'conflict\n' > "$first_arg/conflict-marker"
                    fi
                    kill -TERM "$PPID"
                    sleep 0.2
                    exit 0
                    ;;
            esac
            ;;
    esac
fi
# Kill-after-install variant: the install rename succeeds and
# the provision process is terminated before it records the
# install ($SCENARIO_DIR/mv.kill-after-install-rename), so the
# EXIT trap sees a destination in place and the previous tree
# still in staging.
if [ -n "${SCENARIO_DIR:-}" ] && [ -f "$SCENARIO_DIR/mv.kill-after-install-rename" ]; then
    case "$first_arg" in
        */.obs-build-install.*/tree|*/.obs-build-install.*/tree.*)
            case "$last_arg" in
                */src/backend/build)
                    /bin/mv "$@" || exit $?
                    kill -TERM "$PPID"
                    sleep 0.2
                    exit 0
                    ;;
            esac
            ;;
    esac
fi
if [ -n "$last_arg" ] && [ -n "${SCENARIO_DIR:-}" ] && [ -f "$SCENARIO_DIR/mv.fail-obsbuild-install" ]; then
    case "$last_arg" in
        */src/backend/build)
            count_file="$SCENARIO_DIR/mv.fail-count"
            count=0
            if [ -f "$count_file" ]; then
                count="$(cat "$count_file" 2>/dev/null || echo 0)"
            fi
            if [ "$count" -eq 0 ]; then
                printf '1\n' > "$count_file"
                # Conflicting-destination variant: a regular file
                # reappears at the destination after the old tree
                # moved aside, so the restore rename fails too.
                if [ -f "$SCENARIO_DIR/mv.conflict-obsbuild-install" ]; then
                    printf 'conflict\n' > "$last_arg"
                fi
                # Directory variant: a directory reappears at
                # the destination, so a restore rename would
                # nest the old tree inside it and succeed.
                if [ -f "$SCENARIO_DIR/mv.conflict-dir-obsbuild-install" ]; then
                    mkdir -p "$last_arg"
                    printf 'conflict\n' > "$last_arg/conflict-marker"
                fi
                echo "stub mv: simulated obs-build install rename failure" >&2
                exit 1
            fi
            ;;
    esac
fi
if [ -n "$last_arg" ] && [ -n "${SCENARIO_DIR:-}" ] && [ -f "$SCENARIO_DIR/mv.pause-on-stale-rename" ]; then
    case "$last_arg" in
        *.stale.*)
            count_file="$SCENARIO_DIR/mv.pause-count"
            count=0
            if [ -f "$count_file" ]; then
                count="$(cat "$count_file" 2>/dev/null || echo 0)"
            fi
            if [ "$count" -eq 0 ]; then
                printf '1\n' > "$count_file"
                : > "$SCENARIO_DIR/mv.paused"
                waited=0
                while [ ! -f "$SCENARIO_DIR/mv.resume" ] && [ "$waited" -lt 300 ]; do
                    sleep 0.1
                    waited=$((waited + 1))
                done
            fi
            ;;
    esac
fi
exec /bin/mv "$@"
STUB_EOF
    cat > "$STUBS/rmdir" <<'STUB_EOF'
#!/usr/bin/env bash
# Stub rmdir: delegates to the real rmdir, except that removing
# an obs-build previous-tree reservation fails when the
# scenario arms it ($SCENARIO_DIR/rmdir.fail-obsbuild-previous).
set -uo pipefail
for arg in "$@"; do
    case "$arg" in
        */.obs-build-previous.*)
            if [ -n "${SCENARIO_DIR:-}" ] && [ -f "$SCENARIO_DIR/rmdir.fail-obsbuild-previous" ]; then
                echo "stub rmdir: simulated obs-build reservation rmdir failure" >&2
                exit 1
            fi
            ;;
    esac
done
if [ -x /bin/rmdir ]; then
    exec /bin/rmdir "$@"
fi
exec /usr/bin/rmdir "$@"
STUB_EOF
    chmod +x "$STUBS/podman" "$STUBS/docker" "$STUBS/curl" "$STUBS/git" "$STUBS/mv" "$STUBS/rmdir"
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
    # The obs-build release tarball provision.sh installs, as a
    # fixture: same shape (top-level dir, Build modules, alpine
    # config), served over file:// with its real sha256 through
    # the URL/sha256 overrides provision.sh accepts.
    mkdir -p "$WORK/pinned-tree-fixture/Build" "$WORK/pinned-tree-fixture/configs"
    printf 'fixture\n' > "$WORK/pinned-tree-fixture/Build.pm"
    printf 'fixture\n' > "$WORK/pinned-tree-fixture/Build/Apk.pm"
    printf 'fixture\n' > "$WORK/pinned-tree-fixture/Build/Apkrepo.pm"
    printf 'fixture\n' > "$WORK/pinned-tree-fixture/configs/alpine.conf"
    tar -czf "$WORK/pinned-tree-fixture.tar.gz" -C "$WORK" pinned-tree-fixture
    if command -v sha256sum >/dev/null 2>&1; then
        FIXTURE_OBS_BUILD_SHA256="$(sha256sum "$WORK/pinned-tree-fixture.tar.gz" | awk '{print $1}')"
    else
        FIXTURE_OBS_BUILD_SHA256="$(shasum -a 256 "$WORK/pinned-tree-fixture.tar.gz" | awk '{print $1}')"
    fi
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

# A real (local) src/backend/build submodule in the fake OBS
# checkout, at a commit without the apk backend: the shape OBS
# master pins. provision.sh must replace it with the obs-build
# release tarball.
make_obs_build_submodule() {
    local src="$WORK/obs-build-src"
    mkdir -p "$src/Build"
    printf 'fixture\n' > "$src/Build/Build.pm"
    git init -q "$src"
    git -C "$src" config user.email "fixture@example.invalid"
    git -C "$src" config user.name "Fixture"
    git -C "$src" add Build/Build.pm
    git -C "$src" commit -qm "obs-build without apk"
    git -C "$CHECKOUT" -c protocol.file.allow=always submodule add -q "$src" src/backend/build
    git -C "$CHECKOUT" commit -qm "pin obs-build submodule"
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
        OBS_BUILD_TARBALL_URL="file://$WORK/pinned-tree-fixture.tar.gz" \
        OBS_BUILD_TARBALL_SHA256="$FIXTURE_OBS_BUILD_SHA256" \
        "$@" "$timeout_bin" 120 bash "$PROVISION_SH" > "$PROVISION_OUT" 2>&1 || PROVISION_RC=$?
}
# run_provision invokes the timeout binary verified by the
# prerequisite probe above ($timeout_bin), never a bare `timeout`
# resolved again through PATH: a stub or a different timeout
# earlier in PATH must not stand in for the verified one.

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

# No obs-build install staging or moved-aside old tree may be
# left beside src/backend/build (or in TMPDIR) after a provision,
# successful or not, and the checkout lock (plus its reclaim
# mutex) must be released: a leaked lock is invisible to a
# re-run, which reclaims a dead PID lock and erases the evidence.
expect_no_obs_build_leftovers() {
    local leftover
    for leftover in "$CHECKOUT/src/backend"/.obs-build-install.* \
            "$CHECKOUT/src/backend"/.obs-build-previous.* "$WORK/tmp"/* \
            "/tmp/$(lock_name)" "/tmp/$(lock_name).reclaim"; do
        if [ -e "$leftover" ] || [ -L "$leftover" ]; then
            fail "$SCENARIO_NAME: leftover $leftover after provision"
            return 1
        fi
    done
    return 0
}

# Every path in "$@" must be traversable by other (the backend
# non-root user) after a provision under a restrictive umask:
# file readability alone does not prove the tree is reachable.
expect_other_traversable() {
    local path mode
    for path in "$@"; do
        mode="$(stat -c %a "$path" 2>/dev/null || stat -f %Lp "$path" 2>/dev/null)"
        case "$mode" in
            *[1357]) ;;
            *) fail "$SCENARIO_NAME: $path mode $mode is not world-traversable under umask 077"; return 1 ;;
        esac
    done
    return 0
}

# Every path in "$@" must be readable by other after a provision
# under a restrictive umask.
expect_other_readable() {
    local path mode
    for path in "$@"; do
        mode="$(stat -c %a "$path" 2>/dev/null || stat -f %Lp "$path" 2>/dev/null)"
        case "$mode" in
            *[4567]) ;;
            *) fail "$SCENARIO_NAME: $path mode $mode is not world-readable under umask 077"; return 1 ;;
        esac
    done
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

scenario_obs_build_tarball() {
    setup_scenario obs-build-tarball
    make_obs_build_submodule
    # An existing src/backend keeps its mode: only a backend
    # directory provision creates is made traversable.
    chmod 0750 "$CHECKOUT/src/backend"
    # A restrictive umask must not leave the installed tree
    # unreadable by the backend's non-root user.
    saved_umask="$(umask)"
    umask 077
    run_provision
    umask "$saved_umask"
    mode="$(stat -c %a "$CHECKOUT/src/backend" 2>/dev/null || stat -f %Lp "$CHECKOUT/src/backend")"
    [ "$mode" = "750" ] || { fail "$SCENARIO_NAME: existing src/backend mode $mode, expected 750 unchanged"; return; }
    # The download carries a bounded retry budget for transient
    # 429/5xx responses (curl --retry covers exactly those).
    expect_log_contains "--retry" || return
    expect_no_obs_build_leftovers || return
    expect_rc 0 || return
    expect_other_readable "$CHECKOUT/src/backend/build/Build/Apk.pm" \
        "$CHECKOUT/src/backend/build/configs/alpine.conf" || return
    expect_other_traversable "$CHECKOUT/src/backend/build" \
        "$CHECKOUT/src/backend/build/Build" \
        "$CHECKOUT/src/backend/build/configs" || return
    expect_log_contains "pinned-tree-fixture.tar.gz" || return
    expect_present "$CHECKOUT/src/backend/build/Build/Apk.pm" || return
    expect_present "$CHECKOUT/src/backend/build/Build/Apkrepo.pm" || return
    expect_present "$CHECKOUT/src/backend/build/configs/alpine.conf" || return
    # The submodule checkout is replaced, not patched over.
    expect_gone "$CHECKOUT/src/backend/build/.git" || return
    expect_out_contains "installed (sha256 $FIXTURE_OBS_BUILD_SHA256)" || return
    # Re-provision re-installs exactly the pinned release: a stale
    # file planted in the Build tree does not survive.
    printf 'stale\n' > "$CHECKOUT/src/backend/build/Build/Stale.pm"
    run_provision
    expect_rc 0 || return
    expect_gone "$CHECKOUT/src/backend/build/Build/Stale.pm" || return
    downloads="$(grep -c "pinned-tree-fixture.tar.gz" "$CALL_LOG")"
    [ "$downloads" -eq 2 ] || { fail "$SCENARIO_NAME: tarball downloaded $downloads times over two provisions, expected 2"; return; }
    pass
}

scenario_obs_build_symlink_refused() {
    setup_scenario obs-build-symlink-refused
    mkdir -p "$WORK/elsewhere"
    ln -s "$WORK/elsewhere" "$CHECKOUT/src/backend/build"
    run_provision
    expect_rc 1 || return
    expect_out_contains "is a symlink; refusing to replace a redirected Build tree" || return
    expect_log_lacks "up -d backend frontend" || return
    # The symlink target is untouched.
    [ -z "$(ls -A "$WORK/elsewhere")" ] || { fail "$SCENARIO_NAME: symlink target was written through"; return; }
    pass
}

scenario_obs_build_tarball_download_fails() {
    setup_scenario obs-build-tarball-download-fails
    make_obs_build_submodule
    : > "$SCENARIO_DIR/curl.obsbuild-fail"
    run_provision
    expect_rc 1 || return
    expect_out_contains "cannot download obs-build" || return
    expect_log_lacks "up -d backend frontend" || return
    # Staging began before the download: a cleanup regression on
    # this exit leaves staging behind, and the old tree must be
    # intact.
    expect_present "$CHECKOUT/src/backend/build/.git" || return
    expect_no_obs_build_leftovers || return
    pass
}

scenario_obs_build_tarball_checksum_mismatch() {
    setup_scenario obs-build-tarball-checksum-mismatch
    make_obs_build_submodule
    run_provision OBS_BUILD_TARBALL_SHA256=0000000000000000000000000000000000000000000000000000000000000000
    expect_rc 1 || return
    expect_out_contains "tarball sha256 is $FIXTURE_OBS_BUILD_SHA256" || return
    expect_log_lacks "up -d backend frontend" || return
    # Verification happens before the swap: the old tree is intact.
    expect_present "$CHECKOUT/src/backend/build/.git" || return
    expect_no_obs_build_leftovers || return
    pass
}

scenario_obs_build_tarball_missing_apk() {
    setup_scenario obs-build-tarball-missing-apk
    make_obs_build_submodule
    printf 'sentinel\n' > "$CHECKOUT/src/backend/build/sentinel"
    # A correctly checksummed archive without Build/Apk.pm: the
    # checksum passes, so only the required-files check can refuse
    # it, before the swap.
    mkdir -p "$WORK/noapk-tree-fixture/Build" "$WORK/noapk-tree-fixture/configs"
    printf 'fixture\n' > "$WORK/noapk-tree-fixture/Build.pm"
    printf 'fixture\n' > "$WORK/noapk-tree-fixture/Build/Apkrepo.pm"
    printf 'fixture\n' > "$WORK/noapk-tree-fixture/configs/alpine.conf"
    tar -czf "$WORK/noapk-tree-fixture.tar.gz" -C "$WORK" noapk-tree-fixture
    if command -v sha256sum >/dev/null 2>&1; then
        noapk_sha256="$(sha256sum "$WORK/noapk-tree-fixture.tar.gz" | awk '{print $1}')"
    else
        noapk_sha256="$(shasum -a 256 "$WORK/noapk-tree-fixture.tar.gz" | awk '{print $1}')"
    fi
    run_provision OBS_BUILD_TARBALL_URL="file://$WORK/noapk-tree-fixture.tar.gz" \
        OBS_BUILD_TARBALL_SHA256="$noapk_sha256"
    expect_rc 1 || return
    expect_out_contains "tarball has no Build/Apk.pm" || return
    expect_log_lacks "up -d backend frontend" || return
    # The old tree is preserved, sentinel and all.
    expect_present "$CHECKOUT/src/backend/build/.git" || return
    expect_present "$CHECKOUT/src/backend/build/sentinel" || return
    expect_no_obs_build_leftovers || return
    pass
}

scenario_obs_build_backend_symlink_refused() {
    setup_scenario obs-build-backend-symlink-refused
    # A redirected src/backend parent: the Build tree provision
    # would replace lives outside the checkout, sentinel included.
    mkdir -p "$WORK/elsewhere/build"
    printf 'sentinel\n' > "$WORK/elsewhere/build/sentinel"
    rm -rf "$CHECKOUT/src/backend"
    ln -s "$WORK/elsewhere" "$CHECKOUT/src/backend"
    run_provision
    expect_rc 1 || return
    expect_out_contains "is a symlink; refusing to replace a redirected Build tree" || return
    expect_log_lacks "up -d backend frontend" || return
    # Refusal happens before any replacement: the target tree is
    # exactly as it was.
    expect_present "$WORK/elsewhere/build/sentinel" || return
    expect_gone "$WORK/elsewhere/build/Build" || return
    [ "$(ls -A "$WORK/elsewhere")" = "build" ] || { fail "$SCENARIO_NAME: symlink target gained entries"; return; }
    pass
}

scenario_obs_build_install_rename_fails() {
    setup_scenario obs-build-install-rename-fails
    make_obs_build_submodule
    printf 'sentinel\n' > "$CHECKOUT/src/backend/build/sentinel"
    # The final rename of the verified tree into place fails: the
    # old tree, moved aside beside the destination, is restored.
    : > "$SCENARIO_DIR/mv.fail-obsbuild-install"
    run_provision
    expect_rc 1 || return
    expect_out_contains "cannot install the obs-build" || return
    expect_log_lacks "up -d backend frontend" || return
    expect_present "$CHECKOUT/src/backend/build/.git" || return
    expect_present "$CHECKOUT/src/backend/build/sentinel" || return
    expect_no_obs_build_leftovers || return
    pass
}

scenario_obs_build_install_rename_conflict() {
    setup_scenario obs-build-install-rename-conflict
    make_obs_build_submodule
    printf 'sentinel\n' > "$CHECKOUT/src/backend/build/sentinel"
    # The install rename fails AND a regular file reappears at
    # the destination, so restoring the old tree fails too. The
    # moved-aside old tree is then the only copy: the EXIT trap
    # must not discard it merely because the destination exists.
    : > "$SCENARIO_DIR/mv.fail-obsbuild-install"
    : > "$SCENARIO_DIR/mv.conflict-obsbuild-install"
    run_provision
    expect_rc 1 || return
    expect_out_contains "cannot install the obs-build" || return
    expect_out_contains "cannot restore the previous Build tree; it is left at " || return
    expect_log_lacks "up -d backend frontend" || return
    # The surviving backup is reported exactly once (the inline
    # restore failure and the EXIT trap must not both name it),
    # as a child of the private staging directory retained only
    # because restoration failed, holding nothing but the
    # previous tree; no separate reservation directory exists.
    expect_retained_backup "cannot restore the previous Build tree; it is left at " || return
    [ -f "$CHECKOUT/src/backend/build" ] || { fail "$SCENARIO_NAME: conflicting destination file was displaced"; return; }
    for leftover in "$CHECKOUT/src/backend"/.obs-build-previous.*; do
        if [ -e "$leftover" ] || [ -L "$leftover" ]; then
            fail "$SCENARIO_NAME: reservation leftover $leftover after provision"
            return
        fi
    done
    pass
}

# The retained-backup assertions shared by the conflict
# scenarios: $1 is the message prefix naming the
# backup path in the provision output.
expect_retained_backup() {
    backup="$(sed -n "s/.*$1//p" "$PROVISION_OUT" | head -n 1)"
    [ -n "$backup" ] || { fail "$SCENARIO_NAME: no backup path reported"; return 1; }
    [ "$(grep -c 'left at ' "$PROVISION_OUT")" -eq 1 ] || { fail "$SCENARIO_NAME: backup path reported $(grep -c 'left at ' "$PROVISION_OUT") times, expected once"; return 1; }
    expect_present "$backup/sentinel" || return 1
    expect_present "$backup/.git" || return 1
    case "$backup" in
        */.obs-build-install.*/previous*) ;;
        *) fail "$SCENARIO_NAME: backup $backup is not the previous child of the staging directory"; return 1 ;;
    esac
    staging="${backup%/*}"
    [ "$(ls -A "$staging")" = "${backup##*/}" ] || { fail "$SCENARIO_NAME: retained staging $staging holds more than the previous tree: $(ls -A "$staging")"; return 1; }
}

scenario_obs_build_install_dir_recreated_after_move_aside() {
    setup_scenario obs-build-install-dir-recreated-after-move-aside
    make_obs_build_submodule
    printf 'sentinel\n' > "$CHECKOUT/src/backend/build/sentinel"
    # A directory reappears at src/backend/build after the old
    # tree moved aside, before the install rename: mv would
    # nest the new tree inside it (build/tree/Build.pm) and
    # report success, discarding the previous tree. Provision
    # must refuse the occupied destination, exit non-zero, and
    # retain the reported backup with its sentinel.
    : > "$SCENARIO_DIR/mv.recreate-dir-after-move-aside"
    run_provision
    expect_rc 1 || return
    expect_out_contains "cannot install the obs-build" || return
    expect_log_lacks "up -d backend frontend" || return
    expect_retained_backup "the previous Build tree is left at " || return
    expect_present "$CHECKOUT/src/backend/build/conflict-marker" || return
    [ "$(ls -A "$CHECKOUT/src/backend/build")" = "conflict-marker" ] || { fail "$SCENARIO_NAME: conflicting directory gained entries: $(ls -A "$CHECKOUT/src/backend/build")"; return; }
    pass
}

scenario_obs_build_install_dir_recreated_on_install() {
    setup_scenario obs-build-install-dir-recreated-on-install
    make_obs_build_submodule
    printf 'sentinel\n' > "$CHECKOUT/src/backend/build/sentinel"
    # The directory reappears during the install rename itself,
    # after any occupied-destination check: mv succeeds by
    # nesting the new tree inside it, so only verifying the
    # installed layout (build/Build.pm, not build/tree/Build.pm)
    # before recording the install catches it. The nested tree
    # is provision's own staging tree and is removed; the
    # conflicting directory and the retained backup survive.
    : > "$SCENARIO_DIR/mv.recreate-dir-on-install"
    run_provision
    expect_rc 1 || return
    expect_out_contains "cannot install the obs-build" || return
    expect_log_lacks "up -d backend frontend" || return
    expect_retained_backup "the previous Build tree is left at " || return
    expect_present "$CHECKOUT/src/backend/build/conflict-marker" || return
    [ "$(ls -A "$CHECKOUT/src/backend/build")" = "conflict-marker" ] || { fail "$SCENARIO_NAME: conflicting directory gained entries: $(ls -A "$CHECKOUT/src/backend/build")"; return; }
    pass
}

scenario_obs_build_install_populated_dir_recreated_on_install() {
    setup_scenario obs-build-install-populated-dir-recreated-on-install
    make_obs_build_submodule
    printf 'sentinel\n' > "$CHECKOUT/src/backend/build/sentinel"
    # The directory recreated during the install rename is
    # populated with the four required files, so verifying
    # the installed layout alone passes against the unpinned
    # tree while the verified tree nests inside it and the
    # previous tree is deleted as superseded. The nested
    # staging tree's unique name must be checked
    # unconditionally, like the restore and clone-publication
    # renames check theirs.
    : > "$SCENARIO_DIR/mv.recreate-populated-dir-on-install"
    run_provision
    expect_rc 1 || return
    expect_out_contains "cannot install the obs-build" || return
    expect_log_lacks "up -d backend frontend" || return
    expect_retained_backup "the previous Build tree is left at " || return
    expect_present "$CHECKOUT/src/backend/build/conflict-marker" || return
    [ "$(ls -A "$CHECKOUT/src/backend/build")" = "$(printf 'Build\nBuild.pm\nconfigs\nconflict-marker')" ] || { fail "$SCENARIO_NAME: conflicting directory gained or lost entries: $(ls -A "$CHECKOUT/src/backend/build")"; return; }
    pass
}

scenario_obs_build_restore_dir_conflict() {
    setup_scenario obs-build-restore-dir-conflict
    make_obs_build_submodule
    printf 'sentinel\n' > "$CHECKOUT/src/backend/build/sentinel"
    # The install rename fails AND a directory reappears at the
    # destination: restoring the old tree must not mv it into
    # the occupied directory (build/previous/sentinel, reported
    # as restored). The backup stays in staging, reported once
    # with its sentinel.
    : > "$SCENARIO_DIR/mv.fail-obsbuild-install"
    : > "$SCENARIO_DIR/mv.conflict-dir-obsbuild-install"
    run_provision
    expect_rc 1 || return
    expect_out_contains "cannot install the obs-build" || return
    expect_out_contains "cannot restore the previous Build tree; it is left at " || return
    expect_log_lacks "up -d backend frontend" || return
    expect_retained_backup "cannot restore the previous Build tree; it is left at " || return
    expect_present "$CHECKOUT/src/backend/build/conflict-marker" || return
    [ "$(ls -A "$CHECKOUT/src/backend/build")" = "conflict-marker" ] || { fail "$SCENARIO_NAME: conflicting directory gained entries: $(ls -A "$CHECKOUT/src/backend/build")"; return; }
    pass
}

scenario_obs_build_restore_dir_recreated_on_restore() {
    setup_scenario obs-build-restore-dir-recreated-on-restore
    make_obs_build_submodule
    printf 'sentinel\n' > "$CHECKOUT/src/backend/build/sentinel"
    # The install rename fails and a directory reappears at
    # the destination during the restore rename itself: mv
    # nests the previous tree inside it and returns 0. The
    # restore must detect the nesting, move the previous tree
    # back into staging, and report it there with its
    # sentinel instead of claiming a restore.
    : > "$SCENARIO_DIR/mv.fail-obsbuild-install"
    : > "$SCENARIO_DIR/mv.recreate-dir-on-restore"
    run_provision
    expect_rc 1 || return
    expect_out_contains "cannot install the obs-build" || return
    expect_out_contains "cannot restore the previous Build tree; it is left at " || return
    expect_log_lacks "up -d backend frontend" || return
    expect_retained_backup "cannot restore the previous Build tree; it is left at " || return
    expect_present "$CHECKOUT/src/backend/build/conflict-marker" || return
    [ "$(ls -A "$CHECKOUT/src/backend/build")" = "conflict-marker" ] || { fail "$SCENARIO_NAME: conflicting directory gained entries: $(ls -A "$CHECKOUT/src/backend/build")"; return; }
    pass
}

scenario_obs_build_exit_dir_recreated_after_move_aside() {
    setup_scenario obs-build-exit-dir-recreated-after-move-aside
    make_obs_build_submodule
    printf 'sentinel\n' > "$CHECKOUT/src/backend/build/sentinel"
    # Terminated after the old tree moved aside, with a
    # directory recreated at the destination: the EXIT trap
    # must not restore into the occupied directory; it
    # retains and reports the backup with its sentinel and
    # keeps a non-zero exit status.
    : > "$SCENARIO_DIR/mv.kill-after-move-aside"
    : > "$SCENARIO_DIR/mv.recreate-dir-on-kill-after-move-aside"
    run_provision
    [ "$PROVISION_RC" -ne 0 ] || { fail "$SCENARIO_NAME: exit 0, expected non-zero"; return; }
    expect_out_contains "the previous Build tree is left at " || return
    expect_log_lacks "up -d backend frontend" || return
    expect_retained_backup "the previous Build tree is left at " || return
    expect_present "$CHECKOUT/src/backend/build/conflict-marker" || return
    [ "$(ls -A "$CHECKOUT/src/backend/build")" = "conflict-marker" ] || { fail "$SCENARIO_NAME: conflicting directory gained entries: $(ls -A "$CHECKOUT/src/backend/build")"; return; }
    pass
}

scenario_obs_build_move_aside_no_reservation() {
    setup_scenario obs-build-move-aside-no-reservation
    make_obs_build_submodule
    # The old tree moves to a child of the private staging
    # directory, never into an empty reservation directory
    # beside the destination, so an rmdir failure cannot strand
    # a .obs-build-previous.* reservation under set -e.
    : > "$SCENARIO_DIR/rmdir.fail-obsbuild-previous"
    run_provision
    expect_rc 0 || return
    expect_present "$CHECKOUT/src/backend/build/Build/Apk.pm" || return
    expect_gone "$CHECKOUT/src/backend/build/.git" || return
    expect_no_obs_build_leftovers || return
    pass
}

scenario_obs_build_exit_between_renames_restore_fails() {
    setup_scenario obs-build-exit-between-renames-restore-fails
    make_obs_build_submodule
    printf 'sentinel\n' > "$CHECKOUT/src/backend/build/sentinel"
    # Terminated after the old tree moved aside, before the
    # install rename: the EXIT trap is the only restore attempt,
    # and that restore fails too. The trap must report the
    # surviving backup path (not swallow the failure), retain
    # the staging directory holding only the previous tree, and
    # keep a non-zero exit status.
    : > "$SCENARIO_DIR/mv.kill-after-move-aside"
    : > "$SCENARIO_DIR/mv.fail-obsbuild-restore"
    run_provision
    [ "$PROVISION_RC" -ne 0 ] || { fail "$SCENARIO_NAME: exit 0, expected non-zero"; return; }
    expect_out_contains "cannot restore the previous Build tree; it is left at " || return
    expect_log_lacks "up -d backend frontend" || return
    expect_retained_backup "cannot restore the previous Build tree; it is left at " || return
    expect_gone "$CHECKOUT/src/backend/build" || return
    for leftover in "$CHECKOUT/src/backend"/.obs-build-previous.*; do
        if [ -e "$leftover" ] || [ -L "$leftover" ]; then
            fail "$SCENARIO_NAME: reservation leftover $leftover after provision"
            return
        fi
    done
    pass
}

scenario_obs_build_kill_after_install_rename() {
    setup_scenario obs-build-kill-after-install-rename
    make_obs_build_submodule
    printf 'sentinel\n' > "$CHECKOUT/src/backend/build/sentinel"
    # Terminated after the install rename succeeds, before the
    # install is recorded: the new tree is in place and the
    # previous tree survives in staging. The EXIT trap retains
    # it (never recursively deletes an unconfirmed backup) and
    # must report the surviving path instead of leaving it
    # behind silently, keeping a non-zero exit status.
    : > "$SCENARIO_DIR/mv.kill-after-install-rename"
    run_provision
    [ "$PROVISION_RC" -ne 0 ] || { fail "$SCENARIO_NAME: exit 0, expected non-zero"; return; }
    expect_out_contains "the previous Build tree is left at " || return
    expect_log_lacks "up -d backend frontend" || return
    expect_present "$CHECKOUT/src/backend/build/Build/Apk.pm" || return
    expect_retained_backup "the previous Build tree is left at " || return
    pass
}

scenario_obs_build_hash_command_fails() {
    setup_scenario obs-build-hash-command-fails
    make_obs_build_submodule
    printf 'sentinel\n' > "$CHECKOUT/src/backend/build/sentinel"
    # The hash command itself fails (set -e, no selected-error
    # path): the install staging is still cleaned up, the old
    # tree preserved, and the provision lock released — the
    # re-run below would otherwise wait out the lock timeout.
    printf '#!/usr/bin/env bash\nexit 1\n' > "$STUBS/sha256sum"
    chmod +x "$STUBS/sha256sum"
    run_provision
    expect_rc 1 || return
    expect_log_lacks "up -d backend frontend" || return
    expect_present "$CHECKOUT/src/backend/build/.git" || return
    expect_present "$CHECKOUT/src/backend/build/sentinel" || return
    expect_no_obs_build_leftovers || return
    rm -f "$STUBS/sha256sum"
    run_provision
    expect_rc 0 || return
    expect_present "$CHECKOUT/src/backend/build/Build/Apk.pm" || return
    expect_no_obs_build_leftovers || return
    pass
}

scenario_obs_build_missing_backend() {
    setup_scenario obs-build-missing-backend
    # src/api present, src/backend absent, restrictive umask: the
    # backend directory provision creates must be traversable by
    # the backend's non-root user, not 0700.
    rm -rf "$CHECKOUT/src/backend"
    saved_umask="$(umask)"
    umask 077
    run_provision
    umask "$saved_umask"
    expect_rc 0 || return
    expect_other_traversable "$CHECKOUT/src/backend" \
        "$CHECKOUT/src/backend/build" \
        "$CHECKOUT/src/backend/build/Build" \
        "$CHECKOUT/src/backend/build/configs" || return
    expect_other_readable "$CHECKOUT/src/backend/build/Build/Apk.pm" \
        "$CHECKOUT/src/backend/build/configs/alpine.conf" || return
    expect_present "$CHECKOUT/src/backend/build/Build/Apk.pm" || return
    expect_no_obs_build_leftovers || return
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
    # and a failed listing does not establish absence: containers
    # can outlive the API service, so provision refuses and the
    # stale state is preserved. (The docker listing fails with the
    # same stub output; the podman listing is reached first.)
    printf 'Cannot connect to Podman. Please verify your connection to the Podman service.\nError: unable to connect to Podman socket: dial unix /run/user/1000/podman/podman.sock: connect: no such file or directory\n' > "$SCENARIO_DIR/containers.ps-fail"
    run_provision
    expect_rc 1 || return
    expect_all_present "$(stale_files)" || return
    expect_out_contains "cannot list running podman containers" || return
    expect_log_lacks "up -d backend frontend" || return
    pass
}

scenario_daemon_down_docker() {
    setup_scenario daemon-down-docker
    make_stale_state
    # Real docker output for a down daemon. Provision runs under
    # docker here; the podman listing fails with the same stub
    # output. A failed listing does not establish absence, so
    # provision refuses and the stale state is preserved.
    printf 'Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?\n' > "$SCENARIO_DIR/containers.ps-fail"
    run_provision COMPOSE="docker compose"
    expect_rc 1 || return
    expect_all_present "$(stale_files)" || return
    expect_out_contains "cannot list running docker containers" || return
    expect_log_lacks "up -d backend frontend" || return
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
    # A filename with a newline in it: the NUL-delimited cleanup
    # must still handle it, but it must survive — its stem is the
    # index name followed by a control character, which is a
    # different name, not the index's state (a backup file such as
    # package<tab>backup.meta survives the same way).
    setup_scenario newline-filename
    make_stale_state
    make_chunk_files
    newline_file="$CHECKOUT/src/api/db/sphinx/development/bs_request_core"$'\n'"evil.lock"
    printf 'x' > "$newline_file"
    chmod 000 "$CHECKOUT/src/api/db/sphinx/development"
    run_provision
    expect_rc 0 || return
    reopen_checkout
    expect_present "$newline_file" || return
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
    # An unknown sibling directory matching the staging prefix
    # (no ownership marker) is never removed: the run proceeds
    # with a fresh clone, and the unknown directory's files never
    # land in the published checkout.
    setup_scenario staging-leftover
    rm -rf "$CHECKOUT"
    mkdir -p "$WORK/$(staging_prefix)oldjunk"
    printf 'junk\n' > "$WORK/$(staging_prefix)oldjunk/sentinel.txt"
    run_provision
    expect_rc 0 || return
    expect_present "$WORK/$(staging_prefix)oldjunk/sentinel.txt" || return
    [ -d "$CHECKOUT/src/api" ] || { fail "$SCENARIO_NAME: staged clone was not published"; return; }
    expect_log_contains "git clone" || return
    pass
}

scenario_staging_leftover_marked() {
    # A leftover staging directory from an interrupted run is
    # owned — its marker file names it — so it is removed and the
    # clone retried: the destination is published from fresh
    # staging, and the leftover's files never land in it.
    setup_scenario staging-leftover-marked
    rm -rf "$CHECKOUT"
    leftover="$WORK/$(staging_prefix)oldjunk"
    mkdir -p "$leftover"
    printf 'junk\n' > "$leftover/sentinel.txt"
    printf '%s\n' "${leftover##*/}" > "$WORK/.geectl-live-staging-marker-${leftover##*/}"
    run_provision
    expect_rc 0 || return
    expect_gone "$leftover/sentinel.txt" || return
    expect_gone "$WORK/.geectl-live-staging-marker-${leftover##*/}" || return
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

scenario_staging_orphan_marker_unrelated() {
    # An orphan marker this run did not write is never removed:
    # a marker with an unrelated name, a marker with this
    # checkout's prefix but contents that do not name its staging
    # directory, and a marker that is a symlink are all
    # unverified, so all three survive the run. The fourth marker
    # is a genuine orphan — this checkout's prefix, contents
    # naming its (gone) staging directory — and it is removed.
    setup_scenario staging-orphan-marker-unrelated
    rm -rf "$CHECKOUT"
    printf 'operator note\n' > "$WORK/.geectl-live-staging-marker-operator-note"
    printf 'wrong-contents\n' > "$WORK/.geectl-live-staging-marker-$(staging_prefix)orphan"
    ln -s "$WORK/nonexistent-target" "$WORK/.geectl-live-staging-marker-symlink"
    orphan_ours="$(staging_prefix)gone"
    printf '%s\n' "$orphan_ours" > "$WORK/.geectl-live-staging-marker-$orphan_ours"
    run_provision
    expect_rc 0 || return
    expect_present "$WORK/.geectl-live-staging-marker-operator-note" || return
    expect_present "$WORK/.geectl-live-staging-marker-$(staging_prefix)orphan" || return
    expect_present "$WORK/.geectl-live-staging-marker-symlink" || return
    expect_gone "$WORK/.geectl-live-staging-marker-$orphan_ours" || return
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
    # and the destination left in place — with its mode untouched:
    # the racing directory was created 0700, and provision must
    # never chmod a directory it does not own.
    setup_scenario clone-race-destination
    rm -rf "$CHECKOUT"
    : > "$SCENARIO_DIR/git.clone-race"
    run_provision
    expect_rc 1 || return
    expect_present "$CHECKOUT" || return
    mode="$(stat -c %a "$CHECKOUT" 2>/dev/null || stat -f %Lp "$CHECKOUT")"
    [ "$mode" = "700" ] || { fail "racing destination mode $mode, expected 700"; return; }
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

scenario_volume_bind_type_none_rbind() {
    # A recursive bind volume (type=none, o=rbind) mounts a host
    # path just as a plain bind does: when its device is the
    # checkout, the run refuses. The old `*,bind,*` match skipped
    # `,rbind,` (no trailing comma before the option list's end).
    setup_scenario volume-bind-type-none-rbind
    make_stale_state
    printf 'abc123\n' > "$SCENARIO_DIR/containers.ps"
    printf 'abc123 volrbind\n' > "$SCENARIO_DIR/containers.volumes"
    printf 'volrbind %s\n' "$CHECKOUT_RESOLVED" > "$SCENARIO_DIR/containers.volume-devices"
    printf 'volrbind none\n' > "$SCENARIO_DIR/containers.volume-types"
    printf 'volrbind rbind\n' > "$SCENARIO_DIR/containers.volume-o"
    run_provision
    expect_rc 1 || return
    expect_all_present "$(stale_files)" || return
    expect_out_contains "is in use by running container abc123" || return
    pass
}

scenario_volume_bind_type_none_rbind_ro() {
    # A recursive bind volume with further options (o=rbind,ro)
    # is a bind volume too: the run refuses.
    setup_scenario volume-bind-type-none-rbind-ro
    make_stale_state
    printf 'abc123\n' > "$SCENARIO_DIR/containers.ps"
    printf 'abc123 volrbindro\n' > "$SCENARIO_DIR/containers.volumes"
    printf 'volrbindro %s\n' "$CHECKOUT_RESOLVED" > "$SCENARIO_DIR/containers.volume-devices"
    printf 'volrbindro none\n' > "$SCENARIO_DIR/containers.volume-types"
    printf 'volrbindro rbind,ro\n' > "$SCENARIO_DIR/containers.volume-o"
    run_provision
    expect_rc 1 || return
    expect_all_present "$(stale_files)" || return
    expect_out_contains "is in use by running container abc123" || return
    pass
}

scenario_volume_bind_type_nfs_rbind() {
    # A bind option wins over the filesystem type: Linux ignores
    # the type on a bind mount, so a volume with type=nfs but
    # o=rbind still bind-mounts its device — when the device is
    # the checkout, the run refuses.
    setup_scenario volume-bind-type-nfs-rbind
    make_stale_state
    printf 'abc123\n' > "$SCENARIO_DIR/containers.ps"
    printf 'abc123 volnfsbind\n' > "$SCENARIO_DIR/containers.volumes"
    printf 'volnfsbind %s\n' "$CHECKOUT_RESOLVED" > "$SCENARIO_DIR/containers.volume-devices"
    printf 'volnfsbind nfs\n' > "$SCENARIO_DIR/containers.volume-types"
    printf 'volnfsbind rbind\n' > "$SCENARIO_DIR/containers.volume-o"
    run_provision
    expect_rc 1 || return
    expect_all_present "$(stale_files)" || return
    expect_out_contains "is in use by running container abc123" || return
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
    # winner instead of deleting the winner's lock. The interleaving
    # is forced, not left to timing: the first stale-lock rename
    # pauses (see the mv stub) while the other two waiters validate
    # the same dead pid, so the race the reclamation mutex closes
    # is exercised on every run — without the mutex, a second
    # waiter renames the first waiter's live lock away and a third
    # enters before it is moved back. The reclamation mutex itself
    # is aged but live: a holder paused mid-steal leaves an old
    # mutex behind a live pid, and the waiters must wait for that
    # holder to exit instead of removing the mutex by age.
    setup_scenario concurrent-three-waiters
    make_stale_state
    LOCK_TIMEOUT=45
    STUB_UP_DELAY=2
    mkdir -p "/tmp/$(lock_name)"
    sleep 1 &
    dead_pid=$!
    wait "$dead_pid" 2>/dev/null || true
    printf '%s\n' "$dead_pid" > "/tmp/$(lock_name)/pid"
    : > "$SCENARIO_DIR/mv.pause-on-stale-rename"
    # An aged but live reclamation mutex: its mtime predates the
    # grace period the old code removed by, and its pid file names
    # a sleeper that is alive for the first 8s of the run.
    mutex="/tmp/$(lock_name).reclaim"
    sleep 8 &
    mutex_pid=$!
    mkdir -p "$mutex"
    printf '%s\n' "$mutex_pid" > "$mutex/pid"
    touch -d '10 minutes ago' "$mutex"
    (PROVISION_OUT="$WORK/provision1.out"; run_provision; printf '%s' "$PROVISION_RC" > "$WORK/rc1") &
    p1=$!
    (PROVISION_OUT="$WORK/provision2.out"; run_provision; printf '%s' "$PROVISION_RC" > "$WORK/rc2") &
    p2=$!
    (PROVISION_OUT="$WORK/provision3.out"; run_provision; printf '%s' "$PROVISION_RC" > "$WORK/rc3") &
    p3=$!
    # The aged mutex must still be held while its holder lives:
    # no waiter may have removed it by age. The waiters reach the
    # mutex within seconds of launch, so a removal by age would
    # already have happened here.
    sleep 3
    if [ ! -d "$mutex" ] || [ "$(cat "$mutex/pid" 2>/dev/null)" != "$mutex_pid" ]; then
        fail "$SCENARIO_NAME: aged live reclamation mutex was removed while its holder lived"
        kill "$p1" "$p2" "$p3" "$mutex_pid" 2>/dev/null || true
        wait "$p1" 2>/dev/null || true
        wait "$p2" 2>/dev/null || true
        wait "$p3" 2>/dev/null || true
        rm -rf "$mutex" "/tmp/$(lock_name)"
        return
    fi
    # Wait until one waiter's rename is paused (bounded: if it
    # never pauses, the runs still finish and the assertions
    # below fail), hold it long enough for the other two waiters
    # to reach the same stale lock, then let it go. The bound
    # covers the 8s the aged mutex's holder lives: no rename can
    # pause until a waiter takes the mutex over from it.
    waited=0
    while [ ! -f "$SCENARIO_DIR/mv.paused" ] && [ "$waited" -lt 400 ]; do
        sleep 0.1
        waited=$((waited + 1))
    done
    if [ ! -f "$SCENARIO_DIR/mv.paused" ]; then
        fail "$SCENARIO_NAME: stale-lock rename never paused"
        kill "$p1" "$p2" "$p3" 2>/dev/null || true
        wait "$p1" 2>/dev/null || true
        wait "$p2" 2>/dev/null || true
        wait "$p3" 2>/dev/null || true
        return
    fi
    sleep 2
    : > "$SCENARIO_DIR/mv.resume"
    wait "$p1"; wait "$p2"; wait "$p3"
    wait "$mutex_pid" 2>/dev/null || true
    rc1="$(cat "$WORK/rc1")"
    rc2="$(cat "$WORK/rc2")"
    rc3="$(cat "$WORK/rc3")"
    rm -rf "/tmp/$(lock_name)" "$mutex"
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

scenario_reclaim_mutex_release_keeps_replacement() {
    # Release must not remove a replacement mutex: if another
    # waiter took over this holder's mutex and mkdir'd a fresh one
    # at the same path while this holder was paused, releasing by
    # pathname would delete the new holder's mutex. The release
    # verifies the pid file still names this process, and renames
    # aside before removing, so a replacement survives — while a
    # normal release still removes the mutex this process holds.
    # The mutex functions are exercised directly (the lock
    # functions are sourced, not run through provision.sh).
    setup_scenario reclaim-mutex-release-keeps-replacement
    if ! env -i PATH="/usr/bin:/bin" HOME="$WORK/fixture-home" \
        OBS_SOURCE_DIR="$CHECKOUT" \
        bash -c 'source "$0"
lock_file="$1"
deadline=$((SECONDS + 30))
_acquire_reclaim_mutex "$lock_file" "$deadline" || exit 1
[ -d "$lock_file.reclaim" ] || exit 1
_release_reclaim_mutex
[ ! -e "$lock_file.reclaim" ] || exit 1
_acquire_reclaim_mutex "$lock_file" "$deadline" || exit 1
rm -rf -- "$lock_file.reclaim"
mkdir -- "$lock_file.reclaim" || exit 1
_release_reclaim_mutex
[ -d "$lock_file.reclaim" ] || exit 1
rm -rf -- "$lock_file.reclaim"
_acquire_reclaim_mutex "$lock_file" "$deadline" || exit 1
rm -rf -- "$lock_file.reclaim"
mkdir -- "$lock_file.reclaim" || exit 1
printf "%s\n" "999999" > "$lock_file.reclaim/pid" || exit 1
_release_reclaim_mutex
[ -d "$lock_file.reclaim" ] || exit 1
[ "$(cat "$lock_file.reclaim/pid")" = "999999" ] || exit 1
rm -rf -- "$lock_file.reclaim"' \
        "$SCRIPT_DIR/provision-lock.sh" "$WORK/mutex-test.lock"; then
        fail "$SCENARIO_NAME: mutex release removed a replacement mutex, or a normal release failed"
        return
    fi
    pass
}

scenario_reclaim_mutex_takeover_keeps_replacement() {
    # A waiter that read a dead mutex-holder pid must never rename
    # aside a replacement mutex: the mutex may have changed hands
    # between the pid read and the takeover, and moving the renamed
    # mutex back can fail under contention (a third waiter takes
    # the freed canonical name on every retry), leaving the live
    # holder's mutex as garbage while the holder proceeds
    # unserialized. The takeover claims the mutex by renaming its
    # pid file aside instead of the directory, so a replacement
    # mutex is never displaced. The handover is injected
    # deterministically, not left to timing: a kill shim swaps the
    # dead holder's mutex for a live holder's just after the pid
    # read, and an mv shim plants a third waiter's mutex on the
    # freed name just after a mutex-directory rename. On the old
    # code the replacement mutex is displaced and the scenario
    # fails; on the fixed code no mutex-directory rename happens
    # at all and the replacement mutex survives untouched. The
    # mutex functions are exercised directly (the lock functions
    # are sourced, not run through provision.sh).
    setup_scenario reclaim-mutex-takeover-keeps-replacement
    if ! env -i PATH="/usr/bin:/bin" HOME="$WORK/fixture-home" \
        OBS_SOURCE_DIR="$CHECKOUT" \
        bash -c 'set -uo pipefail
source "$0"
lock_file="$1"
mutex="$lock_file.reclaim"
sleep 0.05 & dead_pid=$!
wait "$dead_pid" 2>/dev/null || true
mkdir -- "$mutex" || exit 1
printf "%s\n" "$dead_pid" > "$mutex/pid" || exit 1
sleep 60 & repl_pid=$!
sleep 60 & w2_pid=$!
trap "kill $repl_pid $w2_pid 2>/dev/null || true" EXIT
injected=0
kill() {
    if [ "$injected" -eq 0 ] && [ "${2:-}" = "$dead_pid" ]; then
        injected=1
        command rm -rf -- "$mutex"
        command mkdir -- "$mutex"
        printf "%s\n" "$repl_pid" > "$mutex/pid"
    fi
    command kill "$@"
}
mv() {
    if [ "${1:-}" = "$mutex" ]; then
        command mv "$@"
        command mkdir -- "$mutex"
        printf "%s\n" "$w2_pid" > "$mutex/pid"
        return 0
    fi
    command mv "$@"
}
deadline=$((SECONDS + 8))
if _acquire_reclaim_mutex "$lock_file" "$deadline"; then
    echo "takeover unexpectedly acquired a live-held mutex" >&2
    exit 1
fi
[ "$(cat "$mutex/pid" 2>/dev/null || true)" = "$repl_pid" ] || exit 1
[ -z "$(ls -d "$mutex".stale.* 2>/dev/null || true)" ] || exit 1
rm -rf -- "$mutex"' \
        "$SCRIPT_DIR/provision-lock.sh" "$WORK/mutex-test.lock"; then
        fail "$SCENARIO_NAME: takeover displaced the replacement mutex"
        return
    fi
    pass
}

scenario_reclaim_mutex_takeover_never_displaces_live_holder() {
    # Two reclaimers observe the same dead mutex owner. A reads the
    # dead pid, is paused before its move, and B removes the stale
    # mutex and takes it; A then renames B's live pid file aside,
    # leaving B's mutex without a pid until A moves it back. In that
    # window B's pid-checked release cannot recognise its own mutex,
    # so it leaks: every later reclaimer waits on a live pid that
    # will never release it. The takeover is serialized by a
    # takeover lock (see _acquire_takeover_lock), so A re-reads the
    # owner under the lock and never moves a live holder's pid file.
    # The interleaving is injected deterministically, not left to
    # timing: a kill shim lets B take the mutex over just after A's
    # pid read, and an mv shim pauses A just after it moves the pid
    # file aside, while B attempts its release. B records whether
    # its release removed the mutex; that file is the verdict, not
    # A's return value (A waits the live holder out either way).
    # B's release succeeds only when A never moves B's pid file;
    # a misfired release fails the scenario. The mutex functions
    # are exercised directly (the lock functions are sourced, not
    # run through provision.sh).
    setup_scenario reclaim-mutex-takeover-never-displaces-live-holder
    if ! env -i PATH="/usr/bin:/bin" HOME="$WORK/fixture-home" \
        OBS_SOURCE_DIR="$CHECKOUT" \
        bash -c 'set -uo pipefail
source "$0"
lock_file="$1"
mutex="$lock_file.reclaim"
gates="$2"
mkdir -p "$gates" || exit 1
sleep 0.05 & dead_pid=$!
wait "$dead_pid" 2>/dev/null || true
mkdir -- "$mutex" || exit 1
printf "%s\n" "$dead_pid" > "$mutex/pid" || exit 1
cat > "$gates/b.sh" <<"B_EOF"
set -uo pipefail
source "$1"
lock_file="$2"
gates="$3"
mutex="$lock_file.reclaim"
waited=0
while [ ! -f "$gates/a-read-pid" ] && [ "$waited" -lt 20 ]; do sleep 0.5; waited=$((waited + 1)); done
if [ ! -f "$gates/a-read-pid" ]; then
    printf "%s\n" "b-a-read-timeout" > "$gates/b-result"
    : > "$gates/b-released"
    exit 1
fi
deadline=$((SECONDS + 30))
if ! _acquire_reclaim_mutex "$lock_file" "$deadline"; then
    printf "%s\n" "b-acquire-failed" > "$gates/b-result"
    : > "$gates/b-released"
    exit 1
fi
: > "$gates/b-holds"
waited=0
while [ ! -f "$gates/a-displaced" ] && [ "$waited" -lt 10 ]; do sleep 0.5; waited=$((waited + 1)); done
_release_reclaim_mutex
if [ -e "$mutex" ]; then
    printf "%s\n" "release-misfired" > "$gates/b-result"
else
    printf "%s\n" "released-ok" > "$gates/b-result"
fi
: > "$gates/b-released"
sleep 30
B_EOF
env -i PATH="/usr/bin:/bin" HOME="$HOME" OBS_SOURCE_DIR="$OBS_SOURCE_DIR" bash "$gates/b.sh" "$0" "$lock_file" "$gates" &
b_pid=$!
trap "kill $b_pid 2>/dev/null || true; rm -rf -- \"$mutex\" \"$mutex.takeover\"" EXIT
injected=0
injected_mv=0
kill() {
    if [ "$injected" -eq 0 ] && [ "${2:-}" = "$dead_pid" ]; then
        injected=1
        : > "$gates/a-read-pid"
        waited=0
        while [ ! -f "$gates/b-holds" ] && [ "$waited" -lt 20 ]; do sleep 0.5; waited=$((waited + 1)); done
    fi
    command kill "$@"
}
mv() {
    if [ "$injected_mv" -eq 0 ] && [ "${1:-}" = "$mutex/pid" ]; then
        injected_mv=1
        command mv "$@"
        : > "$gates/a-displaced"
        waited=0
        while [ ! -f "$gates/b-released" ] && [ "$waited" -lt 12 ]; do sleep 0.5; waited=$((waited + 1)); done
        return 0
    fi
    command mv "$@"
}
deadline=$((SECONDS + 8))
_acquire_reclaim_mutex "$lock_file" "$deadline" || true
[ -f "$gates/b-result" ] || exit 1
[ "$(cat "$gates/b-result")" = "released-ok" ] || exit 1' \
        "$SCRIPT_DIR/provision-lock.sh" "$WORK/mutex-test.lock" "$WORK/gates"; then
        fail "$SCENARIO_NAME: takeover displaced the live holder's pid file (B's release: $(cat "$WORK/gates/b-result" 2>/dev/null || echo "no result"))"
        return
    fi
    pass
}

scenario_takeover_lock_pid_write_failure() {
    # A pid write that fails after the file was opened must not
    # wedge the takeover lock: the redirect creates the pid file
    # on open even when the write itself fails (a full /tmp), so
    # the empty file left behind blocks the rmdir that releases
    # the failed attempt, and every later caller reads an empty
    # pid as uncertain ownership and waits forever. The failed
    # writer removes its own pid file before the rmdir, so the
    # next caller can acquire. The failure is a real write(2)
    # failure, not a stub: SIGXFSZ is ignored so the write fails
    # with EFBIG instead of killing the shell, and ulimit -f 0
    # makes every write fail. The lock functions are exercised
    # directly (the lock functions are sourced, not run through
    # provision.sh).
    setup_scenario takeover-lock-pid-write-failure
    if ! env -i PATH="/usr/bin:/bin" HOME="$WORK/fixture-home" \
        OBS_SOURCE_DIR="$CHECKOUT" \
        bash -c 'set -uo pipefail
source "$0"
mutex="$1"
takeover="$mutex.takeover"
deadline=$((SECONDS + 5))
trap "" XFSZ
ulimit -f 0
if _acquire_takeover_lock "$mutex" "$deadline"; then
    echo "takeover lock acquired despite the pid write failing" >&2
    exit 1
fi
[ ! -e "$takeover" ] || exit 1' \
        "$SCRIPT_DIR/provision-lock.sh" "$WORK/mutex-test.lock.reclaim"; then
        fail "$SCENARIO_NAME: failed pid write left the takeover lock behind"
        return
    fi
    if ! env -i PATH="/usr/bin:/bin" HOME="$WORK/fixture-home" \
        OBS_SOURCE_DIR="$CHECKOUT" \
        bash -c 'set -uo pipefail
source "$0"
mutex="$1"
takeover="$mutex.takeover"
deadline=$((SECONDS + 10))
_acquire_takeover_lock "$mutex" "$deadline" || exit 1
[ "$(cat "$takeover/pid" 2>/dev/null || true)" = "$$" ] || exit 1
_release_takeover_lock
[ ! -e "$takeover" ] || exit 1' \
        "$SCRIPT_DIR/provision-lock.sh" "$WORK/mutex-test.lock.reclaim"; then
        fail "$SCENARIO_NAME: the next caller could not acquire after a failed pid write"
        return
    fi
    pass
}

scenario_reclaim_mutex_pid_write_failure() {
    # Same shape as the takeover lock, on the reclamation mutex
    # itself: the mutex pid write uses the same mkdir-then-write
    # with an rmdir release, so a write failure after open leaves
    # an empty pid file that blocks the rmdir, and the pid-less
    # mutex is never removed by waiters (uncertain ownership by
    # design). The failed writer removes its own pid file before
    # the rmdir, so the next caller can acquire.
    setup_scenario reclaim-mutex-pid-write-failure
    if ! env -i PATH="/usr/bin:/bin" HOME="$WORK/fixture-home" \
        OBS_SOURCE_DIR="$CHECKOUT" \
        bash -c 'set -uo pipefail
source "$0"
lock_file="$1"
mutex="$lock_file.reclaim"
deadline=$((SECONDS + 5))
trap "" XFSZ
ulimit -f 0
if _acquire_reclaim_mutex "$lock_file" "$deadline"; then
    echo "reclamation mutex acquired despite the pid write failing" >&2
    exit 1
fi
[ ! -e "$mutex" ] || exit 1' \
        "$SCRIPT_DIR/provision-lock.sh" "$WORK/mutex-test.lock"; then
        fail "$SCENARIO_NAME: failed pid write left the reclamation mutex behind"
        return
    fi
    if ! env -i PATH="/usr/bin:/bin" HOME="$WORK/fixture-home" \
        OBS_SOURCE_DIR="$CHECKOUT" \
        bash -c 'set -uo pipefail
source "$0"
lock_file="$1"
mutex="$lock_file.reclaim"
deadline=$((SECONDS + 10))
_acquire_reclaim_mutex "$lock_file" "$deadline" || exit 1
[ "$(cat "$mutex/pid" 2>/dev/null || true)" = "$$" ] || exit 1
_release_reclaim_mutex
[ ! -e "$mutex" ] || exit 1' \
        "$SCRIPT_DIR/provision-lock.sh" "$WORK/mutex-test.lock"; then
        fail "$SCENARIO_NAME: the next caller could not acquire after a failed pid write"
        return
    fi
    pass
}

scenario_takeover_lock_displaced_pidless_removed() {
    # A stale-lock remover that displaces a fresh holder's takeover
    # lock must not put a pid-less directory back: the fresh
    # holder's pid write targets the canonical path, which the
    # rename moved away, so the write fails and the holder retries
    # its mkdir — but a restored pid-less directory reads as
    # uncertain ownership to every later caller and is never
    # removed, wedging the takeover lock until /tmp is cleaned by
    # hand. The remover drops a moved directory with no pid at all
    # instead of putting it back; a moved directory WITH a pid is
    # still put back (a live holder took over in the window). The
    # displacement is injected deterministically, not left to
    # timing: an mv shim drops the pid file just before the stale
    # rename, so the re-check sees the pid-less moved directory
    # the four-way interleave produces. The lock functions are
    # exercised directly.
    setup_scenario takeover-lock-displaced-pidless-removed
    if ! env -i PATH="/usr/bin:/bin" HOME="$WORK/fixture-home" \
        OBS_SOURCE_DIR="$CHECKOUT" \
        bash -c 'set -uo pipefail
source "$0"
mutex="$1"
takeover="$mutex.takeover"
sleep 0.05 & dead_pid=$!
wait "$dead_pid" 2>/dev/null || true
mkdir -- "$takeover" || exit 1
printf "%s\n" "$dead_pid" > "$takeover/pid" || exit 1
injected=0
mv() {
    if [ "$injected" -eq 0 ] && [ "${1:-}" = "$takeover" ]; then
        injected=1
        command rm -f -- "$takeover/pid"
    fi
    command mv "$@"
}
deadline=$((SECONDS + 8))
_acquire_takeover_lock "$mutex" "$deadline" || exit 1
[ "$(cat "$takeover/pid" 2>/dev/null || true)" = "$$" ] || exit 1
_release_takeover_lock
[ ! -e "$takeover" ] || exit 1' \
        "$SCRIPT_DIR/provision-lock.sh" "$WORK/mutex-test.lock.reclaim"; then
        fail "$SCENARIO_NAME: displaced pid-less takeover lock was put back instead of removed"
        return
    fi
    pass
}

scenario_try_link_acquire_pid_write_failure() {
    # A failed pid write in the link-acquire path must not link an
    # empty pid file as the canonical lock: the write is unchecked
    # today, so the link succeeds, the pid verification fails, and
    # the empty canonical lock is left behind for the bounded 60s
    # pid-less wait before it can be stolen. The write is checked
    # and the attempt fails fast instead, leaving no lock behind.
    # The failure is a real write(2) failure (see
    # scenario_takeover_lock_pid_write_failure).
    setup_scenario try-link-acquire-pid-write-failure
    if ! env -i PATH="/usr/bin:/bin" HOME="$WORK/fixture-home" \
        OBS_SOURCE_DIR="$CHECKOUT" \
        bash -c 'set -uo pipefail
source "$0"
lock_file="$1"
trap "" XFSZ
ulimit -f 0
if _try_link_acquire "$lock_file"; then
    echo "link acquire succeeded despite the pid write failing" >&2
    exit 1
fi
[ ! -e "$lock_file" ] || exit 1' \
        "$SCRIPT_DIR/provision-lock.sh" "$WORK/link-test.lock"; then
        fail "$SCENARIO_NAME: failed pid write left an empty canonical lock behind"
        return
    fi
    if ! env -i PATH="/usr/bin:/bin" HOME="$WORK/fixture-home" \
        OBS_SOURCE_DIR="$CHECKOUT" \
        bash -c 'set -uo pipefail
source "$0"
lock_file="$1"
_try_link_acquire "$lock_file" || exit 1
[ "$(cat "$lock_file" 2>/dev/null || true)" = "$$" ] || exit 1
rm -f -- "$lock_file"' \
        "$SCRIPT_DIR/provision-lock.sh" "$WORK/link-test.lock"; then
        fail "$SCENARIO_NAME: the next caller could not acquire after a failed pid write"
        return
    fi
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
    # name: COMPOSE_PROJECT_NAME=Foo-<pid> and =foo-<pid> must mint
    # the same lock file, or two spellings of one project run
    # unsynchronised. The name is unique per run: clearing the
    # lock for a fixed name (foo) would delete another process's
    # live lock if it runs a provision for that project at the
    # same time, so the fixture mints — and clears — only its own.
    setup_scenario project-lock-normalized
    make_stale_state
    LOCK_TIMEOUT=30
    STUB_CURL_DELAY=5
    local expected_lock unique_name
    unique_name="foo-$$"
    expected_lock="/tmp/geectl-live-project-$(printf '%s' "$unique_name" | cksum | awk '{print $1}').lock"
    rm -f "$expected_lock"
    (PROVISION_OUT="$WORK/provision.out"; run_provision COMPOSE_PROJECT_NAME="Foo-$$"; printf '%s' "$PROVISION_RC" > "$WORK/rc") &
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
        fail "$SCENARIO_NAME: project lock for normalized name '$unique_name' never appeared"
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
    # sharing a suffix survives. Ownership is exact: a file whose
    # name starts with an index name followed by punctuation
    # (package-backup.meta, package-backup.1.spa for index
    # package; package_core-backup.2.spa for index package_core)
    # is not an index file and survives — the old punctuation
    # wildcard deleted those backups as if they were index state.
    setup_scenario config-index-names
    mkdir -p "$CHECKOUT/src/api/config"
    printf 'index custom_core\nindex package_core\nindex package\n' > "$CHECKOUT/src/api/config/development.sphinx.conf"
    printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/custom_core.meta"
    printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/custom_core.ram"
    printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/package_core.meta"
    printf 'x' > "$CHECKOUT/src/api/db/sphinx/development/package.meta"
    printf 'notes\n' > "$CHECKOUT/src/api/db/sphinx/development/notes.meta"
    printf 'backup\n' > "$CHECKOUT/src/api/db/sphinx/development/package-backup.meta"
    printf 'backup\n' > "$CHECKOUT/src/api/db/sphinx/development/package"$'\t'"backup.meta"
    printf 'backup\n' > "$CHECKOUT/src/api/db/sphinx/development/package-backup.1.spa"
    printf 'backup\n' > "$CHECKOUT/src/api/db/sphinx/development/package_core-backup.2.spa"
    run_provision
    expect_rc 0 || return
    expect_gone "$CHECKOUT/src/api/db/sphinx/development/custom_core.meta" || return
    expect_gone "$CHECKOUT/src/api/db/sphinx/development/custom_core.ram" || return
    expect_gone "$CHECKOUT/src/api/db/sphinx/development/package_core.meta" || return
    expect_gone "$CHECKOUT/src/api/db/sphinx/development/package.meta" || return
    expect_present "$CHECKOUT/src/api/db/sphinx/development/notes.meta" || return
    expect_present "$CHECKOUT/src/api/db/sphinx/development/package-backup.meta" || return
    expect_present "$CHECKOUT/src/api/db/sphinx/development/package"$'\t'"backup.meta" || return
    expect_present "$CHECKOUT/src/api/db/sphinx/development/package-backup.1.spa" || return
    expect_present "$CHECKOUT/src/api/db/sphinx/development/package_core-backup.2.spa" || return
    pass
}

# A scenario must end in pass(); a scenario that exits non-zero
# without recording a failure (a broken helper, a bad setup step)
# would otherwise pass uncounted, so the runner counts it here.
# A scenario that already recorded failures (expect_* calls fail())
# is not counted twice.
for scenario in \
    scenario_reused_clean \
    scenario_obs_build_tarball \
    scenario_obs_build_symlink_refused \
    scenario_obs_build_tarball_download_fails \
    scenario_obs_build_tarball_checksum_mismatch \
    scenario_obs_build_tarball_missing_apk \
    scenario_obs_build_backend_symlink_refused \
    scenario_obs_build_install_rename_fails \
    scenario_obs_build_install_rename_conflict \
    scenario_obs_build_install_dir_recreated_after_move_aside \
    scenario_obs_build_install_dir_recreated_on_install \
    scenario_obs_build_install_populated_dir_recreated_on_install \
    scenario_obs_build_restore_dir_conflict \
    scenario_obs_build_restore_dir_recreated_on_restore \
    scenario_obs_build_exit_dir_recreated_after_move_aside \
    scenario_obs_build_move_aside_no_reservation \
    scenario_obs_build_exit_between_renames_restore_fails \
    scenario_obs_build_kill_after_install_rename \
    scenario_obs_build_hash_command_fails \
    scenario_obs_build_missing_backend \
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
    scenario_staging_leftover_marked \
    scenario_staging_orphan_marker_unrelated \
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
    scenario_volume_bind_type_none_rbind \
    scenario_volume_bind_type_none_rbind_ro \
    scenario_volume_bind_type_nfs_rbind \
    scenario_volume_type_none_no_bind \
    scenario_engine_context_flags \
    scenario_concurrent_three_waiters \
    scenario_reclaim_mutex_release_keeps_replacement \
    scenario_reclaim_mutex_takeover_keeps_replacement \
    scenario_reclaim_mutex_takeover_never_displaces_live_holder \
    scenario_takeover_lock_pid_write_failure \
    scenario_reclaim_mutex_pid_write_failure \
    scenario_takeover_lock_displaced_pidless_removed \
    scenario_try_link_acquire_pid_write_failure \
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
