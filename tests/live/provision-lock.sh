#!/usr/bin/env bash
# Provision lock shared by provision.sh and teardown.sh.
#
# Two locks, both held through the whole lifecycle:
#  - one per checkout (a file in /tmp, named by a checksum of
#    the checkout's physical path, holding the holder pid), so a
#    provision and a teardown on the same checkout are serialized;
#  - one per Compose project (named by a checksum of the effective
#    project name), so two different checkout paths that target
#    the same project are serialized too — they would otherwise
#    both `compose up` the same project and tear down or replace
#    each other's containers.
# Both are acquired in one fixed order (project first, then
# checkout) so no two processes can deadlock waiting on each
# other, and both are held until the run completes: provision
# holds them from the clone/cleanup until the services are up and
# readiness has passed, and teardown holds them from the ownership
# check until down -v completes. A lock whose holder pid is dead
# is stale and is stolen by atomic rename (see _steal_one_lock);
# a live holder is waited on up to PROVISION_LOCK_TIMEOUT_SECONDS.
# The locks are released by an EXIT trap, so a failing run never
# leaves them held.
# /tmp, not $TMPDIR: TMPDIR varies between environments (macOS
# sets a per-user path, CI leaves it unset), and a TMPDIR-derived
# lock would let two runs on the same checkout proceed
# independently. The physical path matters for the same reason:
# a final-component symlink alias (two spellings of the same
# checkout) must mint the same lock.
#
# Ownership-safe acquisition: the pid is written to a private
# temporary file, which is then hard-linked to the canonical lock
# name. The link is atomic and fails when the name already exists,
# so the canonical lock never exists without its pid: a waiter
# that sees a lock with no pid knows it is stale, not a holder
# that has not finished writing. The old mkdir-then-write left a
# window where a freshly acquired lock had no pid, and a second
# stale-lock waiter could move that live lock (its empty pid
# matched the expected empty pid) while a third entered.
#
# A private scratch directory (provision_scratch_dir) holds the
# inspect output files; it is created with the first lock and
# removed with the last, so no temp file is left behind.
#
# Sourced after OBS_SOURCE_DIR is set; it computes the checkout
# lock file from the checkout's physical path at source time. The
# project lock file is computed at acquire time, when
# COMPOSE_PROJECT_NAME / COMPOSE_FILE are known.
# PROVISION_LOCK_TIMEOUT_SECONDS defaults to 1800s when the
# caller does not set it (teardown does not).
PROVISION_LOCK_TIMEOUT_SECONDS="${PROVISION_LOCK_TIMEOUT_SECONDS:-1800}"

# The physical checkout path for the lock identity: the real
# directory when it exists (or when the final component does), else
# the parent-resolved spelling. Before the first clone the checkout
# does not exist yet, so two spellings of a not-yet-created checkout
# could still mint different locks; the backstop for that window is
# the clone itself — a second clone into the path the first just
# created fails loudly — and every later run resolves the same
# physical path.
physical_checkout_path() {
    local dir="$OBS_SOURCE_DIR" parent final
    if [ -d "$dir" ]; then
        (cd -P "$dir" && pwd -P)
        return 0
    fi
    parent="$(cd -P "$(dirname "$dir")" 2>/dev/null && pwd -P || true)"
    final="$(basename "$dir")"
    if [ -n "$parent" ] && [ -d "$parent/$final" ]; then
        (cd -P "$parent/$final" && pwd -P)
        return 0
    fi
    if [ -n "$parent" ]; then
        printf '%s\n' "$parent/$final"
    else
        printf '%s\n' "$dir"
    fi
}
provision_lock_dir="/tmp/geectl-live-provision-$(printf '%s' "$(physical_checkout_path)" | cksum | awk '{print $1}').lock"
# Lock files held by this process, in acquisition order.
provision_locks_held=()
provision_scratch_dir=""

# The effective Compose project name: COMPOSE_PROJECT_NAME when
# set, else the basename of the directory holding the first
# compose file (compose's own default). The project lock is
# keyed by this name, normalized exactly as compose normalizes
# it (compose-go NormalizeProjectName): lowercase, invalid
# characters dropped, leading _/- stripped. Two spellings
# compose treats as one project (Foo and foo, My.App and myapp,
# _obs and obs) must mint one lock.
compose_project_name() {
    local name
    if [ -n "${COMPOSE_PROJECT_NAME:-}" ]; then
        name="$COMPOSE_PROJECT_NAME"
    elif [ -n "${COMPOSE_FILE:-}" ]; then
        local dir
        dir="$(cd -P "$(dirname "$COMPOSE_FILE")" 2>/dev/null && pwd -P || printf '%s' "$(dirname "$COMPOSE_FILE")")"
        name="$(basename "$dir")"
    else
        return 1
    fi
    printf '%s\n' "$name" | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9_-]//g; s/^[_-]*//'
    return 0
}

project_lock_dir() {
    local name
    if ! name="$(compose_project_name)"; then
        return 1
    fi
    printf '/tmp/geectl-live-project-%s.lock\n' "$(printf '%s' "$name" | cksum | awk '{print $1}')"
}

release_provision_lock() {
    # Release every lock held by this process, in reverse
    # acquisition order, and remove the scratch directory. Only
    # remove a lock we own: if the lock was stolen from us (or we
    # never held it), removing it would unblock a run that must
    # still wait.
    local i lock_file
    trap - EXIT
    for (( i=${#provision_locks_held[@]}-1; i>=0; i-- )); do
        lock_file="${provision_locks_held[$i]}"
        if [ "$(cat "$lock_file" 2>/dev/null)" = "$$" ]; then
            rm -f -- "$lock_file"
        fi
    done
    provision_locks_held=()
    if [ -n "$provision_scratch_dir" ] && [ -d "$provision_scratch_dir" ]; then
        rm -rf -- "$provision_scratch_dir"
        provision_scratch_dir=""
    fi
}

# Refuse when a NUL-delimited inspect output has an unterminated
# record: every record must end with a NUL byte. A template that
# prints literal escape text (or a truncated inspect) leaves a
# trailing record without its terminator, which the NUL reader
# would silently drop — and with it the mount it names. An empty
# output (no mounts) is fine, and so is the single trailing
# newline the engines append after the formatted result: a lone
# newline is an inspect with no records at all. Returns 0 when
# the output is empty, ends with a NUL byte, or ends with a NUL
# byte followed by one newline, 1 otherwise.
assert_nul_terminated() {
    local file="$1"
    local last_byte last_two
    if [ ! -s "$file" ]; then
        return 0
    fi
    last_byte="$(tail -c 1 "$file" | od -An -tx1 | tr -d ' \n')"
    if [ "$last_byte" = "00" ]; then
        return 0
    fi
    if [ "$last_byte" = "0a" ]; then
        # The engines append one newline after the formatted
        # result: the byte before it must be a NUL (a record
        # terminator), or there must be no record at all (a lone
        # newline from a mount-less container).
        last_two="$(tail -c 2 "$file" | od -An -tx1 | tr -d ' \n')"
        case "$last_two" in
            000a|0a) return 0 ;;
        esac
    fi
    return 1
}

# Read the holder pid of a lock path. A current lock is a file
# holding the pid itself; an old-format lock is a directory holding
# a pid file (the mkdir protocol this replaced, still present in
# /tmp from earlier runs). Both must be readable for a waiter to
# tell a live holder from a stale one: cat on a directory fails,
# and treating that as "no pid" would steal a live holder's lock
# after the bounded wait.
read_lock_pid() {
    if [ -d "$1" ]; then
        cat "$1/pid" 2>/dev/null || true
    else
        cat "$1" 2>/dev/null || true
    fi
}

# Atomically rename the lock aside, then remove it only if it is
# still the stale lock the caller inspected (same pid, or still no
# pid). $1 is the lock file, $2 the expected pid (empty for the
# missing-pid case). Returns 0 when the lock was stolen and
# removed, 1 when another waiter won the rename or the lock
# changed hands (the caller retries). The rename is the atomic
# step: exactly one waiter wins it, so a plain rm -f can never
# delete a lock a second waiter acquired after reading the same
# dead pid. A live lock always carries its pid (see
# _acquire_one_lock), so a pid-less lock is genuinely stale — a
# waiter can never rename a live lock by matching an empty pid.
_steal_one_lock() {
    local lock_file="$1"
    local expected_pid="$2"
    local stale_file="$lock_file.stale.$$"
    local actual_pid="" attempt=0
    # Re-read the pid immediately before the rename: the caller's
    # inspection is stale, and a new owner may have acquired the
    # lock since. Only rename when the lock still names the expected
    # pid and that pid is dead (or still absent, for the missing-pid
    # case). Renaming a new owner's lock would leave the canonical
    # name free for a third entrant while the displaced lock is
    # moved back.
    if [ ! -e "$lock_file" ]; then
        return 1
    fi
    actual_pid="$(read_lock_pid "$lock_file")"
    if [ "$actual_pid" != "$expected_pid" ]; then
        return 1
    fi
    if [ -n "$actual_pid" ] && kill -0 "$actual_pid" 2>/dev/null; then
        return 1
    fi
    if ! mv "$lock_file" "$stale_file" 2>/dev/null; then
        return 1
    fi
    actual_pid="$(read_lock_pid "$stale_file")"
    if [ "$actual_pid" = "$expected_pid" ]; then
        if [ -d "$stale_file" ]; then
            rm -rf -- "$stale_file"
        else
            rm -f -- "$stale_file"
        fi
        return 0
    fi
    # The lock changed hands between inspection and rename (a new
    # holder wrote its pid in the window): put it back. The renamed
    # lock is that holder's live lock now, never the stale lock
    # inspected above, so it is never removed — deleting it would
    # unblock waiters while the holder still runs. Retry the move
    # back a few times (a transient failure leaves the holder's lock
    # displaced); only a persistent failure leaves the renamed
    # lock behind as inert garbage under /tmp.
    while [ "$attempt" -lt 3 ]; do
        # Move back only when the canonical name is still free,
        # and never overwrite a lock acquired in the window: a
        # plain mv would replace a live lock. mv -n returns 0
        # even when it skips, so the move is confirmed by the
        # renamed file being gone, not by the exit code.
        if [ ! -e "$lock_file" ] && mv -n "$stale_file" "$lock_file" 2>/dev/null && [ ! -e "$stale_file" ]; then
            return 1
        fi
        attempt=$((attempt + 1))
        sleep 1
    done
    return 1
}

# Acquire one lock file ($1), waiting up to
# PROVISION_LOCK_TIMEOUT_SECONDS. The pid is written to a private
# temporary file, which is hard-linked to the canonical name: the
# link is atomic and fails when the name already exists, so the
# canonical lock never exists without its pid. A failed steal
# backs off (sleep grows to 5s) instead of spinning hot, and the
# overall deadline bounds every retry.
_acquire_one_lock() {
    local lock_file="$1"
    local label="$2"
    local deadline=$((SECONDS + PROVISION_LOCK_TIMEOUT_SECONDS))
    local lock_pid
    local missing_pid_deadline=0
    local backoff=1
    local tmp_pid
    while true; do
        # Atomic acquisition: the pid is already in the temporary
        # file, so the hard link makes the canonical lock appear
        # with its pid — no waiter can ever see a live lock
        # without a pid. The temporary file is in /tmp: the link
        # to the /tmp lock file requires the same filesystem, and
        # $TMPDIR may be elsewhere.
        tmp_pid="$(mktemp /tmp/geectl-live-pid.XXXXXX)"
        printf '%s\n' "$$" > "$tmp_pid"
        # ln links INTO an existing directory instead of failing, so
        # a stale old-format lock directory would be "acquired"
        # without owning it. Never link when the target is a
        # directory, and verify afterwards that the canonical name
        # is the file just linked: a directory appearing in the
        # window makes ln link inside it instead.
        if [ ! -d "$lock_file" ] && ln "$tmp_pid" "$lock_file" 2>/dev/null; then
            if [ -f "$lock_file" ] && [ "$(cat "$lock_file" 2>/dev/null)" = "$$" ]; then
                rm -f -- "$tmp_pid"
                provision_locks_held+=("$lock_file")
                if [ -z "$provision_scratch_dir" ]; then
                    provision_scratch_dir="$(mktemp -d /tmp/geectl-live-scratch.XXXXXX)"
                fi
                trap release_provision_lock EXIT
                return 0
            fi
            # The link landed inside a directory that appeared in
            # the window: drop the stray link and fall through to
            # the inspection below.
            rm -f -- "$lock_file/${tmp_pid##*/}" "$tmp_pid"
        fi
        rm -f -- "$tmp_pid"
        if [ ! -e "$lock_file" ]; then
            # The lock vanished between the failed link and this
            # check: another waiter just stole it. Retry instead of
            # failing — the next link either wins or sees the new
            # holder. Sleep and bound the retries by the overall
            # deadline: a persistent failure (a full /tmp, a
            # permissions error) would otherwise spin this loop
            # forever without ever sleeping.
            if [ "$SECONDS" -ge "$deadline" ]; then
                echo "cannot acquire the $label lock for $OBS_SOURCE_DIR after ${PROVISION_LOCK_TIMEOUT_SECONDS}s; giving up" >&2
                exit 1
            fi
            sleep 1
            continue
        fi
        if lock_pid="$(read_lock_pid "$lock_file")" && [ -n "$lock_pid" ]; then
            missing_pid_deadline=0
            if kill -0 "$lock_pid" 2>/dev/null; then
                if [ "$SECONDS" -ge "$deadline" ]; then
                    echo "another process is already running for $OBS_SOURCE_DIR (pid $lock_pid, $label lock $lock_file); giving up after ${PROVISION_LOCK_TIMEOUT_SECONDS}s" >&2
                    exit 1
                fi
                sleep 5
                continue
            fi
            echo "Removing stale $label lock for dead pid $lock_pid ..."
            # A steal that keeps failing (another waiter keeps
            # winning the rename) must not spin past the deadline,
            # and must back off instead of spinning hot. A
            # successful steal is not checked: the lock is gone
            # and the next link wins.
            if ! _steal_one_lock "$lock_file" "$lock_pid"; then
                if [ "$SECONDS" -ge "$deadline" ]; then
                    echo "cannot acquire the $label lock for $OBS_SOURCE_DIR after ${PROVISION_LOCK_TIMEOUT_SECONDS}s; giving up" >&2
                    exit 1
                fi
                sleep "$backoff"
                if [ "$backoff" -lt 5 ]; then
                    backoff=$((backoff * 2))
                fi
            else
                backoff=1
            fi
            continue
        fi
        # No readable pid: the holder died before its pid was
        # written, or the pid file was removed. A live lock always
        # carries its pid (see _acquire_one_lock), so a pid-less
        # lock is stale — but wait a bounded time for the pid to
        # appear first, in case a holder is mid-link. The deadline
        # is absolute (SECONDS-based), not a counter a flapping pid
        # file could reset forever. It is capped at the overall
        # acquire deadline, so a short configured timeout is
        # honoured.
        if [ "$missing_pid_deadline" -eq 0 ]; then
            missing_pid_deadline=$((SECONDS + 60))
            if [ "$missing_pid_deadline" -gt "$deadline" ]; then
                missing_pid_deadline=$deadline
            fi
        fi
        if [ "$SECONDS" -ge "$missing_pid_deadline" ]; then
            echo "Removing $label lock with no holder pid ..."
            # A steal that keeps failing must not spin past the
            # overall deadline (missing_pid_deadline is capped at
            # the deadline, so without this check the loop would
            # steal forever once the deadline is reached). Back
            # off between retries.
            if ! _steal_one_lock "$lock_file" ""; then
                if [ "$SECONDS" -ge "$deadline" ]; then
                    echo "cannot acquire the $label lock for $OBS_SOURCE_DIR after ${PROVISION_LOCK_TIMEOUT_SECONDS}s; giving up" >&2
                    exit 1
                fi
                sleep "$backoff"
                if [ "$backoff" -lt 5 ]; then
                    backoff=$((backoff * 2))
                fi
            else
                backoff=1
            fi
            missing_pid_deadline=0
            continue
        fi
        sleep 5
    done
}

# Acquire both locks, project first then checkout (one fixed
# order, so no two processes can deadlock). Both are held until
# the run completes (released by the EXIT trap).
acquire_provision_lock() {
    local proj_file
    if proj_file="$(project_lock_dir)"; then
        _acquire_one_lock "$proj_file" "project"
    fi
    _acquire_one_lock "$provision_lock_dir" "checkout"
}
