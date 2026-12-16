#!/usr/bin/env bash
# Provision lock shared by provision.sh and teardown.sh.
#
# One lock per checkout (a directory in /tmp, named by a
# checksum of the checkout's physical path), held by the
# process that is starting or tearing down the stack, so a
# provision and a teardown on the same checkout are
# serialized through the whole lifecycle: provision holds
# it from the clone/cleanup until the services are up, and
# teardown holds it from the ownership check until down -v
# completes. A lock whose holder pid is dead is stale and
# is stolen by atomic rename (see steal_provision_lock); a
# live holder is waited on up to
# PROVISION_LOCK_TIMEOUT_SECONDS. The lock is released by
# an EXIT trap, so a failing run never leaves it held.
# /tmp, not $TMPDIR: TMPDIR varies between environments
# (macOS sets a per-user path, CI leaves it unset), and a
# TMPDIR-derived lock would let two runs on the same
# checkout proceed independently. The physical path matters
# for the same reason: a final-component symlink alias (two
# spellings of the same checkout) must mint the same lock.
#
# Sourced after OBS_SOURCE_DIR is set; it computes the lock
# directory from the checkout's physical path at source
# time. PROVISION_LOCK_TIMEOUT_SECONDS defaults to 1800s
# when the caller does not set it (teardown does not).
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
provision_lock_held=""

release_provision_lock() {
    if [ -n "$provision_lock_held" ]; then
        trap - EXIT
        # Only remove the lock we own: if the lock was stolen from
        # us (or we never held it), removing it would unblock a run
        # that must still wait.
        if [ "$(cat "$provision_lock_dir/pid" 2>/dev/null)" = "$$" ]; then
            rm -rf -- "$provision_lock_dir"
        fi
        provision_lock_held=""
    fi
}

# Atomically rename the lock aside, then remove it only if it is
# still the stale lock the caller inspected (same pid, or still no
# pid). Returns 0 when the lock was stolen and removed, 1 when
# another waiter won the rename or the lock changed hands (the
# caller retries). The rename is the atomic step: exactly one
# waiter wins it, so a plain rm -rf can never delete a lock a
# second waiter acquired after reading the same dead pid.
steal_provision_lock() {
    local expected_pid="$1"
    local stale_dir="$provision_lock_dir.stale.$$"
    local actual_pid="" attempt=0
    # Re-read the pid immediately before the rename: the caller's
    # inspection is stale, and a new owner may have acquired the
    # lock since. Only rename when the lock still names the expected
    # pid and that pid is dead (or still absent, for the missing-pid
    # case). Renaming a new owner's directory would leave the
    # canonical name free for a third entrant while the displaced
    # lock is moved back.
    if [ ! -d "$provision_lock_dir" ]; then
        return 1
    fi
    actual_pid="$(cat "$provision_lock_dir/pid" 2>/dev/null || true)"
    if [ "$actual_pid" != "$expected_pid" ]; then
        return 1
    fi
    if [ -n "$actual_pid" ] && kill -0 "$actual_pid" 2>/dev/null; then
        return 1
    fi
    if ! mv "$provision_lock_dir" "$stale_dir" 2>/dev/null; then
        return 1
    fi
    actual_pid="$(cat "$stale_dir/pid" 2>/dev/null || true)"
    if [ "$actual_pid" = "$expected_pid" ]; then
        rm -rf -- "$stale_dir"
        return 0
    fi
    # The lock changed hands between inspection and rename (a new
    # holder wrote its pid in the window): put it back. The renamed
    # directory is that holder's live lock now, never the stale lock
    # inspected above, so it is never removed — deleting it would
    # unblock waiters while the holder still runs. Retry the move
    # back a few times (a transient failure leaves the holder's lock
    # displaced); only a persistent failure leaves the renamed
    # directory behind as inert garbage under /tmp.
    while [ "$attempt" -lt 3 ]; do
        if mv "$stale_dir" "$provision_lock_dir" 2>/dev/null; then
            return 1
        fi
        attempt=$((attempt + 1))
        sleep 1
    done
    return 1
}

acquire_provision_lock() {
    local deadline=$((SECONDS + PROVISION_LOCK_TIMEOUT_SECONDS))
    local lock_pid
    local missing_pid_deadline=0
    while true; do
        if mkdir "$provision_lock_dir" 2>/dev/null; then
            printf '%s\n' "$$" > "$provision_lock_dir/pid"
            provision_lock_held=1
            trap release_provision_lock EXIT
            return 0
        fi
        if [ ! -d "$provision_lock_dir" ]; then
            # The lock vanished between the failed mkdir and this
            # check: another waiter just stole it. Retry instead of
            # failing — the next mkdir either wins or sees the new
            # holder. Sleep and bound the retries by the overall
            # deadline: a persistent mkdir failure (a full /tmp, a
            # permissions error) would otherwise spin this loop
            # forever without ever sleeping.
            if [ "$SECONDS" -ge "$deadline" ]; then
                echo "cannot acquire the provision lock for $OBS_SOURCE_DIR after ${PROVISION_LOCK_TIMEOUT_SECONDS}s; giving up" >&2
                exit 1
            fi
            sleep 1
            continue
        fi
        if lock_pid="$(cat "$provision_lock_dir/pid" 2>/dev/null)" && [ -n "$lock_pid" ]; then
            missing_pid_deadline=0
            if kill -0 "$lock_pid" 2>/dev/null; then
                if [ "$SECONDS" -ge "$deadline" ]; then
                    echo "another provision.sh is already running for $OBS_SOURCE_DIR (pid $lock_pid, lock $provision_lock_dir); giving up after ${PROVISION_LOCK_TIMEOUT_SECONDS}s" >&2
                    exit 1
                fi
                sleep 5
                continue
            fi
            echo "Removing stale provision lock for dead pid $lock_pid ..."
            # A steal that keeps failing (another waiter keeps
            # winning the rename) must not spin past the deadline.
            # A successful steal is not checked: the lock is gone
            # and the next mkdir wins.
            if ! steal_provision_lock "$lock_pid"; then
                if [ "$SECONDS" -ge "$deadline" ]; then
                    echo "cannot acquire the provision lock for $OBS_SOURCE_DIR after ${PROVISION_LOCK_TIMEOUT_SECONDS}s; giving up" >&2
                    exit 1
                fi
            fi
            continue
        fi
        # No readable pid: the holder is between mkdir and writing
        # its pid, or it died in that window. Wait a bounded time
        # for the pid to appear, then treat the lock as stale. The
        # deadline is absolute (SECONDS-based), not a counter a
        # flapping pid file could reset forever. It is capped at
        # the overall acquire deadline, so a short configured
        # timeout is honoured.
        if [ "$missing_pid_deadline" -eq 0 ]; then
            missing_pid_deadline=$((SECONDS + 60))
            if [ "$missing_pid_deadline" -gt "$deadline" ]; then
                missing_pid_deadline=$deadline
            fi
        fi
        if [ "$SECONDS" -ge "$missing_pid_deadline" ]; then
            echo "Removing provision lock with no holder pid ..."
            # A steal that keeps failing must not spin past the
            # overall deadline (missing_pid_deadline is capped at
            # the deadline, so without this check the loop would
            # steal forever once the deadline is reached). A
            # successful steal is not checked: the lock is gone
            # and the next mkdir wins.
            if ! steal_provision_lock ""; then
                if [ "$SECONDS" -ge "$deadline" ]; then
                    echo "cannot acquire the provision lock for $OBS_SOURCE_DIR after ${PROVISION_LOCK_TIMEOUT_SECONDS}s; giving up" >&2
                    exit 1
                fi
            fi
            missing_pid_deadline=0
            continue
        fi
        sleep 5
    done
}
