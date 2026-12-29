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
# Reclamation is serialized with acquisition through a reclamation
# mutex (see _acquire_reclaim_mutex): a waiter holds it across the
# steal and the link that follows, so no second waiter can rename
# a newly acquired live lock away while a third enters. The locks
# are released by an EXIT trap, so a failing run never leaves them
# held.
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
# The timeout reaches bash arithmetic in the acquire loop, where
# a non-numeric value is evaluated, not compared: digits only,
# bounded, normalised at source time (provision.sh validates its
# own copy too; teardown relies on this one).
case "$PROVISION_LOCK_TIMEOUT_SECONDS" in
    ''|*[!0-9]*)
        echo "PROVISION_LOCK_TIMEOUT_SECONDS must be a number of seconds (1-86400); got '$PROVISION_LOCK_TIMEOUT_SECONDS'" >&2
        exit 1
        ;;
esac
if [ "${#PROVISION_LOCK_TIMEOUT_SECONDS}" -gt 5 ] \
    || [ "$((10#$PROVISION_LOCK_TIMEOUT_SECONDS))" -lt 1 ] \
    || [ "$((10#$PROVISION_LOCK_TIMEOUT_SECONDS))" -gt 86400 ]; then
    echo "PROVISION_LOCK_TIMEOUT_SECONDS must be a number of seconds (1-86400); got '$PROVISION_LOCK_TIMEOUT_SECONDS'" >&2
    exit 1
fi
PROVISION_LOCK_TIMEOUT_SECONDS="$((10#$PROVISION_LOCK_TIMEOUT_SECONDS))"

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
    # A reclamation mutex held at exit (only possible when the run
    # ends inside _acquire_one_lock) is released too, so a later
    # run is not left waiting on a dead holder's mutex. The release
    # verifies the mutex still names this process (see
    # _release_reclaim_mutex): a replacement mutex at the same path
    # is another holder's and must survive.
    _release_reclaim_mutex
    # A takeover lock held at exit is released the same way.
    _release_takeover_lock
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
# changed hands (the caller retries). The caller holds the
# reclamation mutex across this call and the link that follows it
# (see _acquire_reclaim_mutex), so no second waiter can acquire
# the freed name between the rename and the link — the rename
# alone does not serialize that: a waiter that validated the same
# dead pid could rename a newly acquired live lock away, and a
# third could enter before the displaced lock was moved back. A
# live lock always carries its pid (see _acquire_one_lock), so a
# pid-less lock is genuinely stale — a waiter can never rename a
# live lock by matching an empty pid.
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

# The takeover lock for a reclamation mutex ($1): a directory beside
# the mutex, created by atomic mkdir, holding a pid file naming its
# holder. It serializes takeovers of the mutex: the holder validates
# the mutex pid and claims it (see _takeover_reclaim_mutex) while
# holding this lock, so no second reclaimer can observe the same
# dead owner and displace the first waiter's replacement mutex. The
# lock is held only across one validation+claim (no sleeps inside
# it). Its discipline is the mutex's own: a holder whose pid is
# alive is holding it, however old; a holder whose pid is dead may
# have its lock removed; a lock with no readable pid is of uncertain
# ownership and is never removed — the waiter waits it out and fails
# at its deadline rather than risk a live holder. A stale lock is
# removed by renaming it aside and re-checking the moved pid first:
# the pid read is stale, and a new holder may have taken the lock
# in the window — its directory must be put back, never removed —
# unless it has no pid at all (see the put-back branch below): a
# pid-less moved directory is a fresh holder whose write never
# landed, and putting it back would wedge every later caller.
# Residual: a waiter paused between its pid read and the rename can
# still displace a new holder's lock directory, and the put-back can
# fail under contention; the displaced holder re-verifies the lock
# before acting (see _takeover_reclaim_mutex) and aborts, and the
# takeover's own pid-file move still serializes competing takeovers
# — but a four-way interleave (a paused remover, a holder that
# completes a takeover, and a second stale validator in between)
# can transiently displace a live holder's pid file exactly as the
# unlocked takeover did. The window is a single rename against a
# holder that must complete a whole takeover inside it, far narrower
# than the unlocked race (any scheduling pause before the move),
# and the displaced pid file is always moved back. $2 is the
# absolute (SECONDS-based) deadline the caller must not pass.
# Returns 0 on acquisition, 1 on timeout. The holder is recorded in
# provision_takeover_lock so release_provision_lock can release it
# on exit.
provision_takeover_lock=""
_acquire_takeover_lock() {
    local mutex="$1" deadline="$2"
    local takeover="$mutex.takeover" holder_pid stale_takeover
    while true; do
        if mkdir "$takeover" 2>/dev/null; then
            # The pid file is written at once, with no blocking
            # call between the mkdir and the write: a waiter that
            # finds the lock without a pid yet waits (uncertain
            # ownership, below) instead of removing a live
            # holder's lock. A write failure leaves a pid-less
            # lock behind; release it so the next attempt can
            # proceed. The redirect creates the pid file on open
            # even when the write itself fails, so the empty file
            # must go first: rmdir fails on a non-empty directory,
            # and the pid-less lock left behind would wedge every
            # later caller (an empty pid reads as uncertain
            # ownership, below, and is never removed).
            if printf '%s\n' "$$" > "$takeover/pid" 2>/dev/null; then
                provision_takeover_lock="$takeover"
                return 0
            fi
            rm -f -- "$takeover/pid" 2>/dev/null || true
            rmdir -- "$takeover" 2>/dev/null || true
        elif [ -d "$takeover" ]; then
            holder_pid="$(cat "$takeover/pid" 2>/dev/null || true)"
            if [ -n "$holder_pid" ]; then
                if ! kill -0 "$holder_pid" 2>/dev/null; then
                    # The recorded holder is dead: remove its lock
                    # so the next mkdir can succeed. Rename aside
                    # and re-check the moved pid first (see the
                    # header): the pid read is stale, and a new
                    # holder may have taken the lock in the window.
                    stale_takeover="$(mktemp -u "$takeover.gone.XXXXXX")"
                    if mv "$takeover" "$stale_takeover" 2>/dev/null; then
                        if [ "$(cat "$stale_takeover/pid" 2>/dev/null || true)" = "$holder_pid" ]; then
                            rm -rf -- "$stale_takeover" 2>/dev/null || true
                        else
                            # Not the dead holder's lock: put it
                            # back rather than deleting a live
                            # holder's lock — unless it has no pid
                            # at all. A pid-less moved directory is
                            # a fresh holder whose pid write never
                            # landed: the write targets the canonical
                            # path, which this rename moved away, so
                            # it fails and the holder retries its
                            # mkdir on its next iteration (or the
                            # holder died between mkdir and its
                            # write, and the directory is garbage).
                            # Putting it back would wedge every
                            # later caller: an empty pid reads as
                            # uncertain ownership, below, and is
                            # never removed. Removing it lets the
                            # holder acquire on retry. A moved
                            # directory WITH a pid is still put back:
                            # a live holder took the lock over in
                            # the window. The move back runs only
                            # when the canonical name is still free,
                            # and never overwrites a lock acquired
                            # in the window; a persistent failure
                            # leaves the renamed lock behind as
                            # inert garbage under /tmp, and its
                            # holder re-verifies before acting.
                            if [ -z "$(cat "$stale_takeover/pid" 2>/dev/null || true)" ]; then
                                rm -rf -- "$stale_takeover" 2>/dev/null || true
                            elif [ ! -e "$takeover" ] && mv -n "$stale_takeover" "$takeover" 2>/dev/null && [ ! -e "$stale_takeover" ]; then
                                :
                            fi
                        fi
                    fi
                fi
            fi
            # A live holder, or a lock with no readable pid
            # (uncertain ownership): wait, never remove.
        else
            # A file (not a directory) at the lock name is not a
            # lock any process created: clear it so the next
            # mkdir can succeed.
            rm -f -- "$takeover" 2>/dev/null || true
        fi
        if [ "$SECONDS" -ge "$deadline" ]; then
            return 1
        fi
        sleep 1
    done
}

# Release the takeover lock held by this process, if any. Only the
# lock this process holds is removed, and only by its pid: the
# directory may have been replaced (a stale-lock removal by another
# waiter, then a fresh mkdir) while this process was paused, and
# removing by pathname would delete the new holder's lock. The lock
# is renamed aside first, so a waiter that mkdirs a replacement in
# the window keeps it; only the renamed directory is removed.
_release_takeover_lock() {
    local released_takeover
    if [ -n "${provision_takeover_lock:-}" ] && [ -d "$provision_takeover_lock" ]; then
        if [ "$(cat "$provision_takeover_lock/pid" 2>/dev/null || true)" = "$$" ]; then
            released_takeover="$(mktemp -u "$provision_takeover_lock.released.XXXXXX")"
            if mv "$provision_takeover_lock" "$released_takeover" 2>/dev/null; then
                rm -rf -- "$released_takeover" 2>/dev/null || true
            fi
        fi
        provision_takeover_lock=""
    fi
}

# Take over a reclamation mutex ($1). $2 is the absolute
# (SECONDS-based) deadline the caller must not pass. The takeover
# holds the takeover lock (see _acquire_takeover_lock) across the
# validation and the claim, and re-reads the mutex pid under it:
# the caller's observation is stale, and without the lock two
# reclaimers can observe the same dead owner — the first removes
# the stale mutex and takes it, and the second then renames the
# first's live pid file aside, leaving its mutex pid-less until the
# put-back and letting its pid-checked release misfire and leak the
# mutex. Under the lock no second reclaimer can be validating or
# claiming, so the pid read here is authoritative: a live holder
# waits it out, a dead holder is taken over, and a mutex with no
# readable pid fails closed (the caller waits or adopts an
# abandoned takeover instead). The claim itself still renames the
# pid file aside — never the mutex directory itself. Renaming the
# directory aside can displace a replacement mutex: a new holder
# may have mkdir'd one in the window between the pid read and the
# rename, and moving it back can fail under contention (a third
# waiter may have taken the freed canonical name on every retry),
# leaving the live holder's mutex as garbage while the holder
# proceeds unserialized. The pid file, by contrast, is written
# exactly once by the holder that mkdir'd the mutex, so moving it
# back can never find the name re-occupied: the put-back always
# succeeds. The stolen pid file is renamed to a name carrying this
# process's pid, so a waiter that finds a mutex with no pid file
# can tell a takeover in flight (live stealer: wait) from one
# abandoned by a dead stealer (adopt it: see
# _adopt_abandoned_takeover). Before the removal, the takeover lock
# is re-verified still to name this process: a stale-lock removal
# by another waiter may have displaced it, and a holder that lost
# its lock must not remove the mutex. Returns 0 when the mutex was
# taken over and removed, 1 otherwise.
_takeover_reclaim_mutex() {
    local mutex="$1" deadline="$2"
    local holder_pid stolen_pid
    if ! _acquire_takeover_lock "$mutex" "$deadline"; then
        return 1
    fi
    holder_pid="$(cat "$mutex/pid" 2>/dev/null || true)"
    if [ -z "$holder_pid" ]; then
        # No readable pid: the holder is between mkdir and its pid
        # write, or a takeover is in flight. Never remove by age —
        # fail closed and let the caller wait or adopt.
        _release_takeover_lock
        return 1
    fi
    if kill -0 "$holder_pid" 2>/dev/null; then
        # Live holder: wait it out.
        _release_takeover_lock
        return 1
    fi
    stolen_pid="$mutex/pid.takeover.$$"
    if ! mv "$mutex/pid" "$stolen_pid" 2>/dev/null; then
        _release_takeover_lock
        return 1
    fi
    if [ "$(cat "$stolen_pid" 2>/dev/null || true)" = "$holder_pid" ]; then
        # The takeover lock is still this process's: a stale-lock
        # removal by another waiter may have displaced it since
        # acquisition, and a holder that lost its lock must not
        # remove the mutex.
        if [ ! -d "$provision_takeover_lock" ] || [ "$(cat "$provision_takeover_lock/pid" 2>/dev/null || true)" != "$$" ]; then
            mv "$stolen_pid" "$mutex/pid" 2>/dev/null || true
            _release_takeover_lock
            return 1
        fi
        if rm -rf -- "$mutex" 2>/dev/null && [ ! -e "$mutex" ]; then
            _release_takeover_lock
            return 0
        fi
        # The removal failed: restore the pid file, so the mutex
        # again names its dead holder and the caller retries the
        # takeover instead of leaving a pid-less mutex behind.
        mv "$stolen_pid" "$mutex/pid" 2>/dev/null || true
        _release_takeover_lock
        return 1
    fi
    # The mutex changed hands between the pid read and the steal:
    # the stolen pid file is a live holder's. Move it back — the
    # name cannot have been re-occupied (the holder writes it
    # exactly once, and it already did) — and let the caller wait
    # the live holder out.
    mv "$stolen_pid" "$mutex/pid" 2>/dev/null || true
    _release_takeover_lock
    return 1
}

# Adopt a reclamation-mutex takeover ($1) abandoned by a dead
# stealer. A takeover renames the mutex's pid file to
# pid.takeover.<stealer pid>; a waiter that finds a mutex with no
# pid file looks for that name, and when its stealer is dead moves
# the pid file back to its canonical name — the name cannot have
# been re-occupied (the holder writes it exactly once) — so the
# mutex again names its holder and the caller can take it over
# (dead) or wait it out (live) on the next iteration. A live
# stealer is left alone: it completes the takeover in moments. With
# no takeover file the mutex is a holder between mkdir and its pid
# write (or a failed pid write): wait, never remove — a paused live
# holder leaves a pid-less mutex behind, and its age proves
# nothing.
_adopt_abandoned_takeover() {
    local mutex="$1" takeover_file stealer_pid
    for takeover_file in "$mutex"/pid.takeover.*; do
        [ -e "$takeover_file" ] || continue
        stealer_pid="${takeover_file##*.takeover.}"
        if [ -n "$stealer_pid" ] && ! kill -0 "$stealer_pid" 2>/dev/null; then
            mv -n "$takeover_file" "$mutex/pid" 2>/dev/null || true
        fi
    done
}

provision_reclaim_mutex=""
# The reclamation mutex for a lock file ($1): a directory beside
# the lock, created by atomic mkdir, holding a pid file naming its
# holder. It serializes reclamation with acquisition: a waiter
# holds it across the steal and the link that follows, so no second
# waiter can validate the same dead pid, rename the first waiter's
# newly acquired live lock away, and let a third enter before
# restoration. The mutex is held only across one steal+acquire (no
# sleeps inside it), but its age never proves it stale: a holder
# paused mid-steal (SIGSTOP, a loaded machine) leaves an old mutex
# behind a live pid, and removing it would let a second waiter
# reclaim the lock the paused holder is stealing, acquire it, and
# have its live lock renamed away when the first holder resumes.
# Ownership is proved by the pid file alone: a mutex whose pid is
# alive is held, however old; a mutex whose pid is dead may be
# taken over; a mutex with no readable pid is of uncertain
# ownership and is never removed — the waiter waits it out and
# fails at its deadline rather than risk a live holder. A takeover
# claims the mutex by renaming its pid file aside (see
# _takeover_reclaim_mutex), never the directory itself: renaming
# the directory could displace a replacement mutex mkdir'd in the
# window, and moving it back can fail under contention. Takeovers
# are serialized by a takeover lock (see _acquire_takeover_lock):
# the owner is re-read under it, so two reclaimers cannot observe
# the same dead owner and displace each other's replacement. A
# takeover abandoned by a dead stealer is adopted (see
# _adopt_abandoned_takeover). $2 is the absolute (SECONDS-based)
# deadline the caller must not pass. Returns 0 on acquisition, 1
# on timeout. The holder is recorded in provision_reclaim_mutex so
# release_provision_lock can release it on exit.
_acquire_reclaim_mutex() {
    local lock_file="$1" deadline="$2"
    local mutex="$lock_file.reclaim" holder_pid
    while true; do
        if mkdir "$mutex" 2>/dev/null; then
            # The pid file is written at once, with no blocking
            # call between the mkdir and the write: a waiter that
            # finds the mutex without a pid yet waits (uncertain
            # ownership, below) instead of removing a live
            # holder's mutex. A write failure leaves a pid-less
            # mutex behind; release it so the next attempt can
            # proceed. The redirect creates the pid file on open
            # even when the write itself fails, so the empty file
            # must go first: rmdir fails on a non-empty directory,
            # and the pid-less mutex left behind would wedge every
            # later caller (an empty pid reads as uncertain
            # ownership, below, and is never removed).
            if printf '%s\n' "$$" > "$mutex/pid" 2>/dev/null; then
                provision_reclaim_mutex="$mutex"
                return 0
            fi
            rm -f -- "$mutex/pid" 2>/dev/null || true
            rmdir -- "$mutex" 2>/dev/null || true
        elif [ -d "$mutex" ]; then
            holder_pid="$(cat "$mutex/pid" 2>/dev/null || true)"
            if [ -n "$holder_pid" ]; then
                if ! kill -0 "$holder_pid" 2>/dev/null; then
                    # The recorded holder is dead: take the mutex
                    # over (see _takeover_reclaim_mutex).
                    _takeover_reclaim_mutex "$mutex" "$deadline"
                fi
            else
                # No readable pid: the holder is between mkdir and
                # its pid write, a takeover is in flight, or the
                # pid write failed. Never remove by age — a paused
                # live holder leaves a pid-less mutex behind, and
                # its age proves nothing. A takeover abandoned by
                # a dead stealer is adopted instead (see
                # _adopt_abandoned_takeover).
                _adopt_abandoned_takeover "$mutex"
            fi
            # A live holder, a takeover in flight, or a mutex with
            # no readable pid (uncertain ownership): wait, never
            # remove.
        else
            # A file (not a directory) at the mutex name is not a
            # mutex any process created: clear it so the next
            # mkdir can succeed.
            rm -f -- "$mutex" 2>/dev/null || true
        fi
        if [ "$SECONDS" -ge "$deadline" ]; then
            return 1
        fi
        sleep 1
    done
}

# Release the reclamation mutex held by this process, if any. Only
# the mutex this process holds is removed, and only by its pid:
# the directory may have been replaced (a stale-mutex takeover by
# another waiter, then a fresh mkdir) while this process was
# paused, and removing by pathname would delete the new holder's
# mutex. The mutex is renamed aside first, so a waiter that mkdirs
# a replacement in the window keeps it; only the renamed directory
# is removed.
_release_reclaim_mutex() {
    local released_mutex
    if [ -n "${provision_reclaim_mutex:-}" ] && [ -d "$provision_reclaim_mutex" ]; then
        if [ "$(cat "$provision_reclaim_mutex/pid" 2>/dev/null || true)" = "$$" ]; then
            released_mutex="$(mktemp -u "$provision_reclaim_mutex.released.XXXXXX")"
            if mv "$provision_reclaim_mutex" "$released_mutex" 2>/dev/null; then
                rm -rf -- "$released_mutex" 2>/dev/null || true
            fi
        fi
        provision_reclaim_mutex=""
    fi
}

# One atomic acquisition attempt for a lock file ($1): the pid is
# written to a private temporary file, which is hard-linked to the
# canonical name, so the canonical lock appears with its pid — no
# waiter can ever see a live lock without a pid. The temporary
# file is in /tmp: the link to the /tmp lock file requires the
# same filesystem, and $TMPDIR may be elsewhere. Returns 0 and
# records the lock on success, 1 otherwise (the caller inspects
# the lock and retries).
_try_link_acquire() {
    local lock_file="$1"
    local tmp_pid
    tmp_pid="$(mktemp /tmp/geectl-live-pid.XXXXXX)"
    # A failed write must not link an empty pid file as the
    # canonical lock: a pid-less lock waits out a bounded 60s
    # before it can be stolen (see _acquire_one_lock), so fail
    # fast here instead and let the caller retry.
    if ! printf '%s\n' "$$" > "$tmp_pid" 2>/dev/null; then
        rm -f -- "$tmp_pid"
        return 1
    fi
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
    return 1
}

# Acquire one lock file ($1), waiting up to
# PROVISION_LOCK_TIMEOUT_SECONDS. A failed steal backs off
# (sleep grows to 5s) instead of spinning hot, and the overall
# deadline bounds every retry. Reclamation is serialized with
# acquisition through the reclamation mutex (see
# _acquire_reclaim_mutex): the steal and the link that follows it
# run under the mutex, so a second waiter can neither rename a
# live lock away nor acquire the freed name while the first
# waiter's steal is in flight.
_acquire_one_lock() {
    local lock_file="$1"
    local label="$2"
    local deadline=$((SECONDS + PROVISION_LOCK_TIMEOUT_SECONDS))
    local lock_pid
    local missing_pid_deadline=0
    local backoff=1
    local stolen=0
    while true; do
        if _try_link_acquire "$lock_file"; then
            return 0
        fi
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
            # A steal that keeps failing must not spin past the
            # deadline, and must back off instead of spinning hot.
            # The steal runs under the reclamation mutex, and the
            # link is attempted before the mutex is released, so a
            # successful steal is followed at once by this
            # waiter's own acquisition.
            if ! _acquire_reclaim_mutex "$lock_file" "$deadline"; then
                if [ "$SECONDS" -ge "$deadline" ]; then
                    echo "cannot acquire the $label lock for $OBS_SOURCE_DIR after ${PROVISION_LOCK_TIMEOUT_SECONDS}s; giving up" >&2
                    exit 1
                fi
                sleep "$backoff"
                if [ "$backoff" -lt 5 ]; then
                    backoff=$((backoff * 2))
                fi
                continue
            fi
            if _steal_one_lock "$lock_file" "$lock_pid"; then
                stolen=1
            else
                stolen=0
            fi
            if _try_link_acquire "$lock_file"; then
                _release_reclaim_mutex
                return 0
            fi
            _release_reclaim_mutex
            if [ "$stolen" -eq 0 ]; then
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
            # off between retries. The steal runs under the
            # reclamation mutex, as above.
            if ! _acquire_reclaim_mutex "$lock_file" "$deadline"; then
                if [ "$SECONDS" -ge "$deadline" ]; then
                    echo "cannot acquire the $label lock for $OBS_SOURCE_DIR after ${PROVISION_LOCK_TIMEOUT_SECONDS}s; giving up" >&2
                    exit 1
                fi
                sleep "$backoff"
                if [ "$backoff" -lt 5 ]; then
                    backoff=$((backoff * 2))
                fi
                continue
            fi
            if _steal_one_lock "$lock_file" ""; then
                stolen=1
            else
                stolen=0
            fi
            if _try_link_acquire "$lock_file"; then
                _release_reclaim_mutex
                return 0
            fi
            _release_reclaim_mutex
            if [ "$stolen" -eq 0 ]; then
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
