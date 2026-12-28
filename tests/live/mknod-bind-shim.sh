#!/usr/bin/env bash
# mknod replacement for the rootless worker container.
#
# A rootless user namespace forbids creating device nodes
# (mknod: Operation not permitted), which is how obs-build's
# create_devs populates $BUILD_ROOT/dev. The same devices are
# available in the worker container's own /dev, so bind-mount the
# matching node onto the target instead. Installed as
# $statedir/build/mknod by worker-entry.sh; the engine puts
# $BUILD_DIR first in PATH, so only the engine's host-side init
# sees it and the build root has its own /usr/bin/mknod.
#
# Targets with no matching container device become plain files:
# create_devs ignores mknod failure, and an rpm build root does not
# open them. The substitution is announced on stderr so it is
# visible in the build log, never silent.
set -u

mode=
target=
while [ $# -gt 0 ]; do
    case "$1" in
        -m|--mode)
            if [ $# -lt 2 ]; then
                echo "mknod-bind-shim: $1 needs a mode argument" >&2
                exit 1
            fi
            mode=$2; shift 2 ;;
        -m*) mode=${1#-m}; shift ;;
        --mode=*) mode=${1#--mode=}; shift ;;
        -Z|--context|--context=*) shift ;;
        --)
            shift
            if [ $# -gt 0 ]; then
                target=$1; shift
            fi
            break ;;
        -*) shift ;;
        *) target=$1; shift; break ;;
    esac
done

if [ -z "$target" ]; then
    echo "mknod-bind-shim: no target given" >&2
    exit 1
fi

name=$(basename "$target")
source=/dev/$name

# Validate the requested mode up front, in every branch: the bind
# branch cannot chmod the target (that would mutate the shared
# container device), so an invalid mode must not pass there just
# because the fallback would have caught it.
want_mode=
if [ -n "$mode" ]; then
    probe=$(mktemp) || exit 1
    if ! chmod "$mode" "$probe" 2>/dev/null; then
        rm -f "$probe"
        echo "mknod-bind-shim: invalid mode $mode" >&2
        exit 1
    fi
    want_mode=$(stat -c %a "$probe" 2>/dev/null || echo '?')
    rm -f "$probe"
fi

announce_mode() {
    # The bind-mounted device keeps the container node's mode; a
    # requested mode that differs is announced, never silently
    # dropped (chmod would mutate the shared node).
    [ -n "$mode" ] || return 0
    have=$(stat -c %a "$source" 2>/dev/null || echo '?')
    if [ "$want_mode" != "$have" ]; then
        echo "mknod-bind-shim: $target keeps device mode $have, requested $mode not applied" >&2
    fi
}

# Every creation step propagates failure: exiting 0 without the
# target in place would report a device that does not exist.
if ! mkdir -p "$(dirname "$target")"; then
    echo "mknod-bind-shim: cannot create directory for $target" >&2
    exit 1
fi
if ! rm -f "$target"; then
    # Rerun on a target already bind-mounted from the matching
    # container device: the correct device is in place, and rm
    # fails with EBUSY on the mountpoint. That is success, not an
    # error. Any other mountpoint is unmounted and recreated; if
    # that fails, propagate.
    if { [ -c "$source" ] || [ -b "$source" ]; } \
        && [ "$target" -ef "$source" ]; then
        announce_mode
        exit 0
    fi
    if ! { mountpoint -q "$target" 2>/dev/null \
        && umount "$target" && rm -f "$target"; }; then
        echo "mknod-bind-shim: cannot remove existing $target" >&2
        exit 1
    fi
fi
if [ -c "$source" ] || [ -b "$source" ]; then
    if ! touch "$target"; then
        echo "mknod-bind-shim: cannot create bind target $target" >&2
        exit 1
    fi
    if mount --bind "$source" "$target"; then
        announce_mode
        exit 0
    fi
    echo "mknod-bind-shim: bind mount $source -> $target failed" >&2
    exit 1
fi

echo "mknod-bind-shim: no container device $source; plain file for $target" >&2
if ! touch "$target"; then
    echo "mknod-bind-shim: cannot create plain file $target" >&2
    exit 1
fi
if [ -n "$mode" ] && ! chmod "$mode" "$target"; then
    echo "mknod-bind-shim: cannot chmod $mode $target" >&2
    exit 1
fi
exit 0
