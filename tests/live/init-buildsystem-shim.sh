#!/usr/bin/env bash
# init_buildsystem wrapper for the rootless worker container.
#
# Stock init_buildsystem only runs create_devs when
# $BUILD_ROOT/dev/null is not a character device. The preinstalled
# filesystem package now provides dev/null, so create_devs is
# skipped and the dev/fd symlink (removed by the previous job's
# clean) is never recreated: brp scripts fail on /dev/fd/63 in
# otherwise sound stock builds. Run the stock init unchanged, then
# restore the fd/stdin/stdout/stderr symlinks create_devs would
# make. Installed as $statedir/build/init_buildsystem by
# worker-entry.sh; BUILD_DIR is first in the stock build script's
# PATH, so only the host-side init sees it.
#
# A repair that cannot happen (no BUILD_ROOT, no dev directory, a
# directory where a symlink belongs) fails loudly naming the path:
# silently skipping it leaves the build to fail later on /dev/fd
# with no pointer here.
set -u

real=${INIT_BUILDSYSTEM_REAL:-/usr/lib/build/init_buildsystem}
"$real" "$@"
code=$?
if [ "$code" -ne 0 ]; then
    exit "$code"
fi
if [ -z "${BUILD_ROOT:-}" ]; then
    echo "init-buildsystem-shim: BUILD_ROOT is unset; cannot restore dev/fd" >&2
    exit 1
fi
if [ ! -d "$BUILD_ROOT/dev" ]; then
    echo "init-buildsystem-shim: $BUILD_ROOT/dev is not a directory; cannot restore dev/fd" >&2
    exit 1
fi
for name in fd stdin stdout stderr; do
    if [ -d "$BUILD_ROOT/dev/$name" ] && [ ! -L "$BUILD_ROOT/dev/$name" ]; then
        echo "init-buildsystem-shim: $BUILD_ROOT/dev/$name is a directory; cannot restore the symlink" >&2
        exit 1
    fi
done
ln -sfn /proc/self/fd "$BUILD_ROOT/dev/fd" || exit 1
ln -sfn fd/0 "$BUILD_ROOT/dev/stdin" || exit 1
ln -sfn fd/1 "$BUILD_ROOT/dev/stdout" || exit 1
ln -sfn fd/2 "$BUILD_ROOT/dev/stderr" || exit 1
# ln -sfn into an existing directory links inside it instead of
# replacing it; verify every link landed as intended.
for pair in "fd /proc/self/fd" "stdin fd/0" "stdout fd/1" "stderr fd/2"; do
    # shellcheck disable=SC2086 # pair is two fixed words
    set -- $pair
    if [ "$(readlink "$BUILD_ROOT/dev/$1" 2>/dev/null)" != "$2" ]; then
        echo "init-buildsystem-shim: $BUILD_ROOT/dev/$1 does not link to $2" >&2
        exit 1
    fi
done
exit 0
