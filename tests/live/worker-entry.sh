#!/usr/bin/env bash
# Worker container entry: populate $statedir/build, then start one
# bs_worker against the stack's backend.
#
# Nothing in the dev stack creates $statedir/build (the directory
# bs_worker execs `build/build` from and loads Build/*.pm from);
# packaged installs symlink it to /usr/lib/build. The entry creates
# it as a directory of symlinks to /usr/lib/build/*, with the two
# rootless shims beside this script swapped in:
#   mknod            -> mknod-bind-shim.sh (a rootless user
#                       namespace forbids mknod; bind the container
#                       device instead)
#   init_buildsystem -> init-buildsystem-shim.sh (restores the
#                       dev/fd symlinks stock init skips when
#                       dev/null already exists)
# The engine puts $BUILD_DIR first in PATH, so only the host-side
# init sees the shims; the build root has its own /usr/bin.
#
# bs_worker runs with --nocodeupdate: without it, bs_worker fetches
# the build code from the reposerver on the first job and replaces
# $statedir/build wholesale, silently dropping the shims. The
# remaining arguments mirror the OBS contrib
# start_development_worker -w 1 shape (one worker, one job).
set -euo pipefail

statedir="/srv/obs/run/worker/1"
harness_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# obs-build detects a container by /run/.containerenv: podman
# writes it, docker does not. Only with the marker does
# init_buildsystem bind-mount the buildroot devices itself and
# unmount them again on clean. The worker is a container under
# either engine, so ensure the marker; never overwrite the
# runtime's own file.
if [ ! -e /run/.containerenv ]; then
    touch /run/.containerenv
    echo "worker-entry: created container marker /run/.containerenv"
fi

mkdir -p /var/cache/obs/worker/root_1 /var/cache/obs/worker/cache
rm -rf "$statedir/build"
mkdir -p "$statedir/build"
for f in /usr/lib/build/*; do
    ln -sfn "$f" "$statedir/build/$(basename "$f")"
done
ln -sfn "$harness_dir/mknod-bind-shim.sh" "$statedir/build/mknod"
ln -sfn "$harness_dir/init-buildsystem-shim.sh" "$statedir/build/init_buildsystem"
echo "worker-entry: build engine: $(readlink -f "$statedir/build/build")"

chown -R obsrun:obsrun /srv/obs/run/
exec /obs/src/backend/bs_worker --hardstatus \
    --root /var/cache/obs/worker/root_1 \
    --statedir "$statedir" \
    --id "$HOSTNAME:1" \
    --reposerver http://backend:5252 \
    --hostlabel OBS_WORKER_SECURITY_LEVEL_ \
    --jobs 1 \
    --cachedir /var/cache/obs/worker/cache \
    --cachesize 3967 \
    --nocodeupdate
