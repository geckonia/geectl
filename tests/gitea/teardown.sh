#!/usr/bin/env bash
# Tear down the disposable Gitea instance provisioned by `provision.sh`.
#
# Stops and removes the container and its volume (so the next provision
# starts from a fresh database), and removes the token file (so no
# credential outlives the instance).
#
# Usage:
#   bash tests/gitea/teardown.sh
#   CONTAINER=podman bash tests/gitea/teardown.sh
#   GITEA_CONTAINER_NAME=stack-a-gitea GITEA_VOLUME_NAME=stack-a-gitea-data \
#     GITEA_TOKEN_FILE=tests/gitea/.gitea-token-stack-a \
#     bash tests/gitea/teardown.sh
#   (the same names provision.sh was given; defaults unchanged.
#   Teardown removes exactly the named container/volume/token.)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONTAINER="${CONTAINER:-docker}"
CONTAINER_NAME="${GITEA_CONTAINER_NAME:-geectl-gitea-live}"
VOLUME_NAME="${GITEA_VOLUME_NAME:-geectl-gitea-data}"
for name_pair in "GITEA_CONTAINER_NAME:$CONTAINER_NAME" "GITEA_VOLUME_NAME:$VOLUME_NAME"; do
    case "${name_pair#*:}" in
        ''|*[!A-Za-z0-9_.-]*)
            echo "${name_pair%%:*} must match ^[A-Za-z0-9_.-]+$: got '${name_pair#*:}'" >&2
            exit 1
            ;;
    esac
done
TOKEN_FILE="${GITEA_TOKEN_FILE:-$SCRIPT_DIR/.gitea-token}"
# The token must not outlive the instance even if a step below fails
# midway: remove it on any exit, not only on the happy path.
trap 'rm -f "$TOKEN_FILE"' EXIT

# Try the configured runtime first, then the other well-known one:
# the instance may have been provisioned with either (CONTAINER
# defaults to docker, but a local run may have used podman), and
# teardown must not leave it behind.
runtimes=("$CONTAINER")
for candidate in docker podman; do
    if [ "$candidate" != "$CONTAINER" ]; then
        runtimes+=("$candidate")
    fi
done
for runtime in "${runtimes[@]}"; do
    "$runtime" stop "$CONTAINER_NAME" >/dev/null 2>&1 || true
    "$runtime" rm "$CONTAINER_NAME" >/dev/null 2>&1 || true
    "$runtime" volume rm "$VOLUME_NAME" >/dev/null 2>&1 || true
done
rm -f "$TOKEN_FILE"
echo "Disposable Gitea instance torn down (container, volume, and token file removed)."
