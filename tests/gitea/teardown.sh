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
#   GITEA_CONTAINER_NAME=my-gitea GITEA_VOLUME_NAME=my-gitea-data \
#     GITEA_TOKEN_FILE=/path/token bash tests/gitea/teardown.sh
#   (must match the names provision.sh was given; defaults are the
#   historical geectl-gitea-live / geectl-gitea-data)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONTAINER="${CONTAINER:-docker}"
CONTAINER_NAME="${GITEA_CONTAINER_NAME:-geectl-gitea-live}"
VOLUME_NAME="${GITEA_VOLUME_NAME:-geectl-gitea-data}"
TOKEN_FILE="${GITEA_TOKEN_FILE:-$SCRIPT_DIR/.gitea-token}"
# Container/volume names are parameterised so parallel stacks on one
# host do not delete each other's Gitea (defaults unchanged). Names
# are validated fail-closed before any runtime side effect: a name is
# one token matching the container-runtime name grammar, so it can
# never split an argument or name another stack's resources by
# accident. The container name is also the scmsync bridge hostname
# on the OBS network (http://<GITEA_CONTAINER_NAME>:3000), so a
# parallel stack documents/uses its own bridge name.
validate_gitea_name() {
    case "$2" in
        ''|[!A-Za-z0-9]*|*[!A-Za-z0-9_.-]*)
            echo "$1 must match ^[A-Za-z0-9][A-Za-z0-9_.-]*\$; got '$2'" >&2
            exit 1
            ;;
    esac
}
validate_gitea_name GITEA_CONTAINER_NAME "$CONTAINER_NAME"
validate_gitea_name GITEA_VOLUME_NAME "$VOLUME_NAME"
if [ -z "$TOKEN_FILE" ] || [ -d "$TOKEN_FILE" ]; then
    echo "GITEA_TOKEN_FILE must name a file path; got '$TOKEN_FILE'" >&2
    exit 1
fi

# The token must not outlive the instance even if a step below fails
# midway: remove it on any exit, not only on the happy path.
trap 'rm -f "$TOKEN_FILE"' EXIT

# Try the configured runtime first, then the other well-known one:
# the instance may have been provisioned with either (CONTAINER
# defaults to docker, but a local run may have used podman), and
# teardown must not leave it behind. Bound: the same name on the
# other runtime is removed too -- callers that namespace names per
# stack (consumer harness) make that name theirs on both; the
# historical default names are this script's documented job.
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
