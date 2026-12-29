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
#
# An explicit CONTAINER restricts teardown to that runtime: the
# consumer harness records the runtime that holds its container
# and passes it here, so a same-named foreign container on the
# other runtime is never touched. Without CONTAINER both
# well-known runtimes are checked (the instance may have been
# provisioned with either). Existence is list-based on both
# runtimes (`container exists` is podman-only) and removal
# failures propagate: a volume that cannot be removed reports a
# failed teardown, never a clean one. Absent names are success.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONTAINER_NAME="${GITEA_CONTAINER_NAME:-geectl-gitea-live}"
VOLUME_NAME="${GITEA_VOLUME_NAME:-geectl-gitea-data}"
# The container name is the scmsync bridge hostname: one DNS
# label, same bound as provision.sh. The volume name is one token.
case "$CONTAINER_NAME" in
    ''|[!A-Za-z0-9]*|*[!A-Za-z0-9-]*|*-)
        echo "GITEA_CONTAINER_NAME must be a single DNS label; got '$CONTAINER_NAME'" >&2
        exit 1
        ;;
esac
if [[ "$CONTAINER_NAME" =~ ^[0-9]+$ || "$CONTAINER_NAME" =~ ^0[xX][0-9a-fA-F]+$ ]]; then
    echo "GITEA_CONTAINER_NAME must not be a numeric/hex IP spelling; got '$CONTAINER_NAME'" >&2
    exit 1
fi
if [ "${#CONTAINER_NAME}" -gt 63 ]; then
    echo "GITEA_CONTAINER_NAME must be at most 63 chars (one DNS label); got '$CONTAINER_NAME'" >&2
    exit 1
fi
if [ "${#VOLUME_NAME}" -gt 128 ]; then
    echo "GITEA_VOLUME_NAME must be at most 128 chars; got '$VOLUME_NAME'" >&2
    exit 1
fi
case "$VOLUME_NAME" in
    ''|[!A-Za-z0-9]*|*[!A-Za-z0-9_.-]*)
        echo "GITEA_VOLUME_NAME must match ^[A-Za-z0-9][A-Za-z0-9_.-]*$: got '$VOLUME_NAME'" >&2
        exit 1
        ;;
esac
# CONTAINER names an executable teardown runs: only the two
# runtimes this script knows, never an ambient binary path.
case "${CONTAINER:-}" in
    ''|docker|podman) ;;
    *)
        echo "CONTAINER must be docker or podman; got '$CONTAINER'" >&2
        exit 1
        ;;
esac
TOKEN_FILE="${GITEA_TOKEN_FILE:-$SCRIPT_DIR/.gitea-token}"
# The token file is removed on exit: only the harness shape may
# name it, and an existing file that cannot be a token (a
# symlink, a directory, oversized) refuses instead of being
# deleted -- the same checks provision.sh applies before it
# removes the file, run here before the removal trap is armed.
case "$(basename "$TOKEN_FILE")" in
    .gitea-token|.gitea-token-*) ;;
    *)
        echo "GITEA_TOKEN_FILE basename must be .gitea-token or .gitea-token-<stack>; got '$TOKEN_FILE'" >&2
        exit 1
        ;;
esac
if [ -L "$TOKEN_FILE" ] || { [ -e "$TOKEN_FILE" ] && [ ! -f "$TOKEN_FILE" ]; }; then
    echo "GITEA_TOKEN_FILE exists and is not a regular token file; refusing to remove it: $TOKEN_FILE" >&2
    exit 1
fi
if [ -f "$TOKEN_FILE" ]; then
    # Stat, not wc: an unreadable oversized file must still
    # refuse, and a size that cannot be told refuses too
    # (fail closed, never delete on an empty size).
    token_size="$(stat -c %s "$TOKEN_FILE" 2>/dev/null \
        || stat -f %z "$TOKEN_FILE" 2>/dev/null || true)"
    case "$token_size" in
        ''|*[!0-9]*)
            echo "GITEA_TOKEN_FILE size cannot be told; refusing to remove it: $TOKEN_FILE" >&2
            exit 1
            ;;
    esac
    if [ "$token_size" -gt 1024 ]; then
        echo "GITEA_TOKEN_FILE exists and is too large to be a token file; refusing to remove it: $TOKEN_FILE" >&2
        exit 1
    fi
fi
# The token must not outlive the instance even if a step below fails
# midway: remove it on any exit, not only on the happy path.
trap 'rm -f "$TOKEN_FILE"' EXIT

if [ -n "${CONTAINER:-}" ]; then
    runtimes=("$CONTAINER")
else
    runtimes=(docker podman)
fi

status=0
for runtime in "${runtimes[@]}"; do
    if ! command -v "$runtime" >/dev/null 2>&1; then
        if [ -n "${CONTAINER:-}" ]; then
            echo "CONTAINER=$runtime but no $runtime binary on PATH; cannot tear down" >&2
            status=1
        fi
        continue
    fi
    if ! "$runtime" info >/dev/null 2>&1; then
        if [ -n "${CONTAINER:-}" ]; then
            echo "CONTAINER=$runtime is not reachable ($runtime info failed); cannot tear down" >&2
            status=1
        else
            echo "note: $runtime is not reachable; skipping it in teardown" >&2
        fi
        continue
    fi
    if ! containers="$("$runtime" container ls -a --format '{{.Names}}' 2>/dev/null)"; then
        echo "cannot list containers on $runtime; refusing to report teardown" >&2
        status=1
        continue
    fi
    if grep -qxF "$CONTAINER_NAME" <<<"$containers"; then
        "$runtime" rm -f "$CONTAINER_NAME" >/dev/null || status=1
    fi
    if ! volumes="$("$runtime" volume ls --format '{{.Name}}' 2>/dev/null)"; then
        echo "cannot list volumes on $runtime; refusing to report teardown" >&2
        status=1
        continue
    fi
    if grep -qxF "$VOLUME_NAME" <<<"$volumes"; then
        "$runtime" volume rm "$VOLUME_NAME" >/dev/null || status=1
    fi
done
rm -f "$TOKEN_FILE"
if [ "$status" -ne 0 ]; then
    echo "Disposable Gitea teardown reported a failure; check for leftover container/volume." >&2
    exit 1
fi
echo "Disposable Gitea instance torn down (container, volume, and token file removed)."
