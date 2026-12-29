#!/usr/bin/env bash
# Provision a disposable Gitea instance for geectl's live tests.
#
# What it does:
#   1. Removes any stale instance (a previous run that was not torn
#      down): user and token creation below fail if they already exist,
#      so every run starts from a fresh volume.
#   2. Starts the Gitea container (single container, SQLite) and waits
#      for `GET /api/healthz`.
#   3. Creates the test user (`geectl`, admin) and an API token for it,
#      with the scopes the live tests need. The token is written to a
#      0600 file (`.gitea-token`, gitignored) — it is never printed, so
#      it never lands in a log or a shell history.
#   4. Prints the base URL and the test command. In CI (`GITHUB_ENV`
#      set), the URL and token are exported for the test step instead
#      (the token is masked first, so it never appears in a log).
#
# Plain container commands, not compose: Gitea is a single container,
# so compose adds nothing — and `podman compose` on the Mac is only a
# wrapper around an external provider binary (`docker-compose`,
# installed via Homebrew). `CONTAINER` selects the runtime: `docker` by
# default (CI runners), `podman` on the Mac. When Gitea joins the OBS
# compose network (`GITEA_NETWORK`) and CONTAINER is unset, the
# runtime is derived from the OBS engine instead, so it always
# matches the stack whose network it joins.
#
# The image is pinned to a stable release (1.24.7) by digest, so
# the tag cannot move under the gate; bumped by hand (tag and
# digest together) when a new stable Gitea lands — the pin lives
# in `IMAGE` below, and
# the live tests in the gate prove the new version still accepts
# geectl's auth. It is not `:latest`: a moving tag would let a Gitea
# release break the per-PR gate for reasons unrelated to geectl.
# (Dependabot's `docker` ecosystem only scans Dockerfiles and compose
# files, and this setup uses plain container commands, so it cannot
# track the pin.)
#
# The instance is loopback-only and ephemeral: the credentials are
# created fresh per run and destroyed with the instance (see
# `teardown.sh`). Nothing secret is ever committed or leaves the
# machine.
#
# Usage:
#   bash tests/gitea/provision.sh
#   (defaults: port 3001, user `geectl`, container `docker`)
#   GITEA_PORT=3002 CONTAINER=podman bash tests/gitea/provision.sh
#   GITEA_CONTAINER_NAME=stack-a-gitea GITEA_VOLUME_NAME=stack-a-gitea-data \
#     GITEA_TOKEN_FILE=tests/gitea/.gitea-token-stack-a \
#     GITEA_PORT=3002 bash tests/gitea/provision.sh
#   (a parallel stack: its own container, volume and token file, so
#   the stale-instance removal below can only ever remove its own
#   instance. Defaults are the historical names, unchanged. The
#   scmsync bridge name for a stack is its container name:
#   SCMSYNC_GITEA_URL=http://<GITEA_CONTAINER_NAME>:3000.)
#   GITEA_NETWORK=geectl-scmsync_default bash tests/gitea/provision.sh
#   (attaches the container to an existing container network as well
#   as publishing its port on loopback, so another stack on that
#   network reaches Gitea by container name — the scmsync harness's
#   OBS backend uses this. Unset by default: the live Gitea tests
#   use the loopback URL only.)
#
# Exit code is non-zero if any step fails. The instance is left running
# on failure for inspection; `tests/gitea/teardown.sh` removes it.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../live/compose-engine.sh
. "$SCRIPT_DIR/../live/compose-engine.sh"
# When Gitea joins the OBS compose network it must run on the same
# engine as the OBS stack: a container network lives on one engine,
# so a docker Gitea cannot join a podman network (and the docker
# default fails outright on a podman-only host). Derive the runtime
# from the OBS engine selection when CONTAINER is not set explicitly:
# the engine provision recorded for the OBS project named by the
# network, else the engine-backed probe. An explicit CONTAINER
# always wins.
if [ -z "${CONTAINER:-}" ] && [ -n "${GITEA_NETWORK:-}" ]; then
    obs_project="${GITEA_NETWORK%_default}"
    recorded="$(COMPOSE_PROJECT_NAME="$obs_project" recorded_compose_engine "$SCRIPT_DIR/../live" || true)"
    if [ -n "$recorded" ]; then
        CONTAINER="$(compose_engine "$recorded")"
    else
        CONTAINER="$(compose_engine "$(resolve_compose_command "$SCRIPT_DIR/../live/docker-compose.yml")")"
    fi
fi
CONTAINER="${CONTAINER:-docker}"
# CONTAINER names an executable every step below runs: only the
# two runtimes this script knows, never an ambient binary path.
case "$CONTAINER" in
    docker|podman) ;;
    *)
        echo "CONTAINER must be docker or podman; got '$CONTAINER'" >&2
        exit 1
        ;;
esac
CONTAINER_NAME="${GITEA_CONTAINER_NAME:-geectl-gitea-live}"
VOLUME_NAME="${GITEA_VOLUME_NAME:-geectl-gitea-data}"
# Names are interpolated into container/volume commands and the
# scmsync bridge URL, validated before any side effect. The
# container name is that bridge hostname: one DNS label (dotted
# or underscored names are not hostnames, numeric/hex names are
# address spellings). The volume name is one token.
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
IMAGE="gitea/gitea:1.24.7@sha256:918955f16b1e91732af6c449bb2db3a34271748dbed1ccfbae48f8a2fb5480b8"
GITEA_PORT="${GITEA_PORT:-3001}"
# A port is 1-65535: anything else (a hostname, a path, an empty
# string) would be interpolated into the container's -p mapping and
# the base URL below. Digits-only and at most 5 digits first, so the
# arithmetic comparison cannot overflow on a long digit string.
case "$GITEA_PORT" in
    ''|*[!0-9]*)
        echo "GITEA_PORT must be a port number (1-65535); got '$GITEA_PORT'" >&2
        exit 1
        ;;
esac
if [ "${#GITEA_PORT}" -gt 5 ] || [ "$GITEA_PORT" -lt 1 ] || [ "$GITEA_PORT" -gt 65535 ]; then
    echo "GITEA_PORT must be a port number (1-65535); got '$GITEA_PORT'" >&2
    exit 1
fi
BASE_URL="http://127.0.0.1:${GITEA_PORT}"
GITEA_USER="${GITEA_USER:-geectl}"
# The login is interpolated into admin/API paths: one path-safe
# token, validated before any side effect.
case "$GITEA_USER" in
    ''|[!A-Za-z0-9]*|*[!A-Za-z0-9_-]*)
        echo "GITEA_USER must match ^[A-Za-z0-9][A-Za-z0-9_-]*$: got '$GITEA_USER'" >&2
        exit 1
        ;;
esac
# A random password when none is supplied: the default must not be
# a fixed, guessable value. The password is only used once, by the
# provision step, to create the user and the token.
if [ -z "${GITEA_PASSWORD:-}" ]; then
    GITEA_PASSWORD="$(head -c 48 /dev/urandom | base64 | tr -d '=+/\n' | head -c 32)"
fi
GITEA_EMAIL="${GITEA_EMAIL:-geectl@test.invalid}"
# A timeout reaches bash arithmetic ($((SECONDS + VAR))), where a
# non-numeric value is evaluated, not compared: digits only,
# bounded, normalised before any arithmetic. Prints the number.
validate_timeout_seconds() {
    case "$2" in
        ''|*[!0-9]*)
            echo "$1 must be a number of seconds (1-86400); got '$2'" >&2
            exit 1
            ;;
    esac
    if [ "${#2}" -gt 5 ] || [ "$((10#$2))" -lt 1 ] || [ "$((10#$2))" -gt 86400 ]; then
        echo "$1 must be a number of seconds (1-86400); got '$2'" >&2
        exit 1
    fi
    printf '%s\n' "$((10#$2))"
}
READINESS_TIMEOUT_SECONDS="$(validate_timeout_seconds READINESS_TIMEOUT_SECONDS "${READINESS_TIMEOUT_SECONDS:-120}")"

TOKEN_FILE="${GITEA_TOKEN_FILE:-$SCRIPT_DIR/.gitea-token}"
# The token file is removed below and rewritten: only the harness
# shape may name it, and an existing file that cannot be a stale
# token (a symlink, a directory, oversized) refuses instead of
# being deleted.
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
        echo "GITEA_TOKEN_FILE exists and is too large to be a stale token file; refusing to remove it: $TOKEN_FILE" >&2
        exit 1
    fi
fi
# Validate the network to join before any $CONTAINER side effect:
# a bad network name or a missing network must fail before the
# stale-instance cleanup and the image pull below, not after them.
# (Attach to an existing container network when asked: the scmsync
# harness's OBS backend reaches Gitea by container name on the OBS
# compose network, which needs the shared network. Unset by default.
# A network name is one token ([A-Za-z0-9_.-]): anything else would
# split the `--network` argument below.
if [ -n "${GITEA_NETWORK:-}" ]; then
    case "$GITEA_NETWORK" in
        *[!A-Za-z0-9_.-]*)
            echo "GITEA_NETWORK must match ^[A-Za-z0-9_.-]+\$: got '$GITEA_NETWORK'" >&2
            exit 1
            ;;
    esac
fi
# Fail fast when the network to join does not exist on this runtime.
if [ -n "${GITEA_NETWORK:-}" ]; then
    if ! "$CONTAINER" network inspect "$GITEA_NETWORK" >/dev/null 2>&1; then
        echo "network $GITEA_NETWORK does not exist on $CONTAINER; provision the OBS stack first" >&2
        exit 1
    fi
fi

# Every validation above runs before this removal: a refused
# provision (bad timeout, bad/missing network, unshaped token
# path) deletes nothing. A stale token from a previous instance
# must not survive a failed provision past this point (which
# never reaches the fresh-token write below).
rm -f "$TOKEN_FILE"
# A stale instance (previous run, no teardown) would make user/token
# creation fail, so start from a fresh volume every time. Removal is
# scoped to this stack's named container and volume only: a parallel
# stack under different names is never touched. Existence is
# list-based (the same shape on docker and podman; `container
# exists` is podman-only) and removal failures refuse: a stale
# container that cannot be removed must not read as a fresh start.
if ! containers="$($CONTAINER container ls -a --format '{{.Names}}' 2>/dev/null)"; then
    echo "cannot list containers on $CONTAINER; refusing to provision blind" >&2
    exit 1
fi
if grep -qxF "$CONTAINER_NAME" <<<"$containers"; then
    $CONTAINER stop "$CONTAINER_NAME" >/dev/null
    $CONTAINER rm "$CONTAINER_NAME" >/dev/null
fi
if ! volumes="$($CONTAINER volume ls --format '{{.Name}}' 2>/dev/null)"; then
    echo "cannot list volumes on $CONTAINER; refusing to provision blind" >&2
    exit 1
fi
if grep -qxF "$VOLUME_NAME" <<<"$volumes"; then
    $CONTAINER volume rm "$VOLUME_NAME" >/dev/null
fi

echo "Starting Gitea ($IMAGE) ..."
# Pull the image first, with retries: Docker Hub rate-limits anonymous
# pulls from shared GitHub runner IPs (the rust-deny job documents the
# same 429s), and a transient 429 must not fail the gate. `run` below
# would pull implicitly and fail.
for attempt in 1 2 3; do
    if $CONTAINER pull "$IMAGE"; then
        break
    fi
    if [ "$attempt" -eq 3 ]; then
        echo "could not pull $IMAGE after 3 attempts" >&2
        exit 1
    fi
    sleep 10
done
$CONTAINER run -d --name "$CONTAINER_NAME" --rm \
    ${GITEA_NETWORK:+--network} ${GITEA_NETWORK:+$GITEA_NETWORK} \
    -p "127.0.0.1:${GITEA_PORT}:3000" \
    -e USER_UID=1000 -e USER_GID=1000 \
    -e GITEA__security__INSTALL_LOCK=true \
    -e GITEA__database__DB_TYPE=sqlite3 \
    -e "GITEA__server__ROOT_URL=http://127.0.0.1:${GITEA_PORT}/" \
    -v "${VOLUME_NAME}:/data" \
    "$IMAGE"

echo "Waiting for Gitea at $BASE_URL/api/healthz ..."
deadline=$((SECONDS + READINESS_TIMEOUT_SECONDS))
until curl --noproxy '*' --max-time 5 -fsS -o /dev/null "$BASE_URL/api/healthz" >/dev/null 2>&1; do
    if [ "$SECONDS" -ge "$deadline" ]; then
        echo "Gitea did not come up within ${READINESS_TIMEOUT_SECONDS}s" >&2
        $CONTAINER logs "$CONTAINER_NAME" | tail -50 >&2
        exit 1
    fi
    sleep 2
done
echo "Gitea is up."

# The test user (admin, so it can create repositories) and its token.
# Scopes are the minimal set the live tests need: read the user and
# the repo list, create a repository, read it back. (Repo creation
# needs `write:user` as well as `write:repository` — `write:repository`
# alone returns 403.) `write:organization`: the cross-org
# fork-refusal live test creates an organization, and the token
# names the scope the server demands (403 otherwise). Repo list
# and branch reads are `read:repository`, repo create is
# `write:repository` + `write:user`. The global pull-request
# search reads the issues search endpoint, which the server gates
# on `read:issue` (403 without it). `write:admin`: the
# collaborator and team live tests create a second user through
# `POST /api/v1/admin/users`, which the server gates on that
# scope. Do not widen the scopes silently.
echo "Creating the test user and token ..."
$CONTAINER exec -u git "$CONTAINER_NAME" \
    gitea admin user create \
    --username "$GITEA_USER" \
    --password "$GITEA_PASSWORD" \
    --email "$GITEA_EMAIL" \
    --admin --must-change-password=false
TOKEN_OUTPUT="$($CONTAINER exec -u git "$CONTAINER_NAME" \
    gitea admin user generate-access-token \
    --username "$GITEA_USER" \
    --token-name geectl-live \
    --scopes read:user,read:repository,read:issue,write:repository,write:user,write:organization,write:admin)"
TOKEN="$(printf '%s' "$TOKEN_OUTPUT" | sed -n 's/^Access token was successfully created: //p')"
if [ -z "$TOKEN" ]; then
    # The raw output is withheld on purpose: it may contain the
    # token (e.g. if the output format changed just enough for the
    # extraction to miss it).
    echo "could not extract the access token from the generate-access-token output" >&2
    exit 1
fi
# The token file is 0600 from the first byte (umask), and holds only
# the token (no trailing newline). Remove it first: a pre-existing
# file keeps its mode on truncate, so a stale 0644 file would stay
# readable. The chmod after the write is belt-and-braces.
rm -f "$TOKEN_FILE"
(umask 077 && printf '%s' "$TOKEN" > "$TOKEN_FILE")
chmod 600 "$TOKEN_FILE"

echo "Disposable Gitea instance is up."
echo "Base URL: $BASE_URL"
echo "Container: $CONTAINER_NAME (scmsync bridge: http://$CONTAINER_NAME:3000)"
if [ -n "${GITHUB_ENV:-}" ]; then
    # In CI, export the URL and token for the test step. Mask the
    # token first so it never appears in a log.
    echo "::add-mask::$TOKEN"
    {
        echo "GEECTL_GITEA_URL=$BASE_URL"
        echo "GEECTL_GITEA_TOKEN=$TOKEN"
    } >> "$GITHUB_ENV"
    echo "URL and token exported to \$GITHUB_ENV (token masked, not printed)."
else
    echo "Run the live tests with:"
    echo "  GEECTL_GITEA_URL=$BASE_URL GEECTL_GITEA_TOKEN_FILE=$TOKEN_FILE cargo test --locked --test gitea"
fi
