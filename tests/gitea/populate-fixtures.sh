#!/usr/bin/env bash
# Populate the disposable Gitea instance with the real fixtures the
# live tests exercise — the production layout mirrored from
# code.opensuse.org (see the layout note in src/gitea.rs). This is
# its own step after provisioning, so the live tests never create
# fixtures inline: they assume the mirror exists and fail clearly
# when it does not.
#
# What it creates (exactly what the live tests exercise, no more):
#   - org `pool`
#   - repo `pool/systemd`, default branch `factory`
#
# Idempotent: a re-run against the same instance reuses the existing
# org/repo instead of failing on the duplicate — the fixed names
# cannot be unique per run, and that is the point of the mirror. If
# the repo exists with a different default branch, that is a
# mismatch — fail loudly instead of silently passing.
#
# Inputs (same as the live-test harness):
#   GEECTL_GITEA_URL — base URL of the provisioned instance
#     (default http://127.0.0.1:${GITEA_PORT:-3001}). Must be
#     loopback-only: the token travels in cleartext over plain HTTP,
#     so a non-localhost URL is refused, not silently used.
#   GEECTL_GITEA_TOKEN, or GEECTL_GITEA_TOKEN_FILE (default
#     tests/gitea/.gitea-token, the file provision.sh writes). The
#     token is never printed.
#
# Usage:
#   bash tests/gitea/populate-fixtures.sh
#   GEECTL_GITEA_URL=http://127.0.0.1:3002 bash tests/gitea/populate-fixtures.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE_URL="${GEECTL_GITEA_URL:-http://127.0.0.1:${GITEA_PORT:-3001}}"
# Strip every trailing slash: one would leave `//api/v1/…` paths,
# which 404 and abort loudly — but fail on the guard instead.
while [ "${BASE_URL%/}" != "$BASE_URL" ]; do BASE_URL="${BASE_URL%/}"; done

# Loopback-only: the token goes in an Authorization header over
# plain HTTP, so the instance must be local. Anything else is a
# misconfiguration, not a target. Parse the host properly — a
# prefix match is not enough: `http://127.0.0.1.evil.com` and
# `http://127.0.0.1@evil.com` both start with a loopback literal
# but point at evil.com (the Rust harness guards the same forms;
# see `is_loopback_url` in src/http.rs, shared with the transport
# guard). The base must be bare — no userinfo, path, query, or
# fragment, empty or not — and the host must compare exactly
# after stripping the port, the same bound the Rust harness and
# seed.py enforce.
case "$BASE_URL" in
    http://*) rest="${BASE_URL#http://}" ;;
    *)
        echo "GEECTL_GITEA_URL must be a loopback URL (http://127.0.0.1, http://localhost, or http://[::1])" >&2
        exit 1
        ;;
esac
# A base URL carries no query or fragment: `?x`/`#x` would swallow
# the appended /api/v1/… path (the server would answer the homepage
# instead), and the failure would misdiagnose as a wrong default
# branch. Reject, do not strip — silently rewriting the operator's
# URL would hide the mistake.
case "$rest" in
    *\?*|*#*|*@*|*/*)
        echo "GEECTL_GITEA_URL must be a bare base URL without userinfo, path, query or fragment" >&2
        exit 1
        ;;
esac
host="$rest"
case "$host" in
    \[*\]) ;;                   # bare [::1]
    \[*\]:*) host="${host%%\]:*}]" ;;   # [::1]:3001 -> [::1]
    *) host="${host%%:*}" ;;     # drop :port
esac
case "$host" in
    # DNS is case-insensitive: LOCALHOST is loopback too.
    [Ll][Oo][Cc][Aa][Ll][Hh][Oo][Ss][Tt]|'[::1]') ;;
    127.*)
        # Canonical dotted quad only (127.0.0.0/8, the Rust bound).
        if ! [[ "$host" =~ ^127\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$ ]] \
            || [ "${BASH_REMATCH[1]}" -gt 255 ] \
            || [ "${BASH_REMATCH[2]}" -gt 255 ] \
            || [ "${BASH_REMATCH[3]}" -gt 255 ]; then
            echo "GEECTL_GITEA_URL must be a loopback URL (http://127.0.0.1, http://localhost, or http://[::1])" >&2
            exit 1
        fi
        ;;
    *)
        echo "GEECTL_GITEA_URL must be a loopback URL (http://127.0.0.1, http://localhost, or http://[::1])" >&2
        exit 1
        ;;
esac

if [ -n "${GEECTL_GITEA_TOKEN:-}" ]; then
    TOKEN="$GEECTL_GITEA_TOKEN"
elif [ -n "${GEECTL_GITEA_TOKEN_FILE:-}" ]; then
    if [ ! -r "$GEECTL_GITEA_TOKEN_FILE" ]; then
        echo "GEECTL_GITEA_TOKEN_FILE is set but not readable: $GEECTL_GITEA_TOKEN_FILE" >&2
        exit 1
    fi
    TOKEN="$(cat "$GEECTL_GITEA_TOKEN_FILE")"
elif [ -f "$SCRIPT_DIR/.gitea-token" ]; then
    TOKEN="$(cat "$SCRIPT_DIR/.gitea-token")"
else
    echo "no Gitea token: set GEECTL_GITEA_TOKEN or GEECTL_GITEA_TOKEN_FILE (provision.sh writes tests/gitea/.gitea-token)" >&2
    exit 1
fi
if [ -z "$TOKEN" ]; then
    echo "Gitea token is empty" >&2
    exit 1
fi
# The token rides a 0600 curl config file, never argv
# (ps-visible), and loopback calls never honour proxy variables.
# shellcheck disable=SC1003 # the last alternative is a backslash
case "$TOKEN" in
    *$'\n'*|*'"'*|*'\'*)
        echo "Gitea token carries characters a curl config cannot hold" >&2
        exit 1
        ;;
esac
curl_config="$(mktemp)"
trap 'rm -f "$curl_config"' EXIT
chmod 600 "$curl_config"
printf 'header = "Authorization: token %s"\n' "$TOKEN" >"$curl_config"
auth=(--config "$curl_config" --noproxy '*')

# POST a JSON body; on an HTTP error curl -f exits non-zero and prints
# only its own error line — the response body is suppressed, not
# shown. On success the body is discarded (>/dev/null). The token is
# in the header, never in the body.
post_json() {
    curl --max-time 10 -fsS "${auth[@]}" \
        -H "Content-Type: application/json" \
        -d "$2" "$1" >/dev/null
}

# Status code only, no body: the token is in the header.
org_code="$(curl --max-time 10 -s -o /dev/null -w "%{http_code}" "${auth[@]}" "$BASE_URL/api/v1/orgs/pool")" || org_code=000
if [ "$org_code" = "000" ]; then
    echo "org pool check failed: transport error" >&2
    exit 1
fi
if [ "$org_code" = "200" ]; then
    echo "org pool already exists"
else
    post_json "$BASE_URL/api/v1/orgs" '{"username":"pool"}'
    echo "org pool created"
fi

# Status code only, no body: the token is in the header.
code="$(curl --max-time 10 -s -o /dev/null -w "%{http_code}" "${auth[@]}" "$BASE_URL/api/v1/repos/pool/systemd")" || code=000
if [ "$code" = "000" ]; then
    echo "repo pool/systemd check failed: transport error" >&2
    exit 1
fi
if [ "$code" = "200" ]; then
    # The repo exists: its default branch must be the mirrored one.
    # A repo of the same name with another default branch is a
    # different fixture, not this one.
    body="$(curl --max-time 10 -fsS "${auth[@]}" "$BASE_URL/api/v1/repos/pool/systemd")"
    if grep -q '"default_branch"[[:space:]]*:[[:space:]]*"factory"' <<<"$body"; then
        echo "repo pool/systemd already exists (default branch factory)"
    else
        echo "repo pool/systemd exists with a different default branch; expected factory" >&2
        exit 1
    fi
else
    post_json "$BASE_URL/api/v1/orgs/pool/repos" '{"name":"systemd","private":false,"default_branch":"factory"}'
    echo "repo pool/systemd created (default branch factory)"
fi

echo "Gitea fixtures populated."
