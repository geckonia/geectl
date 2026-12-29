#!/usr/bin/env bash
# Create the local-build e2e fixture on the provisioned local OBS instance.
#
# What it does:
#   1. Creates the `geectl:e2e` project with a `standard` repository
#      backed by a download-on-demand repository (the Tumbleweed OSS
#      repository), so the scheduler can resolve the base-system dep
#      set for the fixture package.
#   2. Creates the `geectl-e2e-hello` package: a file upload into a package
#      that has no `_meta` yet answers 404, so the package is
#      created before its sources are uploaded.
#   3. Uploads the Tumbleweed build configuration as the project's
#      `_config`: without it the scheduler reports "bad build
#      configuration, no build type defined or detected", because the
#      build type is guessed from the config's `Preinstall: rpm`.
#      The config also defines the base-system dependency closure.
#   4. Uploads the fixture spec as the `geectl-e2e-hello` package's source.
#   5. Waits for the download-on-demand daemon to recheck this
#      repository (a forced recheck, proved by the freshness cookie
#      passing the fixture creation marker taken from the backend
#      clock, or advancing past its pre-creation value), so the
#      buildinfo poll below never resolves from a payload the
#      daemon has not revalidated since the fixture was created.
#   6. Polls the buildinfo until the scheduler resolves it (no
#      `<error>`, at least one `<bdep>`): the first resolution waits
#      on the download-on-demand daemon fetching the repository
#      metadata. The daemon fetches metadata only, never the base
#      RPMs: at download time a binary whose direct download 404s
#      is warmed by asking the server for its versions, which makes
#      the server fetch it, and the download is retried once.
#
# The instance's bootstrap admin credentials (the OBS development
# defaults, ephemeral, never a real credential) authenticate the
# calls. Usage:
#   GEECTL_LIVE_URL=http://127.0.0.1:3000 bash tests/local_build_e2e/provision-fixture.sh
set -euo pipefail

: "${GEECTL_LIVE_URL:?GEECTL_LIVE_URL must be set to the local OBS instance base URL}"
BASE_URL="$GEECTL_LIVE_URL"
# Local instances only, validated before the backend probe and
# any curl: the same bare-http loopback bound seed.py and the
# Rust harness enforce. A production or otherwise foreign base
# refuses here instead of receiving authenticated fixture PUTs.
# The raw spelling is judged: empty userinfo/query/fragment and
# an uppercase scheme refuse, as does a path.
validate_loopback_base() {
    local url="$1" rest host port octet
    while [ "${url%/}" != "$url" ]; do url="${url%/}"; done
    case "$url" in
        http://*) ;;
        *)
            echo "GEECTL_LIVE_URL must be a bare http:// loopback base URL (http://127.0.0.1:3000); got '$1'" >&2
            exit 1
            ;;
    esac
    case "$url" in
        *@*|*'?'*|*'#'*|*' '*)
            echo "GEECTL_LIVE_URL must be a bare http:// loopback base URL (no userinfo, path, query, or fragment); got '$1'" >&2
            exit 1
            ;;
    esac
    rest="${url#http://}"
    case "$rest" in
        */*)
            echo "GEECTL_LIVE_URL must be a bare http:// loopback base URL (no userinfo, path, query, or fragment); got '$1'" >&2
            exit 1
            ;;
    esac
    case "$rest" in
        '[::1]:'*) host="::1"; port="${rest#'[::1]:'}" ;;
        *:*)
            host="${rest%:*}"
            port="${rest##*:}"
            case "$host" in
                *:*)
                    echo "GEECTL_LIVE_URL must be a bare http:// loopback base URL; got '$1'" >&2
                    exit 1
                    ;;
            esac
            ;;
        *)
            echo "GEECTL_LIVE_URL must carry an explicit port; got '$1'" >&2
            exit 1
            ;;
    esac
    case "$port" in
        ''|*[!0-9]*)
            echo "GEECTL_LIVE_URL port must be a number (1-65535); got '$1'" >&2
            exit 1
            ;;
    esac
    if [ "${#port}" -gt 5 ] || [ "$((10#$port))" -lt 1 ] || [ "$((10#$port))" -gt 65535 ]; then
        echo "GEECTL_LIVE_URL port must be a number (1-65535); got '$1'" >&2
        exit 1
    fi
    case "$host" in
        # DNS is case-insensitive: LOCALHOST is loopback too
        # (the Rust harness bound).
        [Ll][Oo][Cc][Aa][Ll][Hh][Oo][Ss][Tt]|::1) ;;
        127.*)
            # Canonical dotted quad only: decimal octets without
            # leading zeros, each at most 255 (127.0.0.0/8).
            if ! [[ "$host" =~ ^127\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$ ]]; then
                echo "GEECTL_LIVE_URL host is not loopback; got '$1'" >&2
                exit 1
            fi
            for octet in "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}"; do
                if [ "$octet" -gt 255 ]; then
                    echo "GEECTL_LIVE_URL host is not loopback; got '$1'" >&2
                    exit 1
                fi
            done
            ;;
        *)
            echo "GEECTL_LIVE_URL host is not loopback; got '$1'" >&2
            exit 1
            ;;
    esac
    printf '%s\n' "$url"
}
BASE_URL="$(validate_loopback_base "$BASE_URL")"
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

ADMIN_USER="${GEECTL_LIVE_OBS_USERNAME:-Admin}"
ADMIN_PASS="${GEECTL_LIVE_OBS_PASSWORD:-opensuse}"
PROJECT="geectl:e2e"
REPO="standard"
PACKAGE="geectl-e2e-hello"
# The fixture repository covers the runner's arch: the test builds for
# the host arch, so the two agree by construction.
ARCH="${FIXTURE_ARCH:-$(uname -m)}"
# The arch flows into the project `_meta` XML, the cookie path,
# and `sh -c` inside the backend container below, so it must be
# a bare arch name: anything else (a slash, a space, a shell
# metacharacter) would escape the intended path.
case "$ARCH" in
    ''|*[!A-Za-z0-9_]*)
        echo "ARCH must match ^[A-Za-z0-9_]+$: got '$ARCH'" >&2
        exit 1
        ;;
esac
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
# The download-on-demand daemon retries a failed repository fetch
# after 600s, so the poll outlasts one failed fetch plus its retry.
POLL_TIMEOUT_SECONDS="$(validate_timeout_seconds FIXTURE_POLL_TIMEOUT_SECONDS "${FIXTURE_POLL_TIMEOUT_SECONDS:-900}")"
# Validated here, before the backend probe, not at the wait below.
DOD_RECHECK_TIMEOUT_SECONDS="$(validate_timeout_seconds FIXTURE_DOD_RECHECK_TIMEOUT_SECONDS "${FIXTURE_DOD_RECHECK_TIMEOUT_SECONDS:-1200}")"
# Compose command resolution (see tests/live/compose-engine.sh):
# an explicit COMPOSE wins; otherwise reuse the engine provision
# recorded for this project, so the fixture execs into the backend
# that serves the API it curls; only with no record does the probe
# run (engine-backed, preferring podman when it answers). CI pins
# `docker compose` in local-build-e2e.yml, so it never depends on
# the runner image's toolset. This mirrors tests/live/provision.sh,
# so the two scripts pick the same engine.
# shellcheck source=../live/compose-engine.sh
. "$REPO_ROOT/tests/live/compose-engine.sh"
compose_file="$REPO_ROOT/tests/live/docker-compose.yml"
if [ -z "${COMPOSE:-}" ]; then
    recorded="$(recorded_compose_engine "$REPO_ROOT/tests/live" || true)"
    if [ -n "$recorded" ]; then
        COMPOSE="$recorded"
    else
        COMPOSE="$(resolve_compose_command "$compose_file")"
    fi
fi

# Credentials ride a 0600 curl config file, never argv (ps-visible),
# and loopback calls never honour proxy environment variables.
case "$ADMIN_USER$ADMIN_PASS" in
    *$'\n'*)
        echo "GEECTL_LIVE_OBS_USERNAME/PASSWORD must not contain a newline" >&2
        exit 1
        ;;
esac
curl_config="$(mktemp)"
body_file=""
trap 'rm -f "$curl_config" ${body_file:+"$body_file"}' EXIT
chmod 600 "$curl_config"
curl_escape() {
    local value="$1"
    value="${value//\\/\\\\}"
    value="${value//\"/\\\"}"
    printf '%s' "$value"
}
printf 'user = "%s:%s"\n' "$(curl_escape "$ADMIN_USER")" "$(curl_escape "$ADMIN_PASS")" >"$curl_config"
auth=(--config "$curl_config" --noproxy '*')
dod_cookie="/srv/obs/build/$PROJECT/$REPO/$ARCH/:full/doddata.cookie"
# The recheck marker is taken from the backend clock, the same
# clock that writes the cookie: the host clock can skew against
# the container clock (macOS rootless), which false-passes a stale
# cookie or false-fails a real recheck. The marker is set before
# the fixture exists: the daemon checks the repository within
# seconds of the scheduler registering it, which can be before
# this wait starts. The cookie can only be written by a check of
# this repository, and the repository only exists once the fixture
# creates it, so a pre-creation marker still proves a
# post-creation recheck. The cookie value before the fixture
# exists is captured alongside it: a recheck proves itself by
# advancing that value, which also covers a recheck landing in
# the same second as the marker.
# Verify the target before acting: the fixture curls the API at
# $BASE_URL but execs into the backend through $COMPOSE, so the
# backend container must be the one serving that API. If it is not
# on this engine, check the other one: a backend there means the
# stack was provisioned under a different engine, and writing
# recheck markers into it while curling this API would corrupt the
# wrong stack's state. Refuse loudly either way instead of timing
# out on a marker that never lands. The check is an exec probe
# (compose_service_running), not a container listing: `ps -q
# backend` is rejected by podman-compose, and `ps -q` lists stopped
# containers there too, so a listing cannot prove the backend is up
# — the old listing check refused every run under podman-compose
# even with a running backend.
if ! compose_service_running "$COMPOSE" "$compose_file" backend; then
    other="$(other_engine_command "$COMPOSE")"
    if compose_service_running "$other" "$compose_file" backend; then
        echo "backend container for project ${COMPOSE_PROJECT_NAME:-live} runs on $other, not on $COMPOSE; the stack was provisioned under a different engine — set COMPOSE to the engine that provisioned it (e.g. COMPOSE=\"$other\")" >&2
        exit 1
    fi
    echo "backend container for project ${COMPOSE_PROJECT_NAME:-live} is not running on $COMPOSE; provision the stack first" >&2
    exit 1
fi

created_at="$($COMPOSE -f "$compose_file" exec -T backend date +%s)"
cookie_before="$($COMPOSE -f "$compose_file" exec -T backend cat "$dod_cookie" 2>/dev/null | awk '{print $1}' || true)"

echo "Creating fixture project $PROJECT on $BASE_URL ..."
curl --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/xml' \
    --data-binary @- "$BASE_URL/source/$PROJECT/_meta" <<XML
<project name="geectl:e2e">
  <title>geectl local-build e2e fixture</title>
  <description>Fixture project for the local-build end-to-end job: a download-on-demand repository backed by the Tumbleweed OSS repository, so the scheduler can resolve the base-system dep set for the fixture package without any real OBS credential.</description>
  <repository name="standard">
    <download arch="$ARCH" url="https://download.opensuse.org/tumbleweed/repo/oss/" repotype="rpmmd"/>
    <arch>$ARCH</arch>
  </repository>
</project>
XML

echo "Creating fixture package $PACKAGE ..."
curl --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/xml' \
    --data-binary @- "$BASE_URL/source/$PROJECT/$PACKAGE/_meta" <<XML
<package name="$PACKAGE" project="$PROJECT"><title>geectl local-build e2e fixture package</title><description>Fixture package for the local-build end-to-end job.</description></package>
XML

echo "Uploading fixture project config ..."
curl --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/octet-stream' --data-binary @"$SCRIPT_DIR/tumbleweed.conf" \
    "$BASE_URL/source/$PROJECT/_config"

echo "Uploading fixture spec as package $PACKAGE ..."
# application/octet-stream: without an explicit content type curl
# sends application/x-www-form-urlencoded, and Rack then parses the
# spec body as a form and rejects its `%` macros as invalid
# %-encoding before the controller reads the file.
curl --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/octet-stream' --data-binary @"$SCRIPT_DIR/geectl-e2e-hello.spec" \
    "$BASE_URL/source/$PROJECT/$PACKAGE/geectl-e2e-hello.spec"

# Wait for the download-on-demand daemon to recheck this repository
# before the buildinfo poll runs: the scheduler reads the restored
# payload (when the workflow restored the cache) on its first scan,
# so without this wait the buildinfo could resolve from a payload
# the daemon has not yet revalidated against the live repository.
# The wait forces a recheck and proves one ran after this fixture
# was created:
#   - a `.recheck` file in the daemon's dods directory forces a
#     recheck of the matching repository on the daemon's next scan
#     (it is consumed by the scan, so it is rewritten every poll);
#   - the recheck updates the `doddata.cookie` timestamp whether it
#     succeeds or fails, so the cookie passing the fixture creation
#     marker proves a recheck ran, not that it succeeded: a failed
#     recheck leaves the last-known-good payload and the daemon
#     retries on its own schedule. The cookie also proves the
#     recheck by advancing past its pre-creation value, which
#     covers a recheck landing in the same second as the marker
#     (the strict `>` alone would miss it) and a backend clock
#     that skews against the host.
# The daemon scans at most 10s after the scheduler registers the
# repository, and the first metadata fetch takes minutes at most.
echo "Waiting for the download-on-demand daemon to recheck $PROJECT/$REPO ..."
deadline=$((SECONDS + DOD_RECHECK_TIMEOUT_SECONDS))
while true; do
    # Force the recheck (rewritten: the daemon consumes the file on
    # its next scan, which may run before the scheduler registered
    # this repository).
    printf '%s\n' "$PROJECT/$REPO" | $COMPOSE -f "$compose_file" exec -T backend tee /srv/obs/dods/geectl-e2e.recheck >/dev/null 2>&1 || true
    cookie_epoch="$($COMPOSE -f "$compose_file" exec -T backend cat "$dod_cookie" 2>/dev/null | awk '{print $1}' || true)"
    if [ -n "$cookie_epoch" ] && { [ "$cookie_epoch" -gt "$created_at" ] 2>/dev/null || [ "$cookie_epoch" != "$cookie_before" ]; }; then
        echo "Download-on-demand daemon rechecked $PROJECT/$REPO."
        break
    fi
    if [ "$SECONDS" -ge "$deadline" ]; then
        echo "download-on-demand daemon did not recheck $PROJECT/$REPO within ${DOD_RECHECK_TIMEOUT_SECONDS}s" >&2
        # The daemon rescans only on startup or when the scheduler
        # registers the repository (doddata file plus `.changed` in
        # the dods directory), so show the scheduler's state
        # alongside the daemon log. Never let the diagnostics mask
        # the failure.
        echo "--- fixture diagnostics (backend container) ---" >&2
        $COMPOSE -f "$compose_file" exec -T backend sh -c 'ps aux | grep "[b]s_sched" || echo "scheduler process not running"' >&2 || true
        $COMPOSE -f "$compose_file" exec -T backend sh -c 'tail -40 /srv/obs/log/scheduler_x86_64.crit.log 2>&1' >&2 || true
        $COMPOSE -f "$compose_file" exec -T backend sh -c 'ls -la /srv/obs/dods/ 2>&1' >&2 || true
        $COMPOSE -f "$compose_file" exec -T backend sh -c "ls -lad /srv/obs/build/$PROJECT/$REPO/$ARCH/ 2>&1" >&2 || true
        $COMPOSE -f "$compose_file" exec -T backend sh -c "ls -lad /srv/obs/dod-cache 2>&1" >&2 || true
        $COMPOSE -f "$compose_file" exec -T backend sh -c "ls /srv/obs/build/$PROJECT/$REPO/$ARCH/:full/ 2>&1 | head -20" >&2 || true
        $COMPOSE -f "$compose_file" exec -T backend sh -c "cat /srv/obs/build/$PROJECT/$REPO/$ARCH/:full/doddata.cookie 2>&1" >&2 || true
        $COMPOSE -f "$compose_file" exec -T backend sh -c 'tail -40 /srv/obs/log/bs_dodup.log 2>&1' >&2 || true
        $COMPOSE -f "$compose_file" logs backend --tail 300 2>&1 | grep -iE 'sched|dod' | tail -40 >&2 || true
        exit 1
    fi
    sleep 10
done

echo "Waiting for the buildinfo to resolve ..."
buildinfo_url="$BASE_URL/build/$PROJECT/$REPO/$ARCH/$PACKAGE/_buildinfo"
deadline=$((SECONDS + POLL_TIMEOUT_SECONDS))
body_file="$(mktemp)"
attempt=0
while true; do
    attempt=$((attempt + 1))
    # 404: the scheduler has not registered the package yet.
    # 000/429/5xx are transient. Other statuses fail fast.
    http_code="$(curl -sS --connect-timeout 5 --max-time 30 -o "$body_file" -w '%{http_code}' "${auth[@]}" "$buildinfo_url")" || http_code=000
    case "$http_code" in
        200|404|000|429|5??) ;;
        *)
            echo "buildinfo request failed with HTTP $http_code:" >&2
            cat "$body_file" >&2
            exit 1
            ;;
    esac
    last_body="$(cat "$body_file")"
    if [ "$http_code" = "200" ] && [ -n "$last_body" ] \
        && ! grep -q '<error>' <<<"$last_body" \
        && grep -q '<bdep' <<<"$last_body"; then
        echo "Buildinfo resolved after $attempt poll(s): $(printf '%s' "$last_body" | grep -o '<bdep' | wc -l) deps."
        break
    fi
    if [ "$SECONDS" -ge "$deadline" ]; then
        echo "buildinfo did not resolve within ${POLL_TIMEOUT_SECONDS}s" >&2
        echo "last buildinfo body:" >&2
        printf '%s\n' "$last_body" >&2
        # The failure is in the instance, not the fixture: show what
        # the download-on-demand daemon did, so the next run does not
        # have to guess. Never let the diagnostics mask the failure.
        compose_file="$REPO_ROOT/tests/live/docker-compose.yml"
        if [ -f "$compose_file" ]; then
            echo "--- fixture diagnostics (backend container) ---" >&2
            $COMPOSE -f "$compose_file" exec -T backend sh -c 'ps aux | grep "[b]s_dodup" || echo "dodup process not running"' >&2 || true
            $COMPOSE -f "$compose_file" exec -T backend sh -c 'ls -la /srv/obs/dods/ 2>&1' >&2 || true
            $COMPOSE -f "$compose_file" exec -T backend sh -c "ls -lad /srv/obs/build/$PROJECT/$REPO/$ARCH/ 2>&1" >&2 || true
            $COMPOSE -f "$compose_file" exec -T backend sh -c "ls -lad /srv/obs/dod-cache 2>&1" >&2 || true
            $COMPOSE -f "$compose_file" exec -T backend sh -c "ls /srv/obs/build/$PROJECT/$REPO/$ARCH/:full/ 2>&1 | head -20" >&2 || true
            $COMPOSE -f "$compose_file" exec -T backend sh -c 'tail -40 /srv/obs/log/bs_dodup.log 2>&1' >&2 || true
        fi
        exit 1
    fi
    if [ $((attempt % 6)) -eq 0 ]; then
        echo "still waiting for the buildinfo ($attempt polls) ..."
    fi
    sleep 10
done

echo "Checking the buildconfig ..."
curl --fail-with-body -sS "${auth[@]}" "$BASE_URL/build/$PROJECT/$REPO/_buildconfig" -o /dev/null
echo "Fixture project $PROJECT is ready."
