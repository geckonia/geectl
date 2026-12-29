#!/usr/bin/env bash
# Guard fixtures for provision-fixture.sh: a non-loopback or
# non-bare GEECTL_LIVE_URL, and a non-numeric timeout, refuse
# before any compose probe or curl. No containers, no network.
set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
failures=0
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
# A compose stub that records any invocation: a guard refusal
# must happen before the backend probe, so the marker must stay
# absent through every refusal case below.
compose_stub="$tmp/compose-stub"
compose_marker="$tmp/compose-probed"
cat >"$compose_stub" <<EOF
#!/bin/sh
printf '%s\n' "\$*" >>"$compose_marker"
exit 42
EOF
chmod +x "$compose_stub"
# Stub runtimes at the front of PATH too: when the compose stub
# probe fails, provision-fixture probes the other engine by its
# literal name (`podman compose`), which must never reach a real
# runtime from this fixture.
mkdir "$tmp/bin"
for runtime in docker podman; do
    cat >"$tmp/bin/$runtime" <<EOF
#!/bin/sh
printf '%s %s\n' "$runtime" "\$*" >>"$compose_marker"
exit 42
EOF
    chmod +x "$tmp/bin/$runtime"
done
expect_refuse() {
    local label="$1"; shift
    local out rc
    # Isolated environment: ambient FIXTURE_*/COMPOSE/credential
    # state cannot change which guard fires or reach a real stack.
    out="$(env -i PATH="$tmp/bin:$PATH" HOME="$tmp" TMPDIR="$tmp" \
        COMPOSE="$compose_stub" "$@" \
        bash "$SCRIPT_DIR/provision-fixture.sh" 2>&1)" && rc=0 || rc=$?
    if [ "$rc" -eq 0 ]; then
        echo "FAIL $label: exited 0" >&2; failures=$((failures + 1)); return
    fi
    case "$out" in
        *"GEECTL_LIVE_URL must"*|*"GEECTL_LIVE_URL host is not loopback"*|*"must be a number"*) ;;
        *) echo "FAIL $label: refused for the wrong reason: $out" >&2
           failures=$((failures + 1)) ;;
    esac
    case "$out" in
        *$'\n'PWNED$'\n'*|PWNED$'\n'*) echo "FAIL $label: timeout arithmetic executed" >&2
                 failures=$((failures + 1)) ;;
    esac
    if [ -e "$compose_marker" ]; then
        echo "FAIL $label: compose probe ran before refusal" >&2
        failures=$((failures + 1))
    fi
    echo "ok $label"
}
for url in \
    "https://api.opensuse.org" \
    "https://127.0.0.1:3000" \
    "http://user:pass@127.0.0.1:3000" \
    "http://@127.0.0.1:3000" \
    "http://127.0.0.1:3000/path" \
    "http://127.0.0.1:3000?" \
    "http://127.0.0.1:3000#" \
    "http://127.0.0.1:99999" \
    "http://127.0.0.1" \
    "http://192.0.2.1:3000" \
    "http://127.0.0.999:3000" \
    "HTTP://127.0.0.1:3000"; do
    expect_refuse "url $url" GEECTL_LIVE_URL="$url"
done
# shellcheck disable=SC2016 # the injection spellings are literal
expect_refuse "poll timeout injection" \
    GEECTL_LIVE_URL="http://127.0.0.1:3000" \
    FIXTURE_POLL_TIMEOUT_SECONDS='a[$(echo PWNED >&2)]'
# shellcheck disable=SC2016 # the injection spelling is literal
expect_refuse "dod timeout injection" \
    GEECTL_LIVE_URL="http://127.0.0.1:3000" \
    FIXTURE_DOD_RECHECK_TIMEOUT_SECONDS='a[$(echo PWNED >&2)]'
# Short non-numeric timeouts: the length bound alone cannot be
# what refuses these.
expect_refuse "poll timeout short non-numeric" \
    GEECTL_LIVE_URL="http://127.0.0.1:3000" \
    FIXTURE_POLL_TIMEOUT_SECONDS='12x'
expect_refuse "dod timeout short non-numeric" \
    GEECTL_LIVE_URL="http://127.0.0.1:3000" \
    FIXTURE_DOD_RECHECK_TIMEOUT_SECONDS='x'
# Uppercase LOCALHOST is loopback (DNS is case-insensitive, the
# Rust harness bound): validation passes and the run reaches
# the compose backend probe, where the stub stops it.
out="$(env -i PATH="$tmp/bin:$PATH" HOME="$tmp" TMPDIR="$tmp" \
    COMPOSE="$compose_stub" GEECTL_LIVE_URL="http://LOCALHOST:3000" \
    bash "$SCRIPT_DIR/provision-fixture.sh" 2>&1)" && rc=0 || rc=$?
if [ "$rc" -eq 0 ]; then
    echo "FAIL uppercase localhost: exited 0 against compose stub" >&2
    failures=$((failures + 1))
fi
case "$out" in
    *"host is not loopback"*)
        echo "FAIL uppercase localhost refused as non-loopback: $out" >&2
        failures=$((failures + 1)) ;;
esac
if [ ! -e "$compose_marker" ]; then
    echo "FAIL uppercase localhost never reached compose probe: $out" >&2
    failures=$((failures + 1))
fi
echo "ok uppercase localhost reaches compose probe"
if [ "$failures" -ne 0 ]; then
    echo "$failures fixture guard failure(s)" >&2
    exit 1
fi
echo "provision-fixture guards ok"
