#!/usr/bin/env bash
# Starts a throwaway Kolimi server and runs the desktop live E2E test.
#
# Builds the server and sync CLI, creates isolated accounts and a temporary
# E2EE identity for the second account, runs the ignored live test with an
# isolated config directory, then stops the server and removes all temp
# data. Everything the test touches lives under $WORK or the server's temp
# data directory.
set -euo pipefail

cd "$(dirname "$0")/.."

PORT="${KOLIMI_LIVE_PORT:-18092}"
BASE="http://localhost:$PORT"
ADMIN_USER="${KOLIMI_LIVE_USER:-live-admin}"
ADMIN_PASS="${KOLIMI_LIVE_PASSWORD:-live-admin-pass-123}"
BOB_USER="${KOLIMI_LIVE_SECOND_USER:-live-bob}"
BOB_PASS="${KOLIMI_LIVE_SECOND_PASSWORD:-live-bob-pass-123}"
BOB_E2EE_PASS="${KOLIMI_LIVE_SECOND_E2EE_PASSWORD:-live-bob-e2ee-pass-123}"

DATA="$(mktemp -d)"
WORK="$(mktemp -d)"
LOG="$WORK/server.log"
SERVER_PID=""

cleanup() {
    status=$?
    if [ -n "$SERVER_PID" ]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    if [ "$status" -ne 0 ] && [ -f "$LOG" ]; then
        printf '\n--- server log (tail) ---\n' >&2
        tail -80 "$LOG" >&2 || true
    fi
    rm -rf "$DATA" "$WORK"
    exit "$status"
}
trap cleanup EXIT INT TERM

fail() {
    printf 'desktop-live: %s\n' "$*" >&2
    exit 1
}

printf 'building kolimi-server and kolimi-sync\n'
cargo build --quiet --locked -p kolimi-server -p kolimi-sync

SERVER=./target/debug/kolimi-server
SYNC=./target/debug/kolimi-sync
[ -x "$SERVER" ] || fail "missing $SERVER"
[ -x "$SYNC" ] || fail "missing $SYNC"

printf 'starting throwaway server on %s\n' "$BASE"
KOLIMI_DATA="$DATA" KOLIMI_ORIGIN="$BASE" KOLIMI_SECURE_COOKIES=false \
    KOLIMI_AUTH_RATE_LIMIT=5000 \
    "$SERVER" serve --bind "127.0.0.1:$PORT" >"$LOG" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 200); do
    if curl -fsS -m 2 "$BASE/healthz" >/dev/null 2>&1; then
        break
    fi
    sleep 0.1
done
curl -fsS -m 2 "$BASE/healthz" >/dev/null || fail "server did not come up"

printf '%s\n' "$ADMIN_PASS" | KOLIMI_DATA="$DATA" \
    "$SERVER" user add "$ADMIN_USER" --admin --password-stdin >/dev/null
printf '%s\n' "$BOB_PASS" | KOLIMI_DATA="$DATA" \
    "$SERVER" user add "$BOB_USER" --password-stdin >/dev/null

mkdir -p "$WORK/bob"
KOLIMI_E2EE_PASSPHRASE="$BOB_E2EE_PASS" "$SYNC" \
    --server "$BASE" --user "$BOB_USER" --password "$BOB_PASS" \
    --local "$WORK/bob" --e2ee-setup >/dev/null

printf 'running desktop live E2E test\n'
mkdir -p "$WORK/home" "$WORK/config"
env \
    KOLIMI_LIVE_SERVER="$BASE" \
    KOLIMI_LIVE_USER="$ADMIN_USER" \
    KOLIMI_LIVE_PASSWORD="$ADMIN_PASS" \
    KOLIMI_LIVE_SECOND_USER="$BOB_USER" \
    KOLIMI_LIVE_SECOND_PASSWORD="$BOB_PASS" \
    KOLIMI_LIVE_SECOND_E2EE_PASSWORD="$BOB_E2EE_PASS" \
    DBUS_SESSION_BUS_ADDRESS="unix:path=$WORK/no-session-bus" \
    cargo test --locked --manifest-path apps/kolimi-desktop/Cargo.toml \
        --test live -- --ignored --nocapture --test-threads=1

printf 'desktop live E2E passed\n'
