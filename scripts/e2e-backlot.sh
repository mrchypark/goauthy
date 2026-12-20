#!/bin/sh
set -eu

BACKLOT_BIN="${BACKLOT_BIN:-backlot}"
command -v "$BACKLOT_BIN" >/dev/null 2>&1 || {
	echo "backlot CLI not found on PATH (install with: pip install backlot, or set BACKLOT_BIN)" >&2
	exit 1
}

PORT="${BACKLOT_PORT:-18765}"
DATA_DIR="$(mktemp -d "${TMPDIR:-/tmp}/goauthy-backlot.XXXXXX")"
PID=""
cleanup() {
	if [ -n "$PID" ]; then
		kill "$PID" >/dev/null 2>&1 || true
		wait "$PID" >/dev/null 2>&1 || true
	fi
	rm -rf "$DATA_DIR"
}
trap cleanup EXIT

BACKLOT_DATA_DIR="$DATA_DIR" BACKLOT_TELEMETRY=0 "$BACKLOT_BIN" import --bundled
BACKLOT_DATA_DIR="$DATA_DIR" BACKLOT_TELEMETRY=0 "$BACKLOT_BIN" serve --host 127.0.0.1 --port "$PORT" &
PID=$!

i=0
while [ "$i" -lt 40 ]; do
	if curl -sf "http://127.0.0.1:${PORT}/_meta/users" >/dev/null 2>&1; then
		break
	fi
	i=$((i + 1))
	sleep 0.25
done
curl -sf "http://127.0.0.1:${PORT}/_meta/users" >/dev/null

GOAUTHY_BACKLOT_URL="http://127.0.0.1:${PORT}" go test -race -v -count=1 -run TestBacklot ./internal/saas
