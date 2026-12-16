#!/bin/sh
set -eu
umask 077
export GOWORK=off GOENV=off CGO_ENABLED=0
cd "$(dirname "$0")/.."
mkdir -p "${1:?output directory required}"
out=$(cd "$1" && pwd)
test -z "$(ls -A "$out")" || { echo "use an empty output directory" >&2; exit 1; }
cp go.mod "$out/v2.mod"
cp go.sum "$out/v2.sum"
go mod edit -modfile="$out/v2.mod" -require=github.com/mrchypark/rhiza@v0.30.3 -require=github.com/mrchypark/latticedb-go@v0.17.0 -require=github.com/ncruces/go-sqlite3@v0.35.3 -droprequire=github.com/ncruces/go-sqlite3-wasm/v6
go build -mod=mod -modfile="$out/v2.mod" -trimpath -o "$out/goauthy-migrate-v2" ./cmd/goauthy-migrate
if command -v sha256sum >/dev/null; then digest=$(sha256sum "$out/goauthy-migrate-v2"); else digest=$(shasum -a 256 "$out/goauthy-migrate-v2"); fi
go build -mod=readonly -trimpath -ldflags "-X main.exporterSHA256=${digest%% *}" -o "$out/goauthy-migrate" ./cmd/goauthy-migrate
