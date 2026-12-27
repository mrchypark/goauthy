#!/bin/sh
# Check shard validation with a fake, small Go package list.
set -eu

root=$(CDPATH='' cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
cleanup() {
  rm -rf "$work"
}
trap cleanup 0
trap 'exit 130' INT
trap 'exit 143' HUP TERM
mkdir "$work/bin"
printf '%s\n' '#!/bin/sh' 'case "$1,$2" in' 'list,-m) printf "%s\\n" example.test ;;' 'list,./...) printf "%s\\n" "$FAKE_GO_LIST"; exit "${FAKE_GO_STATUS:-0}" ;;' '*) exit 2 ;;' 'esac' >"$work/bin/go"
chmod +x "$work/bin/go"

check_failure() {
  if RACE_SHARDS_MANIFEST="$1" FAKE_GO_LIST="$2" PATH="$work/bin:$PATH" sh "$root/scripts/race-shards.sh" 1 >/dev/null 2>&1; then
    echo "accepted invalid manifest: $1" >&2
    exit 1
  fi
}

manifest=$work/manifest.tsv
printf '%s\n' '# package shard measured_seconds' './alpha 1 3.0' './beta 2 2.0' './gamma 3 1.0' >"$manifest"
output=$(RACE_SHARDS_MANIFEST="$manifest" FAKE_GO_LIST='example.test/alpha
example.test/beta
example.test/gamma' PATH="$work/bin:$PATH" sh "$root/scripts/race-shards.sh" 2)
[ "$output" = ./beta ] || { echo "unexpected shard output: $output" >&2; exit 1; }

printf '%s\n' './alpha 1 3.0' './alpha 2 2.0' './gamma 3 1.0' >"$manifest"
check_failure "$manifest" 'example.test/alpha
example.test/beta
example.test/gamma'
printf '%s\n' './alpha 1 3.0' './beta 2 2.0' >"$manifest"
check_failure "$manifest" 'example.test/alpha
example.test/beta
example.test/gamma'
printf '%s\n' './alpha 1 3.0' './beta 2 2.0' './gamma 3 1.0' './unknown 1 0' >"$manifest"
check_failure "$manifest" 'example.test/alpha
example.test/beta
example.test/gamma'


printf '%s\n' '. 1 0' './alpha 2 3.0' './beta 3 2.0' > "$manifest"
output=$(RACE_SHARDS_MANIFEST="$manifest" FAKE_GO_LIST='example.test
example.test/alpha
example.test/beta' PATH="$work/bin:$PATH" sh "$root/scripts/race-shards.sh" 1)
[ "$output" = . ] || exit 1
printf '%s\n' './cmd/goauthy 4 1.0' > "$manifest"
output=$(RACE_SHARDS_MANIFEST="$manifest" FAKE_GO_LIST='example.test/cmd/goauthy' PATH="$work/bin:$PATH" sh "$root/scripts/race-shards.sh" 4)
[ "$output" = ./cmd/goauthy ] || exit 1

FAKE_GO_STATUS=1 check_failure "$manifest" 'example.test
example.test/alpha
example.test/beta'

echo 'race shard manifest validation passed'
