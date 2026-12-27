#!/bin/sh
# Print the packages for one deterministic race-test shard.
set -eu

case "${1:-}" in
  1|2|3|4) shard=$1 ;;
  *) echo 'usage: race-shards.sh SHARD (1, 2, 3, or 4)' >&2; exit 2 ;;
esac

root=$(CDPATH='' cd "$(dirname "$0")/.." && pwd)
manifest=${RACE_SHARDS_MANIFEST:-"$root/.github/race-shards.tsv"}
[ -r "$manifest" ] || { echo "race shard manifest is not readable: $manifest" >&2; exit 1; }

work=$(mktemp -d)
cleanup() {
  rm -rf "$work"
}
trap cleanup 0
trap 'exit 130' INT
trap 'exit 143' HUP TERM
declared=$work/declared
actual=$work/actual

awk '
  /^#/ || NF == 0 { next }
  NF != 3 { printf "invalid race shard manifest line %d\n", NR > "/dev/stderr"; exit 1 }
  $1 != "." && $1 !~ /^\.\// { printf "invalid package at manifest line %d: %s\n", NR, $1 > "/dev/stderr"; exit 1 }
  $2 !~ /^[1234]$/ { printf "invalid shard at manifest line %d: %s\n", NR, $2 > "/dev/stderr"; exit 1 }
  $3 !~ /^[0-9]+([.][0-9]+)?$/ { printf "invalid duration at manifest line %d: %s\n", NR, $3 > "/dev/stderr"; exit 1 }
  { if (++seen[$1] != 1) { printf "duplicate package in race shard manifest: %s\n", $1 > "/dev/stderr"; exit 1 }; count++; print $1 }
  END { if (count == 0) { print "empty race shard manifest" > "/dev/stderr"; exit 1 } }
' "$manifest" >"$declared"
LC_ALL=C sort -u -o "$declared" "$declared"

cd "$root"
module=$(go list -m -f '{{.Path}}')
go list ./... > "$work/packages"
awk -v module="$module" '
  $0 == module { print "."; next }
  index($0, module "/") == 1 { print "." substr($0, length(module) + 1); next }
  { printf "package is outside module %s: %s\n", module, $0 > "/dev/stderr"; exit 1 }
' "$work/packages" >"$actual"
LC_ALL=C sort -u -o "$actual" "$actual"

missing=$(comm -23 "$actual" "$declared")
unknown=$(comm -13 "$actual" "$declared")
if [ -n "$missing" ] || [ -n "$unknown" ]; then
  [ -z "$missing" ] || { printf 'packages missing from race shard manifest:\n%s\n' "$missing" >&2; }
  [ -z "$unknown" ] || { printf 'packages not returned by go list ./...:\n%s\n' "$unknown" >&2; }
  exit 1
fi

awk -v shard="$shard" '!/^#/ && NF && $2 == shard { print $3 "\t" $1 }' "$manifest" \
  | LC_ALL=C sort -k1,1nr -k2,2 | cut -f2
