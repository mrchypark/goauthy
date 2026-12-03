#!/bin/sh
# Runs only inside a disposable, network-isolated S3 emulator container.
set -eu
umask 077
[ "$#" -eq 0 ] || { echo 'usage: test-ha-voter-safety.sh' >&2; exit 2; }
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
container=
created=false
cleanup() {
  status=$?
  trap - 0 1 2 15
  if [ "$created" = true ]; then
    owner=$(docker inspect --format '{{index .Config.Labels "goauthy.ha.owner"}}' "$container" 2>/dev/null || true)
    if [ "$owner" = "$container" ]; then
      docker rm -fv "$container" >/dev/null || { echo "cleanup failed: $container" >&2; status=1; }
    else
      echo "container ownership not established: $container" >&2; status=1
    fi
    remaining=$(docker ps -aq --no-trunc --filter "name=^/$container$") || status=1
    [ -z "$remaining" ] || { echo "container remains: $container" >&2; status=1; }
  fi
  rm -rf "$work"
  [ ! -e "$work" ] || { echo "temporary directory remains: $work" >&2; status=1; }
  exit "$status"
}
work=$(mktemp -d "${TMPDIR:-/tmp}/goauthy-ha-safety.XXXXXX")
trap cleanup 0
trap 'exit 130' 2
trap 'exit 143' 1 15
container="goauthy-ha-$(basename "$work")"
token=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
[ "${#token}" -eq 64 ] || { echo 'could not generate fixture token' >&2; exit 1; }
cd "$root"
image='docker.io/floci/floci@sha256:2b60d1b3843084a366cc05d86f089f8e54271b4b62094ea6706831bbea277a00'
docker image inspect "$image" >/dev/null
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -mod=readonly -p 1 -c -o "$work/storage.test" ./internal/storage
# Unique name is registered before creation so interrupted creation can be cleaned.
created=true
docker create --platform linux/arm64 --name "$container" --label "goauthy.ha.owner=$container" --network none "$image" >/dev/null
fixture=$(docker inspect --format '{{.HostConfig.NetworkMode}} {{.Config.Image}} {{index .Config.Labels "goauthy.ha.owner"}}' "$container")
[ "$fixture" = "none $image $container" ] || { echo 'fixture identity mismatch' >&2; exit 1; }
docker cp "$work/storage.test" "$container:/storage.test"
docker start "$container" >/dev/null
# An env flag alone must fail before any SDK call.
if docker exec -e GOAUTHY_HA_ISOLATED_TEST=1 "$container" /storage.test -test.run '^TestHAVoterSafety$' -test.v >"$work/refusal.log" 2>&1; then
  echo 'fixture identity guard accepted an environment flag alone' >&2; exit 1
fi
grep -q 'missing fixture token' "$work/refusal.log" || { cat "$work/refusal.log" >&2; exit 1; }
printf '%s' "$token" > "$work/owner"
docker cp "$work/owner" "$container:/tmp/goauthy-ha-fixture-owner"
docker exec -e GOAUTHY_HA_ISOLATED_TEST=1 -e "GOAUTHY_HA_FIXTURE_TOKEN=$token" "$container" /storage.test -test.run '^TestHAVoterSafety$' -test.v -test.count=1 -test.timeout=110s
echo 'Chaos Mesh: not tested (no isolated installation in this fixture)'
