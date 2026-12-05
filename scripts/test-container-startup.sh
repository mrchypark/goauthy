#!/bin/sh
# Exercise the image's default user and /tmp with fresh, disposable state.
set -eu

if [ "$#" -ne 1 ]; then
  printf 'usage: %s IMAGE\n' "$0" >&2
  exit 2
fi
image=$1
work=$(mktemp -d "${TMPDIR:-/tmp}/goauthy-container-smoke.XXXXXXXX")
chmod 700 "$work"
container="goauthy-startup-smoke-$(openssl rand -hex 12)"
created=false
cleanup() {
  result=$?
  trap - 0
  if [ "$created" = true ] && ! docker rm -f "$container" >/dev/null 2>&1; then
    printf 'could not remove test container %s\n' "$container" >&2
    result=1
  fi
  rm -rf "$work"
  exit "$result"
}
trap cleanup 0
trap 'exit 130' INT
trap 'exit 143' TERM
fail() { printf 'container startup smoke check failed: %s\n' "$1" >&2; exit 1; }

image_user=$(docker image inspect --format '{{.Config.User}}' "$image")
case ${image_user%%:*} in
  ''|0|root) fail 'image default user must be non-root' ;;
esac
mkdir -p "$work/secrets/master-keys"
chmod 755 "$work/secrets" "$work/secrets/master-keys"
umask 077
for secret in master-keys/smoke oauth-hmac bootstrap-client; do
  openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n' > "$work/secrets/$secret"
  [ -s "$work/secrets/$secret" ] || fail 'could not generate test secrets'
done
# docker cp -a preserves archive ownership; host UID differs on macOS and CI.
case $(tar --version) in
  *GNU*) tar --owner=65532 --group=65532 -C "$work" -cf "$work/secrets.tar" secrets ;;
  *bsdtar*) COPYFILE_DISABLE=1 tar --uid 65532 --gid 65532 -C "$work" -cf "$work/secrets.tar" secrets ;;
  *) fail 'unsupported tar implementation' ;;
esac

docker create --name "$container" \
  --tmpfs /data:rw,uid=65532,gid=65532,mode=0755 \
  -p 127.0.0.1::8080 \
  --env GOAUTHY_RHIZA_PROFILE=standalone \
  --env GOAUTHY_CLUSTER_ID=container-startup-smoke \
  --env GOAUTHY_NODE_ID=container-startup-smoke-0 \
  --env GOAUTHY_DATA_DIR=/data \
  --env GOAUTHY_MASTER_KEY_DIR=/secrets/master-keys \
  --env GOAUTHY_ACTIVE_MASTER_KEY_ID=smoke \
  --env GOAUTHY_OAUTH_HMAC_SECRET_FILE=/secrets/oauth-hmac \
  --env GOAUTHY_BOOTSTRAP_CLIENT_SECRET_FILE=/secrets/bootstrap-client \
  --env GOAUTHY_ISSUER=http://localhost:8080 \
  --env GOAUTHY_LISTEN_ADDR=0.0.0.0:8080 "$image" >/dev/null
created=true
docker cp -a - "$container:/" < "$work/secrets.tar"
docker start "$container" >/dev/null
port=$(docker inspect --format '{{(index (index .NetworkSettings.Ports "8080/tcp") 0).HostPort}}' "$container")
case $port in ''|*[!0-9]*) fail 'invalid published port' ;; esac
deadline=$(($(date +%s) + 60))
while [ "$(date +%s)" -lt "$deadline" ]; do
  [ "$(docker inspect --format '{{.State.Running}}' "$container")" = true ] || fail 'container exited before readiness'
  status=$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 1 --noproxy '*' "http://127.0.0.1:$port/readyz") || status=000
  if [ "$status" = 204 ]; then
    printf 'container startup smoke check passed\n'
    exit 0
  fi
  sleep 1
done
fail 'container did not become ready within 60 seconds'
