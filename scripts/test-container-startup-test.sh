#!/bin/sh
# Check the smoke runner's credential archive and cleanup without a Docker daemon.
set -eu
umask 077
root=$(CDPATH= cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/goauthy-smoke-runner-test.XXXXXXXX")
trap 'rm -rf "$work"' 0
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir "$work/bin" "$work/state" "$work/tmp"
cat > "$work/bin/docker" <<'EOF'
#!/bin/sh
set -eu
case $1 in
  image) printf '%s\n' "${SMOKE_TEST_USER:-65532:65532}" ;;
  create)
    for arg do
      case $arg in --user|/tmp:*) exit 2 ;; esac
    done
    : > "$SMOKE_TEST_STATE/created"
    ;;
  cp) cat > "$SMOKE_TEST_STATE/archive.tar" ;;
  start) : ;;
  inspect)
    case $3 in
      *HostPort*) printf '18080\n' ;;
      *) printf '%s\n' "${SMOKE_TEST_RUNNING:-true}" ;;
    esac
    ;;
  rm)
    : > "$SMOKE_TEST_STATE/removed"
    [ "${SMOKE_TEST_REMOVE_FAIL:-false}" = false ]
    ;;
  *) exit 2 ;;
esac
EOF
cat > "$work/bin/curl" <<'EOF'
#!/bin/sh
printf 204
EOF
chmod 700 "$work/bin/docker" "$work/bin/curl"
export SMOKE_TEST_STATE="$work/state"
export TMPDIR="$work/tmp"
export PATH="$work/bin:$PATH"
runner="$root/scripts/test-container-startup.sh"

sh "$runner" test-image > "$work/success.log" 2>&1
[ -f "$work/state/created" ] && [ -f "$work/state/removed" ]
tar --numeric-owner -tvf "$work/state/archive.tar" > "$work/archive-list"
[ "$(awk '/secrets\/(master-keys\/smoke|oauth-hmac|bootstrap-client)$/ { if ($1 != "-rw-------" || $0 !~ /65532[[:space:]\/]+65532/) exit 1; n++ } END { print n }' "$work/archive-list")" = 3 ]
[ -z "$(ls -A "$work/tmp")" ]

rm "$work/state/created" "$work/state/removed"
if SMOKE_TEST_USER=root sh "$runner" test-image > "$work/root.log" 2>&1; then exit 1; fi
[ ! -f "$work/state/created" ] && [ ! -f "$work/state/removed" ]
grep -q 'image default user must be non-root' "$work/root.log"
[ -z "$(ls -A "$work/tmp")" ]

if SMOKE_TEST_RUNNING=false sh "$runner" test-image > "$work/exited.log" 2>&1; then exit 1; fi
[ -f "$work/state/removed" ]
grep -q 'container exited before readiness' "$work/exited.log"
[ -z "$(ls -A "$work/tmp")" ]

if SMOKE_TEST_REMOVE_FAIL=true sh "$runner" test-image > "$work/remove.log" 2>&1; then exit 1; fi
grep -q 'could not remove test container' "$work/remove.log"
[ -z "$(ls -A "$work/tmp")" ]
printf 'startup runner archive, root refusal, failure cleanup and cleanup-error controls PASS\n'
