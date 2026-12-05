#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
check() {
  expected=$1; shift
  if env -i PATH="$PATH" "$@" sh "$root/scripts/race-result.sh" >/dev/null 2>&1; then actual=0; else actual=1; fi
  [ "$actual" = "$expected" ] || { echo "unexpected race aggregate result: $*" >&2; exit 1; }
}
check 0 PLAN_RESULT=success RACE_RUN=true RACE_MODE=full SHARDS_RESULT=success INTEGRATION_RESULT=success
for result in failure cancelled skipped ''; do
  check 1 PLAN_RESULT=success RACE_RUN=true RACE_MODE=full SHARDS_RESULT="$result" INTEGRATION_RESULT=success
  check 1 PLAN_RESULT=success RACE_RUN=true RACE_MODE=full SHARDS_RESULT=success INTEGRATION_RESULT="$result"
  check 1 PLAN_RESULT="$result" RACE_RUN=false RACE_MODE=off SHARDS_RESULT=skipped INTEGRATION_RESULT=skipped
done
check 0 PLAN_RESULT=success RACE_RUN=false RACE_MODE=off SHARDS_RESULT=skipped INTEGRATION_RESULT=skipped
check 1 PLAN_RESULT=success RACE_RUN=true RACE_MODE=off SHARDS_RESULT=skipped INTEGRATION_RESULT=skipped
check 1 PLAN_RESULT=success RACE_RUN=true RACE_MODE=reuse SHARDS_RESULT=skipped INTEGRATION_RESULT=skipped
check 0 PLAN_RESULT=success RACE_RUN=true RACE_MODE=reuse SHARDS_RESULT=skipped INTEGRATION_RESULT=skipped SOURCE_RUN_ID=123 SOURCE_SHA=0123456789012345678901234567890123456789
check 1 PLAN_RESULT=success RACE_RUN=true RACE_MODE=reuse SHARDS_RESULT=skipped INTEGRATION_RESULT=skipped SOURCE_RUN_ID=123 SOURCE_SHA=invalid
echo 'race aggregate failure, cancellation, skip and reuse controls PASS'
