#!/bin/sh
# Preserve one fail-closed branch-protection result across all race jobs.
set -eu
[ "${PLAN_RESULT:-}" = success ] || { echo 'race plan did not succeed' >&2; exit 1; }
case "${RACE_RUN:-}:${RACE_MODE:-}" in
  false:off)
    [ "${SHARDS_RESULT:-}" = skipped ] && [ "${INTEGRATION_RESULT:-}" = skipped ] || exit 1
    message='Full race was not requested by the configured triggers.'
    ;;
  true:full)
    [ "${SHARDS_RESULT:-}" = success ] && [ "${INTEGRATION_RESULT:-}" = success ] || {
      echo 'all race shards and integrations must succeed' >&2; exit 1;
    }
    message='All race packages and both explicit race integrations passed.'
    ;;
  true:reuse)
    [ "${SHARDS_RESULT:-}" = skipped ] && [ "${INTEGRATION_RESULT:-}" = skipped ] || exit 1
    case ${SOURCE_RUN_ID:-} in ''|*[!0-9]*) exit 1 ;; esac
    [ "${#SOURCE_SHA}" = 40 ] || exit 1
    case $SOURCE_SHA in *[!0-9a-f]*) exit 1 ;; esac
    message="Reused full-race evidence from run $SOURCE_RUN_ID, source $SOURCE_SHA. This SHA did not rerun the race suite."
    ;;
  *) echo 'invalid race plan' >&2; exit 1 ;;
esac
printf '%s\n' "$message"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  printf '%s\n' "$message" >> "$GITHUB_STEP_SUMMARY"
fi
