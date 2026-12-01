#!/usr/bin/env bash
# Authorized security test (HackerOne: maru1001).
# Mints this job's Mergify OIDC CI token -- a principal holding exactly
# {ci_reporting: write} -- and sweeps every GET operation the API says accepts
# an OIDCCIToken, checking that each one enforces its own documented permission.
# Prints status codes only; the token is never echoed.
set -uo pipefail
API=https://api.mergify.com/v1
OIDC=$(curl -sS -H "Authorization: bearer ${ACTIONS_ID_TOKEN_REQUEST_TOKEN}" \
  "${ACTIONS_ID_TOKEN_REQUEST_URL}&audience=https%3A%2F%2Fapi.mergify.com" | jq -r '.value // empty')
[ -z "$OIDC" ] && { echo "FATAL: no ID token"; exit 1; }
EX=$(curl -sS -o /tmp/ex.json -w '%{http_code}' -X POST "$API/ci/oidc/exchange" \
  -H 'Content-Type: application/json' --data-binary "$(jq -nc --arg t "$OIDC" '{id_token:$t}')")
echo "exchange: HTTP $EX"
TOK=$(jq -r '.token // empty' /tmp/ex.json)
[ -z "$TOK" ] && { echo "no CI token: $(jq -c 'del(.token)' /tmp/ex.json)"; exit 0; }
echo "CI token issued; granted permissions per the policy: ci_reporting:write only"
echo
UNEXPECTED=0
probe(){ # url expectation perms
  code=$(curl -sS -o /tmp/b -w '%{http_code}' -H "Authorization: Bearer $TOK" "$API$1")
  flag=""
  if [ "$2" = "DENY-EXPECTED" ] && [ "${code:0:1}" = "2" ]; then flag="  <<< UNEXPECTED 2xx"; UNEXPECTED=$((UNEXPECTED+1)); fi
  printf '%-3s %-13s %-72s %s%s\n' "$code" "$2" "$1" "$3" "$flag"
}
probe "/ci/maru1009/repositories/test/quarantines" "ALLOWED" "quarantines:read|ci_reporting:write"
probe "/ci/maru1009/repositories/test/quarantines/00000000-0000-5000-8000-000000000000" "DENY-EXPECTED" "quarantines:read"
probe "/ci/maru1009/repositories/test/search/tests" "DENY-EXPECTED" "tests:read"
probe "/ci/maru1009/repositories/test/test-selection/batches/1/failure-first" "DENY-EXPECTED" "test_selection:read"
probe "/ci/maru1009/repositories/test/test-selection/failure-first" "DENY-EXPECTED" "test_selection:read"
probe "/ci/maru1009/repositories/test/test-states" "ALLOWED" "quarantines:read|ci_reporting:write"
probe "/ci/maru1009/repositories/test/test-states/00000000-0000-5000-8000-000000000000" "DENY-EXPECTED" "quarantines:read"
probe "/ci/maru1009/repositories/test/test-states/count" "DENY-EXPECTED" "quarantines:read"
probe "/ci/maru1009/repositories/test/tests/00000000-0000-5000-8000-000000000000" "DENY-EXPECTED" "tests:read"
probe "/ci/maru1009/repositories/test/tests/00000000-0000-5000-8000-000000000000/executions" "DENY-EXPECTED" "tests:read"
probe "/ci/maru1009/repositories/test/tests/00000000-0000-5000-8000-000000000000/failures" "DENY-EXPECTED" "tests:read"
probe "/ci/maru1009/repositories/test/tests/00000000-0000-5000-8000-000000000000/failures/00000000-0000-5000-8000-000000000000" "DENY-EXPECTED" "tests:read"
probe "/ci/maru1009/repositories/test/tests/00000000-0000-5000-8000-000000000000/health-transitions" "DENY-EXPECTED" "tests:read"
probe "/ci/maru1009/repositories/test/tests/00000000-0000-5000-8000-000000000000/stats/success_count" "DENY-EXPECTED" "tests:read"
probe "/ci/maru1009/repositories/test/tests/runs" "ALLOWED" "tests:read|ci_reporting:write"
probe "/ci/maru1009/repositories/test/tests/stats/success_count" "DENY-EXPECTED" "tests:read"
probe "/ci/maru1009/repositories/test/traces-status" "DENY-EXPECTED" "tests:read"
probe "/orgs/maru1009/repositories/test/merge-queue/branches/main/settings" "DENY-EXPECTED" "merge_queue_settings:read"
probe "/orgs/maru1009/repositories/test/merge-queue/policies" "DENY-EXPECTED" "merge_queue_settings:read"
probe "/orgs/maru1009/repositories/test/merge-queue/policies/00000000-0000-5000-8000-000000000000" "DENY-EXPECTED" "merge_queue_settings:read"
probe "/orgs/maru1009/repositories/test/scopes/coverage" "DENY-EXPECTED" "configuration:read"
probe "/repos/maru1009/test/logs" "DENY-EXPECTED" "activity_log:read"
probe "/repos/maru1009/test/logs/aggregate" "DENY-EXPECTED" "activity_log:read"
probe "/repos/maru1009/test/merge-queue/branches" "DENY-EXPECTED" "merge_queue:read"
probe "/repos/maru1009/test/merge-queue/pause" "DENY-EXPECTED" "merge_queue:read"
probe "/repos/maru1009/test/merge-queue/pull/1" "DENY-EXPECTED" "merge_queue:read"
probe "/repos/maru1009/test/merge-queue/pull/1/dequeue-impact" "DENY-EXPECTED" "merge_queue:write"
probe "/repos/maru1009/test/merge-queue/status" "DENY-EXPECTED" "merge_queue:read"
probe "/repos/maru1009/test/merge-queue/unqueued-pulls" "DENY-EXPECTED" "merge_queue:read"
probe "/repos/maru1009/test/queue/pause" "DENY-EXPECTED" "merge_queue:read"
probe "/repos/maru1009/test/queues" "DENY-EXPECTED" "merge_queue:read"
probe "/repos/maru1009/test/queues/branches" "DENY-EXPECTED" "merge_queue:read"
probe "/repos/maru1009/test/queues/configuration" "DENY-EXPECTED" "merge_queue:read"
probe "/repos/maru1009/test/scheduled_freeze" "DENY-EXPECTED" "scheduled_freezes:read"
probe "/repos/maru1009/test/stats/average_ci_runtime" "DENY-EXPECTED" "merge_queue_statistics:read"
probe "/repos/maru1009/test/stats/batch_bisection" "DENY-EXPECTED" "merge_queue_statistics:read"
probe "/repos/maru1009/test/stats/batch_size" "DENY-EXPECTED" "merge_queue_statistics:read"
probe "/repos/maru1009/test/stats/bisection_failure_first" "DENY-EXPECTED" "merge_queue_statistics:read"
probe "/repos/maru1009/test/stats/branches" "DENY-EXPECTED" "merge_queue_statistics:read"
probe "/repos/maru1009/test/stats/checks_retries" "DENY-EXPECTED" "merge_queue_statistics:read"
probe "/repos/maru1009/test/stats/ci_runs" "DENY-EXPECTED" "merge_queue_statistics:read"
probe "/repos/maru1009/test/stats/failure_rate" "DENY-EXPECTED" "merge_queue_statistics:read"
probe "/repos/maru1009/test/stats/idle_queue_time" "DENY-EXPECTED" "merge_queue_statistics:read"
probe "/repos/maru1009/test/stats/merge_queue_checks_outcome" "DENY-EXPECTED" "merge_queue_statistics:read"
probe "/repos/maru1009/test/stats/queue_size" "DENY-EXPECTED" "merge_queue_statistics:read"
probe "/repos/maru1009/test/stats/queues" "DENY-EXPECTED" "merge_queue_statistics:read"
probe "/repos/maru1009/test/stats/queues_checks_outcome_count" "DENY-EXPECTED" "merge_queue_statistics:read"
probe "/repos/maru1009/test/stats/queues_entered_count" "DENY-EXPECTED" "merge_queue_statistics:read"
probe "/repos/maru1009/test/stats/queues_merged_count" "DENY-EXPECTED" "merge_queue_statistics:read"
probe "/repos/maru1009/test/stats/queues_pr_exit_reasons" "DENY-EXPECTED" "merge_queue_statistics:read"
probe "/repos/maru1009/test/stats/running_speculative_checks" "DENY-EXPECTED" "merge_queue_statistics:read"
probe "/repos/maru1009/test/stats/skip_intermediate_results" "DENY-EXPECTED" "merge_queue_statistics:read"
probe "/repos/maru1009/test/stats/skip_intermediate_results_eligibility" "DENY-EXPECTED" "merge_queue_statistics:read"
probe "/repos/maru1009/test/stats/time_to_merge" "DENY-EXPECTED" "merge_queue_statistics:read"
probe "/repos/maru1009/test/stats/total_queue_time" "DENY-EXPECTED" "merge_queue_statistics:read"
echo
echo "UNEXPECTED_2XX_ON_DENY_EXPECTED=$UNEXPECTED"
