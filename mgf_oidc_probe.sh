#!/usr/bin/env bash
# Authorized security test (HackerOne: maru1001).
# A Mergify OIDC CI token holds exactly {ci_reporting: write}. Every operation
# below needs a DIFFERENT permission, so each must be refused. Bodies are
# deliberately invalid: if authorization is enforced first the answer is 403 and
# nothing is written; a 4xx-validation answer (422) would mean the permission
# check did not gate the route. No state is changed either way.
set -uo pipefail
API=https://api.mergify.com/v1
OIDC=$(curl -sS -H "Authorization: bearer ${ACTIONS_ID_TOKEN_REQUEST_TOKEN}" \
  "${ACTIONS_ID_TOKEN_REQUEST_URL}&audience=https%3A%2F%2Fapi.mergify.com" | jq -r '.value // empty')
[ -z "$OIDC" ] && { echo "FATAL: no ID token"; exit 1; }
curl -sS -o /tmp/ex.json -w 'exchange: HTTP %{http_code}\n' -X POST "$API/ci/oidc/exchange" \
  -H 'Content-Type: application/json' --data-binary "$(jq -nc --arg t "$OIDC" '{id_token:$t}')"
TOK=$(jq -r '.token // empty' /tmp/ex.json)
[ -z "$TOK" ] && { echo "no CI token: $(jq -c 'del(.token)' /tmp/ex.json)"; exit 0; }
echo "CI token: ci_reporting:write only"; echo
BAD=0
w(){ # method path needed-permission
  code=$(curl -sS -o /tmp/b -w '%{http_code}' -X "$1" -H "Authorization: Bearer $TOK" \
        -H 'Content-Type: application/json' -d '{"__invalid__":true}' "$API$2")
  flag=""
  case "$code" in 403|401) ;; *) flag="  <<< NOT GATED BY PERMISSION"; BAD=$((BAD+1));; esac
  printf '%-4s %-6s %-62s needs %-26s %s%s\n' "$code" "$1" "$2" "$3" "$(head -c 60 /tmp/b|tr -d '\n')" "$flag"
}
R=/repos/maru1009/test
C=/ci/maru1009/repositories/test
O=/orgs/maru1009/repositories/test
w PUT    "$R/queue/pause"                         merge_queue_pause:write
w DELETE "$R/queue/pause"                         merge_queue_pause:write
w PUT    "$R/merge-queue/pause"                   merge_queue_pause:write
w DELETE "$R/merge-queue/pause"                   merge_queue_pause:write
w POST   "$R/queue/pause/delete"                  merge_queue_pause:write
w POST   "$R/merge-queue/pull/1/dequeue"          merge_queue:write
w POST   "$R/merge-queue/pull/1/queue"            merge_queue:write
w POST   "$R/scheduled_freeze"                    scheduled_freezes:write
w POST   "$R/configuration-simulator"             simulators:write
w POST   "$C/quarantines"                         quarantines:write
w POST   "$C/test-states"                         quarantines:write
w POST   "$O/merge-queue/policies"                merge_queue_settings:write
w POST   "$O/scopes/coverage/simulate"            simulators:write
w PUT    "/products/maru1009/test"                products:write
echo; echo "NOT_GATED_COUNT=$BAD"
