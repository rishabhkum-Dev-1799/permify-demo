#!/usr/bin/env bash
# End-to-end test: drives both services and asserts allow/deny decisions.
# Usage: ./scripts/smoke-test.sh   (stack must be running: make up)
set -euo pipefail

GO_API=${GO_API:-http://localhost:8080}
PY_API=${PY_API:-http://localhost:8000}
pass=0; fail=0
BODY=$(mktemp); trap 'rm -f "$BODY"' EXIT

# call <expected-status> <description> <user> <METHOD> <url> [json-body]
call() {
  local want=$1 desc=$2 user=$3 method=$4 url=$5 data=${6:-}
  local args=(-s -o "$BODY" -w '%{http_code}' -X "$method" -H "X-User-ID: $user")
  [[ -n $data ]] && args+=(-H 'Content-Type: application/json' -d "$data")
  local got; got=$(curl "${args[@]}" "$url")
  if [[ $got == "$want" ]]; then
    printf '  \e[32mPASS\e[0m %-62s %s\n' "$desc" "$got"; pass=$((pass+1))
  else
    printf '  \e[31mFAIL\e[0m %-62s want %s got %s: %s\n' "$desc" "$want" "$got" "$(cat "$BODY")"; fail=$((fail+1))
  fi
}
last_id() { grep -o '"id":"[^"]*"' "$BODY" | head -1 | cut -d'"' -f4; }
body_has() { grep -q "$1" "$BODY"; }

echo "Seeded org acme: alice=admin  bob=member  carol=billing_manager  dave/eve=no role"
echo
echo "projects-service (Go, gRPC -> Permify)"
call 401 "request without identity is rejected"                     ""     GET  "$GO_API/projects"
call 201 "bob (member) creates a project in acme"                    bob    POST "$GO_API/orgs/acme/projects" '{"name":"Website"}'
P1=$(last_id)
call 403 "carol (billing_manager) cannot create projects"           carol  POST "$GO_API/orgs/acme/projects" '{"name":"Nope"}'
call 403 "dave (outsider) cannot view bob's project"                 dave   GET  "$GO_API/projects/$P1"
call 200 "bob (owner) shares project with dave as viewer"            bob    POST "$GO_API/projects/$P1/share" '{"user_id":"dave","role":"viewer"}'
call 200 "dave can now view the project"                             dave   GET  "$GO_API/projects/$P1"
call 403 "dave (viewer) cannot edit it"                              dave   PATCH "$GO_API/projects/$P1" '{"name":"hacked"}'
call 200 "alice (org admin) can edit it without a project role"      alice  PATCH "$GO_API/projects/$P1" '{"name":"Website v2"}'
call 200 "dave's project list is filtered by Permify"                dave   GET  "$GO_API/projects"
if body_has "$P1"; then echo "         list contains $P1"; else echo "  FAIL list missing $P1"; fail=$((fail+1)); fi
call 403 "dave (viewer) cannot share it onwards"                     dave   POST "$GO_API/projects/$P1/share" '{"user_id":"eve","role":"editor"}'

call 201 "bob creates a second project"                              bob    POST "$GO_API/orgs/acme/projects" '{"name":"Docs"}'
P2=$(last_id)
call 403 "eve cannot view the private project"                       eve    GET  "$GO_API/projects/$P2"
call 200 "bob makes it public (ABAC attribute is_public=true)"       bob    PUT  "$GO_API/projects/$P2/visibility" '{"is_public":true}'
call 200 "eve can view the public project"                           eve    GET  "$GO_API/projects/$P2"
call 403 "eve still cannot edit the public project"                  eve    PATCH "$GO_API/projects/$P2" '{"name":"x"}'

call 403 "bob (member) cannot add org members"                       bob    POST "$GO_API/orgs/acme/members" '{"user_id":"dave","role":"member"}'
call 201 "alice (admin) adds dave as an org member"                  alice  POST "$GO_API/orgs/acme/members" '{"user_id":"dave","role":"member"}'
call 201 "dave can now create projects"                              dave   POST "$GO_API/orgs/acme/projects" '{"name":"Dave stuff"}'
call 204 "alice removes dave's member role"                          alice  DELETE "$GO_API/orgs/acme/members/dave/member"
call 403 "dave can no longer create projects"                        dave   POST "$GO_API/orgs/acme/projects" '{"name":"again"}'

call 403 "dave (viewer) cannot delete the project"                   dave   DELETE "$GO_API/projects/$P1"
call 204 "bob (owner) deletes the project"                           bob    DELETE "$GO_API/projects/$P1"
call 403 "after delete, dave's access is gone too"                   dave   GET  "$GO_API/projects/$P1"

echo
echo "billing-service (Python, REST -> Permify)"
call 201 "carol (billing_manager) creates an invoice of 2,500"       carol  POST "$PY_API/orgs/acme/invoices" '{"amount":2500,"description":"small"}'
SMALL=$(last_id)
call 201 "carol creates an invoice of 25,000"                        carol  POST "$PY_API/orgs/acme/invoices" '{"amount":25000,"description":"big"}'
BIG=$(last_id)
call 403 "bob (member) cannot create invoices"                       bob    POST "$PY_API/orgs/acme/invoices" '{"amount":10}'
call 403 "bob cannot view invoices"                                  bob    GET  "$PY_API/invoices/$SMALL"
call 200 "carol can view invoices"                                   carol  GET  "$PY_API/invoices/$BIG"
call 200 "carol pays the 2,500 invoice (rule: amount <= 10,000)"     carol  POST "$PY_API/invoices/$SMALL/pay"
call 403 "carol cannot pay the 25,000 invoice (over her limit)"      carol  POST "$PY_API/invoices/$BIG/pay"
call 200 "alice (admin) can pay the 25,000 invoice"                  alice  POST "$PY_API/invoices/$BIG/pay"
call 200 "bob's invoice list is empty"                               bob    GET  "$PY_API/invoices"
if [[ $(cat "$BODY") == "[]" ]]; then echo "         list is []"; else echo "  FAIL expected [] got $(cat "$BODY")"; fail=$((fail+1)); fi
call 200 "carol's invoice list shows both invoices"                  carol  GET  "$PY_API/invoices"
if body_has "$SMALL" && body_has "$BIG"; then echo "         list contains both"; else echo "  FAIL list incomplete"; fail=$((fail+1)); fi

echo
echo "passed: $pass  failed: $fail"
[[ $fail -eq 0 ]]
