#!/usr/bin/env bash
# API walkthrough: login, protected requests, the 401/403/404 rules,
# refresh, logout and platform administration, against a running service
# loaded with the development seeds. Every step checks its status code and
# the script stops at the first unexpected answer.
#
# Usage: scripts/walkthrough.sh            (BASE_URL defaults to http://localhost:8080)
#        BASE_URL=http://host:port scripts/walkthrough.sh
#
# Needs curl and jq. Each run makes four login attempts, two of them for
# alice (one fails on purpose), so a sixth run within 15 minutes reaches
# alice's account rate limit (429; see docs/walkthrough.md).
set -euo pipefail

BASE_URL=${BASE_URL:-http://localhost:8080}
PASSWORD=usi-dev-password                       # development seeds only
CAROL_GLOBEX=30000000-0000-7000-8000-000000000004 # a membership in another tenant

for tool in curl jq; do
	command -v "$tool" >/dev/null || { echo "walkthrough: $tool is required" >&2; exit 2; }
done

BODY=$(mktemp)
trap 'rm -f "$BODY"' EXIT
STEP=0

# call EXPECTED METHOD PATH [TOKEN] [JSON] — prints the step, leaves the
# response body in $BODY, and exits on an unexpected status.
call() {
	local want=$1 method=$2 path=$3 token=${4:-} data=${5:-}
	local args=(-s -o "$BODY" -w '%{http_code}' -X "$method" "$BASE_URL$path")
	[[ -n $token ]] && args+=(-H "Authorization: Bearer $token")
	[[ -n $data ]] && args+=(-H 'Content-Type: application/json' -d "$data")
	local got
	got=$(curl "${args[@]}")
	STEP=$((STEP + 1))
	if [[ $got != "$want" ]]; then
		printf 'FAIL %2d. %s %s: got %s, want %s\n%s\n' "$STEP" "$method" "$path" "$got" "$want" "$(cat "$BODY")" >&2
		exit 1
	fi
	local code
	code=$(jq -r '.error.code // empty' "$BODY" 2>/dev/null || true)
	printf 'ok   %2d. %s %-6s %-48s %s\n' "$STEP" "$got" "$method" "$path" "${code:+($code) }${NOTE:-}"
	NOTE=
}
field() { jq -er "$1" "$BODY"; }
# expect JQ WANT — fails the walkthrough when the last body's JQ value differs.
expect() {
	local got
	got=$(jq -r "$1" "$BODY")
	[[ $got == "$2" ]] || { printf 'FAIL     %s = %s, want %s\n' "$1" "$got" "$2" >&2; exit 1; }
}
login() { call 200 POST /api/v1/auth/login "" "{\"tenant_code\":\"$1\",\"email\":\"$2\",\"password\":\"$PASSWORD\"}"; }

echo "USI walkthrough against $BASE_URL"
echo
echo "== Service"
call 200 GET /health/ready
call 200 GET /openapi.yaml

echo
echo "== Sign in to one organization"
NOTE="wrong password" call 401 POST /api/v1/auth/login "" '{"tenant_code":"acme","email":"alice@example.com","password":"wrong-password"}'
NOTE="alice in acme" login acme alice@example.com
ALICE=$(field .data.access_token)
REFRESH=$(field .data.refresh_token)

echo
echo "== Protected requests"
NOTE="no token" call 401 GET /api/v1/tenant
NOTE="the token selects the tenant" call 200 GET /api/v1/tenant "$ALICE"
expect .data.code acme
NOTE="first page of one" call 200 GET '/api/v1/users?page_size=1' "$ALICE"
CURSOR=$(field .meta.next_cursor)
NOTE="next page" call 200 GET "/api/v1/users?page_size=1&cursor=$CURSOR" "$ALICE"
ROLE_NAME="walkthrough-$(date +%s)"
call 201 POST /api/v1/roles "$ALICE" "{\"name\":\"$ROLE_NAME\",\"description\":\"Created by scripts/walkthrough.sh\"}"
ROLE=$(field .data.id)
call 201 POST "/api/v1/roles/$ROLE/permissions" "$ALICE" '{"permission":"role:read"}'
NOTE="recorded in the same transaction" call 200 GET "/api/v1/audit-logs?target_type=role&target_id=$ROLE" "$ALICE"
expect '[.data[].event] | join(",")' role.permission_granted,role.created

echo
echo "== Isolation and authorization"
NOTE="another tenant's member" call 404 GET "/api/v1/users/$CAROL_GLOBEX" "$ALICE"
NOTE="bob in acme" login acme bob@example.com
BOB=$(field .data.access_token)
NOTE="bob lacks user:list" call 403 GET /api/v1/users "$BOB"
NOTE="clean up" call 204 DELETE "/api/v1/roles/$ROLE" "$ALICE"

echo
echo "== Refresh and logout"
NOTE="rotates the pair" call 200 POST /api/v1/auth/refresh "" "{\"refresh_token\":\"$REFRESH\"}"
ALICE=$(field .data.access_token)
call 204 POST /api/v1/auth/logout "$ALICE"
NOTE="the session is over" call 401 GET /api/v1/tenant "$ALICE"

echo
echo "== Platform administration"
call 200 POST /api/v1/platform/auth/login "" "{\"email\":\"ops@example.com\",\"password\":\"$PASSWORD\"}"
OPS=$(field .data.access_token)
NOTE="all organizations" call 200 GET /api/v1/platform/tenants "$OPS"
NOTE="platform token on a tenant route" call 403 GET /api/v1/users "$OPS"

echo
echo "Walkthrough passed: $STEP requests."
