#!/usr/bin/env sh
set -eu

GATEWAY_URL="${GATEWAY_URL:-http://localhost:8081}"
TENANT_A_TOKEN="${TENANT_A_TOKEN:-}"
TENANT_B_TOKEN="${TENANT_B_TOKEN:-}"
SMOKE_YEAR="${SMOKE_YEAR:-2026}"
SMOKE_MONTH="${SMOKE_MONTH:-1}"

if [ -z "$TENANT_A_TOKEN" ] || [ -z "$TENANT_B_TOKEN" ]; then
  echo "TENANT_A_TOKEN and TENANT_B_TOKEN are required for the authenticated E2E smoke." >&2
  exit 2
fi

if [ "$TENANT_A_TOKEN" = "$TENANT_B_TOKEN" ]; then
  echo "TENANT_A_TOKEN and TENANT_B_TOKEN must represent distinct tenant identities." >&2
  exit 2
fi

request() {
  token="$1"
  path="$2"
  correlation_id="$3"
  headers_file="$(mktemp)"

  if [ -n "$token" ]; then
    if status="$(curl --silent --show-error --output /dev/null --dump-header "$headers_file" --write-out '%{http_code}' \
      -H "Authorization: Bearer $token" \
      -H "X-Correlation-Id: $correlation_id" \
      "$GATEWAY_URL$path")"; then
      :
    else
      status="000"
    fi
  else
    if status="$(curl --silent --show-error --output /dev/null --dump-header "$headers_file" --write-out '%{http_code}' \
      -H "X-Correlation-Id: $correlation_id" \
      "$GATEWAY_URL$path")"; then
      :
    else
      status="000"
    fi
  fi

  response_correlation_id="$(awk 'tolower($1) == "x-correlation-id:" {gsub("\r", "", $2); print $2; exit}' "$headers_file")"
  rm -f "$headers_file"

  printf '%s|%s\n' "$status" "$response_correlation_id"
}

assert_unauthenticated_rejected() {
  correlation_id="e2e-smoke-unauthenticated-$(date +%s)-$$"
  response="$(request "" "/api/v1/payroll?year=$SMOKE_YEAR&month=$SMOKE_MONTH" "$correlation_id")"
  status="${response%%|*}"

  case "$status" in
    401|403)
      echo "Unauthenticated request was rejected by the protected payroll endpoint (HTTP $status)."
      ;;
    000)
      echo "Unauthenticated gateway smoke failed: gateway was unreachable." >&2
      exit 1
      ;;
    *)
      echo "Unauthenticated gateway smoke failed: protected endpoint returned HTTP $status without a token." >&2
      exit 1
      ;;
  esac
}

assert_invalid_token_rejected() {
  correlation_id="e2e-smoke-invalid-token-$(date +%s)-$$"
  response="$(request "invalid.jwt.token" "/api/v1/payroll?year=$SMOKE_YEAR&month=$SMOKE_MONTH" "$correlation_id")"
  status="${response%%|*}"

  case "$status" in
    401|403)
      echo "Malformed bearer token was rejected by the protected payroll endpoint (HTTP $status)."
      ;;
    000)
      echo "Invalid-token gateway smoke failed: gateway was unreachable." >&2
      exit 1
      ;;
    *)
      echo "Invalid-token gateway smoke failed: protected endpoint returned HTTP $status for a malformed bearer token." >&2
      exit 1
      ;;
  esac
}

assert_authenticated() {
  tenant="$1"
  token="$2"
  correlation_id="e2e-smoke-${tenant}-$(date +%s)-$$"
  response="$(request "$token" "/api/v1/payroll?year=$SMOKE_YEAR&month=$SMOKE_MONTH" "$correlation_id")"
  status="${response%%|*}"
  response_correlation_id="${response#*|}"

  if [ "$response_correlation_id" != "$correlation_id" ]; then
    echo "Authenticated gateway smoke failed for tenant $tenant: correlation id was not preserved (sent=$correlation_id, received=${response_correlation_id:-missing})." >&2
    exit 1
  fi

  case "$status" in
    2??)
      echo "Tenant $tenant token was accepted by the protected payroll endpoint (HTTP $status) and correlation id was preserved."
      ;;
    3??)
      echo "Authenticated gateway smoke failed for tenant $tenant: unexpected redirect HTTP $status; payroll must respond directly." >&2
      exit 1
      ;;
    404)
      echo "Authenticated gateway smoke failed for tenant $tenant: payroll route is missing (HTTP 404)." >&2
      exit 1
      ;;
    401|403)
      echo "Authenticated gateway smoke failed for tenant $tenant: protected endpoint returned HTTP $status." >&2
      exit 1
      ;;
    000)
      echo "Authenticated gateway smoke failed for tenant $tenant: gateway was unreachable." >&2
      exit 1
      ;;
    4??)
      echo "Authenticated gateway smoke failed for tenant $tenant: unexpected client error HTTP $status." >&2
      exit 1
      ;;
    5??)
      echo "Authenticated gateway smoke failed for tenant $tenant: downstream/server error HTTP $status." >&2
      exit 1
      ;;
    *)
      echo "Authenticated gateway smoke failed for tenant $tenant: unexpected HTTP status $status." >&2
      exit 1
      ;;
  esac
}

echo "Checking that unauthenticated access is rejected..."
assert_unauthenticated_rejected

echo "Checking that malformed bearer tokens are rejected..."
assert_invalid_token_rejected

echo "Checking protected gateway access for tenant A..."
assert_authenticated "A" "$TENANT_A_TOKEN"

echo "Checking protected gateway access for tenant B..."
assert_authenticated "B" "$TENANT_B_TOKEN"


# H08 sync E2E. Tokens must be issued by the test auth service and carry the
# employeeId claim corresponding to the employee IDs below. Never print tokens.
TENANT_A_EMPLOYEE_ID="${TENANT_A_EMPLOYEE_ID:-}"
TENANT_B_EMPLOYEE_ID="${TENANT_B_EMPLOYEE_ID:-}"
if [ -z "$TENANT_A_EMPLOYEE_ID" ] || [ -z "$TENANT_B_EMPLOYEE_ID" ]; then
  echo "TENANT_A_EMPLOYEE_ID and TENANT_B_EMPLOYEE_ID are required for H08 sync checks." >&2
  exit 2
fi
if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required for H08 sync response assertions." >&2
  exit 2
fi
if command -v uuidgen >/dev/null 2>&1; then
  SYNC_EVENT_ID="${SYNC_EVENT_ID:-$(uuidgen | tr '[:upper:]' '[:lower:]')}"
elif [ -r /proc/sys/kernel/random/uuid ]; then
  SYNC_EVENT_ID="${SYNC_EVENT_ID:-$(cat /proc/sys/kernel/random/uuid)}"
else
  echo "Set SYNC_EVENT_ID or install uuidgen to run H08 sync checks." >&2
  exit 2
fi

assert_sync_result() {
  tenant="$1"
  token="$2"
  employee_id="$3"
  event_id="$4"
  expected="$5"
  correlation_id="e2e-h08-${tenant}-$(date +%s)"
  response_file="$(mktemp)"
  headers_file="$(mktemp)"
  payload="{\"employeeId\":\"$employee_id\",\"clientEventId\":\"$event_id\",\"occurredAt\":\"2026-12-17T09:00:00Z\"}"

  if status="$(curl --silent --show-error --output "$response_file" --dump-header "$headers_file" --write-out '%{http_code}' \
    -H "Authorization: Bearer $token" \
    -H "X-Correlation-Id: $correlation_id" \
    -H "X-Authenticated-Tenant-Id: tenant-spoofed" \
    -H "X-Authenticated-Employee-Id: employee-spoofed" \
    -H "Content-Type: application/json" \
    --data "[$payload]" "$GATEWAY_URL/api/time-clock/events/sync")"; then
    :
  else
    status="000"
  fi

  if [ "$status" != "200" ]; then
    echo "H08 sync failed for tenant $tenant: expected HTTP 200, received $status." >&2
    rm -f "$response_file" "$headers_file"
    exit 1
  fi
  actual="$(jq -r '.[0].status // empty' "$response_file")"
  returned_event_id="$(jq -r '.[0].clientEventId // empty' "$response_file")"
  response_correlation_id="$(awk 'tolower($1) == "x-correlation-id:" {gsub("\r", "", $2); print $2; exit}' "$headers_file")"
  rm -f "$response_file" "$headers_file"

  if [ "$actual" != "$expected" ] || [ "$returned_event_id" != "$event_id" ] || [ "$response_correlation_id" != "$correlation_id" ]; then
    echo "H08 sync assertion failed for tenant $tenant (status=$actual, correlation-preserved=$([ "$response_correlation_id" = "$correlation_id" ] && echo yes || echo no))." >&2
    exit 1
  fi
  echo "H08 tenant $tenant sync returned $expected with trusted identity boundary and correlation ID."
}

echo "Checking malformed JWT rejection on the H08 sync endpoint..."
sync_invalid_file="$(mktemp)"
if sync_invalid_status="$(curl --silent --show-error --output "$sync_invalid_file" --write-out '%{http_code}' \
  -H "Authorization: Bearer invalid.jwt.token" -H "Content-Type: application/json" \
  --data '[]' "$GATEWAY_URL/api/time-clock/events/sync")"; then :; else sync_invalid_status="000"; fi
rm -f "$sync_invalid_file"
case "$sync_invalid_status" in
  401|403) echo "Malformed JWT rejected by H08 sync endpoint (HTTP $sync_invalid_status)." ;;
  *) echo "H08 sync invalid-token check failed (HTTP $sync_invalid_status)." >&2; exit 1 ;;
esac

echo "Checking H08 idempotent retry and tenant isolation through the Gateway..."
assert_sync_result "A" "$TENANT_A_TOKEN" "$TENANT_A_EMPLOYEE_ID" "$SYNC_EVENT_ID" "CREATED"
assert_sync_result "A" "$TENANT_A_TOKEN" "$TENANT_A_EMPLOYEE_ID" "$SYNC_EVENT_ID" "EXISTING"
assert_sync_result "B" "$TENANT_B_TOKEN" "$TENANT_B_EMPLOYEE_ID" "$SYNC_EVENT_ID" "CREATED"

echo "H08 Gateway-to-service sync smoke passed."


echo "Authenticated gateway and H08 sync smoke passed."
