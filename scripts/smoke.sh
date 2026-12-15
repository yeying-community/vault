#!/usr/bin/env bash
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PROJECT_DIR=$(dirname "$SCRIPT_DIR")
BASE_URL="${VAULT_SMOKE_BASE_URL:-${HEALTH_BASE_URL:-http://127.0.0.1:8200}}"
BASE_URL="${BASE_URL%/}"
TOKEN="${VAULT_SMOKE_TOKEN:-}"
RUN_ID="${TEST_RUN_ID:-$(date +%Y%m%d%H%M%S)-$$}"
ITEM_ID="smoke-${RUN_ID}"
VAULT_ID=""

if [ -z "$TOKEN" ]; then
  echo "VAULT_SMOKE_TOKEN is required for smoke tests" >&2
  exit 2
fi
command -v curl >/dev/null 2>&1 || { echo "curl is required" >&2; exit 3; }
command -v python3 >/dev/null 2>&1 || { echo "python3 is required" >&2; exit 3; }

api() {
  method="$1"; path="$2"; body="${3:-}"
  if [ -n "$body" ]; then
    curl -sS --max-time 10 -X "$method" "$BASE_URL$path" \
      -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d "$body"
  else
    curl -sS --max-time 10 -X "$method" "$BASE_URL$path" -H "Authorization: Bearer $TOKEN"
  fi
}

json_get() {
  expression="$1"
  python3 -c "import json,sys; print(json.load(sys.stdin)$expression)" 2>/dev/null
}

cleanup() {
  rc=0
  if [ -n "$VAULT_ID" ]; then
    api DELETE "/api/v1/public/vaults/$VAULT_ID/items/$ITEM_ID?expectedRevision=1" >/dev/null 2>&1 || rc=1
    api DELETE "/api/v1/public/vaults/$VAULT_ID" >/dev/null 2>&1 || rc=1
  fi
  return "$rc"
}
trap 'cleanup || true' EXIT

curl -fsS --max-time 5 "$BASE_URL/health/ready" >/dev/null
CREATE=$(api POST "/api/v1/public/vaults" "{\"nameCiphertext\":\"c21va2UtbmFtZQ\",\"nameNonce\":\"smoke-nonce\",\"nameAad\":\"smoke-aad\"}")
VAULT_ID=$(printf '%s' "$CREATE" | json_get "['data']['vaultId']")
[ -n "$VAULT_ID" ] || { echo "failed to create smoke vault: $CREATE" >&2; exit 1; }

PUT=$(api PUT "/api/v1/public/vaults/$VAULT_ID/items/$ITEM_ID" "{\"itemType\":\"login\",\"ciphertext\":\"c21va2UtY2lwaGVydGV4dA\",\"nonce\":\"smoke-item-nonce\",\"aad\":\"smoke-item-aad\",\"expectedRevision\":0,\"keyEpoch\":1}")
printf '%s' "$PUT" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["code"]=="OK" and d["data"]["itemId"]' >/dev/null

EXPORT=$(api GET "/api/v1/public/vaults/$VAULT_ID/export")
printf '%s' "$EXPORT" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["code"]=="OK"; assert any(i["itemId"] for i in d["data"]["items"])' >/dev/null

if ! cleanup; then
  trap - EXIT
  echo "smoke cleanup failed; inspect vault=$VAULT_ID item=$ITEM_ID" >&2
  exit 5
fi
trap - EXIT
echo "SMOKE PASS vault=$VAULT_ID item=$ITEM_ID"
