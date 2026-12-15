#!/usr/bin/env bash
set -u

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PROJECT_DIR=$(dirname "$SCRIPT_DIR")
BASE_URL="${HEALTH_BASE_URL:-${VAULT_HEALTH_BASE_URL:-http://127.0.0.1:8200}}"
LEVEL="${HEALTH_LEVEL:-readiness}"
TIMEOUT="${HEALTH_TIMEOUT:-10}"
RETRIES="${HEALTH_RETRIES:-0}"
INTERVAL="${HEALTH_INTERVAL:-2}"
FORMAT="${HEALTH_FORMAT:-text}"
QUIET=0
VERSION=$(cat "$PROJECT_DIR/.version" 2>/dev/null || echo "unknown")

usage() {
  cat <<'USAGE'
Usage: scripts/health-check.sh [options]

Options:
  --level <liveness|readiness|dependency|all>  default: readiness
  --timeout <seconds>                          default: 10
  --retries <count>                            default: 0
  --interval <seconds>                         default: 2
  --format <text|json>                         default: text
  --base-url <url>                             override health base URL
  --quiet
  --help
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --level) LEVEL="${2:-}"; shift 2 ;;
    --timeout) TIMEOUT="${2:-}"; shift 2 ;;
    --retries) RETRIES="${2:-}"; shift 2 ;;
    --interval) INTERVAL="${2:-}"; shift 2 ;;
    --format) FORMAT="${2:-}"; shift 2 ;;
    --base-url) BASE_URL="${2:-}"; shift 2 ;;
    --quiet) QUIET=1; shift ;;
    --help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$LEVEL" in liveness|readiness|dependency|all) ;; *) echo "invalid --level" >&2; exit 2 ;; esac
case "$FORMAT" in text|json) ;; *) echo "invalid --format" >&2; exit 2 ;; esac
case "$TIMEOUT$RETRIES$INTERVAL" in *[!0-9]*|'') echo "timeout/retries/interval must be integers" >&2; exit 2 ;; esac
command -v curl >/dev/null 2>&1 || { echo "curl is required" >&2; exit 3; }

BASE_URL="${BASE_URL%/}"
START=$(date +%s)
PASSED=0
FAILED=0
WARNED=0
SKIPPED=0
TIMEOUT_SEEN=0
JSON_CHECKS=""

json_escape() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

run_check() {
  name="$1"
  url="$2"
  attempt=0
  while :; do
    code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time "$TIMEOUT" "$url" 2>/dev/null)
    rc=$?
    if [ "$rc" -eq 28 ]; then TIMEOUT_SEEN=1; fi
    if [ "$code" = "200" ]; then
      PASSED=$((PASSED + 1))
      [ "$QUIET" -eq 1 ] || printf '[PASS] %s: %s returned 200\n' "$name" "$url"
      JSON_CHECKS="${JSON_CHECKS}{\"name\":\"$name\",\"status\":\"pass\",\"message\":\"HTTP 200\"},"
      return 0
    fi
    if [ "$attempt" -ge "$RETRIES" ]; then
      FAILED=$((FAILED + 1))
      printf '[FAIL] %s: %s returned %s (curl=%s)\n' "$name" "$url" "${code:-none}" "$rc" >&2
      JSON_CHECKS="${JSON_CHECKS}{\"name\":\"$name\",\"status\":\"fail\",\"message\":\"HTTP ${code:-none}\"},"
      return 1
    fi
    attempt=$((attempt + 1))
    sleep "$INTERVAL"
  done
}

STATUS=pass
case "$LEVEL" in
  liveness)
    run_check "liveness" "$BASE_URL/health/live" || STATUS=fail
    ;;
  readiness)
    run_check "readiness" "$BASE_URL/health/ready" || STATUS=fail
    ;;
  dependency)
    run_check "dependency" "$BASE_URL/health/ready" || STATUS=fail
    ;;
  all)
    run_check "liveness" "$BASE_URL/health/live" || STATUS=fail
    run_check "readiness" "$BASE_URL/health/ready" || STATUS=fail
    run_check "dependency" "$BASE_URL/health/ready" || STATUS=fail
    ;;
esac

END=$(date +%s)
DURATION_MS=$(( (END - START) * 1000 ))

if [ "$FORMAT" = "json" ]; then
  JSON_CHECKS="${JSON_CHECKS%,}"
  printf '{"schema_version":"1.0","type":"health_check","project":"vault","version":"%s","level":"%s","status":"%s","duration_ms":%s,"summary":{"passed":%s,"warned":%s,"failed":%s,"skipped":%s},"checks":[%s]}\n' \
    "$(json_escape "$VERSION")" "$LEVEL" "$STATUS" "$DURATION_MS" "$PASSED" "$WARNED" "$FAILED" "$SKIPPED" "$JSON_CHECKS"
else
  printf 'RESULT status=%s passed=%s warned=%s failed=%s duration_ms=%s\n' "$STATUS" "$PASSED" "$WARNED" "$FAILED" "$DURATION_MS"
fi

if [ "$STATUS" = "pass" ]; then exit 0; fi
if [ "$TIMEOUT_SEEN" -eq 1 ]; then exit 4; fi
exit 1
