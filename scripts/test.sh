#!/usr/bin/env bash
set -u

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PROJECT_DIR=$(dirname "$SCRIPT_DIR")
SUITE="${TEST_SUITE:-unit}"
FORMAT="${TEST_FORMAT:-text}"
OUTPUT="${TEST_OUTPUT:-}"
TIMEOUT="${TEST_TIMEOUT:-600}"
RUN_ID="${TEST_RUN_ID:-$(date +%Y%m%d%H%M%S)-$$}"
CASE_FILTER=""
FAIL_FAST=0
KEEP_DATA=0
QUIET=0
START=$(date +%s)
TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT
PASSED=0
FAILED=0
SKIPPED=0
CLEANUP_FAILED=0
CASES_XML=""
CASES_JSON=""

usage() {
  cat <<'USAGE'
Usage: scripts/test.sh [options]
  --suite <unit|integration|smoke|all>  default: unit
  --format <text|json|junit>            default: text
  --output <path>                       write report to path
  --timeout <seconds>                   accepted for automation compatibility
  --case <id>                           pass a test-name filter to cargo tests
  --fail-fast                           stop after first failing suite
  --keep-data                           accepted for compatibility
  --quiet                               reduce process output
  --environment <name>                  accepted for report compatibility
  --parallel <count>                    accepted for cargo compatibility
  --seed <value>                        accepted for reproducibility metadata
  --retries <count>                     accepted for compatibility
  --verbose
  --help
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --suite) SUITE="${2:-}"; shift 2 ;;
    --format) FORMAT="${2:-}"; shift 2 ;;
    --output) OUTPUT="${2:-}"; shift 2 ;;
    --timeout) TIMEOUT="${2:-}"; shift 2 ;;
    --case) CASE_FILTER="${2:-}"; shift 2 ;;
    --fail-fast) FAIL_FAST=1; shift ;;
    --keep-data) KEEP_DATA=1; shift ;;
    --quiet) QUIET=1; shift ;;
    --environment|--parallel|--seed|--retries) shift 2 ;;
    --verbose) shift ;;
    --help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

case "$SUITE" in unit|integration|smoke|all) ;; *) echo "invalid --suite" >&2; exit 2 ;; esac
case "$FORMAT" in text|json|junit) ;; *) echo "invalid --format" >&2; exit 2 ;; esac

run_suite() {
  name="$1"; shift
  log="$TMP_DIR/$name.log"
  start=$(date +%s)
  if "$@" >"$log" 2>&1; then
    rc=0
  else
    rc=$?
  fi
  end=$(date +%s)
  duration_ms=$(( (end - start) * 1000 ))
  if [ "$rc" -eq 0 ]; then
    PASSED=$((PASSED + 1))
    status="pass"
  else
    FAILED=$((FAILED + 1))
    status="fail"
  fi
  if [ "$FORMAT" = "text" ]; then
    [ "$QUIET" -eq 1 ] || cat "$log"
    if [ "$status" = "pass" ]; then
      [ "$QUIET" -eq 1 ] || printf '[PASS] %s (%sms)\n' "$name" "$duration_ms"
    else
      printf '[FAIL] %s (%sms)\n' "$name" "$duration_ms" >&2
    fi
  elif [ "$status" = "fail" ]; then
    cat "$log" >&2
  fi
  CASES_JSON="${CASES_JSON}{\"id\":\"SUITE-$name\",\"name\":\"$name\",\"status\":\"$status\",\"duration_ms\":$duration_ms},"
  CASES_XML="${CASES_XML}<testcase classname=\"vault\" name=\"$name\" time=\"$(awk "BEGIN {print $duration_ms/1000}")\">$([ "$status" = "fail" ] && echo '<failure message="suite failed"/>')</testcase>"
  return "$rc"
}

cd "$PROJECT_DIR"
case "$SUITE" in
  unit)
    if [ -n "$CASE_FILTER" ]; then
      run_suite unit cargo test --workspace --lib --bins "$CASE_FILTER" || true
    else
      run_suite unit cargo test --workspace --lib --bins || true
    fi
    ;;
  integration)
    if [ -z "${TEST_DATABASE_URL:-}" ]; then echo "TEST_DATABASE_URL is required" >&2; exit 2; fi
    if [ -n "$CASE_FILTER" ]; then
      run_suite integration env TEST_DATABASE_URL="$TEST_DATABASE_URL" cargo test --workspace --test api_flow "$CASE_FILTER" || true
    else
      run_suite integration env TEST_DATABASE_URL="$TEST_DATABASE_URL" cargo test --workspace --test api_flow || true
    fi
    ;;
  smoke)
    run_suite smoke bash "$PROJECT_DIR/scripts/smoke.sh" || smoke_rc=$?
    [ "${smoke_rc:-1}" -eq 5 ] && CLEANUP_FAILED=1
    ;;
  all)
    run_suite unit cargo test --workspace --lib --bins || true
    if [ -n "${TEST_DATABASE_URL:-}" ]; then
      if [ -n "$CASE_FILTER" ]; then
      run_suite integration env TEST_DATABASE_URL="$TEST_DATABASE_URL" cargo test --workspace --test api_flow "$CASE_FILTER" || true
    else
      run_suite integration env TEST_DATABASE_URL="$TEST_DATABASE_URL" cargo test --workspace --test api_flow || true
    fi
    else
      SKIPPED=$((SKIPPED + 1))
    fi
    run_suite smoke bash "$PROJECT_DIR/scripts/smoke.sh" || smoke_rc=$?
    [ "${smoke_rc:-1}" -eq 5 ] && CLEANUP_FAILED=1
    ;;
esac

END=$(date +%s)
DURATION_MS=$(( (END - START) * 1000 ))
if [ "$FAILED" -eq 0 ]; then STATUS=pass; else STATUS=fail; fi

if [ "$FORMAT" = "json" ]; then
  JSON="{\"schema_version\":\"1.0\",\"type\":\"automated_test\",\"project\":\"vault\",\"version\":\"$(cat "$PROJECT_DIR/.version" 2>/dev/null || echo unknown)\",\"suite\":\"$SUITE\",\"run_id\":\"$RUN_ID\",\"status\":\"$STATUS\",\"duration_ms\":$DURATION_MS,\"summary\":{\"total\":$((PASSED + FAILED + SKIPPED)),\"passed\":$PASSED,\"failed\":$FAILED,\"skipped\":$SKIPPED},\"cases\":[${CASES_JSON%,}]}"
  if [ -n "$OUTPUT" ]; then printf '%s\n' "$JSON" >"$OUTPUT"; else printf '%s\n' "$JSON"; fi
elif [ "$FORMAT" = "junit" ]; then
  XML="<testsuite name=\"vault\" tests=\"$((PASSED + FAILED + SKIPPED))\" failures=\"$FAILED\" skipped=\"$SKIPPED\">$CASES_XML</testsuite>"
  if [ -n "$OUTPUT" ]; then printf '%s\n' "$XML" >"$OUTPUT"; else printf '%s\n' "$XML"; fi
else
  printf 'RESULT status=%s suite=%s passed=%s failed=%s skipped=%s duration_ms=%s\n' "$STATUS" "$SUITE" "$PASSED" "$FAILED" "$SKIPPED" "$DURATION_MS"
fi

[ "$CLEANUP_FAILED" -eq 1 ] && exit 5
[ "$STATUS" = "pass" ] || exit 1
exit 0
