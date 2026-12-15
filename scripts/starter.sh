#!/usr/bin/env bash
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PROJECT_DIR=$(dirname "$SCRIPT_DIR")
RUN_DIR="$PROJECT_DIR/run"
LOG_DIR="$PROJECT_DIR/logs"
PID_FILE="$RUN_DIR/vault.pid"
STOP_TIMEOUT_SECONDS="${STOP_TIMEOUT_SECONDS:-30}"
FORCE_STOP_TIMEOUT_SECONDS="${FORCE_STOP_TIMEOUT_SECONDS:-5}"

if [ -n "${VAULT_BIN:-}" ] && [ -x "$VAULT_BIN" ]; then
  VAULT_BIN="$VAULT_BIN"
elif [ -x "$PROJECT_DIR/bin/yeying-vault" ]; then
  VAULT_BIN="$PROJECT_DIR/bin/yeying-vault"
elif [ -x "$PROJECT_DIR/target/release/yeying-vault" ]; then
  VAULT_BIN="$PROJECT_DIR/target/release/yeying-vault"
elif [ -x "$PROJECT_DIR/target/debug/yeying-vault" ]; then
  VAULT_BIN="$PROJECT_DIR/target/debug/yeying-vault"
else
  echo "yeying-vault binary not found" >&2
  exit 1
fi

is_running() {
  [ -f "$PID_FILE" ] || return 1
  pid=$(cat "$PID_FILE" 2>/dev/null || true)
  [ -n "$pid" ] || return 1
  kill -0 "$pid" 2>/dev/null
}

start() {
  if is_running; then
    echo "vault is already running (pid $(cat "$PID_FILE"))"
    return 0
  fi
  mkdir -p "$RUN_DIR" "$LOG_DIR"
  cd "$PROJECT_DIR"
  nohup "$VAULT_BIN" >>"$LOG_DIR/vault.log" 2>&1 &
  pid=$!
  echo "$pid" >"$PID_FILE"
  sleep 1
  if ! kill -0 "$pid" 2>/dev/null; then
    echo "vault failed to start; see $LOG_DIR/vault.log" >&2
    rm -f "$PID_FILE"
    return 1
  fi
  echo "vault started (pid $pid)"
}

stop() {
  if ! is_running; then
    echo "vault is not running"
    rm -f "$PID_FILE"
    return 0
  fi
  pid=$(cat "$PID_FILE")
  kill -TERM "$pid" 2>/dev/null || true
  waited=0
  while kill -0 "$pid" 2>/dev/null; do
    if [ "$waited" -ge "$STOP_TIMEOUT_SECONDS" ]; then
      break
    fi
    sleep 1
    waited=$((waited + 1))
  done
  if kill -0 "$pid" 2>/dev/null; then
    kill -KILL "$pid" 2>/dev/null || true
    waited=0
    while kill -0 "$pid" 2>/dev/null; do
      if [ "$waited" -ge "$FORCE_STOP_TIMEOUT_SECONDS" ]; then
        echo "vault process $pid did not exit after SIGKILL" >&2
        return 1
      fi
      sleep 1
      waited=$((waited + 1))
    done
  fi
  rm -f "$PID_FILE"
  echo "vault stopped"
}

restart() {
  stop
  start
}

status() {
  if is_running; then
    echo "vault is running (pid $(cat "$PID_FILE"))"
  else
    echo "vault is not running"
    return 1
  fi
}

case "${1:-start}" in
  start) start ;;
  stop) stop ;;
  restart) restart ;;
  status) status ;;
  *) echo "usage: $0 [start|stop|restart|status]" >&2; exit 2 ;;
esac
