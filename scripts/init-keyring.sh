#!/usr/bin/env bash
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PROJECT_DIR=$(dirname "$SCRIPT_DIR")
VERSION="${1:-1}"
OUT="${VAULT_MASTER_KEYS_FILE:-}"

if [ -z "$OUT" ]; then
  echo "VAULT_MASTER_KEYS_FILE is required" >&2
  exit 2
fi
case "$OUT" in
  /*) ;;
  *) echo "VAULT_MASTER_KEYS_FILE must be an absolute path" >&2; exit 2 ;;
esac
case "$OUT" in
  "$PROJECT_DIR"/*) echo "warning: keyring is inside the project directory; production requires an external protected path" >&2 ;;
esac
if [ -e "$OUT" ]; then
  echo "refusing to overwrite existing keyring: $OUT" >&2
  exit 2
fi

if [ -n "${VAULT_BIN:-}" ] && [ -x "$VAULT_BIN" ]; then
  BIN="$VAULT_BIN"
elif [ -x "$PROJECT_DIR/bin/yeying-vault" ]; then
  BIN="$PROJECT_DIR/bin/yeying-vault"
elif [ -x "$PROJECT_DIR/target/release/yeying-vault" ]; then
  BIN="$PROJECT_DIR/target/release/yeying-vault"
elif [ -x "$PROJECT_DIR/target/debug/yeying-vault" ]; then
  BIN="$PROJECT_DIR/target/debug/yeying-vault"
else
  echo "yeying-vault binary not found" >&2
  exit 3
fi

umask 077
"$BIN" generate-keyring "$VERSION" >"$OUT"
chmod 600 "$OUT"
echo "created keyring $OUT with key version $VERSION"
