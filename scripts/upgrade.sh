#!/usr/bin/env bash
set -eu

phase="${1:-}"
current_dir="${2:-}"
target_dir="${3:-}"

usage() {
  echo "usage: $0 <prepare|copy-config|post-copy|finalize> <current-dir> <target-dir>" >&2
  exit 2
}

[ -n "$phase" ] && [ -n "$current_dir" ] && [ -n "$target_dir" ] || usage
[ -d "$target_dir" ] || { echo "target-dir does not exist: $target_dir" >&2; exit 2; }

case "$phase" in
  prepare)
    [ -x "$target_dir/bin/yeying-vault" ] || { echo "target binary missing" >&2; exit 1; }
    [ -f "$target_dir/scripts/starter.sh" ] || { echo "target starter missing" >&2; exit 1; }
    ;;
  copy-config)
    if [ -f "$current_dir/.env" ] && [ ! -f "$target_dir/.env" ]; then
      cp "$current_dir/.env" "$target_dir/.env"
    fi
    ;;
  post-copy|finalize)
    ;;
  *) usage ;;
esac

echo "upgrade phase $phase completed"
