#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=package-common.sh
source "$SCRIPT_DIR/package-common.sh"
package_common_init vault "$@"
command -v cargo >/dev/null 2>&1 || package_fail 'cargo is required'

package_make_root vault-service
cd "$PACKAGE_ROOT_DIR"
VAULT_RELEASE_VERSION="$PACKAGE_UNIT_VERSION" cargo build --locked --release \
  -p yeying-vault-server --target-dir "$PACKAGE_ROOT_DIR/target"

mkdir -p "$PACKAGE_DIR/bin" "$PACKAGE_DIR/scripts" "$PACKAGE_DIR/migrations"
install -m 0755 target/release/yeying-vault "$PACKAGE_DIR/bin/yeying-vault"
for script in starter health-check test smoke upgrade init-keyring; do
  install -m 0755 "scripts/$script.sh" "$PACKAGE_DIR/scripts/$script.sh"
done
cp .env.example .env.production.example README.md openapi.yaml "$PACKAGE_DIR/"
cp -R deploy "$PACKAGE_DIR/deploy"
cp migrations/*.sql "$PACKAGE_DIR/migrations/"
printf '%s\n' "$PACKAGE_UNIT_VERSION" > "$PACKAGE_DIR/.version"
package_finish_artifact service vault
package_finish
