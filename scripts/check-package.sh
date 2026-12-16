#!/bin/bash
# Build the release archive (scripts/package.sh) and check its layout; prints the archive's path.
# Run by the Tests workflow on pull requests and by the Release workflow before it publishes.
set -euo pipefail
cd "$(dirname "$0")/.."
zip=$(scripts/package.sh)
files=$(unzip -Z1 "$zip")
for f in passkeys_plugin.php config.json README.txt INSTALL.txt LICENSE.txt; do
  grep -qx "plugins/passkeys/$f" <<< "$files" || { echo "missing $f" >&2; exit 1; }
done
if grep -v '^plugins/' <<< "$files" >&2; then echo "files outside plugins/" >&2; exit 1; fi
if grep -E '^plugins/passkeys/(tests|scripts|packaging|\.)' <<< "$files" >&2; then echo "files that should not ship" >&2; exit 1; fi
echo "$zip"
