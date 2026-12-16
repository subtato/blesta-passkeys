#!/bin/bash
# Lints the plugin and runs tests/passkeys.php with the php on PATH.
# Needs VENDORS (a vendor directory with minphp/record) and an empty database "test" at DB_HOST
# (DB_USER, DB_PASS; default root/test). tests/run.sh provides all of it with Docker.
set -euo pipefail
cd "$(dirname "$0")/.."
while IFS= read -r -d '' f; do
  out=$(php -l "$f" 2>&1) || { echo "$out"; exit 1; }
done < <(find . -path ./tests/vendor -prune -o -path ./tests/node_modules -prune -o \( -name '*.php' -o -name '*.pdt' \) -print0)
PLUGIN=$PWD php -d pcov.directory="$PWD" "tests/${TESTS:-passkeys}.php"   # TESTS=coverage writes tests/coverage.xml
