#!/bin/bash
# Lint and test the plugin with PHP 8.3 and a throwaway MariaDB (needs Docker).
# BLESTA is an unpacked Blesta release: the tests use its database library.
#   BLESTA=/path/to/blesta tests/run.sh
set -euo pipefail
cd "$(dirname "$0")/.."
: "${BLESTA:?set BLESTA to an unpacked Blesta directory (the one containing vendors/)}"
NET=passkeys-test-$$
trap 'docker rm -f $NET-db >/dev/null 2>&1; docker network rm $NET >/dev/null 2>&1' EXIT
docker network create $NET >/dev/null
docker run -d --name $NET-db --network $NET -e MARIADB_ROOT_PASSWORD=test -e MARIADB_DATABASE=test mariadb:11.4 >/dev/null
until docker exec $NET-db healthcheck.sh --connect --innodb_initialized >/dev/null 2>&1; do sleep 2; done
docker run --rm --network $NET -v "$PWD:/src:ro" -v "$BLESTA/vendors:/vendors:ro" \
  -e PLUGIN=/src -e VENDORS=/vendors -e DB_HOST=$NET-db php:8.3-cli bash -c '
  docker-php-ext-install pdo_mysql >/dev/null 2>&1 || exit 1
  for f in $(find /src -name "*.php" -o -name "*.pdt"); do php -l "$f" >/dev/null || exit 1; done
  php /src/tests/passkeys.php'
