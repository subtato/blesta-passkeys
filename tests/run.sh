#!/bin/bash
# Lint and test the plugin with PHP and a throwaway MariaDB (needs Docker).
#   tests/run.sh                        database library from Packagist
#   BLESTA=/path/to/blesta tests/run.sh use the copy in an unpacked Blesta release
#   PHP=8.1 tests/run.sh                another PHP version (default 8.3)
set -euo pipefail
cd "$(dirname "$0")/.."
PHP=${PHP:-8.3}
if [ -n "${BLESTA:-}" ]; then
  VENDORS=$BLESTA/vendors
else
  docker run --rm -u "$(id -u):$(id -g)" -e COMPOSER_HOME=/tmp -v "$PWD/tests:/app" composer:2 install --quiet --ignore-platform-reqs
  VENDORS=$PWD/tests/vendor
fi
NET=passkeys-test-$$
trap 'docker rm -f $NET-db >/dev/null 2>&1; docker network rm $NET >/dev/null 2>&1' EXIT
docker network create $NET >/dev/null
docker run -d --name $NET-db --network $NET -e MARIADB_ROOT_PASSWORD=test -e MARIADB_DATABASE=test mariadb:11.4 >/dev/null
for _ in $(seq 60); do docker exec $NET-db healthcheck.sh --connect --innodb_initialized >/dev/null 2>&1 && break; sleep 2; done
docker run --rm --network $NET -v "$PWD:/src:ro" -v "$VENDORS:/vendors:ro" \
  -e PLUGIN=/src -e VENDORS=/vendors -e DB_HOST=$NET-db "php:$PHP-cli" bash -c '
  docker-php-ext-install pdo_mysql >/dev/null 2>&1 || { echo "could not build pdo_mysql" >&2; exit 1; }
  for f in $(find /src -path /src/tests/vendor -prune -o \( -name "*.php" -o -name "*.pdt" \) -print); do
    php -l "$f" >/dev/null || exit 1
  done
  php /src/tests/passkeys.php'
