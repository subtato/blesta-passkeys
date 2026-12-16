#!/bin/bash
# Checks that vendor/WebAuthn is the unmodified upstream release named in vendor/WebAuthn/VERSION.
#   scripts/check-vendor.sh           integrity only
#   scripts/check-vendor.sh --latest  also fail when upstream has a newer release
set -euo pipefail
cd "$(dirname "$0")/.."
read -r tag commit < <(sed -nE 's#^lbuchs/WebAuthn (v[0-9.]+) \(([0-9a-f]{40})\).*#\1 \2#p' vendor/WebAuthn/VERSION)
[ -n "${commit:-}" ] || { echo "vendor/WebAuthn/VERSION does not name a tag and commit" >&2; exit 1; }
upstream=https://github.com/lbuchs/WebAuthn
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
git clone -q --depth 1 --branch "$tag" "$upstream" "$tmp/upstream" 2>/dev/null
[ "$(git -C "$tmp/upstream" rev-parse HEAD)" = "$commit" ] || { echo "upstream $tag is no longer commit $commit" >&2; exit 1; }
diff -r -x LICENSE -x VERSION "$tmp/upstream/src" vendor/WebAuthn
cmp "$tmp/upstream/LICENSE" vendor/WebAuthn/LICENSE
echo "vendor/WebAuthn matches $tag ($commit)"
if [ "${1:-}" = --latest ]; then
  latest=$(git ls-remote --tags --refs "$upstream" | sed 's#.*refs/tags/##' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1)
  [ "$latest" = "$tag" ] || { echo "::warning::lbuchs/WebAuthn $latest is out; vendored is $tag"; exit 1; }
  echo "$tag is the latest release"
fi
