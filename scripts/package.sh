#!/bin/bash
# Build the release zip from the committed files: dist/blesta-passkeys-<version>.zip
# It unpacks over a Blesta root, as plugins/passkeys/.
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' config.json)
name=blesta-passkeys-$version.zip
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/plugins/passkeys" dist
git archive HEAD | tar -x -C "$tmp/plugins/passkeys"
git show HEAD:packaging/README.txt > "$tmp/plugins/passkeys/README.txt"
git show HEAD:packaging/INSTALL.txt > "$tmp/plugins/passkeys/INSTALL.txt"
git show HEAD:LICENSE > "$tmp/plugins/passkeys/LICENSE.txt"
rm -f "dist/$name"
(cd "$tmp" && zip -qr - plugins) > "dist/$name"
(cd dist && { command -v sha256sum >/dev/null && sha256sum "$name" || shasum -a 256 "$name"; } > "$name.sha256")
echo "dist/$name"
