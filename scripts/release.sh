#!/bin/bash
# Cut a release:  scripts/release.sh 1.0.0
# Tests, sets the version in config.json, tags v<version> and pushes. The Release
# workflow then builds the zip and publishes the GitHub release.
set -euo pipefail
cd "$(dirname "$0")/.."
version=${1:-}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "usage: scripts/release.sh X.Y.Z" >&2; exit 2; }
[ "$(git branch --show-current)" = main ] || { echo "release from main" >&2; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "commit or stash your changes first" >&2; exit 1; }
git fetch -q --tags origin main
git merge-base --is-ancestor origin/main HEAD || { echo "main is behind origin" >&2; exit 1; }
! git rev-parse -q --verify "refs/tags/v$version" >/dev/null || { echo "v$version already exists" >&2; exit 1; }

tests/run.sh

sed -i.bak "s/\"version\": *\"[^\"]*\"/\"version\": \"$version\"/" config.json && rm config.json.bak
git diff --quiet || git commit -qm "Release $version" config.json
scripts/package.sh
read -rp "Push main and v$version to origin? [y/N] " answer
[[ $answer == [yY] ]] || { echo "not pushed; any version commit stays local"; exit 1; }
git tag -a "v$version" -m "Release $version"
git push --atomic origin main "v$version"
