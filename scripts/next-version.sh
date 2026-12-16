#!/bin/bash
# The version of the next release: the newest release bumped by the highest release:major, release:minor or
# release:patch label among the pull requests merged into main or dev since it (patch when none has one).
# Before the first release, config.json's version as it is.
# Needs gh with GH_TOKEN and REPO (owner/name). PR_LABELS, one per line, adds the labels of the pull request
# just merged, which GitHub's search may not have indexed yet.
set -euo pipefail
cd "$(dirname "$0")/.."
release=$(gh release list --repo "$REPO" --exclude-drafts --exclude-pre-releases --limit 1 \
  --json tagName,publishedAt --jq '.[0] // empty | "\(.tagName) \(.publishedAt)"')
if [ -z "$release" ]; then
  sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' config.json
  exit 0
fi
read -r tag since <<< "$release"
labels=$(
  for base in main dev; do
    gh pr list --repo "$REPO" --base "$base" --state merged --search "merged:>$since" --limit 1000 \
      --json labels --jq '.[].labels[].name'
  done
  printf '%s\n' "${PR_LABELS:-}"
)
IFS=. read -r major minor patch <<< "${tag#v}"
if grep -qx release:major <<< "$labels"; then
  echo "$((major + 1)).0.0"
elif grep -qx release:minor <<< "$labels"; then
  echo "$major.$((minor + 1)).0"
else
  echo "$major.$minor.$((patch + 1))"
fi
