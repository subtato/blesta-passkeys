#!/bin/bash
# The PHP versions to test, as a JSON array: every minor from the plugin's minimum
# (config.platform.php in tests/composer.json) up to the newest version php.net supports.
# A new PHP release joins the test matrix without any change here.
set -euo pipefail
cd "$(dirname "$0")/.."
min=$(jq -r '.config.platform.php' tests/composer.json)
active=$(curl -fsS --retry 3 https://www.php.net/releases/active.php | jq -c '[to_entries[].value | keys[]]')
jq -cn --arg min "$min" --argjson active "$active" '
  def v: split(".") | map(tonumber);
  ($min | v) as $lo
  | [$active[] | select(v >= $lo)] as $newer
  | ([$newer[] | v | select(.[0] == $lo[0]) | .[1]] | max // $lo[1]) as $top
  | [range($lo[1]; $top + 1) | "\($lo[0]).\(.)"] + $newer
  | unique_by(v) | sort_by(v)'
