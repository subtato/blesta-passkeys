#!/bin/bash
# Each workflow with a gate job (the one check a ruleset requires) must list every other job
# of that workflow in the gate's needs, so a new job can never bypass the required check.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -I - .github/workflows/*.yml <<'PY'
import re, sys
failed = False
for path in sys.argv[1:]:
    text = open(path).read()
    jobs_block = text.split('\njobs:\n', 1)[1]
    jobs = re.findall(r'^  ([A-Za-z0-9_-]+):\s*$', jobs_block, re.M)
    if 'gate' not in jobs:
        continue
    gate = jobs_block.split('\n  gate:\n', 1)[1]
    needs = set(re.search(r'^    needs: \[([^\]]*)\]', gate, re.M).group(1).replace(' ', '').split(','))
    missing = set(jobs) - needs - {'gate'}
    print(f"{path}: gate needs {', '.join(sorted(needs))}" + (f"; MISSING {', '.join(sorted(missing))}" if missing else ''))
    failed |= bool(missing)
sys.exit(1 if failed else 0)
PY
