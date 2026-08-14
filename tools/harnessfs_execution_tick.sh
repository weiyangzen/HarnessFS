#!/usr/bin/env bash
set -euo pipefail

repo=/home/sansha/Github/HarnessFS
export PATH=/home/sansha/.local/node_modules/.bin:/usr/local/bin:/usr/bin:/bin
export PYTHONDONTWRITEBYTECODE=1

exec /usr/bin/python3 -B "$repo/tools/harnessfs_execution_controller.py" \
  --repo "$repo" tick
