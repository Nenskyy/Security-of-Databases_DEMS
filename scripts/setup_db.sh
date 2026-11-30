#!/usr/bin/env bash
#If the script breaks, stop any other command running, we do not want a half state
set -euo pipefail
#Change to the correct directory
cd "$(dirname "$0")/.."

#Use venv python to run our scripts, which has the correct environment setup via venv/pip
#See setup_environment.sh for venv environment setup
echo "setup schema"
.venv/bin/python scripts/setup_schema.py
echo "setup RBAC"
.venv/bin/python scripts/setup_rbac.py
echo "generate example data"
.venv/bin/python scripts/generate_data.py
