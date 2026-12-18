#!/usr/bin/env bash
set -euo pipefail
PYTHONPATH=src python3 -m mcp_audit bench --seed 42 --cases 120 --format markdown
