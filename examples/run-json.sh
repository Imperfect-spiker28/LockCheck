#!/usr/bin/env bash
set -euo pipefail
echo 'Running LockCheck checks'
pytest -q
