#!/usr/bin/env bash
echo '### LockCheck Verification' >> "$GITHUB_STEP_SUMMARY"
pytest -q >> "$GITHUB_STEP_SUMMARY"
