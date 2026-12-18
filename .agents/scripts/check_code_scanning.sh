#!/usr/bin/env bash
set -euo pipefail

if [ -f ".env" ]; then
  set -a
  # shellcheck disable=SC1091
  source ".env"
  set +a
fi

TOKEN="${GH_TOKEN:-${GITHUB_API_KEY:-${GITHUB_TOKEN:-}}}"
if [ -z "$TOKEN" ]; then
  exit 0
fi

OPEN_ALERTS=$(GH_TOKEN="$TOKEN" gh api "repos/pphothidaen/homeshield/code-scanning/alerts?state=open" \
  --jq 'length' 2>/dev/null || echo "0")

if [ "${OPEN_ALERTS:-0}" -gt 0 ]; then
  echo "[code-scanning-hook] Warning: $OPEN_ALERTS open GitHub Code Scanning alert(s) remaining in pphothidaen/homeshield."
  GH_TOKEN="$TOKEN" gh api "repos/pphothidaen/homeshield/code-scanning/alerts?state=open" \
    --jq '.[] | "  - #\(.number) [\(.rule.security_severity_level)] \(.most_recent_instance.location.path):\(.most_recent_instance.location.start_line) (\(.rule.id))"' 2>/dev/null || true
fi
