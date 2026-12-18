#!/usr/bin/env bash
set -euo pipefail

if [ ! -f "CHANGELOG.md" ]; then
  exit 0
fi

LATEST_VER=$(grep -m1 -E '^## [0-9]+\.[0-9]+\.[0-9]+' CHANGELOG.md | sed -E 's/^## ([0-9]+\.[0-9]+\.[0-9]+).*/\1/')
if [ -z "$LATEST_VER" ]; then
  exit 0
fi

MISMATCHES=0
for f in README*.md; do
  [ -f "$f" ] || continue
  if ! grep -q "version-v${LATEST_VER}-blue\.svg" "$f" || ! grep -q "\`v${LATEST_VER}\` (\[CHANGELOG\](CHANGELOG\.md))" "$f"; then
    echo "[docs-sync-hook] Out-of-sync: $f does not match CHANGELOG.md (v${LATEST_VER})"
    MISMATCHES=$((MISMATCHES + 1))
  fi
done

if [ "$MISMATCHES" -gt 0 ]; then
  echo "[docs-sync-hook] Warning: $MISMATCHES README file(s) out of sync with CHANGELOG.md v${LATEST_VER}."
fi
