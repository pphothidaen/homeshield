#!/usr/bin/env bash
# Keep release-facing documentation aligned with the newest CHANGELOG release.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$repo_root"

if [ ! -f CHANGELOG.md ]; then
  echo "[docs-sync-hook] Missing CHANGELOG.md." >&2
  exit 1
fi

latest_ver=$(sed -nE 's/^## ([0-9]+\.[0-9]+\.[0-9]+).*/\1/p' CHANGELOG.md | head -n 1)
if [ -z "$latest_ver" ]; then
  echo "[docs-sync-hook] Cannot determine the latest release from CHANGELOG.md." >&2
  exit 1
fi

failures=0
fail() {
  echo "[docs-sync-hook] $*" >&2
  failures=$((failures + 1))
}

grep -Fq "version = \"${latest_ver}\"" pyproject.toml \
  || fail "pyproject.toml: version is not ${latest_ver}."
grep -Fq "version = \"${latest_ver}\"" rust/Cargo.toml \
  || fail "rust/Cargo.toml: version is not ${latest_ver}."

for readme in README*.md; do
  [ -f "$readme" ] || continue
  grep -Fq "version-v${latest_ver}-blue.svg" "$readme" || fail "$readme: release badge is not v${latest_ver}."
  grep -Eq "^> ### .*\`v${latest_ver}\` \(\[CHANGELOG\]\(CHANGELOG\.md\)\)" "$readme" \
    || fail "$readme: Latest Release highlight does not link to CHANGELOG.md for v${latest_ver}."
  highlight_count=$(sed -n '/^> ### .*`v'"$latest_ver"'`/,/^$/p' "$readme" | grep -c '^> \* ' || true)
  [ "$highlight_count" -ge 5 ] || fail "$readme: expected at least 5 current-release highlight bullets, found $highlight_count."
  if [ "$readme" != "README.md" ] && grep -Fq "Standalone Router Performance Pack" "$readme"; then
    fail "$readme: contains untranslated English highlight heading 'Standalone Router Performance Pack'."
  fi
done

for release_feature in 'Standalone Router Performance Pack' '60/25/5/5/5 Threat Quota' 'Standalone Router Observability' 'PON 7.0 Compatibility' 'Safer ARMv7 Releases and Router Deploys' 'Independent LAN Forwarding Recovery' 'Release Security and Governance' 'Localized Release Highlights'; do
  grep -Fq "$release_feature" README.md \
    || fail "README.md: English highlights are missing '$release_feature'."
done

# These documents present the current release to maintainers and must not lag
# behind the localized README highlights. Historical release notes are excluded.
grep -Fq "HomeShield v${latest_ver}" docs/APPENDIX.md \
  || fail "docs/APPENDIX.md: current-release footer is not v${latest_ver}."
grep -Fq "Current release: v${latest_ver}" docs/HANDOFF.md \
  || fail "docs/HANDOFF.md: current-release summary is not v${latest_ver}."

if [ "$failures" -gt 0 ]; then
  echo "[docs-sync-hook] Release documentation is out of sync with CHANGELOG.md v${latest_ver}." >&2
  exit 1
fi

echo "[docs-sync-hook] Release documentation matches CHANGELOG.md v${latest_ver}."
