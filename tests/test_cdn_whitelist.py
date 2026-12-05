"""
Tests verifying that the Tier 0 PRIMARY_CDN_URL hostname is whitelisted
and that config/whitelist.txt contains no duplicate domain entries.
"""

import re
import urllib.parse
from pathlib import Path

from scripts import compile_blocklist

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ADBLOCK_CONF = PROJECT_ROOT / "config" / "adblock.conf"
WHITELIST_FILE = PROJECT_ROOT / "config" / "whitelist.txt"


def _extract_primary_cdn_hostname(conf_path: Path) -> str:
    content = conf_path.read_text(encoding="utf-8")
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        match = re.match(r'^PRIMARY_CDN_URL\s*=\s*["\']?([^"\'\s]+)["\']?$', line)
        if match:
            parsed = urllib.parse.urlparse(match.group(1))
            assert parsed.hostname, f"Could not parse hostname from PRIMARY_CDN_URL: {match.group(1)!r}"
            return parsed.hostname.lower()
    raise AssertionError(f"PRIMARY_CDN_URL not found in {conf_path}")


def _parse_whitelist_entries(whitelist_path: Path) -> list[str]:
    entries: list[str] = []
    for raw_line in whitelist_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("#", 1)[0].strip().lower()
        if line:
            entries.append(line.split()[0])
    return entries


def test_primary_cdn_hostname_is_whitelisted():
    cdn_host = _extract_primary_cdn_hostname(ADBLOCK_CONF)
    whitelist = compile_blocklist.load_whitelist(WHITELIST_FILE)

    assert cdn_host in whitelist, (
        f"PRIMARY_CDN_URL hostname {cdn_host!r} must be whitelisted in {WHITELIST_FILE}"
    )

    compiled = compile_blocklist.compile_lines([f"0.0.0.0 {cdn_host}"], whitelist)
    assert cdn_host not in compiled


def test_whitelist_has_no_duplicate_entries():
    entries = _parse_whitelist_entries(WHITELIST_FILE)
    seen: set[str] = set()
    duplicates: list[str] = []
    for domain in entries:
        if domain in seen:
            duplicates.append(domain)
        seen.add(domain)

    assert not duplicates, f"Duplicate entries found in {WHITELIST_FILE}: {duplicates}"
