#!/usr/bin/env python3
"""
Tier 0 Cloud Edge Pre-Compiler for HomeShield.
Fetches upstream blocklists, parses Hosts/Adblock/Plain formats, deduplicates,
removes whitelisted Thai/critical domains, injects anti-bypass canary domains,
and writes a single pre-compiled `hosts.txt` payload for fast router download.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Set

DEFAULT_FEEDS = [
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/multi.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.samsung.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.lgwebos.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.xiaomi.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.tiktok.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/popupads.txt",
    "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews-gambling/hosts",
    "https://raw.githubusercontent.com/froggeric/DNS-blocklists/main/NoYouTubeAdsDNS",
    "https://raw.githubusercontent.com/Turtlecute33/adblocktest/master/src/d3host.txt",
    "https://raw.githubusercontent.com/Turtlecute33/adblocktest/master/src/d3host.adblock",
    # Extended feeds (Shadowrocket, HaGeZi extras)
    "https://raw.githubusercontent.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever/release/sr_ad_only.conf",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/fake.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/gambling.medium.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.mini.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/doh-vpn-proxy-bypass.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/ultimate.txt",
    "https://raw.githubusercontent.com/h2y/Shadowrocket-ADBlock-Rules/master/sr_top500_banlist.conf",
    # Thai & Southeast Asia regional feeds
    "https://raw.githubusercontent.com/bigdargon/hostsVN/master/hosts",
    "https://raw.githubusercontent.com/PhyschicWinter9/thai-adblock-list/main/thai-adblock-list.txt",
    "https://raw.githubusercontent.com/Faelayis/AdBlock-Thai-Filters/master/filters/ads.txt",
    "https://raw.githubusercontent.com/Faelayis/AdBlock-Thai-Filters/master/nextdns/abp.txt",
    # Universal IoT, Mobile OEM, Smart Home & PC Telemetry feeds
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.amazon.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.apple.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.huawei.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.oppo-realme.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.vivo.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.roku.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.winoffice.txt",
    "https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/hosts/spy.txt",
]

CANARY_DOH_DOMAINS = ["use-application-dns.net"]
APPLE_PRIVATE_RELAY_DOMAINS = [
    "mask.icloud.com",
    "mask-h2.icloud.com",
    "mask-api.fe.apple-dns.net",
]
CANARY_DOMAINS = CANARY_DOH_DOMAINS + APPLE_PRIVATE_RELAY_DOMAINS

MAX_FEED_BYTES = 32 * 1024 * 1024

RESERVED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "0.0.0.0",
}

_DOMAIN_LABEL_RE = r"[a-z0-9_](?:[-a-z0-9_]{0,61}[a-z0-9_])?"
_DOMAIN_TLD_RE = r"(?=[a-z0-9-]*[a-z])[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?"
DOMAIN_RE = re.compile(rf"^(?:{_DOMAIN_LABEL_RE}\.)+{_DOMAIN_TLD_RE}$")

_COSMETIC_MARKERS = ("##", "#@#", "#?#", "#$#", "#%#")
_DISALLOWED_ADBLOCK_OPTS = (
    "badfilter",
    "domain=",
    "removeparam",
    "csp",
    "redirect",
    "header",
    "rewrite",
    "denyallow",
    "dnsrewrite",
)


def load_whitelist(path: Path) -> Set[str]:
    wl: Set[str] = set()
    if not path.exists():
        return wl
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.split("#", 1)[0].strip().lower()
        if line:
            wl.add(line.split()[0])
    return wl


def parse_domain_line(raw_line: str) -> str | None:
    line = raw_line.strip()
    if not line or line[0] in ("#", "!", "[") or line.startswith("@@"):
        return None
    if any(marker in line for marker in _COSMETIC_MARKERS):
        return None

    candidate: str | None = None
    if line.startswith(("0.0.0.0 ", "0.0.0.0\t", "127.0.0.1 ", "127.0.0.1\t")):
        parts = line.split("#", 1)[0].split()
        if len(parts) >= 2:
            candidate = parts[1].lower()
    elif line.startswith("||"):
        rest = line[2:]
        m_sep = re.search(r"[\^$/#\s]", rest)
        end = m_sep.start() if m_sep else len(rest)
        domain_part = rest[:end]
        suffix = rest[end:]
        if "/" in suffix.split("$", 1)[0]:
            return None
        if "$" in suffix:
            opts = suffix.split("$", 1)[1].split("#", 1)[0].lower()
            if any(opt in opts for opt in _DISALLOWED_ADBLOCK_OPTS):
                return None
            if any(tok == "app" or tok.startswith("app=") for tok in (t.strip() for t in opts.split(","))):
                return None
        if "*" in domain_part:
            return None
        candidate = domain_part.lower()
    else:
        clean = line.split("#", 1)[0].strip().lower()
        if clean and len(clean.split()) == 1:
            candidate = clean

    if not candidate or len(candidate) > 253 or ".." in candidate:
        return None
    if candidate in RESERVED_HOSTNAMES:
        return None
    if not DOMAIN_RE.match(candidate):
        return None
    return candidate


def compile_lines(
    lines: Iterable[str],
    whitelist: Set[str],
    block_canary_doh: bool = True,
    block_apple_private_relay: bool = True,
) -> list[str]:
    seen: Set[str] = set()
    for raw in lines:
        dom = parse_domain_line(raw)
        if dom and dom not in whitelist:
            seen.add(dom)

    if block_canary_doh:
        for canary in CANARY_DOH_DOMAINS:
            if canary not in whitelist:
                seen.add(canary)
    if block_apple_private_relay:
        for canary in APPLE_PRIVATE_RELAY_DOMAINS:
            if canary not in whitelist:
                seen.add(canary)

    return sorted(seen)


def normalize_feed_url(url: str) -> str:
    """Normalize GitHub web blob URLs (github.com/.../blob/...) to raw raw.githubusercontent.com."""
    trimmed = url.strip()
    return re.sub(
        r"^https?://github\.com/([^/]+)/([^/]+)/blob/(.+)$",
        r"https://raw.githubusercontent.com/\1/\2/\3",
        trimmed,
    )


def load_feeds_from_conf(conf_path: Path) -> list[str]:
    """Parse BLOCKLIST_URLS from adblock.conf if present."""
    if not conf_path.exists():
        return list(DEFAULT_FEEDS)
    feeds: list[str] = []
    for raw in conf_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if line.startswith("BLOCKLIST_URLS="):
            val = line.split("=", 1)[1].strip().strip('"').strip("'")
            feeds = [normalize_feed_url(u) for u in val.split() if u]
            break
    return feeds if feeds else list(DEFAULT_FEEDS)


def load_anti_bypass_flags(conf_path: Path | None) -> tuple[bool, bool]:
    """Read BLOCK_CANARY_DOH and BLOCK_APPLE_PRIVATE_RELAY from adblock.conf (defaulting to True)."""
    block_doh = True
    block_relay = True
    if conf_path is None or not conf_path.exists():
        return block_doh, block_relay
    for raw in conf_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or "=" not in line:
            continue
        k, v = line.split("=", 1)
        key = k.strip()
        val = v.strip().strip('"').strip("'").lower()
        if key == "BLOCK_CANARY_DOH":
            block_doh = val in ("1", "true", "yes")
        elif key == "BLOCK_APPLE_PRIVATE_RELAY":
            block_relay = val in ("1", "true", "yes")
    return block_doh, block_relay


def fetch_url(url: str, timeout: int = 45) -> list[str]:
    clean_url = normalize_feed_url(url)
    parsed = urllib.parse.urlparse(clean_url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme for blocklist feed: {clean_url!r}")
    req = urllib.request.Request(clean_url, headers={"User-Agent": "HomeShield-Tier0-Compiler/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(MAX_FEED_BYTES + 1)
    if len(raw) > MAX_FEED_BYTES:
        raise ValueError(f"Feed response exceeds {MAX_FEED_BYTES} bytes: {clean_url}")
    return raw.decode("utf-8", errors="ignore").splitlines()


def build_compiled_blocklist(
    output_dir: Path,
    whitelist_path: Path,
    feeds: list[str] | None = None,
    conf_path: Path | None = None,
    min_domains: int = 1000,
) -> dict:
    whitelist = load_whitelist(whitelist_path)
    if feeds is not None:
        feed_urls = [normalize_feed_url(u) for u in feeds]
    elif conf_path is not None and conf_path.exists():
        feed_urls = load_feeds_from_conf(conf_path)
    else:
        feed_urls = list(DEFAULT_FEEDS)

    all_lines: list[str] = []
    succeeded = 0

    for url in feed_urls:
        try:
            fetched = fetch_url(url)
            if len(fetched) > 50:
                all_lines.extend(fetched)
                succeeded += 1
        except Exception as exc:
            print(f"[warn] Failed to fetch {url}: {exc}", file=sys.stderr)

    block_doh, block_relay = load_anti_bypass_flags(conf_path)
    domains = compile_lines(
        all_lines,
        whitelist,
        block_canary_doh=block_doh,
        block_apple_private_relay=block_relay,
    )
    if len(domains) < min_domains:
        raise RuntimeError(
            f"Compiled domain count ({len(domains)}) below safety threshold ({min_domains}); aborting publish."
        )

    output_dir.mkdir(parents=True, exist_ok=True)
    hosts_path = output_dir / "hosts.txt"
    payload = "\n".join(f"0.0.0.0 {d}" for d in domains) + "\n"
    hosts_path.write_text(payload, encoding="utf-8")

    sha256 = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    meta = {
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "feeds_succeeded": succeeded,
        "feeds_total": len(feed_urls),
        "whitelist_entries": len(whitelist),
        "domain_count": len(domains),
        "payload_bytes": len(payload.encode("utf-8")),
        "sha256": sha256,
    }
    (output_dir / "metadata.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return meta


def main() -> int:
    parser = argparse.ArgumentParser(description="HomeShield Tier 0 Blocklist Pre-Compiler")
    parser.add_argument("--out-dir", default="dist", help="Output directory for compiled hosts.txt")
    parser.add_argument("--whitelist", default="config/whitelist.txt", help="Whitelist file path")
    parser.add_argument("--conf", default="config/adblock.conf", help="Path to adblock.conf to read BLOCKLIST_URLS")
    parser.add_argument("--min-domains", type=int, default=1000, help="Fail-closed minimum threshold")
    args = parser.parse_args()

    meta = build_compiled_blocklist(
        Path(args.out_dir),
        Path(args.whitelist),
        conf_path=Path(args.conf) if args.conf else None,
        min_domains=args.min_domains,
    )
    print(json.dumps(meta, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
