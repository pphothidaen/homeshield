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
import os
import re
import sys
import tempfile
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

PROFILE_CHOICES = ("full", "medium", "balanced", "lite")
PROFILE_SETTINGS: dict[str, dict[str, int | None]] = {
    "full": {"max_feeds": None, "max_domains": None},
    "medium": {"max_feeds": 18, "max_domains": 250_000},
    "balanced": {"max_feeds": None, "max_domains": 175_000},
    "lite": {"max_feeds": 10, "max_domains": 100_000},
}

# 5-tier severity taxonomy with Per-Tier Quota (Thailand/SEA Threat Model):
#   P0 (0): Thai / SEA Regional Scam & Gambling (60% — assumes minimal ISP filtering)
#   P1 (1): Malware / Phishing / TIF / Fake (25% — defense-in-depth gap closure)
#   P2 (2): Smart TV / IoT / OEM Telemetry (incl. YouTube Ads) (5%)
#   P3 (3): Anti-Bypass DoH / VPN / Proxy / Canary (5%)
#   P4 (4): High-Consensus General Ads / Trackers (5%)
TIER_QUOTAS: dict[int, float] = {
    0: 0.60,
    1: 0.25,
    2: 0.05,
    3: 0.05,
    4: 0.05,
}
_P0_FEED_MARKERS = (
    "fakenews-gambling",
    "gambling.medium",
    "hostsvn",
    "thai-adblock-list",
    "adblock-thai-filters",
)
_P1_FEED_MARKERS = (
    "fake.txt",
    "tif.mini.txt",
)
_P2_FEED_MARKERS = (
    "native.samsung",
    "native.lgwebos",
    "native.xiaomi",
    "native.tiktok",
    "noyoutubeadsdns",
    "native.amazon",
    "native.apple",
    "native.huawei",
    "native.oppo-realme",
    "native.vivo",
    "native.roku",
    "native.winoffice",
    "windowsspyblocker",
)
_P3_FEED_MARKERS = (
    "doh-vpn-proxy-bypass.txt",
)
_P4_FEED_MARKERS = (
    "multi.txt",
    "popupads.txt",
    "d3host",
    "sr_ad_only",
    "sr_top500_banlist",
    "/ultimate.txt",
)
_HEAVY_FEED_MARKERS = ("/ultimate.txt",)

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
        raw_before_dollar = suffix.split("$", 1)[0]
        before_dollar = raw_before_dollar.split("#", 1)[0].strip()
        if before_dollar not in ("", "^"):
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


def _feed_tier(url: str) -> int:
    """Map a feed URL to severity tier 0..4 (P0..P4)."""
    low = url.lower()
    if any(marker in low for marker in _P0_FEED_MARKERS):
        return 0
    if any(marker in low for marker in _P1_FEED_MARKERS):
        return 1
    if any(marker in low for marker in _P2_FEED_MARKERS):
        return 2
    if any(marker in low for marker in _P3_FEED_MARKERS):
        return 3
    return 4


def compile_feeds_with_tiers(
    tagged_feeds: Iterable[tuple[int, Iterable[str]]],
    whitelist: Set[str],
    block_canary_doh: bool = True,
    block_apple_private_relay: bool = True,
) -> tuple[list[str], dict[str, int], dict[str, int]]:
    """Compile feeds while preserving per-domain minimum severity tier (0..4) and distinct feed hits."""
    domain_min_tier: dict[str, int] = {}
    domain_feed_hits: dict[str, int] = {}

    for tier, lines in tagged_feeds:
        seen_in_feed: Set[str] = set()
        for raw in lines:
            dom = parse_domain_line(raw)
            if not dom or dom in whitelist or dom in seen_in_feed:
                continue
            seen_in_feed.add(dom)
            prev_tier = domain_min_tier.get(dom)
            if prev_tier is None or tier < prev_tier:
                domain_min_tier[dom] = tier
            domain_feed_hits[dom] = domain_feed_hits.get(dom, 0) + 1

    if block_canary_doh:
        for canary in CANARY_DOH_DOMAINS:
            if canary not in whitelist:
                prev = domain_min_tier.get(canary)
                domain_min_tier[canary] = 1 if prev is None else min(prev, 1)
                domain_feed_hits.setdefault(canary, 1)
    if block_apple_private_relay:
        for canary in APPLE_PRIVATE_RELAY_DOMAINS:
            if canary not in whitelist:
                prev = domain_min_tier.get(canary)
                domain_min_tier[canary] = 1 if prev is None else min(prev, 1)
                domain_feed_hits.setdefault(canary, 1)

    return sorted(domain_min_tier.keys()), domain_min_tier, domain_feed_hits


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


def _feed_priority(url: str) -> int:
    low = url.lower()
    if any(marker in low for marker in _HEAVY_FEED_MARKERS):
        return 6
    tier = _feed_tier(low)
    if tier <= 1:
        return tier
    # Keep Anti-Bypass (P3) and multi.txt prioritized in lite's 10-feed cap.
    if tier == 3:
        return 2
    if "multi.txt" in low:
        return 3
    if tier == 2:
        return 4
    return 5


def select_feeds_for_profile(feed_urls: list[str], profile: str) -> list[str]:
    """Select an ordered, deterministic subset of feeds for the given profile."""
    if profile not in PROFILE_SETTINGS:
        raise ValueError(f"Unsupported profile {profile!r}; expected one of {PROFILE_CHOICES}")
    if profile == "full":
        return list(feed_urls)

    max_feeds = PROFILE_SETTINGS[profile]["max_feeds"]
    indexed = list(enumerate(feed_urls))
    non_heavy = [item for item in indexed if _feed_priority(item[1]) < 6]
    pool = non_heavy if non_heavy else indexed
    prioritized = sorted(pool, key=lambda item: (_feed_priority(item[1]), item[0]))
    selected = [url for _, url in prioritized]
    if max_feeds is not None:
        return selected[:max_feeds]
    return selected


def cap_domains_for_profile(
    domains: list[str],
    profile: str,
    whitelist: Set[str],
    block_canary_doh: bool = True,
    block_apple_private_relay: bool = True,
    domain_min_tier: dict[str, int] | None = None,
    domain_feed_hits: dict[str, int] | None = None,
    max_domains_override: int | None = None,
) -> list[str]:
    """Enforce deterministic domain budget using Per-Tier Quotas (60/25/5/5/5) + subdomain dedup."""
    if profile not in PROFILE_SETTINGS:
        raise ValueError(f"Unsupported profile {profile!r}; expected one of {PROFILE_CHOICES}")
    max_domains = max_domains_override if max_domains_override is not None else PROFILE_SETTINGS[profile]["max_domains"]
    if max_domains is None:
        return domains

    # Collapse redundant subdomains whose parent domain is already present.
    deduped = collapse_redundant_subdomains(domains)
    if len(deduped) <= max_domains:
        return deduped

    active_canaries: Set[str] = set()
    if block_canary_doh:
        active_canaries.update(c for c in CANARY_DOH_DOMAINS if c not in whitelist)
    if block_apple_private_relay:
        active_canaries.update(c for c in APPLE_PRIVATE_RELAY_DOMAINS if c not in whitelist)

    tier_map = dict(domain_min_tier) if domain_min_tier is not None else {}
    hits_map = domain_feed_hits if domain_feed_hits is not None else {}
    for canary in active_canaries:
        prev = tier_map.get(canary)
        tier_map[canary] = 3 if prev is None else min(prev, 3)

    buckets: dict[int, list[str]] = {0: [], 1: [], 2: [], 3: [], 4: []}
    for dom in deduped:
        tier = tier_map.get(dom, 4)
        buckets.get(tier, buckets[4]).append(dom)

    for tier in (0, 1, 2, 3, 4):
        buckets[tier].sort(key=lambda d: (-hits_map.get(d, 1), d))

    selected: list[str] = []
    leftover: dict[int, list[str]] = {0: [], 1: [], 2: [], 3: [], 4: []}

    # Pass 1: Allocate each tier's guaranteed severity quota (60/25/5/5/5).
    for tier in (0, 1, 2, 3, 4):
        quota = int(max_domains * TIER_QUOTAS[tier])
        tier_domains = buckets[tier]
        take = min(len(tier_domains), quota)
        selected.extend(tier_domains[:take])
        if take < len(tier_domains):
            leftover[tier] = tier_domains[take:]

    # Pass 2: Redistribute unused budget in priority order P0 -> P1 -> P2 -> P3 -> P4.
    remaining = max_domains - len(selected)
    for tier in (0, 1, 2, 3, 4):
        if remaining <= 0:
            break
        extra = leftover[tier]
        if extra:
            take = min(len(extra), remaining)
            selected.extend(extra[:take])
            remaining -= take

    return sorted(selected)


def collapse_redundant_subdomains(domains: Iterable[str]) -> list[str]:
    """Remove subdomains when an ancestor parent domain is already in the set."""
    domain_set = set(domains)
    kept: list[str] = []
    for dom in sorted(domain_set):
        parts = dom.split(".")
        redundant = False
        for i in range(1, len(parts) - 1):
            if ".".join(parts[i:]) in domain_set:
                redundant = True
                break
        if not redundant:
            kept.append(dom)
    return kept


def _atomic_write_text(target: Path, content: str) -> None:
    """Atomically write UTF-8 text to target via same-directory temp file and os.replace."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.",
        suffix=".tmp",
        dir=str(target.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _count_valid_domains(lines: Iterable[str]) -> int:
    seen: Set[str] = set()
    for raw in lines:
        dom = parse_domain_line(raw)
        if dom:
            seen.add(dom)
    return len(seen)


def _try_restore_from_lkg_cache(
    lkg_cache: Path | None,
    output_dir: Path,
    min_domains: int,
    profile: str,
    whitelist_count: int,
    feeds_succeeded: int,
    feeds_total: int,
) -> dict | None:
    """Restore hosts.txt from Last-Known-Good cache if it exists and passes min_domains."""
    if lkg_cache is None or not lkg_cache.is_file():
        return None
    lkg_payload = lkg_cache.read_text(encoding="utf-8", errors="ignore")
    valid_count = _count_valid_domains(lkg_payload.splitlines())
    if valid_count < min_domains:
        print(
            f"[warn] LKG cache {lkg_cache} has only {valid_count} valid domains (< {min_domains}); ignoring.",
            file=sys.stderr,
        )
        return None

    hosts_path = output_dir / "hosts.txt"
    _atomic_write_text(hosts_path, lkg_payload)
    payload_bytes = lkg_payload.encode("utf-8")
    sha256 = hashlib.sha256(payload_bytes).hexdigest()
    meta = {
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "profile": profile,
        "domain_cap": PROFILE_SETTINGS[profile]["max_domains"],
        "feeds_succeeded": feeds_succeeded,
        "feeds_total": feeds_total,
        "whitelist_entries": whitelist_count,
        "domain_count": valid_count,
        "payload_bytes": len(payload_bytes),
        "sha256": sha256,
        "lkg_fallback_used": True,
        "lkg_cache_path": str(lkg_cache),
    }
    _atomic_write_text(output_dir / "metadata.json", json.dumps(meta, indent=2) + "\n")
    return meta


def build_compiled_blocklist(
    output_dir: Path,
    whitelist_path: Path,
    feeds: list[str] | None = None,
    conf_path: Path | None = None,
    min_domains: int = 1000,
    profile: str = "full",
    lkg_cache: Path | None = None,
    max_domains: int | None = None,
) -> dict:
    if profile not in PROFILE_SETTINGS:
        raise ValueError(f"Unsupported profile {profile!r}; expected one of {PROFILE_CHOICES}")

    whitelist = load_whitelist(whitelist_path)
    if feeds is not None:
        raw_feed_urls = [normalize_feed_url(u) for u in feeds]
    elif conf_path is not None and conf_path.exists():
        raw_feed_urls = load_feeds_from_conf(conf_path)
    else:
        raw_feed_urls = list(DEFAULT_FEEDS)

    feed_urls = select_feeds_for_profile(raw_feed_urls, profile)

    tagged_feeds: list[tuple[int, list[str]]] = []
    succeeded = 0

    for url in feed_urls:
        try:
            fetched = fetch_url(url)
            if len(fetched) > 50:
                tagged_feeds.append((_feed_tier(url), fetched))
                succeeded += 1
        except Exception as exc:
            print(f"[warn] Failed to fetch {url}: {exc}", file=sys.stderr)

    block_doh, block_relay = load_anti_bypass_flags(conf_path)
    domains, domain_min_tier, domain_feed_hits = compile_feeds_with_tiers(
        tagged_feeds,
        whitelist,
        block_canary_doh=block_doh,
        block_apple_private_relay=block_relay,
    )
    domains = cap_domains_for_profile(
        domains,
        profile,
        whitelist,
        block_canary_doh=block_doh,
        block_apple_private_relay=block_relay,
        domain_min_tier=domain_min_tier,
        domain_feed_hits=domain_feed_hits,
        max_domains_override=max_domains,
    )

    effective_cap = max_domains if max_domains is not None else PROFILE_SETTINGS[profile]["max_domains"]
    upstream_failed = bool(feed_urls) and succeeded == 0
    if upstream_failed or len(domains) < min_domains:
        restored_meta = _try_restore_from_lkg_cache(
            lkg_cache=lkg_cache,
            output_dir=output_dir,
            min_domains=min_domains,
            profile=profile,
            whitelist_count=len(whitelist),
            feeds_succeeded=succeeded,
            feeds_total=len(feed_urls),
        )
        if restored_meta is not None:
            print(
                f"[warn] Upstream compile insufficient (succeeded={succeeded}/{len(feed_urls)}, "
                f"domains={len(domains)} < {min_domains}); restored from LKG cache {lkg_cache}.",
                file=sys.stderr,
            )
            return restored_meta
        raise RuntimeError(
            f"Compiled domain count ({len(domains)}) below safety threshold ({min_domains}); aborting publish."
        )

    hosts_path = output_dir / "hosts.txt"
    payload = "\n".join(f"0.0.0.0 {d}" for d in domains) + "\n"
    _atomic_write_text(hosts_path, payload)
    if lkg_cache is not None:
        _atomic_write_text(lkg_cache, payload)

    tier_counts = {f"P{t}": 0 for t in range(5)}
    for dom in domains:
        t = domain_min_tier.get(dom, 4)
        key = f"P{t}" if t in range(5) else "P4"
        tier_counts[key] += 1

    payload_bytes = payload.encode("utf-8")
    sha256 = hashlib.sha256(payload_bytes).hexdigest()
    meta = {
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "profile": profile,
        "domain_cap": effective_cap,
        "feeds_succeeded": succeeded,
        "feeds_total": len(feed_urls),
        "whitelist_entries": len(whitelist),
        "domain_count": len(domains),
        "tier_counts": tier_counts,
        "payload_bytes": len(payload_bytes),
        "sha256": sha256,
        "lkg_fallback_used": False,
    }
    _atomic_write_text(output_dir / "metadata.json", json.dumps(meta, indent=2) + "\n")
    return meta


def main() -> int:
    parser = argparse.ArgumentParser(description="HomeShield Tier 0 Blocklist Pre-Compiler")
    parser.add_argument("--out-dir", default="dist", help="Output directory for compiled hosts.txt")
    parser.add_argument("--whitelist", default="config/whitelist.txt", help="Whitelist file path")
    parser.add_argument("--conf", default="config/adblock.conf", help="Path to adblock.conf to read BLOCKLIST_URLS")
    parser.add_argument("--min-domains", type=int, default=1000, help="Fail-closed minimum threshold")
    parser.add_argument(
        "--profile",
        choices=PROFILE_CHOICES,
        default="full",
        help="Blocklist profile (full: uncapped; medium: <=250k; balanced: <=175k; lite: <=100k)",
    )
    parser.add_argument(
        "--max-domains",
        type=int,
        default=None,
        help="Optional explicit domain budget override",
    )
    parser.add_argument(
        "--lkg-cache",
        default=None,
        help="Optional Last-Known-Good (LKG) cache file path for offline/underflow fallback",
    )
    args = parser.parse_args()

    meta = build_compiled_blocklist(
        Path(args.out_dir),
        Path(args.whitelist),
        conf_path=Path(args.conf) if args.conf else None,
        min_domains=args.min_domains,
        profile=args.profile,
        lkg_cache=Path(args.lkg_cache) if args.lkg_cache else None,
        max_domains=args.max_domains,
    )
    print(json.dumps(meta, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
