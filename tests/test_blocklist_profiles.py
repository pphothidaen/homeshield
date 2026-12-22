"""
Unit tests for Tier 0 blocklist profiles (full/medium/lite) and --lkg-cache fallback.
All tests run offline using mocks and temporary directories.
"""

import json
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

from scripts import compile_blocklist


class TestBlocklistProfiles(unittest.TestCase):

    def test_cli_default_profile_is_full_and_lkg_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "dist"
            wl = Path(tmp) / "whitelist.txt"
            wl.write_text("", encoding="utf-8")
            conf = Path(tmp) / "adblock.conf"
            conf.write_text('BLOCKLIST_URLS="https://example.com/list.txt"\n', encoding="utf-8")

            fake_meta = {"domain_count": 100, "profile": "full", "lkg_fallback_used": False}
            argv = [
                "compile_blocklist.py",
                "--out-dir",
                str(out_dir),
                "--whitelist",
                str(wl),
                "--conf",
                str(conf),
            ]
            with patch.object(sys, "argv", argv), \
                 patch("scripts.compile_blocklist.build_compiled_blocklist", return_value=fake_meta) as mock_build:
                rc = compile_blocklist.main()

            self.assertEqual(rc, 0)
            mock_build.assert_called_once()
            self.assertEqual(mock_build.call_args.kwargs["profile"], "full")
            self.assertIsNone(mock_build.call_args.kwargs["lkg_cache"])

    def test_profile_feed_selection_budgets_and_determinism(self):
        conf_feeds = compile_blocklist.load_feeds_from_conf(Path("config/adblock.conf"))
        full_feeds = compile_blocklist.select_feeds_for_profile(conf_feeds, "full")
        medium_feeds = compile_blocklist.select_feeds_for_profile(conf_feeds, "medium")
        lite_feeds = compile_blocklist.select_feeds_for_profile(conf_feeds, "lite")

        self.assertEqual(full_feeds, conf_feeds)
        self.assertLess(len(lite_feeds), len(medium_feeds))
        self.assertLess(len(medium_feeds), len(full_feeds))
        self.assertEqual(len(lite_feeds), compile_blocklist.PROFILE_SETTINGS["lite"]["max_feeds"])
        self.assertEqual(len(medium_feeds), compile_blocklist.PROFILE_SETTINGS["medium"]["max_feeds"])

        # Heavy ultimate.txt excluded from lite/medium, retained in full
        self.assertTrue(any("ultimate.txt" in u for u in full_feeds))
        self.assertFalse(any("ultimate.txt" in u for u in medium_feeds))
        self.assertFalse(any("ultimate.txt" in u for u in lite_feeds))

        # Core ad, anti-bypass, and Thai/SEA regional feeds preserved in lite
        lite_joined = "\n".join(lite_feeds)
        for required_marker in (
            "multi.txt",
            "fake.txt",
            "tif.mini.txt",
            "doh-vpn-proxy-bypass.txt",
            "hostsVN",
            "thai-adblock-list",
            "AdBlock-Thai-Filters",
        ):
            self.assertIn(required_marker, lite_joined)

        # Deterministic across repeated calls
        self.assertEqual(lite_feeds, compile_blocklist.select_feeds_for_profile(conf_feeds, "lite"))
        self.assertEqual(medium_feeds, compile_blocklist.select_feeds_for_profile(conf_feeds, "medium"))

        with self.assertRaises(ValueError):
            compile_blocklist.select_feeds_for_profile(conf_feeds, "ultra")

    def test_profile_domain_caps_enforced_deterministically_with_canaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            wl = Path(tmp) / "whitelist.txt"
            wl.write_text("", encoding="utf-8")
            feeds = [f"https://example.com/feed-{i}.txt" for i in range(25)]

            # Build 260,000 unique valid domains across the first feed (so even lite gets >250k raw domains)
            big_feed_lines = [f"0.0.0.0 d{i:06d}.ads.example.com" for i in range(260_000)]

            def fake_fetch(url: str) -> list[str]:
                if url.endswith("feed-0.txt"):
                    return big_feed_lines
                return [f"0.0.0.0 extra-{i}.example.net" for i in range(60)]

            with patch("scripts.compile_blocklist.fetch_url", side_effect=fake_fetch):
                meta_lite_1 = compile_blocklist.build_compiled_blocklist(
                    Path(tmp) / "out-lite-1", wl, feeds=feeds, min_domains=100, profile="lite"
                )
                meta_lite_2 = compile_blocklist.build_compiled_blocklist(
                    Path(tmp) / "out-lite-2", wl, feeds=feeds, min_domains=100, profile="lite"
                )
                meta_medium = compile_blocklist.build_compiled_blocklist(
                    Path(tmp) / "out-medium", wl, feeds=feeds, min_domains=100, profile="medium"
                )
                meta_full = compile_blocklist.build_compiled_blocklist(
                    Path(tmp) / "out-full", wl, feeds=feeds, min_domains=100, profile="full"
                )

            self.assertEqual(meta_lite_1["profile"], "lite")
            self.assertEqual(meta_lite_1["domain_count"], 100_000)
            self.assertEqual(meta_lite_1["feeds_total"], 10)
            self.assertEqual(meta_lite_1["sha256"], meta_lite_2["sha256"])

            self.assertEqual(meta_medium["profile"], "medium")
            self.assertEqual(meta_medium["domain_count"], 250_000)
            self.assertEqual(meta_medium["feeds_total"], 18)

            self.assertEqual(meta_full["profile"], "full")
            self.assertEqual(meta_full["feeds_total"], 25)
            self.assertGreater(meta_full["domain_count"], 260_000)

            # Anti-bypass canary domains must still be retained after capping
            lite_hosts = (Path(tmp) / "out-lite-1" / "hosts.txt").read_text(encoding="utf-8")
            for canary in compile_blocklist.CANARY_DOMAINS:
                self.assertIn(f"0.0.0.0 {canary}", lite_hosts)

    def test_lkg_cache_saves_and_restores_on_upstream_failure_and_underflow(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            wl = tmp_path / "whitelist.txt"
            wl.write_text("", encoding="utf-8")
            conf = tmp_path / "adblock.conf"
            conf.write_text('BLOCKLIST_URLS="https://example.com/list.txt"\n', encoding="utf-8")
            out_dir = tmp_path / "dist"
            lkg_path = tmp_path / "cache" / "lkg-hosts.txt"

            healthy_lines = [f"0.0.0.0 tracker-{i}.example.com" for i in range(120)]
            argv = [
                "compile_blocklist.py",
                "--out-dir",
                str(out_dir),
                "--whitelist",
                str(wl),
                "--conf",
                str(conf),
                "--min-domains",
                "100",
                "--profile",
                "lite",
                "--lkg-cache",
                str(lkg_path),
            ]

            # 1. Successful compile writes hosts.txt and atomically populates LKG cache
            with patch.object(sys, "argv", argv), \
                 patch("scripts.compile_blocklist.fetch_url", return_value=healthy_lines):
                rc = compile_blocklist.main()

            self.assertEqual(rc, 0)
            self.assertTrue(lkg_path.is_file())
            compiled_hosts = (out_dir / "hosts.txt").read_text(encoding="utf-8")
            self.assertEqual(lkg_path.read_text(encoding="utf-8"), compiled_hosts)
            self.assertEqual(list(lkg_path.parent.glob("*.tmp")), [])
            meta_ok = json.loads((out_dir / "metadata.json").read_text(encoding="utf-8"))
            self.assertFalse(meta_ok["lkg_fallback_used"])
            self.assertEqual(meta_ok["profile"], "lite")

            # Remove output hosts.txt to prove fallback actually recreates it from LKG cache
            (out_dir / "hosts.txt").unlink()

            # 2. Simulated upstream network failure restores from LKG cache
            with patch.object(sys, "argv", argv), \
                 patch(
                     "scripts.compile_blocklist.fetch_url",
                     side_effect=urllib.error.URLError("simulated offline CDN"),
                 ):
                rc_fail = compile_blocklist.main()

            self.assertEqual(rc_fail, 0)
            self.assertEqual((out_dir / "hosts.txt").read_text(encoding="utf-8"), compiled_hosts)
            meta_fallback = json.loads((out_dir / "metadata.json").read_text(encoding="utf-8"))
            self.assertTrue(meta_fallback["lkg_fallback_used"])
            self.assertEqual(meta_fallback["domain_count"], meta_ok["domain_count"])

            # 3. Simulated upstream underflow (< min_domains valid domains) restores from LKG cache
            #    without overwriting LKG cache with truncated upstream payload.
            (out_dir / "hosts.txt").unlink()
            underflow_lines = ["# only comments"] * 60 + ["0.0.0.0 tiny1.example.com", "0.0.0.0 tiny2.example.com"]
            with patch("scripts.compile_blocklist.fetch_url", return_value=underflow_lines):
                meta_underflow = compile_blocklist.build_compiled_blocklist(
                    out_dir,
                    wl,
                    conf_path=conf,
                    min_domains=100,
                    profile="lite",
                    lkg_cache=lkg_path,
                )

            self.assertTrue(meta_underflow["lkg_fallback_used"])
            self.assertEqual((out_dir / "hosts.txt").read_text(encoding="utf-8"), compiled_hosts)
            self.assertEqual(lkg_path.read_text(encoding="utf-8"), compiled_hosts)

    def test_lkg_cache_fails_closed_when_missing_or_corrupted(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            wl = tmp_path / "whitelist.txt"
            wl.write_text("", encoding="utf-8")
            out_dir = tmp_path / "dist"
            bad_lkg = tmp_path / "bad-lkg.txt"
            bad_lkg.write_text("<html>502 Bad Gateway</html>\n0.0.0.0 onlyone.example.com\n", encoding="utf-8")

            with patch(
                "scripts.compile_blocklist.fetch_url",
                side_effect=urllib.error.URLError("network unreachable"),
            ):
                # Missing LKG cache -> fail closed
                with self.assertRaises(RuntimeError):
                    compile_blocklist.build_compiled_blocklist(
                        out_dir,
                        wl,
                        feeds=["https://example.com/a.txt"],
                        min_domains=50,
                        lkg_cache=tmp_path / "nonexistent-lkg.txt",
                    )

                # Underflow / corrupted LKG cache -> fail closed
                with self.assertRaises(RuntimeError):
                    compile_blocklist.build_compiled_blocklist(
                        out_dir,
                        wl,
                        feeds=["https://example.com/a.txt"],
                        min_domains=50,
                        lkg_cache=bad_lkg,
                    )

            self.assertFalse((out_dir / "hosts.txt").exists())

    def test_severity_tier_retention_and_p4_only_consensus(self):
        """P0->P3 must never be displaced by P4; multi-feed consensus applies strictly within P4."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            wl = tmp_path / "whitelist.txt"
            wl.write_text("", encoding="utf-8")
            out_dir = tmp_path / "dist"

            # Feeds ordered across P0, P1, P2, P3, and 4 P4 feeds
            feeds = [
                "https://example.com/tif.mini.txt",              # P0
                "https://example.com/doh-vpn-proxy-bypass.txt",  # P1
                "https://example.com/thai-adblock-list.txt",     # P2
                "https://example.com/native.samsung.txt",        # P3
                "https://example.com/multi.txt",                 # P4 #1
                "https://example.com/popupads.txt",              # P4 #2
                "https://example.com/d3host.txt",                # P4 #3
                "https://example.com/sr_ad_only.conf",           # P4 #4
            ]
            # Pad each feed >50 lines to satisfy fetch line threshold
            pad = [f"# pad {i}" for i in range(60)]
            fake_map = {
                feeds[0]: pad + ["0.0.0.0 zzz-malware.example.org"],
                feeds[1]: pad + ["0.0.0.0 zzz-doh-bypass.example.org"],
                feeds[2]: pad + ["0.0.0.0 zzz-thai-gamble.example.org"],
                feeds[3]: pad + ["0.0.0.0 zzz-tv-telemetry.example.org"],
                feeds[4]: pad + [
                    "0.0.0.0 aaa-single-p4.example.net",
                    "0.0.0.0 aaa-single-p4.example.net",  # intra-feed duplicate must NOT inflate consensus
                    "0.0.0.0 aaa-single-p4.example.net",
                    "0.0.0.0 mmm-consensus-p4.example.net",
                ],
                feeds[5]: pad + ["0.0.0.0 mmm-consensus-p4.example.net"],
                feeds[6]: pad + ["0.0.0.0 mmm-consensus-p4.example.net"],
                feeds[7]: pad + ["0.0.0.0 mmm-consensus-p4.example.net"],
            }

            with patch("scripts.compile_blocklist.fetch_url", side_effect=lambda u: fake_map[u]):
                # Budget = 9: 4 canaries (P1) + 4 P0..P3 domains + 1 P4 slot
                meta = compile_blocklist.build_compiled_blocklist(
                    out_dir,
                    wl,
                    feeds=feeds,
                    min_domains=5,
                    profile="balanced",
                    max_domains=9,
                )

            hosts_text = (out_dir / "hosts.txt").read_text(encoding="utf-8")
            # All zzz- P0..P3 domains must survive despite starting with 'zzz-'
            for critical in (
                "zzz-malware.example.org",
                "zzz-doh-bypass.example.org",
                "zzz-thai-gamble.example.org",
                "zzz-tv-telemetry.example.org",
            ):
                self.assertIn(f"0.0.0.0 {critical}", hosts_text)

            # In the single P4 slot, mmm-consensus-p4 (4 feeds) must beat aaa-single-p4 (1 feed, 3x intra-feed dup)
            self.assertIn("0.0.0.0 mmm-consensus-p4.example.net", hosts_text)
            self.assertNotIn("0.0.0.0 aaa-single-p4.example.net", hosts_text)
            self.assertEqual(meta["domain_count"], 9)
            self.assertEqual(meta["tier_counts"], {"P0": 1, "P1": 5, "P2": 1, "P3": 1, "P4": 1})

    def test_balanced_profile_selects_all_non_heavy_feeds_and_rejects_adblock_path_suffix(self):
        conf_feeds = compile_blocklist.load_feeds_from_conf(Path("config/adblock.conf"))
        balanced_feeds = compile_blocklist.select_feeds_for_profile(conf_feeds, "balanced")
        self.assertEqual(compile_blocklist.PROFILE_SETTINGS["balanced"]["max_domains"], 175_000)
        self.assertFalse(any("ultimate.txt" in u for u in balanced_feeds))
        self.assertEqual(len(balanced_feeds), len(conf_feeds) - 1)

        # Parser parity: reject ||domain^?ad=1 and ||domain^ads.js (matches Rust blocklist.rs)
        self.assertIsNone(compile_blocklist.parse_domain_line("||example.com^?ad=1"))
        self.assertIsNone(compile_blocklist.parse_domain_line("||example.com^ads.js"))
        self.assertEqual(compile_blocklist.parse_domain_line("||example.com^ # comment"), "example.com")


if __name__ == "__main__":
    unittest.main()


def test_per_tier_quota_60_25_5_5_5_and_subdomain_collapse():
    # Collapse redundant subdomains when parent is present
    deduped = compile_blocklist.collapse_redundant_subdomains([
        "ads.example.com",
        "sub.ads.example.com",
        "example.com",
        "other.net",
    ])
    assert deduped == ["example.com", "other.net"]

    # With cap=100 and 70 domains in every tier, each tier gets exact 60/25/5/5/5 quota
    domains = []
    min_tier = {}
    for t in range(5):
        for i in range(70):
            d = f"t{t}-{i:02d}.example{t}.com"
            domains.append(d)
            min_tier[d] = t

    selected = compile_blocklist.cap_domains_for_profile(
        domains,
        profile="balanced",
        whitelist=set(),
        block_canary_doh=False,
        block_apple_private_relay=False,
        domain_min_tier=min_tier,
        max_domains_override=100,
    )
    assert len(selected) == 100
    counts = {t: sum(1 for d in selected if min_tier[d] == t) for t in range(5)}
    assert counts == {0: 60, 1: 25, 2: 5, 3: 5, 4: 5}
