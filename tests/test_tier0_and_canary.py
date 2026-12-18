"""
Unit tests for Tier 0 Cloud CDN pre-compiler and HTTP Canary deploy/rollback logic.
"""

import hashlib
import subprocess
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import MagicMock, patch

import homeshield
from scripts import compile_blocklist


class TestTier0Compiler(unittest.TestCase):

    def test_compile_lines_dedup_whitelist_and_canaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            wl_path = Path(tmp) / "whitelist.txt"
            wl_path.write_text("kasikornbank.com\naisplay.ais.co.th\n", encoding="utf-8")
            wl = compile_blocklist.load_whitelist(wl_path)

            raw = [
                "# header comment",
                "0.0.0.0 doubleclick.net",
                "||s.youtube.com^",
                "r1---sn-ad.googlevideo.com",
                "0.0.0.0 kasikornbank.com",
                "||aisplay.ais.co.th^",
                "0.0.0.0 doubleclick.net",
                "0.0.0.0 localhost",
            ]
            domains = compile_blocklist.compile_lines(raw, wl)
            self.assertIn("doubleclick.net", domains)
            self.assertIn("s.youtube.com", domains)
            self.assertIn("r1---sn-ad.googlevideo.com", domains)
            self.assertIn("use-application-dns.net", domains)
            self.assertIn("mask.icloud.com", domains)
            self.assertNotIn("kasikornbank.com", domains)
            self.assertNotIn("aisplay.ais.co.th", domains)
            self.assertEqual(len(domains), 7)  # 3 parsed + 4 canaries

    def test_normalize_feed_url(self):
        blob_txt = "https://github.com/Turtlecute33/adblocktest/blob/master/src/d3host.txt"
        self.assertEqual(
            compile_blocklist.normalize_feed_url(blob_txt),
            "https://raw.githubusercontent.com/Turtlecute33/adblocktest/master/src/d3host.txt",
        )
        blob_adb = "https://github.com/Turtlecute33/adblocktest/blob/master/src/d3host.adblock"
        self.assertEqual(
            compile_blocklist.normalize_feed_url(blob_adb),
            "https://raw.githubusercontent.com/Turtlecute33/adblocktest/master/src/d3host.adblock",
        )
        regular = "https://example.com/hosts.txt"
        self.assertEqual(compile_blocklist.normalize_feed_url(regular), regular)

    def test_turtlecute_d3host_syntax_parsing(self):
        wl = set()
        # Simulated snippet from d3host.txt and d3host.adblock
        raw = [
            "# --- Amazon",
            "0.0.0.0 adtago.s3.amazonaws.com",
            "0.0.0.0 analyticsengine.s3.amazonaws.com",
            "! --- Google Ads",
            "||pagead2.googlesyndication.com^",
            "||adservice.google.com^",
        ]
        domains = compile_blocklist.compile_lines(raw, wl)
        self.assertIn("adtago.s3.amazonaws.com", domains)
        self.assertIn("analyticsengine.s3.amazonaws.com", domains)
        self.assertIn("pagead2.googlesyndication.com", domains)
        self.assertIn("adservice.google.com", domains)

    def test_load_feeds_from_conf(self):
        with tempfile.TemporaryDirectory() as tmp:
            conf_file = Path(tmp) / "adblock.conf"
            conf_file.write_text(
                'BLOCKLIST_URLS="https://github.com/Turtlecute33/adblocktest/blob/master/src/d3host.txt https://example.com/other.txt"\n',
                encoding="utf-8",
            )
            feeds = compile_blocklist.load_feeds_from_conf(conf_file)
            self.assertEqual(len(feeds), 2)
            self.assertEqual(
                feeds[0],
                "https://raw.githubusercontent.com/Turtlecute33/adblocktest/master/src/d3host.txt",
            )
            self.assertEqual(feeds[1], "https://example.com/other.txt")

    def test_compile_blocklist_hardening_sorting_and_flags(self):
        raw = [
            "||zeta-ads.example.xn--o3cw4h^$third-party",
            "||alpha-ads.com^",
            "example.com##.ad-banner",
            "example.com#@#.ad-banner",
            "example.com#?#.ad-banner",
            "example.com#$#.ad-banner",
            "example.com#%#//scriptlet",
            "||path-only.com/ads.js",
            "||path-caret.com^/ads.js",
            "||badfilter.com^$badfilter",
            "||scoped.com^$domain=foo.com",
            "||param.com^$removeparam=utm",
            "||csp.com^$csp=script-src",
            "||redir.com^$redirect=noopjs",
            "||hdr.com^$header=x-foo",
            "||rw.com^$rewrite=abp-resource",
            "||da.com^$denyallow=ok.com",
            "||dnsrw.com^$dnsrewrite=1.2.3.4",
            "||app.com^$app=com.foo",
            "||-badlabel.com^",
            "||badlabel-.com^",
            "||" + ("a" * 64) + ".com^",
        ]
        domains = compile_blocklist.compile_lines(raw, set())
        self.assertEqual(domains, sorted(domains))
        self.assertIn("alpha-ads.com", domains)
        self.assertIn("zeta-ads.example.xn--o3cw4h", domains)
        self.assertEqual(
            set(domains),
            {
                "alpha-ads.com",
                "zeta-ads.example.xn--o3cw4h",
                *compile_blocklist.CANARY_DOMAINS,
            },
        )

        # Anti-bypass flags respected when conf_path provided
        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / "adblock.conf"
            conf.write_text("BLOCK_CANARY_DOH=0\nBLOCK_APPLE_PRIVATE_RELAY=0\n", encoding="utf-8")
            wl = Path(tmp) / "wl.txt"
            wl.write_text("", encoding="utf-8")
            out_dir = Path(tmp) / "dist"
            fake_lines = [f"0.0.0.0 ad{i}.example.com" for i in range(60)]
            with patch("scripts.compile_blocklist.fetch_url", return_value=fake_lines):
                meta = compile_blocklist.build_compiled_blocklist(
                    out_dir, wl, feeds=["https://example.com/list.txt"], conf_path=conf, min_domains=10
                )
            self.assertEqual(meta["domain_count"], 60)
            hosts_txt = (out_dir / "hosts.txt").read_text(encoding="utf-8")
            self.assertNotIn("use-application-dns.net", hosts_txt)
            self.assertNotIn("mask.icloud.com", hosts_txt)

        # Reject non-HTTP(S) schemes in fetch_url
        with self.assertRaises(ValueError):
            compile_blocklist.fetch_url("file:///etc/passwd")

        # Cap oversized response in fetch_url
        fake_resp = MagicMock()
        fake_resp.read.return_value = b"x" * (compile_blocklist.MAX_FEED_BYTES + 1)
        cm = MagicMock()
        cm.__enter__.return_value = fake_resp
        with patch("scripts.compile_blocklist.urllib.request.urlopen", return_value=cm):
            with self.assertRaises(ValueError):
                compile_blocklist.fetch_url("https://example.com/huge.txt")


class TestCanaryDeployRollback(unittest.TestCase):

    def test_canary_abi_failure_aborts_without_touching_flash(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "homeshield-daemon"
            fake_bin.write_bytes(b"ELF_FAKE_BINARY_PAYLOAD")
            size = fake_bin.stat().st_size

            cmds = []

            def fake_run_cmd(c):
                cmds.append(c)
                if "DL_RC=$?" in c:
                    return "DL_RC=0"
                if "ls -l" in c:
                    return f"SIZE={size}"
                if "sha256sum" in c:
                    return "DIGEST_UNAVAILABLE"
                if "CANARY_RC=$?" in c:
                    return "Illegal instruction\nCANARY_RC=132"
                return ""

            with patch("homeshield._get_local_ip_for_router", return_value="127.0.0.1"):
                ok = homeshield.deploy_rust_canary(fake_run_cmd, "192.168.1.1", fake_bin)

            self.assertFalse(ok)
            self.assertTrue(any("CANARY_RC=$?" in c for c in cmds))
            self.assertFalse(any("/userconfig/homeshield-daemon" in c and "mv " in c for c in cmds))

    def test_post_switch_health_failure_triggers_auto_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "homeshield-daemon"
            fake_bin.write_bytes(b"ELF_FAKE_BINARY_PAYLOAD")
            size = fake_bin.stat().st_size

            cmds = []

            def fake_run_cmd(c):
                cmds.append(c)
                if "DL_RC=$?" in c:
                    return "DL_RC=0"
                if "ls -l" in c:
                    return f"SIZE={size}"
                if "sha256sum" in c:
                    return "DIGEST_UNAVAILABLE"
                if "CANARY_RC=$?" in c:
                    return "homeshield-daemon 0.1.0\nSTATUS: ACTIVE\nCANARY_RC=0"
                if "PROMOTE_RC=" in c:
                    return "PROMOTE_RC=0"
                if "VERIFY_RC=$?" in c:
                    return "STATUS: ACTIVE\nROUTER_AUTONOMY: UNMANAGED\nVERIFY_RC=0"
                return ""

            with patch("homeshield._get_local_ip_for_router", return_value="127.0.0.1"), \
                 patch("homeshield.time.sleep"):
                ok = homeshield.deploy_rust_canary(fake_run_cmd, "192.168.1.1", fake_bin)

            self.assertFalse(ok)
            self.assertTrue(any("/userconfig/watchdog.sh" in c for c in cmds))
            self.assertTrue(any("/userconfig/adblock.sh start" in c for c in cmds))

    def test_engine_shell_flag_bypasses_rust_canary(self):
        cmds = []

        class DummySock:
            def close(self):
                pass

        def fake_run_cmd(c):
            cmds.append(c)
            return "EXISTS"

        def fake_connect(mgr_self, *args, **kwargs):
            mgr_self.sock = DummySock()
            mgr_self.run_cmd = fake_run_cmd
            return mgr_self.sock, mgr_self.run_cmd

        with patch.object(homeshield.TelnetSessionManager, "connect", fake_connect), \
             patch("homeshield.deploy_rust_canary") as mock_canary, \
             patch("homeshield.time.sleep"):
            ok = homeshield.deploy_homeshield("192.168.1.1", engine="shell")

        self.assertTrue(ok)
        mock_canary.assert_not_called()
        self.assertTrue(any("killall -9 watchdog.sh" in c for c in cmds))
        self.assertTrue(any("/userconfig/adblock.sh start" in c for c in cmds))

    def test_uninstall_homeshield_cleans_rules_and_flash(self):
        cmds = []

        class DummySock:
            def __init__(self):
                self.closed = False

            def close(self):
                self.closed = True

        sock = DummySock()

        def fake_run_cmd(c):
            cmds.append(c)
            return ""

        with patch("homeshield.get_telnet_session", return_value=(sock, fake_run_cmd)), \
             patch("homeshield.time.sleep"):
            ok = homeshield.uninstall_homeshield("192.168.1.1")

        self.assertTrue(ok)
        self.assertTrue(sock.closed)
        self.assertTrue(any("iptables -t nat -D PREROUTING" in c for c in cmds))
        self.assertTrue(any("ip6tables -D FORWARD" in c for c in cmds))
        self.assertTrue(any("rm -rf /userconfig/homeshield-daemon" in c for c in cmds))

    def test_whitelist_domain_validation_and_exact_awk_removal(self):
        self.assertEqual(homeshield._validate_whitelist_domain("Google.COM "), "google.com")
        self.assertEqual(homeshield._validate_whitelist_domain("x.co.th"), "x.co.th")
        for bad in ("", "foo'; reboot; '", "not_a_tld", "192.168.1.1", "a..b.com", "-bad.com"):
            with self.assertRaises(ValueError):
                homeshield._validate_whitelist_domain(bad)

        cmds = []

        class DummySock:
            def close(self):
                pass

        with patch("homeshield.get_telnet_session", return_value=(DummySock(), lambda c: (cmds.append(c), "")[1])):
            homeshield.manage_whitelist("remove", "google.com", "192.168.1.1")

        self.assertTrue(any(
            "awk -v d='google.com'" in c
            and "tolower(a[1])!=d" in c
            and "/userconfig/whitelist.txt.tmp.$$" in c
            and "mv -f /userconfig/whitelist.txt.tmp.$$ /userconfig/whitelist.txt" in c
            for c in cmds
        ))
        self.assertFalse(any("sed -i" in c for c in cmds))

    def test_ephemeral_http_server_peer_restriction_404_and_single_use(self):
        payload = b"BINARY_PAYLOAD_1234"
        server, port, path = homeshield._start_ephemeral_file_server(
            "127.0.0.1", "192.168.1.1", "homeshield-daemon", payload
        )
        try:
            # Wrong path -> 404 (no directory listing)
            with self.assertRaises(urllib.error.HTTPError) as ctx404:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=3)
            self.assertEqual(ctx404.exception.code, 404)

            # Valid single-use path -> 200
            with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.read(), payload)

            # Second request to same path -> 404 (single-use)
            with self.assertRaises(urllib.error.HTTPError) as ctx_reuse:
                urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=3)
            self.assertEqual(ctx_reuse.exception.code, 404)
        finally:
            server.shutdown()
            server.server_close()

        # Non-127.0.0.1 bind/allowed_peer rejects unexpected peer IP with 403
        server2, port2, path2 = homeshield._start_ephemeral_file_server(
            "::1", "192.168.1.1", "homeshield-daemon", payload
        )
        try:
            with self.assertRaises(urllib.error.HTTPError) as ctx403:
                urllib.request.urlopen(f"http://[::1]:{port2}{path2}", timeout=3)
            self.assertEqual(ctx403.exception.code, 403)
        finally:
            server2.shutdown()
            server2.server_close()

    def test_canary_sha256_mismatch_aborts_and_deletes_canary(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "homeshield-daemon"
            fake_bin.write_bytes(b"ELF_FAKE_BINARY_PAYLOAD")
            size = fake_bin.stat().st_size
            cmds = []

            def fake_run_cmd(c):
                cmds.append(c)
                if "DL_RC=$?" in c:
                    return "DL_RC=0"
                if "ls -l" in c:
                    return f"SIZE={size}"
                if "sha256sum" in c:
                    return "SHA256=" + ("0" * 64)
                return ""

            with patch("homeshield._get_local_ip_for_router", return_value="127.0.0.1"):
                ok = homeshield.deploy_rust_canary(fake_run_cmd, "192.168.1.1", fake_bin)

            self.assertFalse(ok)
            self.assertTrue(any("rm -f /var/tmp/homeshield-daemon.canary" in c for c in cmds))
            self.assertFalse(any("CANARY_RC=$?" in c for c in cmds))

    def test_canary_sha256_match_succeeds_and_shell_engine_removes_rust_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "homeshield-daemon"
            payload = b"ELF_VALID_PAYLOAD"
            fake_bin.write_bytes(payload)
            expected_sha = hashlib.sha256(payload).hexdigest()
            size = len(payload)
            cmds = []

            def fake_run_cmd(c):
                cmds.append(c)
                if "DL_RC=$?" in c:
                    return "DL_RC=0"
                if "ls -l" in c:
                    return f"SIZE={size}"
                if "sha256sum" in c:
                    return f"SHA256={expected_sha}\n"
                if "CANARY_RC=$?" in c:
                    return "homeshield-daemon 0.1.0\nSTATUS: ACTIVE\nCANARY_RC=0"
                if "PROMOTE_RC=" in c:
                    return "PROMOTE_RC=0"
                if "VERIFY_RC=$?" in c:
                    return "Rust Daemon PID 123\nVERIFY_RC=0"
                return ""

            with patch("homeshield._get_local_ip_for_router", return_value="127.0.0.1"), \
                 patch("homeshield.time.sleep"):
                ok = homeshield.deploy_rust_canary(fake_run_cmd, "192.168.1.1", fake_bin)
            self.assertTrue(ok)

        shell_cmds = []

        class DummySock:
            def close(self):
                pass

        def fake_shell_run(c):
            shell_cmds.append(c)
            return "EXISTS"

        def fake_connect(mgr_self, *args, **kwargs):
            mgr_self.sock = DummySock()
            mgr_self.run_cmd = fake_shell_run
            return mgr_self.sock, mgr_self.run_cmd

        with patch.object(homeshield.TelnetSessionManager, "connect", fake_connect), \
             patch("homeshield.time.sleep"):
            ok_shell = homeshield.deploy_homeshield("192.168.1.1", engine="shell")
        self.assertTrue(ok_shell)
        rm_idx = next(i for i, c in enumerate(shell_cmds) if "rm -f /var/tmp/homeshield-daemon.canary /userconfig/homeshield-daemon" in c)
        wd_idx = next(i for i, c in enumerate(shell_cmds) if "/userconfig/watchdog.sh </dev/null" in c)
        self.assertLess(rm_idx, wd_idx)

    def test_uninstall_restores_hosts_base_and_flushes_loops_and_temps(self):
        cmds = []

        class DummySock:
            def close(self):
                pass

        with patch("homeshield.get_telnet_session", return_value=(DummySock(), lambda c: (cmds.append(c), "")[1])), \
             patch("homeshield.time.sleep"):
            self.assertTrue(homeshield.uninstall_homeshield("192.168.1.1"))

        joined = "\n".join(cmds)
        self.assertIn("while iptables -D FORWARD -p udp --dport 853 -j REJECT 2>/dev/null; do :; done", joined)
        self.assertIn("while ip6tables -D FORWARD -p udp --dport 853 -j REJECT 2>/dev/null; do :; done", joined)
        self.assertIn("192.168.168.0/24", joined)
        self.assertIn("if [ -s /var/tmp/hosts.base ]; then cp /var/tmp/hosts.base /var/tmp/hosts", joined)
        for artifact in (
            "/var/tmp/hosts.base",
            "/var/tmp/hosts.new*",
            "/var/tmp/adblock_*.tmp",
            "/var/tmp/hs_dl_rc",
            "/var/tmp/homeshield.lock",
            "/userconfig/homeshield-daemon.new",
        ):
            self.assertIn(artifact, joined)

    def test_validate_router_ip_punycode_whitelist_and_test_sinkhole_resilience(self):
        self.assertEqual(homeshield._validate_router_ip("192.168.1.1"), "192.168.1.1")
        self.assertEqual(homeshield._validate_router_ip("fe80::1"), "fe80::1")
        self.assertEqual(homeshield._validate_router_ip("router.local"), "router.local")
        for bad in ("", "-evil", "192.168.1.1 ", "192.168.1.1;id", "1.1.1.1|cat", "a&b", "a$b", "a`b", "a\\b", "a/b"):
            with self.assertRaises(ValueError):
                homeshield._validate_router_ip(bad)

        self.assertEqual(homeshield._validate_whitelist_domain("example.xn--o3cw4h"), "example.xn--o3cw4h")
        for bad_dom in ("a.-bad.com", "a.bad-.com", ("a" * 64) + ".com"):
            with self.assertRaises(ValueError):
                homeshield._validate_whitelist_domain(bad_dom)

        with patch("homeshield.subprocess.run", side_effect=FileNotFoundError("nslookup missing")):
            homeshield.test_sinkhole("192.168.1.1")
        with patch("homeshield.subprocess.run", side_effect=subprocess.TimeoutExpired(["nslookup"], 5)) as mock_run:
            homeshield.test_sinkhole("192.168.1.1")
            self.assertEqual(mock_run.call_args.kwargs.get("timeout"), 5)

    def test_compile_blocklist_rust_parity_slash_opts_comments_and_underscore_labels(self):
        raw = [
            "||dom^*foo/bar",
            "||allowed-webapp.com^$webapp",
            "||allowed-comment.com^$third-party # app=com.foo",
            "||rejected-app-eq.com^$third-party,app=com.foo",
            "||rejected-app-bare.com^$app",
            "||sub_label_.example.com^",
        ]
        domains = compile_blocklist.compile_lines(
            raw, set(), block_canary_doh=False, block_apple_private_relay=False
        )
        self.assertEqual(
            domains,
            ["allowed-comment.com", "allowed-webapp.com", "sub_label_.example.com"],
        )

    def test_canary_fail_closed_on_unparseable_digest_echoed_command_and_promote_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "homeshield-daemon"
            fake_bin.write_bytes(b"ELF_PAYLOAD")
            size = fake_bin.stat().st_size

            # 1. Unparseable sha256sum output must fail closed and remove canary
            cmds1 = []

            def run_bad_digest(c):
                cmds1.append(c)
                if "DL_RC=$?" in c:
                    return "DL_RC=0"
                if "ls -l" in c:
                    return f"SIZE={size}"
                if "sha256sum" in c:
                    return "sha256sum: error reading file"
                return ""

            with patch("homeshield._get_local_ip_for_router", return_value="127.0.0.1"):
                self.assertFalse(homeshield.deploy_rust_canary(run_bad_digest, "192.168.1.1", fake_bin))
            self.assertTrue(any("rm -f /var/tmp/homeshield-daemon.canary" in c for c in cmds1))
            self.assertFalse(any("CANARY_RC=$?" in c for c in cmds1))

            # 2. Echoed command containing 'homeshield-daemon.canary' without real version line must fail
            cmds2 = []

            def run_echoed_canary(c):
                cmds2.append(c)
                if "DL_RC=$?" in c:
                    return "DL_RC=0"
                if "ls -l" in c:
                    return f"SIZE={size}"
                if "sha256sum" in c:
                    return "DIGEST_UNAVAILABLE"
                if "CANARY_RC=$?" in c:
                    return "chmod 755 /var/tmp/homeshield-daemon.canary && /var/tmp/homeshield-daemon.canary --version\nCANARY_RC=0"
                return ""

            with patch("homeshield._get_local_ip_for_router", return_value="127.0.0.1"):
                self.assertFalse(homeshield.deploy_rust_canary(run_echoed_canary, "192.168.1.1", fake_bin))
            self.assertFalse(any("PROMOTE_RC=" in c for c in cmds2))

            # 3. PROMOTE_RC != 0 cleans up .new and .canary
            cmds3 = []

            def run_bad_promote(c):
                cmds3.append(c)
                if "DL_RC=$?" in c:
                    return "DL_RC=0"
                if "ls -l" in c:
                    return f"SIZE={size}"
                if "sha256sum" in c:
                    return "DIGEST_UNAVAILABLE"
                if "CANARY_RC=$?" in c:
                    return "homeshield-daemon 0.1.0\nCANARY_RC=0"
                if "PROMOTE_RC=" in c:
                    return "cp: write error: No space left on device\nPROMOTE_RC=1"
                return ""

            with patch("homeshield._get_local_ip_for_router", return_value="127.0.0.1"):
                self.assertFalse(homeshield.deploy_rust_canary(run_bad_promote, "192.168.1.1", fake_bin))
            self.assertTrue(any("rm -f /userconfig/homeshield-daemon.new /var/tmp/homeshield-daemon.canary" in c for c in cmds3))

    def test_uninstall_custom_lan_iface_and_ephemeral_ipv4_mapped_peer_normalization(self):
        cmds = []

        class DummySock:
            def close(self):
                pass

        def fake_run_cmd(c):
            cmds.append(c)
            if "LAN_BRIDGE_IFACE=" in c:
                return "LAN_IFACE=br-lan\n"
            return ""

        with patch("homeshield.get_telnet_session", return_value=(DummySock(), fake_run_cmd)), \
             patch("homeshield.time.sleep"):
            self.assertTrue(homeshield.uninstall_homeshield("192.168.1.1"))

        # adblock.conf read must precede rm -rf /userconfig/adblock.*
        read_idx = next(i for i, c in enumerate(cmds) if "LAN_BRIDGE_IFACE=" in c)
        rm_idx = next(i for i, c in enumerate(cmds) if "rm -rf /userconfig/homeshield-daemon" in c)
        self.assertLess(read_idx, rm_idx)
        joined = "\n".join(cmds)
        self.assertIn("iptables -t nat -D PREROUTING -i br-lan -p udp --dport 53", joined)
        self.assertIn("iptables -t nat -D PREROUTING -i br0 -p udp --dport 53", joined)
        self.assertIn("awk '$1 != \"0.0.0.0\" && $1 != \"::\"' /var/tmp/hosts", joined)

        # Peer normalization helper unwraps ::ffff:127.0.0.1 -> 127.0.0.1
        self.assertEqual(homeshield._normalize_peer_ip("::ffff:127.0.0.1"), "127.0.0.1")
        self.assertEqual(homeshield._normalize_peer_ip("[::1]"), "::1")


if __name__ == "__main__":
    unittest.main()
