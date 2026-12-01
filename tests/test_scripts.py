"""
Unit tests for HomeShield shell scripts and anti-bypass configuration.
"""

import os
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = PROJECT_ROOT / "scripts"
CONFIG_DIR = PROJECT_ROOT / "config"


class TestRouterScripts(unittest.TestCase):

    def test_watchdog_syntax_and_dot_rule(self):
        watchdog_path = SCRIPTS_DIR / "watchdog.sh"
        self.assertTrue(watchdog_path.exists())

        # Syntax check via sh -n
        res = subprocess.run(["sh", "-n", str(watchdog_path)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"watchdog.sh syntax error: {res.stderr}")

        content = watchdog_path.read_text(encoding="utf-8")
        self.assertIn("--dport 853", content)
        self.assertIn("-j REJECT --reject-with tcp-reset", content)
        self.assertIn("PREROUTING", content)
        self.assertIn("--dport 53", content)
        self.assertIn("ip6tables", content)

        # Phase 1-4 hardening checks: DoQ UDP/853, opt-in gates, trap before exec, safe load_conf
        self.assertIn("-p udp --dport 853 -j REJECT", content)
        self.assertIn("iptables -I FORWARD 1 -p udp --dport 853 -j REJECT", content)
        self.assertIn("ip6tables -I FORWARD 1 -p udp --dport 853 -j REJECT", content)
        self.assertIn("ENABLE_TTY_DISPLAY_HOOK", content)
        self.assertIn("ENABLE_LEGACY_SUBNET_BRIDGE", content)
        self.assertIn("LAN_BRIDGE_IFACE", content)
        self.assertNotIn('. "$CONF"', content)
        self.assertIn("load_conf", content)

        trap_pos = content.find("trap '' HUP")
        exec_pos = content.find("exec /userconfig/homeshield-daemon daemon")
        self.assertGreaterEqual(trap_pos, 0)
        self.assertGreater(exec_pos, trap_pos)

    def test_adblock_syntax_and_multi_source(self):
        adblock_path = SCRIPTS_DIR / "adblock.sh"
        self.assertTrue(adblock_path.exists())

        # Syntax check via sh -n
        res = subprocess.run(["sh", "-n", str(adblock_path)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"adblock.sh syntax error: {res.stderr}")

        content = adblock_path.read_text(encoding="utf-8")
        self.assertIn("BLOCKLIST_URLS", content)
        self.assertIn("use-application-dns.net", content)
        self.assertIn("mask.icloud.com", content)
        self.assertNotIn('. "$CONF"', content)
        self.assertIn("load_conf", content)
        self.assertIn("homeshield.lock", content)
        self.assertIn("--proto =https,http", content)
        self.assertIn("--proto-redir =https,http", content)
        self.assertIn("--max-filesize 33554432", content)

    def test_adblock_conf(self):
        conf_path = CONFIG_DIR / "adblock.conf"
        self.assertTrue(conf_path.exists())

        content = conf_path.read_text(encoding="utf-8")
        self.assertIn("hagezi", content)
        self.assertIn("StevenBlack", content)
        self.assertIn("NoYouTubeAdsDNS", content)
        self.assertIn("Turtlecute33", content)
        self.assertIn("d3host.txt", content)
        self.assertIn("d3host.adblock", content)
        self.assertIn("BLOCK_DOT=1", content)
        self.assertIn("BLOCK_CANARY_DOH=1", content)
        self.assertIn("BLOCK_APPLE_PRIVATE_RELAY=1", content)
        self.assertIn('LAN_BRIDGE_IFACE="br0"', content)
        self.assertIn('TLS_VERIFY="auto"', content)
        self.assertIn("ENABLE_TTY_DISPLAY_HOOK=0", content)
        self.assertIn("ENABLE_LEGACY_SUBNET_BRIDGE=0", content)

    def test_universal_awk_parser_regression(self):
        # Test awk logic extracted from adblock.sh (including tightened domain/hyphen/length validation)
        awk_script = """
        NR==FNR { if ($1 ~ /^#/ || NF==0) next; wl[tolower($1)]=1; next }
        {
            sub(/\\r$/, "");
            sub(/^[ \\t]+/, ""); sub(/[ \\t]+$/, "");
            if ($0 == "" || $0 ~ /^(#|!|\\[|@@)/) next;
            d = "";
            if ($0 ~ /^(0\\.0\\.0\\.0|127\\.0\\.0\\.1)[ \\t]+/) {
                sub(/#.*$/, "");
                split($0, f, /[ \\t]+/);
                d = f[2];
            } else if ($0 ~ /^\\|\\|/) {
                rest = substr($0, 3);
                sub(/[\\^$\\/# \\t].*$/, "", rest);
                d = rest;
            } else {
                sub(/#.*$/, "");
                sub(/[ \\t]+$/, "");
                if ($0 !~ /[ \\t]/) d = $0;
            }
            d = tolower(d);
            if (d == "" || length(d) > 253 || (d in wl)) next;
            if (d ~ /^[a-z0-9_][-a-z0-9_.]*\\.[a-z0-9-]*[a-z][a-z0-9-]*$/ && d !~ /\\.\\./ && d !~ /(^-|-$|\\.-|-\\.)/) {
                n_lbl = split(d, lbls, ".");
                bad_lbl = 0;
                for (i = 1; i <= n_lbl; i++) {
                    if (length(lbls[i]) < 1 || length(lbls[i]) > 63) {
                        bad_lbl = 1;
                        break;
                    }
                }
                if (!bad_lbl && !seen[d]++) {
                    print "0.0.0.0", d;
                }
            }
        }
        """
        long_lbl = "a" * 64 + ".example.com"
        long_dom = ("a" * 60 + ".") * 4 + "example.com"  # > 253 chars
        with tempfile.TemporaryDirectory() as tmp:
            wl_path = Path(tmp) / "whitelist.txt"
            merged_path = Path(tmp) / "merged.txt"
            wl_path.write_text("kasikornbank.com\nais.co.th\n", encoding="utf-8")
            merged_path.write_text(
                "0.0.0.0 doubleclick.net\n"
                "||s.youtube.com^\n"
                "r1---sn-test.googlevideo.com\n"
                "0.0.0.0 kasikornbank.com\n"  # whitelisted
                "||ais.co.th^\n"  # whitelisted
                "0.0.0.0 doubleclick.net\n"  # duplicate
                "0.0.0.0 -lead.example.com\n"
                "0.0.0.0 trail-.example.com\n"
                "0.0.0.0 sub.-bad.example.com\n"
                "0.0.0.0 sub.bad-.example.com\n"
                "0.0.0.0 bad.com-\n"
                f"0.0.0.0 {long_lbl}\n"
                f"0.0.0.0 {long_dom}\n",
                encoding="utf-8",
            )

            res = subprocess.run(
                ["awk", awk_script, str(wl_path), str(merged_path)],
                capture_output=True,
                text=True
            )
            self.assertEqual(res.returncode, 0)
            output = res.stdout.strip().splitlines()

            self.assertIn("0.0.0.0 doubleclick.net", output)
            self.assertIn("0.0.0.0 s.youtube.com", output)
            self.assertIn("0.0.0.0 r1---sn-test.googlevideo.com", output)
            self.assertNotIn("0.0.0.0 kasikornbank.com", output)
            self.assertNotIn("0.0.0.0 ais.co.th", output)
            self.assertNotIn("0.0.0.0 -lead.example.com", output)
            self.assertNotIn("0.0.0.0 trail-.example.com", output)
            self.assertNotIn("0.0.0.0 sub.-bad.example.com", output)
            self.assertNotIn("0.0.0.0 sub.bad-.example.com", output)
            self.assertNotIn("0.0.0.0 bad.com-", output)
            self.assertNotIn(f"0.0.0.0 {long_lbl}", output)
            self.assertNotIn(f"0.0.0.0 {long_dom}", output)
            self.assertEqual(len(output), 3)  # only 3 distinct, valid, non-whitelisted domains

    def test_adblock_sh_isolated_execution_hardening(self):
        adblock_path = SCRIPTS_DIR / "adblock.sh"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock_bin = tmp_path / "bin"
            mock_bin.mkdir()

            payload_file = tmp_path / "feed.txt"
            curl_args_log = tmp_path / "curl_args.log"
            killall_log = tmp_path / "killall.log"

            # Build > 1000 valid domains plus parser edge-case vectors
            feed_lines = [f"||ad{i:04d}.example.test^" for i in range(1050)]
            feed_lines.extend([
                "cosmetic.example.com##.ad-banner",
                "||pathdom.example.com/ads.js",
                "||caretpath.example.com^/pixel.gif",
                "||badfilter.example.com^$badfilter",
                "||denyallow.example.com^$denyallow=ok.example.com",
                "||dnsrw.example.com^$dnsrewrite=1.2.3.4",
                "||apprules.example.com^$app=com.example.app",
                "||example.xn--o3cw4h^",
                "0.0.0.0 allowed-inline.example.com",
                "0.0.0.0 -badlead.example.com",
                "0.0.0.0 badtrail-.example.com",
                "0.0.0.0 sub.-bad.example.com",
                "0.0.0.0 " + ("a" * 64) + ".example.com",
            ])
            payload_file.write_text("\n".join(feed_lines) + "\n", encoding="utf-8")

            mock_curl = mock_bin / "curl"
            mock_curl.write_text(
                f"#!/bin/sh\n"
                f"printf '%s\\n' \"$*\" >> '{curl_args_log}'\n"
                f"cat '{payload_file}'\n",
                encoding="utf-8",
            )
            mock_curl.chmod(mock_curl.stat().st_mode | stat.S_IXUSR)

            mock_killall = mock_bin / "killall"
            mock_killall.write_text(
                f"#!/bin/sh\n"
                f"printf '%s\\n' \"$*\" >> '{killall_log}'\n"
                f"exit 0\n",
                encoding="utf-8",
            )
            mock_killall.chmod(mock_killall.stat().st_mode | stat.S_IXUSR)

            mock_dnsmasq = mock_bin / "dnsmasq"
            mock_dnsmasq.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            mock_dnsmasq.chmod(mock_dnsmasq.stat().st_mode | stat.S_IXUSR)

            wl_file = tmp_path / "whitelist.txt"
            wl_file.write_bytes(
                b"mask.icloud.com # allow iCloud Private Relay\r\n"
                b"allowed-inline.example.com # allow test domain\n"
            )

            backup_file = tmp_path / "flash_adblock.hosts"
            last_update_file = tmp_path / "last_update"
            last_epoch_file = tmp_path / "last_epoch"
            paused_file = tmp_path / "adblock.paused"
            system_hosts = tmp_path / "hosts"
            base_hosts = tmp_path / "hosts.base"
            ram_hosts = tmp_path / "adblock.hosts"
            pwned_key = tmp_path / "pwned_key"
            pwned_val = tmp_path / "pwned_val"

            conf_file = tmp_path / "adblock.conf"
            conf_file.write_text(
                f'PRIMARY_CDN_URL=""\n'
                f'BLOCKLIST_URLS="https://list.example.invalid/feed.txt $(touch {pwned_val})"\n'
                f'EVIL_INJECTED="$(touch {pwned_key})"\n'
                f'WHITELIST_FILE="{wl_file}"\n'
                f'BACKUP_FILE="{backup_file}"\n'
                f'LAST_UPDATE_FILE="{last_update_file}"\n'
                f'LAST_EPOCH_FILE="{last_epoch_file}"\n'
                f'PAUSED_FILE="{paused_file}"\n'
                f'BLOCK_CANARY_DOH=1\n'
                f'BLOCK_APPLE_PRIVATE_RELAY=1\n'
                f'TLS_VERIFY="0"\n',
                encoding="utf-8",
            )

            env = os.environ.copy()
            env.update({
                "CONF": str(conf_file),
                "SYSTEM_HOSTS_FILE": str(system_hosts),
                "BASE_HOSTS_FILE": str(base_hosts),
                "RAM_HOSTS_FILE": str(ram_hosts),
                "PATH": f"{mock_bin}:{env.get('PATH', '')}",
            })

            res = subprocess.run(
                ["sh", str(adblock_path), "update"],
                cwd=tmp,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, f"adblock.sh update failed: {res.stderr}")

            # Safe load_conf() must never execute $(...)
            self.assertFalse(pwned_key.exists(), "Unallowlisted config injection executed!")
            self.assertFalse(pwned_val.exists(), "Allowlisted value command substitution executed!")

            # Lock dir must be cleaned up
            self.assertFalse((tmp_path / "homeshield.lock").exists())

            # curl hardening flags & scheme validation (only https:// URL passed, not $(touch ...))
            curl_log_text = curl_args_log.read_text(encoding="utf-8")
            self.assertIn("--proto =https,http", curl_log_text)
            self.assertIn("--max-filesize 33554432", curl_log_text)
            self.assertIn("https://list.example.invalid/feed.txt", curl_log_text)
            self.assertEqual(len(curl_log_text.strip().splitlines()), 1)

            ram_lines = set(ram_hosts.read_text(encoding="utf-8").splitlines())
            # Punycode accepted
            self.assertIn("0.0.0.0 example.xn--o3cw4h", ram_lines)
            # Rejections: ##, ||dom/path, ^/, $badfilter, $denyallow, $dnsrewrite, $app
            self.assertNotIn("0.0.0.0 cosmetic.example.com", ram_lines)
            self.assertNotIn("0.0.0.0 pathdom.example.com", ram_lines)
            self.assertNotIn("0.0.0.0 caretpath.example.com", ram_lines)
            self.assertNotIn("0.0.0.0 badfilter.example.com", ram_lines)
            self.assertNotIn("0.0.0.0 denyallow.example.com", ram_lines)
            self.assertNotIn("0.0.0.0 dnsrw.example.com", ram_lines)
            self.assertNotIn("0.0.0.0 apprules.example.com", ram_lines)
            self.assertNotIn("0.0.0.0 -badlead.example.com", ram_lines)
            self.assertNotIn("0.0.0.0 badtrail-.example.com", ram_lines)
            self.assertNotIn("0.0.0.0 sub.-bad.example.com", ram_lines)
            self.assertNotIn("0.0.0.0 " + ("a" * 64) + ".example.com", ram_lines)

            # Whitelist with inline # comment + CRLF works for both canary & feed domains
            self.assertNotIn("0.0.0.0 mask.icloud.com", ram_lines)
            self.assertNotIn("0.0.0.0 allowed-inline.example.com", ram_lines)
            self.assertIn("0.0.0.0 use-application-dns.net", ram_lines)
            self.assertIn("0.0.0.0 mask-h2.icloud.com", ram_lines)

            # Flash backup & metadata written; second identical update skips metadata rewrite
            self.assertTrue(backup_file.exists())
            self.assertTrue(last_update_file.exists())
            self.assertTrue(last_epoch_file.exists())
            first_epoch_mtime = last_epoch_file.stat().st_mtime_ns
            time.sleep(0.05)

            res2 = subprocess.run(
                ["sh", str(adblock_path), "update"],
                cwd=tmp,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res2.returncode, 0)
            self.assertEqual(last_epoch_file.stat().st_mtime_ns, first_epoch_mtime)
            self.assertEqual(len(killall_log.read_text(encoding="utf-8").strip().splitlines()), 1)
            self.assertIn("-HUP dnsmasq", killall_log.read_text(encoding="utf-8"))

    def _create_isolated_adblock_env(self, tmp_path, feed_lines, curl_exit=0, conf_extra=""):
        mock_bin = tmp_path / "bin"
        mock_bin.mkdir(exist_ok=True)

        payload_file = tmp_path / "feed.txt"
        payload_file.write_text("\n".join(feed_lines) + "\n", encoding="utf-8")

        curl_args_log = tmp_path / "curl_args.log"
        curl_rc_file = tmp_path / "curl_rc"
        curl_rc_file.write_text(str(curl_exit), encoding="utf-8")

        mock_curl = mock_bin / "curl"
        mock_curl.write_text(
            f"#!/bin/sh\n"
            f"printf '%s\\n' \"$*\" >> '{curl_args_log}'\n"
            f"cat '{payload_file}'\n"
            f"rc=$(cat '{curl_rc_file}')\n"
            f"exit \"$rc\"\n",
            encoding="utf-8",
        )
        mock_curl.chmod(mock_curl.stat().st_mode | stat.S_IXUSR)

        for tool in ("killall", "dnsmasq", "ping"):
            tool_bin = mock_bin / tool
            tool_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            tool_bin.chmod(tool_bin.stat().st_mode | stat.S_IXUSR)

        conf_file = tmp_path / "adblock.conf"
        conf_file.write_text(
            f'PRIMARY_CDN_URL="" # disabled\n'
            f'BLOCKLIST_URLS="https://list.example.invalid/feed.txt"\n'
            f'WHITELIST_FILE="{tmp_path / "whitelist.txt"}"\n'
            f'BACKUP_FILE="{tmp_path / "flash_adblock.hosts"}"\n'
            f'LAST_UPDATE_FILE="{tmp_path / "last_update"}"\n'
            f'LAST_EPOCH_FILE="{tmp_path / "last_epoch"}"\n'
            f'PAUSED_FILE="{tmp_path / "adblock.paused"}"\n'
            f'TLS_VERIFY="0" # test\n'
            f'{conf_extra}',
            encoding="utf-8",
        )

        env = os.environ.copy()
        env.update({
            "CONF": str(conf_file),
            "SYSTEM_HOSTS_FILE": str(tmp_path / "hosts"),
            "BASE_HOSTS_FILE": str(tmp_path / "hosts.base"),
            "RAM_HOSTS_FILE": str(tmp_path / "adblock.hosts"),
            "PATH": f"{mock_bin}:{env.get('PATH', '')}",
        })
        return env, curl_args_log, curl_rc_file, payload_file

    def test_adblock_24h_unchanged_update_uses_ram_check_epoch(self):
        adblock_path = SCRIPTS_DIR / "adblock.sh"
        feed_lines = [f"||ad{i:04d}.example.test^" for i in range(1050)]
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env, curl_args_log, _, _ = self._create_isolated_adblock_env(
                tmp_path, feed_lines, conf_extra="UPDATE_INTERVAL_SECONDS=86400 # daily\n"
            )
            last_epoch_file = tmp_path / "last_epoch"
            ram_check_epoch_file = tmp_path / "adblock.last_check_epoch"

            res1 = subprocess.run(["sh", str(adblock_path), "update"], cwd=tmp, env=env, capture_output=True, text=True)
            self.assertEqual(res1.returncode, 0, res1.stderr)
            self.assertTrue(ram_check_epoch_file.exists())

            # Simulate 25 hours passing since last Flash update & reboot wiping RAM check epoch
            stale_epoch = int(time.time()) - 90000
            last_epoch_file.write_text(f"{stale_epoch}\n", encoding="utf-8")
            ram_check_epoch_file.unlink()
            first_flash_mtime = last_epoch_file.stat().st_mtime_ns
            curl_args_log.unlink()
            time.sleep(0.05)

            # First check triggers update, finds identical feed -> Flash last_epoch unchanged, RAM check epoch updated
            res_chk1 = subprocess.run(["sh", str(adblock_path), "check"], cwd=tmp, env=env, capture_output=True, text=True)
            self.assertEqual(res_chk1.returncode, 0, res_chk1.stderr)
            self.assertEqual(last_epoch_file.stat().st_mtime_ns, first_flash_mtime)
            self.assertEqual(last_epoch_file.read_text(encoding="utf-8").strip(), str(stale_epoch))
            self.assertTrue(ram_check_epoch_file.exists())
            ram_ep = int(ram_check_epoch_file.read_text(encoding="utf-8").strip())
            self.assertGreater(ram_ep, stale_epoch + 86400)
            self.assertEqual(len(curl_args_log.read_text(encoding="utf-8").strip().splitlines()), 1)

            # Second check must NOT re-fetch because effective_last_epoch uses RAM check epoch
            res_chk2 = subprocess.run(["sh", str(adblock_path), "check"], cwd=tmp, env=env, capture_output=True, text=True)
            self.assertEqual(res_chk2.returncode, 0, res_chk2.stderr)
            self.assertEqual(len(curl_args_log.read_text(encoding="utf-8").strip().splitlines()), 1)

            # Status must NOT report DUE_NOW
            res_st = subprocess.run(["sh", str(adblock_path), "status"], cwd=tmp, env=env, capture_output=True, text=True)
            self.assertEqual(res_st.returncode, 0, res_st.stderr)
            self.assertNotIn("DUE_NOW", res_st.stdout)
            self.assertIn("NEXT_UPDATE: IN ", res_st.stdout)

    def test_adblock_rejects_truncated_curl_nonzero_exit(self):
        adblock_path = SCRIPTS_DIR / "adblock.sh"
        good_lines = [f"||good{i:04d}.example.test^" for i in range(1050)]
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env, _, curl_rc_file, payload_file = self._create_isolated_adblock_env(tmp_path, good_lines, curl_exit=0)

            res1 = subprocess.run(["sh", str(adblock_path), "update"], cwd=tmp, env=env, capture_output=True, text=True)
            self.assertEqual(res1.returncode, 0, res1.stderr)

            # Stream >1000 lines with a new marker domain, but curl aborts with exit code 18 (partial transfer)
            truncated_lines = [f"||trunc{i:04d}.example.test^" for i in range(1100)]
            truncated_lines.append("||truncated-marker.example.test^")
            payload_file.write_text("\n".join(truncated_lines) + "\n", encoding="utf-8")
            curl_rc_file.write_text("18", encoding="utf-8")

            res2 = subprocess.run(["sh", str(adblock_path), "update"], cwd=tmp, env=env, capture_output=True, text=True)
            self.assertNotEqual(res2.returncode, 0)

            backup_text = (tmp_path / "flash_adblock.hosts").read_text(encoding="utf-8")
            ram_text = (tmp_path / "adblock.hosts").read_text(encoding="utf-8")
            self.assertNotIn("truncated-marker.example.test", backup_text)
            self.assertNotIn("truncated-marker.example.test", ram_text)
            self.assertIn("0.0.0.0 good0000.example.test", backup_text)
            self.assertIn("0.0.0.0 good0000.example.test", ram_text)

    def test_load_conf_inline_comments_and_watchdog_iface_validation(self):
        adblock_path = SCRIPTS_DIR / "adblock.sh"
        watchdog_path = SCRIPTS_DIR / "watchdog.sh"
        feed_lines = [f"||ad{i:04d}.example.test^" for i in range(1050)]

        # 1. Verify adblock.sh load_conf handles unquoted + quoted inline # comments and numeric UPDATE_INTERVAL_SECONDS
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env, curl_args_log, _, _ = self._create_isolated_adblock_env(
                tmp_path,
                feed_lines,
                conf_extra=(
                    "BLOCK_DOT=1 # enforce\n"
                    "UPDATE_INTERVAL_SECONDS=not_a_number # invalid fallback\n"
                    'TLS_VERIFY="0" # inline quoted comment\n'
                ),
            )
            res = subprocess.run(["sh", str(adblock_path), "update"], cwd=tmp, env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn(" -k ", curl_args_log.read_text(encoding="utf-8"))

        # 2. Verify watchdog.sh load_conf inline # comments and LAN_BRIDGE_IFACE validation
        watchdog_head = watchdog_path.read_text(encoding="utf-8").split("while true; do", 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            probe_sh = tmp_path / "probe_watchdog.sh"
            probe_sh.write_text(
                watchdog_head + '\nprintf "%s|%s\\n" "$LAN_BRIDGE_IFACE" "$BLOCK_DOT"\n',
                encoding="utf-8",
            )
            conf_file = tmp_path / "adblock.conf"
            cases = [
                ('LAN_BRIDGE_IFACE="br-lan" # OpenWrt\nBLOCK_DOT=1 # enforce\n', "br-lan|1"),
                ('LAN_BRIDGE_IFACE=eth0.100 # vlan unquoted\nBLOCK_DOT=0 # disable\n', "eth0.100|0"),
                ('LAN_BRIDGE_IFACE="../evil"\nBLOCK_DOT=1\n', "br0|1"),
                ('LAN_BRIDGE_IFACE="-bad"\nBLOCK_DOT=1\n', "br0|1"),
                ('LAN_BRIDGE_IFACE=".."\nBLOCK_DOT=1\n', "br0|1"),
                ('LAN_BRIDGE_IFACE="0123456789abcdef"\nBLOCK_DOT=1\n', "br0|1"),
            ]
            for conf_text, expected in cases:
                conf_file.write_text(conf_text, encoding="utf-8")
                env = os.environ.copy()
                env.update({"CONF": str(conf_file), "HS_FORCE_SHELL": "1"})
                res = subprocess.run(["sh", str(probe_sh)], env=env, capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(res.stdout.strip(), expected, f"Failed for config: {conf_text!r}")


if __name__ == "__main__":
    unittest.main()
