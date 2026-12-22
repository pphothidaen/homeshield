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

        # Phase 1-1.5 hardening checks: DoQ UDP/853, opt-in gates, trap before respawn loop, safe load_conf
        self.assertIn("-p udp --dport 853 -j REJECT", content)
        self.assertIn("iptables -I FORWARD 1 -p udp --dport 853 -j REJECT", content)
        self.assertIn("ip6tables -I FORWARD 1 -p udp --dport 853 -j REJECT", content)
        self.assertIn("ENABLE_TTY_DISPLAY_HOOK", content)
        self.assertIn("ENABLE_LEGACY_SUBNET_BRIDGE", content)
        self.assertIn("LAN_BRIDGE_IFACE", content)
        self.assertIn("AUTO_REBOOT", content)
        self.assertIn("DRY_RUN", content)
        self.assertIn("KILL_SWITCH_FILE", content)
        self.assertIn("FORENSICS_DIR", content)
        self.assertIn("MEM_GUARD_LOW_KB", content)
        self.assertIn("MEM_GUARD_RECOVER_KB", content)
        self.assertIn("MEM_LOG_FILE", content)
        self.assertIn("MEM_GUARD_FLAG", content)
        self.assertIn("PROC_MEMINFO_FILE", content)
        self.assertIn("MEM_TICK", content)
        self.assertNotIn('. "$CONF"', content)
        self.assertIn("load_conf", content)

        for fn_name in (
            "is_wan_up",
            "is_deceive_active",
            "capture_forensics",
            "heal_deceive_mode",
            "is_dns_broken",
            "heal_log",
            "maybe_auto_reboot",
            "run_auto_heal",
            "get_available_mem_kb",
            "log_mem_telemetry",
            "check_mem_guard",
            "check_tmpfs_guard",
            "check_stale_blocklist",
        ):
            self.assertIn(f"{fn_name}()", content)
        self.assertIn("LAST_EPOCH_FILE", content)
        self.assertIn("STALE_WARN_EPOCH_FILE", content)

        # Ensure new auto-heal section avoids non-BusyBox/forbidden utilities (head, tail, timeout, pidof)
        heal_section = content.split('AUTO_REBOOT="${AUTO_REBOOT:-0}"', 1)[1].split("while true; do", 1)[0]
        for forbidden in ("head ", "tail ", "timeout ", "pidof ", "[[ "):
            self.assertNotIn(forbidden, heal_section)

        # Ensure ZTE F6107A BusyBox ash compatibility: no $(( )) math or `command -v` in watchdog.sh / adblock.sh
        adblock_content = (SCRIPTS_DIR / "adblock.sh").read_text(encoding="utf-8")
        for script_name, script_text in (("watchdog.sh", content), ("adblock.sh", adblock_content)):
            self.assertNotIn("$((", script_text, f"{script_name} must not use $(( )) math (disabled on ZTE BusyBox)")
            self.assertNotIn("command -v", script_text, f"{script_name} must not use `command -v` (missing on ZTE BusyBox)")

        trap_pos = content.find("trap '' HUP")
        respawn_pos = content.find('"$HOMESHIELD_DAEMON_BIN" daemon')
        self.assertGreaterEqual(trap_pos, 0)
        self.assertGreater(respawn_pos, trap_pos)
        self.assertIn("/userconfig/homeshield-daemon", content)
        self.assertNotIn("exec /userconfig/homeshield-daemon daemon", content)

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
        self.assertIn("1048576", content)
        self.assertNotIn("10485760", content)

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
        self.assertIn("AUTO_REBOOT=0", content)
        self.assertIn("DRY_RUN=0", content)
        self.assertIn("MEM_GUARD_LOW_KB=20000", content)
        self.assertIn("MEM_GUARD_RECOVER_KB=30000", content)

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

    def _run_watchdog_probe(self, tmp_path, body_sh, conf_text="", extra_env=None):
        watchdog_path = SCRIPTS_DIR / "watchdog.sh"
        watchdog_head = watchdog_path.read_text(encoding="utf-8").split("while true; do", 1)[0]
        probe_sh = tmp_path / "probe_heal.sh"
        probe_sh.write_text(watchdog_head + "\n" + body_sh + "\n", encoding="utf-8")
        conf_file = tmp_path / "adblock.conf"
        conf_file.write_text(conf_text, encoding="utf-8")

        mock_bin = tmp_path / "bin"
        mock_bin.mkdir(exist_ok=True)
        env = os.environ.copy()
        env.update({
            "CONF": str(conf_file),
            "HS_FORCE_SHELL": "1",
            "DECEIVE_CONF": str(tmp_path / "deceive.conf"),
            "HEAL_LOG_FILE": str(tmp_path / "homeshield-heal.log"),
            "HEAL_DETECT_COUNT_FILE": str(tmp_path / "homeshield-deceive.count"),
            "HEAL_FAIL_COUNT_FILE": str(tmp_path / "homeshield-heal-fail.count"),
            "LAST_AUTOREBOOT_FILE": str(tmp_path / "homeshield.last_autoreboot"),
            "KILL_SWITCH_FILE": str(tmp_path / "homeshield.disable"),
            "FORENSICS_DIR": str(tmp_path / "hs-forensics"),
            "SYSTEM_HOSTS_FILE": str(tmp_path / "hosts"),
            "BASE_HOSTS_FILE": str(tmp_path / "hosts.base"),
            "RAM_HOSTS_FILE": str(tmp_path / "adblock.hosts"),
            "PAUSED_FILE": str(tmp_path / "adblock.paused"),
            "BACKUP_FILE": str(tmp_path / "flash_adblock.hosts"),
            "ADBLOCK_SH": str(tmp_path / "adblock.sh"),
            "MEM_LOG_FILE": str(tmp_path / "hs-mem.log"),
            "MEM_GUARD_FLAG": str(tmp_path / "hs-mem-guard.active"),
            "PROC_MEMINFO_FILE": str(tmp_path / "meminfo"),
            "PROC_IP_FORWARD_FILE": str(tmp_path / "ip_forward"),
            "LAST_EPOCH_FILE": str(tmp_path / "adblock.last_update_epoch"),
            "STALE_WARN_EPOCH_FILE": str(tmp_path / "hs-stale-warn.epoch"),
            "HEAL_SETTLE_SECONDS": "0",
            "PATH": f"{mock_bin}:{env.get('PATH', '')}",
        })
        if extra_env:
            env.update(extra_env)
        return subprocess.run(["sh", str(probe_sh)], env=env, capture_output=True, text=True)

    @staticmethod
    def _write_mock_tool(mock_bin, name, script_body):
        tool = mock_bin / name
        tool.write_text("#!/bin/sh\n" + script_body + "\n", encoding="utf-8")
        tool.chmod(tool.stat().st_mode | stat.S_IXUSR)
        return tool

    def test_watchdog_auto_reboot_conf_loading(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            for conf_text, expected in (
                ("", "0"),
                ("AUTO_REBOOT=1 # enable\n", "1"),
                ('AUTO_REBOOT="1"\n', "1"),
                ("AUTO_REBOOT=0\n", "0"),
            ):
                res = self._run_watchdog_probe(tmp_path, 'printf "%s\\n" "$AUTO_REBOOT"', conf_text=conf_text)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(res.stdout.strip(), expected)

    def test_watchdog_wan_check_and_deceive_heal_with_s_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock_bin = tmp_path / "bin"
            mock_bin.mkdir()

            deceive_conf = tmp_path / "deceive.conf"
            deceive_conf.write_text(
                "Enable  1\nIPv4Addr 10.10.10.10\nIPv6Addr fe80::1\n",
                encoding="utf-8",
            )
            iptables_log = tmp_path / "iptables.log"
            killall_log = tmp_path / "killall.log"
            nat_rules_file = tmp_path / "nat_s.txt"
            nat_rules_file.write_text(
                "-P PREROUTING ACCEPT\n"
                "-A PREROUTING -i br0 -p tcp -m tcp --dport 443 -j DNAT --to-destination 192.168.1.1:443\n"
                "-A PREROUTING -i br0 -p tcp -m tcp --dport 80 -j DNAT --to-destination 192.168.1.1:80\n"
                "-A PREROUTING -i br0 -p udp -m udp --dport 53 -j DNAT --to-destination 192.168.1.1:53\n"
                "-A PREROUTING -i br0 -p udp -m udp --dport 53 -j REDIRECT --to-ports 53\n",
                encoding="utf-8",
            )
            in_rules_file = tmp_path / "in_s.txt"
            in_rules_file.write_text(
                "-P INPUT ACCEPT\n"
                "-A INPUT -i br0 -p icmp --icmp-type 8 -j DROP\n",
                encoding="utf-8",
            )

            self._write_mock_tool(mock_bin, "ip", 'echo "default via 100.98.107.1 dev ppp0"')
            self._write_mock_tool(mock_bin, "ping", "exit 0")
            self._write_mock_tool(mock_bin, "nslookup", 'echo "Address 1: 142.250.204.238"\nexit 0')
            self._write_mock_tool(mock_bin, "killall", f'printf "%s\\n" "$*" >> "{killall_log}"\nexit 0')
            self._write_mock_tool(
                mock_bin,
                "iptables",
                f'''
printf "%s\\n" "$*" >> "{iptables_log}"
if [ "$1" = "-t" ] && [ "$2" = "nat" ] && [ "$3" = "-S" ]; then
    cat "{nat_rules_file}"
    exit 0
fi
if [ "$1" = "-t" ] && [ "$2" = "nat" ] && [ "$3" = "-D" ]; then
    # Remove matching rule from nat_s.txt
    shift 3
    target="-A $*"
    awk -v t="$target" '$0 != t' "{nat_rules_file}" > "{nat_rules_file}.tmp" && mv "{nat_rules_file}.tmp" "{nat_rules_file}"
    exit 0
fi
if [ "$1" = "-C" ] && [ "$2" = "INPUT" ]; then
    grep -q "^-A INPUT -i br0 -p icmp --icmp-type 8 -j DROP$" "{in_rules_file}"
    exit $?
fi
if [ "$1" = "-D" ] && [ "$2" = "INPUT" ]; then
    : > "{in_rules_file}"
    exit 0
fi
exit 0
''',
            )

            # Cycle 1: 1st positive detection -> does NOT heal yet
            res1 = self._run_watchdog_probe(tmp_path, "run_auto_heal")
            self.assertEqual(res1.returncode, 0, res1.stderr)
            self.assertIn("Enable  1", deceive_conf.read_text(encoding="utf-8"))
            self.assertFalse(killall_log.exists())
            self.assertEqual((tmp_path / "homeshield-deceive.count").read_text(encoding="utf-8").strip(), "1")

            # Cycle 2: 2nd consecutive detection -> heals deceive.conf, DNAT rules, INPUT icmp, HUPs dnsmasq, logs
            res2 = self._run_watchdog_probe(tmp_path, "run_auto_heal")
            self.assertEqual(res2.returncode, 0, res2.stderr)

            dc_text = deceive_conf.read_text(encoding="utf-8")
            self.assertIn("Enable  0", dc_text)
            self.assertIn("IPv4Addr 10.10.10.10", dc_text)
            self.assertIn("IPv6Addr fe80::1", dc_text)

            remaining_nat = nat_rules_file.read_text(encoding="utf-8")
            self.assertNotIn("DNAT", remaining_nat)
            self.assertIn("REDIRECT --to-ports 53", remaining_nat)
            self.assertEqual(in_rules_file.read_text(encoding="utf-8"), "")
            self.assertIn("-HUP dnsmasq", killall_log.read_text(encoding="utf-8"))
            self.assertIn("Healed stuck Deceive Mode", (tmp_path / "homeshield-heal.log").read_text(encoding="utf-8"))
            self.assertFalse((tmp_path / "homeshield-deceive.count").exists())
            self.assertFalse((tmp_path / "homeshield-heal-fail.count").exists())

    def test_watchdog_iptables_line_numbers_fallback_and_log_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock_bin = tmp_path / "bin"
            mock_bin.mkdir()

            iptables_log = tmp_path / "iptables.log"
            killall_log = tmp_path / "killall.log"
            heal_log_file = tmp_path / "homeshield-heal.log"
            # Pre-seed >200 lines to verify log trimming via awk without head/tail
            heal_log_file.write_text("".join(f"2026-01-01 00:00:00 old line {i}\n" for i in range(215)), encoding="utf-8")

            self._write_mock_tool(mock_bin, "killall", f'printf "%s\\n" "$*" >> "{killall_log}"\nexit 0')
            self._write_mock_tool(
                mock_bin,
                "iptables",
                f'''
printf "%s\\n" "$*" >> "{iptables_log}"
if [ "$1" = "-t" ] && [ "$2" = "nat" ] && [ "$3" = "-S" ]; then
    exit 1
fi
if [ "$1" = "-t" ] && [ "$2" = "nat" ] && [ "$3" = "-L" ]; then
    cat <<'EOF'
Chain PREROUTING (policy ACCEPT)
num  target     prot opt source               destination
1    DNAT       tcp  --  0.0.0.0/0            0.0.0.0/0            tcp dpt:443 to:192.168.1.1
2    REDIRECT   udp  --  0.0.0.0/0            0.0.0.0/0            udp dpt:53 redir ports 53
3    DNAT       tcp  --  0.0.0.0/0            0.0.0.0/0            tcp dpt:80 to:192.168.1.1
4    DNAT       udp  --  0.0.0.0/0            0.0.0.0/0            udp dpt:53 to:192.168.1.1
EOF
    exit 0
fi
if [ "$1" = "-C" ] && [ "$2" = "INPUT" ]; then
    exit 2
fi
if [ "$1" = "-S" ] && [ "$2" = "INPUT" ]; then
    exit 1
fi
if [ "$1" = "-L" ] && [ "$2" = "INPUT" ]; then
    cat <<'EOF'
Chain INPUT (policy ACCEPT)
num  pkts bytes target     prot opt in     out     source               destination
1       0     0 ACCEPT     tcp  --  br0    *       0.0.0.0/0            0.0.0.0/0            tcp dpt:80
2      10   840 DROP       icmp --  br0    *       0.0.0.0/0            0.0.0.0/0            icmptype 8
EOF
    exit 0
fi
exit 0
''',
            )

            res = self._run_watchdog_probe(tmp_path, "is_deceive_active && heal_deceive_mode")
            self.assertEqual(res.returncode, 0, res.stderr)

            ipt_lines = iptables_log.read_text(encoding="utf-8").splitlines()
            nat_dels = [ln for ln in ipt_lines if ln.startswith("-t nat -D PREROUTING ")]
            # Must delete matching rules 4, 3, 1 in descending order and NEVER delete rule 2 (REDIRECT)
            self.assertEqual(
                nat_dels,
                [
                    "-t nat -D PREROUTING 4",
                    "-t nat -D PREROUTING 3",
                    "-t nat -D PREROUTING 1",
                ],
            )
            self.assertIn("-D INPUT 2", ipt_lines)

            log_lines = heal_log_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(log_lines), 200)
            self.assertIn("Healed stuck Deceive Mode", log_lines[-1])

    def test_watchdog_nslookup_zte_stub_and_poison_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock_bin = tmp_path / "bin"
            mock_bin.mkdir()

            killall_log = tmp_path / "killall.log"
            ns_mode = tmp_path / "ns_mode"
            self._write_mock_tool(mock_bin, "ip", "exit 1")
            self._write_mock_tool(mock_bin, "route", 'echo "0.0.0.0 10.0.0.1 0.0.0.0 UG 0 0 0 ppp0"')
            self._write_mock_tool(mock_bin, "ping", "exit 0")
            self._write_mock_tool(mock_bin, "iptables", 'echo "-P PREROUTING ACCEPT"')
            self._write_mock_tool(mock_bin, "killall", f'printf "%s\\n" "$*" >> "{killall_log}"\nexit 0')
            self._write_mock_tool(
                mock_bin,
                "nslookup",
                f'''
mode=$(cat "{ns_mode}")
case "$mode" in
    stub255) exit 255 ;;
    poison) echo "Address 1: 10.10.10.10"; exit 0 ;;
    servfail) echo ";; connection timed out; SERVFAIL"; exit 1 ;;
    *) echo "Address 1: 142.250.204.238"; exit 0 ;;
esac
''',
            )

            # ZTE stub quirk: empty output + exit 255 must NOT trigger heal or fail count
            ns_mode.write_text("stub255", encoding="utf-8")
            res_stub = self._run_watchdog_probe(tmp_path, "run_auto_heal")
            self.assertEqual(res_stub.returncode, 0, res_stub.stderr)
            self.assertFalse(killall_log.exists())
            self.assertFalse((tmp_path / "homeshield-heal-fail.count").exists())

            # Poisoned 10.10.10.10 without deceive firmware signal triggers SIGHUP + log ONLY (G4: no fail count / reboot)
            ns_mode.write_text("poison", encoding="utf-8")
            res_poison = self._run_watchdog_probe(tmp_path, "run_auto_heal")
            self.assertEqual(res_poison.returncode, 0, res_poison.stderr)
            self.assertIn("-HUP dnsmasq", killall_log.read_text(encoding="utf-8"))
            self.assertFalse((tmp_path / "homeshield-heal-fail.count").exists())

            # SERVFAIL must also be detected as broken
            ns_mode.write_text("servfail", encoding="utf-8")
            res_sf = self._run_watchdog_probe(tmp_path, "is_dns_broken")
            self.assertEqual(res_sf.returncode, 0)

    def test_watchdog_bounded_auto_reboot(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock_bin = tmp_path / "bin"
            mock_bin.mkdir()

            reboot_log = tmp_path / "reboot.log"
            wan_up_flag = tmp_path / "wan_up"
            wan_up_flag.write_text("1", encoding="utf-8")
            now_epoch_file = tmp_path / "now_epoch"
            now_epoch_file.write_text("1700050000", encoding="utf-8")
            last_rb_file = tmp_path / "homeshield.last_autoreboot"

            deceive_conf = tmp_path / "deceive.conf"
            deceive_conf.write_text("Enable  1\nIPv4Addr 10.10.10.10\n", encoding="utf-8")

            self._write_mock_tool(mock_bin, "ip", 'echo "default via 100.98.107.1 dev ppp0"')
            self._write_mock_tool(
                mock_bin,
                "ping",
                f'[ "$(cat "{wan_up_flag}")" = "1" ] && exit 0 || exit 1',
            )
            # Persistent captive DNAT rule that fails to delete -> simulates failed primary heal
            self._write_mock_tool(
                mock_bin,
                "iptables",
                'if [ "$1" = "-t" ] && [ "$2" = "nat" ] && [ "$3" = "-S" ]; then '
                'echo "-A PREROUTING -i br0 -p tcp --dport 443 -j DNAT --to-destination 192.168.1.1:443"; '
                'fi; exit 0',
            )
            self._write_mock_tool(mock_bin, "killall", "exit 0")
            self._write_mock_tool(mock_bin, "nslookup", 'echo "Address 1: 10.10.10.10"; exit 0')
            self._write_mock_tool(mock_bin, "reboot", f'echo "REBOOTED" >> "{reboot_log}"\nexit 0')
            self._write_mock_tool(
                mock_bin,
                "date",
                f'if [ "$1" = "+%s" ]; then cat "{now_epoch_file}"; else echo "2026-12-04 00:00:00"; fi',
            )

            # 1. Opt-out default (AUTO_REBOOT=0): 4 consecutive failed checks must NOT reboot
            for _ in range(4):
                self._run_watchdog_probe(tmp_path, "run_auto_heal", conf_text="AUTO_REBOOT=0\n")
            self.assertFalse(reboot_log.exists())
            self.assertFalse(last_rb_file.exists())
            self.assertIn(
                "manual approval is required",
                (tmp_path / "homeshield-heal.log").read_text(encoding="utf-8"),
            )

            # Reset counters
            (tmp_path / "homeshield-deceive.count").unlink(missing_ok=True)
            (tmp_path / "homeshield-heal-fail.count").unlink(missing_ok=True)

            # 2. AUTO_REBOOT=1, WAN down: must NOT reboot and must reset fail count
            wan_up_flag.write_text("0", encoding="utf-8")
            self._run_watchdog_probe(tmp_path, "maybe_auto_reboot 3", conf_text="AUTO_REBOOT=1\n")
            self.assertFalse(reboot_log.exists())

            # 3. AUTO_REBOOT=1, WAN up, deceive active: 1st hit no heal; hits 2..4 = 3 failed heals -> reboot
            wan_up_flag.write_text("1", encoding="utf-8")
            for _ in range(4):
                self._run_watchdog_probe(tmp_path, "run_auto_heal", conf_text="AUTO_REBOOT=1\n")
            self.assertEqual(len(reboot_log.read_text(encoding="utf-8").splitlines()), 1)
            self.assertEqual(last_rb_file.read_text(encoding="utf-8").strip(), "1700050000")

            # 4. Within 6h (< 21600s): must NOT reboot again
            now_epoch_file.write_text(str(1700050000 + 21599), encoding="utf-8")
            self._run_watchdog_probe(tmp_path, "maybe_auto_reboot 3", conf_text="AUTO_REBOOT=1\n")
            self.assertEqual(len(reboot_log.read_text(encoding="utf-8").splitlines()), 1)

            # 5. At/after 6h (>= 21600s): allows bounded reboot and updates epoch
            now_epoch_file.write_text(str(1700050000 + 21600), encoding="utf-8")
            self._run_watchdog_probe(tmp_path, "maybe_auto_reboot 3", conf_text="AUTO_REBOOT=1\n")
            self.assertEqual(len(reboot_log.read_text(encoding="utf-8").splitlines()), 2)
            self.assertEqual(last_rb_file.read_text(encoding="utf-8").strip(), str(1700050000 + 21600))

    def test_watchdog_kill_switch_skips_heal_reboot_and_loop_actions(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock_bin = tmp_path / "bin"
            mock_bin.mkdir()

            kill_switch = tmp_path / "homeshield.disable"
            kill_switch.write_text("1\n", encoding="utf-8")
            deceive_conf = tmp_path / "deceive.conf"
            deceive_conf.write_text("Enable  1\nIPv4Addr 10.10.10.10\n", encoding="utf-8")

            actions_log = tmp_path / "actions.log"
            for tool in ("iptables", "ip6tables", "killall", "reboot"):
                self._write_mock_tool(mock_bin, tool, f'printf "{tool} %s\\n" "$*" >> "{actions_log}"\nexit 0')
            self._write_mock_tool(mock_bin, "ip", 'echo "default via 100.98.107.1 dev ppp0"')
            self._write_mock_tool(mock_bin, "ping", "exit 0")
            self._write_mock_tool(mock_bin, "nslookup", 'echo "Address 1: 10.10.10.10"; exit 0')

            mock_daemon = tmp_path / "mock-daemon"
            mock_daemon.write_text(
                f'#!/bin/sh\nprintf "daemon %s\\n" "$*" >> "{actions_log}"\nexit 1\n',
                encoding="utf-8",
            )
            mock_daemon.chmod(mock_daemon.stat().st_mode | stat.S_IXUSR)

            # 1. Auto-heal and reboot are skipped when kill switch exists
            for _ in range(3):
                res = self._run_watchdog_probe(
                    tmp_path,
                    "run_auto_heal\nmaybe_auto_reboot 3",
                    conf_text="AUTO_REBOOT=1\n",
                )
                self.assertEqual(res.returncode, 0, res.stderr)

            self.assertIn("Enable  1", deceive_conf.read_text(encoding="utf-8"))
            self.assertFalse(actions_log.exists())
            self.assertFalse((tmp_path / "hs-forensics").exists())
            self.assertFalse((tmp_path / "homeshield.last_autoreboot").exists())

            # 2. G1 daemon respawn and main watchdog loop skip starting/enforcing daemon/adblock/iptables
            watchdog_text = (SCRIPTS_DIR / "watchdog.sh").read_text(encoding="utf-8")
            watchdog_head, watchdog_tail = watchdog_text.split("while true; do", 1)
            loop_body = watchdog_tail.rsplit("done", 1)[0]
            # Replace sleep 5 with sleep 0 so single-iteration check completes immediately
            loop_body = loop_body.replace("sleep 5", "sleep 0")
            probe_loop = tmp_path / "probe_kill_switch_loop.sh"
            probe_loop.write_text(
                watchdog_head + "\nfor _ks_iter in 1; do\n" + loop_body + "\ndone\n",
                encoding="utf-8",
            )
            env = os.environ.copy()
            env.update({
                "CONF": str(tmp_path / "adblock.conf"),
                "HS_FORCE_SHELL": "0",
                "HOMESHIELD_DAEMON_BIN": str(mock_daemon),
                "KILL_SWITCH_FILE": str(kill_switch),
                "DECEIVE_CONF": str(deceive_conf),
                "HEAL_LOG_FILE": str(tmp_path / "homeshield-heal.log"),
                "HEAL_DETECT_COUNT_FILE": str(tmp_path / "homeshield-deceive.count"),
                "HEAL_FAIL_COUNT_FILE": str(tmp_path / "homeshield-heal-fail.count"),
                "LAST_AUTOREBOOT_FILE": str(tmp_path / "homeshield.last_autoreboot"),
                "FORENSICS_DIR": str(tmp_path / "hs-forensics"),
                "SYSTEM_HOSTS_FILE": str(tmp_path / "hosts"),
                "PAUSED_FILE": str(tmp_path / "adblock.paused"),
                "BACKUP_FILE": str(tmp_path / "adblock.hosts"),
                "PATH": f"{mock_bin}:{env.get('PATH', '')}",
            })
            (tmp_path / "adblock.conf").write_text("AUTO_REBOOT=1\n", encoding="utf-8")
            res_loop = subprocess.run(["sh", str(probe_loop)], env=env, capture_output=True, text=True)
            self.assertEqual(res_loop.returncode, 0, res_loop.stderr)
            self.assertFalse(actions_log.exists())

    def test_watchdog_dry_run_logs_and_captures_forensics_without_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock_bin = tmp_path / "bin"
            mock_bin.mkdir()

            deceive_conf = tmp_path / "deceive.conf"
            deceive_conf.write_text("Enable  1\nIPv4Addr 10.10.10.10\n", encoding="utf-8")
            hosts_file = tmp_path / "hosts"
            hosts_file.write_text("127.0.0.1 localhost\n0.0.0.0 ad.example.com\n", encoding="utf-8")

            ipt_d_log = tmp_path / "iptables_del.log"
            killall_log = tmp_path / "killall.log"
            reboot_log = tmp_path / "reboot.log"

            self._write_mock_tool(mock_bin, "ip", 'echo "default via 100.98.107.1 dev ppp0"')
            self._write_mock_tool(mock_bin, "ping", "exit 0")
            self._write_mock_tool(mock_bin, "nslookup", 'echo "Address 1: 10.10.10.10"; exit 0')
            self._write_mock_tool(mock_bin, "killall", f'printf "%s\\n" "$*" >> "{killall_log}"\nexit 0')
            self._write_mock_tool(mock_bin, "reboot", f'echo "REBOOT" >> "{reboot_log}"\nexit 0')
            self._write_mock_tool(
                mock_bin,
                "date",
                'if [ "$1" = "+%s" ]; then echo "1700050000"; else echo "2026-12-04 01:02:03"; fi',
            )
            self._write_mock_tool(
                mock_bin,
                "iptables",
                f'''
if [ "$1" = "-t" ] && [ "$2" = "nat" ] && [ "$3" = "-S" ]; then
    echo "-A PREROUTING -i br0 -p tcp --dport 443 -j DNAT --to-destination 192.168.1.1:443"
    exit 0
fi
if [ "$1" = "-S" ] && [ "$2" = "INPUT" ]; then
    echo "-A INPUT -i br0 -p icmp --icmp-type 8 -j DROP"
    exit 0
fi
for arg in "$@"; do
    if [ "$arg" = "-D" ]; then
        printf "%s\\n" "$*" >> "{ipt_d_log}"
    fi
done
exit 0
''',
            )

            conf_text = "DRY_RUN=1 # dry run\nAUTO_REBOOT=1\n"
            # Run 4 cycles: cycle 1 detects, cycles 2..4 trigger dry-run heal + dry-run auto-reboot
            for _ in range(4):
                res = self._run_watchdog_probe(tmp_path, "run_auto_heal", conf_text=conf_text)
                self.assertEqual(res.returncode, 0, res.stderr)

            # Verify zero mutations
            self.assertIn("Enable  1", deceive_conf.read_text(encoding="utf-8"))
            self.assertFalse(ipt_d_log.exists())
            self.assertFalse(killall_log.exists())
            self.assertFalse(reboot_log.exists())
            self.assertFalse((tmp_path / "homeshield.last_autoreboot").exists())

            heal_log_text = (tmp_path / "homeshield-heal.log").read_text(encoding="utf-8")
            self.assertIn("[DRY_RUN] Would heal stuck Deceive Mode", heal_log_text)
            self.assertIn("[DRY_RUN] AUTO_REBOOT would trigger", heal_log_text)

            snap1 = tmp_path / "hs-forensics" / "snap-1"
            self.assertTrue(snap1.exists())
            snap_text = snap1.read_text(encoding="utf-8")
            self.assertIn("timestamp: 2026-12-04 01:02:03", snap_text)
            self.assertIn("Enable  1", snap_text)
            self.assertIn("--dport 443 -j DNAT --to-destination 192.168.1.1:443", snap_text)
            self.assertIn("-A INPUT -i br0 -p icmp --icmp-type 8 -j DROP", snap_text)
            self.assertIn("hosts", snap_text)

            # Also verify secondary DNS HUP under DRY_RUN=1 logs [DRY_RUN] without calling killall
            deceive_conf.write_text("Enable  0\n", encoding="utf-8")
            self._write_mock_tool(mock_bin, "iptables", 'echo "-P PREROUTING ACCEPT"')
            res_sec = self._run_watchdog_probe(tmp_path, "run_auto_heal", conf_text=conf_text)
            self.assertEqual(res_sec.returncode, 0, res_sec.stderr)
            self.assertFalse(killall_log.exists())
            self.assertIn("[DRY_RUN] Secondary DNS failure/poisoning", (tmp_path / "homeshield-heal.log").read_text(encoding="utf-8"))

    def test_watchdog_forensic_snapshot_rotation_keeps_max_3(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock_bin = tmp_path / "bin"
            mock_bin.mkdir()
            self._write_mock_tool(mock_bin, "iptables", 'echo "-P PREROUTING ACCEPT"')
            self._write_mock_tool(
                mock_bin,
                "logread",
                "printf '%s\\n' 'unrelated startup event' 'cspd: Deceive state reasserted'",
            )

            deceive_conf = tmp_path / "deceive.conf"
            hosts_file = tmp_path / "hosts"
            hosts_file.write_text("127.0.0.1 localhost\n", encoding="utf-8")
            forensics_dir = tmp_path / "hs-forensics"

            for idx in range(1, 6):
                deceive_conf.write_text(f"Enable  1\nMarker  snap-{idx}\n", encoding="utf-8")
                res = self._run_watchdog_probe(tmp_path, f'capture_forensics "cycle-{idx}"')
                self.assertEqual(res.returncode, 0, res.stderr)

            entries = sorted(p.name for p in forensics_dir.iterdir())
            self.assertEqual(entries, ["snap-1", "snap-2", "snap-3"])
            snap1 = (forensics_dir / "snap-1").read_text(encoding="utf-8")
            self.assertIn("Marker  snap-5", snap1)
            self.assertIn("=== DNS UDP sockets (:53) ===", snap1)
            self.assertIn("=== recent system logs (filtered) ===", snap1)
            self.assertIn("cspd: Deceive state reasserted", snap1)
            self.assertNotIn("unrelated startup event", snap1)
            self.assertIn("=== ip route ===", snap1)
            self.assertIn("=== iptables -L FORWARD -n -v ===", snap1)
            self.assertIn("=== iptables -t nat -L nat_for_if -n -v ===", snap1)
            self.assertIn("Marker  snap-4", (forensics_dir / "snap-2").read_text(encoding="utf-8"))
            self.assertIn("Marker  snap-3", (forensics_dir / "snap-3").read_text(encoding="utf-8"))

    def test_watchdog_g1_daemon_respawn_rate_limit_and_exit_behaviors(self):
        watchdog_head = (SCRIPTS_DIR / "watchdog.sh").read_text(encoding="utf-8").split("while true; do", 1)[0]

        # 1. 3 crashes within 60s -> logs crashes and falls back to shell watchdog
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            calls_log = tmp_path / "daemon_calls.log"
            mock_daemon = tmp_path / "homeshield-daemon"
            mock_daemon.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{calls_log}"\nexit 1\n',
                encoding="utf-8",
            )
            mock_daemon.chmod(mock_daemon.stat().st_mode | stat.S_IXUSR)

            probe = tmp_path / "probe_g1.sh"
            probe.write_text(watchdog_head + '\necho "FELL_BACK_TO_SHELL"\n', encoding="utf-8")
            env = os.environ.copy()
            env.update({
                "CONF": str(tmp_path / "adblock.conf"),
                "HS_FORCE_SHELL": "0",
                "HOMESHIELD_DAEMON_BIN": str(mock_daemon),
                "DAEMON_RESPAWN_SLEEP": "0",
                "KILL_SWITCH_FILE": str(tmp_path / "homeshield.disable"),
                "HEAL_LOG_FILE": str(tmp_path / "homeshield-heal.log"),
            })
            res = subprocess.run(["sh", str(probe)], env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("FELL_BACK_TO_SHELL", res.stdout)
            self.assertEqual(calls_log.read_text(encoding="utf-8").splitlines(), ["daemon", "daemon", "daemon"])
            heal_log_text = (tmp_path / "homeshield-heal.log").read_text(encoding="utf-8")
            self.assertIn("crashed 3 times within 60s; falling back to shell watchdog loop", heal_log_text)

        # 2. Crashes spaced > 60s apart do not trigger fallback until 3 occur within 60s
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock_bin = tmp_path / "bin"
            mock_bin.mkdir()
            calls_log = tmp_path / "daemon_calls.log"
            epochs_file = tmp_path / "epochs.txt"
            epochs_file.write_text("1000\n1010\n1070\n1080\n1090\n", encoding="utf-8")
            epoch_idx = tmp_path / "epoch_idx"
            epoch_idx.write_text("0", encoding="utf-8")

            self._write_mock_tool(
                mock_bin,
                "date",
                f'''
if [ "$1" = "+%s" ]; then
    idx=$(cat "{epoch_idx}")
    idx=$((idx + 1))
    echo "$idx" > "{epoch_idx}"
    awk -v n="$idx" 'NR==n {{ print; exit }}' "{epochs_file}"
else
    echo "2026-12-04 00:00:00"
fi
''',
            )
            mock_daemon = tmp_path / "homeshield-daemon"
            mock_daemon.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{calls_log}"\nexit 2\n',
                encoding="utf-8",
            )
            mock_daemon.chmod(mock_daemon.stat().st_mode | stat.S_IXUSR)

            probe = tmp_path / "probe_g1_window.sh"
            probe.write_text(watchdog_head + '\necho "FELL_BACK_WINDOW"\n', encoding="utf-8")
            env = os.environ.copy()
            env.update({
                "CONF": str(tmp_path / "adblock.conf"),
                "HS_FORCE_SHELL": "0",
                "HOMESHIELD_DAEMON_BIN": str(mock_daemon),
                "DAEMON_RESPAWN_SLEEP": "0",
                "KILL_SWITCH_FILE": str(tmp_path / "homeshield.disable"),
                "HEAL_LOG_FILE": str(tmp_path / "homeshield-heal.log"),
                "PATH": f"{mock_bin}:{env.get('PATH', '')}",
            })
            res = subprocess.run(["sh", str(probe)], env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("FELL_BACK_WINDOW", res.stdout)
            # Calls 1..3 (1000, 1010, 1070 -> span 70s > 60s), call 4 (1080 - 1010 = 70s), call 5 (1090 - 1070 = 20s <= 60s)
            self.assertEqual(len(calls_log.read_text(encoding="utf-8").splitlines()), 5)

        # 3. Clean daemon exit (0) exits watchdog without falling back to shell loop
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            calls_log = tmp_path / "daemon_calls.log"
            mock_daemon = tmp_path / "homeshield-daemon"
            mock_daemon.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{calls_log}"\nexit 0\n',
                encoding="utf-8",
            )
            mock_daemon.chmod(mock_daemon.stat().st_mode | stat.S_IXUSR)

            probe = tmp_path / "probe_g1_clean.sh"
            probe.write_text(watchdog_head + '\necho "SHOULD_NOT_REACH"\n', encoding="utf-8")
            env = os.environ.copy()
            env.update({
                "CONF": str(tmp_path / "adblock.conf"),
                "HS_FORCE_SHELL": "0",
                "HOMESHIELD_DAEMON_BIN": str(mock_daemon),
                "DAEMON_RESPAWN_SLEEP": "0",
                "KILL_SWITCH_FILE": str(tmp_path / "homeshield.disable"),
                "HEAL_LOG_FILE": str(tmp_path / "homeshield-heal.log"),
            })
            res = subprocess.run(["sh", str(probe)], env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertNotIn("SHOULD_NOT_REACH", res.stdout)
            self.assertEqual(calls_log.read_text(encoding="utf-8").splitlines(), ["daemon"])

        # 4. Kill switch appearing during daemon run stops respawn immediately
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            calls_log = tmp_path / "daemon_calls.log"
            kill_switch = tmp_path / "homeshield.disable"
            mock_daemon = tmp_path / "homeshield-daemon"
            mock_daemon.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{calls_log}"\ntouch "{kill_switch}"\nexit 1\n',
                encoding="utf-8",
            )
            mock_daemon.chmod(mock_daemon.stat().st_mode | stat.S_IXUSR)

            probe = tmp_path / "probe_g1_ks.sh"
            probe.write_text(watchdog_head + '\necho "STOPPED_ON_KILL_SWITCH"\n', encoding="utf-8")
            env = os.environ.copy()
            env.update({
                "CONF": str(tmp_path / "adblock.conf"),
                "HS_FORCE_SHELL": "0",
                "HOMESHIELD_DAEMON_BIN": str(mock_daemon),
                "DAEMON_RESPAWN_SLEEP": "0",
                "KILL_SWITCH_FILE": str(kill_switch),
                "HEAL_LOG_FILE": str(tmp_path / "homeshield-heal.log"),
            })
            res = subprocess.run(["sh", str(probe)], env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("STOPPED_ON_KILL_SWITCH", res.stdout)
            self.assertEqual(calls_log.read_text(encoding="utf-8").splitlines(), ["daemon"])

    def test_watchdog_g4_secondary_dns_alone_never_heals_or_reboots(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock_bin = tmp_path / "bin"
            mock_bin.mkdir()

            killall_log = tmp_path / "killall.log"
            reboot_log = tmp_path / "reboot.log"
            ipt_d_log = tmp_path / "iptables_del.log"

            self._write_mock_tool(mock_bin, "ip", 'echo "default via 100.98.107.1 dev ppp0"')
            self._write_mock_tool(mock_bin, "ping", "exit 0")
            self._write_mock_tool(mock_bin, "nslookup", 'echo "Address 1: 10.10.10.10"; exit 0')
            self._write_mock_tool(mock_bin, "killall", f'printf "%s\\n" "$*" >> "{killall_log}"\nexit 0')
            self._write_mock_tool(mock_bin, "reboot", f'echo "REBOOT" >> "{reboot_log}"\nexit 0')
            self._write_mock_tool(
                mock_bin,
                "iptables",
                f'''
for arg in "$@"; do
    if [ "$arg" = "-D" ]; then
        printf "%s\\n" "$*" >> "{ipt_d_log}"
    fi
done
echo "-P PREROUTING ACCEPT"
''',
            )

            for _ in range(5):
                res = self._run_watchdog_probe(tmp_path, "run_auto_heal", conf_text="AUTO_REBOOT=1\n")
                self.assertEqual(res.returncode, 0, res.stderr)

            # Secondary DNS HUP is allowed, but NO primary heal, NO forensics, NO fail count, NO reboot
            self.assertEqual(len(killall_log.read_text(encoding="utf-8").splitlines()), 5)
            self.assertFalse(ipt_d_log.exists())
            self.assertFalse((tmp_path / "hs-forensics").exists())
            self.assertFalse((tmp_path / "homeshield-heal-fail.count").exists())
            self.assertFalse((tmp_path / "homeshield.last_autoreboot").exists())
            self.assertFalse(reboot_log.exists())

    def test_watchdog_post_heal_loopback_dns_error_does_not_count_as_heal_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock_bin = tmp_path / "bin"
            mock_bin.mkdir()

            reboot_log = tmp_path / "reboot.log"
            deceive_conf = tmp_path / "deceive.conf"
            deceive_conf.write_text("Enable  1\nIPv4Addr 10.10.10.10\n", encoding="utf-8")
            self._write_mock_tool(mock_bin, "ip", 'echo "default via 100.98.107.1 dev ppp0"')
            self._write_mock_tool(mock_bin, "ping", "exit 0")
            self._write_mock_tool(mock_bin, "iptables", 'echo "-P PREROUTING ACCEPT"')
            self._write_mock_tool(mock_bin, "killall", "exit 0")
            self._write_mock_tool(mock_bin, "nslookup", 'echo "connection refused"; exit 1')
            self._write_mock_tool(mock_bin, "reboot", f'echo "REBOOT" >> "{reboot_log}"\nexit 0')

            for _ in range(2):
                res = self._run_watchdog_probe(
                    tmp_path,
                    "run_auto_heal",
                    conf_text="AUTO_REBOOT=1\n",
                )
                self.assertEqual(res.returncode, 0, res.stderr)

            self.assertEqual(deceive_conf.read_text(encoding="utf-8").splitlines()[0], "Enable  0")
            self.assertFalse((tmp_path / "homeshield-heal-fail.count").exists())
            self.assertFalse((tmp_path / "homeshield.last_autoreboot").exists())
            self.assertFalse(reboot_log.exists())
            self.assertIn(
                "primary Deceive repair succeeded, not counted as a heal failure",
                (tmp_path / "homeshield-heal.log").read_text(encoding="utf-8"),
            )

    def test_watchdog_detects_icmp_drop_as_deceive_signal(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock_bin = tmp_path / "bin"
            mock_bin.mkdir()
            self._write_mock_tool(mock_bin, "ip", 'echo "default via 100.98.107.1 dev ppp0"')
            self._write_mock_tool(mock_bin, "ping", "exit 0")
            self._write_mock_tool(
                mock_bin,
                "iptables",
                '''
if [ "$1" = "-S" ] && [ "$2" = "INPUT" ]; then
    exit 1
elif [ "$1" = "-L" ] && [ "$2" = "INPUT" ]; then
    echo "Chain INPUT (policy ACCEPT)"
    echo "num   pkts bytes target prot opt in  out source      destination"
    echo "1     0    0     DROP   icmp --  br0 *   0.0.0.0/0   0.0.0.0/0 icmptype 8"
elif [ "$1" = "-t" ] && [ "$2" = "nat" ] && [ "$3" = "-S" ]; then
    echo "-P PREROUTING ACCEPT"
fi
exit 0
''',
            )

            res = self._run_watchdog_probe(tmp_path, "run_auto_heal")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(
                (tmp_path / "homeshield-deceive.count").read_text(encoding="utf-8").strip(),
                "1",
            )

    def test_watchdog_zte_f6107a_devwl_dnat_and_ip_forward_zero_incident_simulation(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock_bin = tmp_path / "bin"
            mock_bin.mkdir()

            deceive_conf = tmp_path / "deceive.conf"
            deceive_conf.write_text(
                "Enable  0\nIPv4Addr        10.10.10.10\nIPv6Addr        fe80::1\n",
                encoding="utf-8",
            )
            ip_forward_file = tmp_path / "ip_forward"
            ip_forward_file.write_text("0\n", encoding="utf-8")

            iptables_log = tmp_path / "iptables.log"
            killall_log = tmp_path / "killall.log"
            nat_state_file = tmp_path / "nat_state.txt"
            nat_state_file.write_text(
                "dnat_443|-A PREROUTING ! -d 192.168.1.1/32 -p tcp -m tcp --dport 443 -m devwl -j DNAT --to-destination 192.168.1.1|DNAT       tcp  --  0.0.0.0/0           !192.168.1.1          tcp dpt:443 DEVWL match:LANDEV\\n to:192.168.1.1\n"
                "dnat_80|-A PREROUTING ! -d 192.168.1.1/32 -p tcp -m tcp --dport 80 -m devwl -j DNAT --to-destination 192.168.1.1|DNAT       tcp  --  0.0.0.0/0           !192.168.1.1          tcp dpt:80 DEVWL match:LANDEV\\n to:192.168.1.1\n"
                "dnat_53|-A PREROUTING ! -d 192.168.1.1/32 -p udp -m udp --dport 53 -m devwl -j DNAT --to-destination 192.168.1.1|DNAT       udp  --  0.0.0.0/0           !192.168.1.1          udp dpt:53 DEVWL match:LANDEV\\n to:192.168.1.1\n"
                "redir_tcp53|-A PREROUTING -i br0 -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 53|REDIRECT   tcp  --  0.0.0.0/0            0.0.0.0/0            tcp dpt:53 redir ports 53\n"
                "redir_udp53|-A PREROUTING -i br0 -p udp -m udp --dport 53 -j REDIRECT --to-ports 53|REDIRECT   udp  --  0.0.0.0/0            0.0.0.0/0            udp dpt:53 redir ports 53\n",
                encoding="utf-8",
            )

            self._write_mock_tool(mock_bin, "ip", 'echo "default via 100.98.0.1 dev ppp0 src 100.98.119.195"')
            self._write_mock_tool(mock_bin, "ping", "exit 0")
            self._write_mock_tool(mock_bin, "nslookup", 'echo "Address 1: 142.250.204.238"\nexit 0')
            self._write_mock_tool(mock_bin, "killall", f'printf "%s\\n" "$*" >> "{killall_log}"\nexit 0')
            self._write_mock_tool(
                mock_bin,
                "iptables",
                f'''
printf "%s\\n" "$*" >> "{iptables_log}"
if [ "$1" = "-t" ] && [ "$2" = "nat" ] && [ "$3" = "-S" ]; then
    echo "-P PREROUTING ACCEPT"
    awk -F'|' '{{ print $2 }}' "{nat_state_file}"
    exit 0
fi
if [ "$1" = "-t" ] && [ "$2" = "nat" ] && [ "$3" = "-L" ]; then
    echo "Chain PREROUTING (policy ACCEPT)"
    echo "num  target     prot opt source               destination"
    awk -F'|' '{{ gsub(/\\\\n/, "\\n", $3); printf "%-4d %s\\n", NR, $3 }}' "{nat_state_file}"
    exit 0
fi
if [ "$1" = "-t" ] && [ "$2" = "nat" ] && [ "$3" = "-D" ] && [ "$4" = "PREROUTING" ]; then
    case "$5" in
        [0-9]*)
            awk -v n="$5" 'NR != n' "{nat_state_file}" > "{nat_state_file}.tmp" && mv "{nat_state_file}.tmp" "{nat_state_file}"
            exit 0
            ;;
        *)
            # Simulate ZTE iptables rejecting rule-spec deletion with -m devwl / ! -d
            exit 1
            ;;
    esac
fi
if [ "$1" = "-S" ] && [ "$2" = "INPUT" ]; then
    echo "-P INPUT ACCEPT"
    exit 0
fi
exit 1
''',
            )

            # Cycle 1: restores ip_forward immediately but waits to clean firewall rules
            res1 = self._run_watchdog_probe(tmp_path, "run_auto_heal")
            self.assertEqual(res1.returncode, 0, res1.stderr)
            self.assertEqual((tmp_path / "homeshield-deceive.count").read_text(encoding="utf-8").strip(), "1")
            self.assertEqual(ip_forward_file.read_text(encoding="utf-8").strip(), "1")
            self.assertFalse(killall_log.exists())

            # Cycle 2: -S spec deletion fails, falls back to descending --line-numbers (3, 2, 1), restores ip_forward=1
            res2 = self._run_watchdog_probe(tmp_path, "run_auto_heal")
            self.assertEqual(res2.returncode, 0, res2.stderr)

            ipt_lines = iptables_log.read_text(encoding="utf-8").splitlines()
            num_dels = [
                ln for ln in ipt_lines
                if ln.startswith("-t nat -D PREROUTING ") and ln.split()[-1].isdigit()
            ]
            self.assertEqual(
                num_dels,
                [
                    "-t nat -D PREROUTING 3",
                    "-t nat -D PREROUTING 2",
                    "-t nat -D PREROUTING 1",
                ],
            )
            remaining = nat_state_file.read_text(encoding="utf-8")
            self.assertNotIn("DNAT", remaining)
            self.assertIn("redir_tcp53", remaining)
            self.assertIn("redir_udp53", remaining)
            self.assertEqual(ip_forward_file.read_text(encoding="utf-8").strip(), "1")
            self.assertFalse((tmp_path / "homeshield-deceive.count").exists())
            self.assertFalse((tmp_path / "homeshield-heal-fail.count").exists())
            self.assertIn("Healed stuck Deceive Mode", (tmp_path / "homeshield-heal.log").read_text(encoding="utf-8"))
            snap1 = (tmp_path / "hs-forensics" / "snap-1").read_text(encoding="utf-8")
            self.assertIn("=== ip_forward", snap1)
            self.assertIn("=== ip route ===", snap1)
            self.assertIn("=== iptables -L FORWARD -n -v ===", snap1)
            self.assertIn("=== iptables -t nat -L nat_for_if -n -v ===", snap1)

    def test_watchdog_ip_forward_zero_alone_heals_and_respects_dry_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock_bin = tmp_path / "bin"
            mock_bin.mkdir()

            deceive_conf = tmp_path / "deceive.conf"
            deceive_conf.write_text("Enable  0\n", encoding="utf-8")
            ip_forward_file = tmp_path / "ip_forward"
            ip_forward_file.write_text("0\n", encoding="utf-8")

            self._write_mock_tool(mock_bin, "ip", 'echo "default via 100.98.0.1 dev ppp0"')
            self._write_mock_tool(mock_bin, "ping", "exit 0")
            self._write_mock_tool(mock_bin, "nslookup", 'echo "Address 1: 142.250.204.238"\nexit 0')
            self._write_mock_tool(mock_bin, "killall", "exit 0")
            self._write_mock_tool(mock_bin, "iptables", 'echo "-P PREROUTING ACCEPT"\nexit 0')

            # DRY_RUN=1: 2 cycles must NOT mutate ip_forward
            for _ in range(2):
                res = self._run_watchdog_probe(tmp_path, "run_auto_heal", conf_text="DRY_RUN=1\n")
                self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(ip_forward_file.read_text(encoding="utf-8").strip(), "0")
            self.assertIn("[DRY_RUN] Would heal stuck Deceive Mode", (tmp_path / "homeshield-heal.log").read_text(encoding="utf-8"))

            # Reset counter from DRY_RUN and verify normal mode restores ip_forward=1 immediately
            (tmp_path / "homeshield-deceive.count").unlink(missing_ok=True)
            res1 = self._run_watchdog_probe(tmp_path, "run_auto_heal", conf_text="DRY_RUN=0\n")
            self.assertEqual(res1.returncode, 0, res1.stderr)
            self.assertEqual(ip_forward_file.read_text(encoding="utf-8").strip(), "1")

            res2 = self._run_watchdog_probe(tmp_path, "run_auto_heal", conf_text="DRY_RUN=0\n")
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertEqual(ip_forward_file.read_text(encoding="utf-8").strip(), "1")
            self.assertFalse((tmp_path / "homeshield-deceive.count").exists())
            self.assertFalse((tmp_path / "homeshield-heal-fail.count").exists())

    def test_watchdog_ip_forward_repair_is_independent_of_wan(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock_bin = tmp_path / "bin"
            mock_bin.mkdir()

            ip_forward_file = tmp_path / "ip_forward"
            ip_forward_file.write_text("0\n", encoding="utf-8")
            self._write_mock_tool(mock_bin, "ip", "exit 1")
            self._write_mock_tool(mock_bin, "ping", "exit 1")

            res = self._run_watchdog_probe(
                tmp_path,
                "run_auto_heal",
                conf_text="DRY_RUN=0\n",
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(ip_forward_file.read_text(encoding="utf-8").strip(), "1")
            self.assertIn(
                "ip_forward self-heal verified: 0 -> 1",
                (tmp_path / "homeshield-heal.log").read_text(encoding="utf-8"),
            )

            ip_forward_file.write_text("0\n", encoding="utf-8")
            res = self._run_watchdog_probe(
                tmp_path,
                "run_auto_heal",
                conf_text="DRY_RUN=1\n",
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(ip_forward_file.read_text(encoding="utf-8").strip(), "0")

    def test_watchdog_mem_guard_conf_loading(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cases = (
                ("", "20000|30000"),
                ("MEM_GUARD_LOW_KB=8000 # low\nMEM_GUARD_RECOVER_KB=16000 # recover\n", "8000|16000"),
                ('MEM_GUARD_LOW_KB="10000"\nMEM_GUARD_RECOVER_KB=\'18000\'\n', "10000|18000"),
                ("MEM_GUARD_LOW_KB=bad\nMEM_GUARD_RECOVER_KB=also_bad\n", "20000|30000"),
                ("MEM_GUARD_LOW_KB=15000\nMEM_GUARD_RECOVER_KB=10000\n", "15000|15000"),
            )
            for conf_text, expected in cases:
                res = self._run_watchdog_probe(
                    tmp_path,
                    'printf "%s|%s\\n" "$MEM_GUARD_LOW_KB" "$MEM_GUARD_RECOVER_KB"',
                    conf_text=conf_text,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(res.stdout.strip(), expected, f"Failed for config: {conf_text!r}")

    def test_watchdog_mem_telemetry_format_fallback_and_288_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock_bin = tmp_path / "bin"
            mock_bin.mkdir()

            meminfo_file = tmp_path / "meminfo"
            mem_log_file = tmp_path / "hs-mem.log"

            self._write_mock_tool(
                mock_bin,
                "date",
                'echo "2026-12-04 02:30:00"',
            )
            self._write_mock_tool(
                mock_bin,
                "ps",
                'printf "  PID USER       VSZ STAT COMMAND\\n 4321 nobody    3456 S    /usr/sbin/dnsmasq -C /var/tmp/dnsmasq.conf\\n"',
            )
            self._write_mock_tool(
                mock_bin,
                "df",
                'printf "Filesystem           1K-blocks      Used Available Use%% Mounted on\\ntmpfs                    65536      2048     63488   3%% /var/tmp\\n"',
            )

            # 1. With MemAvailable present + pre-seeded 295 lines -> caps at 288 and formats line accurately
            meminfo_file.write_text(
                "MemTotal:         128000 kB\nMemFree:           14000 kB\nMemAvailable:      24500 kB\n",
                encoding="utf-8",
            )
            mem_log_file.write_text(
                "".join(f"2026-12-04 00:00:{i:02d} MemFree=1000 MemAvailable=2000 dnsmasq_rss=100 tmpfs_used=50\n" for i in range(295)),
                encoding="utf-8",
            )
            res = self._run_watchdog_probe(tmp_path, "get_available_mem_kb\nlog_mem_telemetry")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(res.stdout.strip(), "24500")

            lines = mem_log_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 288)
            self.assertEqual(
                lines[-1],
                "2026-12-04 02:30:00 MemFree=14000 MemAvailable=24500 dnsmasq_rss=3456 tmpfs_used=2048",
            )
            self.assertIn("00:00:08", lines[0])

            # 2. Fallback to MemFree when MemAvailable is absent, and resilient to missing ps/df/meminfo
            meminfo_file.write_text("MemTotal:         128000 kB\nMemFree:           11200 kB\n", encoding="utf-8")
            res_fb = self._run_watchdog_probe(tmp_path, "get_available_mem_kb\nlog_mem_telemetry")
            self.assertEqual(res_fb.returncode, 0, res_fb.stderr)
            self.assertEqual(res_fb.stdout.strip(), "11200")
            self.assertEqual(
                mem_log_file.read_text(encoding="utf-8").splitlines()[-1],
                "2026-12-04 02:30:00 MemFree=11200 MemAvailable=na dnsmasq_rss=3456 tmpfs_used=2048",
            )

            # 3. Missing meminfo / empty ps / failing df -> logs na without crashing
            meminfo_file.unlink()
            self._write_mock_tool(mock_bin, "ps", "exit 1")
            self._write_mock_tool(mock_bin, "df", "exit 1")
            res_na = self._run_watchdog_probe(tmp_path, "log_mem_telemetry")
            self.assertEqual(res_na.returncode, 0, res_na.stderr)
            self.assertEqual(
                mem_log_file.read_text(encoding="utf-8").splitlines()[-1],
                "2026-12-04 02:30:00 MemFree=na MemAvailable=na dnsmasq_rss=na tmpfs_used=na",
            )

    def test_watchdog_mem_guard_hysteresis_dry_run_kill_switch_and_loop(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock_bin = tmp_path / "bin"
            mock_bin.mkdir()

            meminfo_file = tmp_path / "meminfo"
            guard_flag = tmp_path / "hs-mem-guard.active"
            heal_log_file = tmp_path / "homeshield-heal.log"
            killall_log = tmp_path / "killall.log"
            adblock_calls = tmp_path / "adblock_calls.log"
            system_hosts = tmp_path / "hosts"
            base_hosts = tmp_path / "hosts.base"
            base_hosts.write_text("127.0.0.1 localhost\n", encoding="utf-8")
            system_hosts.write_text("127.0.0.1 localhost\n0.0.0.0 ad.example.com\n", encoding="utf-8")

            adblock_sh = tmp_path / "adblock.sh"
            adblock_sh.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{adblock_calls}"\n'
                f'if [ "$1" = "stop" ]; then cp "{base_hosts}" "{system_hosts}"; fi\n'
                f'if [ "$1" = "start" ]; then printf "127.0.0.1 localhost\\n0.0.0.0 ad.example.com\\n" > "{system_hosts}"; fi\n'
                f'exit 0\n',
                encoding="utf-8",
            )
            adblock_sh.chmod(adblock_sh.stat().st_mode | stat.S_IXUSR)

            self._write_mock_tool(mock_bin, "killall", f'printf "%s\\n" "$*" >> "{killall_log}"\nexit 0')
            self._write_mock_tool(mock_bin, "ps", "exit 0")

            # 1. KILL_SWITCH_FILE prevents check_mem_guard from triggering
            kill_switch = tmp_path / "homeshield.disable"
            kill_switch.write_text("1\n", encoding="utf-8")
            meminfo_file.write_text("MemAvailable: 5000 kB\n", encoding="utf-8")
            res_ks = self._run_watchdog_probe(tmp_path, "check_mem_guard")
            self.assertEqual(res_ks.returncode, 0, res_ks.stderr)
            self.assertFalse(guard_flag.exists())
            self.assertFalse(adblock_calls.exists())
            self.assertFalse(killall_log.exists())
            kill_switch.unlink()

            # 2. DRY_RUN=1 logs [DRY_RUN] on trigger without mutating state
            res_dry_trig = self._run_watchdog_probe(tmp_path, "check_mem_guard", conf_text="DRY_RUN=1\n")
            self.assertEqual(res_dry_trig.returncode, 0, res_dry_trig.stderr)
            self.assertFalse(guard_flag.exists())
            self.assertFalse(adblock_calls.exists())
            self.assertFalse(killall_log.exists())
            self.assertIn("[DRY_RUN] Memory Guard triggered", heal_log_file.read_text(encoding="utf-8"))

            # 3. At exactly MEM_GUARD_LOW_KB (20000), does NOT trigger
            meminfo_file.write_text("MemAvailable: 20000 kB\n", encoding="utf-8")
            res_edge = self._run_watchdog_probe(tmp_path, "check_mem_guard")
            self.assertEqual(res_edge.returncode, 0, res_edge.stderr)
            self.assertFalse(guard_flag.exists())

            # 4. Below 20000 (19999) -> triggers guard, stops sinkhole, HUPs dnsmasq
            meminfo_file.write_text("MemAvailable: 19999 kB\n", encoding="utf-8")
            res_trig = self._run_watchdog_probe(tmp_path, "check_mem_guard")
            self.assertEqual(res_trig.returncode, 0, res_trig.stderr)
            self.assertTrue(guard_flag.exists())
            self.assertEqual(adblock_calls.read_text(encoding="utf-8").splitlines(), ["stop"])
            self.assertEqual(killall_log.read_text(encoding="utf-8").splitlines(), ["-HUP dnsmasq"])
            self.assertNotIn("0.0.0.0", system_hosts.read_text(encoding="utf-8"))
            self.assertIn("Memory Guard triggered", heal_log_file.read_text(encoding="utf-8"))

            # 5. Hysteresis band (20000 and 29999) -> stays guarded (no start/stop calls)
            for avail in (20000, 25000, 29999):
                meminfo_file.write_text(f"MemAvailable: {avail} kB\n", encoding="utf-8")
                res_band = self._run_watchdog_probe(tmp_path, "check_mem_guard")
                self.assertEqual(res_band.returncode, 0, res_band.stderr)
                self.assertTrue(guard_flag.exists())
            self.assertEqual(adblock_calls.read_text(encoding="utf-8").splitlines(), ["stop"])

            # 6. Main watchdog loop MUST NOT fight MEM_GUARD_FLAG by re-starting adblock
            (tmp_path / "flash_adblock.hosts").write_text("0.0.0.0 ad.example.com\n", encoding="utf-8")
            (tmp_path / "adblock.hosts").write_text("0.0.0.0 ad.example.com\n", encoding="utf-8")
            watchdog_text = (SCRIPTS_DIR / "watchdog.sh").read_text(encoding="utf-8")
            watchdog_head, watchdog_tail = watchdog_text.split("while true; do", 1)
            loop_body = watchdog_tail.rsplit("done", 1)[0].replace("sleep 5", "sleep 0")
            probe_loop = tmp_path / "probe_mem_loop.sh"
            probe_loop.write_text(
                watchdog_head + "\nfor _iter in 1; do\n" + loop_body + "\ndone\n",
                encoding="utf-8",
            )
            loop_env = os.environ.copy()
            loop_env.update({
                "CONF": str(tmp_path / "adblock.conf"),
                "HS_FORCE_SHELL": "1",
                "KILL_SWITCH_FILE": str(kill_switch),
                "DECEIVE_CONF": str(tmp_path / "deceive.conf"),
                "HEAL_LOG_FILE": str(heal_log_file),
                "HEAL_DETECT_COUNT_FILE": str(tmp_path / "homeshield-deceive.count"),
                "HEAL_FAIL_COUNT_FILE": str(tmp_path / "homeshield-heal-fail.count"),
                "LAST_AUTOREBOOT_FILE": str(tmp_path / "homeshield.last_autoreboot"),
                "FORENSICS_DIR": str(tmp_path / "hs-forensics"),
                "SYSTEM_HOSTS_FILE": str(system_hosts),
                "BASE_HOSTS_FILE": str(base_hosts),
                "RAM_HOSTS_FILE": str(tmp_path / "adblock.hosts"),
                "PAUSED_FILE": str(tmp_path / "adblock.paused"),
                "BACKUP_FILE": str(tmp_path / "flash_adblock.hosts"),
                "ADBLOCK_SH": str(adblock_sh),
                "MEM_LOG_FILE": str(tmp_path / "hs-mem.log"),
                "MEM_GUARD_FLAG": str(guard_flag),
                "PROC_MEMINFO_FILE": str(meminfo_file),
                "MEM_TICK": "59",
                "HEAL_TICK": "0",
                "PATH": f"{mock_bin}:{loop_env.get('PATH', '')}",
            })
            (tmp_path / "adblock.conf").write_text("", encoding="utf-8")
            self._write_mock_tool(mock_bin, "iptables", 'if [ "$1" = "-C" ] || [ "$3" = "-C" ]; then exit 0; fi\nexit 1')
            self._write_mock_tool(mock_bin, "ip6tables", 'if [ "$1" = "-C" ]; then exit 0; fi\nexit 1')
            self._write_mock_tool(mock_bin, "date", 'echo "2026-12-04 02:30:00"')
            self._write_mock_tool(mock_bin, "df", 'printf "Filesystem 1K-blocks Used Available Use%% Mounted on\\ntmpfs 65536 2048 63488 3%% /var/tmp\\n"')
            res_loop = subprocess.run(["sh", str(probe_loop)], env=loop_env, capture_output=True, text=True)
            self.assertEqual(res_loop.returncode, 0, res_loop.stderr)
            # Loop stayed guarded (did NOT call start) and 60th MEM_TICK ran log_mem_telemetry
            self.assertTrue(guard_flag.exists())
            self.assertEqual(adblock_calls.read_text(encoding="utf-8").splitlines(), ["stop"])
            self.assertTrue((tmp_path / "hs-mem.log").exists())

            # 7. DRY_RUN=1 recovery at >= 30000 logs [DRY_RUN] without removing flag or calling start
            meminfo_file.write_text("MemAvailable: 30000 kB\n", encoding="utf-8")
            res_dry_rec = self._run_watchdog_probe(tmp_path, "check_mem_guard", conf_text="DRY_RUN=1\n")
            self.assertEqual(res_dry_rec.returncode, 0, res_dry_rec.stderr)
            self.assertTrue(guard_flag.exists())
            self.assertEqual(adblock_calls.read_text(encoding="utf-8").splitlines(), ["stop"])
            self.assertIn("[DRY_RUN] Memory Guard recovered", heal_log_file.read_text(encoding="utf-8"))

            # 8. Live recovery at >= 30000 removes flag, calls adblock.sh start, HUPs dnsmasq
            res_rec = self._run_watchdog_probe(tmp_path, "check_mem_guard")
            self.assertEqual(res_rec.returncode, 0, res_rec.stderr)
            self.assertFalse(guard_flag.exists())
            self.assertEqual(adblock_calls.read_text(encoding="utf-8").splitlines(), ["stop", "start"])
            self.assertEqual(killall_log.read_text(encoding="utf-8").splitlines(), ["-HUP dnsmasq", "-HUP dnsmasq"])
            self.assertIn("0.0.0.0 ad.example.com", system_hosts.read_text(encoding="utf-8"))
            self.assertIn("Memory Guard recovered", heal_log_file.read_text(encoding="utf-8"))

    def test_watchdog_tmpfs_capacity_guard_85_and_95_thresholds(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock_bin = tmp_path / "bin"
            mock_bin.mkdir()

            df_pct_file = tmp_path / "df_pct"
            forensics_dir = tmp_path / "hs-forensics"
            forensics_dir.mkdir()
            (forensics_dir / "snap-1").write_text("old snap 1", encoding="utf-8")
            (forensics_dir / "snap-2").write_text("old snap 2", encoding="utf-8")
            heal_log_file = tmp_path / "homeshield-heal.log"
            mem_log_file = tmp_path / "hs-mem.log"

            self._write_mock_tool(mock_bin, "date", 'echo "2026-12-04 03:20:00"')
            self._write_mock_tool(
                mock_bin,
                "df",
                f'pct=$(cat "{df_pct_file}")\nprintf "Filesystem 1024-blocks Used Available Use%% Mounted on\\ntmpfs 51200 45416 5784 ${{pct}}%% /var\\n"',
            )

            # 1. 80%: normal, retains snap-1/snap-2 and returns 0
            df_pct_file.write_text("80", encoding="utf-8")
            res80 = self._run_watchdog_probe(
                tmp_path,
                "check_tmpfs_guard",
                extra_env={"FORENSICS_DIR": str(forensics_dir), "MEM_LOG_FILE": str(mem_log_file)},
            )
            self.assertEqual(res80.returncode, 0, res80.stderr)
            self.assertTrue((forensics_dir / "snap-1").exists())
            self.assertFalse(heal_log_file.exists())

            # 2. 89% (>85%): prunes snap-*, logs warning, returns 0 (telemetry still allowed)
            df_pct_file.write_text("89", encoding="utf-8")
            res89 = self._run_watchdog_probe(
                tmp_path,
                "check_tmpfs_guard",
                extra_env={"FORENSICS_DIR": str(forensics_dir), "MEM_LOG_FILE": str(mem_log_file)},
            )
            self.assertEqual(res89.returncode, 0, res89.stderr)
            self.assertFalse((forensics_dir / "snap-1").exists())
            self.assertFalse((forensics_dir / "snap-2").exists())
            self.assertIn("tmpfs usage at 89% (>85%)", heal_log_file.read_text(encoding="utf-8"))

            # 3. 96% (>95%): keeps RAM_HOSTS_FILE while homeshield.lock exists; deletes when lock is absent; NEVER touches SYSTEM_HOSTS_FILE
            (forensics_dir / "snap-1").write_text("snap again", encoding="utf-8")
            ram_hosts = tmp_path / "adblock.hosts"
            ram_hosts.write_text("0.0.0.0 cached.example.com\n", encoding="utf-8")
            backup_file = tmp_path / "flash_adblock.hosts"
            backup_file.write_text("0.0.0.0 cached.example.com\n", encoding="utf-8")
            system_hosts = tmp_path / "hosts"
            system_hosts.write_text("127.0.0.1 localhost\n0.0.0.0 cached.example.com\n", encoding="utf-8")
            lock_dir = tmp_path / "homeshield.lock"
            lock_dir.mkdir()
            df_pct_file.write_text("96", encoding="utf-8")
            res96_locked = self._run_watchdog_probe(
                tmp_path,
                "check_tmpfs_guard",
                extra_env={
                    "FORENSICS_DIR": str(forensics_dir),
                    "MEM_LOG_FILE": str(mem_log_file),
                    "RAM_HOSTS_FILE": str(ram_hosts),
                    "BACKUP_FILE": str(backup_file),
                    "SYSTEM_HOSTS_FILE": str(system_hosts),
                },
            )
            self.assertEqual(res96_locked.returncode, 1, res96_locked.stderr)
            self.assertFalse((forensics_dir / "snap-1").exists())
            self.assertTrue(ram_hosts.exists(), "RAM_HOSTS_FILE must NOT be deleted while homeshield.lock is held")
            self.assertTrue(system_hosts.exists())

            lock_dir.rmdir()
            res96 = self._run_watchdog_probe(
                tmp_path,
                "check_tmpfs_guard",
                extra_env={
                    "FORENSICS_DIR": str(forensics_dir),
                    "MEM_LOG_FILE": str(mem_log_file),
                    "RAM_HOSTS_FILE": str(ram_hosts),
                    "BACKUP_FILE": str(backup_file),
                    "SYSTEM_HOSTS_FILE": str(system_hosts),
                },
            )
            self.assertEqual(res96.returncode, 1, res96.stderr)
            self.assertFalse(ram_hosts.exists())
            self.assertTrue(system_hosts.exists())
            self.assertIn("0.0.0.0 cached.example.com", system_hosts.read_text(encoding="utf-8"))
            self.assertIn("tmpfs usage critical (96% >95%)", heal_log_file.read_text(encoding="utf-8"))

    def test_adblock_stream_from_flash_and_prewrite_space_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock_bin = tmp_path / "bin"
            mock_bin.mkdir()
            adblock_sh = SCRIPTS_DIR / "adblock.sh"

            backup_file = tmp_path / "flash_adblock.hosts"
            backup_file.write_text("0.0.0.0 ad1.example.com\n0.0.0.0 ad2.example.com\n", encoding="utf-8")
            ram_hosts = tmp_path / "adblock.hosts"
            system_hosts = tmp_path / "hosts"
            system_hosts.write_text("127.0.0.1 localhost\n0.0.0.0 existing.example.com\n", encoding="utf-8")
            base_hosts = tmp_path / "hosts.base"
            base_hosts.write_text("127.0.0.1 localhost\n", encoding="utf-8")
            df_avail_file = tmp_path / "df_avail"
            df_avail_file.write_text("60000", encoding="utf-8")

            self._write_mock_tool(mock_bin, "killall", "exit 0")
            self._write_mock_tool(
                mock_bin,
                "df",
                f'avail=$(cat "{df_avail_file}")\nprintf "Filesystem 1024-blocks Used Available Use%% Mounted on\\ntmpfs 65536 5536 ${{avail}} 10%% /var/tmp\\n"',
            )

            env = os.environ.copy()
            env.update({
                "CONF": str(tmp_path / "nonexistent.conf"),
                "BACKUP_FILE": str(backup_file),
                "RAM_HOSTS_FILE": str(ram_hosts),
                "SYSTEM_HOSTS_FILE": str(system_hosts),
                "BASE_HOSTS_FILE": str(base_hosts),
                "PAUSED_FILE": str(tmp_path / "adblock.paused"),
                "LAST_UPDATE_FILE": str(tmp_path / "last_update"),
                "LAST_EPOCH_FILE": str(tmp_path / "last_epoch"),
                "PATH": f"{mock_bin}:{env.get('PATH', '')}",
            })

            # C1: apply_hosts / start streams directly from BACKUP_FILE without creating RAM_HOSTS_FILE
            res_ok = subprocess.run(["sh", str(adblock_sh), "start"], env=env, capture_output=True, text=True)
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            self.assertFalse(ram_hosts.exists())
            sys_text = system_hosts.read_text(encoding="utf-8")
            self.assertIn("0.0.0.0 ad1.example.com", sys_text)
            self.assertIn(":: ad1.example.com", sys_text)

            # C3: insufficient space aborts cleanly and preserves existing SYSTEM_HOSTS_FILE
            df_avail_file.write_text("100", encoding="utf-8")
            backup_file.write_text("0.0.0.0 newer.example.com\n", encoding="utf-8")
            res_low = subprocess.run(["sh", str(adblock_sh), "start"], env=env, capture_output=True, text=True)
            self.assertNotEqual(res_low.returncode, 0)
            self.assertIn("Insufficient space", res_low.stderr)
            self.assertIn("0.0.0.0 ad1.example.com", system_hosts.read_text(encoding="utf-8"))
            self.assertNotIn("0.0.0.0 newer.example.com", system_hosts.read_text(encoding="utf-8"))

    def test_watchdog_loop_skips_regen_when_backup_exists_and_ram_cache_absent(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock_bin = tmp_path / "bin"
            mock_bin.mkdir()

            watchdog_text = (SCRIPTS_DIR / "watchdog.sh").read_text(encoding="utf-8")
            head, loop_body = watchdog_text.split("while true; do", 1)
            loop_once = loop_body.rsplit("sleep 5", 1)[0]
            probe_loop = tmp_path / "probe_loop_c2.sh"
            probe_loop.write_text(head + "\nwhile true; do\n" + loop_once + "\nbreak\ndone\n", encoding="utf-8")

            adblock_calls = tmp_path / "adblock_calls.log"
            adblock_sh = tmp_path / "mock_adblock.sh"
            adblock_sh.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{adblock_calls}"\nexit 0\n',
                encoding="utf-8",
            )
            adblock_sh.chmod(adblock_sh.stat().st_mode | stat.S_IXUSR)

            backup_file = tmp_path / "flash_adblock.hosts"
            backup_file.write_text("0.0.0.0 ad.example.com\n", encoding="utf-8")
            system_hosts = tmp_path / "hosts"
            system_hosts.write_text("127.0.0.1 localhost\n0.0.0.0 ad.example.com\n", encoding="utf-8")
            (tmp_path / "adblock.conf").write_text("", encoding="utf-8")

            self._write_mock_tool(mock_bin, "iptables", 'if [ "$1" = "-C" ] || [ "$3" = "-C" ]; then exit 0; fi\nexit 1')
            self._write_mock_tool(mock_bin, "ip6tables", 'if [ "$1" = "-C" ]; then exit 0; fi\nexit 1')
            self._write_mock_tool(mock_bin, "ps", 'echo "100 root 0 S dnsmasq"\necho "101 root 0 S adblock.sh loop"')

            env = os.environ.copy()
            env.update({
                "CONF": str(tmp_path / "adblock.conf"),
                "HS_FORCE_SHELL": "1",
                "KILL_SWITCH_FILE": str(tmp_path / "homeshield.disable"),
                "SYSTEM_HOSTS_FILE": str(system_hosts),
                "BASE_HOSTS_FILE": str(tmp_path / "hosts.base"),
                "RAM_HOSTS_FILE": str(tmp_path / "adblock.hosts"),
                "PAUSED_FILE": str(tmp_path / "adblock.paused"),
                "BACKUP_FILE": str(backup_file),
                "ADBLOCK_SH": str(adblock_sh),
                "MEM_GUARD_FLAG": str(tmp_path / "hs-mem-guard.active"),
                "HEAL_TICK": "0",
                "MEM_TICK": "0",
                "PATH": f"{mock_bin}:{env.get('PATH', '')}",
            })
            res = subprocess.run(["sh", str(probe_loop)], env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(adblock_calls.exists())

    def test_adblock_r_new4_no_inplace_overwrite_when_avail_below_expected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock_bin = tmp_path / "bin"
            mock_bin.mkdir()
            adblock_sh = SCRIPTS_DIR / "adblock.sh"

            backup_file = tmp_path / "flash_adblock.hosts"
            backup_file.write_text("0.0.0.0 newer.example.com\n", encoding="utf-8")
            ram_hosts = tmp_path / "adblock.hosts"
            base_hosts = tmp_path / "hosts.base"
            base_hosts.write_text("127.0.0.1 localhost\n", encoding="utf-8")

            # Make SYSTEM_HOSTS_FILE ~250 KiB so avail_kb (5000) < expected_kb (5122),
            # while avail_kb + cur_kb (>= 5250) >= expected_kb (5122).
            padding = "# padding line for cur_kb size test\n" * 6800
            initial_hosts = "127.0.0.1 localhost\n0.0.0.0 existing.example.com\n" + padding
            system_hosts = tmp_path / "hosts"
            system_hosts.write_text(initial_hosts, encoding="utf-8")

            self._write_mock_tool(mock_bin, "killall", "exit 0")
            self._write_mock_tool(
                mock_bin,
                "df",
                'printf "Filesystem 1024-blocks Used Available Use%% Mounted on\\ntmpfs 65536 60536 5000 92%% /var/tmp\\n"',
            )

            env = os.environ.copy()
            env.update({
                "CONF": str(tmp_path / "nonexistent.conf"),
                "BACKUP_FILE": str(backup_file),
                "RAM_HOSTS_FILE": str(ram_hosts),
                "SYSTEM_HOSTS_FILE": str(system_hosts),
                "BASE_HOSTS_FILE": str(base_hosts),
                "PAUSED_FILE": str(tmp_path / "adblock.paused"),
                "LAST_UPDATE_FILE": str(tmp_path / "last_update"),
                "LAST_EPOCH_FILE": str(tmp_path / "last_epoch"),
                "PATH": f"{mock_bin}:{env.get('PATH', '')}",
            })

            res = subprocess.run(["sh", str(adblock_sh), "start"], env=env, capture_output=True, text=True)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Insufficient space", res.stderr)
            self.assertEqual(system_hosts.read_text(encoding="utf-8"), initial_hosts)

    def test_adblock_r_new7_ram_reclaim_threshold_1mib(self):
        adblock_path = SCRIPTS_DIR / "adblock.sh"
        adblock_text = adblock_path.read_text(encoding="utf-8")
        self.assertIn("1048576", adblock_text)
        self.assertNotIn("10485760", adblock_text)

        # >= 1,048,576 bytes in RAM_HOSTS_FILE is reclaimed after update when BACKUP_FILE exists
        feed_lines = [f"||ad{i:05d}.example.test^" for i in range(40000)]
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env, _, _, _ = self._create_isolated_adblock_env(tmp_path, feed_lines)
            res = subprocess.run(["sh", str(adblock_path), "update"], cwd=tmp, env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            backup_file = tmp_path / "flash_adblock.hosts"
            ram_hosts = tmp_path / "adblock.hosts"
            system_hosts = tmp_path / "hosts"
            self.assertTrue(backup_file.exists())
            self.assertGreaterEqual(backup_file.stat().st_size, 1048576)
            self.assertFalse(ram_hosts.exists(), "RAM_HOSTS_FILE >= 1 MiB should be reclaimed after update")
            self.assertTrue(system_hosts.exists())
            self.assertIn("0.0.0.0 ad00000.example.test", system_hosts.read_text(encoding="utf-8"))

    def test_watchdog_r_new5_stale_blocklist_warning_and_rate_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock_bin = tmp_path / "bin"
            mock_bin.mkdir()

            now_file = tmp_path / "now_epoch"
            last_epoch_file = tmp_path / "adblock.last_update_epoch"
            warn_epoch_file = tmp_path / "hs-stale-warn.epoch"
            heal_log_file = tmp_path / "homeshield-heal.log"

            self._write_mock_tool(
                mock_bin,
                "date",
                f'if [ "$1" = "+%s" ]; then cat "{now_file}"; else echo "2026-12-04 03:45:00"; fi',
            )

            base_epoch = 1700050000
            last_epoch_file.write_text(f"{base_epoch}\n", encoding="utf-8")

            # 1. Pre-NTP (now < 1700000000) -> skips cleanly
            now_file.write_text("1000", encoding="utf-8")
            res_pre = self._run_watchdog_probe(tmp_path, "check_stale_blocklist")
            self.assertEqual(res_pre.returncode, 0, res_pre.stderr)
            self.assertFalse(heal_log_file.exists())
            self.assertFalse(warn_epoch_file.exists())

            # 2. Invalid/pre-NTP last_epoch -> skips cleanly
            now_file.write_text(str(base_epoch + 200000), encoding="utf-8")
            last_epoch_file.write_text("1000\n", encoding="utf-8")
            res_bad_last = self._run_watchdog_probe(tmp_path, "check_stale_blocklist")
            self.assertEqual(res_bad_last.returncode, 0, res_bad_last.stderr)
            self.assertFalse(heal_log_file.exists())

            # 3. Exactly 172800s (48h) -> not stale, no warning
            last_epoch_file.write_text(f"{base_epoch}\n", encoding="utf-8")
            now_file.write_text(str(base_epoch + 172800), encoding="utf-8")
            res_edge = self._run_watchdog_probe(tmp_path, "check_stale_blocklist")
            self.assertEqual(res_edge.returncode, 0, res_edge.stderr)
            self.assertFalse(heal_log_file.exists())

            # 4. > 172800s (172801s) -> warns once and records warn epoch
            t1 = base_epoch + 172801
            now_file.write_text(str(t1), encoding="utf-8")
            res_stale = self._run_watchdog_probe(tmp_path, "check_stale_blocklist")
            self.assertEqual(res_stale.returncode, 0, res_stale.stderr)
            log_lines = heal_log_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(log_lines), 1)
            self.assertIn(
                f"[warn] Stale blocklist detected: last_epoch={base_epoch} age=172801s (> 172800s)",
                log_lines[0],
            )
            self.assertEqual(warn_epoch_file.read_text(encoding="utf-8").strip(), str(t1))

            # 5. Within 3600s (3599s later) -> rate-limited, no second warning
            now_file.write_text(str(t1 + 3599), encoding="utf-8")
            res_rl = self._run_watchdog_probe(tmp_path, "check_stale_blocklist")
            self.assertEqual(res_rl.returncode, 0, res_rl.stderr)
            self.assertEqual(len(heal_log_file.read_text(encoding="utf-8").splitlines()), 1)
            self.assertEqual(warn_epoch_file.read_text(encoding="utf-8").strip(), str(t1))

            # 6. At >= 3600s (3600s later) -> logs second warning and updates warn epoch
            t2 = t1 + 3600
            now_file.write_text(str(t2), encoding="utf-8")
            res_warn2 = self._run_watchdog_probe(tmp_path, "check_stale_blocklist")
            self.assertEqual(res_warn2.returncode, 0, res_warn2.stderr)
            log_lines2 = heal_log_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(log_lines2), 2)
            self.assertIn("age=176401s (> 172800s)", log_lines2[1])
            self.assertEqual(warn_epoch_file.read_text(encoding="utf-8").strip(), str(t2))

            # 7. Main loop invokes check_stale_blocklist at MEM_TICK >= 60 and skips under KILL_SWITCH_FILE
            watchdog_text = (SCRIPTS_DIR / "watchdog.sh").read_text(encoding="utf-8")
            head, loop_body = watchdog_text.split("while true; do", 1)
            loop_once = loop_body.rsplit("sleep 5", 1)[0]
            probe_loop = tmp_path / "probe_stale_loop.sh"
            probe_loop.write_text(head + "\nfor _iter in 1; do\n" + loop_once + "\ndone\n", encoding="utf-8")

            self._write_mock_tool(mock_bin, "iptables", 'if [ "$1" = "-C" ] || [ "$3" = "-C" ]; then exit 0; fi\nexit 1')
            self._write_mock_tool(mock_bin, "ip6tables", 'if [ "$1" = "-C" ]; then exit 0; fi\nexit 1')
            self._write_mock_tool(mock_bin, "ps", 'echo "100 root 0 S dnsmasq"\necho "101 root 0 S adblock.sh loop"')
            self._write_mock_tool(mock_bin, "df", 'printf "Filesystem 1K-blocks Used Available Use%% Mounted on\\ntmpfs 65536 2048 63488 3%% /var/tmp\\n"')
            (tmp_path / "meminfo").write_text("MemAvailable: 30000 kB\n", encoding="utf-8")
            (tmp_path / "flash_adblock.hosts").write_text("0.0.0.0 ad.example.com\n", encoding="utf-8")
            (tmp_path / "hosts").write_text("127.0.0.1 localhost\n0.0.0.0 ad.example.com\n", encoding="utf-8")
            (tmp_path / "adblock.conf").write_text("", encoding="utf-8")

            t3 = t2 + 3600
            now_file.write_text(str(t3), encoding="utf-8")
            loop_env = os.environ.copy()
            loop_env.update({
                "CONF": str(tmp_path / "adblock.conf"),
                "HS_FORCE_SHELL": "1",
                "KILL_SWITCH_FILE": str(tmp_path / "homeshield.disable"),
                "HEAL_LOG_FILE": str(heal_log_file),
                "SYSTEM_HOSTS_FILE": str(tmp_path / "hosts"),
                "BASE_HOSTS_FILE": str(tmp_path / "hosts.base"),
                "RAM_HOSTS_FILE": str(tmp_path / "adblock.hosts"),
                "PAUSED_FILE": str(tmp_path / "adblock.paused"),
                "BACKUP_FILE": str(tmp_path / "flash_adblock.hosts"),
                "ADBLOCK_SH": str(tmp_path / "adblock.sh"),
                "MEM_LOG_FILE": str(tmp_path / "hs-mem.log"),
                "MEM_GUARD_FLAG": str(tmp_path / "hs-mem-guard.active"),
                "PROC_MEMINFO_FILE": str(tmp_path / "meminfo"),
                "LAST_EPOCH_FILE": str(last_epoch_file),
                "STALE_WARN_EPOCH_FILE": str(warn_epoch_file),
                "MEM_TICK": "59",
                "HEAL_TICK": "0",
                "PATH": f"{mock_bin}:{loop_env.get('PATH', '')}",
            })
            res_loop = subprocess.run(["sh", str(probe_loop)], env=loop_env, capture_output=True, text=True)
            self.assertEqual(res_loop.returncode, 0, res_loop.stderr)
            self.assertEqual(len(heal_log_file.read_text(encoding="utf-8").splitlines()), 3)

            # Under kill switch, loop skips and does NOT warn even after >= 3600s
            (tmp_path / "homeshield.disable").write_text("1\n", encoding="utf-8")
            now_file.write_text(str(t3 + 3600), encoding="utf-8")
            probe_loop_ks = tmp_path / "probe_stale_loop_ks.sh"
            probe_loop_ks.write_text(
                head + "\nfor _iter in 1; do\n" + loop_once.replace("sleep 5", "sleep 0") + "\ndone\n",
                encoding="utf-8",
            )
            res_ks = subprocess.run(["sh", str(probe_loop_ks)], env=loop_env, capture_output=True, text=True)
            self.assertEqual(res_ks.returncode, 0, res_ks.stderr)
            self.assertEqual(len(heal_log_file.read_text(encoding="utf-8").splitlines()), 3)


if __name__ == "__main__":
    unittest.main()
