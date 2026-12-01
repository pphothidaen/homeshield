"""
Unit tests for HomeShield TVManager and CleanYourTV integration.
"""

import json
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import homeshield
from core.tv_manager import PROTECTED_PACKAGES, TVManager


class TestTVManager(unittest.TestCase):

    def setUp(self):
        self.test_dir = Path(tempfile.mkdtemp())
        self.cache_file = self.test_dir / "test_facts.tsv"
        self.backup_dir = self.test_dir / "backups"
        self.mgr = TVManager(cache_path=self.cache_file, backup_dir=self.backup_dir)

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_facts_parsing_from_cache(self):
        sample_tsv = (
            "# package\tname\tdescription\tcategory\n"
            "com.android.adservices.api\tAndroid Ads\tAd targeting framework\tads\n"
            "com.tcl.bootadservice\tTCL Boot Ad\tStartup advert\tads\n"
            "com.amazon.device.metrics\tAmazon Metrics\tTelemetry collector\ttracking\n"
            "com.netflix.ninja\tNetflix\tStreaming App\tstreaming\n"
        )
        self.cache_file.write_text(sample_tsv, encoding="utf-8")

        facts = self.mgr.fetch_facts(force_refresh=False)
        self.assertEqual(len(facts), 4)
        self.assertIn("com.tcl.bootadservice", facts)
        self.assertEqual(facts["com.tcl.bootadservice"]["category"], "ads")
        self.assertEqual(facts["com.amazon.device.metrics"]["category"], "tracking")
        self.assertEqual(facts["com.netflix.ninja"]["category"], "streaming")

    def test_protected_packages_never_disabled(self):
        # Even if a fact mislabels a system component, it must be protected
        sample_tsv = (
            "com.android.systemui\tSystem UI\tSystem Interface\tads\n"
            "com.android.settings\tSettings\tDevice Settings\tbrand\n"
        )
        self.cache_file.write_text(sample_tsv, encoding="utf-8")
        self.mgr.fetch_facts(force_refresh=False)

        mock_installed = [
            "android",
            "com.android.systemui",
            "com.android.settings",
            "com.google.android.tvlauncher",
            "com.tcl.bootadservice",
        ]

        with patch.object(self.mgr, "get_installed_packages", return_value=(mock_installed, [])):
            report = self.mgr.analyze_packages("192.168.1.50")

            protected_pkgs = {p["package"] for p in report["protected"]}
            to_disable_pkgs = {p["package"] for p in report["to_disable"]}

            self.assertIn("android", protected_pkgs)
            self.assertIn("com.android.systemui", protected_pkgs)
            self.assertIn("com.android.settings", protected_pkgs)
            self.assertIn("com.google.android.tvlauncher", protected_pkgs)

            # System components must NEVER be in to_disable
            self.assertNotIn("com.android.systemui", to_disable_pkgs)
            self.assertNotIn("com.android.settings", to_disable_pkgs)
            self.assertNotIn("com.google.android.tvlauncher", to_disable_pkgs)

    def test_analyze_categorization(self):
        sample_tsv = (
            "com.tcl.bootadservice\tTCL Boot Ad\tStartup advert\tads\n"
            "com.amazon.device.metrics\tAmazon Metrics\tTelemetry collector\ttracking\n"
            "com.google.android.youtube.tv\tYouTube\tVideo player\tstreaming\n"
        )
        self.cache_file.write_text(sample_tsv, encoding="utf-8")
        self.mgr.fetch_facts(force_refresh=False)

        mock_installed = [
            "com.tcl.bootadservice",
            "com.amazon.device.metrics",
            "com.google.android.youtube.tv",
            "com.custom.user.app",
        ]
        with patch.object(self.mgr, "get_installed_packages", return_value=(mock_installed, [])):
            report = self.mgr.analyze_packages("192.168.1.50")

            to_disable = [p["package"] for p in report["to_disable"]]
            self.assertIn("com.tcl.bootadservice", to_disable)
            self.assertIn("com.amazon.device.metrics", to_disable)

            # Streaming and user apps should be safe_keep
            safe_keep = [p["package"] for p in report["safe_keep"]]
            self.assertIn("com.google.android.youtube.tv", safe_keep)
            self.assertIn("com.custom.user.app", safe_keep)

    def test_snapshot_and_rollback_script_generation(self):
        all_pkgs = ["app1", "app2", "app3"]
        disabled_pkgs = ["app1"]
        target_disable = ["app2", "app3"]

        snap_path, sh_path = self.mgr.create_snapshot_and_rollback_script(
            "192.168.1.50", all_pkgs, disabled_pkgs, target_disable
        )

        self.assertTrue(snap_path.exists())
        self.assertTrue(sh_path.exists())

        # Validate snapshot JSON
        snap_data = json.loads(snap_path.read_text(encoding="utf-8"))
        self.assertEqual(snap_data["tv_ip"], "192.168.1.50")
        self.assertEqual(snap_data["newly_disabled"], ["app2", "app3"])

        # Validate sh script content
        sh_content = sh_path.read_text(encoding="utf-8")
        self.assertTrue(sh_content.startswith("#!/bin/sh"))
        self.assertIn("pm enable app2", sh_content)
        self.assertIn("pm enable app3", sh_content)

    def test_clean_tv_dry_run(self):
        sample_tsv = (
            "com.tcl.bootadservice\tTCL Boot Ad\tStartup advert\tads\n"
        )
        self.cache_file.write_text(sample_tsv, encoding="utf-8")
        self.mgr.fetch_facts(force_refresh=False)

        mock_installed = ["com.tcl.bootadservice", "android"]
        with patch.object(self.mgr, "get_installed_packages", return_value=(mock_installed, [])), \
             patch.object(self.mgr, "_run_adb") as mock_adb:

            res = self.mgr.clean_tv("192.168.1.50", dry_run=True)
            self.assertTrue(res["dry_run"])
            self.assertEqual(res["target_packages_count"], 1)
            # In dry run, _run_adb should not be called to disable packages
            mock_adb.assert_not_called()

    def test_restore_from_snapshot(self):
        # Create a mock snapshot
        snap_path, _ = self.mgr.create_snapshot_and_rollback_script(
            "192.168.1.50",
            all_pkgs=["app1", "app2"],
            disabled_pkgs=[],
            target_disable=["app1", "app2"]
        )

        with patch.object(self.mgr, "_run_adb", return_value=(0, "Package app1 new state: enabled")):
            res = self.mgr.restore_from_snapshot("192.168.1.50", snap_path)
            self.assertTrue(res["success"])
            self.assertEqual(res["restored_count"], 2)


    def test_connect_tv_authorization(self):
        # Case 1: Unauthorized
        with patch.object(self.mgr, "_run_adb", side_effect=[
            (0, "connected to 192.168.1.50:5555"),
            (0, "List of devices attached\n192.168.1.50:5555\tunauthorized\n")
        ]):
            ok, msg = self.mgr.connect_tv("192.168.1.50")
            self.assertFalse(ok)
            self.assertIn("unauthorized", msg)

        # Case 2: Authorized
        with patch.object(self.mgr, "_run_adb", side_effect=[
            (0, "already connected to 192.168.1.50:5555"),
            (0, "List of devices attached\n192.168.1.50:5555\tdevice\n")
        ]):
            ok, msg = self.mgr.connect_tv("192.168.1.50")
            self.assertTrue(ok)
            self.assertIn("authorized", msg)

    def test_verify_is_tv(self):
        # Case 1: Is TV
        with patch.object(self.mgr, "_run_adb", side_effect=[
            (0, "tv,leanback"),
            (0, "BRAVIA 4K VH2")
        ]):
            is_tv, info = self.mgr.verify_is_tv("192.168.1.50")
            self.assertTrue(is_tv)
            self.assertIn("BRAVIA", info)

        # Case 2: Phone/Tablet
        with patch.object(self.mgr, "_run_adb", side_effect=[
            (0, "default"),
            (0, "Pixel 7")
        ]):
            is_tv, info = self.mgr.verify_is_tv("192.168.1.50")
            self.assertFalse(is_tv)

    def test_builtin_mobile_and_iot_oem_telemetry_detection(self):
        self.mgr.facts = {}
        mock_installed = [
            "com.android.phone",
            "com.miui.home",
            "com.miui.analytics",
            "com.miui.msa.global",
            "com.samsung.android.da.daagent",
            "com.huawei.bd",
        ]
        with patch.object(self.mgr, "get_installed_packages", return_value=(mock_installed, [])):
            report = self.mgr.analyze_packages("192.168.1.60")
            protected = {p["package"] for p in report["protected"]}
            to_disable = {p["package"] for p in report["to_disable"]}
            self.assertEqual(protected, {"com.android.phone", "com.miui.home"})
            self.assertEqual(
                to_disable,
                {"com.miui.analytics", "com.miui.msa.global", "com.samsung.android.da.daagent", "com.huawei.bd"},
            )

    def test_rejects_malicious_target_and_package_names(self):
        ok, msg = self.mgr.connect_tv("192.168.1.50;id")
        self.assertFalse(ok)
        self.assertIn("Invalid", msg)

        ok2, _ = self.mgr.connect_tv("-s evil")
        self.assertFalse(ok2)

        with self.assertRaises(ValueError):
            self.mgr.create_snapshot_and_rollback_script(
                "192.168.1.50", ["com.bad;rm -rf /"], [], ["com.bad;rm -rf /"]
            )

    def test_dry_run_skips_snapshots_and_real_run_tracks_only_disabled(self):
        sample_tsv = (
            "com.tcl.bootadservice\tTCL Boot Ad\tStartup advert\tads\n"
            "com.example.tracker\tTracker\tTelemetry\ttracking\n"
        )
        self.cache_file.write_text(sample_tsv, encoding="utf-8")
        self.mgr.fetch_facts(force_refresh=False)

        with patch.object(
            self.mgr,
            "get_installed_packages",
            return_value=(["com.tcl.bootadservice", "com.example.tracker"], []),
        ):
            dry_res = self.mgr.clean_tv("192.168.1.50", dry_run=True)
            self.assertIsNone(dry_res["snapshot_file"])
            self.assertIsNone(dry_res["rollback_script"])
            self.assertEqual(list(self.backup_dir.glob("*")), [])

            with patch.object(
                self.mgr,
                "_run_adb",
                side_effect=[
                    (0, "Package com.tcl.bootadservice new state: disabled"),
                    (1, "Security exception: cannot disable"),
                ],
            ):
                real_res = self.mgr.clean_tv("192.168.1.50", dry_run=False)
                self.assertEqual(real_res["disabled_count"], 1)
                self.assertEqual(len(real_res["failed"]), 1)
                snap_data = json.loads(Path(real_res["snapshot_file"]).read_text(encoding="utf-8"))
                self.assertEqual(snap_data["newly_disabled"], ["com.tcl.bootadservice"])
                sh_text = Path(real_res["rollback_script"]).read_text(encoding="utf-8")
                self.assertIn('TV_TARGET="${RAW_TARGET}:5555"', sh_text)

    def test_protected_packages_includes_google_and_android_core_variants(self):
        expected = {
            "com.android.packageinstaller",
            "com.google.android.packageinstaller",
            "com.android.inputmethod.latin",
            "com.google.android.inputmethod.latin",
            "com.android.networkstack",
            "com.google.android.networkstack",
            "com.android.permissioncontroller",
            "com.google.android.permissioncontroller",
        }
        self.assertTrue(expected.issubset(PROTECTED_PACKAGES))

    def test_clean_tv_permissions_and_pre_execution_snapshot(self):
        sample_tsv = (
            "com.tcl.bootadservice\tTCL Boot Ad\tStartup advert\tads\n"
            "com.example.tracker\tTracker\tTelemetry\ttracking\n"
        )
        self.cache_file.write_text(sample_tsv, encoding="utf-8")
        self.mgr.fetch_facts(force_refresh=False)

        pre_snapshots = []

        def fake_adb(args, timeout=15):
            if "disable-user" in args:
                snaps = list(self.backup_dir.glob("tv_snapshot_*.json"))
                self.assertEqual(len(snaps), 1)
                pre_snapshots.append(json.loads(snaps[0].read_text(encoding="utf-8")))
                return 0, f"Package {args[-1]} new state: disabled"
            return 0, ""

        with patch.object(self.mgr, "get_installed_packages", return_value=(["com.tcl.bootadservice", "com.example.tracker"], [])), \
             patch.object(self.mgr, "_run_adb", side_effect=fake_adb):
            res = self.mgr.clean_tv("192.168.1.50", dry_run=False)

        self.assertEqual(pre_snapshots[0]["newly_disabled"], [])
        snap_mode = stat.S_IMODE(os.stat(res["snapshot_file"]).st_mode)
        sh_mode = stat.S_IMODE(os.stat(res["rollback_script"]).st_mode)
        self.assertEqual(snap_mode, 0o600)
        self.assertEqual(sh_mode, 0o700)

    def test_fetch_facts_rejects_html_and_preserves_cache(self):
        valid_lines = "\n".join(f"com.test.pkg{i}\tPkg {i}\tDesc {i}\tads" for i in range(12)) + "\n"
        self.cache_file.write_text(valid_lines, encoding="utf-8")

        html_resp = MagicMock()
        html_resp.read.return_value = b"<html><body>Captive Portal</body></html>"
        html_cm = MagicMock()
        html_cm.__enter__.return_value = html_resp

        with patch("core.tv_manager.urllib.request.urlopen", return_value=html_cm):
            facts = self.mgr.fetch_facts(force_refresh=True)

        self.assertEqual(len(facts), 12)
        self.assertIn("com.test.pkg0", self.cache_file.read_text(encoding="utf-8"))

        # Fresh cache missing: HTML response must not create cache file
        self.cache_file.unlink()
        with patch("core.tv_manager.urllib.request.urlopen", return_value=html_cm):
            facts2 = self.mgr.fetch_facts(force_refresh=False)
        self.assertEqual(facts2, {})
        self.assertFalse(self.cache_file.exists())

    def test_connect_tv_rejects_missing_target_when_adb_devices_populated(self):
        with patch.object(self.mgr, "_run_adb", side_effect=[
            (0, "connected to 192.168.1.50:5555"),
            (0, "List of devices attached\n192.168.1.99:5555\tdevice\n"),
        ]):
            ok, msg = self.mgr.connect_tv("192.168.1.50")
        self.assertFalse(ok)
        self.assertIn("not found", msg)

    def test_discover_tvs_session_factory_ansi_strip_and_handle_tv_command(self):
        sock = MagicMock()
        leases = (
            "1700000000 aa:bb:cc:dd:ee:01 192.168.1.55 \x1b[31mSony-TV\x1b[0m *\n"
            "1700000000 aa:bb:cc:dd:ee:02 8.8.8.8 google-tv *\n"
            "1700000000 aa:bb:cc:dd:ee:03 127.0.0.1 loopback-tv *\n"
        )
        run_cmd = MagicMock(return_value=leases)
        factory = MagicMock(return_value=(sock, run_cmd))

        with patch.object(self.mgr, "is_port_open", return_value=True):
            devs = self.mgr.discover_tvs_from_router("192.168.1.1", session_factory=factory)

        factory.assert_called_once_with("192.168.1.1")
        sock.close.assert_called_once()
        self.assertEqual(len(devs), 1)
        self.assertEqual(devs[0]["ip"], "192.168.1.55")
        self.assertEqual(devs[0]["hostname"], "Sony-TV")

        with patch("core.tv_manager.TVManager.discover_tvs_from_router", return_value=[]) as mock_disc:
            rc = homeshield.handle_tv_command(SimpleNamespace(tv_action="discover", ip="192.168.1.1"))
        self.assertEqual(rc, 0)
        mock_disc.assert_called_once_with("192.168.1.1", session_factory=homeshield.get_telnet_session)

    def test_connect_tv_empty_adb_devices_and_daemon_lines_fail_closed(self):
        # Empty `adb devices` output must fail closed
        with patch.object(self.mgr, "_run_adb", side_effect=[
            (0, "connected to 192.168.1.50:5555"),
            (0, "List of devices attached\n\n"),
        ]):
            ok, msg = self.mgr.connect_tv("192.168.1.50")
        self.assertFalse(ok)
        self.assertIn("not found", msg)

        # `* daemon ...` startup lines are skipped, real device line succeeds
        with patch.object(self.mgr, "_run_adb", side_effect=[
            (0, "connected to 192.168.1.50:5555"),
            (0, "* daemon not running; starting now at tcp:5037\n* daemon started successfully\nList of devices attached\n192.168.1.50:5555\tdevice\n"),
        ]):
            ok2, _ = self.mgr.connect_tv("192.168.1.50")
        self.assertTrue(ok2)

    def test_restore_sh_ipv6_case_and_snapshot_port_isolation_and_zero_disabled_cleanup(self):
        import subprocess

        _, sh_path = self.mgr.create_snapshot_and_rollback_script(
            "fd00::1", ["com.example.ad"], [], ["com.example.ad"]
        )
        sh_text = sh_path.read_text(encoding="utf-8")
        # Extract the POSIX case block and test all 5 target formats in /bin/sh
        case_snippet = "\n".join(
            line for line in sh_text.splitlines()
            if line.startswith("RAW_TARGET=") or line.startswith("case ") or line.startswith("    ") or line == "esac"
        )
        for arg, expected in [
            ("[fd00::1]:5556", "[fd00::1]:5556"),
            ("[fd00::1]", "[fd00::1]:5555"),
            ("fd00::1", "[fd00::1]:5555"),
            ("192.168.1.50:5556", "192.168.1.50:5556"),
            ("192.168.1.50", "192.168.1.50:5555"),
        ]:
            proc = subprocess.run(
                ["sh", "-c", f'{case_snippet}\nprintf "%s" "$TV_TARGET"', "sh", arg],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(proc.stdout, expected)

        # 0-disabled packages leaves no snapshot or rollback script
        self.cache_file.write_text("com.example.ad\tAd\tDesc\tads\n", encoding="utf-8")
        self.mgr.fetch_facts(force_refresh=False)
        with patch.object(self.mgr, "get_installed_packages", return_value=(["com.example.ad"], [])), \
             patch.object(self.mgr, "_run_adb", return_value=(1, "SecurityException")):
            res0 = self.mgr.clean_tv("192.168.1.50", dry_run=False)
        self.assertIsNone(res0["snapshot_file"])
        self.assertIsNone(res0["rollback_script"])
        self.assertEqual(list(self.backup_dir.glob("*192_168_1_50*")), [])

        # Snapshot for :5556 must NOT be picked when restoring default :5555
        snap_5556, _ = self.mgr.create_snapshot_and_rollback_script(
            "192.168.1.50:5556", ["com.example.ad"], [], ["com.example.ad"], timestamp="20990101_000000"
        )
        self.assertTrue(snap_5556.exists())
        restore_none = self.mgr.restore_from_snapshot("192.168.1.50")
        self.assertFalse(restore_none["success"])
        self.assertIn("No snapshots found", restore_none["error"])

        # Same-second clean_tv calls create distinct snapshots without overwriting
        with patch.object(self.mgr, "get_installed_packages", return_value=(["com.example.ad"], [])), \
             patch.object(self.mgr, "_run_adb", return_value=(0, "Package com.example.ad new state: disabled")):
            r1 = self.mgr.clean_tv("192.168.1.61", dry_run=False)
            r2 = self.mgr.clean_tv("192.168.1.61", dry_run=False)
        self.assertNotEqual(r1["snapshot_file"], r2["snapshot_file"])
        self.assertTrue(Path(r1["snapshot_file"]).exists())
        self.assertTrue(Path(r2["snapshot_file"]).exists())

    def test_osc_ansi_stripping_validation_discovery_errors_and_redirect_scheme(self):
        from core.tv_manager import _sanitize_terminal_text, _validate_package_name, _validate_tv_target

        self.assertEqual(_sanitize_terminal_text("\x1b]0;EvilTitle\x07Sony-TV"), "Sony-TV")
        self.assertEqual(_sanitize_terminal_text("\x1b]2;Title\x1b\\LG-TV"), "LG-TV")

        with self.assertRaises(ValueError):
            _validate_tv_target("fe80::1%eth0")
        with self.assertRaises(ValueError):
            _validate_tv_target("192.168.1.50&id")
        with self.assertRaises(ValueError):
            _validate_package_name("com.example.app\n")

        # discover_tvs_from_router catches run_cmd errors and filters reserved/broadcast/CGNAT IPs
        sock = MagicMock()
        bad_run_cmd = MagicMock(side_effect=TimeoutError("telnet timeout"))
        devs_err = self.mgr.discover_tvs_from_router("192.168.1.1", session_factory=lambda _: (sock, bad_run_cmd))
        self.assertEqual(devs_err, [])
        sock.close.assert_called_once()

        sock2 = MagicMock()
        leases = (
            "1700000000 aa:bb:cc:dd:ee:01 240.0.0.1 reserved-tv *\n"
            "1700000000 aa:bb:cc:dd:ee:02 255.255.255.255 bcast-tv *\n"
            "1700000000 aa:bb:cc:dd:ee:03 100.64.0.1 cgnat-tv *\n"
            "1700000000 aa:bb:cc:dd:ee:04 169.254.1.10 linklocal-tv *\n"
            "1700000000 aa:bb:cc:dd:ee:05 fd00::10 ula-tv *\n"
        )
        with patch.object(self.mgr, "is_port_open", return_value=True):
            devs = self.mgr.discover_tvs_from_router("192.168.1.1", session_factory=lambda _: (sock2, lambda _: leases))
        self.assertEqual([d["ip"] for d in devs], ["169.254.1.10", "fd00::10"])

        # fetch_facts rejects post-redirect non-http(s) schemes
        self.cache_file.unlink(missing_ok=True)
        bad_redir = MagicMock()
        bad_redir.geturl.return_value = "file:///etc/passwd"
        bad_redir.read.return_value = b"\n".join(f"com.t.p{i}\tP\tD\tads".encode() for i in range(15))
        cm = MagicMock()
        cm.__enter__.return_value = bad_redir
        with patch("core.tv_manager.urllib.request.urlopen", return_value=cm):
            facts = self.mgr.fetch_facts(force_refresh=True)
        self.assertEqual(facts, {})
        self.assertFalse(self.cache_file.exists())


if __name__ == "__main__":
    unittest.main()
