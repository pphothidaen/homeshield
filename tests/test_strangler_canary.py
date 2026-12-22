"""Tests for the local strangler-canary planner (no router/network access)."""

import json
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from scripts.strangler_canary import ValidationError, build_plan, main


class TestStranglerCanaryPlan(unittest.TestCase):
    def test_observe_is_default_and_non_enforcing(self):
        plan = build_plan("AA:BB:CC:DD:EE:FF", "Example.COM.", "192.168.1.50:53", "observe")
        self.assertEqual(plan["schema"], "homeshield.strangler.canary/v1")
        self.assertEqual(plan["mode"], "observe")
        self.assertFalse(plan["enforcement"])
        self.assertEqual(plan["canary"]["client"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(plan["canary"]["domain"], "example.com")
        self.assertEqual(plan["facade"], {"host": "192.168.1.50", "port": 53, "transport": "dns"})
        self.assertEqual(plan["scope"]["router_changes"], [])
        self.assertTrue(any("Remove the canary client" in step for step in plan["rollback"]))

    def test_block_requires_explicit_canary_confirmation(self):
        with self.assertRaises(ValidationError):
            build_plan("192.168.1.10", "example.com", "192.168.1.50:53", "block", confirm_canary=False)
        plan = build_plan("192.168.1.10", "example.com", "192.168.1.50:53", "block", confirm_canary=True)
        self.assertTrue(plan["enforcement"])

    def test_rejects_multiple_or_invalid_clients(self):
        for bad in ["", "aa:bb:cc:dd:ee:ff,bb:bb:cc:dd:ee:ff", "192.168.1.10 192.168.1.11", "not-a-mac", "127.0.0.1", "224.0.0.1"]:
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    build_plan(bad, "example.com", "192.168.1.50:53", "observe")

    def test_rejects_wildcards_paths_broad_or_ip_domains(self):
        for bad in ["*.example.com", "example.*", "example.com/path", "all", "any", "192.168.1.1", ""]:
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    build_plan("192.168.1.10", bad, "192.168.1.50:53", "observe")

    def test_rejects_invalid_facade(self):
        for bad in ["192.168.1.50", "192.168.1.50:0", "192.168.1.50:70000", "192.168.1.50:notaport", "0.0.0.0:53", "224.0.0.1:53"]:
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    build_plan("192.168.1.10", "example.com", bad, "observe")

    def test_rejects_whitespace_inside_facade(self):
        for bad in ["192.168.1.50: 53", "192.168.1.50 :53"]:
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    build_plan("192.168.1.10", "example.com", bad, "observe")

    def test_cli_writes_0600_and_refuses_overwrite_without_force(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "canary.json"
            buffer = StringIO()
            with redirect_stdout(buffer), redirect_stderr(buffer):
                rc = main([
                    "--client", "192.168.1.10",
                    "--domain", "example.com",
                    "--facade", "192.168.1.50:53",
                    "--mode", "observe",
                    "--out", str(out),
                ])
            self.assertEqual(rc, 0)
            self.assertTrue(out.exists())
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            plan = json.loads(out.read_text(encoding="utf-8"))
            self.assertFalse(plan["enforcement"])

            buffer = StringIO()
            with redirect_stdout(buffer), redirect_stderr(buffer):
                rc2 = main([
                    "--client", "192.168.1.10",
                    "--domain", "example.com",
                    "--facade", "192.168.1.50:53",
                    "--out", str(out),
                ])
            self.assertEqual(rc2, 2)
            self.assertTrue(out.exists())

    def test_cli_block_without_confirm_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "canary.json"
            buffer = StringIO()
            with redirect_stdout(buffer), redirect_stderr(buffer):
                rc = main([
                    "--client", "192.168.1.10",
                    "--domain", "example.com",
                    "--facade", "192.168.1.50:53",
                    "--mode", "block",
                    "--out", str(out),
                ])
            self.assertEqual(rc, 2)
            self.assertFalse(out.exists())

    def test_cli_refuses_symlink_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target.json"
            target.write_text("keep", encoding="utf-8")
            link = Path(tmp) / "canary.json"
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            buffer = StringIO()
            with redirect_stdout(buffer), redirect_stderr(buffer):
                rc = main([
                    "--client", "192.168.1.10",
                    "--domain", "example.com",
                    "--facade", "192.168.1.50:53",
                    "--out", str(link),
                ])
            self.assertEqual(rc, 2)
            self.assertEqual(target.read_text(encoding="utf-8"), "keep")

    def test_cli_force_overwrites_and_keeps_0600(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "canary.json"
            base = [
                "--client", "192.168.1.10",
                "--facade", "192.168.1.50:53",
            ]
            buffer = StringIO()
            with redirect_stdout(buffer), redirect_stderr(buffer):
                self.assertEqual(main([
                    *base, "--domain", "first.example", "--mode", "observe", "--out", str(out),
                ]), 0)
            with redirect_stdout(buffer), redirect_stderr(buffer):
                self.assertEqual(main([
                    *base, "--domain", "second.example", "--mode", "observe",
                    "--out", str(out), "--force",
                ]), 0)
            plan = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(plan["canary"]["domain"], "second.example")
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()