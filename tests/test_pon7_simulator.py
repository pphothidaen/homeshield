"""Offline tests verifying F6107A PON_7.0 snapshot, simulator, and failure-mode matrix."""

import copy
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import requests
from Crypto.Cipher import AES

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.factory_mode import FactoryModeClient, _parse_re_rand_response, pad  # noqa: E402
from core.zte_crypto import PAYLOAD_MAGIC, SIGNATURE_MAGIC, ZTE_MAGIC, ZteCrypto  # noqa: E402
from tests.fixtures.f6107a_pon7_simulator import F6107APon7Simulator, load_pon7_snapshot  # noqa: E402


def _make_synthetic_outer_prefix(sig: bytes = b"F6107A\x00", payload_type: int = 4) -> bytearray:
    """Build a synthetic 128-byte LE outer header + signature header + 60-byte payload header."""
    buf = bytearray()
    buf.extend(struct.pack(">4I", *ZTE_MAGIC))
    hdr_words = [0] * 28
    hdr_words[2] = 4  # little-endian marker
    buf.extend(struct.pack("<28I", *hdr_words))
    buf.extend(struct.pack(">3I", SIGNATURE_MAGIC, 0, len(sig)))
    buf.extend(sig)
    p_hdr = [0] * 15
    p_hdr[0] = PAYLOAD_MAGIC
    p_hdr[1] = payload_type
    buf.extend(struct.pack(">15I", *p_hdr))
    return buf


class TestF6107APon7Simulator(unittest.TestCase):
    """Verify offline simulator fidelity and Inversion Thinking failure-mode matrix."""

    def test_http_root_returns_expected_title_and_headers(self):
        with F6107APon7Simulator() as sim, requests.Session() as sess:
            resp = sess.get(f"http://{sim.host}:{sim.port}/", timeout=2)
            self.assertEqual(resp.status_code, 200)
            self.assertIn("<title>&#70;&#54;&#49;&#48;&#55;&#65;</title>", resp.text)
            self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(resp.headers.get("X-Frame-Options"), "SAMEORIGIN")
            self.assertEqual(resp.headers.get("X-XSS-Protection"), "1; mode=block")
            self.assertEqual(resp.headers.get("Cache-Control"), "no-cache,no-store")
            self.assertIn("frame-ancestors 'self'", resp.headers.get("Content-Security-Policy", ""))

    def test_web_fac_handshake_reproduces_pon7_responses(self):
        with F6107APon7Simulator() as sim, requests.Session() as sess:
            base = f"http://{sim.host}:{sim.port}"

            r_init = sess.post(f"{base}/webFac", data="SendSq.gch", timeout=2)
            self.assertEqual(r_init.status_code, 400)
            self.assertEqual(
                r_init.text,
                "Your request has bad syntax or is inherently impossible to satisfy.\n",
            )

            with self.assertRaises(requests.exceptions.ConnectionError):
                sess.post(f"{base}/webFac", data="RequestFactoryMode.gch", timeout=2)

            r_rand = sess.post(f"{base}/webFac", data="SendSq.gch?rand=12\r\n", timeout=2)
            self.assertEqual(r_rand.status_code, 200)
            self.assertEqual(len(r_rand.content), 24)
            self.assertEqual(r_rand.content, b"re_rand=9&3507948&" + sim.mac_bytes)
            self.assertEqual(sim.get_state().get("last_client_rand"), "12")

    def test_pon7_default_detects_v3_and_reports_actionable_guidance(self):
        with F6107APon7Simulator(mode="pon7_default") as sim:
            with self.assertRaises(RuntimeError) as ctx:
                FactoryModeClient.negotiate(sim.host, port=sim.port, timeout=2, max_retries=1)
            msg = str(ctx.exception)
            self.assertIn("PON_7.0 Protocol V3 (re_rand=)", msg)
            self.assertIn("unlock-config", msg)
            self.assertIn("--no-factory", msg)
            paths = [entry[1] for entry in sim.get_requests_log()]
            self.assertIn("/webFac", paths)
            self.assertIn("/webFacEntry", paths)

    def test_malformed_re_rand_raises_clean_error(self):
        with F6107APon7Simulator(mode="malformed_re_rand") as sim:
            with self.assertRaises(RuntimeError) as ctx:
                FactoryModeClient.negotiate(sim.host, port=sim.port, timeout=2, max_retries=1)
            self.assertIn("Malformed re_rand response", str(ctx.exception))

    def test_auth_rejected_aborts_without_retrying(self):
        with F6107APon7Simulator(mode="auth_rejected") as sim:
            with self.assertRaises(RuntimeError) as ctx:
                FactoryModeClient.negotiate(sim.host, port=sim.port, timeout=2, max_retries=3)
            msg = str(ctx.exception)
            self.assertIn("PON_7.0 Protocol V3 (re_rand=)", msg)
            self.assertIn("Authentication rejected", msg)
            rand_calls = [
                body for _, path, body in sim.get_requests_log()
                if path == "/webFac" and body.startswith(b"SendSq.gch?rand=")
            ]
            self.assertEqual(len(rand_calls), 1)

    def test_403_rejection_aborts_deterministically_without_retrying(self):
        def reject_403(_body: bytes, _state: dict):
            return 403, b"Forbidden"

        with F6107APon7Simulator(web_fac_entry_handler=reject_403) as sim:
            with self.assertRaises(RuntimeError) as ctx:
                FactoryModeClient.negotiate(sim.host, port=sim.port, timeout=2, max_retries=3)
            msg = str(ctx.exception)
            self.assertIn("PON_7.0 Protocol V3 (re_rand=)", msg)
            self.assertIn("Authentication rejected", msg)
            rand_calls = [
                body for _, path, body in sim.get_requests_log()
                if path == "/webFac" and body.startswith(b"SendSq.gch?rand=")
            ]
            self.assertEqual(len(rand_calls), 1)

    def test_v3_end_to_end_negotiation_succeeds_with_handler(self):
        def v3_success_handler(body: bytes, state: dict):
            client_rand = int(state["last_client_rand"])
            idx = ((0x1000193 * client_rand) & 0x3F ^ 9) % 60
            key = bytes((x ^ 0xA5) & 0xFF for x in FactoryModeClient.AES_KEY_POOL_V2[idx:idx + 24])
            cipher = AES.new(key, AES.MODE_ECB)
            dec = cipher.decrypt(body).rstrip(b"\x00")
            if dec.startswith(b"SendInfo.gch"):
                return 200, b""
            if dec.startswith(b"CheckLoginAuth.gch") and b"user=awnfibre" in dec:
                return 200, cipher.encrypt(pad(b"FactoryMode.gch"))
            if dec.startswith(b"FactoryMode.gch?mode=2"):
                return 200, cipher.encrypt(pad(b"FactoryMode.gch?user=root&pass=v3pass"))
            return 401, b"Unauthorized"

        with F6107APon7Simulator(web_fac_entry_handler=v3_success_handler) as sim:
            creds, matched_user, proto = FactoryModeClient.negotiate(
                sim.host, port=sim.port, timeout=2, max_retries=1
            )
            self.assertEqual(proto, 3)
            self.assertEqual(matched_user, "awnfibre")
            self.assertEqual(creds, ("root", "v3pass"))

    def test_v3_credential_extraction_failure_after_auth(self):
        def v3_no_creds_handler(body: bytes, state: dict):
            client_rand = int(state["last_client_rand"])
            idx = ((0x1000193 * client_rand) & 0x3F ^ 9) % 60
            key = bytes((x ^ 0xA5) & 0xFF for x in FactoryModeClient.AES_KEY_POOL_V2[idx:idx + 24])
            cipher = AES.new(key, AES.MODE_ECB)
            dec = cipher.decrypt(body).rstrip(b"\x00")
            if dec.startswith(b"SendInfo.gch"):
                return 200, b""
            if dec.startswith(b"CheckLoginAuth.gch"):
                return 200, cipher.encrypt(pad(b"FactoryMode.gch"))
            if dec.startswith(b"FactoryMode.gch?mode="):
                return 200, cipher.encrypt(pad(b"FactoryMode.gch?status=disabled"))
            return 401, b"Unauthorized"

        with F6107APon7Simulator(web_fac_entry_handler=v3_no_creds_handler) as sim:
            with self.assertRaises(RuntimeError) as ctx:
                FactoryModeClient.negotiate(sim.host, port=sim.port, timeout=2, max_retries=1)
            self.assertIn("Failed to obtain Telnet credentials from FactoryMode", str(ctx.exception))

    def test_v2_compat_parses_newrand_cleanly(self):
        def v2_handler(body: bytes, state: dict):
            client_rand = int(state["last_client_rand"])
            idx = ((0x1000193 * client_rand) & 0x3F ^ 15) % 60
            key = bytes((x ^ 0xA5) & 0xFF for x in FactoryModeClient.AES_KEY_POOL_V2[idx:idx + 24])
            cipher = AES.new(key, AES.MODE_ECB)
            dec = cipher.decrypt(body).rstrip(b"\x00")
            if dec.startswith(b"SendInfo.gch"):
                return 200, b""
            if dec.startswith(b"CheckLoginAuth.gch") and b"user=awnfibre" in dec:
                return 200, cipher.encrypt(pad(b"FactoryMode.gch"))
            if dec.startswith(b"FactoryMode.gch?mode=2"):
                return 200, cipher.encrypt(pad(b"FactoryMode.gch?user=root&pass=v2pass"))
            return 401, b"Unauthorized"

        with F6107APon7Simulator(mode="v2_compat", web_fac_entry_handler=v2_handler) as sim:
            creds, matched_user, proto = FactoryModeClient.negotiate(
                sim.host, port=sim.port, timeout=2, max_retries=1
            )
            self.assertEqual(proto, 2)
            self.assertEqual(matched_user, "awnfibre")
            self.assertEqual(creds, ("root", "v2pass"))

    def test_parse_re_rand_response_unit_cases_and_invalid_mode(self):
        mac = b"\xaa\x11\xbb\x22\x33\x44"
        server_rand, parsed_mac = _parse_re_rand_response(b"re_rand=9&3507948&" + mac)
        self.assertEqual(server_rand, 9)
        self.assertEqual(parsed_mac, mac)

        # Out-of-range server_rand
        with self.assertRaises(ValueError):
            _parse_re_rand_response(b"re_rand=60&3507948&" + mac)
        with self.assertRaises(ValueError):
            _parse_re_rand_response(b"re_rand=-1&3507948&" + mac)

        # Non-integer server_rand and non-bytes inputs
        with self.assertRaises(ValueError):
            _parse_re_rand_response(b"re_rand=abc&123&" + mac)
        with self.assertRaises(ValueError):
            _parse_re_rand_response("re_rand=9&123&abcdef")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            _parse_re_rand_response(None)  # type: ignore[arg-type]

        # Truncated MAC, missing '&', empty seed field
        with self.assertRaises(ValueError):
            _parse_re_rand_response(b"re_rand=9&3507948&\xaa\x11\xbb")
        with self.assertRaises(ValueError):
            _parse_re_rand_response(b"re_rand=9&3507948")
        with self.assertRaises(ValueError):
            _parse_re_rand_response(b"re_rand=9&&" + mac)

        # Invalid simulator mode
        with self.assertRaises(ValueError):
            F6107APon7Simulator(mode="unknown_mode")

    def test_custom_web_fac_entry_handler_hook(self):
        captured = []

        def fake_v3_handler(body: bytes, state: dict):
            captured.append((body, state.get("last_client_rand")))
            return 200, b"OK_V3_HOOK"

        with F6107APon7Simulator(web_fac_entry_handler=fake_v3_handler) as sim, requests.Session() as sess:
            base = f"http://{sim.host}:{sim.port}"
            sess.post(f"{base}/webFac", data="SendSq.gch?rand=7\r\n", timeout=2)
            resp = sess.post(f"{base}/webFacEntry", data=b"\x01\x02\x03\x04", timeout=2)
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.content, b"OK_V3_HOOK")
            self.assertEqual(captured, [(b"\x01\x02\x03\x04", "7")])

    def test_decode_bin_unexpected_payload_type_hint_vs_known_type(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            trailer = struct.pack(">3I", 60, 32, 0) + b"\x00" * 32

            bad_pt_path = tmp / "unexpected_pt99.bin"
            bad_pt_bytes = bytes(_make_synthetic_outer_prefix(sig=b"F6107A\x00", payload_type=99)) + trailer
            bad_pt_path.write_bytes(bad_pt_bytes)

            with self.assertRaises(RuntimeError) as ctx_99:
                ZteCrypto.decode_bin(str(bad_pt_path))
            msg_99 = str(ctx_99.exception)
            self.assertIn("payload_type=99", msg_99)
            self.assertIn("Unexpected payload_type=99 (known: 0, 2, 4, 5)", msg_99)
            self.assertIn("signature='F6107A'", msg_99)
            self.assertIn("retry with --serial <SN> --mac <MAC> or --key <KEY> --iv <IV>", msg_99)

            known_pt_path = tmp / "known_pt5.bin"
            known_pt_bytes = bytes(_make_synthetic_outer_prefix(sig=b"F6107A\x00", payload_type=5)) + trailer
            known_pt_path.write_bytes(known_pt_bytes)

            with self.assertRaises(RuntimeError) as ctx_5:
                ZteCrypto.decode_bin(str(known_pt_path))
            msg_5 = str(ctx_5.exception)
            self.assertIn("payload_type=5", msg_5)
            self.assertNotIn("Unexpected payload_type=", msg_5)

    def test_send_sq_rand_non_200_rejection_and_retry(self):
        snap = copy.deepcopy(load_pon7_snapshot())
        snap["web_fac"]["send_sq_rand"]["status"] = 500

        with F6107APon7Simulator(snapshot=snap) as sim, patch("core.factory_mode.time.sleep"):
            with self.assertRaises(RuntimeError) as ctx:
                FactoryModeClient.negotiate(sim.host, port=sim.port, timeout=2, max_retries=2)
            self.assertIn(
                "Factory Mode negotiation failed after 2 attempts: SendSq rejected with status 500",
                str(ctx.exception),
            )
            log = sim.get_requests_log()
            rand_calls = [
                body for method, path, body in log
                if method == "POST" and path == "/webFac" and body.startswith(b"SendSq.gch?rand=")
            ]
            self.assertEqual(len(rand_calls), 2)
            self.assertNotIn("/webFacEntry", [p for _, p, _ in log])

    def test_v3_max_retries_retry_then_succeed(self):
        def retry_then_succeed_handler(body: bytes, state: dict):
            rand_calls = [
                b for method, path, b in sim.get_requests_log()
                if method == "POST" and path == "/webFac" and b.startswith(b"SendSq.gch?rand=")
            ]
            if len(rand_calls) == 1:
                return 503, b"Service Unavailable"
            client_rand = int(state["last_client_rand"])
            idx = ((0x1000193 * client_rand) & 0x3F ^ 9) % 60
            key = bytes((x ^ 0xA5) & 0xFF for x in FactoryModeClient.AES_KEY_POOL_V2[idx:idx + 24])
            cipher = AES.new(key, AES.MODE_ECB)
            dec = cipher.decrypt(body).rstrip(b"\x00")
            if dec.startswith(b"SendInfo.gch"):
                return 200, b""
            if dec.startswith(b"CheckLoginAuth.gch") and b"user=awnfibre" in dec:
                return 200, cipher.encrypt(pad(b"FactoryMode.gch"))
            if dec.startswith(b"FactoryMode.gch?mode=2"):
                return 200, cipher.encrypt(pad(b"FactoryMode.gch?user=root&pass=v3pass"))
            return 401, b"Unauthorized"

        with F6107APon7Simulator(web_fac_entry_handler=retry_then_succeed_handler) as sim, \
             patch("core.factory_mode.time.sleep") as mock_sleep:
            creds, matched_user, proto = FactoryModeClient.negotiate(
                sim.host, port=sim.port, timeout=2, max_retries=2
            )
            self.assertEqual((creds, matched_user, proto), (("root", "v3pass"), "awnfibre", 3))
            rand_calls = [
                body for method, path, body in sim.get_requests_log()
                if method == "POST" and path == "/webFac" and body.startswith(b"SendSq.gch?rand=")
            ]
            self.assertEqual(len(rand_calls), 2)
            self.assertIn(1.0, [c.args[0] for c in mock_sleep.call_args_list])

    def test_v3_extra_credentials_priority_over_candidates(self):
        decrypted_auth_calls = []

        def extra_creds_handler(body: bytes, state: dict):
            client_rand = int(state["last_client_rand"])
            idx = ((0x1000193 * client_rand) & 0x3F ^ 9) % 60
            key = bytes((x ^ 0xA5) & 0xFF for x in FactoryModeClient.AES_KEY_POOL_V2[idx:idx + 24])
            cipher = AES.new(key, AES.MODE_ECB)
            dec = cipher.decrypt(body).rstrip(b"\x00")
            if dec.startswith(b"SendInfo.gch"):
                return 200, b""
            if dec.startswith(b"CheckLoginAuth.gch"):
                decrypted_auth_calls.append(dec)
                if b"user=opuser&pass=oppass" in dec:
                    return 200, cipher.encrypt(pad(b"FactoryMode.gch"))
                return 401, b"Unauthorized"
            if dec.startswith(b"FactoryMode.gch?mode=2"):
                return 200, cipher.encrypt(pad(b"FactoryMode.gch?user=root&pass=v3oppass"))
            return 401, b"Unauthorized"

        with F6107APon7Simulator(web_fac_entry_handler=extra_creds_handler) as sim, \
             patch("core.factory_mode.time.sleep"):
            creds, matched_user, proto = FactoryModeClient.negotiate(
                sim.host,
                port=sim.port,
                timeout=2,
                max_retries=1,
                extra_credentials=[("opuser", "oppass")],
            )
            self.assertEqual(matched_user, "opuser")
            self.assertEqual(proto, 3)
            self.assertEqual(creds, ("root", "v3oppass"))
            self.assertFalse(any(b"user=awnfibre" in d for d in decrypted_auth_calls))


if __name__ == "__main__":
    unittest.main()
