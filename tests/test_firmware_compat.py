"""Tests for backward- and forward-compatible ZTE F6107A PON_2.0 / PON_6.0 / PON_7.0+ support."""

import hashlib
import os
import stat
import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest.mock import MagicMock, patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import homeshield  # noqa: E402
from core.factory_mode import FactoryModeClient  # noqa: E402
from core.telnet_client import TelnetClient, _has_shell_prompt, _recv_until, _strip_iac  # noqa: E402
from core.zte_crypto import MAX_CONFIG_BIN_SIZE, ZteCrypto, ZTE_MAGIC  # noqa: E402


def _make_synthetic_outer_prefix(sig: bytes = b"F6107A\x00", payload_type: int = 4) -> bytearray:
    """Build a valid 128-byte LE outer header + signature header + 60-byte payload header."""
    buf = bytearray()
    buf.extend(struct.pack(">4I", *ZTE_MAGIC))
    hdr_words = [0] * 28
    hdr_words[2] = 4  # little-endian marker
    buf.extend(struct.pack("<28I", *hdr_words))
    # Signature header (SIGNATURE_MAGIC, 0, len(sig))
    buf.extend(struct.pack(">3I", 0x04030201, 0, len(sig)))
    buf.extend(sig)
    # Payload header (15 * uint32, word[0]=PAYLOAD_MAGIC, word[1]=payload_type)
    p_hdr = [0] * 15
    p_hdr[0] = 0x01020304
    p_hdr[1] = payload_type
    buf.extend(struct.pack(">15I", *p_hdr))
    return buf


SAMPLE_ZTE_XML = """<DB>
<Tbl name="DevAuthInfo">
  <Row No="0"><DM name="ViewName" val="IGD.AU1" defval="IGD.AU1"/><DM name="User" val="awnfibre"/><DM name="Level" val="1"/><DM name="Enable" val="1"/></Row>
  <Row No="2"><DM name="ViewName" val="IGD.AU3" defval="IGD.AU3"/><DM name="Alias" val="" defval=""/><DM name="Enable" val="0" defval="0"/><DM name="User" val="root"/></Row>
</Tbl>
<Tbl name="TelnetCfg">
  <Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Lan_EnableAfterOlt" val="1"/></Row>
</Tbl>
<Tbl name="FWSC">
  <Row No="0"><DM name="ServiceList" val="TELNET"/><DM name="FilterTarget" val="0"/></Row>
</Tbl>
<Tbl name="PortControl">
  <Row No="3"><DM name="ServiceName" val="TELNET"/><DM name="PortEnable" val="0"/><DM name="PortLANEnable" val="0"/></Row>
</Tbl>
<Tbl name="SuperAdminACL">
  <Row No="0"><DM name="SuperAdminSecurity" val="1"/></Row>
</Tbl>
<Tbl name="UserIF">
  <Row No="0"><DM name="CaptchaEnable" val="1"/></Row>
</Tbl>
<Tbl name="MgtServer">
  <Row No="0"><DM name="Tr069Enable" val="1"/><DM name="PeriodicInformEnable" val="1"/></Row>
</Tbl>
</DB>"""


class TestMultiTierRouterConnection(unittest.TestCase):
    def test_explicit_skip_factory_uses_direct_telnet_only(self):
        fake_session = ("SOCK", lambda c: "OK")
        with patch.object(homeshield.TelnetClient, "create_session", return_value=fake_session) as mock_create, \
             patch.object(homeshield.FactoryModeClient, "negotiate") as mock_fac:
            res = homeshield.get_telnet_session("192.168.1.1", telnet_user="u1", telnet_pass="p1", skip_factory=True)
        self.assertEqual(res, fake_session)
        mock_create.assert_called_once_with(
            "192.168.1.1", "u1", "p1", max_retries=3, allow_default_fallbacks=False
        )
        mock_fac.assert_not_called()

    def test_fallback_to_direct_telnet_when_factory_mode_fails_and_port23_open(self):
        fake_session = ("SOCK", lambda c: "OK")
        with patch.object(homeshield.FactoryModeClient, "negotiate", side_effect=RuntimeError("Authentication rejected")), \
             patch.object(homeshield.TelnetClient, "probe_telnet", return_value=True), \
             patch.object(homeshield.TelnetClient, "create_session", return_value=fake_session) as mock_create:
            res = homeshield.get_telnet_session("192.168.1.1")
        self.assertEqual(res, fake_session)
        mock_create.assert_called_once_with("192.168.1.1", "root", "admin", max_retries=1)

    def test_default_uses_factory_mode_first_for_unrestricted_pon2_shell(self):
        fake_session = ("SOCK", lambda c: "OK")
        with patch.object(homeshield.FactoryModeClient, "negotiate", return_value=(("root", "admin"), "awnfibre", 2)) as mock_fac, \
             patch.object(homeshield.TelnetClient, "create_session", return_value=fake_session) as mock_create:
            res = homeshield.get_telnet_session("192.168.1.1")
        self.assertEqual(res, fake_session)
        mock_fac.assert_called_once()
        mock_create.assert_called_once_with("192.168.1.1", "root", "admin")

    def test_hardened_pon_gives_unlock_config_guidance_on_connection_refused(self):
        with patch.object(homeshield.TelnetClient, "probe_telnet", return_value=False), \
             patch.object(homeshield.FactoryModeClient, "negotiate", return_value=(("root", "admin"), "awnfibre", 2)), \
             patch.object(homeshield.TelnetClient, "create_session", side_effect=ConnectionRefusedError("Connection refused")):
            with self.assertRaises(RuntimeError) as ctx:
                homeshield.get_telnet_session("192.168.1.1")
        self.assertIn("unlock-config", str(ctx.exception))
        self.assertIn("PON_6.0 / PON_7.0+", str(ctx.exception))

    def test_factory_candidate_builder_prepends_custom_and_dedups(self):
        cands = FactoryModeClient.build_credential_candidates([("pon7admin", "secret"), ("admin", "aisadmin")])
        self.assertEqual(cands[0], ("pon7admin", "secret"))
        self.assertEqual(sum(1 for u, _ in cands if u == "admin"), 1)
        self.assertIn(("awnfibre", "fibre@dm!n"), cands)

    def test_empty_telnet_password_is_preserved(self):
        fake_session = ("SOCK", lambda c: "OK")
        with patch.object(homeshield.TelnetClient, "create_session", return_value=fake_session) as mock_create:
            res = homeshield.get_telnet_session("192.168.1.1", telnet_user="root", telnet_pass="", skip_factory=True)
        self.assertEqual(res, fake_session)
        mock_create.assert_called_once_with(
            "192.168.1.1", "root", "", max_retries=3, allow_default_fallbacks=False
        )

        with patch.dict("os.environ", {"HOMESHIELD_TELNET_USER": "root", "HOMESHIELD_TELNET_PASS": "", "HOMESHIELD_NO_FACTORY": "1"}), \
             patch.object(homeshield.TelnetClient, "create_session", return_value=fake_session) as mock_create2:
            res2 = homeshield.get_telnet_session("192.168.1.1")
        self.assertEqual(res2, fake_session)
        mock_create2.assert_called_once_with(
            "192.168.1.1", "root", "", max_retries=3, allow_default_fallbacks=False
        )


class TestZteCryptoCompat(unittest.TestCase):
    def test_roundtrip_inspect_decode_patch_and_reencode(self):
        import hashlib
        import tempfile

        key_str, iv_str = "H6107AV10Key20102021", "ZTE%FN$GponNJ025"
        iv_bytes = ZteCrypto.KNOWN_REAL_IVS[key_str]
        prefix = _make_synthetic_outer_prefix(sig=b"F6107A_PON7\x00", payload_type=5)

        with tempfile.TemporaryDirectory() as tmp:
            bin_in = Path(tmp) / "config.bin"
            bin_out = Path(tmp) / "config_unlocked.bin"
            ZteCrypto.encode_xml(SAMPLE_ZTE_XML, key_str, iv_bytes, prefix, str(bin_in))

            info = ZteCrypto.inspect_header(str(bin_in))
            self.assertTrue(info["little_endian"])
            self.assertEqual(info["payload_type"], 5)
            self.assertEqual(info["signature"], "F6107A_PON7")

            xml, _, matched_key, _, pt, is_le, out_prefix = ZteCrypto.decode_bin(str(bin_in))
            self.assertEqual(matched_key, key_str)
            self.assertEqual(pt, 5)
            self.assertTrue(is_le)

            accounts = ZteCrypto.extract_auth_summary(xml)
            self.assertEqual(len(accounts), 2)
            self.assertEqual(accounts[0]["user"], "awnfibre")

            patched, patches = ZteCrypto.apply_base_unlock_patches(xml)
            self.assertTrue(len(patches) >= 5)
            self.assertIn('<DM name="TS_Enable" val="1"', patched)
            self.assertIn('<DM name="Lan_Enable" val="1"', patched)
            self.assertIn('<DM name="Lan_EnableAfterOlt" val="0"', patched)

            ZteCrypto.encode_xml(patched, matched_key, iv_bytes, out_prefix, str(bin_out))
            xml2, *_ = ZteCrypto.decode_bin(str(bin_out))
            self.assertIn('<DM name="TS_Enable" val="1"', xml2)

    def test_forward_compatible_serial_derived_keypair(self):
        import hashlib
        import tempfile

        sn = "ZTEGC1234567"
        iv_str = "ZTE%FN$GponNJ025"
        iv_bytes = hashlib.sha256(iv_str.encode()).digest()[:16]
        prefix = _make_synthetic_outer_prefix(sig=b"F6107A_V7\x00", payload_type=5)

        with tempfile.TemporaryDirectory() as tmp:
            bin_in = Path(tmp) / "pon7.bin"
            ZteCrypto.encode_xml(SAMPLE_ZTE_XML, sn, iv_bytes, prefix, str(bin_in))

            # Fails without serial/key, succeeds when serial is provided
            with self.assertRaises(RuntimeError) as ctx:
                ZteCrypto.decode_bin(str(bin_in))
            self.assertIn("--serial", str(ctx.exception))

            xml, _, matched_key, *_ = ZteCrypto.decode_bin(str(bin_in), serial=sn)
            self.assertEqual(matched_key, sn)
            self.assertIn("TelnetCfg", xml)

    def test_raw_hex_key_iv_and_big_endian_header_preservation(self):
        import tempfile

        key_hex = "hex:" + ("11" * 16)  # AES-128 raw hex
        iv_hex = "hex:" + ("22" * 16)
        iv_bytes = ZteCrypto.resolve_iv_bytes(iv_hex)

        # Big-endian ZTE_MAGIC outer header
        be_prefix = bytearray()
        be_prefix.extend(struct.pack(">4I", *ZTE_MAGIC))
        be_words = [0] * 28
        be_words[2] = 4
        be_prefix.extend(struct.pack(">28I", *be_words))
        be_prefix.extend(struct.pack(">3I", 0x04030201, 0, 7))
        be_prefix.extend(b"BE_F70\x00")
        p_hdr = [0] * 15
        p_hdr[0] = 0x01020304
        p_hdr[1] = 5
        be_prefix.extend(struct.pack(">15I", *p_hdr))

        with tempfile.TemporaryDirectory() as tmp:
            bin_be = Path(tmp) / "be_pon7.bin"
            total_sz = ZteCrypto.encode_xml(SAMPLE_ZTE_XML, key_hex, iv_bytes, be_prefix, str(bin_be))
            raw = bin_be.read_bytes()
            self.assertEqual(struct.unpack_from(">I", raw, 72)[0], total_sz - 128)
            self.assertFalse(ZteCrypto.detect_endianness(str(bin_be)))

            xml, _, matched_key, _, pt, is_le, _ = ZteCrypto.decode_bin(
                str(bin_be), extra_keypairs=[(key_hex, iv_hex)]
            )
            self.assertEqual(matched_key, key_hex)
            self.assertEqual(pt, 5)
            self.assertFalse(is_le)
            self.assertIn("TelnetCfg", xml)

            # Header without ZTE_MAGIC: offset 72 is not overwritten
            no_magic_prefix = bytearray(b"\xaa" * 140)
            no_magic_prefix.extend(struct.pack(">15I", *p_hdr))
            bin_plain = Path(tmp) / "plain.bin"
            ZteCrypto.encode_xml(SAMPLE_ZTE_XML, key_hex, iv_bytes, no_magic_prefix, str(bin_plain))
            self.assertEqual(bin_plain.read_bytes()[72:76], b"\xaa\xaa\xaa\xaa")

    def test_signatureless_outer_header_env_key_default_iv_and_truncated_file(self):
        import hashlib
        import tempfile

        custom_key = "CustomPON7SecretKey"
        iv_bytes = hashlib.sha256("ZTE%FN$GponNJ025".encode()).digest()[:16]

        # 128-byte LE outer header WITHOUT SIGNATURE_MAGIC block (payload starts at offset 128)
        sigless_prefix = bytearray()
        sigless_prefix.extend(struct.pack(">4I", *ZTE_MAGIC))
        hdr_words = [0] * 28
        hdr_words[2] = 4
        sigless_prefix.extend(struct.pack("<28I", *hdr_words))
        p_hdr = [0] * 15
        p_hdr[0] = 0x01020304
        p_hdr[1] = 4
        sigless_prefix.extend(struct.pack(">15I", *p_hdr))

        with tempfile.TemporaryDirectory() as tmp:
            bin_sigless = Path(tmp) / "sigless.bin"
            ZteCrypto.encode_xml(SAMPLE_ZTE_XML, custom_key, iv_bytes, sigless_prefix, str(bin_sigless))

            with patch.dict("os.environ", {"HOMESHIELD_CONFIG_KEY": custom_key, "HOMESHIELD_CONFIG_IV": ""}):
                xml, sig, matched_key, *_ = ZteCrypto.decode_bin(str(bin_sigless))
            self.assertEqual(sig, b"")
            self.assertEqual(matched_key, custom_key)
            self.assertIn("TelnetCfg", xml)

            bad_bin = Path(tmp) / "truncated.bin"
            bad_bin.write_bytes(b"\x99\x99\x99\x99short")
            info = ZteCrypto.inspect_header(str(bad_bin))
            self.assertIsNone(info["payload_type"])
            self.assertEqual(homeshield.unlock_config_file(str(bad_bin)), 1)

    def test_zte_row_scoped_xml_patching_and_header_validation(self):
        import tempfile

        single_line_xml = (
            '<DB><Tbl name="DevAuthInfo">'
            '<Row No="0"><DM name="ViewName" val="IGD.AU1"/><DM name="User" val="user"/><DM name="Pass" val="secret1"/><DM name="Enable" val="1"/><DM name="Level" val="2"/></Row>'
            '<Row No="1"><DM name="ViewName" val="IGD.AU3"/><DM name="User" val="user3"/><DM name="Pass" val="old3"/><DM name="Enable" val="0"/><DM name="Level" val="2"/></Row>'
            '</Tbl><Tbl name="FWSC">'
            '<Row No="0"><DM name="ServiceList" val="HTTP"/><DM name="FilterTarget" val="0"/></Row>'
            '<Row No="1"><DM name="ServiceList" val="TELNET"/><DM name="FilterTarget" val="0"/></Row>'
            '</Tbl><Tbl name="PortControl">'
            '<Row No="0"><DM name="ServName" val="HTTP"/><DM name="PortEnable" val="0"/></Row>'
            '<Row No="1"><DM name="ServName" val="TELNET"/><DM name="PortEnable" val="0"/><DM name="PortLANEnable" val="0"/></Row>'
            '</Tbl><Tbl name="WLANCfg">'
            '<Row No="0"><DM name="ESSID" val="OldSSID"/></Row>'
            '</Tbl></DB>'
        )
        patched, _ = ZteCrypto.apply_base_unlock_patches(single_line_xml)
        self.assertIn('<Row No="0"><DM name="ViewName" val="IGD.AU1"/><DM name="User" val="user"/><DM name="Pass" val="secret1"/><DM name="Enable" val="1"/><DM name="Level" val="2"/></Row>', patched)
        self.assertIn('<Row No="1"><DM name="ViewName" val="IGD.AU3"/><DM name="User" val="user3"/><DM name="Pass" val="old3"/><DM name="Enable" val="1"/><DM name="Level" val="2"/></Row>', patched)
        self.assertIn('<Row No="0"><DM name="ServiceList" val="HTTP"/><DM name="FilterTarget" val="0"/></Row>', patched)
        self.assertIn('<Row No="1"><DM name="ServiceList" val="TELNET"/><DM name="FilterTarget" val="1"/></Row>', patched)
        self.assertIn('<Row No="0"><DM name="ServName" val="HTTP"/><DM name="PortEnable" val="0"/></Row>', patched)
        self.assertIn('<Row No="1"><DM name="ServName" val="TELNET"/><DM name="PortEnable" val="1"/><DM name="PortLANEnable" val="1"/></Row>', patched)

        built, _ = ZteCrypto.build_profile(single_line_xml, ssid_24g='Test&<"Net>')
        self.assertIn('<DM name="ESSID" val="Test&amp;&lt;&quot;Net&gt;"/>', built)

        with tempfile.TemporaryFile() as f:
            # Magic + 28I outer header with invalid version header[2] == 99
            f.write(struct.pack(">4I", *ZTE_MAGIC))
            f.write(struct.pack(">28I", 0, 0, 99, *([0] * 25)))
            f.seek(0)
            with self.assertRaises(ValueError):
                ZteCrypto.read_header(f, little_endian=False)

    def test_apply_base_unlock_patches_default_lan_only_and_opt_in_remote_admin(self):
        xml = (
            '<DB>'
            '<Tbl name="PortControl">'
            '<Row No="0"><DM name="ServiceName" val="TELNET"/>'
            '<DM name="PortEnable" val="0"/><DM name="PortLANEnable" val="0"/>'
            '<DM val="1" name="PortWANEnable"/></Row>'
            '</Tbl>'
            '<Tbl name="SuperAdminACL">'
            '<Row No="0"><DM name="SuperAdminSecurity" val="1"/>'
            '<DM name="RemoteAccess" val="1"/>'
            '<DM name="RemoteAccessWhitelist" val="0.0.0.0/0"/></Row>'
            '</Tbl>'
            '</DB>'
        )
        lan_only, _ = ZteCrypto.apply_base_unlock_patches(xml)
        self.assertIn('<DM name="RemoteAccess" val="0"/>', lan_only)
        self.assertIn('<DM name="RemoteAccessWhitelist" val="192.168.0.0/16,10.0.0.0/8,172.16.0.0/12"/>', lan_only)
        self.assertNotIn("0.0.0.0/0", lan_only)
        self.assertIn('<DM val="0" name="PortWANEnable"/>', lan_only)
        self.assertIn('<DM name="PortLANEnable" val="1"/>', lan_only)

        opt_in, _ = ZteCrypto.apply_base_unlock_patches(xml, allow_remote_admin=True)
        self.assertIn('<DM name="RemoteAccess" val="1"/>', opt_in)
        self.assertIn("0.0.0.0/0", opt_in)

    def test_encode_xml_0600_permissions_and_decode_bin_bounds_and_crc(self):
        from Crypto.Cipher import AES

        key_str = "H6107AV10Key20102021"
        iv_bytes = ZteCrypto.KNOWN_REAL_IVS[key_str]
        prefix = _make_synthetic_outer_prefix(sig=b"F6107A_SEC\x00", payload_type=4)

        with tempfile.TemporaryDirectory() as tmp:
            bin_path = Path(tmp) / "out.bin"
            ZteCrypto.encode_xml(SAMPLE_ZTE_XML, key_str, iv_bytes, prefix, str(bin_path))
            mode = stat.S_IMODE(os.stat(bin_path).st_mode)
            self.assertEqual(mode, 0o600)

            # Corrupt inner data CRC (dec[20:24]) with valid key/IV and verify ValueError
            raw = bytearray(bin_path.read_bytes())
            hdr_end = len(prefix) + 12
            key_bytes = ZteCrypto.resolve_key_bytes(key_str)
            dec = bytearray(AES.new(key_bytes, AES.MODE_CBC, iv_bytes).decrypt(bytes(raw[hdr_end:])))
            dec[20] ^= 0xFF
            re_enc = AES.new(key_bytes, AES.MODE_CBC, iv_bytes).encrypt(bytes(dec))
            bad_crc_bin = Path(tmp) / "bad_crc.bin"
            bad_crc_bin.write_bytes(bytes(raw[:hdr_end]) + re_enc)
            with self.assertRaises(ValueError):
                ZteCrypto.decode_bin(str(bad_crc_bin))

            # Oversized file (> 16MB) is rejected before reading
            big_bin = Path(tmp) / "big.bin"
            with open(big_bin, "wb") as f:
                f.truncate(MAX_CONFIG_BIN_SIZE + 1)
            with self.assertRaises(ValueError):
                ZteCrypto.decode_bin(str(big_bin))

            # Zip bomb (> 32MB decompressed) is rejected cleanly
            with patch("core.zte_crypto.MAX_DECOMPRESSED_XML_SIZE", 1024):
                bomb_bin = Path(tmp) / "bomb.bin"
                ZteCrypto.encode_xml("<DB>" + ("A" * 4096) + "</DB>", key_str, iv_bytes, prefix, str(bomb_bin))
                with self.assertRaises(ValueError) as ctx:
                    ZteCrypto.decode_bin(str(bomb_bin))
                self.assertIn("safety limit", str(ctx.exception))

    def test_telnet_client_hardening_and_factory_mode_encoding(self):
        for bad_u, bad_p in [("root\nid", "admin"), ("root", "pass\r\n"), ("root\x00", "admin")]:
            with self.assertRaises(ValueError):
                TelnetClient.create_session("192.168.1.1", bad_u, bad_p)

        iac_buf = b"\xff\xfd\x18\xff\xfa\x18\x00VT100\xff\xf0\xff\xf9root@ZTE:~# "
        self.assertEqual(_strip_iac(iac_buf), b"root@ZTE:~# ")

        # Factory mode rejects injection hosts and URL-encodes credentials
        with self.assertRaises(ValueError):
            FactoryModeClient.negotiate("192.168.1.1@evil.com")
        with self.assertRaises(ValueError):
            FactoryModeClient.negotiate("192.168.1.1/bad")

        captured_payloads = []
        with patch("core.factory_mode.requests.Session") as mock_sess_cls:
            sess = MagicMock()
            mock_sess_cls.return_value.__enter__.return_value = sess
            r_sq = MagicMock(status_code=200, text="rand=0")
            r_auth = MagicMock(status_code=200, content=b"")

            def fake_post(url, data=None, timeout=None):
                if isinstance(data, str) and data.startswith("SendSq.gch?"):
                    return r_sq
                if isinstance(data, bytes):
                    captured_payloads.append((url, data))
                return r_auth

            sess.post.side_effect = fake_post
            with patch("core.factory_mode.safe_decrypt", return_value=b"denied"), \
                 patch("core.factory_mode.Random") as mock_rng:
                mock_rng.return_value.randint.return_value = 0
                with self.assertRaises(ValueError):
                    FactoryModeClient.negotiate("::1", max_retries=1, extra_credentials=[("u&x=1", "p@ss!#")])
                with self.assertRaises(RuntimeError):
                    FactoryModeClient.negotiate("::1", max_retries=1, extra_credentials=[("awnfibre", "fibre@dm!n")])
            self.assertTrue(any(url.startswith("http://[::1]:80/") for url, _ in captured_payloads))
            from Crypto.Cipher import AES
            key = bytes((x ^ 0xA5) & 0xFF for x in FactoryModeClient.AES_KEY_POOL_V1[0:24])
            plain = AES.new(key, AES.MODE_ECB).decrypt(captured_payloads[0][1]).rstrip(b"\x00")
            self.assertEqual(plain, b"CheckLoginAuth.gch?version50&user=awnfibre&pass=fibre@dm!n")

    def test_strip_iac_unescapes_and_has_shell_prompt_ignores_trailing_newlines(self):
        # Single-pass RFC 854 state machine: IAC IAC -> 0xFF, SB..IAC IAC..IAC SE skipped
        raw = b"\xff\xfd\x01\xff\xfa\x18\x00\xff\xffVT\xff\xf0hello\xff\xffworld\xff\xf9"
        self.assertEqual(_strip_iac(raw), b"hello\xffworld")

        self.assertTrue(_has_shell_prompt(b"BusyBox\r\nroot@F6107A:~# \t"))
        self.assertTrue(_has_shell_prompt(b"BusyBox\r\n/ # "))
        self.assertFalse(_has_shell_prompt(b"line with #\r\n"))
        self.assertFalse(_has_shell_prompt(b"line with #\r\nmore output"))
        self.assertFalse(_has_shell_prompt(b"Login incorrect\r\nroot@F6107A:~# "))
        self.assertFalse(_has_shell_prompt(b"F6107A login: "))

        # _recv_until raises RuntimeError if max_bytes exceeded
        mock_sock = MagicMock()
        mock_sock.recv.return_value = b"A" * 32
        with self.assertRaises(RuntimeError):
            _recv_until(mock_sock, lambda b: False, timeout=1.0, max_bytes=16)

    def test_telnet_client_ipv6_bracket_stripping_and_retry_sleep_guard(self):
        mock_sock = MagicMock()
        with patch("core.telnet_client.socket.create_connection", return_value=mock_sock) as mock_conn:
            self.assertTrue(TelnetClient.probe_port("[fe80::1]", 23, timeout=0.5))
            mock_conn.assert_called_once_with(("fe80::1", 23), timeout=0.5)
            mock_sock.close.assert_called_once()

        # create_session strips brackets, retries without trailing sleep on last attempt
        with patch("core.telnet_client.socket.create_connection", side_effect=TimeoutError("timed out")) as mock_conn, \
             patch("core.telnet_client.time.sleep") as mock_sleep:
            with self.assertRaises(RuntimeError):
                TelnetClient.create_session("[::1]", "root", "admin", max_retries=2, allow_default_fallbacks=False)
        self.assertEqual(mock_conn.call_count, 2)
        self.assertEqual(mock_conn.call_args_list[0].args[0], ("::1", 23))
        mock_sleep.assert_called_once_with(1.0)

    def test_factory_mode_retries_transient_errors_but_aborts_on_auth_rejection(self):
        with patch("core.factory_mode.requests.Session") as mock_sess_cls, \
             patch("core.factory_mode.time.sleep") as mock_sleep, \
             patch("core.factory_mode.Random") as mock_rng:
            mock_rng.return_value.randint.return_value = 0
            sess = MagicMock()
            mock_sess_cls.return_value.__enter__.return_value = sess

            r_sq = MagicMock(status_code=200, text="rand=0")
            r_503 = MagicMock(status_code=503, content=b"")

            def post_transient(url, data=None, timeout=None):
                if isinstance(data, str) and data.startswith("SendSq.gch?"):
                    return r_sq
                return r_503

            sess.post.side_effect = post_transient
            with self.assertRaises(RuntimeError) as ctx:
                FactoryModeClient.negotiate("192.168.1.1", max_retries=2, extra_credentials=[("u", "p")])
            self.assertIn("after 2 attempts", str(ctx.exception))
            # Sleep called once between attempt 1 and 2 (plus 0.4s per attempt)
            self.assertEqual([c.args[0] for c in mock_sleep.call_args_list], [0.4, 1.0, 0.4])

            # 401/403 is deterministic auth rejection -> no retry sleep (1.0s)
            mock_sleep.reset_mock()
            r_403 = MagicMock(status_code=403, content=b"")

            def post_403(url, data=None, timeout=None):
                if isinstance(data, str) and data.startswith("SendSq.gch?"):
                    return r_sq
                return r_403

            sess.post.side_effect = post_403
            with self.assertRaises(RuntimeError) as ctx2:
                FactoryModeClient.negotiate("192.168.1.1", max_retries=3, extra_credentials=[("u", "p")])
            self.assertIn("Authentication rejected", str(ctx2.exception))
            self.assertEqual([c.args[0] for c in mock_sleep.call_args_list], [0.4])

    def test_get_telnet_session_no_factory_module_and_unlock_iv_requires_key(self):
        with patch.object(homeshield, "FactoryModeClient", None), \
             patch.object(homeshield.TelnetClient, "create_session", side_effect=RuntimeError("bad auth")), \
             patch.object(homeshield.TelnetClient, "probe_telnet", return_value=True) as mock_probe:
            with self.assertRaises(RuntimeError):
                homeshield.get_telnet_session("192.168.1.1", telnet_user="u", telnet_pass="p")
        mock_probe.assert_not_called()

        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "dummy.bin"
            cfg.write_bytes(b"\x00" * 16)
            rc = homeshield.unlock_config_file(str(cfg), iv="ZTE%FN$GponNJ025")
            self.assertEqual(rc, 1)

    def test_multichunk_dynamic_iv_recovery_and_attr_order_agnostic_xml_patching(self):
        from Crypto.Cipher import AES

        key_str = "H6107AV10Key20102021"
        real_iv = b"\x01\x23\x45\x67\x89\xab\xcd\xef\xfe\xdc\xba\x98\x76\x54\x32\x10"
        prefix = _make_synthetic_outer_prefix(sig=b"F6107A_MC\x00", payload_type=4)
        # > 65536 bytes of incompressible-ish/large XML so multiple chunks are created
        rows = "".join(
            f'<Row No="{i}"><DM val="{i:05d}_abcdefghij" name="Item{i}"/></Row>'
            for i in range(1800)
        )
        big_xml = (
            '<DB><Tbl name="TelnetCfg"><Row No="0">'
            '<DM val="0" name="TS_Enable"/><DM val="0" name="Lan_Enable"/>'
            '<DM val="1" name="Lan_EnableAfterOlt"/><DM val="1" name="Wan_Enable"/>'
            '</Row></Tbl>'
            '<Tbl name="PortControl"><Row No="0"><DM name="ServiceName" val="OTHER"/><DM name="Note" val="x"/><!-- val="TELNET" --><DM name="PortEnable" val="0"/></Row></Tbl>'
            '<Tbl name="MultiAP"><Row No="0"><DM val="0" name="ShowWorkMode"/><DM val="0" name="SetRoleEnable"/></Row></Tbl>'
            f'<Tbl name="Big">{rows}</Tbl></DB>'
        )
        self.assertGreater(len(big_xml.encode("utf-8")), ZteCrypto.CHUNK_SIZE)

        patched, _ = ZteCrypto.apply_base_unlock_patches(big_xml)
        self.assertIn('<DM val="1" name="TS_Enable"/>', patched)
        self.assertIn('<DM val="1" name="Lan_Enable"/>', patched)
        self.assertIn('<DM val="0" name="Lan_EnableAfterOlt"/>', patched)
        self.assertIn('<DM val="0" name="Wan_Enable"/>', patched)
        self.assertIn('<DM val="1" name="ShowWorkMode"/>', patched)
        self.assertIn('<DM val="1" name="SetRoleEnable"/>', patched)
        # Comment containing val="TELNET" must not trigger PortControl patch
        self.assertIn('<DM name="PortEnable" val="0"/>', patched)

        with tempfile.TemporaryDirectory() as tmp:
            bin_path = Path(tmp) / "multichunk.bin"
            ZteCrypto.encode_xml(big_xml, key_str, real_iv, prefix, str(bin_path))
            # Verify dynamic IV recovery when KNOWN_REAL_IVS does not have the custom IV
            with patch.dict(ZteCrypto.KNOWN_REAL_IVS, {}, clear=True):
                xml_dec, _, matched_key, recovered_iv, *_ = ZteCrypto.decode_bin(str(bin_path))
            self.assertEqual(matched_key, key_str)
            self.assertEqual(recovered_iv, real_iv)
            self.assertEqual(len(xml_dec), len(big_xml))


if __name__ == "__main__":
    unittest.main()
