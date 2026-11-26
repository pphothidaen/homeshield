"""Tests for backward- and forward-compatible ZTE F6107A PON_2.0 / PON_6.0 / PON_7.0+ support."""

import struct
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import homeshield  # noqa: E402
from core.factory_mode import FactoryModeClient  # noqa: E402
from core.zte_crypto import ZteCrypto, ZTE_MAGIC  # noqa: E402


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
        mock_create.assert_called_once_with("192.168.1.1", "u1", "p1", max_retries=3)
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
        mock_create.assert_called_once_with("192.168.1.1", "root", "", max_retries=3)

        with patch.dict("os.environ", {"HOMESHIELD_TELNET_USER": "root", "HOMESHIELD_TELNET_PASS": "", "HOMESHIELD_NO_FACTORY": "1"}), \
             patch.object(homeshield.TelnetClient, "create_session", return_value=fake_session) as mock_create2:
            res2 = homeshield.get_telnet_session("192.168.1.1")
        self.assertEqual(res2, fake_session)
        mock_create2.assert_called_once_with("192.168.1.1", "root", "", max_retries=3)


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


if __name__ == "__main__":
    unittest.main()
