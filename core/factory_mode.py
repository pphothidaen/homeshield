#!/usr/bin/env python3
"""
ZTE F6107A Factory Mode Challenge-Response Engine.
Handles Protocol v1 and v2 handshakes, dynamic AES key derivation, and authentication.
Compatible with PON_2.0, PON_6.0, and forward-compatible custom credentials for PON_7.0+.
"""

import ipaddress
import os
import re
import time
import requests
from random import Random
from urllib.parse import urlparse, parse_qs
from Crypto.Cipher import AES

_RFC1123_HOST_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_BAD_HOST_CHARS = set("@/\\?#;\"'`$&|")


def _format_http_host(ip: str) -> str:
    """Validate router IP/hostname (reject control/whitespace/authority injection) and bracket IPv6."""
    if not isinstance(ip, str) or not ip or ip.startswith("-") or len(ip) > 253:
        raise ValueError(f"Invalid Factory Mode router address: {ip!r}")
    if any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F or c in _BAD_HOST_CHARS for c in ip):
        raise ValueError(f"Invalid Factory Mode router address: {ip!r}")

    candidate = ip[1:-1] if (ip.startswith("[") and ip.endswith("]")) else ip
    try:
        parsed = ipaddress.ip_address(candidate)
        return f"[{parsed}]" if parsed.version == 6 else str(parsed)
    except ValueError:
        if _RFC1123_HOST_RE.match(ip):
            return ip
        raise ValueError(f"Invalid Factory Mode router address: {ip!r}")

def pad(d, b=16): return d + b'\x00' * (b - len(d) % b)
def unpad(p, b=16):
    if len(p) < b: return p.rstrip(b'\x00')
    return p[:-b] + p[-b:].rstrip(b'\x00')

def safe_decrypt(cipher, data, b=16):
    if not data or len(data) % b != 0:
        return b""
    try:
        return unpad(cipher.decrypt(data), b)
    except Exception:
        return b""

class _AuthRejectedError(RuntimeError):
    """Deterministic credential rejection in Factory Mode (no point retrying)."""


def _parse_re_rand_response(body: bytes):
    """Parse ZTE Protocol V3 `re_rand=<server_rand>&<seed>&<6-byte MAC>` payload."""
    if not isinstance(body, (bytes, bytearray)):
        raise ValueError("re_rand response must be bytes")
    raw = bytes(body)
    idx = raw.find(b"re_rand=")
    if idx == -1:
        raise ValueError(f"Missing re_rand= prefix in response: {raw!r}")
    rest = raw[idx + len(b"re_rand="):]
    parts = rest.split(b"&", 2)
    if len(parts) != 3:
        raise ValueError(f"Malformed re_rand response (expected 3 '&'-separated fields): {raw!r}")
    rand_bytes, seed_bytes, mac_bytes = parts
    try:
        server_rand = int(rand_bytes.decode("ascii").strip())
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"Invalid server_rand in re_rand response: {rand_bytes!r}") from exc
    if not (0 <= server_rand <= 59):
        raise ValueError(f"server_rand out of range (0-59): {server_rand}")
    if not seed_bytes.strip():
        raise ValueError("Empty seed field in re_rand response")
    if len(mac_bytes) < 6:
        raise ValueError(f"Truncated MAC in re_rand response ({len(mac_bytes)} bytes, expected >= 6)")
    return server_rand, mac_bytes[:6]


class FactoryModeClient:
    AES_KEY_POOL_V1 = [
        0x7B, 0x56, 0xB0, 0xF7, 0xDA, 0x0E, 0x68, 0x52, 0xC8, 0x19,
        0xF3, 0x2B, 0x84, 0x90, 0x79, 0xE5, 0x62, 0xF8, 0xEA, 0xD2,
        0x64, 0x93, 0x87, 0xDF, 0x73, 0xD7, 0xFB, 0xCC, 0xAA, 0xFE,
        0x75, 0x43, 0x1C, 0x29, 0xDF, 0x4C, 0x52, 0x2C, 0x6E, 0x7B,
        0x45, 0x3D, 0x1F, 0xF1, 0xDE, 0xBC, 0x27, 0x85, 0x8A, 0x45,
        0x91, 0xBE, 0x38, 0x13, 0xDE, 0x67, 0x32, 0x08, 0x54, 0x11,
        0x75, 0xF4, 0xD3, 0xB4, 0xA4, 0xB3, 0x12, 0x86, 0x67, 0x23,
        0x99, 0x4C, 0x61, 0x7F, 0xB1, 0xD2, 0x30, 0xDF, 0x47, 0xF1,
        0x76, 0x93, 0xA3, 0x8C, 0x95, 0xD3, 0x59, 0xBF, 0x87, 0x8E,
        0xF3, 0xB3, 0xE4, 0x76, 0x49, 0x88
    ]

    AES_KEY_POOL_V2 = [
        0x8C, 0x23, 0x65, 0xD1, 0xFC, 0x32, 0x45, 0x37, 0x11, 0x28,
        0x71, 0x63, 0x07, 0x20, 0x69, 0x14, 0x73, 0xE7, 0xD4, 0x53,
        0x13, 0x24, 0x36, 0xC2, 0xB5, 0xE1, 0xFC, 0xCF, 0x8A, 0x9A,
        0x41, 0x89, 0x3C, 0x49, 0xCF, 0x5C, 0x72, 0x8C, 0x9E, 0xEB,
        0x75, 0x0D, 0x3F, 0xD1, 0xFE, 0xCC, 0x57, 0x65, 0x7A, 0x35,
        0x21, 0x3E, 0x68, 0x53, 0x7E, 0x97, 0x02, 0x48, 0x74, 0x71,
        0x95, 0x34, 0x53, 0x84, 0xB4, 0xC3, 0xE2, 0xD6, 0x27, 0x3D,
        0xE6, 0x5D, 0x72, 0x9C, 0xBC, 0x3D, 0x03, 0xFD, 0x76, 0xC1,
        0x9C, 0x25, 0xA8, 0x92, 0x47, 0xE4, 0x18, 0x0F, 0x24, 0x3F,
        0x4F, 0x67, 0xEC, 0x97, 0xF4, 0x99
    ]

    CREDENTIAL_CANDIDATES = [
        ("awnfibre", "fibre@dm!n"),
        ("admin", "aisadmin"),
        ("factorymode", "nE%jA@5b"),
    ]

    @classmethod
    def build_credential_candidates(cls, extra_credentials=None):
        """Returns deduplicated (user, pass) candidates prioritizing explicit overrides and env vars."""
        candidates = []
        if extra_credentials:
            for item in extra_credentials:
                if item and len(item) == 2 and item[0] and item[1] is not None:
                    pair = (str(item[0]), str(item[1]))
                    if pair not in candidates:
                        candidates.append(pair)
        env_u = os.getenv("HOMESHIELD_FACTORY_USER", "").strip()
        env_p = os.getenv("HOMESHIELD_FACTORY_PASS")
        if env_u and env_p is not None and (env_u, env_p) not in candidates:
            candidates.append((env_u, env_p))
        for pair in cls.CREDENTIAL_CANDIDATES:
            if pair not in candidates:
                candidates.append(pair)
        return candidates

    @classmethod
    def negotiate(cls, ip="192.168.1.1", port=80, timeout=5, max_retries=3, extra_credentials=None):
        """Performs full Factory Mode negotiation and returns (username, password), matched_user, proto_version."""
        host = _format_http_host(ip)
        if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
            raise ValueError(f"Invalid Factory Mode port: {port!r}")
        base_url = f"http://{host}:{port}"

        candidates = cls.build_credential_candidates(extra_credentials)
        for user, pwd in candidates:
            if any(ch in user or ch in pwd for ch in ("&", "\r", "\n", "\x00")):
                raise ValueError("Factory Mode credentials cannot contain '&' or control characters")
        last_err = None
        for attempt in range(1, max_retries + 1):
            with requests.Session() as session:
                try:
                    try: session.post(f"{base_url}/webFac", data='SendSq.gch', timeout=2)
                    except Exception: pass

                    try: session.post(f"{base_url}/webFac", data='RequestFactoryMode.gch', timeout=2)
                    except Exception: pass

                    time.sleep(0.4)

                    rand = Random().randint(0, 59)
                    resp = session.post(f"{base_url}/webFac", data=f'SendSq.gch?rand={rand}\r\n', timeout=timeout)
                    if resp.status_code != 200:
                        raise RuntimeError(f"SendSq rejected with status {resp.status_code}")

                    raw_body = (
                        bytes(resp.content)
                        if isinstance(getattr(resp, "content", None), (bytes, bytearray))
                        else (resp.text or "").encode("latin-1", errors="replace")
                    )

                    if b"re_rand=" in raw_body:
                        newrand, _server_mac = _parse_re_rand_response(raw_body)
                        index = ((0x1000193 * rand) & 0x3F ^ newrand) % 60
                        key_pool = cls.AES_KEY_POOL_V2
                        proto_ver = 3
                    elif "newrand=" in resp.text:
                        newrand = int(resp.text.split("newrand=", 1)[1].strip().split()[0])
                        index = ((0x1000193 * rand) & 0x3F ^ newrand) % 60
                        key_pool = cls.AES_KEY_POOL_V2
                        proto_ver = 2
                    else:
                        index = rand
                        key_pool = cls.AES_KEY_POOL_V1
                        proto_ver = 1

                    key = bytes(map(lambda x: (x ^ 0xA5) & 0xFF, key_pool[index:index+24]))
                    cipher = AES.new(key, AES.MODE_ECB)

                    if proto_ver == 2:
                        session.post(f"{base_url}/webFacEntry",
                                     data=cipher.encrypt(pad(b'SendInfo.gch?info=6|')), timeout=timeout)
                    elif proto_ver == 3:
                        try:
                            session.post(f"{base_url}/webFacEntry",
                                         data=cipher.encrypt(pad(b'SendInfo.gch?info=6|')), timeout=timeout)
                        except Exception:
                            pass

                    authenticated = False
                    used_user = ""
                    saw_response = False
                    for user, pwd in candidates:
                        payload = f'CheckLoginAuth.gch?version50&user={user}&pass={pwd}'.encode()
                        try:
                            r = session.post(f"{base_url}/webFacEntry",
                                             data=cipher.encrypt(pad(payload)), timeout=timeout)
                            if r.status_code == 200:
                                dec = safe_decrypt(cipher, r.content)
                                if dec:
                                    saw_response = True
                                if b'FactoryMode.gch' in dec:
                                    authenticated = True
                                    used_user = user
                                    break
                            elif r.status_code in (401, 403):
                                saw_response = True
                        except Exception:
                            continue

                    if not authenticated:
                        if saw_response:
                            prefix = "PON_7.0 Protocol V3 (re_rand=) " if proto_ver == 3 else ""
                            raise _AuthRejectedError(
                                f"{prefix}Authentication rejected for all candidate credentials. "
                                "If this router runs hardened firmware (e.g. F6107A PON_7.0+): "
                                "(1) pass --factory-user / --factory-pass if known, "
                                "(2) unlock Telnet via Web UI backup using `python3 homeshield.py unlock-config --config config.bin`, or "
                                "(3) pass --no-factory --telnet-user <user> --telnet-pass <pass> if Telnet port 23 is already open."
                            )
                        if proto_ver == 3:
                            raise RuntimeError(
                                "PON_7.0 Protocol V3 (re_rand=) detected, but /webFacEntry dropped or rejected the session. "
                                "Unlock Telnet via Web UI backup using `python3 homeshield.py unlock-config --config config.bin` "
                                "or pass `--no-factory --telnet-user <user> --telnet-pass <pass>` if Telnet port 23 is already open."
                            )
                        raise RuntimeError("No valid response received during Factory Mode CheckLoginAuth")

                    # Request credentials (Try modes: 2, 3, 1, 0)
                    for m in [2, 3, 1, 0]:
                        payload = f'FactoryMode.gch?mode={m}&user=notused'.encode()
                        try:
                            r = session.post(f"{base_url}/webFacEntry",
                                             data=cipher.encrypt(pad(payload)), timeout=timeout)
                            if r.status_code == 200:
                                dec = safe_decrypt(cipher, r.content).decode('ascii', errors='replace').rstrip('\x00')
                                if "user=" in dec and "pass=" in dec:
                                    q = dec.split("?", 1)[1] if "?" in dec else urlparse(dec).query or dec
                                    parsed = parse_qs(q, keep_blank_values=True)
                                    if "user" in parsed and "pass" in parsed:
                                        return (parsed['user'][0], parsed['pass'][0]), used_user, proto_ver
                        except Exception:
                            continue

                    raise RuntimeError("Failed to obtain Telnet credentials from FactoryMode.")
                except _AuthRejectedError as e:
                    last_err = e
                    break
                except Exception as e:
                    last_err = e
                    if attempt < max_retries:
                        time.sleep(1.0)

        raise RuntimeError(f"Factory Mode negotiation failed after {max_retries} attempts: {last_err}")
