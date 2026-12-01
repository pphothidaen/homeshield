"""
HomeShield Smart TV Manager
Integrates CleanYourTV knowledge and ADB debloating into HomeShield.
Features:
- Decoupled 2-layer architecture (0-hop direct ADB, router zero noise discovery)
- Safe-by-design package debloating (pm disable-user only, no uninstalls)
- Protected package allowlist (never touch SystemUI, Settings, WiFi, HDMI, Launcher)
- Automated pre-execution snapshot and standalone rollback script generation
- Online upstream facts fetching from CleanYourTV repository with local caching
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

# Upstream CleanYourTV facts source
CLEANYOURTV_FACTS_URL = (
    "https://raw.githubusercontent.com/udhaykumarbala/cleanyourtv-app/main/"
    "core/spec/src/main/resources/tv/cleanyour/core/spec/facts.tsv"
)

# Project paths
PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = PROJECT_ROOT / "config"
CACHE_FILE = CONFIG_DIR / "cleanyourtv_facts.tsv"
BACKUP_DIR = PROJECT_ROOT / "backups"

# Critical System Packages that MUST NEVER be disabled
PROTECTED_PACKAGES: Set[str] = {
    # Core Android OS & Framework
    "android",
    "com.android.systemui",
    "com.android.settings",
    "com.android.tv.settings",
    "com.android.vending",
    "com.google.android.gms",
    "com.google.android.gsf",
    "com.android.packageinstaller",
    "com.google.android.packageinstaller",
    "com.android.providers.settings",
    "com.android.providers.media",
    "com.android.bluetooth",
    "com.android.keyguard",
    "com.android.externalstorage",
    "com.android.inputmethod.latin",
    "com.google.android.inputmethod.latin",
    "com.android.server.telecom",
    # TV Display, HDMI, Input, Audio
    "com.google.android.tungsten.setupwraith",
    "com.android.tv.frameworkpackagestubs",
    # Stock Home Launchers (Preserved for 100% stability)
    "com.google.android.tvlauncher",
    "com.google.android.leanbacklauncher",
    "com.google.android.apps.tv.launcherx",
    "com.amazon.firehomestarter",
    "com.amazon.tv.launcher",
    # Critical Wireless / Connectivity
    "com.android.networkstack",
    "com.google.android.networkstack",
    # Smartphone / Tablet Core & OEM Launchers
    "com.android.phone",
    "com.android.dialer",
    "com.android.contacts",
    "com.android.mms",
    "com.android.providers.telephony",
    "com.android.wifi.resources",
    "com.miui.home",
    "com.sec.android.app.launcher",
    "com.huawei.android.launcher",
    "com.oppo.launcher",
    # System shell, WebView, permissions, TV EPG provider & captive portal
    "com.android.shell",
    "com.android.webview",
    "com.google.android.webview",
    "com.android.permissioncontroller",
    "com.google.android.permissioncontroller",
    "com.android.providers.tv",
    "com.android.captiveportallogin",
}

_PKG_NAME_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)*\Z")
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\^_]")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

MAX_FACTS_BYTES = 4 * 1024 * 1024
MIN_VALID_FACTS_COUNT = 10

_ALLOWED_DISCOVERY_NETS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
)
_SNAPSHOT_TS_RE = re.compile(r"^\d{8}_\d{6}(?:_\d+)?\.json$")


def _is_allowed_discovery_ip(parsed_ip) -> bool:
    """Allow only RFC1918, IPv4 link-local, and IPv6 ULA/link-local addresses."""
    if (
        parsed_ip.is_unspecified
        or parsed_ip.is_loopback
        or parsed_ip.is_multicast
        or parsed_ip.is_reserved
        or str(parsed_ip) == "255.255.255.255"
    ):
        return False
    return any(parsed_ip in net for net in _ALLOWED_DISCOVERY_NETS if parsed_ip.version == net.version)


def _sanitize_terminal_text(text: str) -> str:
    """Strip ANSI escape sequences and ASCII/C1 control characters from untrusted strings."""
    cleaned = _ANSI_ESCAPE_RE.sub("", text or "")
    return _CONTROL_CHARS_RE.sub("", cleaned).strip()


def _atomic_write_text(path: Path, content: str, mode: int) -> None:
    """Atomically write text file via temp file + os.replace with explicit permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        try:
            f = os.fdopen(fd, "w", encoding="utf-8")
        except Exception:
            os.close(fd)
            raise
        with f:
            f.write(content)
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _parse_facts_tsv(raw_text: str) -> Dict[str, Dict[str, str]]:
    """Parse CleanYourTV TSV lines into package -> metadata dict."""
    parsed: Dict[str, Dict[str, str]] = {}
    for line in raw_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) >= 4:
            pkg, name, desc, cat = parts[0].strip(), parts[1].strip(), parts[2].strip(), parts[3].strip()
            if pkg:
                parsed[pkg] = {
                    "name": name,
                    "description": desc,
                    "category": cat,
                }
    return parsed


def _validate_package_name(pkg: str) -> str:
    """Validate Android package name to block ADB/shell metacharacter injection."""
    if not pkg or not _PKG_NAME_RE.match(pkg):
        raise ValueError(f"Invalid Android package name: {pkg!r}")
    return pkg


def _validate_tv_target(tv_ip: str) -> Tuple[str, str, str]:
    """Validate IP/host[:port] and return (host_ip, adb_target, safe_file_tag)."""
    raw = (tv_ip or "").strip()
    if (
        not raw
        or raw.startswith("-")
        or any(
            c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F or c in "/;|$`\"'\\&%"
            for c in raw
        )
    ):
        raise ValueError(f"Invalid TV target address: {tv_ip!r}")

    host = raw
    port: Optional[int] = None

    if raw.startswith("["):
        end_bracket = raw.find("]")
        if end_bracket == -1:
            raise ValueError(f"Invalid IPv6 TV target: {tv_ip!r}")
        host = raw[1:end_bracket]
        rest = raw[end_bracket + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise ValueError(f"Invalid TV target port syntax: {tv_ip!r}")
            port_str = rest[1:]
            if not port_str.isdigit() or not (1 <= int(port_str) <= 65535):
                raise ValueError(f"Invalid TV target port: {tv_ip!r}")
            port = int(port_str)
    else:
        try:
            ipaddress.ip_address(raw)
        except ValueError:
            if ":" not in raw:
                raise ValueError(f"Invalid TV IP address: {tv_ip!r}")
            maybe_host, port_str = raw.rsplit(":", 1)
            if not port_str.isdigit() or not (1 <= int(port_str) <= 65535):
                raise ValueError(f"Invalid TV target port: {tv_ip!r}")
            host = maybe_host
            port = int(port_str)

    try:
        parsed_ip = ipaddress.ip_address(host)
    except ValueError as e:
        raise ValueError(f"Invalid TV IP address: {tv_ip!r}") from e

    effective_port = port if port is not None else 5555
    if parsed_ip.version == 6:
        adb_target = f"[{parsed_ip}]:{effective_port}"
    else:
        adb_target = f"{parsed_ip}:{effective_port}"

    safe_ip = str(parsed_ip).replace(".", "_").replace(":", "_")
    if effective_port != 5555:
        safe_ip = f"{safe_ip}_{effective_port}"
    return str(parsed_ip), adb_target, safe_ip

# Target categories to disable in Safe Debloat Mode
SAFE_DISABLE_CATEGORIES = {"ads", "tracking", "preloads", "brand", "demo"}

# Universal Device Hostname / Vendor Identifiers for Router Lease Matching (TV, Phone, Camera, Speaker)
TV_KEYWORDS = [
    "tv", "box", "stick", "mibox", "playbox", "trueid", "bravia", "sony",
    "tcl", "xiaomi", "mitv", "redmi", "poco", "hisense", "shield", "firetv",
    "firestick", "roku", "chromecast", "google-tv", "androidtv", "smarttv",
    "vestel", "haier", "skyworth", "changhong", "panasonic", "philips", "sharp",
    "toshiba", "lg", "samsung", "galaxy", "huawei", "honor", "oppo", "vivo",
    "realme", "oneplus", "formuler", "mecool", "reolink", "dahua", "hikvision",
    "arlo", "ezviz", "echo", "alexa", "nest", "homehub", "tuya",
]

BUILTIN_DEVICE_TELEMETRY_FACTS: Dict[str, Dict[str, str]] = {
    "com.miui.analytics": {"name": "MIUI Analytics", "description": "Xiaomi background usage & ad telemetry service", "category": "tracking"},
    "com.miui.msa.global": {"name": "MIUI System Ads", "description": "Xiaomi system-wide ad serving daemon (MSA)", "category": "ads"},
    "com.xiaomi.joyose": {"name": "Xiaomi Joyose", "description": "Xiaomi cloud gaming/device telemetry & ad service", "category": "tracking"},
    "com.samsung.android.da.daagent": {"name": "Samsung Diagnostic Agent", "description": "Samsung device analytics & diagnostic uploader", "category": "tracking"},
    "com.samsung.android.rubin.app": {"name": "Samsung Customization Service", "description": "Samsung cross-app behavioral profiling service", "category": "tracking"},
    "com.huawei.bd": {"name": "Huawei BigData", "description": "Huawei/Honor HiAnalytics background telemetry reporter", "category": "tracking"},
    "com.facebook.system": {"name": "Meta App Installer", "description": "Preloaded Meta system telemetry & silent installer", "category": "preloads"},
    "com.facebook.appmanager": {"name": "Meta App Manager", "description": "Preloaded Meta background update & telemetry agent", "category": "preloads"},
    "com.facebook.services": {"name": "Meta Services", "description": "Preloaded Meta background analytics helper", "category": "preloads"},
}


class TVManager:
    """Manages Smart TV discovery, package analysis, and safe ADB debloating."""

    def __init__(self, cache_path: Optional[Path] = None, backup_dir: Optional[Path] = None):
        self.cache_file = cache_path or CACHE_FILE
        self.backup_dir = backup_dir or BACKUP_DIR
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self.facts: Dict[str, Dict[str, str]] = {}

    def fetch_facts(self, force_refresh: bool = False) -> Dict[str, Dict[str, str]]:
        """
        Fetch CleanYourTV package facts from upstream GitHub or local cache.
        Returns a mapping: package_name -> {name, description, category}
        """
        if force_refresh or not self.cache_file.exists():
            try:
                parsed_url = urllib.parse.urlparse(CLEANYOURTV_FACTS_URL)
                if parsed_url.scheme.lower() not in ("http", "https"):
                    raise ValueError(f"Unsupported facts URL scheme: {parsed_url.scheme!r}")
                req = urllib.request.Request(
                    CLEANYOURTV_FACTS_URL,
                    headers={"User-Agent": "HomeShield-TVManager/1.0"},
                )
                with urllib.request.urlopen(req, timeout=8) as response:
                    final_url = response.geturl() if hasattr(response, "geturl") else CLEANYOURTV_FACTS_URL
                    if isinstance(final_url, str) and final_url:
                        final_scheme = urllib.parse.urlparse(final_url).scheme.lower()
                        if final_scheme not in ("http", "https"):
                            raise ValueError(f"Unsupported redirected facts URL scheme: {final_scheme!r}")
                    raw_bytes = response.read(MAX_FACTS_BYTES + 1)
                if len(raw_bytes) > MAX_FACTS_BYTES:
                    raise ValueError(f"Facts payload exceeds {MAX_FACTS_BYTES} byte limit")
                raw_text = raw_bytes.decode("utf-8")
                parsed_facts = _parse_facts_tsv(raw_text)
                if len(parsed_facts) < MIN_VALID_FACTS_COUNT:
                    raise ValueError(
                        f"Fetched facts payload too small ({len(parsed_facts)} entries < {MIN_VALID_FACTS_COUNT})"
                    )
                _atomic_write_text(self.cache_file, raw_text, 0o644)
                self.facts = parsed_facts
                return self.facts
            except Exception as e:
                print(f"[warn] Failed to refresh TV facts from upstream: {e}", file=sys.stderr)
                if self.cache_file.exists():
                    raw_text = self.cache_file.read_text(encoding="utf-8")
                else:
                    raw_text = ""
        else:
            raw_text = self.cache_file.read_text(encoding="utf-8")

        self.facts = _parse_facts_tsv(raw_text)
        return self.facts

    @staticmethod
    def is_port_open(ip: str, port: int = 5555, timeout: float = 1.0) -> bool:
        """Check if target TCP port is open."""
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return True
        except (socket.timeout, ConnectionRefusedError, OSError):
            return False

    def discover_tvs_from_router(
        self,
        router_ip: str = "192.168.1.1",
        session_factory: Optional[Callable[[str], Tuple[Any, Callable[[str], str]]]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Query DHCP lease tables and ARP on router via Telnet (Zero Noise discovery).
        Then test port 5555 concurrently on candidate private/link-local devices.
        """
        try:
            if session_factory is not None:
                sock, run_cmd = session_factory(router_ip)
            else:
                from core.factory_mode import FactoryModeClient
                from core.telnet_client import TelnetClient
                (u, p), _, _ = FactoryModeClient.negotiate(router_ip)
                sock, run_cmd = TelnetClient.create_session(router_ip, u, p)
        except Exception as exc:
            print(f"[warn] Router discovery connection to {router_ip} failed: {exc}", file=sys.stderr)
            return []

        leases_output = ""
        try:
            # Check standard embedded router DHCP lease & ARP locations
            cmd = (
                "cat /tmp/dhcp.leases 2>/dev/null || "
                "cat /var/lib/misc/dnsmasq.leases 2>/dev/null || "
                "cat /var/tmp/dnsmasq.leases 2>/dev/null || "
                "cat /proc/net/arp 2>/dev/null"
            )
            leases_output = run_cmd(cmd)
        except Exception as exc:
            print(f"[warn] Router discovery command on {router_ip} failed: {exc}", file=sys.stderr)
            return []
        finally:
            sock.close()

        candidates: List[Dict[str, Any]] = []
        seen_ips: Set[str] = set()

        for line in leases_output.splitlines():
            line = line.strip()
            if not line or line.startswith("IP address"):
                continue

            parts = line.split()
            ip_match = None
            mac_match = None
            hostname = ""

            # Check dnsmasq.leases format: epoch mac ip hostname client-id
            # or /proc/net/arp: IP type flags MAC mask device
            for token in parts:
                if re.match(r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$", token):
                    mac_match = token.lower()
                elif ip_match is None:
                    try:
                        ipaddress.ip_address(token)
                        ip_match = token
                    except ValueError:
                        pass

            if len(parts) >= 4 and parts[3] != "*" and not re.match(r"^([0-9A-Fa-f]{2}[:-]){5}", parts[3]):
                hostname = _sanitize_terminal_text(parts[3])

            if not ip_match or ip_match in seen_ips:
                continue
            try:
                parsed_ip = ipaddress.ip_address(ip_match)
                if not _is_allowed_discovery_ip(parsed_ip):
                    continue
            except ValueError:
                continue
            if mac_match == "00:00:00:00:00:00":
                continue
            seen_ips.add(ip_match)

            lower_host = hostname.lower()
            is_candidate = any(kw in lower_host for kw in TV_KEYWORDS)
            candidates.append({
                "ip": ip_match,
                "mac": mac_match or "unknown",
                "hostname": hostname or "(unnamed)",
                "is_candidate": is_candidate,
            })

        if not candidates:
            return []

        devices: List[Dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=32) as pool:
            adb_results = list(pool.map(lambda c: self.is_port_open(c["ip"], 5555, 0.8), candidates))

        for c, adb_active in zip(candidates, adb_results):
            if adb_active or c["is_candidate"]:
                devices.append({
                    "ip": c["ip"],
                    "mac": c["mac"],
                    "hostname": c["hostname"],
                    "adb_ready": adb_active,
                    "is_tv_candidate": c["is_candidate"],
                })

        return devices

    @staticmethod
    def _run_adb(args: List[str], timeout: int = 15) -> Tuple[int, str]:
        """Execute local ADB command."""
        adb_bin = shutil.which("adb") or "adb"
        cmd = [adb_bin] + args
        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout
            )
            return res.returncode, res.stdout + res.stderr
        except subprocess.TimeoutExpired:
            return -1, "ADB command timed out"
        except FileNotFoundError:
            return -1, "adb executable not found on host system"

    def connect_tv(self, tv_ip: str) -> Tuple[bool, str]:
        """
        Connect to Android TV over network ADB with authorization checking.
        Returns: (success: bool, message: str)
        """
        try:
            _, target, _ = _validate_tv_target(tv_ip)
        except ValueError as e:
            return False, str(e)

        code, out = self._run_adb(["connect", target], timeout=8)
        if code == 0 and ("connected to" in out or "already connected" in out):
            # Check device authorization status using exact device target token matching
            dev_code, dev_out = self._run_adb(["devices"], timeout=5)
            if dev_code != 0:
                return False, f"Failed to verify ADB device authorization: {dev_out.strip() or f'exit {dev_code}'}"
            for line in dev_out.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("*") or stripped.lower().startswith("list of devices"):
                    continue
                parts = stripped.split()
                if len(parts) < 2:
                    continue
                serial, state = parts[0], parts[1]
                if serial == target:
                    if state == "unauthorized":
                        return False, "Device is unauthorized. Please look at your TV screen and select 'Always allow from this computer'."
                    if state == "offline":
                        return False, f"Device {target} is offline. Verify network connectivity and USB/Network debugging on the device."
                    if state == "device":
                        return True, "Connected and authorized"
                    return False, f"Device {target} is in unexpected state: {state}"
            return False, f"Device {target} not found in adb devices output"
        return False, out.strip() or "Connection timed out"

    def verify_is_tv(self, tv_ip: str) -> Tuple[bool, str]:
        """
        Verify that connected device is truly an Android/Google TV (not phone/tablet).
        Checks getprop ro.build.characteristics and ro.product.model.
        """
        try:
            _, target, _ = _validate_tv_target(tv_ip)
        except ValueError as e:
            return False, str(e)

        _, chars = self._run_adb(["-s", target, "shell", "getprop", "ro.build.characteristics"], timeout=5)
        _, model = self._run_adb(["-s", target, "shell", "getprop", "ro.product.model"], timeout=5)
        chars = _sanitize_terminal_text(chars).lower()
        model = _sanitize_terminal_text(model)

        is_tv = "tv" in chars or "leanback" in chars or any(kw in model.lower() for kw in TV_KEYWORDS)
        info = f"Model: {model or 'Unknown'}, Characteristics: {chars or 'standard'}"
        return is_tv, info

    def get_installed_packages(self, tv_ip: str) -> Tuple[List[str], List[str]]:
        """
        Retrieve list of all packages and disabled packages.
        Returns: (all_packages, disabled_packages)
        """
        _, target, _ = _validate_tv_target(tv_ip)
        # All packages
        all_code, all_out = self._run_adb(["-s", target, "shell", "pm", "list", "packages"])
        if all_code != 0 or all_out.strip().startswith("error:"):
            raise RuntimeError(f"Failed to query packages on {target}: {all_out.strip() or f'exit {all_code}'}")
        all_pkgs = [
            line.replace("package:", "").strip()
            for line in all_out.splitlines()
            if line.startswith("package:")
        ]

        # Disabled packages
        dis_code, dis_out = self._run_adb(["-s", target, "shell", "pm", "list", "packages", "-d"])
        if dis_code != 0 or dis_out.strip().startswith("error:"):
            raise RuntimeError(f"Failed to query disabled packages on {target}: {dis_out.strip() or f'exit {dis_code}'}")
        dis_pkgs = [
            line.replace("package:", "").strip()
            for line in dis_out.splitlines()
            if line.startswith("package:")
        ]
        return sorted(all_pkgs), sorted(dis_pkgs)

    def analyze_packages(self, tv_ip: str) -> Dict[str, Any]:
        """
        Analyze TV installed packages against CleanYourTV facts.
        Categorizes each package and marks action (DISABLE, KEEP, PROTECTED).
        """
        if not self.facts:
            self.fetch_facts()

        all_pkgs, disabled_pkgs = self.get_installed_packages(tv_ip)

        results = {
            "tv_ip": tv_ip,
            "total_packages": len(all_pkgs),
            "currently_disabled": len(disabled_pkgs),
            "to_disable": [],
            "protected": [],
            "safe_keep": [],
            "summary_by_category": {}
        }

        for pkg in all_pkgs:
            is_already_disabled = pkg in disabled_pkgs

            if pkg in PROTECTED_PACKAGES:
                results["protected"].append({
                    "package": pkg,
                    "reason": "Critical System / Launcher Component"
                })
                continue

            fact = self.facts.get(pkg) or BUILTIN_DEVICE_TELEMETRY_FACTS.get(pkg)
            if fact:
                cat = fact.get("category", "other")
                name = fact.get("name", pkg)
                desc = fact.get("description", "")

                results["summary_by_category"][cat] = results["summary_by_category"].get(cat, 0) + 1

                if cat in SAFE_DISABLE_CATEGORIES:
                    results["to_disable"].append({
                        "package": pkg,
                        "name": name,
                        "category": cat,
                        "description": desc,
                        "already_disabled": is_already_disabled
                    })
                else:
                    results["safe_keep"].append({
                        "package": pkg,
                        "name": name,
                        "category": cat,
                        "description": desc
                    })
            else:
                # Uncatalogued package: keep safe
                results["safe_keep"].append({
                    "package": pkg,
                    "name": pkg,
                    "category": "user/uncatalogued",
                    "description": "Not in ad/telemetry database"
                })

        return results

    def _write_snapshot_json(
        self,
        snapshot_file: Path,
        host_ip: str,
        timestamp: str,
        all_pkgs: List[str],
        disabled_pkgs: List[str],
        newly_disabled: List[str],
    ) -> None:
        snapshot_data = {
            "tv_ip": host_ip,
            "timestamp": timestamp,
            "all_packages": all_pkgs,
            "originally_disabled": disabled_pkgs,
            "newly_disabled": newly_disabled,
        }
        _atomic_write_text(snapshot_file, json.dumps(snapshot_data, indent=2), 0o600)

    def _next_snapshot_timestamp(self, safe_ip: str) -> str:
        """Generate a collision-free snapshot timestamp matching _SNAPSHOT_TS_RE."""
        now = datetime.now()
        base_sec = now.strftime("%Y%m%d_%H%M%S")
        usec = now.microsecond
        while True:
            ts = f"{base_sec}_{usec:06d}"
            snap_candidate = self.backup_dir / f"tv_snapshot_{safe_ip}_{ts}.json"
            sh_candidate = self.backup_dir / f"restore_{safe_ip}_{ts}.sh"
            if not snap_candidate.exists() and not sh_candidate.exists():
                return ts
            usec += 1

    def create_snapshot_and_rollback_script(
        self,
        tv_ip: str,
        all_pkgs: List[str],
        disabled_pkgs: List[str],
        target_disable: List[str],
        snapshot_file: Optional[Path] = None,
        restore_sh_file: Optional[Path] = None,
        timestamp: Optional[str] = None,
    ) -> Tuple[Path, Path]:
        """
        Create snapshot JSON (0600) and standalone bash/sh rollback script (0700).
        """
        host_ip, adb_target, safe_ip = _validate_tv_target(tv_ip)
        validated_targets = [_validate_package_name(pkg) for pkg in target_disable]

        ts = timestamp or self._next_snapshot_timestamp(safe_ip)
        snap_path = snapshot_file or (self.backup_dir / f"tv_snapshot_{safe_ip}_{ts}.json")
        sh_path = restore_sh_file or (self.backup_dir / f"restore_{safe_ip}_{ts}.sh")

        self._write_snapshot_json(snap_path, host_ip, ts, all_pkgs, disabled_pkgs, validated_targets)

        # Standalone POSIX sh rollback script
        restore_content = [
            "#!/bin/sh",
            f"# Standalone Rollback Script for Smart TV at {host_ip}",
            f"# Generated by HomeShield on {ts}",
            "# Usage: sh restore.sh [TV_IP[:PORT]]",
            "",
            f'RAW_TARGET="${{1:-{adb_target}}}"',
            'case "$RAW_TARGET" in',
            '    \\[*\\]:*) TV_TARGET="$RAW_TARGET" ;;',
            '    \\[*\\]) TV_TARGET="${RAW_TARGET}:5555" ;;',
            '    *:*:*) TV_TARGET="[${RAW_TARGET}]:5555" ;;',
            '    *:*) TV_TARGET="$RAW_TARGET" ;;',
            '    *) TV_TARGET="${RAW_TARGET}:5555" ;;',
            'esac',
            'echo "Connecting to ${TV_TARGET}..."',
            'adb connect "${TV_TARGET}"',
            'echo "Re-enabling packages..."',
        ]
        for pkg in validated_targets:
            restore_content.append(f'adb -s "${{TV_TARGET}}" shell pm enable {shlex.quote(pkg)}')

        restore_content.extend([
            "",
            'echo "Rollback complete! All packages restored."',
            ""
        ])
        _atomic_write_text(sh_path, "\n".join(restore_content), 0o700)

        return snap_path, sh_path

    def clean_tv(self, tv_ip: str, dry_run: bool = False) -> Dict[str, Any]:
        """
        Perform safe debloat on Smart TV:
        1. Analyzes packages
        2. Creates pre-execution snapshot JSON (newly_disabled: []) before disabling
        3. Disables targeted ads/telemetry packages using 'pm disable-user --user 0' (skipped on dry-run)
        4. Atomically updates snapshot & writes rollback script with actually disabled packages
        """
        host_ip, target, safe_ip = _validate_tv_target(tv_ip)
        analysis = self.analyze_packages(tv_ip)
        to_disable = [_validate_package_name(item["package"]) for item in analysis["to_disable"] if not item["already_disabled"]]

        if dry_run or not to_disable:
            return {
                "tv_ip": tv_ip,
                "dry_run": dry_run,
                "snapshot_file": None,
                "rollback_script": None,
                "target_packages_count": len(to_disable),
                "disabled_count": 0,
                "failed": [],
                "categories_affected": analysis["summary_by_category"],
            }

        all_pkgs, dis_pkgs = self.get_installed_packages(tv_ip)

        disabled_count = 0
        actually_disabled: List[str] = []
        failed = []

        timestamp = self._next_snapshot_timestamp(safe_ip)
        snapshot_path: Optional[Path] = self.backup_dir / f"tv_snapshot_{safe_ip}_{timestamp}.json"
        rollback_path: Optional[Path] = self.backup_dir / f"restore_{safe_ip}_{timestamp}.sh"
        self._write_snapshot_json(snapshot_path, host_ip, timestamp, all_pkgs, dis_pkgs, [])

        try:
            for pkg in to_disable:
                code, out = self._run_adb([
                    "-s", target, "shell", "pm", "disable-user", "--user", "0", pkg
                ])
                lower_out = out.lower()
                if "new state: disabled" in out or (code == 0 and "error" not in lower_out and "exception" not in lower_out):
                    disabled_count += 1
                    actually_disabled.append(pkg)
                else:
                    failed.append({"package": pkg, "error": out.strip() or f"exit {code}"})
        finally:
            if actually_disabled:
                snapshot_path, rollback_path = self.create_snapshot_and_rollback_script(
                    tv_ip,
                    all_pkgs,
                    dis_pkgs,
                    actually_disabled,
                    snapshot_file=snapshot_path,
                    restore_sh_file=rollback_path,
                    timestamp=timestamp,
                )
            else:
                try:
                    snapshot_path.unlink(missing_ok=True)
                except OSError:
                    pass
                snapshot_path = None
                rollback_path = None

        return {
            "tv_ip": tv_ip,
            "dry_run": False,
            "snapshot_file": str(snapshot_path) if snapshot_path else None,
            "rollback_script": str(rollback_path) if rollback_path else None,
            "target_packages_count": len(to_disable),
            "disabled_count": disabled_count,
            "failed": failed,
            "categories_affected": analysis["summary_by_category"]
        }

    def restore_from_snapshot(self, tv_ip: str, snapshot_file: Optional[Path] = None) -> Dict[str, Any]:
        """
        Restore disabled packages using the latest or specified snapshot file.
        """
        _, target, safe_ip = _validate_tv_target(tv_ip)
        if not snapshot_file:
            prefix = f"tv_snapshot_{safe_ip}_"
            snapshots = sorted(
                p for p in self.backup_dir.glob(f"{prefix}*.json")
                if _SNAPSHOT_TS_RE.match(p.name[len(prefix):])
            )
            if not snapshots:
                return {"success": False, "error": f"No snapshots found for {tv_ip} in {self.backup_dir}"}
            snapshot_file = snapshots[-1]

        data = json.loads(snapshot_file.read_text(encoding="utf-8"))
        newly_disabled = data.get("newly_disabled", [])

        restored = 0
        failed = []

        for pkg in newly_disabled:
            try:
                safe_pkg = _validate_package_name(str(pkg))
            except ValueError as e:
                failed.append({"package": str(pkg), "error": str(e)})
                continue
            code, out = self._run_adb(["-s", target, "shell", "pm", "enable", safe_pkg])
            lower_out = out.lower()
            if "new state: enabled" in out or (code == 0 and "error" not in lower_out and "exception" not in lower_out):
                restored += 1
            else:
                failed.append({"package": safe_pkg, "error": out.strip() or f"exit {code}"})

        return {
            "success": len(failed) == 0,
            "tv_ip": tv_ip,
            "snapshot_used": str(snapshot_file),
            "restored_count": restored,
            "failed": failed
        }
