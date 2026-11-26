#!/usr/bin/env python3
"""
HomeShield CLI: Autonomous Edge Cyber-Shield & Anti-Scam Gateway for Home Networks
Supports ZTE, Huawei, FiberHome, ASUS (Asuswrt-Merlin), OpenWrt, and Managed Switches.
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import http.server
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

# Add project root to path
PROJECT_DIR = Path(__file__).resolve().parent
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

try:
    from core.factory_mode import FactoryModeClient
except (ImportError, SystemExit):
    FactoryModeClient = None

try:
    from core.telnet_client import TelnetClient
except (ImportError, SystemExit):
    TelnetClient = None

try:
    from core.zte_crypto import ZteCrypto
except (ImportError, SystemExit):
    ZteCrypto = None

ROUTER_IP = os.getenv("HOMESHIELD_IP") or os.getenv("ROUTERGUARD_IP", "192.168.1.1")
SCRIPT_PATH = PROJECT_DIR / "scripts" / "adblock.sh"
WATCHDOG_PATH = PROJECT_DIR / "scripts" / "watchdog.sh"
WHITELIST_PATH = PROJECT_DIR / "config" / "whitelist.txt"
CONF_PATH = PROJECT_DIR / "config" / "adblock.conf"
RUST_ARMV7_BIN = PROJECT_DIR / "rust" / "target" / "armv7-unknown-linux-musleabi" / "release" / "homeshield-daemon"

_ACTIVE_AUTH_OPTS = {
    "telnet_user": None,
    "telnet_pass": None,
    "factory_user": None,
    "factory_pass": None,
    "skip_factory": False,
}


def get_telnet_session(
    ip: str = ROUTER_IP,
    telnet_user: str | None = None,
    telnet_pass: str | None = None,
    factory_user: str | None = None,
    factory_pass: str | None = None,
    skip_factory: bool | None = None,
):
    """Connects to router Telnet: Factory Mode first (full ZTE root), with Direct Telnet override/fallback."""
    if TelnetClient is None:
        raise RuntimeError("Core ZTE telnet module not found.")

    env_t_user = (os.getenv("HOMESHIELD_TELNET_USER") or "").strip() or None
    env_t_pass = os.getenv("HOMESHIELD_TELNET_PASS")
    explicit_telnet = bool(
        telnet_user
        or _ACTIVE_AUTH_OPTS["telnet_user"]
        or env_t_user
        or telnet_pass is not None
        or _ACTIVE_AUTH_OPTS["telnet_pass"] is not None
        or env_t_pass is not None
    )

    t_user = (telnet_user.strip() if telnet_user else None) or _ACTIVE_AUTH_OPTS["telnet_user"] or env_t_user or "root"
    t_pass = (
        telnet_pass
        if telnet_pass is not None
        else (
            _ACTIVE_AUTH_OPTS["telnet_pass"]
            if _ACTIVE_AUTH_OPTS["telnet_pass"] is not None
            else (env_t_pass if env_t_pass is not None else "admin")
        )
    )
    f_user = (factory_user.strip() if factory_user else None) or _ACTIVE_AUTH_OPTS["factory_user"] or (os.getenv("HOMESHIELD_FACTORY_USER") or "").strip() or None
    f_pass = (
        factory_pass
        if factory_pass is not None
        else (_ACTIVE_AUTH_OPTS["factory_pass"] if _ACTIVE_AUTH_OPTS["factory_pass"] is not None else os.getenv("HOMESHIELD_FACTORY_PASS"))
    )
    no_factory = (
        skip_factory
        if skip_factory is not None
        else (_ACTIVE_AUTH_OPTS["skip_factory"] or os.getenv("HOMESHIELD_NO_FACTORY", "").strip().lower() in ("1", "true", "yes"))
    )

    # Explicit Direct Telnet (--no-factory or --telnet-user/--telnet-pass)
    if no_factory or explicit_telnet:
        try:
            return TelnetClient.create_session(ip, t_user, t_pass, max_retries=3 if no_factory else 1)
        except Exception:
            if no_factory:
                raise

    # ZTE Factory Mode first (grants unrestricted root shell on PON_2.0), with Direct Telnet fallback
    if FactoryModeClient is None:
        if TelnetClient.probe_telnet(ip):
            return TelnetClient.create_session(ip, t_user, t_pass)
        raise RuntimeError("Core ZTE factory module not found.")

    extra_creds = [(f_user, f_pass)] if (f_user and f_pass is not None) else None
    try:
        (u, p), _, _ = FactoryModeClient.negotiate(ip, extra_credentials=extra_creds)
    except Exception:
        if not explicit_telnet and TelnetClient.probe_telnet(ip):
            return TelnetClient.create_session(ip, t_user, t_pass, max_retries=1)
        raise

    try:
        return TelnetClient.create_session(ip, u, p)
    except Exception as e:
        if isinstance(e, ConnectionRefusedError) or "Connection refused" in str(e):
            raise RuntimeError(
                f"Hardened firmware detected on {ip} (Factory Mode succeeded, but Telnet port 23 refused). "
                "For ZTE F6107A PON_6.0 / PON_7.0+, backup config.bin from Web UI (Management -> Backup & Restore), "
                "run `python3 homeshield.py unlock-config --config config.bin`, restore the unlocked file via Web UI "
                "(LAN ports 2-4), then re-run deploy."
            ) from e
        raise


def _get_local_ip_for_router(router_ip: str) -> str:
    """Determine local LAN IP address on the same interface that reaches the router."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((router_ip, 23))
        return sock.getsockname()[0]
    finally:
        sock.close()


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        return


def _start_ephemeral_file_server(directory: Path):
    """Start an ephemeral HTTP server on a random free port to serve a directory over LAN."""
    handler = functools.partial(_QuietHandler, directory=str(directory))
    server = http.server.ThreadingHTTPServer(("0.0.0.0", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def _stop_all_supervisors(run_cmd) -> None:
    """Force-stop any running Watchdog/Adblock shell loops (which trap TERM/HUP) and Rust daemons."""
    run_cmd(
        "killall -9 watchdog.sh 2>/dev/null; "
        "killall -9 adblock.sh 2>/dev/null; "
        "killall homeshield-daemon router-guard-daemon 2>/dev/null; "
        "sleep 1; "
        "killall -9 homeshield-daemon router-guard-daemon 2>/dev/null"
    )


def _rollback_to_shell(run_cmd) -> None:
    """Immediately restore the proven BusyBox shell engine if Rust canary fails."""
    print("  [!] Auto-Rollback triggered: reverting to shell engine (watchdog.sh + adblock.sh)...")
    _stop_all_supervisors(run_cmd)
    run_cmd("rm -f /var/tmp/homeshield-daemon.canary /userconfig/homeshield-daemon")
    run_cmd("/userconfig/watchdog.sh </dev/null >/dev/null 2>&1 &")
    run_cmd("/userconfig/adblock.sh start")


def deploy_rust_canary(run_cmd, router_ip: str, bin_path: Path = RUST_ARMV7_BIN) -> bool:
    """
    Transfer ARMv7 binary via ephemeral HTTP server into router RAM (/var/tmp),
    verify exact byte size + run canary check, promote to /userconfig/, and verify
    resident daemon health with automatic rollback on any failure.
    """
    if not bin_path.exists():
        print(f"  [-] Rust ARMv7 binary not found at {bin_path}")
        return False

    expected_size = bin_path.stat().st_size
    expected_sha = hashlib.sha256(bin_path.read_bytes()).hexdigest()[:16]
    local_ip = _get_local_ip_for_router(router_ip)
    server, port = _start_ephemeral_file_server(bin_path.parent)
    url = f"http://{local_ip}:{port}/{bin_path.name}"
    canary_path = "/var/tmp/homeshield-daemon.canary"

    try:
        print(f"  -> Serving {bin_path.name} ({expected_size} bytes, sha256:{expected_sha}...) on {url}")
        dl_out = run_cmd(
            f"rm -f /var/tmp/hosts.new {canary_path}; "
            f"(trap '' TERM; exec /bin/curl -sf --connect-timeout 5 --max-time 30 '{url}' -o {canary_path}); echo DL_RC=$?"
        )
        if "DL_RC=0" not in dl_out:
            print(f"  [-] Router HTTP pull failed:\n{dl_out}")
            return False

        size_out = run_cmd(f"ls -l {canary_path} | awk '{{print \"SIZE=\" $5}}'")
        if f"SIZE={expected_size}" not in size_out:
            print(f"  [-] Size mismatch (expected SIZE={expected_size}), got:\n{size_out}")
            run_cmd(f"rm -f {canary_path}")
            return False

        print("  -> Running RAM Canary check (--version & status)...")
        canary_out = run_cmd(
            f"chmod 755 {canary_path} && {canary_path} --version && {canary_path} status; echo CANARY_RC=$?"
        )
        if "CANARY_RC=0" not in canary_out or "homeshield-daemon" not in canary_out:
            print(f"  [-] RAM Canary failed (ABI or runtime error):\n{canary_out}")
            run_cmd(f"rm -f {canary_path}")
            return False

        print("  -> RAM Canary PASSED! Promoting to /userconfig/homeshield-daemon...")
        run_cmd(
            f"cp {canary_path} /userconfig/homeshield-daemon.new && "
            f"chmod 755 /userconfig/homeshield-daemon.new && "
            f"mv /userconfig/homeshield-daemon.new /userconfig/homeshield-daemon && "
            f"rm -f {canary_path}"
        )

        print("  -> Switching supervisor from shell scripts to Rust Daemon...")
        _stop_all_supervisors(run_cmd)
        run_cmd("/userconfig/homeshield-daemon start")
        run_cmd("nohup /userconfig/homeshield-daemon daemon </dev/null >/dev/null 2>&1 &")
        time.sleep(2)

        verify_out = run_cmd(
            "ps | grep 'homeshield-daemon daemon' | grep -v grep; "
            "/userconfig/homeshield-daemon status; echo VERIFY_RC=$?"
        )
        if "VERIFY_RC=0" not in verify_out or "Rust Daemon PID" not in verify_out:
            print(f"  [-] Rust Daemon failed post-switch health check:\n{verify_out}")
            _rollback_to_shell(run_cmd)
            return False

        print("\n=== HOMESHIELD RUST DAEMON STATUS ===")
        print(verify_out)
        return True
    finally:
        server.shutdown()
        server.server_close()


def deploy_homeshield(ip: str = ROUTER_IP, engine: str = "auto") -> bool:
    print(f"[*] Deploying HomeShield Engine (mode={engine}) to {ip}...")
    if not SCRIPT_PATH.exists() or not WATCHDOG_PATH.exists():
        print("Error: Missing script templates in scripts/")
        return False

    script_content = SCRIPT_PATH.read_text(encoding="utf-8")
    watchdog_content = WATCHDOG_PATH.read_text(encoding="utf-8")
    whitelist_content = WHITELIST_PATH.read_text(encoding="utf-8") if WHITELIST_PATH.exists() else ""
    conf_content = CONF_PATH.read_text(encoding="utf-8") if CONF_PATH.exists() else ""

    use_rust = engine == "rust" or (engine == "auto" and RUST_ARMV7_BIN.exists())

    sock, run_cmd = get_telnet_session(ip)
    try:
        def _upload_heredoc(remote_path: str, content: str) -> None:
            delim = f"__HS_EOF_{secrets.token_hex(6)}__"
            while delim in content:
                delim = f"__HS_EOF_{secrets.token_hex(6)}__"
            run_cmd(f"cat << '{delim}' > {remote_path}\n{content}\n{delim}\n")

        # 1. Config
        if conf_content:
            print("  -> Updating /userconfig/adblock.conf...")
            _upload_heredoc("/userconfig/adblock.conf", conf_content)

        # 2. Whitelist
        chk_wl = run_cmd("test -f /userconfig/whitelist.txt && printf 'EX%s\\n' 'ISTS'")
        if "EXISTS" not in chk_wl and whitelist_content:
            print("  -> Creating /userconfig/whitelist.txt...")
            _upload_heredoc("/userconfig/whitelist.txt", whitelist_content)

        # 3. Always install/refresh Shell Engine as proven fallback safety net
        print("  -> Installing fallback shell engine (/userconfig/adblock.sh & watchdog.sh)...")
        _upload_heredoc("/userconfig/adblock.sh", script_content)
        run_cmd("chmod 755 /userconfig/adblock.sh")
        _upload_heredoc("/userconfig/watchdog.sh", watchdog_content)
        run_cmd("chmod 755 /userconfig/watchdog.sh")

        if use_rust:
            if deploy_rust_canary(run_cmd, ip, RUST_ARMV7_BIN):
                return True
            if engine == "rust":
                return False
            print("  [!] Falling back to shell supervisor after Rust canary abort.")

        print("  -> Starting shell watchdog daemon...")
        _stop_all_supervisors(run_cmd)
        run_cmd("/userconfig/watchdog.sh </dev/null >/dev/null 2>&1 &")
        run_cmd("/userconfig/adblock.sh start")
        time.sleep(2)

        status = run_cmd("/userconfig/adblock.sh status")
        print("\n=== HOMESHIELD STATUS ===")
        print(status)
        return True
    finally:
        sock.close()


def _run_remote_engine_cmd(run_cmd, action: str) -> str:
    chk = run_cmd("test -x /userconfig/homeshield-daemon && printf 'RUST_%s\\n' 'OK'")
    if "RUST_OK" in chk:
        return run_cmd(f"/userconfig/homeshield-daemon {action}")
    return run_cmd(f"/userconfig/adblock.sh {action}")


def run_action(action: str, ip: str = ROUTER_IP) -> str:
    sock, run_cmd = get_telnet_session(ip)
    try:
        return _run_remote_engine_cmd(run_cmd, action)
    finally:
        sock.close()


_VALID_DOMAIN_RE = re.compile(r"^[a-z0-9_](?:[-a-z0-9_.]*[a-z0-9])?\.[a-z0-9]*[a-z][a-z0-9]*$")


def _validate_whitelist_domain(domain: str) -> str:
    clean = domain.strip().lower()
    if not clean or len(clean) > 253 or ".." in clean or not _VALID_DOMAIN_RE.match(clean):
        raise ValueError(f"Invalid domain name for whitelist: {domain!r}")
    return clean


def manage_whitelist(subaction: str, domain: str = "", ip: str = ROUTER_IP) -> None:
    clean_domain = _validate_whitelist_domain(domain) if subaction in ("add", "remove") else ""
    sock, run_cmd = get_telnet_session(ip)
    try:
        if subaction == "list":
            res = run_cmd("cat /userconfig/whitelist.txt 2>/dev/null")
            print("=== HOMESHIELD WHITELIST ===")
            print(res)
        elif subaction == "add":
            print(f"Adding '{clean_domain}' to router whitelist...")
            run_cmd(
                f"awk -v d='{clean_domain}' 'BEGIN{{found=0}} $1==d{{found=1}} END{{exit !found}}' "
                f"/userconfig/whitelist.txt 2>/dev/null || echo '{clean_domain}' >> /userconfig/whitelist.txt"
            )
            _run_remote_engine_cmd(run_cmd, "update")
            print("Updated and reloaded dnsmasq.")
        elif subaction == "remove":
            print(f"Removing '{clean_domain}' from router whitelist...")
            run_cmd(
                f"awk -v d='{clean_domain}' '$1 != d' /userconfig/whitelist.txt > /var/tmp/wl.tmp "
                f"&& mv /var/tmp/wl.tmp /userconfig/whitelist.txt"
            )
            _run_remote_engine_cmd(run_cmd, "update")
            print("Updated and reloaded dnsmasq.")
    finally:
        sock.close()


def uninstall_homeshield(ip: str = ROUTER_IP) -> bool:
    """Level 3 Rollback: cleanly uninstall HomeShield, flush DNS rules, and restore factory state."""
    print(f"[*] Uninstalling HomeShield from {ip} (Level 3 Factory Revert)...")
    sock, run_cmd = get_telnet_session(ip)
    try:
        _stop_all_supervisors(run_cmd)
        run_cmd(
            "iptables -t nat -D PREROUTING -i br0 -p udp --dport 53 -j REDIRECT --to-ports 53 2>/dev/null; "
            "iptables -t nat -D PREROUTING -i br0 -p tcp --dport 53 -j REDIRECT --to-ports 53 2>/dev/null; "
            "iptables -D FORWARD -p tcp --dport 853 -j REJECT --reject-with tcp-reset 2>/dev/null; "
            "ip6tables -D FORWARD -i br0 -p udp --dport 53 -j REJECT 2>/dev/null; "
            "ip6tables -D FORWARD -i br0 -p tcp --dport 53 -j REJECT 2>/dev/null; "
            "ip6tables -D FORWARD -p tcp --dport 853 -j REJECT --reject-with tcp-reset 2>/dev/null"
        )
        run_cmd("echo '127.0.0.1 localhost' > /var/tmp/hosts && killall -HUP dnsmasq 2>/dev/null")
        run_cmd(
            "rm -rf /userconfig/homeshield-daemon /userconfig/router-guard-daemon "
            "/userconfig/adblock.* /userconfig/watchdog.sh /userconfig/whitelist.txt "
            "/var/tmp/adblock.* /var/tmp/homeshield-daemon.canary 2>/dev/null"
        )
        print("[+] HomeShield successfully removed. Gateway restored to clean DNS state.")
        return True
    finally:
        sock.close()


def test_sinkhole(ip: str = ROUTER_IP) -> None:
    print(f"[*] Testing HomeShield DNS Sinkhole on {ip}...")
    test_domains = ["doubleclick.net", "pagead2.googlesyndication.com", "adservice.google.com"]
    pass_domains = ["google.com", "kasikornbank.com", "apple.com"]

    print("\n--- Ad Domains (Must resolve to 0.0.0.0 & ::) ---")
    for d in test_domains:
        r4 = subprocess.run(["nslookup", d, ip], capture_output=True, text=True)
        v4 = [l.strip().split()[-1] for l in r4.stdout.splitlines() if "Address:" in l][-1] if "Address:" in r4.stdout else "ERR"
        r6 = subprocess.run(["nslookup", "-type=AAAA", d, ip], capture_output=True, text=True)
        v6 = [l.strip().split()[-1] for l in r6.stdout.splitlines() if "address" in l][-1] if "address" in r6.stdout else "ERR"
        status = "PASSED (BLOCKED)" if v4 == "0.0.0.0" else "FAILED"
        print(f"  {d:<30} -> IPv4: {v4:<10} | IPv6: {v6:<6} [{status}]")

    print("\n--- Whitelisted & Normal Domains (Must resolve to Real IP) ---")
    for d in pass_domains:
        res = subprocess.run(["nslookup", d, ip], capture_output=True, text=True)
        val = [l.strip().split()[-1] for l in res.stdout.splitlines() if "Address:" in l][-1] if "Address:" in res.stdout else "ERR"
        status = "PASSED" if val not in ("0.0.0.0", "ERR") else "BLOCKED_ERROR"
        print(f"  {d:<30} -> Real IP: {val} [{status}]")


def handle_tv_command(args) -> int:
    from core.tv_manager import TVManager
    mgr = TVManager()

    if args.tv_action == "discover":
        print(f"[*] Discovering Smart TVs on LAN via Router ({args.ip})...")
        devices = mgr.discover_tvs_from_router(args.ip)
        if not devices:
            print("[-] No candidate Smart TVs or ADB-enabled devices found in router DHCP/ARP table.")
            print("    Make sure 'Network Debugging' (ADB) is enabled on your TV.")
            return 0
        print(f"\nFound {len(devices)} device(s):")
        print(f"{'IP Address':<16} {'MAC Address':<18} {'Hostname':<25} {'ADB (5555)':<12}")
        print("-" * 75)
        for dev in devices:
            adb_str = "READY (OPEN)" if dev['adb_ready'] else "CLOSED"
            print(f"{dev['ip']:<16} {dev['mac']:<18} {dev['hostname']:<25} {adb_str:<12}")
        return 0

    elif args.tv_action == "analyze":
        if not args.tv_ip:
            print("[-] Error: --tv-ip is required for 'tv analyze' (e.g. --tv-ip 192.168.1.50)")
            return 1
        print(f"[*] Connecting to Smart TV at {args.tv_ip}:5555...")
        conn_ok, conn_msg = mgr.connect_tv(args.tv_ip)
        if not conn_ok:
            print(f"[-] Connection failed: {conn_msg}")
            return 1
        is_tv, dev_info = mgr.verify_is_tv(args.tv_ip)
        print(f"[*] Device Verified: {dev_info}")
        if not is_tv:
            print("[!] Warning: Target does not report characteristics='tv'. Proceed with caution.")
        print("[*] Fetching package facts from CleanYourTV upstream...")
        mgr.fetch_facts()
        print(f"[*] Analyzing installed packages on {args.tv_ip}...")
        report = mgr.analyze_packages(args.tv_ip)
        print("\n=== SMART TV PACKAGE AUDIT REPORT ===")
        print(f"Total Installed Packages: {report['total_packages']}")
        print(f"Currently Disabled:       {report['currently_disabled']}")
        print(f"Protected System Core:    {len(report['protected'])}")
        print(f"Candidates to Debloat:    {len(report['to_disable'])}")
        print("\nBreakdown by Category (Candidates):")
        for cat, cnt in report['summary_by_category'].items():
            print(f"  - {cat:<15}: {cnt} package(s)")

        print("\nTop Candidates to Disable:")
        for item in report['to_disable'][:15]:
            status = "(already disabled)" if item['already_disabled'] else ""
            print(f"  [{item['category'].upper()}] {item['package']} - {item['name']} {status}")
            if item['description']:
                print(f"       Info: {item['description']}")
        if len(report['to_disable']) > 15:
            print(f"  ... and {len(report['to_disable']) - 15} more packages.")
        return 0

    elif args.tv_action == "clean":
        if not args.tv_ip:
            print("[-] Error: --tv-ip is required for 'tv clean' (e.g. --tv-ip 192.168.1.50)")
            return 1
        print(f"[*] Connecting to Smart TV at {args.tv_ip}:5555...")
        conn_ok, conn_msg = mgr.connect_tv(args.tv_ip)
        if not conn_ok:
            print(f"[-] Connection failed: {conn_msg}")
            return 1
        is_tv, dev_info = mgr.verify_is_tv(args.tv_ip)
        print(f"[*] Device Verified: {dev_info}")
        if not is_tv:
            print("[!] Warning: Target does not report characteristics='tv'. Proceed with caution.")
        print(f"[*] Running Safe Debloat on {args.tv_ip} (Dry Run: {args.dry_run})...")
        res = mgr.clean_tv(args.tv_ip, dry_run=args.dry_run)
        print("\n=== CLEAN OPERATION SUMMARY ===")
        print(f"Target Packages to Disable: {res['target_packages_count']}")
        print(f"Successfully Disabled:      {res['disabled_count']}")
        print(f"Snapshot Backup Created:    {res['snapshot_file'] or '(skipped in dry-run)'}")
        print(f"Standalone Rollback Script: {res['rollback_script'] or '(skipped in dry-run)'}")
        if res['failed']:
            print(f"\nFailed to disable ({len(res['failed'])}):")
            for f in res['failed']:
                print(f"  - {f['package']}: {f['error']}")
        print("\nNote: You can rollback anytime with:")
        print(f"  python3 homeshield.py tv --tv-action restore --tv-ip {args.tv_ip}")
        if res['rollback_script']:
            print(f"  OR directly on host: sh {res['rollback_script']}")
        return 0

    elif args.tv_action == "restore":
        if not args.tv_ip:
            print("[-] Error: --tv-ip is required for 'tv restore' (e.g. --tv-ip 192.168.1.50)")
            return 1
        print(f"[*] Connecting to Smart TV at {args.tv_ip}...")
        conn_ok, conn_msg = mgr.connect_tv(args.tv_ip)
        if not conn_ok:
            print(f"[-] Connection failed: {conn_msg}")
            return 1
        print(f"[*] Restoring disabled packages on {args.tv_ip}...")
        snap_path = Path(args.snapshot) if args.snapshot else None
        res = mgr.restore_from_snapshot(args.tv_ip, snap_path)
        if res.get("failed"):
            print(f"[!] Some packages failed to restore ({len(res['failed'])}):")
            for f in res["failed"]:
                print(f"  - {f['package']}: {f['error']}")
        if not res.get("success"):
            if res.get("error"):
                print(f"[-] Restore error: {res.get('error')}")
            return 1
        print(f"[+] Successfully restored {res['restored_count']} package(s)!")
        print(f"    Snapshot used: {res['snapshot_used']}")
        return 0

    return 0


def unlock_config_file(
    config_path: str,
    out_path: str = "",
    serial: str = "",
    mac: str = "",
    key: str = "",
    iv: str = "",
    inspect_only: bool = False,
) -> int:
    """Inspect, decrypt, patch Telnet/SuperAdmin unlock flags, and re-encode a ZTE config.bin."""
    if ZteCrypto is None:
        print("[-] Error: ZteCrypto module is unavailable (install pycryptodome).")
        return 1
    if not config_path or not os.path.exists(config_path):
        print(f"[-] Error: --config file not found: {config_path!r}")
        return 1

    try:
        info = ZteCrypto.inspect_header(config_path)
        print("=== ZTE CONFIG.BIN HEADER ===")
        print(f"  File Size     : {info['file_size']} bytes")
        print(f"  Endianness    : {'little-endian' if info['little_endian'] else 'big-endian'}")
        print(f"  Signature     : {info['signature'] or '(none)'}")
        print(f"  Payload Type  : {info['payload_type']}")
        print(f"  Encrypted Len : {info['encrypted_len']} bytes")

        if inspect_only:
            return 0

        extra_keypairs = [(key, iv or "ZTE%FN$GponNJ025")] if key else None
        xml, sig, matched_key, matched_iv, pt, is_le, outer_prefix = ZteCrypto.decode_bin(
            config_path,
            serial=serial or None,
            mac=mac or None,
            extra_keypairs=extra_keypairs,
        )
        key_source = "custom" if key else ("serial/mac" if (serial or mac) else "built-in")
        print(f"[+] Decrypted config.bin (payload_type={pt}, key_source={key_source})")

        accounts = ZteCrypto.extract_auth_summary(xml)
        if accounts:
            print("=== DevAuthInfo Accounts ===")
            for acc in accounts:
                print(f"  {acc['view']:<10} user={acc['user']!r:<14} level={acc['level']} enable={acc['enable']}")

        patched_xml, patches = ZteCrypto.apply_base_unlock_patches(xml)
        for p in patches:
            print(f"  [+] {p}")

        src = Path(config_path)
        target_out = out_path or str(src.with_name(f"{src.stem}_unlocked{src.suffix}"))
        out_bytes = ZteCrypto.encode_xml(patched_xml, matched_key, matched_iv, outer_prefix, target_out)
    except (RuntimeError, ValueError, OSError) as e:
        print(f"[-] Error: {e}")
        return 1
    print(f"\n[+] Wrote unlocked config: {target_out} ({out_bytes} bytes)")
    print("[*] Next steps for PON_6.0 / PON_7.0+:")
    print("    1. Connect via LAN port 2, 3, or 4 (avoid LAN 1).")
    print("    2. Open router Web UI -> Management & Diagnosis -> Backup & Restore -> Restore Configuration.")
    print(f"    3. Upload {target_out} and wait ~60s for reboot.")
    print("    4. Run: python3 homeshield.py deploy --ip 192.168.1.1")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="HomeShield: Autonomous Edge Cyber-Shield & Anti-Scam Gateway for Home Networks"
    )
    parser.add_argument(
        "action",
        choices=[
            "deploy", "uninstall", "status", "start", "stop", "pause", "resume",
            "toggle", "update", "check", "test", "whitelist", "tv", "device", "unlock-config",
        ],
        help="Action to execute",
    )
    parser.add_argument("--domain", default="", help="Domain for whitelist add/remove")
    parser.add_argument("--whitelist-action", choices=["list", "add", "remove"], default="list",
                        help="Subaction for whitelist")
    parser.add_argument("--ip", default=ROUTER_IP, help=f"Target router IP (default: {ROUTER_IP})")
    parser.add_argument("--engine", choices=["auto", "rust", "shell"], default="auto",
                        help="Engine deployment mode (default: auto)")
    parser.add_argument("--tv-action", choices=["discover", "analyze", "clean", "restore"], default="discover",
                        help="Subaction for Smart TV management")
    parser.add_argument("--tv-ip", default="", help="Target Smart TV IP address")
    parser.add_argument("--snapshot", default="", help="Path to snapshot file for TV restore")
    parser.add_argument("--dry-run", action="store_true", help="Simulate actions without disabling packages")
    parser.add_argument("--telnet-user", default=None, help="Direct Telnet username (overrides default/Factory Mode)")
    parser.add_argument("--telnet-pass", default=None, help="Direct Telnet password (overrides default/Factory Mode)")
    parser.add_argument("--factory-user", default=None, help="Custom ZTE Factory Mode username (for PON_7.0+)")
    parser.add_argument("--factory-pass", default=None, help="Custom ZTE Factory Mode password (for PON_7.0+)")
    parser.add_argument("--no-factory", action="store_true", help="Skip ZTE Factory Mode and use Direct Telnet only")
    parser.add_argument("--config", default="", help="Path to ZTE config.bin for unlock-config")
    parser.add_argument("--out", default="", help="Output path for unlock-config")
    parser.add_argument("--serial", default="", help="Router GPON Serial Number for Payload Type 5 config.bin")
    parser.add_argument("--mac", default="", help="Router MAC address for Payload Type 5 config.bin")
    parser.add_argument("--key", default="", help="Custom config.bin decryption key (or hex:<hex>)")
    parser.add_argument("--iv", default="", help="Custom config.bin decryption IV (or hex:<16-byte-hex>)")
    parser.add_argument("--inspect-only", action="store_true", help="Only inspect config.bin header without decrypting")
    args = parser.parse_args()

    _ACTIVE_AUTH_OPTS["telnet_user"] = args.telnet_user.strip() if args.telnet_user else None
    _ACTIVE_AUTH_OPTS["telnet_pass"] = args.telnet_pass
    _ACTIVE_AUTH_OPTS["factory_user"] = args.factory_user.strip() if args.factory_user else None
    _ACTIVE_AUTH_OPTS["factory_pass"] = args.factory_pass
    _ACTIVE_AUTH_OPTS["skip_factory"] = bool(args.no_factory)

    if args.action == "unlock-config":
        return unlock_config_file(
            config_path=args.config,
            out_path=args.out,
            serial=args.serial,
            mac=args.mac,
            key=args.key,
            iv=args.iv,
            inspect_only=args.inspect_only,
        )
    elif args.action == "deploy":
        return 0 if deploy_homeshield(args.ip, engine=args.engine) else 1
    elif args.action == "uninstall":
        return 0 if uninstall_homeshield(args.ip) else 1
    elif args.action == "test":
        test_sinkhole(args.ip)
        return 0
    elif args.action in ("tv", "device"):
        return handle_tv_command(args)
    elif args.action in ("status", "start", "stop", "pause", "resume", "toggle", "update", "check"):
        act = "start" if args.action == "resume" else ("stop" if args.action == "pause" else args.action)
        print(f"Executing '{act}' on router {args.ip}...")
        res = run_action(act, args.ip)
        print(res)
        return 0
    elif args.action == "whitelist":
        manage_whitelist(args.whitelist_action, args.domain, args.ip)
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
