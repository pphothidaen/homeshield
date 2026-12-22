#!/usr/bin/env python3
"""
HomeShield CLI: Autonomous Edge Cyber-Shield & Anti-Scam Gateway for Home Networks
Supports ZTE, Huawei, FiberHome, ASUS (Asuswrt-Merlin), OpenWrt, and Managed Switches.
"""

from __future__ import annotations

import argparse
import hashlib
import http.server
import ipaddress
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Optional, Tuple, Any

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

ROUTER_IP = os.getenv("HOMESHIELD_IP") or os.getenv("ROUTERGUARD_IP") or "192.168.1.1"
SCRIPT_PATH = PROJECT_DIR / "scripts" / "adblock.sh"
WATCHDOG_PATH = PROJECT_DIR / "scripts" / "watchdog.sh"
WHITELIST_PATH = PROJECT_DIR / "config" / "whitelist.txt"
CONF_PATH = PROJECT_DIR / "config" / "adblock.conf"
_ENV_DAEMON_BIN = (os.getenv("HOMESHIELD_DAEMON_BIN") or "").strip()
RUST_ARMV7_BIN = (
    Path(_ENV_DAEMON_BIN)
    if _ENV_DAEMON_BIN
    else PROJECT_DIR / "rust" / "target" / "armv7-unknown-linux-musleabi" / "release" / "homeshield-daemon"
)

_ACTIVE_AUTH_OPTS = {
    "telnet_user": None,
    "telnet_pass": None,
    "factory_user": None,
    "factory_pass": None,
    "skip_factory": False,
}

_RFC1123_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_FORBIDDEN_ROUTER_HOST_CHARS = set(";&|$`'\"\\/")


# =============================================================================
# RESILIENCE PRIMITIVES (Phase 2 Blue Team)
# =============================================================================

class CircuitBreaker:
    """Circuit breaker for repeated connection failures."""
    def __init__(self, failure_threshold: int = 3, recovery_timeout: float = 30.0, expected_exception: tuple = (Exception,)):
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.expected_exception = expected_exception
        self.failure_count = 0
        self.last_failure_time: Optional[float] = None
        self.state = "closed"  # closed, open, half-open

    def call(self, func: Callable, *args, **kwargs) -> Any:
        if self.state == "open":
            if self.last_failure_time is not None and time.monotonic() - self.last_failure_time >= self.recovery_timeout:
                self.state = "half-open"
            else:
                remaining = self.recovery_timeout - (time.monotonic() - self.last_failure_time) if self.last_failure_time else self.recovery_timeout
                raise RuntimeError(f"Circuit breaker OPEN (recovery in {remaining:.0f}s)")

        try:
            result = func(*args, **kwargs)
            if self.state == "half-open":
                self.state = "closed"
                self.failure_count = 0
            return result
        except self.expected_exception as e:
            self.failure_count += 1
            self.last_failure_time = time.monotonic()
            if self.failure_count >= self.failure_threshold:
                self.state = "open"
            raise

    def reset(self):
        self.failure_count = 0
        self.last_failure_time = None
        self.state = "closed"


class ConnectionHealth:
    """Connection health verification and state tracking."""
    def __init__(self):
        self.heredoc_count = 0
        self.last_reconnect_time = 0.0
        self.total_reconnects = 0
        self.max_heredocs_before_refresh = 4
        self.reconnect_cooldown = 2.0  # minimum seconds between reconnects

    def should_refresh(self) -> bool:
        return self.heredoc_count >= self.max_heredocs_before_refresh

    def record_heredoc(self):
        self.heredoc_count += 1

    def record_reconnect(self):
        self.last_reconnect_time = time.monotonic()
        self.total_reconnects += 1
        self.heredoc_count = 0

    def can_reconnect(self) -> bool:
        return (time.monotonic() - self.last_reconnect_time) >= self.reconnect_cooldown


class RetryPolicy:
    """Exponential backoff retry with jitter."""
    def __init__(self, max_attempts: int = 3, base_delay: float = 0.5, max_delay: float = 5.0, jitter: float = 0.2):
        self.max_attempts = max_attempts
        self.base_delay = base_delay
        self.max_delay = max_delay
        self.jitter = jitter

    def execute(self, func: Callable, *args, **kwargs) -> Any:
        last_exception: Optional[Exception] = None
        for attempt in range(self.max_attempts):
            try:
                return func(*args, **kwargs)
            except Exception as e:
                last_exception = e
                if attempt < self.max_attempts - 1:
                    delay = min(self.base_delay * (2 ** attempt), self.max_delay)
                    delay += secrets.SystemRandom().uniform(-self.jitter, self.jitter) * delay
                    time.sleep(max(0.1, delay))
        if last_exception:
            raise last_exception
        raise RuntimeError("RetryPolicy.execute: all attempts failed with no exception captured")


def _validate_router_ip(ip: str) -> str:
    """Validate target router IPv4/IPv6 address or RFC-1123 hostname."""
    if not isinstance(ip, str) or not ip or ip.startswith("-") or len(ip) > 253:
        raise ValueError(f"Invalid router address: {ip!r}")
    if any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F or c in _FORBIDDEN_ROUTER_HOST_CHARS for c in ip):
        raise ValueError(f"Invalid router address: {ip!r}")

    host_candidate = ip[1:-1] if (ip.startswith("[") and ip.endswith("]")) else ip
    try:
        return str(ipaddress.ip_address(host_candidate))
    except ValueError:
        if _RFC1123_HOSTNAME_RE.match(ip):
            return ip
        raise ValueError(f"Invalid router address: {ip!r}")


# =============================================================================
# TELNET SESSION MANAGEMENT WITH RESILIENCE
# =============================================================================

class TelnetSessionManager:
    """
    Manages Telnet session with:
    - Idempotent reconnection (<5s)
    - Connection health verification
    - Supervisor state preservation
    - Circuit breaker for repeated failures
    - Timeout budgets
    """
    def __init__(self, ip: str, health: ConnectionHealth, circuit_breaker: CircuitBreaker):
        self.ip = ip
        self.health = health
        self.circuit_breaker = circuit_breaker
        self.sock = None
        self.run_cmd = None
        self._supervisor_state = {
            "watchdog_running": False,
            "adblock_running": False,
            "rust_daemon_running": False,
            "last_known_good_engine": "shell",
        }

    def connect(self) -> Tuple[Any, Callable]:
        """Establish or re-establish Telnet session with health verification."""
        def _connect_inner():
            if TelnetClient is None:
                raise RuntimeError("Core ZTE telnet module not found.")

            env_t_user = (os.getenv("HOMESHIELD_TELNET_USER") or "").strip() or None
            env_t_pass = os.getenv("HOMESHIELD_TELNET_PASS")
            explicit_telnet = bool(
                _ACTIVE_AUTH_OPTS["telnet_user"]
                or env_t_user
                or _ACTIVE_AUTH_OPTS["telnet_pass"] is not None
                or env_t_pass is not None
            )

            t_user = _ACTIVE_AUTH_OPTS["telnet_user"] or env_t_user or "root"
            t_pass = (
                _ACTIVE_AUTH_OPTS["telnet_pass"]
                if _ACTIVE_AUTH_OPTS["telnet_pass"] is not None
                else (env_t_pass if env_t_pass is not None else "admin")
            )
            f_user = _ACTIVE_AUTH_OPTS["factory_user"] or (os.getenv("HOMESHIELD_FACTORY_USER") or "").strip() or None
            f_pass = (
                _ACTIVE_AUTH_OPTS["factory_pass"]
                if _ACTIVE_AUTH_OPTS["factory_pass"] is not None
                else os.getenv("HOMESHIELD_FACTORY_PASS")
            )
            no_factory = (
                _ACTIVE_AUTH_OPTS["skip_factory"]
                or os.getenv("HOMESHIELD_NO_FACTORY", "").strip().lower() in ("1", "true", "yes")
            )

            if no_factory or explicit_telnet:
                return TelnetClient.create_session(
                    self.ip,
                    t_user,
                    t_pass,
                    max_retries=3 if no_factory else 1,
                    allow_default_fallbacks=not explicit_telnet,
                )

            if FactoryModeClient is None:
                if not explicit_telnet and TelnetClient.probe_telnet(self.ip):
                    return TelnetClient.create_session(self.ip, t_user, t_pass)
                raise RuntimeError("Core ZTE factory module not found.")

            extra_creds = [(f_user, f_pass)] if (f_user and f_pass is not None) else None
            try:
                (u, p), _, _ = FactoryModeClient.negotiate(self.ip, extra_credentials=extra_creds)
            except Exception:
                if not explicit_telnet and TelnetClient.probe_telnet(self.ip):
                    return TelnetClient.create_session(self.ip, t_user, t_pass, max_retries=1)
                raise

            try:
                return TelnetClient.create_session(self.ip, u, p)
            except Exception as e:
                if isinstance(e, ConnectionRefusedError) or "Connection refused" in str(e):
                    raise RuntimeError(
                        f"Hardened firmware detected on {self.ip} (Factory Mode succeeded, but Telnet port 23 refused). "
                        "For ZTE F6107A PON_6.0 / PON_7.0+, backup config.bin from Web UI (Management -> Backup & Restore), "
                        "run `python3 homeshield.py unlock-config --config config.bin`, restore the unlocked file via Web UI "
                        "(LAN ports 2-4), then re-run deploy."
                    ) from e
                raise

        sock, run_cmd = self.circuit_breaker.call(_connect_inner)
        self.sock = sock
        self.run_cmd = run_cmd

        # Verify connection health with a lightweight command
        self._verify_connection()
        return sock, run_cmd

    def _verify_connection(self) -> bool:
        """Verify connection is healthy with a fast probe."""
        try:
            # Fast probe: echo test + prompt check
            out = self.run_cmd("echo 'HS_HEALTH_CHECK'")
            return "HS_HEALTH_CHECK" in out
        except Exception:
            return False

    def maybe_refresh(self, force: bool = False) -> bool:
        """
        Refresh connection if needed (after N heredocs or forced).
        Returns True if reconnected, False if still on same connection.
        Idempotent and fast (<5s target).
        """
        if not force and not self.health.should_refresh():
            return False

        if not self.health.can_reconnect():
            # Cooldown not elapsed - skip refresh but log
            print(f"  [!] Reconnect cooldown active, skipping refresh (heredoc_count={self.health.heredoc_count})")
            return False

        print(f"  -> Refreshing Telnet connection (heredoc_count={self.health.heredoc_count})...")
        start = time.monotonic()

        # Preserve supervisor state before reconnect
        self._capture_supervisor_state()

        # Close old connection
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass

        # Reconnect with circuit breaker protection
        self.connect()

        # Restore supervisor state after reconnect
        self._restore_supervisor_state()

        elapsed = time.monotonic() - start
        print(f"  -> Telnet reconnected in {elapsed:.2f}s")
        self.health.record_reconnect()

        if elapsed > 5.0:
            print(f"  [!] WARNING: Reconnect took {elapsed:.2f}s (target <5s)")

        return True

    def _capture_supervisor_state(self):
        """Capture current supervisor state before reconnect."""
        if not self.run_cmd:
            return
        try:
            # Check what's running
            ps_out = self.run_cmd("ps")
            self._supervisor_state["watchdog_running"] = "watchdog.sh" in ps_out
            self._supervisor_state["adblock_running"] = "adblock.sh" in ps_out
            self._supervisor_state["rust_daemon_running"] = "homeshield-daemon" in ps_out
        except Exception:
            pass  # Best effort

    def _restore_supervisor_state(self):
        """Restore supervisor state after reconnect (idempotent)."""
        if not self.run_cmd:
            return
        try:
            # Ensure iptables rules are intact (watchdog will re-apply on next tick)
            # Ensure DNS intercept rules exist if dnsmasq is running
            self.run_cmd(
                "if pidof dnsmasq >/dev/null 2>&1 || ps | grep '[d]nsmasq' >/dev/null 2>&1; then "
                "iptables -t nat -C PREROUTING -i br0 -p udp --dport 53 -j REDIRECT --to-ports 53 2>/dev/null || "
                "iptables -t nat -I PREROUTING 1 -i br0 -p udp --dport 53 -j REDIRECT --to-ports 53; "
                "iptables -t nat -C PREROUTING -i br0 -p tcp --dport 53 -j REDIRECT --to-ports 53 2>/dev/null || "
                "iptables -t nat -I PREROUTING 1 -i br0 -p tcp --dport 53 -j REDIRECT --to-ports 53; "
                "fi"
            )
        except Exception:
            pass  # Best effort; watchdog will heal on next tick

    def upload_heredoc(self, remote_path: str, content: str) -> None:
        """Upload content via heredoc with BYTE-based chunking and connection refresh."""
        self.health.record_heredoc()
        self.maybe_refresh()

        delim = f"__HS_EOF_{secrets.token_hex(6)}__"
        while delim in content:
            delim = f"__HS_EOF_{secrets.token_hex(6)}__"

        # FIX: Split by BYTES not LINES (adblock.sh 33KB was ONE chunk due to few lines)
        MAX_CHUNK_SIZE = 8192  # 8KB per chunk
        if len(content) <= MAX_CHUNK_SIZE:
            self.run_cmd(f"cat << '{delim}' > {remote_path}\n{content}\n{delim}\n")
            return

        # Byte-based chunking
        chunks = []
        for i in range(0, len(content), MAX_CHUNK_SIZE):
            chunks.append(content[i:i + MAX_CHUNK_SIZE])

        for i, chunk in enumerate(chunks):
            chunk_delim = f"{delim}_CHUNK{i}"
            while chunk_delim in chunk:
                chunk_delim = f"{delim}_CHUNK{i}_{secrets.token_hex(4)}"

            if i == 0:
                cmd = f"cat << '{chunk_delim}' > {remote_path}\n{chunk}\n{chunk_delim}\n"
            else:
                cmd = f"cat << '{chunk_delim}' >> {remote_path}\n{chunk}\n{chunk_delim}\n"
            self.run_cmd(cmd)

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None
            self.run_cmd = None


def get_telnet_session(
    ip: str = ROUTER_IP,
    telnet_user: str | None = None,
    telnet_pass: str | None = None,
    factory_user: str | None = None,
    factory_pass: str | None = None,
    skip_factory: bool | None = None,
):
    """Backward-compatible: creates a basic Telnet session without resilience wrapper."""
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

    if no_factory or explicit_telnet:
        return TelnetClient.create_session(
            ip,
            t_user,
            t_pass,
            max_retries=3 if no_factory else 1,
            allow_default_fallbacks=not explicit_telnet,
        )

    if FactoryModeClient is None:
        if not explicit_telnet and TelnetClient.probe_telnet(ip):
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


# =============================================================================
# HELPER FUNCTIONS
# =============================================================================

def _strip_ipv6_brackets(addr: str) -> str:
    return addr[1:-1] if (addr.startswith("[") and addr.endswith("]")) else addr


def _normalize_peer_ip(addr: str) -> str:
    clean = _strip_ipv6_brackets(addr)
    try:
        parsed = ipaddress.ip_address(clean)
        return str(getattr(parsed, "ipv4_mapped", None) or parsed)
    except ValueError:
        return clean


def _get_local_ip_for_router(router_ip: str) -> str:
    """Determine local LAN IP address on the same interface that reaches the router."""
    host = _strip_ipv6_brackets(router_ip)
    infos = socket.getaddrinfo(host, 23, type=socket.SOCK_DGRAM)
    last_err = None
    for family, socktype, proto, _, sockaddr in infos:
        sock = socket.socket(family, socktype, proto)
        try:
            sock.connect(sockaddr)
            return sock.getsockname()[0]
        except OSError as exc:
            last_err = exc
        finally:
            sock.close()
    if last_err is not None:
        raise last_err
    raise OSError(f"Could not determine local IP for router {router_ip}")


def _start_ephemeral_file_server(
    bind_ip: str,
    allowed_peer_ip: str,
    filename: str,
    payload: bytes,
):
    """
    Start a single-use ephemeral HTTP server bound to `bind_ip` on a random free port.
    Serves only `payload` at `/{token}/{filename}` to `allowed_peer_ip`.
    """
    token = secrets.token_hex(16)
    expected_path = f"/{token}/{filename}"
    effective_peer = _normalize_peer_ip("127.0.0.1" if bind_ip == "127.0.0.1" else allowed_peer_ip)
    state_lock = threading.Lock()
    served = {"done": False}

    class _SingleFileHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            if _normalize_peer_ip(self.client_address[0]) != effective_peer:
                self.send_error(403, "Forbidden")
                return
            req_path = self.path.split("?", 1)[0]
            if req_path != expected_path:
                self.send_error(404, "Not Found")
                return
            with state_lock:
                if served["done"]:
                    self.send_error(404, "Not Found")
                    return
                served["done"] = True
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    is_v6 = False
    try:
        is_v6 = ipaddress.ip_address(bind_ip).version == 6
    except ValueError:
        pass

    class _EphemeralHTTPServer(http.server.ThreadingHTTPServer):
        address_family = socket.AF_INET6 if is_v6 else socket.AF_INET

    bind_addr = "0.0.0.0" if not is_v6 else bind_ip
    server = _EphemeralHTTPServer((bind_addr, 0), _SingleFileHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port, expected_path


def _stop_all_supervisors(run_cmd) -> None:
    """Force-stop any running Watchdog/Adblock shell loops and Rust daemons."""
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
    run_cmd("rm -f /var/tmp/homeshield-daemon.canary /userconfig/homeshield-daemon /userconfig/homeshield-daemon.new")
    run_cmd("/userconfig/watchdog.sh </dev/null >/dev/null 2>&1 &")
    run_cmd("/userconfig/adblock.sh start")


def _resolve_peer_ip(router_ip: str) -> str:
    host = _strip_ipv6_brackets(router_ip)
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, 23, type=socket.SOCK_DGRAM)
            if infos:
                return str(ipaddress.ip_address(infos[0][4][0]))
        except (OSError, ValueError):
            pass
        return host


# =============================================================================
# RUST CANARY DEPLOYMENT WITH RESILIENCE
# =============================================================================

def deploy_rust_canary(run_cmd, router_ip: str, bin_path: Path = RUST_ARMV7_BIN) -> bool:
    """
    Transfer ARMv7 binary via ephemeral HTTP server into router RAM (/var/tmp),
    verify exact byte size & cryptographic digest + run canary check, promote to /userconfig/,
    and verify resident daemon health with automatic rollback on any failure.
    """
    router_ip = _validate_router_ip(router_ip)
    if not bin_path.exists():
        print(f"  [-] Rust ARMv7 binary not found at {bin_path}")
        return False

    bin_bytes = bin_path.read_bytes()
    expected_size = len(bin_bytes)
    expected_sha = hashlib.sha256(bin_bytes).hexdigest()
    expected_md5 = hashlib.md5(bin_bytes).hexdigest()
    local_ip = _get_local_ip_for_router(router_ip)
    allowed_peer_ip = _resolve_peer_ip(router_ip)
    server, port, url_path = _start_ephemeral_file_server(local_ip, allowed_peer_ip, bin_path.name, bin_bytes)
    host_part = f"[{local_ip}]" if ":" in local_ip else local_ip
    url = f"http://{host_part}:{port}{url_path}"
    canary_path = "/var/tmp/homeshield-daemon.canary"

    # Small delay to ensure HTTP server thread is fully ready before router connects
    time.sleep(0.3)

    retry_policy = RetryPolicy(max_attempts=2, base_delay=1.0, max_delay=3.0)

    try:
        print(f"  -> Serving {bin_path.name} ({expected_size} bytes, sha256:{expected_sha[:16]}...) on {url}")

        def _download_canary():
            dl_out = run_cmd(
                f"rm -f /var/tmp/hosts.new {canary_path}; "
                f"(trap '' TERM; exec /bin/curl -sf --connect-timeout 5 --max-time 30 '{url}' -o {canary_path}); echo DL_RC=$?"
            )
            if not re.search(r"(?m)^\s*DL_RC=0\s*$", dl_out):
                raise RuntimeError(f"Router HTTP pull failed:\n{dl_out}")
            return dl_out

        retry_policy.execute(_download_canary)

        # Verify size
        size_out = run_cmd(f"ls -l {canary_path} | awk '{{print \"SIZE=\" $5}}'")
        if not re.search(rf"(?m)^\s*SIZE={expected_size}\s*$", size_out):
            print(f"  [-] Size mismatch (expected SIZE={expected_size}), got:\n{size_out}")
            run_cmd(f"rm -f {canary_path}")
            return False

        # Verify digest
        digest_out = run_cmd(
            f"if command -v sha256sum >/dev/null 2>&1; then sha256sum {canary_path} | awk '{{print \"SHA256=\" $1}}'; "
            f"elif command -v md5sum >/dev/null 2>&1; then md5sum {canary_path} | awk '{{print \"MD5=\" $1}}'; "
            f"else printf 'DIGEST_%s\\n' 'UNAVAILABLE'; fi"
        )
        sha_m = re.search(r"(?m)^\s*SHA256=([0-9a-fA-F]{64})\s*$", digest_out)
        md5_m = re.search(r"(?m)^\s*MD5=([0-9a-fA-F]{32})\s*$", digest_out)
        if sha_m:
            if sha_m.group(1).lower() != expected_sha:
                print(f"  [-] SHA-256 mismatch (expected {expected_sha}, got {sha_m.group(1)})")
                run_cmd(f"rm -f {canary_path}")
                return False
        elif md5_m:
            if md5_m.group(1).lower() != expected_md5:
                print(f"  [-] MD5 mismatch (expected {expected_md5}, got {md5_m.group(1)})")
                run_cmd(f"rm -f {canary_path}")
                return False
        elif re.search(r"(?m)^\s*DIGEST_UNAVAILABLE\s*$", digest_out):
            print("  [!] Warning: sha256sum/md5sum unavailable on router; skipping digest verification.")
        else:
            print(f"  [-] Digest verification failed (unexpected output):\n{digest_out}")
            run_cmd(f"rm -f {canary_path}")
            return False

        print("  -> Running RAM Canary check (--version & status)...")
        canary_out = run_cmd(
            f"chmod 755 {canary_path} && {canary_path} --version && {canary_path} status; echo CANARY_RC=$?"
        )
        if not re.search(r"(?m)^\s*CANARY_RC=0\s*$", canary_out) or not re.search(
            r"(?m)^\s*homeshield-daemon\s+\S+", canary_out
        ):
            print(f"  [-] RAM Canary failed (ABI or runtime error):\n{canary_out}")
            run_cmd(f"rm -f {canary_path}")
            return False

        print("  -> RAM Canary PASSED! Promoting to /userconfig/homeshield-daemon...")
        promote_out = run_cmd(
            f"cp {canary_path} /userconfig/homeshield-daemon.new && "
            f"chmod 755 /userconfig/homeshield-daemon.new && "
            f"mv /userconfig/homeshield-daemon.new /userconfig/homeshield-daemon && "
            f"rm -f {canary_path}; printf 'PROMOTE_RC=%d\\n' $?"
        )
        if not re.search(r"(?m)^\s*PROMOTE_RC=0\s*$", promote_out):
            print(f"  [-] Flash promotion failed:\n{promote_out}")
            run_cmd(f"rm -f /userconfig/homeshield-daemon.new {canary_path}")
            return False

        print("  -> Switching supervisor from shell scripts to Rust Daemon...")
        _stop_all_supervisors(run_cmd)
        run_cmd("/userconfig/homeshield-daemon start")
        run_cmd("nohup /userconfig/homeshield-daemon daemon </dev/null >/dev/null 2>&1 &")
        time.sleep(2)

        verify_out = run_cmd(
            "ps | grep 'homeshield-daemon daemon' | grep -v grep; "
            "/userconfig/homeshield-daemon status; echo VERIFY_RC=$?"
        )
        if not re.search(r"(?m)^\s*VERIFY_RC=0\s*$", verify_out) or "Rust Daemon PID" not in verify_out:
            print(f"  [-] Rust Daemon failed post-switch health check:\n{verify_out}")
            _rollback_to_shell(run_cmd)
            return False

        print("\n=== HOMESHIELD RUST DAEMON STATUS ===")
        print(verify_out)
        return True
    finally:
        server.shutdown()
        server.server_close()


# =============================================================================
# MAIN DEPLOY WITH FULL RESILIENCE
# =============================================================================

def deploy_homeshield(ip: str = ROUTER_IP, engine: str = "auto") -> bool:
    ip = _validate_router_ip(ip)
    print(f"[*] Deploying HomeShield Engine (mode={engine}) to {ip}...")
    if not SCRIPT_PATH.exists() or not WATCHDOG_PATH.exists():
        print("Error: Missing script templates in scripts/")
        return False

    script_content = SCRIPT_PATH.read_text(encoding="utf-8")
    watchdog_content = WATCHDOG_PATH.read_text(encoding="utf-8")
    whitelist_content = WHITELIST_PATH.read_text(encoding="utf-8") if WHITELIST_PATH.exists() else ""
    conf_content = CONF_PATH.read_text(encoding="utf-8") if CONF_PATH.exists() else ""

    use_rust = engine == "rust" or (engine == "auto" and RUST_ARMV7_BIN.exists())

    # Initialize resilience components
    health = ConnectionHealth()
    circuit_breaker = CircuitBreaker(failure_threshold=3, recovery_timeout=30.0)
    session_mgr = TelnetSessionManager(ip, health, circuit_breaker)

    try:
        # Establish initial connection
        session_mgr.connect()

        # 1. Config
        if conf_content:
            print("  -> Updating /userconfig/adblock.conf...")
            session_mgr.upload_heredoc("/userconfig/adblock.conf", conf_content)

        # 2. Whitelist
        chk_wl = session_mgr.run_cmd("test -f /userconfig/whitelist.txt && printf 'EX%s\\n' 'ISTS'")
        if "EXISTS" not in chk_wl and whitelist_content:
            print("  -> Creating /userconfig/whitelist.txt...")
            session_mgr.upload_heredoc("/userconfig/whitelist.txt", whitelist_content)

        # 3. Always install/refresh Shell Engine as proven fallback safety net
        print("  -> Installing fallback shell engine (/userconfig/adblock.sh & watchdog.sh)...")
        session_mgr.upload_heredoc("/userconfig/adblock.sh", script_content)
        session_mgr.run_cmd("chmod 755 /userconfig/adblock.sh")
        session_mgr.upload_heredoc("/userconfig/watchdog.sh", watchdog_content)
        session_mgr.run_cmd("chmod 755 /userconfig/watchdog.sh")

        # 4. Rust canary (with connection refresh before HTTP pull)
        if use_rust:
            # Force connection refresh before curl download (per consensus)
            session_mgr.maybe_refresh(force=True)

            if deploy_rust_canary(session_mgr.run_cmd, ip, RUST_ARMV7_BIN):
                return True
            if engine == "rust":
                return False
            print("  [!] Falling back to shell supervisor after Rust canary abort.")

        print("  -> Starting shell watchdog daemon...")
        _stop_all_supervisors(session_mgr.run_cmd)
        session_mgr.run_cmd("rm -f /var/tmp/homeshield-daemon.canary /userconfig/homeshield-daemon /userconfig/homeshield-daemon.new")
        session_mgr.run_cmd("/userconfig/watchdog.sh </dev/null >/dev/null 2>&1 &")
        session_mgr.run_cmd("/userconfig/adblock.sh start")
        time.sleep(2)

        status = session_mgr.run_cmd("/userconfig/adblock.sh status")
        print("\n=== HOMESHIELD STATUS ===")
        print(status)
        return True
    except Exception as e:
        print(f"[-] Deployment failed: {e}")
        return False
    finally:
        session_mgr.close()


def _run_remote_engine_cmd(run_cmd, action: str) -> str:
    chk = run_cmd("test -x /userconfig/homeshield-daemon && printf 'RUST_%s\\n' 'OK'")
    if "RUST_OK" in chk:
        return run_cmd(f"/userconfig/homeshield-daemon {action}")
    return run_cmd(f"/userconfig/adblock.sh {action}")


def run_action(action: str, ip: str = ROUTER_IP) -> str:
    ip = _validate_router_ip(ip)
    sock, run_cmd = get_telnet_session(ip)
    try:
        return _run_remote_engine_cmd(run_cmd, action)
    finally:
        sock.close()


# =============================================================================
# REMAINING FUNCTIONS (unchanged)
# =============================================================================

_DOMAIN_LABEL_RE = r"[a-z0-9_](?:[-a-z0-9_]{0,61}[a-z0-9])?"
_DOMAIN_TLD_RE = r"(?=[a-z0-9-]*[a-z])[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?"
_VALID_DOMAIN_RE = re.compile(rf"^(?:{_DOMAIN_LABEL_RE}\.)+{_DOMAIN_TLD_RE}$")


def _validate_whitelist_domain(domain: str) -> str:
    clean = domain.strip().lower()
    if not clean or len(clean) > 253 or ".." in clean or not _VALID_DOMAIN_RE.match(clean):
        raise ValueError(f"Invalid domain name for whitelist: {domain!r}")
    return clean


def manage_whitelist(subaction: str, domain: str = "", ip: str = ROUTER_IP) -> None:
    ip = _validate_router_ip(ip)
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
                f"awk -v d='{clean_domain}' 'BEGIN{{found=0}} "
                f"{{line=$0; sub(/\\r$/,\"\",line); sub(/#.*/,\"\",line); sub(/^[ \\t]+/,\"\",line); "
                f"split(line,a,/[ \\t]+/); if(tolower(a[1])==d) found=1}} "
                f"END{{exit !found}}' "
                f"/userconfig/whitelist.txt 2>/dev/null || echo '{clean_domain}' >> /userconfig/whitelist.txt"
            )
            _run_remote_engine_cmd(run_cmd, "update")
            print("Updated and reloaded dnsmasq.")
        elif subaction == "remove":
            print(f"Removing '{clean_domain}' from router whitelist...")
            run_cmd(
                f"if [ -f /userconfig/whitelist.txt ]; then "
                f"awk -v d='{clean_domain}' "
                f"'{{line=$0; sub(/\\r$/,\"\",line); sub(/#.*/,\"\",line); sub(/^[ \\t]+/,\"\",line); "
                f"split(line,a,/[ \\t]+/); if(tolower(a[1])!=d) print}}' "
                f"/userconfig/whitelist.txt > /userconfig/whitelist.txt.tmp.$$ "
                f"&& mv -f /userconfig/whitelist.txt.tmp.$$ /userconfig/whitelist.txt "
                f"|| rm -f /userconfig/whitelist.txt.tmp.$$; fi"
            )
            _run_remote_engine_cmd(run_cmd, "update")
            print("Updated and reloaded dnsmasq.")
    finally:
        sock.close()


def uninstall_homeshield(ip: str = ROUTER_IP) -> bool:
    """Level 3 Rollback: cleanly uninstall HomeShield, flush DNS rules, and restore factory state."""
    ip = _validate_router_ip(ip)
    print(f"[*] Uninstalling HomeShield from {ip} (Level 3 Factory Revert)...")
    sock, run_cmd = get_telnet_session(ip)
    try:
        iface_out = run_cmd(
            "if [ -f /userconfig/adblock.conf ]; then "
            "awk -F= '/^[ \\t]*LAN_BRIDGE_IFACE=/{v=$2; sub(/#.*/,\"\",v); "
            "gsub(/^[ \\t\\\"\\x27]+|[ \\t\\r\\\"\\x27]+$/,\"\",v); print \"LAN_IFACE=\" v; exit}' "
            "/userconfig/adblock.conf; fi"
        )
        m_iface = re.search(r"(?m)^\s*LAN_IFACE=([^\r\n]+)\s*$", iface_out)
        raw_iface = m_iface.group(1).strip() if m_iface else ""
        if (
            re.match(r"^[A-Za-z0-9_.:-]{1,15}$", raw_iface)
            and ".." not in raw_iface
            and not raw_iface.startswith("-")
        ):
            lan_ifaces = [raw_iface] if raw_iface == "br0" else [raw_iface, "br0"]
        else:
            lan_ifaces = ["br0"]

        _stop_all_supervisors(run_cmd)
        rules = []
        for iface in lan_ifaces:
            rules.extend([
                f"iptables -t nat -D PREROUTING -i {iface} -p udp --dport 53 -j REDIRECT --to-ports 53",
                f"iptables -t nat -D PREROUTING -i {iface} -p tcp --dport 53 -j REDIRECT --to-ports 53",
                f"iptables -t nat -D POSTROUTING -o {iface} -s 192.168.1.0/24 -d 192.168.168.0/24 -j MASQUERADE",
                f"iptables -t nat -D POSTROUTING -o {iface} -s 192.168.168.0/24 -d 192.168.1.0/24 -j MASQUERADE",
                f"ip6tables -D FORWARD -i {iface} -p udp --dport 53 -j REJECT",
                f"ip6tables -D FORWARD -i {iface} -p tcp --dport 53 -j REJECT",
            ])
        rules.extend([
            "iptables -D FORWARD -p tcp --dport 853 -j REJECT --reject-with tcp-reset",
            "iptables -D FORWARD -p udp --dport 853 -j REJECT",
            "ip6tables -D FORWARD -p tcp --dport 853 -j REJECT --reject-with tcp-reset",
            "ip6tables -D FORWARD -p udp --dport 853 -j REJECT",
        ])
        run_cmd("; ".join(f"while {r} 2>/dev/null; do :; done" for r in rules))
        run_cmd(
            "if [ -s /var/tmp/hosts.base ]; then "
            "cp /var/tmp/hosts.base /var/tmp/hosts.restored.$$ && mv -f /var/tmp/hosts.restored.$$ /var/tmp/hosts; "
            "elif [ -f /var/tmp/hosts ]; then "
            "awk '$1 != \"0.0.0.0\" && $1 != \"::\"' /var/tmp/hosts > /var/tmp/hosts.restored.$$ "
            "&& ([ -s /var/tmp/hosts.restored.$$ ] || printf '127.0.0.1 localhost\\n' > /var/tmp/hosts.restored.$$) "
            "&& mv -f /var/tmp/hosts.restored.$$ /var/tmp/hosts; "
            "else printf '127.0.0.1 localhost\\n' > /var/tmp/hosts.restored.$$ "
            "&& mv -f /var/tmp/hosts.restored.$$ /var/tmp/hosts; fi "
            "&& rm -f /var/tmp/hosts.restored.$$ && killall -HUP dnsmasq 2>/dev/null"
        )
        run_cmd(
            "rm -rf /userconfig/homeshield-daemon /userconfig/homeshield-daemon.new "
            "/userconfig/router-guard-daemon /userconfig/adblock.* /userconfig/watchdog.sh "
            "/userconfig/whitelist.txt /userconfig/whitelist.txt.tmp.* /var/tmp/adblock.* /var/tmp/adblock_*.tmp "
            "/var/tmp/homeshield-daemon.canary /var/tmp/hosts.base /var/tmp/hosts.new* "
            "/var/tmp/hs_dl_rc /var/tmp/homeshield.lock 2>/dev/null"
        )
        print("[+] HomeShield successfully removed. Gateway restored to clean DNS state.")
        return True
    finally:
        sock.close()


def _run_nslookup(cmd: list[str]) -> str:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        return res.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return ""


def test_sinkhole(ip: str = ROUTER_IP) -> None:
    ip = _validate_router_ip(ip)
    print(f"[*] Testing HomeShield DNS Sinkhole on {ip}...")
    test_domains = ["doubleclick.net", "pagead2.googlesyndication.com", "adservice.google.com"]
    pass_domains = ["google.com", "kasikornbank.com", "apple.com"]

    print("\n--- Ad Domains (Must resolve to 0.0.0.0 & ::) ---")
    for d in test_domains:
        out4 = _run_nslookup(["nslookup", d, ip])
        v4 = [l.strip().split()[-1] for l in out4.splitlines() if "Address:" in l][-1] if "Address:" in out4 else "ERR"
        out6 = _run_nslookup(["nslookup", "-type=AAAA", d, ip])
        v6 = [l.strip().split()[-1] for l in out6.splitlines() if "address" in l][-1] if "address" in out6 else "ERR"
        status = "PASSED (BLOCKED)" if v4 == "0.0.0.0" else "FAILED"
        print(f"  {d:<30} -> IPv4: {v4:<10} | IPv6: {v6:<6} [{status}]")

    print("\n--- Whitelisted & Normal Domains (Must resolve to Real IP) ---")
    for d in pass_domains:
        out = _run_nslookup(["nslookup", d, ip])
        val = [l.strip().split()[-1] for l in out.splitlines() if "Address:" in l][-1] if "Address:" in out else "ERR"
        status = "PASSED" if val not in ("0.0.0.0", "ERR") else "BLOCKED_ERROR"
        print(f"  {d:<30} -> Real IP: {val} [{status}]")


def reboot_router(ip: str = ROUTER_IP, assume_yes: bool = False) -> int:
    """Safely reboot the router via Telnet and wait for Telnet port 23 to come back."""
    ip = _validate_router_ip(ip)
    if not assume_yes:
        try:
            answer = input(f"Reboot router at {ip}? Active connections will drop temporarily. [y/N]: ")
        except (EOFError, KeyboardInterrupt):
            print("\n[-] Reboot aborted.")
            return 1
        if answer.strip().lower() not in ("y", "yes"):
            print("[-] Reboot aborted.")
            return 1

    sock, run_cmd = get_telnet_session(ip)
    try:
        print(f"[*] Sending reboot command to {ip}...")
        try:
            run_cmd("reboot || /sbin/reboot")
        except (OSError, EOFError):
            pass
    finally:
        try:
            sock.close()
        except OSError:
            pass

    if TelnetClient is None:
        raise RuntimeError("Core ZTE telnet module not found.")

    print("[*] Waiting 15s for router to shut down...")
    time.sleep(15)
    print(f"[*] Polling Telnet ({ip}:23) every 5s (timeout: 300s)...")
    deadline = time.monotonic() + 300
    while True:
        if TelnetClient.probe_telnet(ip, timeout=2.0):
            print(f"[+] Router {ip} is back online (Telnet port 23 reachable).")
            return 0
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(5, remaining))

    print(f"[-] Timed out waiting for router {ip} (Telnet port 23) after 300s.")
    return 1


def handle_tv_command(args) -> int:
    args.ip = _validate_router_ip(args.ip)
    from core.tv_manager import TVManager
    mgr = TVManager()

    if args.tv_action == "discover":
        print(f"[*] Discovering Smart TVs on LAN via Router ({args.ip})...")
        devices = mgr.discover_tvs_from_router(args.ip, session_factory=get_telnet_session)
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
        print(f"[*] Running Safe Debloat on {args.tv_ip} (Dry Run: {args.dry_run})....")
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
    allow_remote_admin: bool = False,
) -> int:
    """Inspect, decrypt, patch Telnet/SuperAdmin unlock flags, and re-encode a ZTE config.bin."""
    if ZteCrypto is None:
        print("[-] Error: ZteCrypto module is unavailable (install pycryptodome).")
        return 1
    if not config_path or not os.path.exists(config_path):
        print(f"[-] Error: --config file not found: {config_path!r}")
        return 1
    if iv and not key:
        print("[-] Error: --iv requires --key to be specified.")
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

        patched_xml, patches = ZteCrypto.apply_base_unlock_patches(xml, allow_remote_admin=allow_remote_admin)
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
            "reboot",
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
    parser.add_argument("--allow-remote-admin", action="store_true", help="Opt-in: enable SuperAdmin RemoteAccess WAN ACL in unlock-config")
    parser.add_argument("--yes", action="store_true", help="Skip confirmation prompt for reboot")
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
            allow_remote_admin=args.allow_remote_admin,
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
    elif args.action == "reboot":
        return reboot_router(args.ip, assume_yes=args.yes)

    return 0


if __name__ == "__main__":
    sys.exit(main())