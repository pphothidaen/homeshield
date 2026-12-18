#!/usr/bin/env python3
"""
ZTE F6107A Telnet & Command Execution Engine.
Handles port probing, authentication, ZTE restricted menu bypass (Ctrl+C),
and DB command execution (`sendcmd 1 DB ...`).
"""

import socket
import time
import re

MAX_TELNET_BUFFER = 4 * 1024 * 1024

_IAC = 0xFF
_SE = 0xF0
_SB = 0xFA
_WILL = 0xFB
_DONT = 0xFE


def _strip_iac(buf: bytes) -> bytes:
    """Strip RFC 854 Telnet IAC subnegotiations and option commands (single-pass state machine)."""
    if b"\xff" not in buf:
        return bytes(buf) if isinstance(buf, bytearray) else buf

    out = bytearray()
    i = 0
    n = len(buf)
    while i < n:
        if buf[i] != _IAC:
            out.append(buf[i])
            i += 1
            continue
        if i + 1 >= n:
            break
        cmd = buf[i + 1]
        if cmd == _IAC:
            out.append(_IAC)
            i += 2
        elif _WILL <= cmd <= _DONT:
            i = min(i + 3, n)
        elif cmd == _SB:
            i += 2
            while i < n:
                if buf[i] == _IAC:
                    if i + 1 >= n:
                        i = n
                        break
                    if buf[i + 1] == _IAC:
                        # IAC IAC inside subnegotiation -> escaped IAC in subneg data, but subneg is stripped entirely
                        i += 2
                        continue
                    if buf[i + 1] == _SE:
                        i += 2
                        break
                    i += 2
                else:
                    i += 1
        else:
            i += 2
    return bytes(out)


def _normalize_host(ip: str) -> str:
    """Strip optional IPv6 square brackets for socket.create_connection."""
    host = (ip or "").strip()
    if host.startswith("[") and host.endswith("]"):
        return host[1:-1]
    return host


def _validate_credential(val: str, label: str) -> str:
    """Reject control characters in Telnet credentials to prevent command/line injection."""
    if not isinstance(val, str):
        raise ValueError(f"Telnet {label} must be a string")
    if any(ch in val for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"Telnet {label} contains forbidden control characters")
    return val


def _recv_until(sock, predicate, timeout: float = 5.0, max_bytes: int = MAX_TELNET_BUFFER) -> bytes:
    """Read from socket until predicate(_strip_iac(buf)) holds, deadline expires, or max_bytes reached.
    
    On socket.timeout, continue waiting instead of breaking - the overall deadline
    is enforced by the `remaining <= 0` check at the top of the loop. This handles
    slow routers (like ZTE F6107A) that send large heredoc responses in bursts with pauses.
    """
    deadline = time.monotonic() + timeout
    buf = bytearray()
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock.settimeout(remaining)
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            # Socket timeout - no data received in this interval, but overall deadline
            # may still have time. Continue waiting instead of returning partial buffer.
            continue
        if not chunk:
            # Connection closed by peer
            break
        if len(buf) + len(chunk) > max_bytes:
            raise RuntimeError(f"Telnet response exceeded {max_bytes} byte limit")
        buf.extend(chunk)
        if predicate(_strip_iac(buf)):
            break
    return bytes(buf)


def _has_shell_prompt(buf: bytes) -> bool:
    """Return True only when buffer ends at an interactive Unix shell prompt (not a login banner).
    
    Critical: A real shell prompt NEVER ends with a newline - it sits waiting for input.
    Heredoc content lines always end with newlines, so this check prevents false positives
    during file uploads via heredoc (e.g., watchdog.sh deployment).
    """
    cleaned = _strip_iac(buf)
    
    # Real shell prompt never ends with newline - it's waiting for input
    if cleaned.endswith(b"\n") or cleaned.endswith(b"\r"):
        return False
    
    lower = cleaned.lower()
    if b"login incorrect" in lower or lower.rstrip().endswith(b"login:"):
        return False
    
    # Match shell prompt at end of buffer - must be at start of line (after \r\n or at start)
    # Known prompt patterns on ZTE/BusyBox:
    #   root@hostname:path# 
    #   root@hostname:path$
    #   user@hostname:path#
    #   user@hostname:path$
    #   # 
    #   $
    # All followed by optional whitespace, NO trailing newline
    return bool(re.search(
        rb"(?:^|[\r\n])"
        rb"(?:"
        rb"root@[^\r\n:]+:[^\r\n]*[#\$]"  # root@host:path# or $
        rb"|"
        rb"[^\r\n@\s]+@[^\r\n:]+:[^\r\n]*[#\$]"  # user@host:path# or $ (user can't have @ or space)
        rb"|"
        rb"(?:/[^\r\n\s]*|~)[ \t]+[#\$]"  # BusyBox path-prefixed prompt like '/ # ' or '~ $ '
        rb"|"
        rb"[#\$]"  # bare # or $ at start of line
        rb")"
        rb"[ \t]*\Z",
        cleaned
    ))


class TelnetClient:
    @staticmethod
    def probe_port(ip, port, timeout=1.0):
        host = _normalize_host(ip)
        s = None
        try:
            s = socket.create_connection((host, port), timeout=timeout)
            return True
        except Exception:
            return False
        finally:
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass

    @classmethod
    def probe_http(cls, ip="192.168.1.1", timeout=1.0):
        return cls.probe_port(ip, 80, timeout=timeout)

    @classmethod
    def probe_telnet(cls, ip="192.168.1.1", timeout=1.0):
        return cls.probe_port(ip, 23, timeout=timeout)

    @classmethod
    def get_candidate_creds(cls, username="root", password="admin"):
        """Returns list of candidate credentials for Telnet login attempts."""
        candidate_creds = [(username, password)]
        if (username, password) != ("root", "admin"):
            candidate_creds.append(("root", "admin"))
        if (username, password) != ("root", "!@#$%12345"):
            candidate_creds.append(("root", "!@#$%12345"))
        if (username, password) != ("root", "root"):
            candidate_creds.append(("root", "root"))
        return candidate_creds

    @classmethod
    def create_session(cls, ip, username, password, max_retries=3, allow_default_fallbacks: bool = True):
        """Connects to Telnet, authenticates, escapes the restricted menu, and returns (sock, run_cmd_fn)."""
        _validate_credential(username, "username")
        _validate_credential(password, "password")
        candidate_creds = cls.get_candidate_creds(username, password) if allow_default_fallbacks else [(username, password)]

        host = _normalize_host(ip)
        sock = None
        for attempt in range(1, max_retries + 1):
            for u, p in candidate_creds:
                s = None
                try:
                    s = socket.create_connection((host, 23), timeout=5.0)
                    s.settimeout(5.0)
                    buf = _recv_until(s, lambda b: b"login:" in b.lower(), timeout=5.0)
                    if b"login:" not in _strip_iac(buf).lower():
                        raise TimeoutError("Timed out waiting for Telnet login prompt")

                    s.sendall(u.encode() + b"\r\n")
                    time.sleep(0.3)

                    buf = _recv_until(s, lambda b: b"password:" in b.lower(), timeout=5.0)
                    if b"password:" not in _strip_iac(buf).lower():
                        raise TimeoutError("Timed out waiting for Telnet password prompt")

                    s.sendall(p.encode() + b"\r\n")
                    time.sleep(0.5)

                    # Send Ctrl+C to break out of ZTE PLOAM menu
                    s.sendall(b"\x03\r\n")
                    time.sleep(0.3)

                    # Read banner
                    s.setblocking(False)
                    banner = b""
                    try:
                        time.sleep(0.3)
                        banner = s.recv(4096)
                    except Exception:
                        pass
                    s.setblocking(True)
                    s.settimeout(10.0)

                    if _has_shell_prompt(banner):
                        sock = s
                        break

                    # Try sending Ctrl+C again
                    s.sendall(b"\x03\r\n")
                    time.sleep(0.3)
                    s.setblocking(False)
                    try:
                        time.sleep(0.3)
                        banner += s.recv(4096)
                    except Exception:
                        pass
                    s.setblocking(True)
                    s.settimeout(10.0)

                    if _has_shell_prompt(banner):
                        sock = s
                        break
                    s.close()
                except Exception as e:
                    if s is not None:
                        try:
                            s.close()
                        except Exception:
                            pass
                    if isinstance(e, ConnectionRefusedError) or "Connection refused" in str(e):
                        raise e
                    continue
            if sock:
                break
            if attempt < max_retries:
                time.sleep(1.0)

        if not sock:
            raise RuntimeError(f"Could not connect or authenticate to Telnet at {ip}:23")

        def run_cmd(cmd_str, timeout=45.0):
            sock.sendall(cmd_str.strip().encode() + b"\r\n")
            time.sleep(0.4)
            resp = _recv_until(sock, _has_shell_prompt, timeout=timeout, max_bytes=MAX_TELNET_BUFFER)
            return _strip_iac(resp).decode("latin-1", errors="ignore")

        return sock, run_cmd
