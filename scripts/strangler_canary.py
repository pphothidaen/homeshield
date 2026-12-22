#!/usr/bin/env python3
"""Build a local, router-safe strangler-canary plan.

This tool never changes a router, WAN/ISP setting, or firewall. It validates a
single canary client + single domain and writes a JSON plan with an explicit
rollback path. Default mode is observe (no enforcement); block mode requires an
explicit confirmation flag.

Usage:
  python3 scripts/strangler_canary.py \
    --client AA:BB:CC:DD:EE:FF \
    --domain example.com \
    --facade 192.168.1.50:53 \
    --mode observe \
    --out /tmp/strangler-canary.json

Exit codes: 0 success, 2 validation error, 3 I/O error.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = "homeshield.strangler.canary/v1"
MAC_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)


class ValidationError(ValueError):
    """Raised when a canary scope or plan is not safe/complete."""


def _clean_client(value: str) -> str:
    client = (value or "").strip()
    if not client:
        raise ValidationError("--client is required")
    if any(ch in client for ch in ", \t"):
        raise ValidationError("exactly one canary client is allowed (no lists/commas)")
    if MAC_RE.match(client):
        return client.lower()
    try:
        ip = ipaddress.ip_address(client)
    except ValueError as exc:
        raise ValidationError(f"--client is not a valid MAC or IP: {value!r}") from exc
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback:
        raise ValidationError("--client must be a LAN client, not unspecified/multicast/loopback")
    return str(ip)


def _clean_domain(value: str) -> str:
    domain = (value or "").strip().lower().rstrip(".")
    if not domain:
        raise ValidationError("--domain is required")
    if any(ch in domain for ch in ", /*?[]"):
        raise ValidationError("--domain must be a single DNS name (no lists, paths, wildcards, or query)")
    if "*" in domain or "?" in domain:
        raise ValidationError("wildcards are not allowed; scope must be one exact domain")
    if domain in {"all", "any", "local", "lan"}:
        raise ValidationError(f"--domain {domain!r} is too broad; use one exact domain")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise ValidationError("--domain must be a DNS name, not a bare IP address")
    if not DOMAIN_RE.match(domain):
        raise ValidationError(f"--domain is not a valid DNS name: {value!r}")
    return domain


def _clean_facade(value: str) -> tuple[str, int]:
    raw = (value or "").strip()
    if any(ch.isspace() for ch in raw):
        raise ValidationError("--facade must not contain whitespace")
    if raw.count(":") != 1:
        raise ValidationError("--facade must be HOST:PORT (IPv6 literals are not supported here)")
    host, port_raw = raw.split(":", 1)
    host = host.strip()
    if not host:
        raise ValidationError("--facade host is required")
    try:
        port = int(port_raw, 10)
    except ValueError as exc:
        raise ValidationError(f"--facade port is not numeric: {port_raw!r}") from exc
    if not 1 <= port <= 65535:
        raise ValidationError("--facade port must be 1-65535")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if ip.is_unspecified or ip.is_multicast:
            raise ValidationError("--facade must not be unspecified/multicast")
    return host, port


def build_plan(
    client: str,
    domain: str,
    facade: str,
    mode: str = "observe",
    confirm_canary: bool = False,
) -> dict[str, Any]:
    """Validate scope and return a local plan. No network or router access."""
    if mode not in {"observe", "block"}:
        raise ValidationError("--mode must be observe or block")
    client = _clean_client(client)
    domain = _clean_domain(domain)
    host, port = _clean_facade(facade)
    if mode == "block" and not confirm_canary:
        raise ValidationError("block mode requires --confirm-canary (owner-approved single canary)")
    enforcement = mode == "block"
    return {
        "schema": SCHEMA,
        "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": mode,
        "enforcement": enforcement,
        "canary": {"client": client, "domain": domain},
        "facade": {"host": host, "port": port, "transport": "dns"},
        "scope": {
            "single_client": True,
            "single_domain": True,
            "wildcards": False,
            "router_changes": [],
        },
        "rollback": [
            "Remove the canary client's DNS/proxy override (or restore the previous resolver).",
            "If block was enabled, disable the facade rule for the single domain.",
            "Verify the canary client and one other client return to the legacy path.",
        ],
        "guardrails": [
            "No router/WAN/ISP/firewall changes are made by this planner.",
            "Canary scope is one client and one exact domain only.",
            "Do not enable block without owner approval and a tested rollback.",
            "Do not store plaintext credentials in the plan or repo.",
        ],
    }


def _write_plan(path: Path, plan: dict[str, Any], force: bool) -> None:
    if path.is_symlink():
        raise ValidationError(f"refusing symlink output: {path}")
    if path.exists() and not path.is_file():
        raise ValidationError(f"output path is not a regular file: {path}")
    if path.exists() and not force:
        raise ValidationError(f"refusing to overwrite existing file without --force: {path}")
    payload = json.dumps(plan, indent=2, sort_keys=True) + "\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if not force:
        flags |= os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        f = os.fdopen(fd, "w", encoding="utf-8")
    except Exception:
        os.close(fd)
        raise
    with f:
        f.write(payload)
    os.chmod(path, 0o600)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Plan a low-risk strangler canary (local only).")
    parser.add_argument("--client", required=True, help="one canary client MAC or IP")
    parser.add_argument("--domain", required=True, help="one exact DNS name (no wildcard)")
    parser.add_argument("--facade", required=True, help="facade HOST:PORT (DNS)")
    parser.add_argument("--mode", choices=["observe", "block"], default="observe")
    parser.add_argument("--confirm-canary", action="store_true", help="required for --mode block")
    parser.add_argument("--out", type=Path, help="write a 0600 JSON plan here")
    parser.add_argument("--check", action="store_true", help="print the validated plan and exit")
    parser.add_argument("--force", action="store_true", help="allow overwriting --out")
    args = parser.parse_args(argv)

    try:
        plan = build_plan(
            args.client,
            args.domain,
            args.facade,
            mode=args.mode,
            confirm_canary=args.confirm_canary,
        )
    except ValidationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.check:
        print(json.dumps(plan, indent=2, sort_keys=True))
        return 0

    if args.out:
        try:
            _write_plan(args.out, plan, args.force)
        except ValidationError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 3
        print(f"wrote {args.out} (mode 0600)")
    else:
        print(json.dumps(plan, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())