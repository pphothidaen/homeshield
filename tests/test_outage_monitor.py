import importlib.util
import socket
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "outage_monitor", Path(__file__).resolve().parents[1] / "scripts" / "outage_monitor.py"
)
om = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(om)


def test_safe_keys_exclude_secrets():
    for k in om.SAFE_KEYS:
        assert not any(s in k.lower() for s in ("pass", "user", "serial", "mac", "ipaddr", "gateway"))


def test_dns_query_unreachable_returns_error():
    # Bind then close a UDP port on loopback so nothing is listening.
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.close()
    res = om.dns_query("127.0.0.1", timeout=0.5)
    assert res.startswith("ERR:")


def test_router_snapshot_without_credentials(monkeypatch):
    monkeypatch.delenv("ROUTER_USER", raising=False)
    monkeypatch.delenv("ROUTER_PASS", raising=False)
    assert "error" in om.router_snapshot()
