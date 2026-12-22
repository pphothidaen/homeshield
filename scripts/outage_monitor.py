#!/usr/bin/env python3
"""HomeShield LAN-side outage monitor (read-only).

Runs on a LAN client whose gateway is the router. Every INTERVAL seconds it probes:
  gw   : ICMP ping to the router
  dns  : DNS A query for google.com via the router (UDP/53)
  wan  : ICMP ping to 8.8.8.8 (client forwarding path)
  https: TCP connect to www.google.com:443 (uses the system resolver)

Each probe cycle is written as one JSON line to the log. When the state changes
(OK -> FAIL or FAIL -> OK), it also captures a read-only snapshot of the router web UI
(power-on time, memory usage, WAN/PPPoE status, PON status) using the owner's web
credentials from ROUTER_USER / ROUTER_PASS. Secrets are never logged.

Usage: ROUTER_USER=... ROUTER_PASS=... python3 scripts/outage_monitor.py [--log PATH] [--interval 30]
"""
from __future__ import annotations

import argparse
from collections import deque
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import random
import re
import socket
import struct
import subprocess
import time
import urllib.parse
import urllib.request

ROUTER = os.environ.get("ROUTER_HOST", "192.168.1.1")
SAFE_KEYS = {
    "PowerOnTime", "MemUsage", "CpuUsage1", "CpuUsage2", "SoftwareVer",
    "ConnStatus", "ConnStatus6", "ConnError", "UpTime", "wantype", "MTU",
    "RegStatus", "LosInfo", "RxPower", "TxPower", "PONOnTime", "Temp",
}


def ping(host: str, timeout_s: int = 2) -> bool:
    flag = ["-t", str(timeout_s)] if os.uname().sysname == "Darwin" else ["-W", str(timeout_s)]
    return subprocess.run(["ping", "-c", "1", *flag, host], capture_output=True, check=False).returncode == 0


def dns_query(server: str, name: str = "google.com", timeout: float = 3.0) -> str:
    """Minimal UDP DNS A query. Returns first A record, 'NOANSWER', or 'ERR:<reason>'."""
    qid = random.randint(0, 0xFFFF)
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    q += struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(q, (server, 53))
        data, _ = s.recvfrom(2048)
    except Exception as e:  # noqa: BLE001
        return f"ERR:{type(e).__name__}"
    finally:
        s.close()
    if len(data) < 12 or struct.unpack(">H", data[:2])[0] != qid:
        return "ERR:bad-reply"
    ancount = struct.unpack(">H", data[6:8])[0]
    i = 12
    while data[i] != 0:
        i += data[i] + 1
    i += 5
    for _ in range(ancount):
        if data[i] & 0xC0 == 0xC0:
            i += 2
        else:
            while data[i] != 0:
                i += data[i] + 1
            i += 1
        rtype, _, _, rdlen = struct.unpack(">HHIH", data[i:i + 10])
        i += 10
        if rtype == 1 and rdlen == 4:
            return socket.inet_ntoa(data[i:i + 4])
        i += rdlen
    return "NOANSWER"


def tcp_connect(host: str, port: int = 443, timeout: float = 4.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:  # noqa: BLE001
        return False


def probe() -> dict:
    dns = dns_query(ROUTER)
    r = {
        "gw": ping(ROUTER),
        "dns": dns,
        "wan": ping("8.8.8.8"),
        "https": tcp_connect("www.google.com"),
    }
    r["ok"] = r["gw"] and not dns.startswith("ERR") and r["wan"] and r["https"]
    return r


def router_snapshot() -> dict:
    user, pw = os.environ.get("ROUTER_USER"), os.environ.get("ROUTER_PASS")
    if not user or pw is None:
        return {"error": "ROUTER_USER/ROUTER_PASS not set"}
    base = f"http://{ROUTER}"
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    op.addheaders = [("User-Agent", "Mozilla/5.0"), ("X-Requested-With", "XMLHttpRequest")]

    def get(path: str) -> str:
        return op.open(base + path, timeout=10).read().decode("utf-8", "ignore")

    out: dict = {}
    try:
        get("/")
        sess = json.loads(get("/?_type=loginData&_tag=login_entry"))["sess_token"]
        tok = re.sub(r"<[^>]+>", "", get("/?_type=loginData&_tag=login_token")).strip()
        body = urllib.parse.urlencode({
            "action": "login",
            "Password": hashlib.sha256((pw + tok).encode()).hexdigest(),
            "Username": user,
            "_sessionTOKEN": sess,
        }).encode()
        res = json.loads(op.open(base + "/?_type=loginData&_tag=login_entry", body, timeout=10).read())
        if not res.get("login_need_refresh"):
            return {"error": f"web login failed: {res.get('loginErrMsg', '')}"}
        get("/")
        pages = [
            ("statusMgr", "devmgr_statusmgr_lua.lua"),
            ("ethWanStatus", "wan_internetstatus_lua.lua&TypeUplink=2&pageType=1"),
            ("ponopticalinfo", "optical_info_lua.lua"),
        ]
        for view, data in pages:
            get(f"/?_type=menuView&_tag={view}&Menu3Location=0")
            xml = get(f"/?_type=menuData&_tag={data}")
            for k, v in re.findall(r"<ParaName>([^<]*)</ParaName><ParaValue>([^<]*)</ParaValue>", xml):
                if k in SAFE_KEYS and k not in out:
                    out[k] = v
    except Exception as e:  # noqa: BLE001
        out["error"] = f"{type(e).__name__}: {e}"
    finally:
        try:
            op.open(base + "/?_type=loginData&_tag=logout_entry", b"IF_LogOff=1", timeout=5).read()
        except Exception as e:  # noqa: BLE001
            out.setdefault("logout_error", type(e).__name__)
    return out


def axiom_endpoint() -> tuple[str, str] | None:
    token = (os.environ.get("AXIOM_TOKEN") or "").strip()
    if not token:
        return None
    url = (os.environ.get("AXIOM_INGEST_URL") or "").strip()
    if not url:
        ds = (os.environ.get("AXIOM_DATASET") or "homeshield").strip()
        url = f"https://eu-central-1.aws.edge.axiom.co/v1/ingest/{ds}"
    return url, token


def ship_to_axiom(events: list[dict]) -> bool:
    """POST a JSON array of events to Axiom. Returns True on HTTP 2xx."""
    cfg = axiom_endpoint()
    if not cfg or not events:
        return False
    url, token = cfg
    req = urllib.request.Request(
        url,
        data=json.dumps(events).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": "HomeShield-Recorder/1.4",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return 200 <= resp.status < 300
    except Exception:  # noqa: BLE001
        return False


def enqueue_or_ship(rec: dict, queue_dir: Path) -> str:
    """Ship event to Axiom; on failure persist to store-and-forward queue."""
    if not axiom_endpoint():
        return "disabled"
    queue_dir.mkdir(parents=True, exist_ok=True)
    # First flush any previously queued offline incidents in chronological order
    for pending in sorted(queue_dir.glob("*.json")):
        try:
            payload = json.loads(pending.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            pending.unlink(missing_ok=True)
            continue
        if ship_to_axiom([payload]):
            pending.unlink(missing_ok=True)
        else:
            break
    if ship_to_axiom([rec]):
        return "shipped"
    name = f"{int(time.time() * 1000)}.json"
    tmp = queue_dir / f".{name}.tmp"
    tmp.write_text(json.dumps(rec), encoding="utf-8")
    tmp.replace(queue_dir / name)
    return "queued"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--log", default=os.path.expanduser("~/homeshield-outage.jsonl"))
    ap.add_argument("--queue-dir", default=os.path.expanduser("~/.homeshield-axiom-queue"))
    ap.add_argument("--interval", type=int, default=30)
    ap.add_argument("--snapshot-every", type=int, default=900, help="periodic router snapshot (s); 0=off")
    ap.add_argument("--once", action="store_true")
    a = ap.parse_args()
    queue_dir = Path(a.queue_dir)
    ring: deque[dict] = deque(maxlen=20)
    last_ok = None
    last_snap = 0.0
    while True:
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **probe()}
        if rec["ok"] != last_ok:
            rec["event"] = "START" if last_ok is None else ("RECOVERED" if rec["ok"] else "OUTAGE")
            last_ok = rec["ok"]
        elif a.snapshot_every and time.monotonic() - last_snap >= a.snapshot_every:
            rec["event"] = "PERIODIC"
        if "event" in rec:
            rec["router"] = router_snapshot()
            if rec["event"] in ("OUTAGE", "RECOVERED") and ring:
                rec["pre_context"] = list(ring)
            rec["axiom"] = enqueue_or_ship(rec, queue_dir)
            last_snap = time.monotonic()
        else:
            ring.append(rec)
        with open(a.log, "a") as f:
            f.write(json.dumps(rec) + "\n")
        if a.once:
            print(json.dumps(rec))
            return 0
        time.sleep(a.interval)


if __name__ == "__main__":
    raise SystemExit(main())
