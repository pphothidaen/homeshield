# 📖 HomeShield Operations Playbook & Rollback Plan

> **Carrier-Grade Operational Runbook, Disaster Recovery, and Fail-Safe Rollback Strategy**  
> *Target Environments: GPON/EPON ONTs, OpenWrt Gateways, Asuswrt-Merlin Routers, and Managed L3 Switches.*  
> 📚 **See also:** [HomeShield Documentation Appendix & Index](APPENDIX.md) • [Main README](../README.md) • [Development & CI/CD checks](../CONTRIBUTING.md) • [Current engineering handoff](HANDOFF.md)

---

## 📑 Table of Contents

1. [Operational Overview & Safety Principles](#1-operational-overview--safety-principles)
2. [Phase 1: Pre-Flight & Readiness Check](#2-phase-1-pre-flight--readiness-check)
3. [Phase 2: Deployment & RAM Canary Verification](#3-phase-2-deployment--ram-canary-verification)
4. [Phase 3: Routine Operations & Health Auditing](#4-phase-3-routine-operations--health-auditing)
5. [Phase 4: The Atomic Toggle Feature Playbook](#5-phase-4-the-atomic-toggle-feature-playbook)
6. [Phase 5: Whitelist & Exception Management](#6-phase-5-whitelist--exception-management)
7. [Phase 6: Universal Device & Smart TV Companion Operations](#7-phase-6-universal-device--smart-tv-companion-operations)
8. [Phase 7: Incident Response Runbook](#8-phase-7-incident-response-runbook)
9. [Phase 8: Multi-Tier Rollback & Disaster Recovery Plan](#9-phase-8-multi-tier-rollback--disaster-recovery-plan)
10. [Post-Rollback Health Checklist](#10-post-rollback-health-checklist)
11. [Phase 1.5 Acceptance Criteria (7-Point Verification Checklist)](#11-phase-15-acceptance-criteria-7-point-verification-checklist)
12. [Phase 2 Operations: Memory Guard, Blocklist Profiles, and 24h Observation](#12-phase-2-operations-memory-guard-blocklist-profiles-and-24h-observation)

---

> **Development/CI note:** ARMv7 releases use a **decoupled pull-based deployment loop**: `.github/workflows/armv7-musl-ci-cd.yml` builds, tests, signs, and publishes the release (`awaiting_pull`), then `scripts/deploy-to-router.sh` pulls and verifies the release on `192.168.1.1` from your local workstation and signals completion back to `.github/workflows/deploy-confirm.yml` via `repository_dispatch` (`router-deployed`).

## 1. Operational Overview & Safety Principles

HomeShield runs directly inside resource-constrained network gateways (such as ZTE ZXHN, Huawei EchoLife, ASUS, and OpenWrt devices with 256–512 MB RAM and 8–16 MB Flash). All operations must adhere to three foundational rules:

1. **Zero Flash Wear:** Never write volatile or unverified data directly to `/userconfig/` (NAND Flash). Everything is processed in RAM (`/var/tmp`) and promoted to Flash only after size and FNV-1a checksum verification.
2. **Fail-Closed Gatekeeper:** If upstream feeds or CDN artifacts return fewer unique valid domains than `min_valid_lines` (default: 1,000), the update is aborted and the active sinkhole remains untouched.
3. **Zero-Touch Client Policy:** Never modify, sideload, or alter carrier set-top boxes, digital TV entitlement services, or client root certificates.

---

## 2. Phase 1: Pre-Flight & Readiness Check

Before deploying or performing maintenance on a gateway, execute pre-flight checks from your management workstation:

```bash
# 1. Verify network reachability and latency to gateway
ping -c 3 192.168.1.1

# 2. Verify gateway port 23 (Telnet) or 22 (SSH) availability
nc -zv 192.168.1.1 23 || nc -zv 192.168.1.1 22

# 3. Verify workstation Python & Rust test suites
python3 -m pytest tests/ -q
cargo test --manifest-path rust/Cargo.toml --workspace -q
```

*Expected Status:* Ping response `< 2 ms`, port open, full Rust (`cargo test --workspace`) + Python (`pytest`) CI test suite passes.

---

## 3. Phase 2: Deployment & RAM Canary Verification

HomeShield employs a **Two-Stage RAM Canary Deployment** to eliminate bricking risks:

```bash
# Deploy embedded Rust daemon (default: Factory Mode -> Direct Telnet fallback)
python3 homeshield.py deploy --ip 192.168.1.1 --engine rust

# Hardened ZTE F6107A (PON_6.0 / PON_7.0+):
# 1. Backup config.bin from Web UI (Management -> Backup & Restore)
# 2. Patch Telnet unlock flags (use --serial / --mac for Payload Type 5, or --key / --iv if custom).
#    Default is LAN-only: keeps RemoteAccess="0" with RFC1918 RemoteAccessWhitelist
#    (192.168.0.0/16,10.0.0.0/8,172.16.0.0/12) and writes output with 0600 permissions.
#    Pass --allow-remote-admin only if you explicitly want WAN SuperAdmin RemoteAccess="1".
python3 homeshield.py unlock-config --config config.bin --serial <GPON_SN> --mac <MAC>
# 3. Restore config_unlocked.bin via Web UI (LAN ports 2-4), wait ~60s, then deploy:
python3 homeshield.py deploy --ip 192.168.1.1 --no-factory --telnet-user root --telnet-pass admin
```

### What Happens Internally:
1. **RAM Staging:** Daemon binary (`445 KB`) is downloaded into volatile RAM (`/var/tmp/homeshield-daemon.canary`).
2. **Canary Execution:** The router executes `/var/tmp/homeshield-daemon.canary --version` and `status` in memory.
3. **Promotion on Success:** Only when the canary returns exit code `0` is the binary promoted to persistent Flash (`/userconfig/homeshield-daemon`).
4. **Auto-Rollback on ABI Failure:** If the binary fails (e.g. `SIGILL` due to float ABI incompatibility), the deployment script immediately purges RAM and falls back to the universal POSIX shell engine (`scripts/adblock.sh`).

---

## 4. Phase 3: Routine Operations & Health Auditing

### Daily Autonomous Health Check
HomeShield refreshes blocklists automatically every 24 hours (`UPDATE_INTERVAL_SECONDS = 86400`). To audit live status:

```bash
python3 homeshield.py status --ip 192.168.1.1
```

*Expected Output:*
```text
STATUS: ACTIVE
BLOCKED_DOMAINS: 552276
LAST_UPDATE: 2026-11-25 03:06:17
NEXT_UPDATE: IN 0d 13h (autonomous)
ROUTER_AUTONOMY: FULLY_AUTONOMOUS (Rust Daemon PID 14775)
```

### Manual Trigger for Blocklist Sync
```bash
python3 homeshield.py update --ip 192.168.1.1
```
*Flash Protection Guarantee:* If the CDN blocklist has not changed, the FNV-1a checksum check will skip rewriting Flash ROM and skip restarting `dnsmasq`.

---

## 5. Phase 4: The Atomic Toggle Feature Playbook

The **Toggle Feature** allows administrators or family members to instantly pause or resume network-wide ad blocking without rebooting the router, killing background daemons, or interrupting active connections.

### Operational Use Cases:
- **Streaming Ad-Gated Video:** Temporarily pausing to allow a mandatory reward ad on a smartphone or game console.
- **Diagnostic Testing:** Verifying whether a site's visual glitch is caused by DNS blocking or an external CDN outage.
- **A/B Performance Auditing:** Running Before/After tests (such as TurtleCute or Speedtest) to measure DNS latency.

### How to Execute:
```bash
# Toggle state in a single command (from workstation)
python3 homeshield.py toggle --ip 192.168.1.1
```

Or directly inside the router terminal:
```sh
/userconfig/homeshield-daemon toggle
# Or on shell engine:
/userconfig/adblock.sh toggle
```

### State Transition Matrix:

| Current State | Command | New State | DNS Resolution for `doubleclick.net` | Transition Time | Daemon State |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **ACTIVE** | `toggle` | **PAUSED** | Resolved to real IP (e.g. `142.250.66.110`) | `< 100 ms` | Running (Timer intact) |
| **PAUSED** | `toggle` | **ACTIVE** | Sinkholed to `0.0.0.0` & `::` | `< 100 ms` | Running (Timer intact) |

### Technical Mechanism:

```mermaid
flowchart TD
    CMD["🖥️ User Command: toggle\n(homeshield toggle --ip 192.168.1.1)"]
    CHECK["🔍 Check /var/tmp/adblock.paused"]
    CMD --> CHECK

    CHECK -->|"State = ACTIVE"| ACT_1
    CHECK -->|"State = PAUSED"| PAU_1

    subgraph ActiveFlow["🔴 ACTIVE → PAUSED"]
        ACT_1["1️⃣ Restore /var/tmp/hosts.base\n(Fallback: 127.0.0.1 localhost)"]
        ACT_2["2️⃣ Update state → PAUSED"]
        ACT_3["3️⃣ Send SIGHUP to dnsmasq\n(Reloads instantly — zero dropped packets)"]
        ACT_1 --> ACT_2 --> ACT_3
    end

    subgraph PausedFlow["🟢 PAUSED → ACTIVE"]
        PAU_1["1️⃣ Copy /userconfig/adblock.hosts\n→ /var/tmp/hosts"]
        PAU_2["2️⃣ Update state → ACTIVE"]
        PAU_3["3️⃣ Send SIGHUP to dnsmasq\n(Dual-stack sinkholing restored)"]
        PAU_1 --> PAU_2 --> PAU_3
    end

    ACT_3 --> RESULT_P["⏸️ DNS pass-through\ndoubleclick.net → 142.250.66.110\n(Transition < 100 ms)"]
    PAU_3 --> RESULT_A["🛡️ DNS sinkholed\ndoubleclick.net → 0.0.0.0 & ::\n(Transition < 100 ms)"]

    classDef cmdStyle fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef checkStyle fill:#f3e5f5,stroke:#6a1b9a,stroke-width:2px,color:#4a148c
    classDef activeStyle fill:#ffebee,stroke:#c62828,stroke-width:1px,color:#b71c1c
    classDef pausedStyle fill:#e8f5e9,stroke:#2e7d32,stroke-width:1px,color:#1b5e20
    classDef resultStyle fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100

    class CMD cmdStyle
    class CHECK checkStyle
    class ACT_1,ACT_2,ACT_3 activeStyle
    class PAU_1,PAU_2,PAU_3 pausedStyle
    class RESULT_P,RESULT_A resultStyle
```

---

## 6. Phase 5: Whitelist & Exception Management

To ensure zero breakage of essential digital services (mobile banking, government services, push notifications):

```bash
# 1. List active whitelisted domains (Rust CLI / Python CLI)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist list --ip 192.168.1.1
# python3 homeshield.py whitelist --whitelist-action list

# 2. Add domain to whitelist (Instant reload)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist add portal.service.gov --ip 192.168.1.1
# python3 homeshield.py whitelist --whitelist-action add --domain portal.service.gov

# 3. Remove domain from whitelist
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist remove tracker-test.com --ip 192.168.1.1
# python3 homeshield.py whitelist --whitelist-action remove --domain tracker-test.com

# 4. Lifecycle control & diagnostics via Rust CLI (start/resume, stop/pause, check)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- stop --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- start --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- check --ip 192.168.1.1
```

---

## 7. Phase 6: Universal Device & Smart TV Companion Operations

HomeShield's device companion manages Android TV, Google TV, Fire TV, and ADB-enabled smartphones/tablets/IoT devices over Wi-Fi without installing client apps:

```bash
# Step 1: Discover TVs, Phones, Cameras & IoT devices from Router DHCP/ARP table
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device discover --ip 192.168.1.1
# Or via Python: python3 homeshield.py device --tv-action discover

# Step 2: Audit installed packages against CleanYourTV + built-in OEM telemetry facts
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device analyze --target 192.168.1.50

# Step 3: Run safe simulation (Dry Run)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50 --dry-run

# Step 4: Execute safe debloat (Auto-generates backup & standalone rollback script)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50
```

---

## 8. Phase 7: Incident Response Runbook

### 🚨 Emergency Matrix

| Symptom | Immediate Action | Rollback | Kill Switch |
| :--- | :--- | :--- | :--- |
| **Websites not loading (false-positive block)** | Run `python3 homeshield.py test --ip 192.168.1.1`, then `toggle` to `PAUSED` | Level 1 (`toggle`, `< 100 ms`), then whitelist domain | `touch /userconfig/homeshield.disable` |
| **ZTE Deceive/Captive Mode (`10.10.10.10`, `ip_forward=0`, WAN `ppp0` up)** | Wait 2 ticks (~120s) for auto-heal or check `/var/tmp/homeshield-heal.log` & `/var/tmp/hs-forensics/`; apply Incident D Telnet fix (no reboot unless `cspd` re-injects) or set `DRY_RUN=1` to observe | `python3 homeshield.py reboot --ip 192.168.1.1` (only if `cspd` re-injects) or Level 3 uninstall | `touch /userconfig/homeshield.disable` |
| **Firmware (`cspd`) overwrote `/var/tmp/hosts`** | Wait 5s for `Supervisor::tick()` auto-relink or run `python3 homeshield.py update --ip 192.168.1.1` | Level 1 (`toggle`) or Level 2 (`--engine shell`) | `touch /userconfig/homeshield.disable` |
| **Low RAM / OOM pressure (`MemAvailable < 20 MB`, `dnsmasq` > 48 MB RSS)** | Check `grep MemAvailable /proc/meminfo` & `/var/tmp/hs-mem.log`; `DNSMASQ_MAX_RSS_KB=49152` auto-reclaims `dnsmasq` heap; Memory Guard pauses sinkhole below `MEM_GUARD_LOW_KB` (`20000` KB) | Switch to `hosts-balanced.txt` (default) / `hosts-lite.txt` or Level 2 (`deploy --engine shell`) or Level 3 uninstall | `touch /userconfig/homeshield.disable` |
| **Daemon crash loop (>3 crashes in 60s / `UNMANAGED`)** | Confirm automatic shell fallback (`adblock.sh` + `watchdog.sh`); inspect `/var/tmp/hs-forensics/` | Level 2 (`deploy --engine shell`) or Level 3 manual purge | `touch /userconfig/homeshield.disable` |
| **Blocklist update silently failing / CDN blocked** | Verify `pphothidaen.github.io` (+ CNAME chain) in `config/whitelist.txt` & `/userconfig/whitelist.txt`; run `check` | Level 1 (`toggle`) or keep prior `/userconfig/adblock.hosts` | `touch /userconfig/homeshield.disable` |

### Incident A: Clients Report Websites Not Loading
1. **Diagnosis:** Run `python3 homeshield.py test --ip 192.168.1.1`
2. **Immediate Action:** Execute `python3 homeshield.py toggle --ip 192.168.1.1` (Switches to `PAUSED`).
3. **If resolved:** The issue was an upstream domain block. Add domain to whitelist (`whitelist --whitelist-action add --domain <domain>`).
4. **If NOT resolved:** Issue is with upstream WAN DNS or physical link, unrelated to sinkhole.

### Incident B: Gateway Firmware Overwrites `/var/tmp/hosts`
- **Root Cause:** Firmware daemon (`cspd`) re-generates `/var/tmp/hosts` on WAN PPPoE reconnect.
- **Autonomous Recovery:** HomeShield's `Supervisor::tick()` checks file length every 5 seconds. If `system_hosts < ram_hosts`, it automatically re-links `/var/tmp/hosts` and signals `dnsmasq`.
- **Manual Force-Fix:** Run `python3 homeshield.py update --ip 192.168.1.1`.

### Incident C: Out-Of-Memory (OOM) Alarm on Router
1. Verify RAM footprint and Memory Guard telemetry: `python3 homeshield.py status` and `cat /var/tmp/hs-mem.log` via Telnet (the log is capped at 288 lines).
2. Check memory on router via Telnet: `cat /proc/meminfo | grep -E 'MemFree|MemAvailable'`.
3. Under Phase 2 (`v1.4.3+`), **Memory Guard** automatically pauses the sinkhole below `MEM_GUARD_LOW_KB` (`20000` KB / ~20 MB) and resumes only once available RAM recovers to `>= MEM_GUARD_RECOVER_KB` (`30000` KB / ~30 MB) — see [Section 12.1](#121-memory-telemetry-and-memory-guard-hysteresis).
4. If memory remains chronically tight (e.g., 218 MB ZTE F6107A), compile/deploy a `lite` or `medium` blocklist profile (`--profile lite`) or switch to shell engine: `python3 homeshield.py deploy --ip 192.168.1.1 --engine shell`.

### Incident D: ZTE Deceive/Captive Mode Stuck (All Domains Resolve to `10.10.10.10` or `ip_forward=0`)
- **Symptom Signature:**
  - LAN clients lose web and DNS access while the WAN link (`ppp0`) remains healthy and `ping 8.8.8.8` succeeds from the router.
  - `/proc/sys/net/ipv4/ip_forward` is `0` (`nat_for_if` `MASQUERADE` stays at `0` pkts) and/or `python3 homeshield.py test --ip 192.168.1.1` shows domains resolving to `10.10.10.10` / `fe80::1`.
  - `iptables -t nat -L PREROUTING -n --line-numbers` shows 3 stuck ZTE `-m devwl` `DNAT` rules (`443`/`80`/`53` → `192.168.1.1`) printed with `DEVWL match:LANDEV` and ` to:192.168.1.1` wrapped onto a continuation line — even when `/var/tmp/deceive.conf` already has `Enable 0`.
  - `/var/tmp/homeshield-heal-fail.count` rises while `/var/tmp/homeshield-heal.log` repeatedly logs `"Healed"`, and `ping 192.168.1.1` from LAN clients may time out (`DROP icmp` on `br0`).
- **Read-Only Diagnosis Commands (Telnet `192.168.1.1`):**
  ```sh
  cat /proc/sys/net/ipv4/ip_forward
  ip route
  iptables -t nat -L PREROUTING -n --line-numbers
  iptables -L FORWARD -n -v
  iptables -t nat -L POSTROUTING -n -v
  iptables -t nat -L nat_for_if -n -v
  cat /var/tmp/homeshield-heal-fail.count
  ```
  From a LAN client whose default gateway is `192.168.1.1`, separately test gateway reachability, DNS through `192.168.1.1`, and Internet access; record NAT/FORWARD counters immediately before and after the client probe. A successful router-originated WAN ping does not prove client forwarding.
- **Autonomous Recovery (Auto-Heal, v1.3.3+):** Both `homeshield-daemon` and `watchdog.sh` check `ip_forward` every 60 seconds independently of WAN reachability. If the readable sysctl is exactly `0`, they restore it to `1` and verify the read-back; `DRY_RUN=1` logs the planned repair without writing. Deceive/Captive config, DNAT, and LAN ICMP `DROP` recovery remains gated on WAN (`ppp0` + `8.8.8.8` reachability) and the existing two-hit confirmation. Post-heal verification checks those primary signals again, so firmware re-assertion is counted as a failed repair. A `127.0.0.1:53` S4 probe error is logged separately and does not invalidate a successful primary repair or count toward reboot escalation. Forensic snapshots retain up to three copies and include filtered recent system logs when `logread` is available, DNS UDP sockets, WAN route, FORWARD and POSTROUTING counters, and the ZTE `nat_for_if` counter to help distinguish router health from client forwarding.
- **Reboot Escalation:** `AUTO_REBOOT=0` remains the default. After three unresolved primary repair cycles, HomeShield logs that manual approval is required and does not reboot. Automatic reboot remains an explicit opt-in via `AUTO_REBOOT=1`; DNS loopback probe errors alone do not count as failed repair cycles.
- **Safe Rollout:** Back up the current daemon, shell scripts, and config; deploy with `DRY_RUN=1` first and inspect the bounded forensic snapshots/logs through the 23:00–01:00 ICT window. Only after explicit operator approval, enable active repair with `DRY_RUN=0`, keep `AUTO_REBOOT=0`, and verify connectivity from both the router and a LAN client. Preserve `/userconfig/homeshield.disable` as the emergency kill switch.
- **Manual Live Fix via Telnet (No Reboot):** Connect via Telnet (`telnet 192.168.1.1`) and run:
  ```sh
  # 1. Ensure /var/tmp/deceive.conf has Enable 0
  if [ -f /var/tmp/deceive.conf ]; then
      sed 's/^Enable .*/Enable 0/' /var/tmp/deceive.conf > /var/tmp/deceive.conf.tmp && \
          mv -f /var/tmp/deceive.conf.tmp /var/tmp/deceive.conf
  fi

  # 2. Join wrapped continuation lines ("DEVWL match:LANDEV" + " to:192.168.1.1")
  #    before deleting captive-portal DNAT rules by line number in descending order
  iptables -t nat -L PREROUTING -n --line-numbers | awk '
      /^[0-9]+/ { if (line != "") print line; line = $0; next }
      { line = line " " $0 }
      END { if (line != "") print line }
  ' | awk '/DNAT/ && /192\.168\.1\.1/ { print $1 }' | sort -rn | while IFS= read -r num; do
      iptables -t nat -D PREROUTING "$num"
  done

  # 3. Remove any br0 ICMP DROP rule in INPUT
  iptables -S INPUT | grep 'br0' | grep 'icmp' | grep 'DROP' | while IFS= read -r rule; do
      iptables -D ${rule#-A } 2>/dev/null
  done

  # 4. Restore IPv4 forwarding, clear stale heal counters, and reload dnsmasq
  echo 1 > /proc/sys/net/ipv4/ip_forward
  rm -f /var/tmp/homeshield-deceive.count /var/tmp/homeshield-heal-fail.count
  killall -HUP dnsmasq

  # 5. Wait 15s and recheck (do NOT reboot unless cspd re-injects rules/ip_forward=0)
  sleep 15
  cat /proc/sys/net/ipv4/ip_forward
  iptables -t nat -L PREROUTING -n --line-numbers
  iptables -t nat -L nat_for_if -n -v
  ```
  *Do **NOT** reboot unless firmware (`cspd`) immediately re-injects the `DNAT` rules or resets `ip_forward=0`.*
- **Manual Router Reboot Command (Only If `cspd` Re-Injects):**
  ```bash
  python3 homeshield.py reboot --ip 192.168.1.1 [--yes]
  ```
  *(Note: The command polls Telnet port `23` rather than ICMP ping to detect when the router comes back online, because ZTE firmware may drop ICMP on `br0`.)*
- **Guardrails (Stage 1 / Stage 2 Auto-Reboot):**
  - **Stage 1 (Default):** `AUTO_REBOOT=0` in `/userconfig/adblock.conf` — auto-heal runs without unattended reboots.
  - **Stage 2 (Opt-In):** Set `AUTO_REBOOT=1` in `/userconfig/adblock.conf` to allow automatic reboot only when WAN is up, after **3 consecutive failed heals**, and rate-limited with a **6-hour cooldown** via `/userconfig/homeshield.last_autoreboot`.
- **Deploy Known-Issue Workaround (`deploy --engine rust`):** `python3 homeshield.py deploy --ip 192.168.1.1 --engine rust` can fail at `"Router HTTP pull failed"` because `core/telnet_client.py` `_has_shell_prompt()` matches a `$`/`#` prompt-like line mid-heredoc while uploading the 36 KB `watchdog.sh`. Workaround: call `homeshield.deploy_rust_canary(run_cmd, "192.168.1.1")` on a fresh Telnet session.

### 🛡️ Kill Switch (`/userconfig/homeshield.disable`) & Observation Mode (`DRY_RUN=1`)

Phase 1.5 introduces two fail-safe operational controls so administrators can immediately halt autonomous mutations or observe healing/forensics safely without uninstalling HomeShield:

#### 1. Emergency Kill Switch (`/userconfig/homeshield.disable`)
When `/userconfig/homeshield.disable` exists, HomeShield suppresses autonomous heal mutations, daemon respawn/enforcement loops, and any `AUTO_REBOOT` trigger.

Connect via Telnet (`telnet 192.168.1.1`) to activate or deactivate:
```sh
# Activate Kill Switch (halts auto-heal, respawn, and auto-reboot)
touch /userconfig/homeshield.disable

# Verify Kill Switch marker is present
ls -l /userconfig/homeshield.disable

# Deactivate Kill Switch (resume normal autonomous protection)
rm -f /userconfig/homeshield.disable
```
*(Tip: If you also need immediate DNS sinkhole pass-through while the Kill Switch is active, run `python3 homeshield.py toggle --ip 192.168.1.1`.)*

#### 2. Observation Mode (`DRY_RUN=1`)
Enable `DRY_RUN=1` in `/userconfig/adblock.conf` to evaluate multi-signal detection, heal decisions, Memory Guard actions, and RAM forensics without mutating router state (`/var/tmp/deceive.conf`, `iptables`, `dnsmasq`, sinkhole pause/resume state, or reboot). For the full 24-hour soak procedure, see [Section 12.3 (24-Hour `DRY_RUN=1` Observation Checklist)](#123-24-hour-dry_run1-observation-checklist).

```sh
# Enable DRY_RUN=1 in /userconfig/adblock.conf via Telnet
grep -q '^DRY_RUN=' /userconfig/adblock.conf \
    && sed 's/^DRY_RUN=.*/DRY_RUN=1/' /userconfig/adblock.conf > /var/tmp/adblock.conf.tmp \
    && mv -f /var/tmp/adblock.conf.tmp /userconfig/adblock.conf \
    || echo 'DRY_RUN=1' >> /userconfig/adblock.conf

# Observe heal decisions, memory telemetry, and RAM-only forensic snapshots (zero Flash writes)
cat /var/tmp/homeshield-heal.log
cat /var/tmp/hs-mem.log
ls -la /var/tmp/hs-forensics/

# Disable DRY_RUN when returning to active remediation
sed 's/^DRY_RUN=.*/DRY_RUN=0/' /userconfig/adblock.conf > /var/tmp/adblock.conf.tmp \
    && mv -f /var/tmp/adblock.conf.tmp /userconfig/adblock.conf
```

---

## 9. Phase 8: Multi-Tier Rollback & Disaster Recovery Plan

HomeShield provides four distinct levels of rollback depending on operational necessity:

```mermaid
graph TD
    %% Rollback Hierarchy Overview
    subgraph Rollback["🔄 HomeShield 4-Tier Rollback Hierarchy"]
        L1["🟢 Level 1: Soft-Rollback (Toggle)\nInstant pause — < 100 ms"]
        L2["🟡 Level 2: Engine Switch (Rust → Shell)\nZero downtime fallback — < 5 s"]
        L3["🔴 Level 3: Full Gateway Revert\nClean uninstall & factory state — < 30 s"]
        L4["🔵 Level 4: Smart TV Rollback\n1-Click ADB restoration — < 10 s"]
    end

    %% Level 1 Details
    subgraph L1_Detail["🟢 Level 1: Instant Soft-Rollback"]
        L1_When["⚡ When: User reports website issue;\nimmediate unblocking needed"]
        L1_Action["💻 Action: python3 homeshield.py toggle\n--ip 192.168.1.1"]
        L1_Time["⏱️ Time: < 1 second"]
        L1_Impact["✅ Impact: Reverts DNS to unblocked\npass-through; daemon alive"]
    end

    %% Level 2 Details
    subgraph L2_Detail["🟡 Level 2: Engine Fallback Rollback"]
        L2_When["⚡ When: Daemon kernel panic or\narchitecture warning"]
        L2_Action["💻 Action: python3 homeshield.py deploy\n--ip 192.168.1.1 --engine shell"]
        L2_Time["⏱️ Time: < 5 seconds"]
        L2_Impact["✅ Impact: Kills Rust binary, activates\nadblock.sh loop + watchdog.sh"]
    end

    %% Level 3 Details
    subgraph L3_Detail["🔴 Level 3: Complete Gateway Rollback"]
        L3_When["⚡ When: Gateway firmware update,\nISP maintenance, or permanent removal"]
        L3_Action["💻 Action: python3 homeshield.py uninstall\n--ip 192.168.1.1"]
        L3_Time["⏱️ Time: < 30 seconds"]
        L3_Impact["✅ Impact: 100% factory state restored;\nzero leftover files on Flash ROM"]
    end

    %% Level 3 Manual Emergency
    subgraph L3_Manual["🚨 Level 3: Manual Emergency (Telnet)"]
        M1["1. killall homeshield-daemon\n    watchdog.sh adblock.sh"]
        M2["2. iptables/ip6tables -D\n    flush all DNS redirect rules"]
        M3["3. Restore /var/tmp/hosts.base\n    (fallback: 127.0.0.1 localhost)\n    killall -HUP dnsmasq"]
        M4["4. rm -rf /userconfig/homeshield-*\n    /userconfig/adblock.*\n    /userconfig/watchdog.sh\n    /userconfig/whitelist.txt"]
    end

    %% Level 4 Details
    subgraph L4_Detail["🔵 Level 4: Device & Smart TV Rollback"]
        L4_When["⚡ When: Debloated TV/device package\ncauses unwanted UI side-effect"]
        L4_Action1["🤖 Auto: sh backups/restore_ip_ts.sh"]
        L4_Action2["💻 CLI: cargo run --release --manifest-path rust/Cargo.toml\n-p homeshield-cli -- device restore --target device_ip"]
        L4_Impact["✅ Impact: Re-enables all disabled\nAndroid packages to original state"]
    end

    %% Connections
    L1 --> L1_When
    L1 --> L1_Action
    L1 --> L1_Time
    L1 --> L1_Impact

    L2 --> L2_When
    L2 --> L2_Action
    L2 --> L2_Time
    L2 --> L2_Impact

    L3 --> L3_When
    L3 --> L3_Action
    L3 --> L3_Time
    L3 --> L3_Impact
    L3_Detail --> L3_Manual

    L4 --> L4_When
    L4 --> L4_Action1
    L4 --> L4_Action2
    L4 --> L4_Impact

    %% Styling
    classDef hierarchy fill:#f3e5f5,stroke:#6a1b9a,stroke-width:2px,color:#4a148c
    classDef level1 fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px,color:#1b5e20
    classDef level2 fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef level3 fill:#ffebee,stroke:#b71c1c,stroke-width:2px,color:#7f0000
    classDef level4 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef manual fill:#fafafa,stroke:#757575,stroke-width:1px,stroke-dasharray: 5 5,color:#424242

    class Rollback hierarchy
    class L1,L1_When,L1_Action,L1_Time,L1_Impact level1
    class L2,L2_When,L2_Action,L2_Time,L2_Impact level2
    class L3,L3_When,L3_Action,L3_Time,L3_Impact,L3_Detail level3
    class L3_Manual,M1,M2,M3,M4 manual
    class L4,L4_When,L4_Action1,L4_Action2,L4_Impact level4
```

**Rollback diagram also available as standalone file:** [`docs/rollback-hierarchy.mermaid`](rollback-hierarchy.mermaid)

### Level 1: Instant Soft-Rollback (Diagnostic Pause)
- **When to use:** User reports a website issue; immediate unblocking needed.
- **Action:**
  ```bash
  python3 homeshield.py toggle --ip 192.168.1.1
  ```
- **Time to Recover:** `< 1 second`.
- **Impact:** Reverts DNS to unblocked pass-through mode; background daemon remains alive.

### Level 2: Engine Fallback Rollback (Rust Daemon ➔ Shell Engine)
- **When to use:** Daemon encounters unexpected kernel panic or architecture warning.
- **Action:**
  ```bash
  # Force switch to POSIX shell engine
  python3 homeshield.py deploy --ip 192.168.1.1 --engine shell
  ```
- **Time to Recover:** `< 5 seconds`.
- **Impact:** Kills Rust binary, activates `adblock.sh loop` and `watchdog.sh` supervisor.

### Level 3: Complete Gateway Rollback & Full Uninstall
- **When to use:** Gateway requires factory firmware update, ISP maintenance visit, or permanent removal.
- **Action via Workstation CLI:**
  ```bash
  python3 homeshield.py uninstall --ip 192.168.1.1
  ```

#### Manual Emergency Procedure (If Workstation Script is Unavailable):
Connect via Telnet to gateway (`telnet 192.168.1.1`) and execute:
```sh
# 1. Terminate all HomeShield processes
killall -9 homeshield-daemon watchdog.sh adblock.sh 2>/dev/null

# 2. Flush all iptables & ip6tables DNS redirection & anti-bypass rules
#    (Replace br0 with your configured LAN_BRIDGE_IFACE if customized in /userconfig/adblock.conf)
while iptables -t nat -D PREROUTING -i br0 -p udp --dport 53 -j REDIRECT --to-ports 53 2>/dev/null; do :; done
while iptables -t nat -D PREROUTING -i br0 -p tcp --dport 53 -j REDIRECT --to-ports 53 2>/dev/null; do :; done
while iptables -D FORWARD -p tcp --dport 853 -j REJECT --reject-with tcp-reset 2>/dev/null; do :; done
while iptables -D FORWARD -p udp --dport 853 -j REJECT 2>/dev/null; do :; done
while ip6tables -D FORWARD -i br0 -p udp --dport 53 -j REJECT 2>/dev/null; do :; done
while ip6tables -D FORWARD -i br0 -p tcp --dport 53 -j REJECT 2>/dev/null; do :; done
while ip6tables -D FORWARD -p tcp --dport 853 -j REJECT --reject-with tcp-reset 2>/dev/null; do :; done
while ip6tables -D FORWARD -p udp --dport 853 -j REJECT 2>/dev/null; do :; done

# 3. Restore original system hosts file atomically (fallback to 127.0.0.1 localhost)
if [ -s /var/tmp/hosts.base ]; then
    cp /var/tmp/hosts.base /var/tmp/hosts.restored.$$ && mv -f /var/tmp/hosts.restored.$$ /var/tmp/hosts
elif [ -f /var/tmp/hosts ]; then
    awk '$1 != "0.0.0.0" && $1 != "::"' /var/tmp/hosts > /var/tmp/hosts.restored.$$ && ([ -s /var/tmp/hosts.restored.$$ ] || printf '127.0.0.1 localhost\n' > /var/tmp/hosts.restored.$$) && mv -f /var/tmp/hosts.restored.$$ /var/tmp/hosts
else
    printf '127.0.0.1 localhost\n' > /var/tmp/hosts.restored.$$ && mv -f /var/tmp/hosts.restored.$$ /var/tmp/hosts
fi
rm -f /var/tmp/hosts.restored.$$
killall -HUP dnsmasq 2>/dev/null

# 4. Remove persistence & temporary runtime files from Flash and RAM
rm -rf /userconfig/homeshield-daemon \
       /userconfig/homeshield-daemon.new \
       /userconfig/adblock.* \
       /userconfig/watchdog.sh \
       /userconfig/whitelist.txt \
       /var/tmp/adblock.* \
       /var/tmp/hosts.base \
       /var/tmp/homeshield-daemon.canary \
       /var/tmp/homeshield.lock \
       /var/tmp/hs_dl_rc 2>/dev/null

echo "HomeShield successfully removed. Gateway is in factory state."
```
- **Time to Recover:** `< 30 seconds`.
- **Impact:** 100% factory state restored; zero leftover files on Flash ROM.

### Level 4: Device & Smart TV Rollback (Companion Restoration)
- **When to use:** A debloated TV/device package causes an unwanted UI side-effect.
- **Action via Automated Shell Script (Created during debloat):**
  ```bash
  # Execute standalone rollback script generated during the clean operation
  sh backups/restore_<ip_underscored>_<timestamp>.sh
  ```
- **Action via Rust / Python CLI:**
  ```bash
  cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target <device_ip>
  # Or via Python: python3 homeshield.py device --tv-action restore --tv-ip <device_ip>
  ```
- **Impact:** Re-enables all disabled Android packages to original state without needing a factory reset.

---

## 10. Post-Rollback Health Checklist

Following any Level 1–4 rollback, execute this 4-point verification checklist:

| # | Verification Check | Command | Pass Criteria |
| :-: | :--- | :--- | :--- |
| **1** | **DNS Port 53 Resolution** | `nslookup google.com 192.168.1.1` | Resolves valid public IP address in `< 20 ms` |
| **2** | **Pass-Through Ad Test** | `nslookup doubleclick.net 192.168.1.1` | Returns real Google IP (not `0.0.0.0`) |
| **3** | **Firewall Table State** | `iptables -t nat -L PREROUTING -n` | No hanging `REDIRECT` rules |
| **4** | **Flash Memory Footprint** | `df -k /userconfig` | Available space restored (`> 4 MB` free) |

---

## 11. Phase 1.5 Acceptance Criteria (7-Point Verification Checklist)

Before promoting Phase 1.5 Hardening to production gateways, verify all 7 acceptance criteria pass:

| # | Gate / Criterion | Acceptance Criteria & Thresholds | Verification Focus |
| :-: | :--- | :--- | :--- |
| **1** | **G1: Rate-Limited Daemon Respawn** | Supervisor respawns crashed `homeshield-daemon` up to **3 crashes in 60s**, then automatically falls back to the shell engine (`adblock.sh` + `watchdog.sh`). | Crash-loop simulation / unit & watchdog tests |
| **2** | **G2: Pure-UDP Post-Heal DNS Probe** | Post-heal check uses the Rust pure-UDP DNS probe (`127.0.0.1:53`) and verifies resolved IP `!= 10.10.10.10`; never relies on ZTE's broken `/bin/nslookup` stub. | Rust UDP probe tests & heal-verification logs |
| **3** | **G4: Multi-Signal Decision Rule** | Heal/reboot triggers strictly require `WAN_UP AND (S1 \|\| S2 \|\| S3) AND consecutive >= 2`; DNS signal alone never triggers a heal or reboot. | Multi-signal unit tests & `DRY_RUN=1` log trace |
| **4** | **Zero-Flash-Wear Forensics** | Forensic snapshots write strictly to `/var/tmp/hs-forensics/` in RAM with **max 3 rotated snapshots** and **zero writes to `/userconfig/`**. | Inspect `/var/tmp/hs-forensics/` rotation & Flash mtime |
| **5** | **Kill Switch & `DRY_RUN=1` Safety** | `/userconfig/homeshield.disable` halts mutations immediately; `DRY_RUN=1` in `/userconfig/adblock.conf` logs to `/var/tmp/homeshield-heal.log` & `/var/tmp/hs-forensics/` with zero state mutation. | Telnet marker test & `DRY_RUN=1` observation run |
| **6** | **CDN Domain Whitelisted** | `pphothidaen.github.io` and its CNAME resolution chain are whitelisted in `config/whitelist.txt` to prevent silent blocklist update failures. | Inspect `config/whitelist.txt` & run CDN update check |
| **7** | **Memory-Pressure `SIGHUP` & Bounded `AUTO_REBOOT`** | `killall -HUP dnsmasq` survives stress under router memory pressure (`MemFree` ~15–18 MB, `dnsmasq` ~76 MB RSS) without OOM; `AUTO_REBOOT` defaults to `0`, requires **3 failed heals**, and enforces a **6h cooldown**. | Memory-pressure `SIGHUP` stress test & `AUTO_REBOOT` config/cooldown tests |

> [!WARNING]
> **Residual Risk (Dual-Process Loss on ZTE F6107A):** Because ZTE F6107A firmware has no `crond` (`/etc/crontabs`, `/usr/sbin/crond` absent) and a read-only `/etc/inittab` (`rcS` + `getty` only), if **both** `homeshield-daemon` and `watchdog.sh` die simultaneously, there is no on-device init/cron respawn. Recovery requires manual intervention (`python3 homeshield.py deploy --ip 192.168.1.1` or `reboot`), an external LAN watchdog, or a router power cycle.

### TSFB v2.1 Risk Register & Platform Findings (ZTE F6107A)
| ID | Finding / Risk | Status | Mitigation |
| :--- | :--- | :---: | :--- |
| **CH11** | No `crond` and read-only `/etc/inittab` (`rcS` + `getty` only) | **Confirmed** | Documented above; `watchdog.sh` G1 respawn loop is sole on-device supervisor; T1 remains strictly gated. |
| **CH4/CH7** | `/proc/vmstat` exposes no `oom` counter (`dmesg` also absent) | **Confirmed** | Use `/var/tmp/hs-mem.log` telemetry trend (`MemAvailable`, `dnsmasq_rss`, `tmpfs_used`) as OOM proxy. |
| **L3 DB** | `sendcmd 1 DB p PDTCTUSERINFO` -> `table not find` | **Falsified** | Removed firmware DB write from scope; Phase 1 `deceive.conf` + `iptables` auto-heal is the sole remediation path. |
| **R-NEW1** | `/var/tmp` tmpfs at ~89% (`45.4 / 51.2 MB`: `hosts` 29.7 MB + `adblock.hosts` 16.3 MB) | **Closed (v1.5.1)** | Dual-Stack Packed `hosts-balanced.txt` (`HOSTS_PACK_SIZE=9`) reduced `/var/tmp/hosts` to **6.56 MB (`13%` of `/var`)**; tmpfs Capacity Guard (`>85%` / `>95%`) remains active. |
| **R-NEW2** | `MemAvailable` ~16.5 MB (`dnsmasq_rss` ~76.4 MB) below `>25 MB` target | **Closed (v1.5.1)** | Default `hosts-balanced.txt` + `DNSMASQ_MAX_RSS_KB=49152` auto-reclaim + Kernel VM tuning (`min_free_kbytes=4096`) raised `MemAvailable` to **97.1 MB** (`dnsmasq_rss` **22.9 MB**); Memory Guard hardened to `20000/30000` KB. |
| **R-NEW4** | In-place `hosts` write corruption risk | **Closed** | In-place fallback disabled in `adblock.sh`; `apply_hosts()` aborts fail-safe when tmpfs space is below `2× src + 5 MiB`, preserving existing `/var/tmp/hosts`. |
| **R-NEW5** | Stale `BACKUP_FILE` under C2 | **Closed** | 48h (`172,800s`) stale-blocklist detector with 1h rate-limit active in both Rust (`Supervisor::check_stale_blocklist`) and shell (`watchdog.sh` `check_stale_blocklist()`). |
| **R-NEW6** | C4 race condition with `adblock.sh` | **Closed** | `watchdog.sh` `check_tmpfs_guard()` checks `homeshield.lock` before deleting `$RAM_HOSTS_FILE` at `>95%`. |
| **R-NEW7** | RAM cache reclaim threshold mismatch | **Closed** | Aligned shell (`adblock.sh`) and Rust (`engine.rs`) reclaim threshold at `1 MiB` (`1,048,576` bytes). |
| **R-NEW8/9/10** | Metric alignment (`1 MiB`), `homeshield.lock` scope, and `LAST_EPOCH_FILE` Flash wear | **Closed** | Verified by code inspection: both engines compare `ram_hosts_file >= 1 MiB`; `adblock.sh` acquires `homeshield.lock` on all mutating actions; `LAST_EPOCH_FILE` writes to Flash only when `flash_changed == 1`. |
| **R-NEW11** | Compounding failure: R-NEW4 abort + R-NEW5 stale = frozen full blocklist (`~21 MiB` free < `~36 MiB` atomic update need on `51.2 MiB` tmpfs) | **Closed (v1.5.1)** | Default `hosts-balanced.txt` (`4.57 MiB` Flash / `6.56 MiB` packed `/var/tmp/hosts`) leaves **44.5 MiB free** on `51.2 MiB` tmpfs. |
| **R-NEW12** | Deployment gap between Phase 1.5 and Phase 2 (T0) freezes blocklist updates | **Closed (v1.5.1)** | `hosts-balanced.txt` + `v1.5.1` daemon deployed and verified live on `192.168.1.1`. |

---

## 12. Phase 2 Operations: Memory Guard, Blocklist Profiles, and 24h Observation

Phase 2 builds on Phase 1.5 hardening with proactive RAM protection on memory-constrained gateways (such as the 218 MB ZTE F6107A), size-tiered blocklist compilation with Last-Known-Good (LKG) resilience, and a structured 24-hour `DRY_RUN=1` soak checklist.

### 12.1 Memory Telemetry and Memory Guard (Hysteresis)

#### Memory Telemetry Log (`/var/tmp/hs-mem.log`)
- **Location & Zero Flash Wear:** Stored strictly in tmpfs (`/var/tmp/hs-mem.log`) with zero writes to `/userconfig/` NAND Flash.
- **Sampling Cadence & Retention:** Logged every **300 seconds** (5 minutes) and capped at **288 lines** (`288 × 300s = 24 hours` rolling window in RAM) so telemetry cannot exhaust tmpfs.
- **Purpose:** Provides continuous visibility into gateway available RAM, `dnsmasq` memory pressure, and Memory Guard state transitions across a full 24-hour diurnal traffic cycle.

#### Memory Guard Hysteresis (`MEM_GUARD_LOW_KB` & `MEM_GUARD_RECOVER_KB`)
To prevent OOM kills of `dnsmasq` or router instability when memory runs low, HomeShield enforces dual-threshold **hysteresis** configured in `/userconfig/adblock.conf`:

| Parameter | Default | Threshold Meaning | Action / Behavior |
| :--- | :---: | :--- | :--- |
| `MEM_GUARD_LOW_KB` | `20000` | Low-water mark (~20 MB available RAM) | When available RAM falls **below `20000` KB**, Memory Guard **pauses the DNS sinkhole** to reclaim blocklist memory and protect `dnsmasq` & router stability. |
| `MEM_GUARD_RECOVER_KB` | `30000` | Recovery high-water mark (~30 MB available RAM) | While paused by Memory Guard, the sinkhole **remains paused** until available RAM recovers to **`>= 30000` KB**, preventing rapid pause/resume flapping near 20 MB. |
| `DNSMASQ_MAX_RSS_KB` | `49152` | `dnsmasq` heap reclaim limit (48 MB) | Sends `SIGTERM` to oversized `dnsmasq` (rate-limited 1/hour) so firmware auto-respawns it in ~1s, reclaiming ~55 MB heap without rebooting. |
| `HOSTS_DUAL_STACK` / `HOSTS_PACK_SIZE` | `1` / `9` | Dual-stack (`0.0.0.0` + `::`) 9 domains/line | Prevents IPv6 AAAA leaks on ZTE `dnsmasq` while cutting `/var/tmp/hosts` to ~6.56 MB (13% of `/var`). |
| `TUNE_KERNEL_VM` | `1` | Kernel VM watermark tuning | Sets `min_free_kbytes=4096` and `vfs_cache_pressure=150` idempotently (0 KB ROM/RAM overhead). |
| `UPSTREAM_SECURITY_DNS` | `0` (opt-in) | Layer 2 Cloud Security DNS | Prepends `1.1.1.2` + `9.9.9.9` (+ IPv6) into ZTE `default_resolv_proxy.conf`, keeping ISP DNS as fallback (verified with AIS Playbox). |
| `AXIOM_INGEST_URL` / `AXIOM_TOKEN` | unset (opt-in) | Standalone Router → Axiom Shipper | Ships queued DVR incident snapshots from `/var/tmp/hs-forensics/incidents/` directly from router via `curl` (`TLS_VERIFY=auto`, `0 B` Flash wear). |
| `BLACKBOX_PERSIST` / `BLACKBOX_DIR` | `1` / `/userconfig/hs-blackbox` | Power-Loss-Surviving Before+After Blackbox | Persists 3-slot circular full raw `BEFORE`+`AFTER` records + 5-slot `history5.jsonl` (`<= 16 KB` Flash, 10m cooldown, 12/day cap) and ships `OPEN`+`COMPLETE` to Axiom. |
| `AXIOM_HEARTBEAT_SECS` | `900` | Periodic Router → Axiom Heartbeat | Sends lightweight `ROUTER_HEARTBEAT` every 15m when WAN is up (`0` = incidents/blackbox only; `0 B` Flash wear). |

#### Safety Control Interaction
- **Kill Switch (`/userconfig/homeshield.disable`):** If the Kill Switch marker exists, Memory Guard **does not mutate** sinkhole state (no autonomous pause or resume).
- **Observation Mode (`DRY_RUN=1`):** When `DRY_RUN=1` is set in `/userconfig/adblock.conf`, Memory Guard evaluates `MEM_GUARD_LOW_KB` and `MEM_GUARD_RECOVER_KB` and logs `[DRY_RUN]` pause/resume decisions to `/var/tmp/homeshield-heal.log` without modifying `/var/tmp/hosts`, pause state, or `dnsmasq`.

---

### 12.2 Blocklist Profiles & Last-Known-Good (LKG) Cache (`compile_blocklist.py`)

`scripts/compile_blocklist.py` supports size-tiered **profiles** and a **Last-Known-Good (LKG) cache** so both low-RAM gateways and offline/degraded CDN builds remain safe and deterministic:

#### Blocklist Profiles (`--profile {full,medium,balanced,lite}`)
`compile_blocklist.py` enforces a 5-tier **Per-Tier Quota (60/25/5/5/5)** + `collapse_redundant_subdomains()` — `P0` Thai/SEA Scam & Gambling (60%) → `P1` Malware/Phishing/TIF/Fake (25%) → `P2` Smart TV/IoT/OEM Telemetry (5%) → `P3` Anti-Bypass DoH/VPN/Canary (5%) → `P4` High-Consensus Ads/Trackers (5%) — with priority spillover redistribution so no threat tier is starved under tight domain caps:

| Profile | Domain Cap | Target Gateways & CDN Endpoint | Operational Intent |
| :--- | :---: | :--- | :--- |
| `full` | Uncapped | 512 MB+ RAM routers (`hosts.txt`) | Maximum domain coverage across all configured feeds. |
| `medium` | `<= 250,000` | Mid-tier gateways 256–512 MB (`hosts-medium.txt`) | Extended ad/tracking/telemetry protection with reduced `dnsmasq` RSS footprint. |
| `balanced` | `<= 175,000` | **218 MB ZTE F6107A max-capacity sweet spot** (`hosts-balanced.txt`) | Retains all P0–P1 + regional P2 within `< 20%` tmpfs (`~17%`) and `< 30 MB` `dnsmasq_rss`. |
| `lite` | `<= 100,000` | Ultra-safe 218 MB gateways (`hosts-lite.txt`) | Essential P0 threat/anti-bypass blocking with widest `MemAvailable` and tmpfs headroom (`~11%`). |

#### Last-Known-Good Cache (`--lkg-cache`)
- Passing `--lkg-cache` persists validated build artifacts/feeds as a Last-Known-Good fallback and allows `compile_blocklist.py` to fall back to cached LKG data when upstream feeds or the Tier 0 CDN are unreachable or fail validation.
- Ensures blocklist builds and emergency rollbacks **never depend solely on live CDN/upstream availability**.

> [!NOTE]
> **TSFB v2.1 Tier Policy:** **T0** uses `lite`/`medium` dual-stack (`0.0.0.0` + `::` locked; never permanently drop `::` entries). **T1** remains **deferred** until `G2′(a)(b)(c)` pass across the observation window.

```bash
# Compile a lite blocklist for RAM-constrained gateways (e.g., 218 MB ZTE F6107A) with LKG cache enabled
python3 scripts/compile_blocklist.py \
    --profile lite \
    --lkg-cache <lkg_cache_path> \
    --out-dir dist \
    --whitelist config/whitelist.txt \
    --conf config/adblock.conf

# Compile medium or full profiles with LKG resilience
python3 scripts/compile_blocklist.py --profile medium --lkg-cache <lkg_cache_path> --out-dir dist
python3 scripts/compile_blocklist.py --profile full --lkg-cache <lkg_cache_path> --out-dir dist
```

---

### 12.3 24-Hour `DRY_RUN=1` Observation Checklist

Use this checklist before promoting Phase 2 changes (or a new blocklist profile) to active remediation on a live gateway. All router commands below are POSIX/BusyBox-compatible and run over Telnet (`telnet 192.168.1.1`).

#### Step 1: Enter 24-Hour Observation Mode (`DRY_RUN=1`) via Telnet
```sh
# 1. Confirm Kill Switch is not unintentionally blocking observation logs
ls -l /userconfig/homeshield.disable 2>/dev/null || echo "Kill Switch inactive (OK)"

# 2. Set DRY_RUN=1 in /userconfig/adblock.conf (atomic temp-file swap)
grep -q '^DRY_RUN=' /userconfig/adblock.conf \
    && sed 's/^DRY_RUN=.*/DRY_RUN=1/' /userconfig/adblock.conf > /var/tmp/adblock.conf.tmp \
    && mv -f /var/tmp/adblock.conf.tmp /userconfig/adblock.conf \
    || printf 'DRY_RUN=1\n' >> /userconfig/adblock.conf

# 3. Verify DRY_RUN=1 and Memory Guard thresholds in /userconfig/adblock.conf
grep -E '^(DRY_RUN|MEM_GUARD_LOW_KB|MEM_GUARD_RECOVER_KB|AUTO_REBOOT)=' /userconfig/adblock.conf

# 4. Record baseline memory, tmpfs, and Flash usage
cat /proc/meminfo | grep -E 'MemTotal|MemFree|MemAvailable|Buffers|Cached'
df -k /userconfig /var/tmp
```

#### Step 2: Monitor Logs, Memory Telemetry, & Forensics During the 24-Hour Window
Run these read-only checks periodically over Telnet (`telnet 192.168.1.1`) during the 24-hour soak:
```sh
# 1. Inspect heal & dry-run decision log (check for [DRY_RUN] entries and false-positive triggers)
cat /var/tmp/homeshield-heal.log
grep '\[DRY_RUN\]' /var/tmp/homeshield-heal.log

# 2. Inspect memory telemetry log (logged every 300s, capped at 288 lines / 24h in tmpfs)
awk 'END { print NR+0 }' /var/tmp/hs-mem.log
awk 'NR <= 5' /var/tmp/hs-mem.log
cat /var/tmp/hs-mem.log

# 3. Inspect RAM-only forensic snapshots (max 3 rotated snapshots, zero Flash writes)
ls -la /var/tmp/hs-forensics/
# View the most recent forensic snapshot if present:
LATEST_FORENSICS=$(ls -t /var/tmp/hs-forensics/ 2>/dev/null | awk 'NR == 1 { print; exit }')
[ -n "$LATEST_FORENSICS" ] && cat "/var/tmp/hs-forensics/$LATEST_FORENSICS"

# 4. Confirm active processes and verify /userconfig Flash free space has not shrunk
ps | grep -E 'homeshield-daemon|watchdog\.sh|adblock\.sh|dnsmasq' | grep -v grep
df -k /userconfig /var/tmp
```

**24-Hour Pass Criteria:**
- `/var/tmp/hs-mem.log` increments every 300s and stays `<= 288` lines in tmpfs.
- Available RAM stays cleanly above `MEM_GUARD_LOW_KB` (`20000` KB) under peak household load (or `[DRY_RUN]` Memory Guard triggers only when RAM legitimately dips below 20 MB).
- `/var/tmp/homeshield-heal.log` shows zero spurious false-positive heal/`AUTO_REBOOT` decisions while WAN is healthy.
- `/var/tmp/hs-forensics/` contains at most 3 snapshots and `/userconfig/` usage remains unchanged.

#### Step 3: Switch Back to Active Protection (`DRY_RUN=0`)
Once the 24-hour observation window passes cleanly, re-enable active remediation via Telnet:
```sh
# 1. Switch DRY_RUN=1 -> DRY_RUN=0 atomically in /userconfig/adblock.conf
sed 's/^DRY_RUN=.*/DRY_RUN=0/' /userconfig/adblock.conf > /var/tmp/adblock.conf.tmp \
    && mv -f /var/tmp/adblock.conf.tmp /userconfig/adblock.conf

# 2. Verify active configuration (ensure DRY_RUN=0 and no stale Kill Switch)
grep '^DRY_RUN=' /userconfig/adblock.conf
rm -f /userconfig/homeshield.disable

# 3. Reload/confirm daemon & watchdog pick up DRY_RUN=0
ps | grep -E 'homeshield-daemon|watchdog\.sh' | grep -v grep
cat /var/tmp/homeshield-heal.log
```
From your management workstation, run a final end-to-end verification:
```bash
python3 homeshield.py status --ip 192.168.1.1
python3 homeshield.py test --ip 192.168.1.1
```

---
*Maintained by the HomeShield Engineering Team &bull; Published under MIT License*
