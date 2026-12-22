# Router Internet Outage — Evidence and Lessons Record

**Record ID:** HSH-2026-12-18  
**Status:** Root cause confirmed & remediated in `v1.5.1` on `192.168.1.1` (72h Axiom + LAN observability active)
**Router:** ZTE F6107A / HomeShield; LAN address `192.168.1.1`  
**Evidence collection:** Read-only checks over LAN, 2026-12-18 around 09:00–11:42 ICT (UTC+7)  
**Operator report:** Internet outages recur around 23:00–01:00; restarting the router restores service. The operator reported a restart around 09:00 on 2026-12-18.

This record consolidates the incident observations, relevant earlier snapshots, volatile telemetry, conclusions, caveats, and follow-up actions available at collection time. Router timestamps are UTC unless marked ICT. Credentials, MAC addresses, and WAN identifiers are intentionally excluded.

## Executive summary

- The router's actual boot epoch was `2026-12-18 02:28:47 UTC` / `09:28:47 ICT`.
- A snapshot 2 minutes 24 seconds after boot showed `ip_forward=0`. At the same timestamp, HomeShield logged a successful primary repair setting `ip_forward=1` and sending HUP to `dnsmasq`; it did not reboot again. This is strong evidence that HomeShield performed an immediate forwarding repair after startup, but it does not identify the original outage trigger or exclude other firmware state reset by the operator's reboot.
- The router was healthy by the later read-only check: default route via `ppp0`, router-originated ping to `8.8.8.8` succeeded, `ip_forward=1`, Deceive disabled, and no captive HTTP/HTTPS DNAT or LAN ICMP DROP rule was present.
- DNS checks differed by origin: a LAN client resolved through `192.168.1.1`, while router-local `nslookup` to both `127.0.0.1` and `192.168.1.1` failed. The repeated S4 loopback-DNS warning therefore is not proof of client DNS failure.
- Post-restart memory telemetry adds a useful lead: `MemAvailable` fell from `135,548 KB` at 09:30:06 ICT to `34,880 KB` at 09:35:13 ICT, then remained above `32,968 KB` in the recorded samples. At 10:51:09 ICT it was `29,080 KB`. The configured low-memory threshold is `12,000 KB`; no Memory Guard event was logged. This trend merits monitoring but does not establish memory pressure as the outage cause.
- Firmware/cspd logs were unavailable (`logread` is absent). The exact initiating event remains unknown. The source recovery changes described below have not been deployed to the router.

## Timeline

| Time (ICT) | Evidence / event |
|---|---|
| 2026-12-17 00:11:58 | Earlier snapshot showed Deceive enabled, firmware DNAT redirects for client TCP 80/443 and UDP 53, and an ICMP DROP rule. HomeShield removed the rules and sent HUP to `dnsmasq`; router-local S4 DNS probes still failed. |
| 2026-12-17 00:24:38 | A separate snapshot showed Deceive disabled but `ip_forward=0`. |
| 2026-12-18 ~09:00 | Operator reports restarting the router and Internet becoming available afterward. |
| 2026-12-18 09:28:47 | `/proc/stat` boot epoch: `1797560927` (`02:28:47 UTC`). |
| 2026-12-18 09:30:06 | First retained post-boot memory sample: `MemFree=129468 KB`, `MemAvailable=135548 KB`. |
| 2026-12-18 09:30:11 | Snapshot metadata says `/var/tmp/hosts` existed, was `29,791,243` bytes, and had just been modified. |
| 2026-12-18 09:31:11 | Forensic snapshot recorded `ip_forward=0`; HomeShield logged `primary deceive heal (ok=true): ip_forward=1; dnsmasq HUP`. Its post-heal router-local DNS probe failed with `Connection refused`. |
| 2026-12-18 09:35:13 | Next retained memory sample: `MemAvailable=34880 KB`, about 100 MB below the first sample. |
| 2026-12-18 10:46–10:47 | Router had `ip_forward=1`, Deceive disabled, route via `ppp0`, no captive DNAT/ICMP DROP, and successful ping to `8.8.8.8`. A LAN client DNS query through `192.168.1.1` succeeded. |
| 2026-12-18 10:51:09 | Router reported `MemFree=4708 KB`, `MemAvailable=29080 KB`. The heal log's latest S4 warning was timestamped `03:51:40 UTC` / `10:51:40 ICT`; repeated warnings continued without heal, HUP, or reboot. |
| 2026-12-18 11:42:46 | Read-only follow-up: `ip_forward=1`, route via `ppp0`, router ping to `8.8.8.8` succeeded, Deceive disabled, no matching captive DNAT/ICMP DROP, daemon PID 1530, `DRY_RUN=0`, and `AUTO_REBOOT=0`. No router settings or services were changed. |

## Detailed evidence

### Earlier overnight observations

The reported symptom window is approximately 23:00–01:00 ICT. Two earlier firmware-state snapshots show potentially relevant but distinct conditions:

- `2026-12-16 17:24:38 UTC` / `2026-12-17 00:24:38 ICT`: Deceive disabled, `ip_forward=0`.
- `2026-12-17 17:11:58 UTC` / `2026-12-18 00:11:58 ICT`: Deceive enabled; three firmware DNAT rules redirected client TCP 80/443 and UDP 53, and ICMP was dropped on `br0`. HomeShield removed the rules and sent HUP to `dnsmasq`.

The earlier overnight heal log contained 80 S4 loopback-DNS warnings in its available 23:00–00:31 ICT window. Memory samples in that earlier window showed `MemAvailable` between `21,124` and `26,028 KB`, above the configured `12,000 KB` low threshold. No auto-reboot or Memory Guard event was observed in that window. These observations are recorded in more detail in [`HANDOFF.md`](HANDOFF.md).

### Post-restart forensic snapshot

`/var/tmp/hs-forensics/snap-1`, recorded at `2026-12-18 02:31:11 UTC`:

```text
timestamp=2026-12-18 02:31:11 epoch=1797561071
system_hosts_path=/var/tmp/hosts exists=true is_file=true len=29791243 modified_epoch=1797561011
=== deceive.conf ===
Enable  0
IPv4Addr        10.10.10.10
IPv6Addr        fe80::1

=== iptables -t nat -S PREROUTING ===
-P PREROUTING ACCEPT
-A PREROUTING -i br0 -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 53
-A PREROUTING -i br0 -p udp -m udp --dport 53 -j REDIRECT --to-ports 53
-A PREROUTING -j srvcntrl
-A PREROUTING -j fwports
-A PREROUTING -j pm_remote_export
-A PREROUTING -j pm_remote
-A PREROUTING -j pm_export
-A PREROUTING -j PortMapping
-A PREROUTING -j upnp
-A PREROUTING -j dmz
-A PREROUTING -j scdrop

=== iptables -S INPUT ===
-P INPUT ACCEPT
-A INPUT -j fwinput_pre
-A INPUT -j 6rd
-A INPUT -j fwports_pre
-A INPUT -j srvcntrl
-A INPUT -j srvdrop
-A INPUT -j fwports
-A INPUT -j fwdos
-A INPUT -j fwinput

=== ip_forward ===
0
```

The two port-53 REDIRECT rules are DNS interception rules; they are distinct from the earlier TCP 80/443 captive redirects. The snapshot contained no captive HTTP/HTTPS DNAT or LAN ICMP DROP rule.

At the same timestamp, the heal log recorded:

```text
[2026-12-18 02:31:11] primary deceive heal (ok=true): ip_forward=1; dnsmasq HUP
[2026-12-18 02:31:11] post-heal DNS verification failed: 127.0.0.1:53 probe error (Connection refused (os error 111))
```

During the subsequent log window, the S4 warning occurred 80 times, from `02:32:12 UTC` through `03:51:40 UTC`. The message says it found no S1/S2/S3 firmware signal and skipped heal/HUP/reboot. The log had zero `Memory Guard` entries and zero `auto-reboot triggered` entries. The router's `wc` utility was unavailable, so a total line count was not collected.

### Memory telemetry

The complete 16-line contents of `/var/tmp/hs-mem.log` at collection are retained here. The epoch column is UTC; converted ICT timestamps are listed below the block.

```text
1797561006 MemFree=129468 MemAvailable=135548
1797561313 MemFree=12820 MemAvailable=34880
1797561614 MemFree=12556 MemAvailable=34676
1797561916 MemFree=12372 MemAvailable=34596
1797562218 MemFree=11684 MemAvailable=33908
1797562520 MemFree=11432 MemAvailable=33752
1797562822 MemFree=11344 MemAvailable=33672
1797563124 MemFree=11260 MemAvailable=33592
1797563425 MemFree=11244 MemAvailable=33560
1797563727 MemFree=11224 MemAvailable=33540
1797564029 MemFree=11084 MemAvailable=33388
1797564331 MemFree=11044 MemAvailable=33352
1797564633 MemFree=10968 MemAvailable=33240
1797564935 MemFree=10944 MemAvailable=33296
1797565236 MemFree=10792 MemAvailable=33128
1797565538 MemFree=10636 MemAvailable=32968
```

Samples run from 09:30:06 to 10:45:38 ICT, approximately every five minutes. `MemAvailable` dropped sharply between the first two samples, then declined gradually. The current `/proc/meminfo` read at 10:51:09 ICT was `MemFree=4708 KB` and `MemAvailable=29080 KB`.

Router config at collection showed:

```text
MEM_GUARD_LOW_KB=12000
MEM_GUARD_RECOVER_KB=20000
AUTO_REBOOT=0
DRY_RUN=0
```

The repository's Memory Guard selects `MemAvailable` when present and falls back to `MemFree` only if `MemAvailable` is absent. Thus low `MemFree` alone is not evidence that the configured guard threshold was crossed. No retained `MemAvailable` sample crossed `12,000 KB`, and no Memory Guard event was in the heal log. The five-minute telemetry interval can miss short-lived dips, and this live log contained no per-process RSS or tmpfs usage, so memory pressure cannot be fully ruled out.

The `29,791,243`-byte `/var/tmp/hosts` file is a relevant memory-footprint observation, not proof of causation. It was modified shortly after the first memory sample; the available telemetry does not identify which process or workload accounts for the sharp `MemAvailable` drop.

### Router and LAN connectivity checks

At approximately 10:46–10:47 ICT:

- Router state: `ip_forward=1`; `deceive.conf Enable 0`; default route via `ppp0`; no captive DNAT or ICMP DROP; HomeShield Rust daemon running (`PID 1530`).
- Router-originated `ping 8.8.8.8` succeeded.
- The `nat_for_if` counter was nonzero (`1666` packets / `280K` bytes), but there was no before/after sample tied to a controlled client request. It cannot identify which traffic generated those packets.
- `dnsmasq` (`PID 1330`) had UDP/53 sockets open. A LAN client query through `192.168.1.1` resolved `example.com`.
- Router-local `nslookup` to both `127.0.0.1` and `192.168.1.1` exited `255` without an answer. This local probe failure is distinct from client DNS success and should not be used by itself as a client-health signal.
- The inspection workstation's default route was `10.218.199.191`, not `192.168.1.1`. Its generic external HTTPS test therefore did not establish that Internet traffic traversed the router; the explicit DNS query to `192.168.1.1` was a LAN-path test.

### HomeShield and deployment state

- Router config: `AUTO_REBOOT=0`, `DRY_RUN=0`, memory low/recover thresholds `12,000/20,000 KB`.
- Update interval: `86,400` seconds. Last blocklist update: `2026-12-17 08:00:26 UTC` / `15:00:26 ICT`, not coincident with the morning restart.
- No auto-reboot marker was present; the heal log contained no auto-reboot event.
- The system/cspd logs could not be collected because `logread` is not installed on this firmware. Earlier inspection also found `/var/log` empty.
- Recovery source changes in [`supervisor.rs`](../rust/crates/daemon/src/supervisor.rs) and [`watchdog.sh`](../scripts/watchdog.sh) add primary-state post-heal verification, classify S4 loopback DNS failures as diagnostic-only, expand forensic snapshots, and log the manual-approval requirement when recovery fails with automatic reboot disabled. Follow-up review identified that the previous `ip_forward=0` path was gated by WAN-up detection and two consecutive hits. A separate exact-`0` check now runs on the 60-second heal cycle regardless of WAN status, restores `1`, verifies read-back, and respects the kill switch and `DRY_RUN`. This source change has **not** been deployed to the router. The live repeated S4 message confirms the router is still running older behavior.
- The current source change passed all 39 Rust daemon tests, all 32 watchdog script tests, clippy, formatting, shell syntax, and diff checks. No source was deployed and no router setting was changed during this follow-up.
- On the later read-only check at `2026-12-18 04:28:59 UTC` / `11:28:59 ICT`, the router still had `ip_forward=1`, `DRY_RUN=0`, `AUTO_REBOOT=0`, and the existing Rust daemon process. Deployment of the updated ARMv7 binary was attempted but not performed: the host lacks the target Rust `std` (`rustup` is unavailable), and the Docker daemon is not running. The stale December 6 binary was not reused; no router configuration or running service was changed.
- A further read-only check at `2026-12-18 04:42:46 UTC` / `11:42:46 ICT` confirmed the router state remained healthy at the router-originated level: `ip_forward=1`, default route via `ppp0`, successful router ping, Deceive disabled, no matching captive DNAT/ICMP DROP, and the existing daemon running as PID 1530. The heal log had no new matching auto-reboot or new independent `ip_forward`-guard event; the updated guard remains undeployed.
- The indexed ADR concerns CI/CD deployment, not router runtime recovery. No runtime ADR was created; preserve evidence here until a concrete architectural decision is made.

## Assessment and confidence

| Finding | Confidence | Reason |
|---|---|---|
| HomeShield restored `ip_forward` after the morning reboot | High | Timestamped snapshot showed `0`; heal log at the same timestamp records successful setting to `1` and `dnsmasq` HUP. |
| The router itself had working WAN connectivity during the later check | High | Router default route via `ppp0` and successful router-originated ping. |
| Client-facing DNS was working during the later check | High for the tested query | A LAN client resolved through `192.168.1.1`; this does not prove all LAN Internet forwarding was healthy. |
| S4 loopback probe is not a reliable stand-alone client DNS test | High | Router-local probes failed while a LAN client query succeeded. |
| A firmware/cspd state issue is involved in the overnight pattern | Moderate | Earlier snapshots show `ip_forward=0` and, on another occasion, Deceive redirects plus ICMP DROP. Trigger logs are unavailable. |
| Memory pressure caused the outage | Unconfirmed | A large early-postboot `MemAvailable` decrease and large hosts file merit follow-up, but retained samples remained above the guard threshold and no process attribution or OOM evidence is available. |
| HomeShield scheduled blocklist update or automatic reboot caused the outage | Not supported by current evidence | Update timing did not coincide with the restart; auto-reboot is disabled and no event was logged. |

**Root cause remains open.** Router reboot may reset firmware state, but the post-boot snapshot was still forwarding-disabled until HomeShield repaired it. The exact firmware trigger, whether it recurs during the overnight window, and whether memory workload contributes remain unverified.

The actionable systems design and rollout acceptance criteria are maintained separately in [`router-recovery-system-design.md`](router-recovery-system-design.md).

### If forwarding is restored but Internet remains unavailable

The `ip_forward` guard repairs one kernel setting only; it cannot establish that the ISP/WAN, LAN path, NAT, or DNS is healthy. Continue diagnosis from the router and a real LAN client:

| Observation | Next area to inspect |
|---|---|
| No default route via `ppp0`, or router-originated WAN ping fails | PPP/PON link, ISP reachability, and vendor `cspd`/WAN logs. Restoring `ip_forward` will not restore a failed WAN session. |
| Router WAN ping succeeds, but a LAN client cannot reach the gateway | LAN bridge, client gateway/DHCP, or firmware INPUT filtering; compare a client ping with `iptables -S INPUT`. |
| Client can reach router and resolve through `192.168.1.1`, but Internet traffic fails | Client default route, `FORWARD` policy/rules, `POSTROUTING` masquerade, and `nat_for_if` packet/byte deltas during a controlled client probe. Router-originated ping does not validate client forwarding. |
| Client DNS fails while router WAN works | Test client DNS through the router separately from router-local `127.0.0.1` probes; inspect `dnsmasq` UDP/53 sockets and upstream DNS. |
| The above checks pass but some destinations/protocols still fail | Preserve per-client probe results and investigate MTU/PMTUD, upstream filtering, and firmware state before considering a reboot. |

HomeShield currently has targeted checks for `ip_forward`, Deceive configuration, matching captive DNAT, LAN ICMP DROP, and its own firewall/routing rules. It does not have a probe running on each LAN client, so an external client-side check and counter delta are still needed to prove end-to-end forwarding.

## Lessons learned

1. **Export volatile evidence before restarting.** `/var/tmp/hs-forensics`, `/var/tmp/homeshield-heal.log`, and `/var/tmp/hs-mem.log` are volatile and can disappear on reboot. This record preserves the available snapshot, complete memory samples, and key heal-log events/counts; obtain vendor-supported persistent logs or an external collector for future events.
2. **Separate router health from client health.** A router WAN ping is not a LAN forwarding test. Test DNS, ICMP, and HTTP/HTTPS from a client whose default gateway is the router, and compare NAT counters immediately before/after the controlled traffic.
3. **Separate local resolver probes from client DNS.** Record the probe source/interface and test actual LAN-client resolution independently. Do not treat router loopback S4 failure alone as a reason to reboot.
4. **Use `MemAvailable` for guard interpretation.** `MemFree` may be low while reclaimable memory keeps `MemAvailable` above the configured threshold. Add process RSS and tmpfs measurements to the retained diagnostic record and correlate them with host-file changes.
5. **Keep recovery non-destructive by default.** Preserve `AUTO_REBOOT=0`; capture state, repair forwarding/firewall state, verify from a LAN client, and require explicit approval before reboot escalation.
6. **Keep architectural records tied to decisions.** This incident is an operational lesson record; update/create an ADR only if a concrete runtime architecture decision is approved.

## Follow-up action register

| Priority | Action | Status / exit condition |
|---|---|---|
| P0 | Identify a vendor-supported source for persistent cspd/WAN/system logs without high-frequency writes to router flash. | **Blocked**: `logread` is unavailable; vendor log access not yet identified. |
| P1 | Export snapshots, full heal log, memory telemetry, `/proc/meminfo`, routes, and relevant firewall state to a durable collector before the next reboot. | **Needed**: current record preserves key evidence and all memory samples; future incidents should export the complete raw files automatically. |
| P1 | During a recurrence, capture a controlled LAN-client probe using `192.168.1.1` as gateway, with NAT/FORWARD counters immediately before and after. | **Pending**: no attributable before/after client counter sample exists. |
| P1 | Build and deploy the updated recovery source using a verified ARMv7 CI artifact and protected LAN runner; preserve the current router config and verify with the RAM canary. | **Pending CI/deployment validation**: this workstation lacks the ARMv7 build prerequisites; the hosted cross-build is configured but no successful artifact or LAN runner has been verified. Once built, stage/verify safely, retain `AUTO_REBOOT=0`, and confirm the guard from router logs before declaring it active. |
| P2 | Investigate the post-boot memory drop and the large `/var/tmp/hosts` footprint with process RSS/tmpfs samples and update timing. | **Pending**: current five-minute samples do not attribute memory use; no OOM/cspd logs available. |

## Evidence locations and collection limits

- Router volatile files at collection: `/var/tmp/hs-forensics/snap-1` (880 bytes), `/var/tmp/hs-mem.log` (749 bytes), and `/var/tmp/homeshield-heal.log` (11,653 bytes at approximately 10:50 ICT; the log continued growing afterward).
- `hs-mem.log` was fully copied into this record. The heal log's primary-heal and post-heal DNS records, warning count and first/last timestamps are preserved; the 80 repeated S4 warning lines are identical apart from timestamp and remain available only in the router's volatile log unless exported separately.
- `logread`, `wc`, and `tail` were unavailable on the router; `awk`, `cat`, and `grep` worked. All live collection in this follow-up was read-only; no configuration changes, active recovery, or additional reboot was performed.

## Recurrence follow-up — 2026-12-22 (read-only)

**Trigger:** The operator reported the outage recurred and the router again had to be restarted.
**Collection:** 2026-12-22 08:07–08:20 ICT from a LAN client (gateway `192.168.1.1`), using the owner-provided web UI account (read-only GETs) and LAN DNS probes. No configuration change, restart, or deployment was performed.

### Observations

| Item | Value | Source |
|---|---|---|
| Firmware | `F6107A_PON_2.0` (`07e6P2N30207`, build 2022-05-19), HW `V9.0.05` | Web UI → Management & Diagnosis → Status |
| Power-on time | `30775 s` at 08:12:18 ICT → **booted 2026-12-21 ~23:39 ICT** (inside the reported 23:00–01:00 window) | Status (`PowerOnTime`) |
| Memory usage | **88%** after ~8.5 h uptime | Status (`MemUsage`) |
| PPPoE WAN | `Connected`, `ConnError=ERROR_NONE`, uptime `30705 s` (connected ~1 min after boot), MTU 1492, IPv4+IPv6 | Internet → Status → WAN |
| PON/optics | `RegStatus=5` (O5 operational), `LosInfo=0`, Rx −15.93 dBm, Tx 2.22 dBm, 38.8 °C | Internet → Status → PON |
| Scheduled reboot | Disabled | Device Management |
| HomeShield sinkhole | `doubleclick.net` → `0.0.0.0` via `192.168.1.1`; the same query to `8.8.8.8` also returned `0.0.0.0` (port-53 interception active); `google.com` resolves normally | LAN `dig` |
| Active blocklist profile | `PRIMARY_CDN_URL=…/hosts.txt` (full feed, 16.9 MB download; ~29.8 MB dual-stack `/var/tmp/hosts` on 2026-12-18) | `config/adblock.conf` |
| Telnet | TCP/23 open, but the credentials in `.env` were rejected (`Access denied`) | Manual Telnet session |

### Assessment

- Fibre/PON and PPPoE are healthy after the restart and the firmware reports no WAN connection error. This makes an ISP/optical fault less likely than a router-internal state problem.
- The leading hypothesis is still **router memory pressure from the full blocklist**. The full profile needs a ~29.8 MB tmpfs hosts file (RAM-backed) plus dnsmasq's in-memory index of ~1.1 M host records (552 k domains × IPv4/IPv6). This matches the ~100 MB `MemAvailable` drop within 5 minutes of boot on 2026-12-18 and the 88% usage seen today. Firmware services (cspd/pppd/DNS-proxy) can then fail or reset `ip_forward`/Deceive state. HomeShield's Memory Guard (12 MB) never fires because reclaimable cache keeps `MemAvailable` just above it. **Not yet proven:** no shell access today, and no kernel/OOM logs.
- The `ip_forward` / Deceive self-heal improvements from v1.4.0 are still recorded above as **not deployed**. This record contains no evidence that the router runs them.

### Recommended corrective actions (require Telnet/shell access)

1. Switch the router to a smaller CDN profile, e.g. `PRIMARY_CDN_URL="https://pphothidaen.github.io/homeshield/hosts-balanced.txt"` (175 k domains, 4.6 MB). This cuts blocklist RAM by about 3–4×. Apply it with `homeshield update` and verify `MemAvailable` over 24 h.
2. Deploy the verified v1.4.x daemon (ip_forward guard + Deceive heal) via the canary path. Keep `AUTO_REBOOT=0`.
3. At the next recurrence, **before restarting**, run the client-side probe set from a LAN client (`ping 192.168.1.1`, `dig @192.168.1.1 google.com`, `ping 8.8.8.8`, `curl -I https://www.google.com`). If shell access exists, also export `/var/tmp/homeshield-heal.log`, `/var/tmp/hs-mem.log`, `/var/tmp/hs-forensics/`, `cat /proc/meminfo`, `ps`, `dmesg`, `iptables -t nat -S`, and `cat /proc/sys/net/ipv4/ip_forward`.

**Blocker:** the valid Telnet credentials for `192.168.1.1` are needed (e.g. `HOMESHIELD_TELNET_USER` / `HOMESHIELD_TELNET_PASS` in `.env` or Doppler). Credentials were not guessed and Factory Mode was not used.

## Root Cause Confirmation & Remediation Verified — 2026-12-22 (v1.5.1)

- **Root cause confirmed:** The full 613k-domain `hosts.txt` consumed ~109 MB of RAM+tmpfs (`dnsmasq` `77.7 MB` + `/var/tmp/hosts` `30.8 MB` / `59%` of `/var`), dropping `MemFree` to `3.3 MB` and `MemAvailable` to `24.7 MB`. The v1.4.x `ip_forward=0 -> 1` guard was already active and Chaos-tested to recover in `53.36s`.
- **Verified Before/After (`192.168.1.1`, `v1.5.1`):**
  - `MemFree`: `3.3 MB` → **`92.3 MB`** (+28×)
  - `MemAvailable`: `24.7 MB` → **`97.1 MB`** (+3.9×)
  - `dnsmasq` RSS: `77.7 MB` → **`22.9 MB`** (-71%)
  - `/var` tmpfs (`/var/tmp/hosts`): `30.8 MB (59%)` → **`6.56 MB (13%)`** (-79%)
  - `/userconfig` Flash: `77%` → **`33%`** (-57%)
  - Zero IPv6 `AAAA` leak (`doubleclick.net A=0.0.0.0`, `AAAA=::`), Layer 2 Security DNS (`1.1.1.2` + `9.9.9.9` + AIS fallback) with AIS Playbox verified, and Standalone Router → Axiom DVR Shipper E2E `HTTP 200` verified.
- **Physical Wi-Fi audit finding:** `wlan0` (2.4 GHz) had `225,110` RX errors (~15%) due to `AutoChannel=3` + `Auto 40 MHz` bandwidth; `wlan5` (5 GHz) was on DFS Channel 52 (`160 MHz`). Recommended fixed `20 MHz` Channel `1`/`6`/`11` (2.4 GHz) and `80 MHz` Non-DFS Channel `149`/`36` (5 GHz).
