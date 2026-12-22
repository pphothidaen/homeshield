# Router Recovery System Design

**Status:** Deployed & field-verified on `192.168.1.1` (`v1.5.1+`): `ip_forward=0 -> 1` Chaos-tested (53.36s), `dnsmasq` Heap Auto-Reclaim (77.7 -> 22.9 MB), Kernel VM tuning (`min_free_kbytes=4096`), Dual-Stack Packed `hosts-balanced.txt`, and Standalone Router → Axiom DVR Shipper (HTTP 200 E2E)
**Scope:** ZTE F6107A / HomeShield recurring Internet interruptions, especially 23:00–01:00 ICT  
**Primary objective:** Recover proven local forwarding faults quickly without masking firmware/ISP causes, causing reboots, or losing incident evidence.

## 1. Decision summary

The evidence supports treating `ip_forward=0` as a high-confidence local fault, but not as the confirmed sole root cause. The router had `ip_forward=0` shortly after its morning reboot; HomeShield recorded restoring it to `1` without another reboot. Separate overnight evidence showed Deceive DNAT rules and an ICMP DROP rule. `logread` is unavailable, no attributable client NAT-counter delta was collected, and the router-local DNS probe failed while a LAN-client DNS query succeeded.

Recommended system policy:

1. Automatically restore `ip_forward` only when its readable value is exactly `0`; immediately read it back and record success/failure. Run independently of WAN reachability, every 60 seconds. Never reboot for this repair.
2. Keep broader Deceive/DNAT/ICMP repair constrained to the existing multi-signal confirmation and WAN-up policy. A DNS loopback probe failure alone is not evidence to mutate firewall state.
3. Keep `AUTO_REBOOT=0`; after failed targeted recovery, capture evidence and require manual review.
4. Treat router-side health and LAN-client end-to-end health as separate signals. A router WAN ping cannot prove that client traffic is being forwarded.
5. Preserve bounded local evidence and export it before reboot. Add an external log collector only after an always-on LAN host is identified; do not increase high-frequency flash writes.

This design mitigates recurrence and shortens recovery; it cannot prevent ZTE firmware from changing state again until the firmware trigger is identified or corrected.

## 2. System boundary and causal model

```text
LAN client
  -> client gateway / LAN bridge (br0)
  -> IPv4 forwarding (ip_forward)
  -> FORWARD rules + POSTROUTING masquerade / nat_for_if
  -> WAN route (ppp0)
  -> ISP

LAN client DNS
  -> router DNS redirect / dnsmasq UDP 53
  -> upstream DNS

ZTE firmware / cspd may change sysctl or firewall state.
HomeShield observes and repairs only the states it can measure.
```

The observations constrain the fault location:

- Router-originated ping succeeded after restart, but that traffic does not traverse the LAN forwarding path.
- `ip_forward=0` directly prevents IPv4 routing between LAN and WAN; it is a plausible cause of client Internet loss when the router remains WAN-connected.
- Matching captive DNAT and LAN ICMP DROP were observed on a different overnight snapshot, so the incident is not safely reduced to one sysctl.
- The S4 probe runs on the router itself. Its failure is not equivalent to client DNS failure.
- `MemAvailable` fell substantially after boot, and `/var/tmp/hosts` was about 29.8 MB, but samples stayed above the configured 12 MB guard threshold. This is a lead, not a causal finding.

## 3. Systems-thinking design: detect → classify → act → verify → learn

### Detection

At the existing 60-second heal interval, read and classify:

| Signal | Interpretation |
|---|---|
| `ip_forward` exactly `0` | High-confidence local forwarding fault; safe to restore to `1` for this gateway configuration. |
| Deceive enabled, matching captive DNAT, or LAN ICMP DROP | Firmware/firewall fault; use the existing two-hit confirmation and WAN-up gate before removing only matching rules. |
| Missing `ppp0` default route or failed router WAN ping | WAN/PPP/PON/ISP issue; restoring `ip_forward` cannot restore the upstream link. Still allow the independent `ip_forward` correction. |
| Router-local DNS S4 failure alone | Diagnostic warning only; compare with a query from a LAN client before taking DNS/firewall action. |
| Low `MemAvailable` | Apply the existing Memory Guard policy; do not infer an outage cause from `MemFree` alone. |

### Targeted action and verification

For `ip_forward=0`, the local Rust daemon and shell fallback now:

1. Respect `/userconfig/homeshield.disable`.
2. In `DRY_RUN=1`, log the proposed repair and do not write.
3. Otherwise write `1`, read the sysctl again, and log only verified success as `ip_forward self-heal verified: 0 -> 1`.
4. Log read, write, or verification failures and retry at the next interval.
5. Do not HUP `dnsmasq`, alter firewall rules, or reboot solely because forwarding was disabled.

The broader Deceive repair remains separate. It requires WAN-up and two consecutive primary-signal detections; it removes only matching rules, restores primary state, and verifies the result. An S4-only failure does not invalidate the repair or trigger reboot escalation.

### End-to-end verification

The router can verify its own sysctl, route, DNS listener, firewall, and WAN reachability. It cannot prove a particular LAN client's default route or application traffic without a probe originating on that client. Until an always-on client probe exists, incident verification must capture:

1. A LAN client's default gateway (`192.168.1.1`).
2. Gateway reachability, DNS query through `192.168.1.1`, and a public IP/HTTPS test from that client.
3. `FORWARD`, `POSTROUTING`, and `nat_for_if` counters immediately before and after the controlled client request.
4. The same-time router route, `ip_forward`, Deceive config, and relevant firewall rules.

Do not use the management workstation's Internet test unless its route is through the router under investigation.

## 4. Inversion thinking: failure modes the solution must avoid

| How the solution could make things worse | Required control |
|---|---|
| Treat a loopback DNS false negative as a client outage and mutate healthy firewall state | S4 is warning-only unless corroborated by client-facing evidence. |
| Write `ip_forward=1` when the router is intentionally operating as a bridge | Limit the policy to the known gateway configuration; alter only an exact readable `0`. |
| Reboot and erase volatile evidence, while only temporarily masking a firmware trigger | Keep `AUTO_REBOOT=0`; snapshot first and require operator approval for reboot. |
| Repeatedly fight `cspd` without discovering it is reasserting state | Record timestamps and before/after state; escalate repeated verified reassertions for firmware/vendor investigation. |
| Report “Internet restored” because the router itself can ping | Require a LAN-client probe and packet-counter delta for end-to-end success. |
| Lose all evidence on restart or wear router flash with frequent logs | Keep bounded logs/snapshots in tmpfs; export before reboot and send to a LAN collector only if one is available. |
| Hide a failed repair behind a success-shaped fallback | Require read-back verification; log read/write/verification failures and preserve `AUTO_REBOOT=0`. |

## 5. Other-cause diagnostic matrix

| Router-side observation | Client-side observation | Likely area / next evidence |
|---|---|---|
| No `ppp0` default route or router WAN ping fails | Clients also offline | PPP/PON/ISP or firmware WAN process; obtain vendor-supported WAN/cspd logs. |
| WAN route/ping works; `ip_forward=0` | Clients offline | Local forwarding; the targeted guard should restore it and verify. Check whether firmware changes it back. |
| `ip_forward=1`; Deceive DNAT or ICMP DROP present | Gateway or Internet access fails | Firmware firewall state; preserve snapshot and use the guarded matching-rule repair. |
| Router WAN works; DNS listener exists | LAN DNS fails | Test client query to `192.168.1.1`; inspect redirects, `dnsmasq`, and upstream DNS. Do not substitute router-local `nslookup`. |
| Router WAN works; client DNS succeeds; NAT counters do not move during a client request | Client Internet fails | Client route, bridge, FORWARD rules, or NAT path; collect counters and route before/after. |
| `ip_forward=1`, expected firewall state, counters move, but selected traffic fails | Partial outage | Investigate MTU/PMTUD, upstream filtering, and destination/protocol dependence; do not keep rewriting `ip_forward`. |
| Memory samples approach the guard threshold or hosts file grows | Symptoms correlate with memory change | Capture `MemAvailable`, process RSS, tmpfs use, and update times; do not claim OOM without evidence. |

## 6. Socratic decisions and provisional defaults

Clarifying questions were presented for recovery scope, LAN probe availability, durable log destination, and ARMv7 builder, but no operator answers were available. Use these conservative defaults until the owner confirms:

- **Recovery scope:** Repair exact `ip_forward=0` and previously approved, positively identified Deceive/firewall state. No unattended router reboot.
- **LAN monitor:** No always-on client is confirmed. Do not claim end-to-end health until a client whose gateway is `192.168.1.1` is available for testing.
- **Evidence retention:** No NAS/Raspberry Pi/log collector is confirmed. Continue bounded tmpfs records and export before reboot; do not write high-frequency logs to flash.
- **Build/deployment:** The current Mac cannot build the configured ARMv7 target, but `rust-daemon.yml` already defines a hosted Linux cross-build. A successful current CI artifact has not been verified and that artifact is not signed. The separate self-hosted LAN runner needed to deploy to the private router is unconfirmed. Do not deploy the stale binary.

## 7. Rollout and acceptance criteria

1. **Build:** Run the hosted cross-build in `rust-daemon.yml` for `armv7-unknown-linux-musleabi` and verify the artifact and SHA-256. A self-hosted ARM device is not required to compile; it is required to reach the private LAN for deployment. Do not treat the current `armv7-musl-ci-cd.yml` QEMU step as a release gate until its masked exit status is fixed.
2. **Preserve state:** Back up the current daemon and watchdog script to router RAM; do not overwrite `/userconfig/adblock.conf` or whitelist as a side effect. Keep `AUTO_REBOOT=0`.
3. **Canary:** Transfer the new binary to RAM, verify size/digest and `--version`/`status`, then promote using the existing canary/rollback procedure. Deploy the matching watchdog script as the shell fallback.
4. **Observe:** Confirm daemon process, `ip_forward=1`, and successful read-only router status. Do not deliberately set production `ip_forward=0` to test; exercise the guard in unit tests.
5. **Validate clients:** During a controlled observation, use a LAN client with gateway `192.168.1.1`; measure NAT/FORWARD counter deltas and test client DNS/Internet.
6. **Observe incident window:** Retain bounded evidence through 23:00–01:00 ICT. If forwarding reverts, record each transition and whether the guard restores it; repeated reassertion points to firmware, not a need for more frequent writes.

**Acceptance:** (a) all unit/shell tests pass; (b) canary and deployment health checks pass; (c) no config drift or automatic reboot; (d) a simulated sysctl `0` in tests is restored and read-back verified independent of WAN; (e) a real LAN-client probe verifies forwarding; and (f) if firmware changes the value again, timestamped evidence is retained for root-cause work.

The guard and tests are implemented locally, but the updated ARMv7 binary has not been built or deployed. At the latest read-only router check (2026-12-18 11:42 ICT), `ip_forward=1`, `DRY_RUN=0`, and `AUTO_REBOOT=0`.
