# Strangler Plan — Lowest-Risk Path for F6107A / HomeShield

Owner directive (2026-12-18): do not research or apply adaptations from the reported third-party repositories; start with the lowest-risk strangler pattern.

## Principle

Treat the F6107A/ISP path as the legacy system. Do not reset, replace, or bulk-restore its configuration in phase 1. Insert HomeShield as a **facade** that handles a small, reversible slice of traffic (one canary client + one domain/path) while the legacy path remains the fallback. Move gradually: observe → canary block → expand. Roll back at every step.

## Topology options (choose the lowest-risk one available)

1. **Separate always-on Linux host/VM (recommended):** run the HomeShield facade there; point only the canary client's DNS/proxy at it; leave the F6107A and ISP path untouched. Lowest risk, easiest rollback.
2. **Router-side facade only if a shell/access channel already exists:** run in RAM-only/DRY_RUN mode with no persistent config changes. Higher risk than option 1 and still requires an access decision.
3. **No facade host / no shell:** stop. Do not modify the router to force a path.

The management Mac has Docker/QEMU available; a Linux VM/container can be a candidate facade host, but validate the HomeShield engine on that target in Phase 0 before any canary traffic.

## Direct install on .101 — status (2026-12-18)
- Web UI is reachable/logged in, but TCP 22/23 are closed and the web UI exposes no Telnet/SSH/console page.
- Web restore with `TS_Enable=1` / `SuperAdminSecurity=0` still leaves the running config at `TS_Enable=0` / `SuperAdminSecurity=1`; TCP 23 is refused.
- Factory Mode `/webFac` is reachable, but rejects the default/owner web credential when only that credential is tried (bundled third-party candidates were disabled in the probe). No factory reset, restore, or third-party credential was used.
- Consequence: direct install on `.101` is blocked until the owner supplies factory-mode credentials or serial/UART access (or a Telnet-capable firmware/access method). The separate-host/VM strangler path remains the lowest-risk option; the router stays untouched.

## Phases

### Phase 0 — Baseline (no changes)

- Record the canary client (MAC/IP), current DNS/gateway, router WAN/LAN/DNS settings, and the first target domain/use case.
- Keep the existing backups (`~/RouterBackups/f6107a-101/`). No config restore, no factory reset.
- Confirm the legacy path works for the canary client and at least one other client.

### Phase 1 — Shadow / observe only

- Deploy/run HomeShield on the facade host in the existing observe mode (`DRY_RUN=1` / paused, no enforcement), if the deployment target supports it.
- Point **only** the canary client at the facade (DNS override or proxy). Do not change the router, DHCP scope for all clients, WAN, or firewall.
- Log decisions and compare with the legacy path. Block nothing.
- Exit/rollback: remove the canary client's DNS/proxy override; legacy path returns immediately. Router untouched.

### Phase 2 — Single canary block

- Enable one low-risk block/rule for the canary client only.
- Verify: the canary target is blocked as intended; other clients are unaffected; DNS/internet/captive portal/ISP services still work.
- Keep the kill switch/pause available; test rollback once.
- Exit/rollback: disable the rule/restore the canary DNS/proxy. Router untouched.

### Phase 3 — Expand gradually

- Expand domains first (still one client), then clients in small groups (one subnet/VLAN at a time), then all LAN if justified.
- Each expansion: verify, observe, and keep a one-step rollback. Do not jump to router-wide changes.
- Router integration (if ever needed) is a separate, higher-risk step requiring the owner's access decision; it is not part of this strangler phase.

## Guardrails

- No factory reset; no repeated Web UI restore; no third-party repository code/credentials.
- F6107A configuration untouched in phases 0–3. Any router change requires separate owner approval.
- Canary only; no WAN/ISP changes; no WAN remote administration; LAN-only.
- If DNS, captive portal, VoIP/ISP, or a critical client breaks: stop and revert the facade/canary immediately.
- No plaintext passwords in chat or the repo; use 0600 files/env/owner secret store.

## Verification per phase

- Canary target blocked/allowed as intended; other clients unaffected.
- DNS resolution, internet, captive portal, and critical services OK.
- Facade logs show the expected decisions; latency/throughput acceptable.
- Baseline/backups recorded; rollback tested before expansion.

## Phase 1 implementation helper (local-only)

`scripts/strangler_canary.py` validates one canary client + one exact domain and writes a local JSON plan with an explicit rollback path. Default is `observe` (no enforcement); `block` requires `--confirm-canary`. It never calls the router, WAN, ISP, or any network service.

```bash
python3 scripts/strangler_canary.py \
  --client AA:BB:CC:DD:EE:FF \
  --domain example.com \
  --facade 192.168.1.50:53 \
  --mode observe \
  --out /tmp/strangler-canary.json
```

Use `--check` to print/validate without writing. The plan records `router_changes: []` and rollback steps; it is a planning artifact, not a router configuration.

A working Phase 0/1 container lab is in `docs/strangler-container-lab.md` (`hs-facade-1`/`hs-lab`, `adblock.sh` + `dnsmasq`; blocked domain sinkhole, allowed domain works; router untouched).

## Inputs needed before Phase 1

- Facade host/VM (OS/resources) or an explicit decision to use a router shell (higher risk).
- Canary client (MAC/IP) and the first domain/use case.
- Approval to enable the single canary block after the shadow/observe phase.