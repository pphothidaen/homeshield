# Owner Plan — Factory-Mode / Serial Access to Persist Telnet (No Factory Reset)

Device: ZTE F6107A (AIS), `F6107A_PON_6.0`, `192.168.1.101` (or `192.168.1.1`)
Goal: get a shell, persist `TS_Enable=1` / LAN-only Telnet, verify after reboot, then deploy HomeShield.
Hard constraints: **no factory reset**, **no repeated Web UI restore** until a method keeps `TS_Enable=1`; no passwords in chat.

## Current state / backups (do not lose)

- `~/RouterBackups/f6107a-101/F6107A_101_usercfg_config.bin` — original backup (0600)
- `.../F6107A_101_postrestore_config.bin` — post-first-restore backup (0600)
- `.../F6107A_101_postrestore_v2_config.bin` — current post-restore backup (0600)
- `.../F6107A_101_patched_config_v2.bin` — patched config used for the second restore (contains a root password; 0600)
- Web UI is reachable; TR-069 is disabled; `RemoteAccess=0`; `TS_Enable=0` and `SuperAdminSecurity=1` in the running config.

## Preconditions

1. Wired LAN port 2–4 (avoid LAN1); note the router IP and current time.
2. Keep the original backup untouched. Do not restore again unless the plan explicitly says one final restore with owner approval.
3. Owner supplies their own Factory Mode credential (not any bundled/public value). Use `--factory-user/--factory-pass` or `HOMESHIELD_FACTORY_USER/PASS`; never paste it in chat or commit it.
4. If using serial: 3.3V USB-TTL (TX/RX/GND; do not connect 5V), device pinout/baud from the device docs (commonly 115200 8N1 — verify).

## Path A — Factory Mode `/webFac` (preferred if available)

1. Confirm the Web UI and a fresh backup are available.
2. Negotiate Factory Mode with the owner's credential (do not use bundled candidates). The project's `core/factory_mode.py` implements `/webFac` and returns short-lived Telnet credentials. A safe check is to negotiate and immediately run a read-only command (`whoami`, `sendcmd 1 DB get TelnetCfg`), not to deploy yet.
3. If negotiation succeeds and Telnet 23 accepts the returned session, run the persistence set below from that shell.
4. If negotiation fails or port 23 is refused after a successful factory login, stop and use Path B (serial) or escalate. Do not repeat Web restore.

### Persistence set (verify row/schema against the current backup first)

Use the exact rows/field names from `sendcmd 1 DB get TelnetCfg` / `get FWSC` / `get PortControl`; the values below are the intended policy, not a blind overwrite.

```sh
# Telnet: LAN only, WAN disabled
sendcmd 1 DB set TelnetCfg 0 TS_Enable 1
sendcmd 1 DB set TelnetCfg 0 Lan_Enable 1
sendcmd 1 DB set TelnetCfg 0 Wan_Enable 0
sendcmd 1 DB set TelnetCfg 0 Lan_EnableAfterOlt 0
sendcmd 1 DB set TelnetCfg 0 TS_UName root
sendcmd 1 DB set TelnetCfg 0 TS_UPwd <OWNER_STRONG_PASSWORD>

# Firewall: allow LAN TELNET, block WAN TELNET (verify FWSC row/fields)
sendcmd 1 DB addr FWSC 0
sendcmd 1 DB set FWSC 0 ViewName IGD.FWSc.FWSC1
sendcmd 1 DB set FWSC 0 Enable 1
sendcmd 1 DB set FWSC 0 INCName LAN
sendcmd 1 DB set FWSC 0 INCViewName IGD.LD1
sendcmd 1 DB set FWSC 0 Servise 8
sendcmd 1 DB set FWSC 0 FilterTarget 1

# Port control: enable TELNET on LAN, disable on WAN (patch the TELNET row)
sendcmd 1 DB get PortControl
# set the TELNET row: PortEnable=1, PortLANEnable=1, PortWANEnable=0

sendcmd 1 DB save
reboot
```

After reboot:

- Confirm TCP 23 accepts a connection and authenticates.
- Download a fresh backup and decrypt/inspect: `TelnetCfg.TS_Enable=1`, `Lan_Enable=1`, `Wan_Enable=0`, and the intended account/password.
- If `TS_Enable` is still 0 after reboot, stop: do not repeat Web restore. Use serial (Path B) or escalate; persistence is not achieved.

Then deploy HomeShield with the verified Telnet credentials (prefer `--engine shell`/canary first), and verify canary, daemon, DNS, blocked/allowed domains, and LAN internet.

## Path B — Serial/UART console (fallback if Factory Mode is blocked)

1. Connect 3.3V USB-TTL to the device UART (TX/RX/GND; check polarity/voltage; no 5V).
2. Open the console at the documented baud (commonly 115200 8N1; verify).
3. Log in with the console/root credential available to the owner (if none, stop and use the manufacturer/ISP recovery path).
4. Run the same persistence set and `sendcmd 1 DB save`, then `reboot`.
5. Verify port 23 and a fresh backup with `TS_Enable=1` after reboot. If it does not persist, stop; do not factory reset or repeat Web restore.
6. Deploy HomeShield with the verified credentials and run the health checks.

## Rollback / stop rules

- Keep the original backup. If a single final restore is approved, restore the original (not another patched restore) and re-verify; otherwise escalate.
- No factory reset. No repeated Web UI restore.
- If Web UI is lost, if the device does not return after reboot, or if `sendcmd`/save cannot be verified: stop, document state, and escalate to the owner/ISP.
- Do not store plaintext passwords in the repo; use 0600 files/env/owner secret store.

## Verification checklist

- [ ] Fresh backup decrypted: `TS_Enable=1`, `Lan_Enable=1`, `Wan_Enable=0`
- [ ] Port 23 open and login succeeds with the intended account
- [ ] Post-reboot backup still shows `TS_Enable=1` (persistence proof)
- [ ] HomeShield deploy (canary/shell first) succeeds
- [ ] Canary/daemon healthy; blocked domain blocked; allowed domain resolves; LAN client has internet
- [ ] Original and post-change backups retained; no secrets in repo/chat