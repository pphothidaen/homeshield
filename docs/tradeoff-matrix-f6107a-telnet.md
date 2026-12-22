# Tradeoff Matrix — F6107A Telnet / TS_Enable=1 Persistence

Date: 2026-12-18
Device: ZTE F6107A (AIS), `F6107A_PON_6.0`, HW `V9.0.09`
Target: get a working Telnet session and, if required, make `TS_Enable=1` persist across reboot, then deploy HomeShield.
Hard constraints (owner): no factory reset; no repeated Web UI restore until a method keeps `TS_Enable=1`; no passwords in chat.
Owner directive (2026-12-18): do not research or apply adaptations from the reported third-party repositories; use the lowest-risk strangler plan (`strangler-f6107a-plan.md`) instead. This matrix is historical context, not an implementation source.

## Previous-version finding

- Commit `50b0847` added `core/factory_mode.py` and "multi-tier Telnet auth". The default deploy path is **Factory Mode negotiation (`/webFac`) → short-lived Telnet credentials → direct Telnet**, with `--no-factory --telnet-user/pass` as the explicit fallback.
- The same commit's playbook documented the hardened path as: backup → `unlock-config` → **Web UI restore** → `deploy --no-factory`. That Web UI restore path was tried twice on `.101`; it applied the new root password and TR-069 setting but the running config still reported `TS_Enable=0` and `SuperAdminSecurity=1`, and port 23 was refused. Web restore alone does not persist Telnet on this firmware.
- `F6107A-telnet-root-on-AIS-fiber` (older README) documents the `sendcmd` approach (`TelnetCfg` TS_Enable/Lan_Enable, FWSC LAN TELNET, PortControl) after some access channel is obtained. It assumes a prior shell/access method; it is not a Web-UI-only restore.
- The Factory Mode client contains bundled candidate credentials in the current code/history. Do not use those values; treat them as compromised. If factory mode is used, supply the owner's own credential via `--factory-user/--factory-pass` or `HOMESHIELD_FACTORY_USER/PASS`, never in chat.

## Options

| # | Option | Makes `TS_Enable=1` persist? | Access required | Blast radius / rollback | Security exposure | Effort / time | HomeShield deploy | Failure mode |
|---|---|---|---|---|---|---|---|---|
| A | Web UI restore only + `deploy --no-factory` | **No** — router reset `TS_Enable` to 0 and `SuperAdminSecurity` to 1 after two restores | Web admin UI | Medium: restore/reboot; original backup retained | Low (web UI only), but resets security fields | Low–medium | Not until Telnet works; Telnet refused | Telnet refused; repeat restore not advised |
| B | Factory Mode `/webFac` → short-lived Telnet → run `sendcmd` to persist → reboot/verify | **Yes**, if `sendcmd` + `save` stick on this firmware | Factory Mode credential/tool (owner-supplied) | Low–medium: no Web restore; config change + reboot; backups retained | Medium–high: factory auth endpoints; never use bundled creds | Medium: tool + credential + sendcmd | Yes, via the factory Telnet session | Factory hardened/blocked → fail; no persistent change if `sendcmd` not used |
| C | Serial/UART console → shell → `sendcmd` persist → reboot/verify | **Yes** (reliable persistent DB write) | Physical UART/console (3.3V, TX/RX/GND, baud per device docs) | Medium: config change + reboot; backups retained | Low remote; physical-access risk | High: pinout/console/recovery | Yes, after verify | Console/boot issues; need recovery access |
| D | Owner performs B (or C) themselves with their own tool/credential | Same as B or C, owner-controlled | Owner + tool/credential or UART | Low–medium; owner can verify/stop | Medium; owner manages secrets | Medium | Yes | Owner error/lockout; verify before deploy |
| E | Factory reset (full or keep mode) | Usually default Telnet, but config/ISP settings lost | Web reset/button | **High**: wipes config; service interruption | High | Low–medium | Maybe | **Not allowed by owner**; data loss |
| F | Replace ONT / external router (e.g. XPON stick + OpenWrt) | N/A (new device) | Purchase/install | High: service interruption | Depends on new device | High | Yes on new device | Cost/ISP provisioning; not a quick fix |

## Decision guide

1. **Factory Mode negotiates and owner accepts a factory session**
   - Use B/D: get the short-lived Telnet session, then run the `sendcmd` persistence set, `save`, reboot, and verify `TS_Enable=1` in a fresh backup and port 23.
   - This is the least physical-effort path that can meet the persistence constraint.
   - Do not use the bundled Factory Mode credentials; use the owner's own.
2. **Factory Mode is hardened/blocked, but UART is available**
   - Use C: serial shell → `sendcmd` persist → reboot/verify. Most reliable for persistent `TS_Enable=1`.
3. **Neither factory nor UART**
   - Stop. Do not repeat Web restore, do not factory reset. Consider F (replace/bypass) as a separate business decision.
4. **Factory Mode gives a session but `sendcmd` does not persist**
   - Treat persistence as unverified; do not claim `TS_Enable=1` is permanent. Re-run the post-reboot backup check before deploying/relying on it.

## Verification after any access/persist attempt

- Fresh backup downloaded and decrypted: `TelnetCfg.TS_Enable=1`, `Lan_Enable=1`, `Wan_Enable=0`, `TS_UName=root` (or owner-approved account).
- TCP 23 accepts a connection; authentication succeeds with the intended account.
- Post-reboot backup still shows `TS_Enable=1` (this is the persistence test).
- Only then run HomeShield deploy (prefer `--engine shell`/canary first) and verify canary/daemon/DNS/blocked+allowed domains/internet.
- Keep the original backup and the post-change backup; do not store plaintext credentials in the repo.

## Security notes

- The previous/current code contains candidate Factory Mode credentials. Remove/avoid them; they are not owner secrets and may be public/compromised.
- Never pass passwords in chat or commit them. Use env vars/files with 0600 or the owner's own secret store.
- Web restore is not a persistent Telnet-enable mechanism on this unit; do not repeat it blindly.