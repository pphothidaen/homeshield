# ZTE F6107A PON_6.0 installation and recovery runbook

This runbook covers the `config.bin → unlock-config → Web UI restore → Telnet → HomeShield deploy` path. It assumes a ZTE F6107A running PON_6.0 and a management computer connected by Ethernet.

## 0. Preflight gate (read-only)

Observed 2026-12-18 on `192.168.1.101`: Web UI responds HTTP 200 with title
`F6107A`; TCP 80/443 open; TCP 23 and 22 closed. No `backups/*` or `config.bin`
exists in the workspace. The operator-reported firmware `F6107A_PON_6.0` / hardware
`V9.0.09` matches this runbook's PON_6.0 assumption.

Stop here until all of the following exist:

1. A fresh full backup downloaded **from `.101` itself** (not another unit), kept
   unchanged and local-only.
2. Owner-web access to `.101` (the owner enters credentials; do not guess or reuse
   repository examples).
3. A decision on `.101`'s role: mesh controller vs agent, and whether it serves
   DHCP/DNS for the LAN. If it is the controller/DHCP server, the DNS/blocklist
   change affects every client — confirm that is intended.
4. A chosen deploy engine: Rust ARMv7 binary if a verified artifact exists
   (`--engine rust`); otherwise the script falls back to the shell supervisor.
   The shell path is a proven fallback, not the hardened daemon.

If any item is missing, do not restore, flash, or deploy.

## 1. Recover access before changing configuration

The router has not responded after a previous restore. **Do not submit another restore and do not factory reset while its state is unknown.** Connect the computer directly to LAN port 2, check that the link is up, and inspect the Power, PON, and LOS indicators. Check the Web UI at `http://192.168.1.1` (and `https://192.168.1.1` if configured).

If the PON indicator or LOS indicates a fiber, signal, or provisioning fault, stop and contact the ISP. If the router does not respond, verify the computer's Ethernet link and address, try another LAN cable and supported LAN port, and power-cycle only if permitted by the ISP/service instructions. Do not repeat a restore until Web UI access has returned and the current state is known.

## 2. Confirm and preserve the source backup

Use the previously validated backup for this device: `F6107A V9-main`, Payload Type 5, little-endian, decryptable with this ONT's GPON serial number and MAC. Never substitute another device's identifiers. Inspect and unlock using the documented CLI:

```sh
python3 homeshield.py unlock-config --config config.bin --inspect
python3 homeshield.py unlock-config --config config.bin --serial <GPON_SN> --mac <MAC>
```

Keep the original backup unchanged and protected. The unlock command writes a separate output file. Review the output locally; do not publish config backups, serial numbers, MAC addresses, credentials, or decrypted XML.

## 3. Restore with evidence

After the Web UI responds, download and retain a fresh backup of the current router configuration before making changes. Generate the unlocked config from the validated source backup. The expected policy is Telnet enabled for LAN administration only: `RemoteAccess=0`, with WAN access disabled. The current unlock operation also disables TR-069; confirm ISP management implications before restoring it.

Restore the unlocked file once through the Web UI over LAN. Preserve the original F6107A config header and signature as produced by the tool. Wait for the router to reboot. Confirm Web UI access has returned, then download another config backup and inspect/decrypt it to verify the intended Telnet setting was applied. If the router does not return, or the post-restore backup still shows Telnet disabled / SuperAdminSecurity enabled, stop: do not restore again. Return to the access recovery steps and escalate signal/provisioning or access-recovery problems to the ISP/owner.

Observed on this F6107A_PON_6.0 unit: two web restores with `TS_Enable=1` and `SuperAdminSecurity=0` still produced a post-restore config with `TS_Enable=0` and `SuperAdminSecurity=1`, and TCP 23 was refused. Web restore appears to reset these enable/security fields on this firmware. If that happens, stop restoring blindly and use factory-mode/serial/sendcmd access or owner guidance.

### 2026-12-18 direct-install probe
Factory Mode `/webFac` is reachable and returns an auth challenge, but rejects the default/owner web credential when only that credential is tried (bundled third-party candidates were disabled in the probe). TCP 22/23 are closed, and the web UI exposes no Telnet/SSH/console page. Direct install on `.101` is therefore blocked without factory-mode credentials or serial/UART access. No factory reset, no further restore, and no third-party credentials were used. Use the separate-host/VM strangler path or obtain owner factory/serial access.

## 4. Deploy after Telnet verification

Connect the management computer to LAN port 2–4 and verify the router is reachable at `192.168.1.1`. Confirm Telnet port 23 accepts a connection before deploying. Use the Telnet account separately from the Web UI account; `admin` / `aisadmin` are Web UI assumptions and do not establish Telnet credentials. Supply only the Telnet credentials verified for this device.

```sh
python3 homeshield.py deploy --ip 192.168.1.1 --no-factory --telnet-user <TELNET_USER> --telnet-pass <TELNET_PASSWORD>
```

This uses the existing HomeShield deployment path and RAM canary. Do not proceed if Telnet authentication fails or the router is unstable. After deployment, verify the canary succeeded, the daemon is running, DNS service is healthy, a known blocked domain is blocked, an allowed domain resolves, and a client connected to the LAN can reach the internet. Record command output and observed results without recording passwords.

## Interface and stop conditions

| Stage | Connection / address | Required evidence |
|---|---|---|
| Initial recovery | Wired LAN 2; `192.168.1.1` | Link and LEDs checked; Web UI responds |
| Backup and restore | Wired LAN; Web UI | Fresh pre-restore backup; restore result; Web UI returns; post-restore backup confirms Telnet policy |
| Telnet and deploy | Wired LAN 2–4; `192.168.1.1:23` | Telnet connection/authentication succeeds before CLI deployment |
| Health check | Client on router LAN | Canary and daemon healthy; blocked and allowed DNS checks; internet access |

Stop and contact the ISP for PON/LOS signal or provisioning faults. If Web UI access is absent after restore, do not repeat restore or factory reset; recover access and establish the router's state first. Never enable WAN remote administration as part of this procedure.
