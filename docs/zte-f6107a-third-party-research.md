# Third-party F6107A research notes

Purpose: record what the three repositories supplied by the operator actually claim,
how strong the evidence is, and which parts are safe to carry into the `.101`
investigation. This is a reading/assessment note — it authorizes no configuration
change.

**Accessed:** 2026-12-18 (ICT)
**Target:** `192.168.1.101` (operator: ZTE F6107A mesh controller/node under test)

**Owner directive (2026-12-18):** historical note only — do not use these repositories for research, adaptation, or implementation. Use `strangler-f6107a-plan.md` instead.

## Provenance — these are mirrors, not independent sources

| Repository | Language | Apparent relationship |
| --- | --- | --- |
| `pphothidaen/zte-f6107a-wan4` | Thai | README body identical to `cdamodify/zte-f6107a-wan4` |
| `pphothidaen/zte-f6107a-mesh-fix` | English | README body identical to `detboxx/zte-f6107a-mesh-fix` |
| `pphothidaen/F6107A-telnet-root-on-AIS-fiber` | English | README body identical to `Blinko1987/F6107A-telnet-root-on-AIS-fiber`; still contains a `git clone git@github.com:Blinko1987/...` URL |

Implication: treat them as the same three bodies of evidence, viewed through a
second account. They are community documentation, not measurements performed on
`.101`, and the original repositories remain the better citation. The third repo's
stale clone URL is a copy artifact — do not use it as the source of truth.

## At a glance

| Repo | What it is | Strongest claim | What it is not |
| --- | --- | --- | --- |
| `zte-f6107a-wan4` | Thai reverse-engineering log: turn a PON/ONT into a WiFi-routed+NAT WAN with LAN3 management | A full working boot hook (`CMDPARAMINFO` + `boot_hook.sh`) that re-runs `wan_up.sh` after reboot, with `udhcpc`, NAT, policy routing, and `brctl delif` to keep `apcli5g0` out of `br0` | Not a firmware image or installer; no evidence on `.101` |
| `zte-f6107a-mesh-fix` | English guide for ZTE ZXHN F6600/F6107A/F670/F680: config decrypt/encode with `zcu`, Telnet activation, and six EasyMesh "root causes" plus an auto-patch script | Config-level Telnet activation (`TelnetCfg` + firewall allow) and a parameter table for mesh instability | The patch script is broad and mesh-wide; it is not a safe generic recipe |
| `F6107A-telnet-root-on-AIS-fiber` | AIS-specific root/Factory Mode walkthrough with firmware images, persistent Telnet, a superadmin injection, TR-069/MQTT disabling, and static binaries | A working Factory Mode path and persistent Telnet DB rows for one AIS firmware build | High-impact, device-specific, and contains live-looking credentials; not transferable by copy-paste |

## Repo 1 — `zte-f6107a-wan4` (Thai)

### Platform facts stated
- Firmware `V9.0.10P2N14D`, U-Boot `V9.0.10P10N6`, kernel `Linux 4.1.25`, ARMv7,
  256 MB, **no VFP → armel/soft-float only** (`e_flags 0x5000200`).
- LAN3 = `eth2` in `br0` = management; LAN4 = `eth3` out of `br0` and usable as
  WAN backup; PON = `pon`; 2.4G client `apcli0`, 5G client `apcli5g0`.
- After reboot `br0` carries `eth0 eth1 eth2 nbif0 wlan0 wlan5`.

### Verified in that log
- Root shell persists across reboot; web login works after reboot.
- LAN IP changed in DB (`IPv4Address 0 IPAddress=...`), STA enabled/profile valid,
  5 GHz associate succeeded, BusyBox `udhcpc` (armel) obtained a lease and gateway.
- NAT (MASQUERADE on the STA), forwarding, `ip_forward=1`, `rp_filter` relaxed for
  `br0`, and policy routes by fwmark all worked; LAN3 client reached `8.8.8.8`.
- Boot hook: `CMDPARAMINFO` row with `ViewName=DEV.CMDPARAMINFO0` → `PcStartProgram`
  → `/bin/sh -c` → `boot_hook.sh`, which must `nohup ... &` and exit because
  `csp_exec_cmd()` kills the child after ~15–20 s. `/bin/sh` has no `$(( ))`.
- Wi-Fi scan must use `sendcmd 1 wlan_mgr show wifiscan 1` (`cardidx=1` = 5 GHz);
  `iwlist`/`iwpriv` fail.

### Gotchas worth carrying forward
1. **cspd re-adds `apcli5g0` to `br0`** whenever the STA is enabled, which silently
   turns the routed/NAT setup back into a bridged one. `wan_up.sh` must `brctl delif`
   every cycle.
2. **`JJ-5G` is an AIS guest/captive SSID**: ICMP and DNS work, but TCP to
   `192.168.1.1:80/443/22/53` times out from the ONT itself (`SYN_SENT [UNREPLIED]`).
   It is not usable as a WAN until portal-authenticated. Use the user router's SSID
   or LAN4 (`eth3`) instead.
3. **Subnet collision**: if the upstream AP and the ONT both use `192.168.1.0/24` and
   `.1`, ARP for the gateway can resolve to the AP, so Telnet to `.1` times out while
   web/ping still work. Fix is to move the ONT LAN to a different subnet *before*
   relying on management access; a temporary PC-side static ARP is a last resort.
4. **Captive landing page**: when the firmware thinks PON is down, `deceive.conf`
   (`Enable 1`, `IPv4Addr 10.10.10.10`) and DNAT rules send all web/DNS to `br0`.
   `DnsLandingPage 0 Enable 0` stops it; after reboot the file disappears.
5. **DNS**: dnsmasq may fail to bind when the WAN address is absent, so push public
   resolvers via `DHCP4sPool` (`DnsServerSource 1`, `DNSServers1/2`) and restart the
   pool (`dhcps get partrst`).
6. **Redactions**: serial, MAC, SSID, Wi-Fi key and real IPs are withheld. Do not
   "restore" placeholders into a real device.

### Relevance to `.101`
Useful for **diagnosis and access mechanics**, not for mesh configuration:
interface/role mapping, the cspd bridge behavior, why a TCP-only failure looks like
a dead Telnet, and why a captive page can masquerade as a router outage. Nothing in
this repo changes DHCP, LAN subnet, mesh role, or region.

## Repo 2 — `zte-f6107a-mesh-fix` (English)

### Config pipeline
`config.bin` (128-byte magic header, AES-128-CBC/DES-ECB payload, zlib) is decoded
with `zcu.py decode` and re-encoded with `zcu.py encode --signature ...`, using the
signature copied from the first 128 bytes of the original. The guide names
`zteonu3.06_all_en` as an example signature.

### Accounts and Telnet
- Credentials live in `DevAuthInfo`; the repo maps ISP operators to accounts/levels
  and warns **not** to edit the numeric `Level` — `webd` cross-checks it and will
  reject HTTP login. This is consistent with the "Level mutation causes rejection"
  warning elsewhere.
- Telnet is enabled in XML as `TelnetCfg` `TS_Enable=1` / `Lan_Enable=1` plus a
  firewall rule `FWSC2` with `ServiceList=TELNET` and `FilterTarget=0` (0 = allow).

### Mesh "root causes" and the auto-patch script
The guide lists six causes (`ACDSyncEnable`, `EnAgentSteer`, `WAMqttConf`,
`SetRoleEnable`, `DHCP4sPool`/`RAIS`, `EnMasterOnly`) and provides `modify_xml.py`.
The script is broader than its summary: it also rewrites

- `UPnPCfg` → disables UPnP;
- `WorkMode` `Enable` 1 → 0 (for both `controller_router` and `router`);
- `SetRoleEnable` 1 → 0;
- `EnStaRoam` / `EnBackHaulStaRoam` 1 → 0;
- `DHCP4sPool` / `RAIS` → disabled;
- `EnMasterOnly=1`, `MaxHop=1`;
- optional `HostName`.

That combination is a **mesh role/topology reconfiguration**, not a stability tweak.
Disabling `WorkMode` or `SetRoleEnable`, or disabling the DHCP pool, on a device
that acts as the mesh controller or DHCP/DNS server can remove controller behavior
or take the LAN offline. The guide's own claim that slaves "immediately bind …
with 0 queue errors" is an assertion, not a measured result, and no rollback is
documented.

### Flash path
Backup → `zcu decode` → patch → `zcu encode` → Web UI **Management & Diagnosis →
Configuration File → Restore Configuration** → automatic reboot → observe.

### Relevance to `.101`
Only if `.101` is confirmed to be an **EasyMesh agent** and only as a reference for
which parameters exist. Do not run this script on `.101` while it is the mesh
controller/DHCP server. The script's implicit assumption (F6107A = secondary agent)
directly conflicts with the operator's statement that `.101` is the mesh controller —
resolve that before any write.

Also note: the Telnet firewall row here is `FWSC2`, whereas the AIS-specific walkthrough
uses a different row, `IGD.FWSc.FWSC1`. The two are not guaranteed to be equivalent
on one firmware; a live decoded config must show which rows exist and which rule
actually permits LAN TCP/23.

## Repo 3 — `F6107A-telnet-root-on-AIS-fiber` (English, AIS-specific)

### Path
- Back up the web config first (the guide uses an ISP web account; the same build
  reportedly rejects `admin/admin`, so use the credentials the owner actually has).
- Factory Mode via `zte_factroymode.py` (`--user/--pass/--ip/--port telnet open`),
  then `Ctrl+C` at any menu for a root shell.
- Persistent Telnet: `TelnetCfg` `TS_Enable`/`Lan_Enable`/`TS_UName`/`TS_UPwd`, plus
  an `FWSC` row `IGD.FWSc.FWSC1` (`Enable 1`, `INCName LAN`,
  `INCViewName IGD.LD1`, `Servise 8`, `FilterTarget 1`), region `198`, `save`,
  `reboot`; restore region `63` afterwards if GPON loses connectivity.
- Superadmin bypass: add `DevAuthInfo` user/pass with `Level 0`, `AppID 1`, then
  bind-mount a USB `/home/httpd/thinklua` over the read-only one and restart `httpd`.
  This is non-persistent and relies on a writable overlay.
- `passwd` after bind-mounting `/etc`; TR-069 off via `MgtServer Tr069Enable 0`;
  the ISP MQTT daemon off via `WAMqttConf Enable 0` (the guide states it is the
  ISP's remote-control channel even with TR-069 disabled).
- Static binaries on a USB stick include armel BusyBox, `strace`, `gdb`; `setmac show2`
  prints authentication details the GPON sends to the ISP in ASCII.
- Config encode/decode: add the AIS keypair to `zte-config-utility/examples/auto.py`
  (`KNOWN_KEYPAIR_SUFFIXES`) and run with the device serial/MAC.

### Credential warning
This README contains a concrete ISP account password and a Factory Mode credential
pair. **Neither is reproduced in this repository or in any HomeShield document.**
If that account is in active use, treat the published credential as compromised and
rotate it; do not paste it into a config, a script, a log, or a commit. The same
applies to the default credential patterns in Repo 2 and to any sticker key.

### Relevance to `.101`
Only as background on what root/Factory Mode looks like on this board family. It is
not a enablement recipe for `.101`: it assumes a specific AIS build, changes region
code, adds privileged accounts, and restarts web services. Any of those on a mesh
controller can affect provisioning, ISP management, or mesh behavior.

## Cross-repo consistency and contradictions

| Topic | wan4 | mesh-fix | telnet-root | Working interpretation |
| --- | --- | --- | --- | --- |
| Firmware | `V9.0.10P2N14D` | generic ZXHN 3.0.6 example signature | `V9.0.10P2N14D` images | One build family; firmware string alone does not prove `.101` matches |
| CPU/ABI | ARMv7, no VFP, armel | not stated | armel BusyBox | Ship/build armel soft-float; never musleabihf |
| Management port | LAN3 `eth2` in `br0` | not stated | LAN | LAN3 is the practical management port; LAN4 is the WAN candidate |
| Telnet enable | DB via telnet session | XML: `TelnetCfg` + `FWSC2` allow | DB: `TelnetCfg` + `IGD.FWSc.FWSC1` | Daemon flag alone is insufficient; the firewall row must permit TCP/23 from LAN. Verify the actual row on the device |
| Mesh role | not addressed | F6107A = secondary agent; master = F6600 | not addressed | Operator says `.101` is controller → conflict; identity/role must be established first |
| DHCP on agents | not addressed | disable `DHCP4sPool`/`RAIS` on slaves | not addressed | Safe only on a slave; fatal on the controller/server |
| Region | `63` → `198` to lift shell limit | not addressed | `198` then revert to `63` | Region is a provisioning/behavior switch; revert if GPON drops |
| Remote ISP channel | not addressed | `WAMqttConf=0` | `WAMqttConf=0`, TR-069 off | Disabling can remove ISP management/remote support; decide with the owner, not as a side effect |
| Config integrity | not addressed | restore-accepted is not proof | not addressed | Re-export and diff after any restore; a rejected-but-ACKed restore is a known failure mode |

## Safety rules derived from these sources

1. No credential, password, sticker key, serial, MAC, SSID, or real IP from any repo
   goes into HomeShield docs, scripts, tests, or commits.
2. Never edit `DevAuthInfo` numeric `Level`. It breaks web authentication and is
   not a supported privilege change.
3. Never apply the mesh-fix patch script to a device that may be the mesh controller,
   DHCP server, or DNS resolver. Its `WorkMode`/`SetRoleEnable`/`DHCP4sPool` writes
   are role-affecting.
4. Telnet enable is two-part: daemon flag **and** an allow rule for TCP/23 from LAN.
   Confirm which firewall row exists in the live config before writing either.
5. Any config restore needs a fresh backup of the *same* device, a known-good
   recovery path, and a post-restore re-export/diff. "Restore accepted" is not proof.
6. Region changes and reboots are reversible only if the original backup and the
   prior region value are recorded; otherwise stop and escalate.
7. Disabling TR-069 or the MQTT daemon is an operational decision about ISP
   management, not a hardening side effect.
8. Keep access LAN-only; do not enable WAN remote administration as part of any of this.

## What this changes for `.101`

- **Identity first.** Confirm role (controller vs agent), firmware/build, LAN port,
  MAC/ARP, and reachability of HTTP and TCP/23 together. A page title alone proves
  nothing.
- **The agent/controller contradiction is the gate.** If `.101` is the controller,
   repo 2's agent-oriented patches are out of scope; if it is an agent, they become
  relevant only after a backup and a change plan.
- **Access route still unknown.** Telnet may be disabled by policy or firewall, not
  just by the daemon flag. Read-only inspection of the decoded config (with the
  owner's backup) is the way to answer that without writing anything.
- **No copy-paste.** All three repos are single-device narratives with redacted or
  example values. Each step needs a device-specific check and a rollback.

## Open questions (evidence still needed)

1. `.101` model/build string and firmware generation; whether it is EasyMesh master
   or agent; whether it serves DHCP/DNS.
2. Which firewall rows exist for Telnet (`FWSC2` vs `IGD.FWSc.FWSC1` vs other) and
   whether LAN TCP/23 is filtered.
3. Whether a Factory Mode session is accepted on this exact build, and whether the
   owner will permit a temporary session.
4. Whether the local ARMv7 artifact path is verified (see `HANDOFF.md`); this research
   does not change that deployment gate.