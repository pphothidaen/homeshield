# HomeShield installation handoff: ZTE F6107A at 192.168.1.101

**Updated:** 2026-12-23 (ICT)
**Goal:** Install HomeShield on `192.168.1.101`, identified by the operator as a ZTE F6107A mesh controller/node. HomeShield `v1.5.1+` is deployed and field-verified on `192.168.1.1` (`MemAvailable=97.1 MB`, `dnsmasq RSS=22.9 MB`, `/var=13%`, `/userconfig=33%`, Dual-Stack Packed 9/line Zero AAAA leak, Standalone Router -> Axiom E2E HTTP 200, AIS Playbox verified).
**Status:** Not installed on `.101`; access and firmware identity need confirmation.
**Current release: v1.6.0** (adds Power-Loss-Surviving Before+After Router Blackbox `/userconfig/hs-blackbox`, immediate Axiom Cloud `OPEN`+`COMPLETE` backup, `homeshield blackbox` Mac reader, and sleep-aware `homeshield monitor`; release-facing docs synchronized with `CHANGELOG.md`, including 21-language READMEs, `docs/FAQ.md`, Stock Firmware / No Flash ROM guidance, and Cosign keyless + SLSA Level 3 provenance documentation).

## Current verified state

- Kapture MCP listed a Chrome tab for `http://192.168.1.101/`, title `F6107A`.
- Kapture element inspection found visible router navigation items (`homePage`, `mmTopology`, `internet`, `localnet`, `mgrAndDiag`). The browser DOM reported the page as hidden at inspection time, so this proves the page content was loaded in that tab, not that the router is currently reachable or that a fresh login was performed.
- Earlier network observations in the work session found HTTP 200/login UI at `.101`, while Telnet port 23 was unreachable. Those are historical observations and should be rechecked before action.
- The operator reports `.101` is the mesh controller/router being tested; public project material also describes F6107A as an EasyMesh secondary agent in a different deployment. The exact role, firmware branch/version, and whether `.101` is directly addressable on this LAN remain to be confirmed from the device itself.
- No configuration change, Telnet enable, restore, reboot, or HomeShield deployment to `.101` has been performed in this work segment.
- 2026-12-18 read-only probe: `http://192.168.1.101/` returns HTTP 200 with
  `<title>F6107A`; TCP 80/443 open, TCP 23/22 closed. There is no Telnet path today.
- Kapture browser check (2026-12-18): `/` renders the **SIGN IN** page
  (`Frm_Username` / `Frm_Password`); no authenticated session exists, so backup/export
  is not reachable until the owner logs in. Chrome DevTools MCP could not attach
  (macOS blocked `DevToolsActivePort`); Kapture was used instead.
- Credentials in `homeshield/.env` are scoped to `ROUTER_HOST=192.168.1.1` (the
  already-managed `.1` router, user `admin`); they are **not** assumed valid for
  `.101` and must not be reused there. The browser vault contains only a GitHub
  login, no router credential.
- No `backups/*` and no `config.bin` exist in the workspace. A fresh backup from
  `.101` is still required before any restore or deploy.
- 2026-12-18 (continued): logged in to `.101` with the owner-stated default
  credentials and downloaded the **User Configuration** file (not the "AIS Standard"
  file) via Management & Diagnosis → Standard Configuration → expand
  "User Configuration" → "Download User Configuration file". The result is a valid
  ZTE config.bin (`F6107A V9-main`, payload type 5, little-endian, 32978 B) that
  decrypts with the device's SN/MAC. Preserved at
  `~/RouterBackups/f6107a-101/F6107A_101_usercfg_config.bin` (0600, outside the repo).
  The tool generated `F6107A_101_patched_config.bin`, enabling LAN-only Telnet,
  allowing the LAN FWSC rule, blocking WAN TELNET, keeping `RemoteAccess=0`,
  disabling TR-069, and unhiding WorkMode/Role in the Web UI. **No restore or
  reboot has been performed**; restore is gated on owner approval, especially the
  TR-069 disable.  The unrelated "AIS Standard" downloads were moved to
  `~/RouterBackups/f6107a-101/discarded/`.
- 2026-12-18 (second restore): generated `F6107A_101_patched_config_v2.bin` with
  `TS_Enable=1`, LAN-only, a non-default root password (stored 0600 in
  `~/RouterBackups/f6107a-101/telnet_pwd.txt`, not printed), TR-069=0 and
  `SuperAdminSecurity=0`. The web restore/reboot applied the new password and
  TR-069, but the running config still reports `TS_Enable=0` and
  `SuperAdminSecurity=1`; port 23 remains `Connection refused`. Web restore
  appears to reset these security/enable fields on this firmware. The v2
  post-restore backup is saved at
  `~/RouterBackups/f6107a-101/F6107A_101_postrestore_v2_config.bin` (0600).
  Telnet/HomeShield deploy is blocked pending factory-mode/serial access or
  owner guidance; no factory reset was performed.
- 2026-12-18 previous-version check: commit `50b0847` added Factory Mode
  `/webFac` → short-lived Telnet → deploy, while the playbook's hardened path
  used Web UI restore (the path that failed). Created
  `docs/tradeoff-matrix-f6107a-telnet.md` and
  `docs/owner-factory-mode-plan.md`; no factory reset or repeated restore.
  The Factory Mode client contains bundled candidate credentials — do not use
  them; use owner-supplied credentials only.
- 2026-12-18 owner directive: stop third-party research/adaptation from the
  reported repositories; start with the lowest-risk strangler pattern. Created
  `docs/strangler-f6107a-plan.md` (facade/observe → single canary → gradual
  expansion, router untouched, rollback per phase). No device changes made.
  Third-party research/matrix docs are marked historical only.
- 2026-12-18: added local-only `scripts/strangler_canary.py` and
  `tests/test_strangler_canary.py` (observe default; block requires
  `--confirm-canary`; one client + one exact domain; 0600 JSON plan; explicit
  rollback; no router/network calls). Target/full pytest were green at
  implementation; an adversarial review worker was dispatched.
- 2026-12-18: hardened `_write_plan` against symlink/non-regular output with
  `O_EXCL`/`O_NOFOLLOW`, added symlink/force tests (target: 9 passed; full:
  179 passed). Both delegated review lanes failed with HTTP 422
  (`vertex/gemini-4-argon` unverified/unavailable); those failures were not
  counted as a review. Final self-review + full suite used; a distinct-model
  adversarial review remains unverified pending a working lane.
- 2026-12-18 direct-install probe: Factory Mode `/webFac` is reachable but
  rejects the default/owner web credential when only that credential is tried
  (bundled third-party candidates disabled); TCP 22/23 closed; web restore
  still resets Telnet. Direct install on `.101` is blocked without factory
  credentials or serial/UART; no reset/restore/third-party credentials used.
- 2026-12-18 root/superadmin inventory: original config has root AU3 enabled,
  admin AU2 enabled, and TelnetCfg configured for root with a 5-character default
  password but `TS_Enable=0`. Factory Mode rejects the default/owner credential
  pairs; no third-party credentials, reset, or restore used.
- 2026-12-18 strangler container lab: `hs-facade-1`/`hs-lab` runs the repo's
  `adblock.sh` + `dnsmasq`; `blocked.example` → `::`/`0.0.0.0`, `example.com`
  → upstream. Router untouched; see `docs/strangler-container-lab.md`.
- Operator-reported identity: model `F6107A`, firmware `F6107A_PON_6.0`,
  hardware `V9.0.09`. GPON SN, D-SN and MAC were supplied in-session and are
  deliberately not recorded here; use placeholders in any artifact.
- `docs/pon6-router-install-runbook.md` is an existing working runbook for a PON_6.0 restore path. It assumes a validated device backup and direct Ethernet. Do not assume its firmware/version applies to `.101` without checking the live unit.

## Research notes

### User-supplied repositories

The operator supplied the `pphothidaen` accounts on 2026-12-18. Their README bodies
are identical to the three older repositories below, so they are mirrors/copies of
the same evidence rather than independent measurements. The originals remain the
better citation; the third still contains a stale `Blinko1987` clone URL.

1. [`pphothidaen/zte-f6107a-wan4`](https://github.com/pphothidaen/zte-f6107a-wan4)
   (same README as [`cdamodify/zte-f6107a-wan4`](https://github.com/cdamodify/zte-f6107a-wan4))
   documents an F6107A running `V9.0.10P2N14D` as a routed/NAT WiFi WAN: LAN3 `eth2`
   on `br0` is management, LAN4 `eth3` is out of the bridge and the WAN backup, and
   a `CMDPARAMINFO` boot hook re-runs `wan_up.sh` after reboot. It verifies a
   persistent root shell, `udhcpc` (armel) DHCP, MASQUERADE, policy routes, and
   `brctl delif br0 apcli5g0` because `cspd` re-adds the STA to `br0`. Its known
   issue is that the AIS `JJ-5G` guest SSID permits ICMP/DNS but blocks TCP
   (`SYN_SENT [UNREPLIED]`), so it is unusable as WAN until portal-authenticated.
   It also documents a subnet collision where the upstream AP and ONT both used
   `192.168.1.0/24`/`.1`, producing ARP/gateway confusion and timed-out Telnet.
   This is a useful diagnostic precedent, not evidence that `.101` has that firmware
   or setup.
2. [`pphothidaen/zte-f6107a-mesh-fix`](https://github.com/pphothidaen/zte-f6107a-mesh-fix)
   (same README as [`detboxx/zte-f6107a-mesh-fix`](https://github.com/detboxx/zte-f6107a-mesh-fix))
   describes F6107A as an **EasyMesh secondary agent** under an F6600 master, covers
   `zcu` config decode/encode, and proposes editing `TelnetCfg` plus firewall
   `FWSC2` (`FilterTarget=0` to allow). Its auto-patch script is much broader than
   that: it also disables UPnP, writes `WorkMode Enable=0`, `SetRoleEnable=0`,
   `EnStaRoam`/`EnBackHaulStaRoam=0`, `DHCP4sPool`/`RAIS=0`, and
   `EnMasterOnly=1`/`MaxHop=1`. Those are role/topology changes, not stability tweaks,
   and the guide offers no rollback. It explicitly warns against changing
   `DevAuthInfo` account `Level` because web authentication then fails. Its
   compatibility claims and patches are community-maintained and not verified on
   `.101`.
3. [`pphothidaen/F6107A-telnet-root-on-AIS-fiber`](https://github.com/pphothidaen/F6107A-telnet-root-on-AIS-fiber)
   (same README as [`Blinko1987/F6107A-telnet-root-on-AIS-fiber`](https://github.com/Blinko1987/F6107A-telnet-root-on-AIS-fiber))
   recommends backing up configuration before changes and describes Factory Mode
   (`zte_factroymode.py`, then `Ctrl+C` for root), persistent Telnet via
   `TelnetCfg` plus an `IGD.FWSc.FWSC1` firewall row, region `198` with a revert to
   `63`, a non-persistent superadmin injection that bind-mounts a USB
   `/home/httpd/thinklua` and restarts `httpd`, TR-069 and MQTT-daemon disabling,
   and static armel binaries. It contains a concrete ISP account password and a
   Factory Mode credential pair; neither is copied here, and if that account is in
   use it should be treated as compromised and rotated. These are high-impact,
   firmware-specific instructions; do not copy them onto `.101` as a generic
   enablement recipe.

**Role contradiction to resolve:** mesh-fix presents F6107A as a secondary agent,
while the operator describes `.101` as the mesh controller. If `.101` is the
controller, its agent-oriented patches (and any DHCP/RAIS disable) are out of scope.
Establish role, firmware, and management path before any write.

See [`zte-f6107a-third-party-research.md`](zte-f6107a-third-party-research.md) for
the full comparison, the cross-repo contradictions (including the `FWSC2` vs
`IGD.FWSc.FWSC1` discrepancy), and the safety rules.

### Broader compatibility evidence

- Public ZTE F6107A reports include multiple firmware generations and differing configuration-container behavior. A recent [`zte-config-utility` F6107A issue](https://github.com/mkst/zte-config-utility/issues/140) reports that a PON_4.1 payload-5 backup could be decoded, but also describes an encoder header-version mismatch that passed the web integrity check yet failed to apply edited settings. Treat “restore accepted” as insufficient proof: a post-restore export must confirm the intended value.
- HomeShield's own `unlock-config` path supports selected PON_6.0/PON_7.0+ formats and defaults its ACL changes to LAN-only. Its compatibility does not prove the `.101` firmware is one of those supported builds. Do not use another router's backup or serial/MAC to decode or construct a config for `.101`.

## Risk and operating constraints

- First establish that `.101` is the target device, not a conflicting mesh/master device. Confirm Ethernet interface, route, ARP MAC, device label, and firmware page together. A matching IP and page title alone do not prove identity.
- A mesh controller may have service-impacting roles beyond a standalone ONT. Do not change mesh role, DHCP, LAN subnet, WAN, region code, TR-069, user privilege levels, or reboot as part of Telnet discovery.
- Preserve an untouched, fresh backup from `.101` before any configuration write. Store it locally with restrictive permissions; never commit/publish it. It may contain Wi-Fi keys, ISP credentials, serial/MAC, and management passwords.
- Keep any Telnet access LAN-only. Do not enable WAN remote administration. Prefer a temporary, supported Factory Mode session if confirmed compatible; avoid persistent Telnet until there is a documented operational need and rollback.
- Never guess credentials or reuse example credentials from public repositories. Have the device owner enter their own credentials in the router UI. Do not record passwords in this document or shell history.
- Do not run config restore, firmware flash, region change, factory reset, or reboot until exact model/firmware and a verified recovery path are established.

## Recommended next steps

1. **Confirm identity and path (read-only):** On a wired connection, record the host interface, route to `192.168.1.101`, ARP MAC, router label/model, firmware/build string, and whether `192.168.1.1` and `.101` have distinct MAC addresses. Recheck HTTP and TCP/23 reachability. Use Kapture to inspect only relevant UI fields; avoid submitting a second session takeover prompt.
2. **Owner login:** If the UI is not authenticated, pause for the owner to enter credentials. Once authenticated, inspect System/Device Information and backup/restore availability. Record only model, firmware, and non-secret settings relevant to access.
3. **Back up:** Download a fresh `.101` config backup, preserve the original, and identify its format/version using HomeShield's read-only `unlock-config --inspect` if the firmware is supported. Do not edit/restore during inspection.
4. **Check supported access route:** Compare the exact live firmware with HomeShield Factory Mode support and the matching community reports. Prefer a temporary LAN-only access method; verify it without changing mesh or WAN behavior. If only a config restore could enable Telnet, validate the encoder against a same-device round-trip and confirm a recovery path first.
5. **Deploy only after access is verified:** Confirm TCP/23 and the correct device MAC, authenticate with owner-provided Telnet credentials, run a read-only status check, then deploy the matching ARMv7 artifact using the existing canary/rollback path. Preserve router configuration and keep auto-reboot disabled.
6. **Validate real service:** From a client whose gateway is the intended router, check mesh association, DHCP, DNS allow/block behavior, and internet connectivity. Confirm the `.101` management UI and the `.1` controller remain healthy. Record results without secrets.

## HomeShield repository references

- [PON_6.0 install/recovery runbook](pon6-router-install-runbook.md): backup, LAN-only policy, restore verification, Telnet, canary deployment and stop conditions. Firmware assumptions must be checked for `.101`.
- [Engineering handoff](HANDOFF.md): current repository/build/deployment constraints for the already-managed `.1` device. It states that the local ARMv7 rebuild was verified on 2026-12-19 via Docker (561K ELF ARM EABI5 static) but deployment/rollback to `.101` remains unverified, and stale binaries must not be reused.
- The current worktree has pre-existing untracked/dirty state. Review `git status --short --branch` before staging or committing documentation.