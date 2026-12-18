# HomeShield — Engineering Handoff Document

**Date:** 2026-12-18 (updated 11:44 ICT)
**Repository:** `/Users/kimlenglim/Project/HomeShield`
**Current release: v1.4.2** — Release-facing docs are synchronized to the latest `CHANGELOG.md` entry: v1.4.0 delivered ARMv7 CI/CD hardening and the independent `ip_forward=0` recovery guard; v1.4.1 added DoD governance; v1.4.2 added code-scanning enforcement. All 16 localized README highlights and the Appendix are checked by `.agents/scripts/check_docs_sync.sh`.
**Branch / Git State:** `main` matches `origin/main` (0 commits ahead/behind), but the worktree has uncommitted and untracked changes. It is **not clean**; review and commit explicitly before any push.
**Latest Router Read-Only Status:** At 11:42:46 ICT, `ip_forward=1`, default route via `ppp0`, router ping to `8.8.8.8` succeeded, Deceive is disabled, no matching captive DNAT/ICMP DROP was found, Rust daemon is running (`PID 1530`), `DRY_RUN=0`, `AUTO_REBOOT=0`. No router settings or services were changed during the latest follow-up.
**Recovery Guard Status:** The new independent `ip_forward` guard is implemented and tested locally, but **not deployed**. This Mac cannot perform the configured Docker/Zig ARMv7 build (target `std` is missing, `rustup` is unavailable, and Docker is not running). The hosted cross-build is configured in `rust-daemon.yml`, but a successful run/artifact has not been verified. A separate, protected LAN runner is required for router deployment and is not confirmed. Do not reuse the stale December 6 binary.
**Latest Focused Validation (2026-12-18):** Rust daemon tests 39/39, watchdog tests 32/32, clippy, rustfmt, shell syntax, and `git diff --check` passed. ARMv7 cross-build/deploy remains unverified.

---

## 1. Historical Engineering Baseline (as of 2026-12-06)

HomeShield has undergone full security hardening, Python/Rust/Shell parity alignment, multi-firmware support (`PON_2.0`, `PON_6.0`, `PON_7.0+`), Red Team + Blue Team audits, residual bug remediation, and live testing on a **ZTE F6107A (`PON_2.0`)** router at `192.168.1.1`.

**UPDATE: `F6107A_PON_7.0` Protocol V3, Offline Simulator & Hardening** — Added an offline HTTP simulator and sanitized snapshot (`tests/fixtures/f6107a_pon7_snapshot.json`, `tests/fixtures/f6107a_pon7_simulator.py`, `tests/test_pon7_simulator.py`) plus Protocol V3 (`re_rand=`) detection and `_parse_re_rand_response()` in `core/factory_mode.py` (preserving backward compatibility with `PON_2.0` V1/V2 and `PON_6.0` V2 `newrand=`). Also added BusyBox path-prefixed prompt matching (`/ # `, `~ $ `) in `core/telnet_client.py` (`_has_shell_prompt()`), unexpected `payload_type` diagnostic hints in `core/zte_crypto.py` (`decode_bin()`), and offline mock isolation in `tests/test_tier0_and_canary.py` (`TelnetSessionManager.connect` patching). *Pending:* Live `PON_7.0` `config.bin` sample validation and physical hardware deployment verification remain pending until a physical `PON_7.0` device or backup sample is available.

**NEW: v1.3.3 ZTE F6107A Stuck Deceive Mode & `ip_forward=0` Auto-Heal (`2026-12-06`)** — Fixed stuck Deceive mode where `/proc/sys/net/ipv4/ip_forward=0` and 3 wrapped `DEVWL match:LANDEV` `DNAT` rules persisted even with `deceive.conf` `Enable 0` (`scripts/watchdog.sh` + `rust/crates/daemon/src/supervisor.rs`). Verified by 2 Python + 2 Rust incident simulations (`pytest` `120` passed, `cargo` `87` passed) and live on ZTE F6107A with no reboot needed.

**Phase 1.5/2 Hardening & v1.3.0 Tiered CDN Release** — Completed live ZTE F6107A `DRY_RUN=1` observation, P0–P4 severity pre-compilation (`hosts-lite.txt`, `hosts-balanced.txt`, `hosts-medium.txt`), and Rust `engine.rs` zero-double-buffer Flash streaming (`v1.3.0`).

### What Is Completed & Verified
- **Python CLI & Core (`homeshield.py`, `core/*.py`, `scripts/compile_blocklist.py`):**
  - Multi-tier Telnet/Factory Mode auth (`PON_2.0` Factory Mode first -> Direct Telnet fallback -> `--no-factory`, `--telnet-user/--telnet-pass`, `--factory-user/--factory-pass`).
  - `unlock-config` (`PON_6.0` / `PON_7.0+`): Payload Type 4/5 decryption, serial/MAC key derivation, dynamic IV recovery, row-scoped `<Row>` XML patching, **LAN-only `SuperAdminACL` default (`RemoteAccess="0"`, RFC1918 whitelist, `PortWANEnable="0"`, `Wan_Enable="0"`)** with opt-in `--allow-remote-admin`, `0600` atomic `mkstemp` output, and OOM/CRC/single-open hardening.
  - Ephemeral HTTP deploy server bound strictly to `(local_ip, 0)` with peer-IP enforcement (including IPv4-mapped IPv6 unwrapping), `GET`-only / single-use random token, and line-anchored router checks (`SIZE=`, `SHA256=`/`MD5=`/`DIGEST_UNAVAILABLE`, `PROMOTE_RC=0`).
  - RFC 854 byte-state-machine IAC stripping, horizontal-whitespace shell prompt matching, IPv6 socket support (`create_connection` / `getaddrinfo`), and strict `TVManager` ADB validation + pre-execution snapshots (`0600`) / IPv6-safe rollback scripts (`0700`).
- **Rust CLI (`rust/crates/cli`):**
  - Feature parity subcommands (`start`/`resume`, `stop`/`pause`, `check`, `whitelist list|add|remove`, `deploy`, `uninstall`, `status`, `toggle`, `compile`, `device`/`tv`).
  - Echo-safe probes (`printf`), randomized heredoc delimiters, single-use peer-checked `EphemeralFileServer`, raw Factory Mode credential transmission (preserving `fibre@dm!n`), Level 2 `--engine shell` daemon removal, Level 3 `LAN_BRIDGE_IFACE`-aware `uninstall`, and atomic `create_new(true)` ADB snapshots.
- **Rust Core & Daemon (`rust/crates/core`, `rust/crates/daemon`):**
  - Hardened blocklist parser (sorted deterministic output, punycode TLDs, per-label DNS bounds, rejection of cosmetic `##`, URL paths `/`, `?query`, `$badfilter`, `$denyallow`, `$dnsrewrite`, `$app`, and lossy non-UTF-8 reads).
  - **24h Zero-Wear Check Loop Fix:** RAM-only `adblock.last_check_epoch` avoids 30-minute re-download loops after 24h on unchanged feeds without extra Flash writes.
  - **Cross-Engine Mutex (`homeshield.lock`):** Aligned path (`<parent(paused_file)>/homeshield.lock`) with `adblock.sh`, PID-verified `Drop`, 30s wait budget.
  - **`dnsmasq` Fail-Open Guard:** `Supervisor` removes IPv4 NAT `PREROUTING :53 REDIRECT` and IPv6 `FORWARD :53 REJECT` if `dnsmasq` is not running, preventing LAN DNS blackholes.
  - **Low-Tmpfs RAM Reclaim:** Reclaims redundant `>= 1 MiB` `/var/tmp/adblock.hosts` pre-download and post-apply/start whenever Flash `backup_file` is intact.
  - Opt-in gates for hardware hooks (`ENABLE_TTY_DISPLAY_HOOK=0`, `ENABLE_LEGACY_SUBNET_BRIDGE=0`), configurable `LAN_BRIDGE_IFACE="br0"`, `UDP/853` DoQ blocking, `TLS_VERIFY="auto"` (`--proto =https,http`, `--proto-redir =https,http`, `--cacert`, BusyBox rc=2 fallback, 32 MiB stdout cap), monotonic `Supervisor` tick interval, and `do_restart` reload.
- **Shell Scripts & CI (`scripts/*.sh`, `.github/workflows/*.yml`, `docs/*`, `README*.md`, `SECURITY.md`):**
  - Safe allowlisted `load_conf()` key-value parser replacing `. "$CONF"` shell sourcing (strips quoted/unquoted inline `#` comments), `adblock.sh` exit-code gating + atomic Flash staging, `watchdog.sh` `trap '' HUP` + `dnsmasq` fail-open guard.
  - GitHub Actions CI updated with `python-and-shell-tests` (`sh -n`, `shellcheck -s sh`, `pytest`), `homeshield-daemon.sha256` artifact, and resilient `dist/metadata.json` verification.

---

## 2. Historical Test & Build Results (run on `2026-12-01`)

All local automated checks ran **after the final code edit** and passed with zero errors/warnings:

| Suite / Command | Result | Scope / Notes |
| :--- | :--- | :--- |
| `python3 -m pytest tests/ -v` | **65 / 65 PASSED** (`14.64s`) | Includes `test_rust_daemon.py` real release binary E2E, `test_firmware_compat.py`, `test_tv_manager.py`, `test_tier0_and_canary.py`, `test_scripts.py` |
| `cargo test --manifest-path rust/Cargo.toml --workspace` | **67 / 67 PASSED** | `homeshield-cli` (35) + `homeshield-core` (11) + `homeshield-daemon` (21) |
| `cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets -- -D warnings` | **PASSED (0 warnings)** | Full workspace including tests |
| `cargo fmt --manifest-path rust/Cargo.toml --all -- --check` | **PASSED** | Clean formatting |
| `sh -n scripts/adblock.sh` & `sh -n scripts/watchdog.sh` | **PASSED** | POSIX shell syntax check |
| `shellcheck -s sh scripts/adblock.sh scripts/watchdog.sh` | **PASSED (0 warnings)** | Strict POSIX compliance |
| `./rust/build-armv7.sh` (via Docker Desktop) | **PASSED (`5.53s`)** | Output: `rust/target/armv7-unknown-linux-musleabi/release/homeshield-daemon` (**497 KB / 509,252 bytes**) |

---

## 3. Historical Live Router Verification (`192.168.1.1` — ZTE F6107A `PON_2.0`, as of 2026-12-06)

Deployed the newly compiled 497 KB ARMv7 binary (`cargo run --manifest-path rust/Cargo.toml -p homeshield-cli -- deploy --ip 192.168.1.1 --engine auto`):
- **Deploy Result:** `RAM Canary PASSED`, `PROMOTE_RC=0`, `VERIFY_RC=0`, initial daemon started (`PID 1775`), `BLOCKED_DOMAINS: 549786`. *(Note: router BusyBox lacks `sha256sum`, so deploy logged `DIGEST_UNAVAILABLE` warning and enforced byte-size verification.)*
- **Low-Tmpfs Improvement Verified:**
  - Before: `/var` tmpfs `83%` used (`8,880 KB` free); RAM `25,292 KB` free (`15.3 MB` duplicate `/var/tmp/adblock.hosts` present).
  - After: `/var` tmpfs **`53%` used (`23,812 KB` / `23.8 MB` free)**; RAM **`37,628 KB` free** (`/var/tmp/adblock.hosts` reclaimed cleanly while `/var/tmp/hosts` `27.8 MB` remains active).
  - `/userconfig` Flash: `71%` used (`2,336 KB` free).
- **DNS Sinkhole & Internet Reachability (`ACTIVE`):**
  - Blocked (`0.0.0.0` + `::`): `doubleclick.net`, `pagead2.googlesyndication.com`, `adservice.google.com`.
  - Allowed (real IP via `192.168.1.1`): `google.com`, `kasikornbank.com`, `apple.com`, `github.com`, `cloudflare.com`, `line.me`, `youtube.com`, `scb.co.th`.
  - Real WAN/HTTPS: `https://www.google.com` -> `HTTP 200 (0.42s)`, `ping 1.1.1.1` -> `0.0% packet loss (3.7–8.8 ms)`.
- **Level 1 Toggle (`PAUSED` <-> `ACTIVE`):** Verified clean unblocking (`doubleclick.net -> 142.250.66.110`) and re-blocking (`0.0.0.0`) with live internet unaffected.
- **Supervisor Re-Deployed & Verified:** After Priority 1 root cause analysis, re-deploy restored `ROUTER_AUTONOMY: FULLY_AUTONOMOUS (Rust Daemon PID 10975)` with `BLOCKED_DOMAINS: 605802` and `NEXT_UPDATE: IN 0d 23h (autonomous)`.

---

## 4. Initial Root Cause Analysis: Intermittent Internet Loss (2026-12-06; recurrence unresolved)

**Structured Cross-Functional Review:** `~/.hermes/reviews/intermittent-internet-root-cause-cross-functional-review.md`  
**Status:** **APPROVED** (Owner: kimlenglim)  
**E3 Gate:** ✅ PASSED | **Structured Review Hook:** ✅ VALID: True

### 6 Critical Vulnerabilities Identified (Red Team)
| # | Vulnerability | Root Cause | Impact |
|---|---------------|------------|--------|
| 1 | **SIGHUP/PTY Race** | Deploy `nohup ... &` breaks SIGHUP inheritance; Rust daemon has no signal handlers | Daemon dies mid-init → internet down |
| 2 | **Stale Lock PID** | `/var/tmp/homeshield.lock/pid` left after crash; no liveness check in `acquire_lock()` | New daemon blocked → service down until manual cleanup |
| 3 | **FD Exhaustion** | Default `ulimit -n = 256` insufficient for concurrent `do_update` ops | `Too many open files` → curl/write/lock failures |
| 4 | **Memory Pressure OOM** | 15 MB blocklist + tmp_ram + backup_file = 30 MB spike on 218 MB RAM | OOM killer terminates daemon mid-write → corrupt hosts |
| 5 | **dnsmasq Fail-Open Race** | Firewall rules re-added every 30s (`firewall_tick_stride=6`) | 30s window where sinkhole bypassed |
| 6 | **No Graceful Shutdown** | No SIGTERM/SIGHUP handler → dies mid-`apply_hosts()` | Partial `/var/tmp/hosts` write → DNS broken |

### Decision: **Comprehensive Fix** (v1.2.2 → v1.3.0)
Defense-in-depth across all 6 vulnerabilities while maintaining ARMv7 musl compatibility, zero-wear Flash, and ZTE cspd self-healing.

**Release Notes:** See review artifact Phase 4 "Release Notes for Version Bump" section.

---

### Follow-up Evidence: Recurrent Overnight Internet Loss (2026-12-17/18 ICT)

This is a read-only follow-up to the prior RCA. Its full external review artifact, referenced in the prior section, was not available at the recorded path, so this note relies on the summary already in this handoff and newly collected router/CI evidence. Router timestamps were UTC (`date` reported `+0000`); log times below are converted to ICT (UTC+7). The operator reports that restarting the router clears the symptom; no restart was performed during this inspection.

**Evidence collected from the live router and CI:**
- HomeShield was active on the Rust daemon (`PID 1546`); deployed config showed `AUTO_REBOOT=0`, `DRY_RUN=0`, and `UPDATE_INTERVAL_SECONDS=86400`. No `homeshield.last_autoreboot` marker was present. The last blocklist update was `2026-12-17 08:00:26 UTC` (15:00 ICT), with about 14 hours until the next update at inspection time.
- Two `/var/tmp/hs-forensics` snapshots fall inside the reported window:
  - `snap-2`, `2026-12-16 17:24:38 UTC` (2026-12-17 00:24 ICT): `deceive.conf` was disabled, but `/proc/sys/net/ipv4/ip_forward=0`.
  - `snap-1`, `2026-12-17 17:11:58 UTC` (2026-12-18 00:11 ICT): `deceive.conf` had `Enable 1`; three firmware `DNAT` rules redirected client TCP ports 80/443 and UDP port 53 to the router, and an ICMP DROP rule applied on `br0`.
- At 00:11:58 ICT, the HomeShield heal log recorded removal of those three `DNAT` rules and the ICMP DROP rule, followed by a `dnsmasq` HUP. Post-heal verification still reported `127.0.0.1:53` connection refused. There were 80 S4 DNS-probe warnings in the available log window from 23:00 through 00:31 ICT; S4-only warnings are designed to log without healing or rebooting.
- During the live check, the router had `ppp0` and a default WAN route; its ping to `8.8.8.8` succeeded. DNS lookup through `192.168.1.1` also succeeded. From the LAN client, ping to `8.8.8.8` and HTTP/HTTPS requests to `example.com` timed out. The current `deceive.conf` was disabled, `ip_forward=1`, and the three `DNAT` rules were absent. However, the exact `nat_for_if` packet counter remained at 50,844 before and after the controlled client probes, so those probes do not prove packets traversed the router's software forwarding path and cannot identify the current failing layer.
- Memory telemetry in the available incident-window samples showed `MemAvailable` from 21,124 to 26,028 KB, above the default 12,000 KB low-memory threshold; no memory-guard event appeared. No auto-reboot event appeared.
- Recent scheduled GitHub Actions blocklist runs succeeded around 23:05 UTC (06:05 ICT), outside the reported window; that workflow publishes the CDN and does not deploy to the router. No relevant system/cspd records were retrievable, and `/var/log` was empty during inspection.

**Assessment (not a final firmware root-cause determination):** The evidence strongly associates the overnight symptom with transient ZTE firmware/cspd state: `ip_forward=0` on one night and active Deceive-mode redirects plus ICMP blocking on another. HomeShield is involved as the watchdog that detects and attempts to repair this state, but the repository's scheduled blocklist update and HomeShield auto-reboot are not supported as triggers by the available evidence. The client connectivity failures persisted in the live test after the Deceive rules had been removed, so the precise trigger and whether these firmware rules are the sole cause remain unconfirmed without system/cspd/WAN logs.

**Lessons and follow-up:**
1. Export `/var/tmp/hs-forensics/snap-*`, `/var/tmp/homeshield-heal.log`, and `/var/tmp/hs-mem.log` before rebooting; these volatile records may be lost when a restart temporarily clears the symptom.
2. Capture persistent system/cspd/WAN logs across the next 23:00–01:00 ICT occurrence to identify what re-enables Deceive mode or clears `ip_forward`.
3. Keep the S4 loopback-DNS warning distinct from client DNS health: the loopback probe failed while a LAN query to the router succeeded. The probe target/listener mismatch remains unverified; its error is now diagnostic only and does not mark a successful primary firewall/forwarding repair as failed.
4. Validate Internet from both the router and a LAN client (DNS, ICMP, HTTP/HTTPS); a successful router ping alone is not an end-to-end client health check.
5. The indexed ADR in [`APPENDIX.md`](APPENDIX.md), [`router-deploy-fix-cross-functional-review.md`](router-deploy-fix-cross-functional-review.md), concerns CI/CD deployment, not overnight router behavior. Runtime references: [`watchdog.sh`](../scripts/watchdog.sh), [`supervisor.rs`](../rust/crates/daemon/src/supervisor.rs), and [`compile-blocklist.yml`](../.github/workflows/compile-blocklist.yml). No ADR change is warranted until a new architectural decision is made; retain this evidence as a handoff lesson for the firmware/runtime investigation.
6. Follow-up code hardens both daemon and shell fallback: post-heal checks include Deceive config, captive DNAT, ICMP DROP, and forwarding; snapshots add filtered recent `logread` entries when available, DNS socket, and route/FORWARD/NAT state. If primary recovery remains unsuccessful with default `AUTO_REBOOT=0`, HomeShield logs that manual approval is required. These source changes have not been deployed to the router; first stage a `DRY_RUN=1` observation during the incident window, then request approval before enabling active healing. The firmware trigger remains unconfirmed because system/cspd logs were unavailable.

### Post-Restart Evidence: 2026-12-18 Morning (ICT)

The operator reports restarting the router around 09:00 ICT and Internet becoming available afterward. Read-only inspection was performed at about 10:47 ICT; no settings were changed and no additional reboot was issued.

**Evidence from the router:**
- `/proc/stat` reported boot epoch `1797560927`, which is `2026-12-18 02:28:47 UTC` / `09:28:47 ICT`. The router had been up for about 1 hour 18 minutes at inspection.
- `/var/tmp/hs-forensics/snap-1` was recorded at `02:31:11 UTC` / `09:31:11 ICT`, about 2 minutes 24 seconds after boot. It showed `deceive.conf Enable 0` but `/proc/sys/net/ipv4/ip_forward=0`; no captive DNAT or LAN ICMP DROP rules appeared in that snapshot.
- At the same timestamp, `/var/tmp/homeshield-heal.log` recorded `primary deceive heal (ok=true): ip_forward=1; dnsmasq HUP`. This is direct evidence that HomeShield performed a no-reboot repair shortly after the restart. The post-heal local DNS probe still returned `Connection refused`.
- At `03:46–03:47 UTC` / `10:46–10:47 ICT`, the router had `ip_forward=1`, `deceive.conf Enable 0`, a default route via `ppp0`, no captive DNAT or ICMP DROP rules, and a running Rust daemon (`PID 1530`). Router-originated `ping 8.8.8.8` succeeded. The `nat_for_if` counter was nonzero (`1666` packets / `280K` bytes), but no before/after LAN traffic sample was available to attribute those packets to a specific client.
- DNS behavior differs by origin: router-local `nslookup` to both `127.0.0.1` and `192.168.1.1` exited `255` without an answer, while `dnsmasq` (`PID 1330`) had UDP port 53 sockets open and a LAN client successfully resolved `example.com` through `192.168.1.1`. This confirms the recurring S4 loopback probe failure is not equivalent to client DNS failure.
- `AUTO_REBOOT=0`, `DRY_RUN=0`; no last-auto-reboot marker or heal counter files were present. The blocklist update interval remained 86400 seconds and the last update was still `2026-12-17 08:00:26 UTC`, so no update coincided with the 09:28 ICT reboot.
- `logread` is not installed on this firmware, so system/cspd logs could not be collected. The HomeShield heal log continued to emit one S4 loopback-DNS warning per minute after the repair. The deployed router is still running the older behavior; the source changes described above have not been deployed.
- The retained post-boot `/var/tmp/hs-mem.log` contains 16 samples from 09:30:06 to 10:45:38 ICT: `MemAvailable` fell from 135,548 KB to 34,880 KB between the first two samples, then stayed above 32,968 KB. At 10:51:09 ICT, `/proc/meminfo` showed `MemFree=4708 KB` and `MemAvailable=29080 KB`; the configured 12,000 KB guard threshold uses `MemAvailable`, and no Memory Guard event appeared in the heal log. The early memory drop and 29.8 MB `/var/tmp/hosts` file merit follow-up, but do not establish memory pressure as the outage cause.
- Follow-up review confirmed that the local recovery source already checks the primary firmware signals every 60 seconds, but the prior `ip_forward=0` repair path was coupled to WAN-up detection and two consecutive hits. The daemon and shell fallback now have a separate exact-`0` check that restores `ip_forward=1` and verifies read-back independently of WAN status; it respects the kill switch and `DRY_RUN`. This source change is not deployed to the router.
- At 11:28:59 ICT, a read-only check still showed `ip_forward=1`, `DRY_RUN=0`, `AUTO_REBOOT=0`, and the existing Rust daemon running. Deployment was not performed: the updated ARMv7 build failed because the target `std` is not installed (`rustup` is unavailable), and Docker has no running daemon. The older December 6 binary was not reused.
- At 11:42:46 ICT, another read-only check confirmed `ip_forward=1`, a default route via `ppp0`, successful router ping to `8.8.8.8`, Deceive disabled, and no matching captive DNAT or ICMP DROP. `AUTO_REBOOT=0` and `DRY_RUN=0` remained unchanged; the heal log still showed only the 02:31:11 UTC primary repair and no reboot event. This firmware lacks `tail` and `wc`; `awk`, `cat`, and `grep` were available.
- The inspection workstation's default route was via `10.218.199.191`, not `192.168.1.1`; its external HTTPS test therefore does not prove that its Internet path used this router. Only its explicit DNS query to the router was a direct LAN-path test.

**Updated assessment:** The restart did not leave forwarding healthy by itself: `ip_forward` was still `0` in the post-boot snapshot. HomeShield then recorded restoring it to `1` without another reboot. This makes HomeShield's repair a strong candidate for the immediate forwarding recovery, although the restart may also have reset other firmware state and the exact cause of the original outage remains unknown. The LAN-DNS/local-loopback discrepancy independently validates treating S4 errors as diagnostic rather than as evidence of a failed client-facing repair. Since `logread` is unavailable, the next RCA should preserve the bounded HomeShield snapshots and seek vendor-supported persistent firmware logs without writing high-frequency data to flash.

The consolidated evidence, raw post-boot memory samples, confidence assessment, lessons, and follow-up register are preserved in [`router-internet-outage-2026-12-evidence.md`](router-internet-outage-2026-12-evidence.md).

The system-level recovery design, inversion safeguards, other-cause decision matrix, provisional defaults, and rollout acceptance criteria are in [`router-recovery-system-design.md`](router-recovery-system-design.md).

## 5. Open Issues & Next Immediate Investigation Tasks (Priority Order)

### Current Router-Recovery Work (updated 2026-12-18)

| Priority | Remaining work | Status / exit criteria |
|---|---|---|
| P0 | Run the hosted ARMv7 build and verify its artifact; then back up the current daemon/script to RAM, deploy through a protected LAN runner via RAM canary, and preserve router config (`AUTO_REBOOT=0`). | **Not yet verified:** local Mac cannot build; hosted workflow exists but no successful run/artifact or LAN runner has been confirmed. Exit when artifact verification, canary, promotion, and health check pass. |
| P1 | Verify end-to-end forwarding from a LAN client whose default gateway is `192.168.1.1`; record gateway/DNS/Internet probes and `FORWARD`/`POSTROUTING`/`nat_for_if` deltas. | **Pending:** no always-on LAN probe is confirmed; router-originated ping is insufficient. |
| P1 | Identify vendor-supported cspd/WAN logs or an external LAN collector; export volatile snapshots/heal/memory logs before any reboot. | **Blocked/unknown:** `logread` is unavailable and no NAS/Raspberry Pi collector is confirmed. Avoid high-frequency flash writes. |
| P1 | Observe the 23:00–01:00 ICT window and determine whether firmware reasserts `ip_forward=0`, Deceive/DNAT, or ICMP DROP after the targeted repair. | **Pending:** root trigger remains unconfirmed; preserve timestamps and before/after state. |
| P2 | Correlate the early post-boot `MemAvailable` drop and 29.8 MB `/var/tmp/hosts` footprint with process RSS/tmpfs and update timing. | **Pending:** available samples stayed above the 12,000 KB guard threshold; memory is a lead, not a confirmed cause. |

Use [`router-recovery-system-design.md`](router-recovery-system-design.md) for the diagnostic matrix, provisional defaults, and rollout acceptance criteria. Keep the newly implemented `ip_forward` check source-only until the ARMv7 canary deployment path is available; it restores exact `0` to `1` independently of WAN and does not reboot.

### Development and CI/CD readiness (static workflow review, 2026-12-18)

The three GitHub Actions workflows have distinct boundaries:

| Workflow | Current role | Readiness |
|---|---|---|
| `rust-daemon.yml` | Hosted Rust format/Clippy/tests, ARMv7 cross-build artifact with SHA-256, Python and shell checks. | Build path exists, but this session has not verified a successful current run or artifact. Artifact is not signed and this workflow does not deploy. |
| `compile-blocklist.yml` | Scheduled/manual blocklist compilation, metadata validation, and GitHub Pages publishing. | Separate from router daemon deployment. |
| `armv7-musl-ci-cd.yml` | Build → QEMU attempt → sign/attest → release → deploy through a self-hosted LAN runner. | **Not production-ready/verified.** No LAN runner or environment protection has been confirmed. |

Workflow hardening in `armv7-musl-ci-cd.yml` is now complete:

- `test` (QEMU) propagates the real `cargo test` exit code and fails if `test result: ok.` is missing.
- `skip_sign` and unused `skip_canary` were replaced with opt-in `deploy_to_router` (default `false`), so default `workflow_dispatch` runs `build`, `test`, and `sign` without releasing or deploying.
- `release` is restricted to `refs/tags/v*` pushes; `deploy` on `workflow_dispatch` requires `deploy_to_router == true` on a trusted ref (`refs/heads/main` or `refs/tags/v*`) and `canary` environment approval.
- `notify` now depends on `[build, test, sign, release, deploy]` and treats skipped `release`/`deploy` as non-failures.
- Environment approval rules, runner-group restrictions, and router secrets remain repository settings that cannot be verified from the checked-in workflow.

Next sequence: (1) run CI (`workflow_dispatch` with `deploy_to_router: false`) and download/verify the signed ARMv7 artifact; (2) provision a dedicated LAN runner with restricted access, protected `canary` environment, and required secrets; (3) deploy only a verified artifact through RAM canary/rollback, keep `AUTO_REBOOT=0`, and verify client forwarding from LAN. See [CONTRIBUTING.md](../CONTRIBUTING.md) for exact commands and current CI limitations.

### 🔴 Priority 1: **RESOLVED** — Supervisor Stability (Comprehensive Fix Approved)
Implementation tasks created in release notes. See review artifact for detailed fix plan.

### 🟡 Priority 2: Hardware & Transport Polish
1. **Telnet Mid-Heredoc Prompt Match (`core/telnet_client.py`):** The current worktree contains a path-prefixed prompt-matching fix and related tests, but these changes are uncommitted and live transfer has not been revalidated. The earlier workaround was to call `homeshield.deploy_rust_canary(run_cmd, "192.168.1.1")` on a fresh Telnet session.
2. **BusyBox `md5sum` Fallback in Rust `deploy.rs`:** ZTE F6107A BusyBox has no `sha256sum` (`DIGEST_UNAVAILABLE` warning during `deploy`). `homeshield.py` already falls back to `md5sum`; consider checking if `/bin/md5sum` or `busybox md5sum` exists on `192.168.1.1` and adding an MD5 fallback to Rust `deploy.rs` (note: would require a lightweight MD5 helper or `md-5` crate).
3. **ZTE `PON_2.0` Telnet Cooldown:** Running two CLI commands within `< 1–2s` can cause ZTE `telnetd` to reset/refuse the second connection briefly while cleaning up the previous PTY. Keep >= 2s spacing in scripts/tests targeting live ZTE `PON_2.0` hardware.
4. **Live `PON_6.0` / `PON_7.0+` Validation:** All `PON_6.0`/`PON_7.0+` paths (`unlock-config`, Payload Type 5, dynamic IV, `--no-factory`, explicit `--telnet-user/--telnet-pass`) are covered by unit tests, but only `PON_2.0` physical hardware was tested live in this environment.
5. **`F6107A_PON_7.0` Live Sample & Hardware Verification (Pending):** Offline simulator (`tests/fixtures/f6107a_pon7_simulator.py` + `tests/test_pon7_simulator.py`) and Protocol V3 (`re_rand=`) handling are verified offline, while live `PON_7.0` `config.bin` sample validation and physical `PON_7.0` hardware deployment verification remain pending until a physical `PON_7.0` device or backup sample is available.

### Repository State
The current branch is aligned with `origin/main`, but the worktree is dirty with unrelated and incident-related changes. Do not push until the owner reviews and commits the intended changes.

---

## 6. Historical Modified Files Inventory (commit `f91500a`)

| Layer | Files Modified |
| :--- | :--- |
| **Python CLI & Core** | `homeshield.py`, `core/factory_mode.py`, `core/telnet_client.py`, `core/tv_manager.py`, `core/zte_crypto.py`, `scripts/compile_blocklist.py` |
| **Rust CLI (`crates/cli`)** | `src/main.rs`, `src/server.rs`, `src/commands/{compile.rs,deploy.rs,router.rs,tv.rs}`, `src/telnet/{client.rs,factory_mode.rs}` |
| **Rust Core (`crates/core`)** | `src/blocklist.rs`, `src/config.rs` |
| **Rust Daemon (`crates/daemon`)** | `src/engine.rs`, `src/main.rs`, `src/supervisor.rs`, `src/system.rs`, `src/tests.rs` |
| **Router Shell & Config** | `config/adblock.conf`, `scripts/adblock.sh`, `scripts/watchdog.sh` |
| **CI Workflows** | `.github/workflows/compile-blocklist.yml`, `.github/workflows/rust-daemon.yml` |
| **Tests** | `tests/test_firmware_compat.py`, `tests/test_scripts.py`, `tests/test_tier0_and_canary.py`, `tests/test_tv_manager.py` |
| **Documentation** | `README.md`, `README.th.md`, `README.zh-CN.md`, `SECURITY.md`, `docs/APPENDIX.md`, `docs/PLAYBOOK.md`, `docs/HANDOFF.md` |

---

## 7. Quick Command Reference for Next Session

```bash
# 1. Verify full local test & lint suite
sh -n scripts/adblock.sh && sh -n scripts/watchdog.sh
shellcheck -s sh scripts/adblock.sh scripts/watchdog.sh
python3 -m pytest tests/ -v
cargo fmt --manifest-path rust/Cargo.toml --all -- --check
cargo test --manifest-path rust/Cargo.toml --workspace
(cd rust && cargo clippy --workspace --all-targets -- -D warnings)

# 2. Rebuild ARMv7 static binary on a supported Linux runner
rustup target add armv7-unknown-linux-musleabi
sudo apt-get update
sudo apt-get install -y gcc-arm-linux-gnueabi musl-tools
CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABI_LINKER=arm-linux-gnueabi-gcc \
  cargo build --manifest-path rust/Cargo.toml -p homeshield-daemon \
  --release --target armv7-unknown-linux-musleabi

# 3. After reviewing the system-design rollout criteria, deploy by RAM canary
#    without overwriting router config; keep AUTO_REBOOT=0.

# 4. Emergency Internet Recovery if router DNS ever hangs
python3 homeshield.py toggle --ip 192.168.1.1        # Level 1 (< 1s): Pause/Resume
python3 homeshield.py deploy --engine shell          # Level 2 (< 5s): Fallback to Shell engine
python3 homeshield.py uninstall --ip 192.168.1.1     # Level 3 (< 30s): Full clean revert

# 5. Review worktree before any commit/push
git status --short --branch
```

---

## 8. Release Artifacts Reference

| Artifact | Location | Status |
|----------|----------|--------|
| Cross-Functional Review | `~/.hermes/reviews/intermittent-internet-root-cause-cross-functional-review.md` | ✅ APPROVED |
| Handoff Document | `docs/HANDOFF.md` | ✅ UPDATED |
| Git State | `main` equals `origin/main`; worktree dirty | ⚠️ Review uncommitted changes; do not push yet |
| ARMv7 Binary | `rust/target/armv7-unknown-linux-musleabi/release/homeshield-daemon` | ⚠️ Stale December 6 artifact; do not deploy |
| Router Status | `192.168.1.1`, last read-only check 2026-12-18 11:42:46 ICT | `ip_forward=1`, `ppp0` route/ping healthy, Rust daemon PID 1530, `DRY_RUN=0`, `AUTO_REBOOT=0`; new guard not deployed |
