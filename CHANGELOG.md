# Changelog

All notable changes to **HomeShield** are documented here. Versions follow [Semantic Versioning](https://semver.org/).

## 1.6.1 (2026-12-24)

### Per-Interface LAN Bridge Forwarding Self-Heal, Priority Blackbox Budget & Monitor WAN Probe Fix
- **Per-Interface LAN Bridge Forwarding Self-Heal (`rust/crates/daemon/src/supervisor.rs`, `scripts/watchdog.sh`):** Fixed the root cause of the recurring midnight LAN→WAN outage where ZTE `cspd` sets `/proc/sys/net/ipv4/conf/br0/forwarding=0` while leaving global `/proc/sys/net/ipv4/ip_forward=1`. Both the Rust daemon and `watchdog.sh` now inspect, restore (`0 -> 1`), and read-back verify `conf/<LAN_BRIDGE_IFACE>/forwarding` every 60s independently of WAN state, as well as during Deceive Mode healing.
- **Priority Blackbox Daily Budget & `lan_ip_forward` Telemetry (`rust/crates/core/src/recorder.rs`, `supervisor.rs`, `rust/crates/cli/src/commands/blackbox.rs`):** Added `lan_ip_forward` (`lan_ip_forward_zero`) to `BlackboxSnapshotState` and `BEFORE -> AFTER` diffs, and capped `wifi_err_spike`-only blackbox persistence at 3/day (1h cooldown) so noisy 2.4 GHz RX errors never starve critical P0 outage blackbox capture.
- **`homeshield monitor` WAN Probe Fix (`rust/crates/cli/src/commands/monitor.rs`):** Switched `wan_ok` from `8.8.8.8:53` TCP (which was intercepted by `PREROUTING` port-53 `REDIRECT` to local `dnsmasq`, causing false-positive `wan=true`) to `1.1.1.1:443` / `8.8.8.8:443`.
- **Live Field Verification (`192.168.1.1`):** Restored `br0/forwarding=1` live without rebooting (confirmed `FORWARD`/`nat_for_if` counter deltas + `HTTP/2 200`), and applied Wi-Fi stability tuning (`2.4 GHz` Ch 1 `20MHz` fixed, `5 GHz` non-DFS Ch 149 `80MHz` fixed).

## 1.6.0 (2026-12-23)

### Power-Loss-Surviving Before+After Router Blackbox, Immediate Axiom Backup & Sleep-Aware Monitor
- **Power-Loss-Surviving Before+After Router Blackbox (`rust/crates/core/src/recorder.rs`, `rust/crates/daemon/src/supervisor.rs`, `rust/crates/daemon/src/main.rs`, `config/adblock.conf`):** Captures raw pre-heal symptoms BEFORE self-heal (`ip_forward`, `deceive.conf`, captive DNAT, LAN ICMP DROP, `ppp0`, sanitized `default_route`, `wan_ping_ok`, `dnsmasq`, `MemAvailable`, `conntrack`, `loadavg`, `tmpfs%`, `hosts_file_bytes`, `resolv_nameservers`, `wlan`/`ppp0`/`br0`, `/sys/class/leds`, filtered `dmesg`), persists atomically (`sync_all()`) to `/userconfig/hs-blackbox` (3-slot circular full raw ring + 5-slot rolling `history5.jsonl` `<= 16 KB` Flash, 10m cooldown, 12/day cap, shipped-first eviction), and automatically seals paired `AFTER` telemetry + `BEFORE -> AFTER` diff upon recovery (both `reboot_or_manual_power_cycle` and `in_place_recovery`).
- **Immediate Dual-Stage Axiom Cloud Backup & Periodic Router Heartbeat (`supervisor.rs`, `config.rs`):** Ships `ROUTER_BLACKBOX_OPEN` immediately during active faults when WAN can reach out, ships `ROUTER_BLACKBOX_COMPLETE` (Before + After + Diff, `cloud_slot` 1..5) upon recovery with retry, and adds zero-Flash-wear periodic `ROUTER_HEARTBEAT` (`AXIOM_HEARTBEAT_SECS=900`).
- **Post-Reboot Mac Reader & Sleep-Aware LAN Monitor (`rust/crates/cli/src/commands/blackbox.rs`, `monitor.rs`, `router.rs`, `main.rs`):** Added `homeshield blackbox [--save-dir] [--json] [--clear]` (with BusyBox-safe `awk`/`cat` fallback without `tail`/`wc`, displaying up to 5 recent incidents with `BEFORE -> AFTER` diffs & RCA hints), sleep-gap `pre_context` reset + `--blackbox-dir` auto-pull in `homeshield monitor`, and `/userconfig/hs-blackbox` cleanup in `uninstall`.
- **21-Language README & Governance Sync (`README*.md`, `docs/APPENDIX.md`, `docs/HANDOFF.md`, `docs/PLAYBOOK.md`, `docs/router-internet-outage-2026-12-evidence.md`):** Synchronized all 21 READMEs, operational docs, and outage evidence records with `v1.6.0`.

## 1.5.5 (2026-12-22)

### Mandatory Post-Task Closeout, Single-Branch Governance & 16-Language FAQ/Supply-Chain Sync
- **Always-On Post-Task Closeout Rule (`.gemini/rules/definition-of-done.md`, `CONTRIBUTING.md`):** Mandated that every task closeout must consolidate all work onto `main`, complete the full AI-SDLC / SDLC / CI-CD release & 16-language README highlight sync, delete all non-`main` branches/ambiguous tags so only `origin/main` remains, and confirm `192.168.1.1` health.
- **16-Language README, FAQ & Supply-Chain Documentation Sync (`README*.md`, `docs/FAQ.md`, `docs/APPENDIX.md`, `docs/HANDOFF.md`, `docs/images/poster_en_v155.jpg`):** Added `Stock Firmware | No Flash ROM` badge, `< 30s` factory uninstall & `PON_6.0` `config.bin` summary, compact `v1.2.0 vs v1.5.5` benchmark table, **Cosign keyless signature + SLSA Level 3 build provenance** verification details, and honest `PON 7.0` / unattended CI deploy caveats across all 16 languages.

## 1.5.4 (2026-12-22)

### Repository Consolidation, Strangler Canary & Branch Hygiene
- **Consolidated F6107A & Strangler Docs/Canary onto `main` (`docs/owner-factory-mode-plan.md`, `docs/pon6-router-install-runbook.md`, `docs/strangler-*.md`, `docs/tradeoff-matrix-f6107a-telnet.md`, `docs/zte-f6107a-third-party-research.md`, `scripts/strangler_canary.py`, `tests/test_strangler_canary.py`):** Committed all verified F6107A research, runbooks, and strangler canary tooling onto `main` and added the local machine symlink to `.gitignore`.
- **Governance Alignment (`CONTRIBUTING.md`):** Synced `## Definition of Done (DoD)` with `.gemini/rules/definition-of-done.md` (mandatory AI-SDLC/CI-CD, 16-language README highlights, version bump & tag on every change).
- **Branch & Ref Hygiene:** Pruned stale remote branch `origin/agentic-autofix/fix-code-scanning-alerts` (closed PR #3) and removed ambiguous `refs/tags/main` locally and on `origin`, leaving `origin/main` as the sole branch.

## 1.5.3 (2026-12-22)

### Mandatory AI-SDLC / SDLC / CI-CD DoD & 16-Language Docs Gate
- **Always-On DoD Rule (`.gemini/rules/definition-of-done.md`, `CONTRIBUTING.md`):** Mandated full AI-SDLC / SDLC / CI-CD execution on every change — semantic version bump (`CHANGELOG.md`, `pyproject.toml`, `rust/Cargo.toml`), annotated `vX.Y.Z` tag push, localized 16-language README selling-point highlights, related docs sync, and production verification.
- **Hardened Docs-Sync Gate (`.agents/scripts/check_docs_sync.sh`):** Enforces `pyproject.toml` and `rust/Cargo.toml` version parity with `CHANGELOG.md`, verifies core selling-point highlights in `README.md`, and blocks untranslated English headings in non-English `README.*.md` files.

## 1.5.2 (2026-12-22)

### Complete Documentation Alignment & 16-Language Value Highlights
- **16-Language README Selling-Point Highlights (`README*.md`):** Localized all 16 READMEs with field-verified `v1.5.x` metrics on ZTE F6107A (`MemAvailable` 24.7 -> 97.1 MB / +3.9x, `dnsmasq` RSS 77.7 -> 22.9 MB / -71%, `/var` tmpfs 59% -> 13% / -79%, `/userconfig` Flash 77% -> 33% / -57%, Zero IPv6 AAAA leak, 60/25/5/5/5 Thai/SEA P0 quota, Layer 2 Security DNS with AIS Playbox verification, and Standalone Router -> Axiom E2E HTTP 200).
- **Operational & Evidence Docs Sync (`docs/PLAYBOOK.md`, `docs/APPENDIX.md`, `docs/HANDOFF.md`, `docs/router-internet-outage-2026-12-evidence.md`, `docs/router-recovery-system-design.md`):** Closed R-NEW1/R-NEW2/R-NEW11/R-NEW12 in the Playbook risk register, documented all new `v1.5.x` parameters (`HOSTS_DUAL_STACK`, `HOSTS_PACK_SIZE`, `DNSMASQ_MAX_RSS_KB`, `TUNE_KERNEL_VM`, `UPSTREAM_SECURITY_DNS`, `AXIOM_INGEST_URL`/`AXIOM_TOKEN`), and recorded full outage root-cause resolution and Wi-Fi physical layer findings.

## 1.5.1 (2026-12-22)

### Field Verification Fixes (Zero AAAA Leak, Release Binary Deploy & Embedded TLS Auto)
- **Dual-Stack Packed Hosts Default (`config/adblock.conf`):** Kept `HOSTS_PACK_SIZE=9` (9 domains/line) and set `HOSTS_DUAL_STACK=1` after empirical testing on ZTE F6107A confirmed ZTE `dnsmasq` forwards `AAAA` queries when `::` lines are omitted — achieves zero IPv6 ad leaks while cutting `/var/tmp/hosts` tmpfs & `dnsmasq` RAM dramatically.
- **Deploy Script Release Binary Fix (`scripts/deploy-to-router.sh`, `homeshield.py`):** Added `HOMESHIELD_DAEMON_BIN` override so `deploy-to-router.sh` deploys the verified downloaded GitHub Release binary instead of a stale local target file.
- **Router Axiom TLS Auto-Detection (`rust/crates/daemon/src/supervisor.rs`):** Made `ship_pending_incidents()` honor `TLS_VERIFY=auto` (`-k` fallback when embedded router lacks `/etc/ssl/certs/ca-certificates.crt`), fixing `curl (60)` on ZTE F6107A.

## 1.5.0 (2026-12-22)

### Standalone Router Performance Pack (Single-Stack Packed Hosts, Kernel VM Tuning & Layer 2 Security DNS)
- **Single-Stack Packed Hosts Engine (`rust/crates/core/src/blocklist.rs`, `rust/crates/daemon/src/engine.rs`, `config/adblock.conf`):** Added `HOSTS_DUAL_STACK=0` and `HOSTS_PACK_SIZE=9` (`write_sinkhole_hosts` + packing-aware self-heal & domain counting) — cuts `/var/tmp/hosts` tmpfs footprint by ~62% (~8.2 MB -> ~3.1 MB) and `dnsmasq` RAM / `SIGHUP` reload time by ~50% while preserving 1-line rollback to `HOSTS_DUAL_STACK=1`.
- **Zero-Footprint Kernel VM Tuning (`rust/crates/daemon/src/supervisor.rs`):** Added `TUNE_KERNEL_VM=1` to idempotently tune `min_free_kbytes=4096` (up from `1888`) and `vfs_cache_pressure=150`, preventing kernel allocation stalls on 218 MB embedded routers at 0 KB extra RAM/ROM cost.
- **Opt-in Layer 2 Upstream Security DNS (`rust/crates/daemon/src/supervisor.rs`, `config/adblock.conf`):** Added `UPSTREAM_SECURITY_DNS` toggle that prepends Cloudflare Malware (`1.1.1.2`) and Quad9 (`9.9.9.9`) + IPv6 equivalents into ZTE `/var/tmp/default_resolv_proxy.conf` while preserving ZTE headers (`wancid`/`IPMode`/`ifname`) and keeping original ISP DNS as fallback.

## 1.4.6 (2026-12-22)

### Standalone Router-to-Axiom Shipper & dnsmasq Heap Auto-Reclaim
- **Standalone Router -> Axiom Direct Shipper (`rust/crates/daemon/src/supervisor.rs`, `rust/crates/core/src/config.rs`):** Added zero-ROM-overhead `ship_pending_incidents()` using firmware `curl` to ship queued DVR incident snapshots from `/var/tmp/hs-forensics/incidents/` directly from the router to Axiom (`AXIOM_INGEST_URL` + `AXIOM_TOKEN`) with 0 KB extra TLS binary bloat and zero Flash wear.
- **Auto-Reclaim `dnsmasq` Heap (`rust/crates/daemon/src/supervisor.rs`, `config/adblock.conf`):** Added `DNSMASQ_MAX_RSS_KB` (default `49152` kB = 48 MB, 1/hour cooldown) to inspect `/proc/<pid>/status` `VmRSS` and send `SIGTERM` when `dnsmasq` retains oversized heap after blocklist shrinkage (firmware auto-respawns `dnsmasq` in ~1s, reclaiming ~50–55 MB RAM without rebooting).

## 1.4.5 (2026-12-22)

### Native Rust Monitor, Axiom Cloud Shipper & Embedded DVR Recorder
- **Native Rust 24/7 LAN Monitor & Axiom Shipper (`rust/crates/cli/src/commands/monitor.rs`):** Added `homeshield monitor` subcommand using `IncidentRecorder` + `StoreAndForwardQueue` (capped at 50 files) + Axiom HTTP JSON ingest (`EU Central 1`, 30-day retention). Cuts 24/7 monitor RAM from ~30 MB (Python) to ~8.6 MB RSS with zero runtime dependencies.
- **Router-side Embedded DVR Recorder (`rust/crates/daemon/src/supervisor.rs`):** Wired `IncidentRecorder` (~4 KB RAM ring buffer) into `Supervisor` with tmpfs-only incident snapshots (`/var/tmp/hs-forensics/incidents`, capped at 5 files, zero Flash wear).

## 1.4.4 (2026-12-22)

### CI Formatting Fix
- **Rust Formatting (`rust/crates/core/src/recorder.rs`):** Applied `cargo fmt` to `recorder.rs` so `Rust Embedded Daemon CI` passes `cargo fmt --check` cleanly.

## 1.4.3 (2026-12-22)

### Memory Stability, Threat-Priority Quotas & DVR Recorder
- **Balanced Default Profile & Memory Guard Hardening (`config/adblock.conf`, `scripts/watchdog.sh`, `rust/crates/core/src/config.rs`):** Switched default `PRIMARY_CDN_URL` from full `hosts.txt` (613k domains / ~109 MB RAM+tmpfs) to `hosts-balanced.txt` (175k domains / ~8.2 MB tmpfs), and raised `MEM_GUARD_LOW_KB` / `MEM_GUARD_RECOVER_KB` defaults to `20000` / `30000` kB. Field-verified on ZTE F6107A (`192.168.1.1`): `MemFree` increased from 3.3 MB to 37.8 MB, `/var` tmpfs usage dropped from 59% to 16%, and `/userconfig` Flash dropped from 77% to 34%.
- **Thailand/SEA 60/25/5/5/5 Per-Tier Quota & Subdomain Compression (`scripts/compile_blocklist.py`):** Replaced flat tier truncation with guaranteed severity quotas — P0 Thai/SEA Scam & Gambling (60%), P1 Malware/Phishing/TIF/Fake (25%), P2 Smart TV/IoT Telemetry (5%), P3 Anti-Bypass DoH/VPN (5%), P4 High-Consensus Ads (5%) — plus `collapse_redundant_subdomains()` and priority spillover redistribution.
- **HomeShield Recorder & LAN Outage Monitor (`rust/crates/core/src/recorder.rs`, `scripts/outage_monitor.py`):** Added zero-dependency Rust DVR ring-buffer recorder (pre/during/post incident snapshots + atomic store-and-forward queue) and LAN-side outage monitor (`outage_monitor.py`) for 72h observability. Field Chaos Test verified `ip_forward=0 -> 1` autonomous self-heal in 53.36s.

## 1.4.2 (2026-12-18)

### Security & Workflow Standard
- **GitHub Code Scanning Fixes (`.github/workflows/deploy-confirm.yml`, `rust/crates/cli/src/commands/router.rs`):** Added `permissions: contents: read` to `deploy-confirm.yml`, removed hard-coded `"admin"` fallback in `connect_router_with_options`, and triaged protocol-mandated/test-only `AES.MODE_ECB` alerts.
- **Automated Code Scanning & DoD Standard (`.agents/hooks.json`, `.agents/scripts/check_code_scanning.sh`, `.gemini/rules/definition-of-done.md`):** Added `Stop` hook to verify 0 open GitHub Code Scanning alerts and updated DoD as the mandatory standard workflow for every task.

## 1.4.1 (2026-12-18)

### Governance & Release Discipline
- **Definition of Done (DoD) Governance, Rule & Hook (`CONTRIBUTING.md`, `.gemini/rules/definition-of-done.md`, `.githooks/pre-push`):** Added formal DoD criteria (CI/CD pass, related files updated, version tagged, production deployed & verified) and a `pre-push` hook enforcing clean working tree and `CHANGELOG.md` version presence on `v*` tag pushes.

## 1.4.0 (2026-12-18)

### ARMv7 CI/CD Hardening & Independent `ip_forward` Recovery Guard
- **ARMv7 CI/CD Pipeline Hardening (`.github/workflows/armv7-musl-ci-cd.yml`):**
  - Enforced real `cargo test` exit codes in the QEMU test job and added an explicit `test result: ok.` check so compile/test failures fail CI.
  - Removed `skip_sign` and replaced unused `skip_canary` with opt-in `deploy_to_router` (default `false`); default `workflow_dispatch` runs `build`, `test`, and `sign` without creating a release or deploying.
  - Restricted GitHub Release creation to `refs/tags/v*` pushes and gated manual `deploy` to trusted refs (`refs/heads/main`, `refs/tags/v*`) with `canary` environment approval.
  - Updated `notify` to depend on `[build, test, sign, release, deploy]` and treat skipped `release`/`deploy` as non-failures; resolved all `actionlint` warnings/errors.
- **Decoupled Pull-Based Router Deploy Loop (`.github/workflows/deploy-confirm.yml`, `scripts/deploy-to-router.sh`, `.github/workflows/armv7-musl-ci-cd.yml`):**
  - Added `scripts/deploy-to-router.sh` to pull signed GitHub Releases, verify SHA256/minisign, deploy to `192.168.1.1`, run healthchecks, and signal completion via `repository_dispatch` (`router-deployed`).
  - Added `.github/workflows/deploy-confirm.yml` to receive `router-deployed` dispatches and record deployment confirmation in GitHub Actions, while `armv7-musl-ci-cd.yml` reports `awaiting_pull` upon release.
- **Independent `ip_forward=0` Recovery Guard (`scripts/watchdog.sh`, `rust/crates/daemon/src/supervisor.rs`):** Added a targeted exact-`0` check that restores `/proc/sys/net/ipv4/ip_forward=1` and verifies read-back independently of WAN-up state, while respecting `DRY_RUN` and the Kill Switch.

### `F6107A_PON_7.0` Protocol V3, Offline Simulator & Transport/Crypto Hardening
- **Offline `F6107A_PON_7.0` HTTP Simulator & Snapshot (`tests/fixtures/f6107a_pon7_snapshot.json`, `tests/fixtures/f6107a_pon7_simulator.py`, `tests/test_pon7_simulator.py`):** Added a sanitized `F6107A_PON_7.0` firmware snapshot and local loopback HTTP simulator (`F6107APon7Simulator` supporting `pon7_default`, `malformed_re_rand`, `auth_rejected`, and `v2_compat` modes) with offline test coverage for `/webFac` handshakes, `/webFacEntry` rejection/E2E V3 negotiation, and failure-mode error guidance.
- **Factory Mode Protocol V3 (`re_rand=`) Support (`core/factory_mode.py`):** Added `_parse_re_rand_response()` and Protocol V3 (`re_rand=<server_rand>&<seed>&<6-byte MAC>`) detection with actionable `unlock-config` / `--no-factory` guidance on `/webFacEntry` drops or rejections, while preserving backward compatibility for `PON_2.0` V1/V2 and `PON_6.0` V2 (`newrand=`).
- **BusyBox Prompt, Crypto Diagnostics & Offline Test Isolation (`core/telnet_client.py`, `core/zte_crypto.py`, `tests/test_tier0_and_canary.py`):**
  - Updated `_has_shell_prompt()` in `core/telnet_client.py` to match BusyBox path-prefixed prompts (such as `/ # ` and `~ $ `).
  - Enhanced `decode_bin()` in `core/zte_crypto.py` to report an explicit `Unexpected payload_type=<pt>` diagnostic hint when decryption fails on unrecognized container formats.
  - Isolated `TestCanaryDeployRollback` in `tests/test_tier0_and_canary.py` by patching `TelnetSessionManager.connect` so canary/shell deploy tests remain strictly offline.
- **Pending Verification:** Live `PON_7.0` `config.bin` sample validation and physical `F6107A_PON_7.0` hardware deployment verification remain pending until a physical `PON_7.0` device or backup sample is available.

## 1.3.4 (2026-12-06)

### CI/CD Pipeline Fix — Native Deploy via Self-Hosted Runner (ARMv7)
- **Problem:** Canary Deploy job failed with SSH timeout because GitHub Actions cloud runners cannot reach routers in private LAN. The root cause was using SSH/SCP when HomeShield already had a native deploy path via Telnet/Factory Mode + ephemeral HTTP server.
- **Solution:** Updated `.github/workflows/armv7-musl-ci-cd.yml` to use **native deploy** (`homeshield.py deploy --engine rust`) on a **self-hosted ARM runner** inside the LAN:
  - Build/Test/Sign/Release run on GitHub cloud runners (unchanged)
  - Deploy job runs on `runs-on: [self-hosted, linux, arm]` with native `python3 homeshield.py deploy --ip $ROUTER_IP --engine rust`
  - Zero SSH keys and no persistent router network exposure; deployment still requires a dedicated self-hosted runner inside the LAN
  - RAM-first canary → Atomic Flash promote → Health check → Auto rollback to shell engine
- **Security:** SLSA Level 3 provenance + Cosign keyless (OIDC) preserved; Factory Mode credentials via `HOMESHIELD_FACTORY_USER` / `HOMESHIELD_FACTORY_PASS` GitHub Secrets
- **Decision:** Option A1 from the approved review; see [`docs/router-deploy-fix-cross-functional-review.md`](docs/router-deploy-fix-cross-functional-review.md). Runner provisioning and CI gate hardening are still required before production use.
- **Review Artifact:** `docs/router-deploy-fix-cross-functional-review.md` (APPROVED, VALID: True)

## 1.3.3 (2026-12-06)

### ZTE F6107A Stuck Deceive Mode & `ip_forward=0` Auto-Heal
- **Incident Root Cause (2026-12-06):** On ZTE F6107A, WAN (`ppp0`) remained healthy while LAN clients lost internet due to `/proc/sys/net/ipv4/ip_forward=0` (`nat_for_if` `MASQUERADE` at `0` pkts) combined with 3 stuck ZTE `-m devwl` `DNAT` rules (`443`/`80`/`53` → `192.168.1.1`) while `/var/tmp/deceive.conf` already contained `Enable 0`. Watchdog logged `"Healed"` 59× with heal-fail count `58`.
- **Why Previous Auto-Heal Failed:** (a) `iptables -t nat -D PREROUTING <rule-spec>` is rejected by ZTE for `! -d … -m devwl` rules and the `--line-numbers` fallback only ran when `-S` was empty; (b) ZTE prints `DEVWL match:LANDEV` then wraps ` to:192.168.1.1` onto a continuation line, causing line-number parsers to miss it; (c) `/proc/sys/net/ipv4/ip_forward` was never checked or restored.
- **Dual-Engine Auto-Heal (`scripts/watchdog.sh`, `rust/crates/daemon/src/supervisor.rs`):** Treats `ip_forward=0` as a Deceive signal and restores it to `1`; falls back from rule-spec deletion to multiline-aware `--line-numbers` deletion in descending order; adds `INPUT` ICMP fallback; includes `ip_forward` in `/var/tmp/hs-forensics/` snapshots; and fails Rust post-heal verification if `ip_forward` remains `0`. Added configurable `PROC_IP_FORWARD_FILE` / `ip_forward_path` for tests.
- **Simulation Tests & Reboot Guardrails:** Added 2 Python + 2 Rust incident simulations reproducing exact ZTE output (`DRY_RUN` and Kill Switch respected); `pytest` `120` passed, `cargo` `87` passed. Retains Stage 1 `AUTO_REBOOT=0` (default) and optional Stage 2 `AUTO_REBOOT=1` after 3 consecutive failed heals with 6h cooldown.
- **Live Verification & Deploy Known Issue:** Verified on ZTE F6107A with no reboot needed (`ip_forward=1` stable, `DNAT` gone, `nat_for_if` `0 → 184` pkts); Rust daemon deployed (RSS `540 KB`, PID verified), `175,004` blocked domains, `google.com` resolves, `doubleclick.net` → `0.0.0.0`, RAM free `77 MB`, `/var` `21%`. Known issue: `homeshield.py deploy --engine rust` failed at `"Router HTTP pull failed"` because `core/telnet_client.py` `_has_shell_prompt()` matched a `$`/`#` prompt-like line mid-heredoc while uploading the 36 KB `watchdog.sh`; workaround: call `homeshield.deploy_rust_canary(run_cmd, "192.168.1.1")` on a fresh Telnet session.

## 1.3.2 (2026-12-05)

### Release Alignment, CI Lint Polish & Multi-Language README Highlights
- **ShellCheck CI Alignment (`scripts/adblock.sh`):** Added `# shellcheck disable=SC2012` for the BusyBox-compatible `ls -l | awk` byte-sizing fallback so all CI workflows (`Rust Embedded Daemon CI`, `Tier 0 CDN Blocklist Pre-Compiler`, `CodeQL`) pass green at the release tag.
- **Documentation & Highlights (`README*.md`):** Added `v1.3.2` high-priority Highlights across all 16 README translations covering Tiered P0–P4 Severity CDN (`hosts-lite.txt`, `hosts-balanced.txt`, `hosts-medium.txt`), ZTE F6107A BusyBox/`curl` hardening, and Rust `engine.rs` zero-double-buffer Flash streaming (`17%` tmpfs, `23 MB` `dnsmasq` RSS, `104 MB` `MemAvailable` verified live).

## 1.3.1 (2026-12-05)

### ZTE F6107A BusyBox & Legacy `curl` Compatibility Fix
- **BusyBox `wc`-less Byte Counting (`scripts/adblock.sh`, `scripts/watchdog.sh`):** Added `_file_size_bytes()` using `wc -c` with `ls -l | awk '{print $5}'` fallback so `fetch_url()`, `_file_size_kb()` (`2x src + 5 MiB` guard), and `reclaim_ram_hosts()` work on ZTE F6107A BusyBox v1.17.2 (which omits `wc`, `head`, `tail`, and `stat`).
- **ZTE `curl 7.59.0` `RC=143` Fallback (`scripts/adblock.sh`):** Extended `fetch_url()` retry logic from `rc == 2` to `rc == 2 || rc == 143` so gateways whose `curl` exits `143` (`Terminated`) on `--proto`/`--max-filesize` cleanly fall back while still enforcing the 32 MiB size cap via `_file_size_bytes()`.

## 1.3.0 (2026-12-05)

### Tiered P0–P4 Severity Pre-Compilation, CDN Offloading & Low-Tmpfs Hardening
- **5-Tier Severity Prioritization (`scripts/compile_blocklist.py`):** Replaced alphabetical budget truncation with strict severity-tier admission (`P0` Malware/Phishing/TIF/Fake → `P1` DoH/VPN/Canary Bypass → `P2` Thai/SEA Regional & Gambling → `P3` Smart TV/IoT/OEM Telemetry → `P4` General Ads/Trackers), applying multi-feed consensus ranking strictly within `P4` (`(-feed_hits, domain)`).
- **New `balanced` Profile (`<= 175,000` domains) & `--max-domains` Override:** Sized specifically for 218 MB RAM / 51.2 MB tmpfs gateways (ZTE F6107A) to maximize threat coverage within `< 20%` tmpfs, `< 30 MB` `dnsmasq` RSS, and `> 25 MB` `MemAvailable`.
- **Adblock Parser Parity Fix:** Rejected Adblock `||` rules with non-`^` path/query suffixes before `$` (`||example.com^?ad=1`, `||example.com^ads.js`) to match `rust/crates/core/src/blocklist.rs`.
- **GitHub Actions & Pages CDN Offloading (`.github/workflows/compile-blocklist.yml`):** Daily CI builds now publish pre-ranked `hosts-lite.txt`, `hosts-balanced.txt`, `hosts-medium.txt` and per-profile `metadata-*.json` (`tier_counts`) alongside full `hosts.txt`.
- **Rust Daemon Direct-Flash Streaming & R-NEW4 Guard (`rust/crates/daemon/src/engine.rs`):** Eliminated redundant copying of `>= 1 MiB` `/userconfig/adblock.hosts` back into `/var/tmp/adblock.hosts` in `apply_hosts()` and `do_check_inner()`, added `df -k` `2x src + 5 MiB` atomic-swap space pre-check, and replaced non-atomic `ENOSPC` truncation with fail-safe abort preserving `/var/tmp/hosts`.
- **Phase 1.5 & Phase 2 Hardening:** Completed `DRY_RUN=1` observation safety, Memory Guard hysteresis (`MEM_GUARD_LOW_KB=12000`, `MEM_GUARD_RECOVER_KB=20000`), tmpfs Capacity Guard (`>85%` / `>95%`), pure-UDP G2 DNS probe, and `homeshield-heal.log` / `/var/tmp/hs-forensics/` zero-Flash-wear observability.

## 1.2.2 (2026-12-01)

### CI/CD Pipeline Fix (Production Release Hardening)
- **Rust CI Formatting:** Fixed import ordering in `router.rs` — grouped `use crate::telnet::client::{is_connection_refused, TelnetSession};` alphabetically to satisfy `cargo fmt --check`
- **All CI Green:** Rust Embedded Daemon CI (67/67 tests), Python/Shell tests (65/65), CodeQL, Tier 0 CDN Blocklist Pre-Compiler — all passing on `main`
- **Branch Cleanup:** All feature branches merged and removed; clean `main` history ready for production tag

## 1.2.1 (2026-12-01)

### Stability & Reliability Patch (Production Hardening)
- **Signal Handling:** Added `signal-hook` crate for graceful SIGTERM/SIGHUP/SIGINT handling in Rust daemon — prevents mid-operation termination during `do_update`/`apply_hosts`
- **PID File Liveness Check:** `acquire_lock()` now verifies PID liveness via `kill -0` before blocking; atomic write (`.tmp` + rename) prevents stale lock corruption
- **File Descriptor Limit:** Daemon sets `RLIMIT_NOFILE=65536` at startup via `nix::sys::resource` — eliminates "Too many open files" during concurrent `do_update` operations
- **Memory Pressure Guard:** Pre-flight `/proc/meminfo` `MemAvailable` check before large allocation in `do_update` — aborts if < 20 MB free, prevents OOM kill mid-write
- **Firewall Race Reduction:** Reduced `firewall_tick_stride` from 6→2 (30s→10s) in Supervisor; event-driven dnsmasq detection for faster iptables rule restoration
- **Resource Hygiene:** All file opens use `O_CLOEXEC`; watchdog.sh adds `trap 'wait' CHLD` to reap zombie children
- **Observability:** Graceful shutdown logging, lock acquisition telemetry, memory pressure check results logged

### Testing Verified
- Unit tests: 67/67 Rust + 65/65 Python passed
- ARMv7 cross-compile: 527 KB static binary produced
- Router deploy: `ROUTER_AUTONOMY: FULLY_AUTONOMOUS` verified on ZTE F6107A (192.168.1.1)
- DNS/HTTPS/Ping: All functional

## 1.2.0 (2026-11-25)

### Performance Fine-Tuning (Design Patterns) & Universal IoT Telemetry Shield
- **Builder & Strategy Pattern (`BlocklistCompiler::with_capacity`):** Pre-sizes `HashSet` & `Vec` to `300,000+` capacity across `homeshield-daemon` and `homeshield-cli compile`, eliminating repeated O(n) rehashing on embedded ARMv7 and CI builds.
- **Flyweight Pattern (`Arc<HashSet<String>>`):** Shares immutable whitelist via `BlocklistCompiler::with_shared_whitelist` for zero-clone CDN fallback rebuilds.
- **Cache-Aside Pattern (`domain_count` Sidecar):** Writes verified unique domain count during `do_update()` so `do_status()` reads in O(1) without scanning 8 MB+ hosts files (reporting `0` cleanly when `PAUSED`).
- **Buffer Reuse Pattern & 128 KB Streaming I/O:** Upgraded `file_len_and_fnv1a`, `write_hosts`, `write_dual_stack_hosts`, `apply_hosts`, `ensure_base_hosts`, and fallback `count_blocked_v4_domains` to 128 KB buffers and single reused `String` line buffers (eliminating 600k+ heap allocations).
- **Single-Pass Visitor Pattern (`/proc` scan):** Added `SystemOps::find_any_process_pids` to locate resident daemon processes in 1 `/proc` directory walk instead of 3.
- **Scatter-Gather Pattern (`JoinSet` LAN Probe):** Parallelized ADB port 5555 discovery across all LAN DHCP/ARP leases (~800 ms total instead of N × 800 ms sequentially).
- **Universal IoT & Device Telemetry Blocking (29 Live Feeds):** Added 8 verified telemetry feeds (`native.amazon.txt`, `native.apple.txt`, `native.huawei.txt`, `native.oppo-realme.txt`, `native.vivo.txt`, `native.roku.txt`, `native.winoffice.txt`, `WindowsSpyBlocker/spy.txt`) + `device` CLI alias + `DeviceCategory` classifier (`Smart TV`, `Smartphone / Tablet`, `IP Camera`, `Smart Speaker`, `Gaming Console`) + built-in OEM telemetry fallback rules & mobile core protection.

## 1.1.1 (2026-11-25)

### Bug Fix: Canary Binary Pull Timeout (`DL_RC=28`)

- **Fixed `deploy_rust_canary` Telnet race condition:** The Telnet `run_cmd` loop was detecting a shell prompt (`# `) before BusyBox `curl` finished downloading the 461 KB ARMv7 daemon, causing it to return early with `DL_RC=28`. The curl process was then orphaned and killed.
- **Fix:** Replaced the synchronous `curl … ; echo DL_RC=$?` block with a **background curl + poll** pattern. Curl runs detached (`&`) and writes its exit code to `/tmp/hs_dl_rc` on completion. The deploy function polls that marker file every second (up to 70 s) before reading the result — completely immune to Telnet prompt-detection timing.
- **Result:** `homeshield deploy --engine rust` now successfully transfers the ARMv7 daemon, passes the RAM Canary check, promotes to `/userconfig/homeshield-daemon`, and reports `ROUTER_AUTONOMY: FULLY_AUTONOMOUS (Rust Daemon PID ...)` on first run.

## 1.1.0 (2026-11-25)

### Unified Rust Management CLI (`homeshield-cli`)
- **Tier 0 Blocklist Pre-Compiler in Rust (`compile`):** Migrated CI blocklist compilation (`.github/workflows/compile-blocklist.yml`) to `homeshield-cli` reusing `homeshield-core::blocklist::BlocklistCompiler` with concurrent `reqwest` feed downloads and fail-closed minimum domain checks.
- **Router Management & Canary Deploy (`deploy`, `status`, `toggle`, `update`, `uninstall`):** Implemented async Telnet client, ZTE Factory Mode AES-192-ECB challenge-response negotiation, and ephemeral HTTP LAN file server in `rust/crates/cli/`.
- **CleanYourTV ADB Manager (`tv discover|analyze|clean|restore`):** Ported Smart TV discovery, CleanYourTV `facts.tsv` audit, safe `pm disable-user --user 0` debloating, JSON snapshots, and POSIX rollback script generation to Rust.
- **Feed Health Cleanup:** Verified all upstream feeds in `config/adblock.conf` and removed 4 dead 404 URLs, keeping 17 healthy feeds passing CI health checks.

## 1.0.0 (2026-11-25)

### HomeShield Rebrand & Anti-Scam Cyber-Shield Positioning
- **Full Clean Cutover to HomeShield:** Rebranded CLI (`homeshield.py`), embedded Rust workspace (`homeshield-core`, `homeshield-daemon`), package metadata (`pyproject.toml`), CI workflows, and visual assets.
- **Integrated TurtleCute Ad Blocker Test Feeds (`d3host.txt` & `d3host.adblock`):** Added automated 24h sync with `Turtlecute33/adblocktest` upstream feeds into `compile_blocklist.py`, `config/adblock.conf`, and `homeshield-core`. Added automatic normalization of GitHub blob URLs (`github.com/.../blob/...` -> `raw.githubusercontent.com/...`) across Python and Rust to ensure robust downloads.
- **Anti-Scam & 4 Core Security Pillars:** Repositioned `README.md` around real-world household cyber threats (fake banking/gov APKs, malvertising inside LINE/Facebook webviews, gambling traps, and Smart TV/IoT telemetry) with a full comparison matrix against Pi-hole, browser extensions, and paid ISP addons.
- **Level 3 Rollback (`uninstall` Subcommand):** Added `python3 homeshield.py uninstall` to cleanly terminate resident daemons, flush `iptables`/`ip6tables` rules, restore `/var/tmp/hosts`, and purge `/userconfig/` persistence.

## 0.3.0 (2026-11-25)

### Autonomous Self-Healing, Zero-Wear Daily Sync & Toggle Feature
- **Daily Autonomous Sync (24h) with Zero-Wear Flash Delta Check:** Tightened `UPDATE_INTERVAL_SECONDS` from `604800` (7 days) to `86400` (24 hours) to stay in lockstep with the daily GitHub Actions Tier 0 CDN build. Added streaming FNV-1a 64-bit checksum + byte-length verification in `AdblockEngine::do_update` so unchanged blocklists skip rewriting the 8.1 MB `/userconfig/adblock.hosts` MTD Flash partition and skip redundant `dnsmasq` reloads.
- **Self-Healing `/var/tmp/hosts` Wipe Recovery:** Extended `Supervisor::tick()` to monitor `file_len(system_hosts_file) < file_len(ram_hosts_file)` via lightweight `stat()` syscalls. If router firmware (`cspd`) resets `/var/tmp/hosts` during a WAN/PPP reconnect, HomeShield automatically re-applies dual-stack sinkholing within 5 seconds.
- **Atomic `toggle` Command:** Added `toggle` subcommand across `homeshield-daemon`, `scripts/adblock.sh`, and `homeshield.py` to flip `ACTIVE <-> PAUSED` in a single command (verified end-to-end with Kapture MCP before/after browser testing).
- **Operations Playbook & 4-Tier Rollback Plan:** Published comprehensive [`docs/PLAYBOOK.md`](docs/PLAYBOOK.md) documenting pre-flight checks, daily routine operations, atomic toggle SOPs, incident response, and 4-tier disaster recovery (Soft-Rollback, Engine Fallback, Gateway Purge, and Smart TV restoration).
- **Hardware & Switch Matrix:** Expanded compatibility documentation across ONTs (ZTE, Huawei, FiberHome, Nokia), OpenWrt SBC gateways (GL.iNet, NanoPi, Raspberry Pi CM4), consumer routers (Asuswrt-Merlin, EdgeOS, RouterOS), and Managed L3 Switches (Cisco Catalyst, Aruba CX, MikroTik CRS) via Policy-Based Routing (PBR) and DHCP Option 6.
- **`Rc<str>` Memory Deduplication:** Shared string allocations between `HashSet` and `Vec` inside `BlocklistCompiler`, cutting heap allocations in half (`VmRSS` down to **408 kB** on ZTE F6107A).

### Expanded Protection & IPv6 Anti-Bypass
- **IPv6 DNS & DoT Anti-Bypass (`ip6tables`):** Closed real-world WAN IPv6 RDNSS bypasses detected in `/proc/net/nf_conntrack` by enforcing `ip6tables FORWARD` rules rejecting external LAN IPv6 port `53` (`icmp6-port-unreachable`) and IPv6 DoT port `853` (`tcp-reset`), forcing dual-stack clients back to local router `dnsmasq`.
- **285,865+ Domains & Smart TV OEM Shields:** Upgraded upstream blocklists to HaGeZi Multi NORMAL (`adblock/multi.txt`) + Samsung/LG webOS/Xiaomi native OEM telemetry shields + TikTok + PopupAds + StevenBlack + NoYouTubeAdsDNS, while expanding `config/whitelist.txt` for Android/Apple connectivity checks (`connectivitycheck.gstatic.com`, `captive.apple.com`, `time.*`).
- **ZTE Firmware Fixes:** Fixed BusyBox `curl` intermittent `SIGTERM` (`trap '' TERM` scoped strictly to curl subprocess), switched dead HaGeZi `hosts/` URLs to `adblock/`, enforced `killall -9` when replacing legacy `watchdog.sh` supervisors, and increased Telnet `run_cmd` timeout to `45.0s`.

## 0.2.0 (2026-11-24)

### Rust Embedded Daemon (`armv7-unknown-linux-musleabi`) & Tier 0 CDN
- Replaced legacy shell loop supervisors with a static soft-float ARMv7 Rust binary (`~445 KB`, `<500 KB` RSS) built via Docker (`rust/Dockerfile.cross`) and GitHub Actions CI (`.github/workflows/rust-daemon.yml`).
- Added ephemeral HTTP LAN server + RAM Canary testing (`--version` & `status`) + automatic rollback to shell fallback on ABI/health failure.
- Added Tier 0 Cloud Edge pre-compiler (`scripts/compile_blocklist.py` + `.github/workflows/compile-blocklist.yml`) publishing single pre-whitelisted `hosts.txt` to GitHub Pages (`gh-pages`).
- Added `core/tv_manager.py` CleanYourTV companion (`discover`, `analyze`, `clean --dry-run`, `restore` via snapshot & shell rollback).

## 0.1.0 (2026-11-24)

### Initial Release
- BusyBox POSIX `adblock.sh` + `watchdog.sh` engine for ZTE ZXHN F6107A (`192.168.1.1`).
- Transparent IPv4 NAT DNS interception (`PREROUTING port 53`), DoT `853` rejection, and Thai infrastructure whitelist.
