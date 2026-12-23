# HomeShield — Documentation Appendix & Index

> **Purpose:** Single entry point linking every document, configuration file, and code module in the HomeShield repository.

---

## 📚 Documentation Map

```mermaid
flowchart LR
    Root["🏠 homeshield/\nProject Root"]

    subgraph CoreDocs["📘 Core Documentation"]
        direction TB
        Readme["📄 README.md\nOverview · Features · Quick Start"]
        Changelog["📋 CHANGELOG.md\nVersion History (SemVer)"]
        Contributing["🤝 CONTRIBUTING.md\nDevelopment · CI/CD"]
        Privacy["🔒 PRIVACY.md\nPrivacy Policy"]
        Security["🛡️ SECURITY.md\nSecurity Disclosure Policy"]
    end

    subgraph DocsDir["📚 docs/ — Runbooks & Diagrams"]
        direction TB
        Playbook["📖 PLAYBOOK.md\nDeploy · Toggle · Incident · Rollback"]
        Faq["❓ FAQ.md\nNo Flash ROM · Benchmarks · Cosign/SLSA"]
        Arch["🏛️ architecture.mermaid\nZero-Hop Edge Architecture"]
        Rollback["🔄 rollback-hierarchy.mermaid\n4-Tier Rollback & Checklist"]
        Lifecycle["⚡ update-lifecycle.mermaid\nDaily Sync & Design Patterns"]
        Appendix["🗂️ APPENDIX.md\nDocumentation Index (This File)"]
        Handoff["📋 HANDOFF.md\nCurrent Engineering State"]
        Recovery["🛠️ router-recovery-system-design.md\nRecovery & Rollout Criteria"]
        Evidence["📊 router-internet-outage-2026-12-evidence.md\nEvidence & Lessons"]
    end

    subgraph ConfigDir["⚙️ config/ — Router Configuration"]
        direction TB
        AdblockConf["🛡️ adblock.conf\nSource of Truth (29 Live Feeds)"]
        WhitelistTxt["✅ whitelist.txt\nThai Infra & NCSI Whitelist"]
    end

    Root --> CoreDocs
    Root --> DocsDir
    Root --> ConfigDir

    %% Unified Theme Styling
    classDef root fill:#f3e5f5,stroke:#6a1b9a,stroke-width:2px,color:#4a148c
    classDef core fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef docs fill:#f3e5f5,stroke:#6a1b9a,stroke-width:2px,color:#4a148c
    classDef cfg fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100

    class Root root
    class CoreDocs,Readme,Changelog,Contributing,Privacy,Security core
    class DocsDir,Playbook,Faq,Arch,Rollback,Lifecycle,Appendix,Handoff,Recovery,Evidence docs
    class ConfigDir,AdblockConf,WhitelistTxt cfg
```

---

## 🔗 Document Reference Index

| Document | Purpose | Audience |
|----------|---------|----------|
| [README.md](../README.md) | Project intro, security pillars, before/after screenshots, quick start | Everyone |
| [docs/FAQ.md](FAQ.md) | Stock Firmware (No Flash ROM), `< 30s` uninstall, `v1.2.0 vs v1.5.5` benchmarks, `PON 6.0`/`7.0` status, Cosign & SLSA Level 3 verification | Everyone |
| [CHANGELOG.md](../CHANGELOG.md) | Full version history (v0.1.0 → v1.5.5) | Maintainers, contributors |
| [CONTRIBUTING.md](../CONTRIBUTING.md) | How to contribute code, file issues | Contributors |
| [docs/HANDOFF.md](HANDOFF.md) | Current router investigation, engineering state, and CI/CD readiness | Maintainers |
| [docs/zte-f6107a-third-party-research.md](zte-f6107a-third-party-research.md) | Assessment of three F6107A community repositories: provenance, claims, contradictions, and safety rules | Maintainers, operators |
| [docs/tradeoff-matrix-f6107a-telnet.md](tradeoff-matrix-f6107a-telnet.md) | Tradeoff matrix for persistent Telnet/`TS_Enable=1` vs web restore/factory mode/serial; no factory reset or repeated restore | Maintainers, operators |
| [docs/owner-factory-mode-plan.md](owner-factory-mode-plan.md) | Owner-run factory-mode or serial plan to persist Telnet and verify, with rollback/stop rules | Owner, operators |
| [docs/strangler-f6107a-plan.md](strangler-f6107a-plan.md) | Lowest-risk strangler plan: facade/observe → single canary → gradual expansion, router untouched, rollback per phase | Owner, operators |
| [docs/strangler-container-lab.md](strangler-container-lab.md) | Phase 0/1 lab: repo shell engine + dnsmasq in Docker; blocked domain sinkhole, allowed domain works; router untouched | Owner, operators |
| [docs/router-recovery-system-design.md](router-recovery-system-design.md) | Recovery policy, evidence requirements, and rollout acceptance criteria | Maintainers, operators |
| [docs/router-internet-outage-2026-12-evidence.md](router-internet-outage-2026-12-evidence.md) | Router outage timeline, evidence, and lessons learned | Maintainers |
| [PRIVACY.md](../PRIVACY.md) | Data handling and privacy guarantees | End users |
| [SECURITY.md](../SECURITY.md) | Vulnerability disclosure process | Security researchers |
| [docs/PLAYBOOK.md](PLAYBOOK.md) | Day-to-day operations: deploy, toggle, rollback | Operators |
| [docs/architecture.mermaid](architecture.mermaid) | Standalone Zero-Hop Edge Architecture diagram (Mermaid) | Architects, devs |
| [docs/rollback-hierarchy.mermaid](rollback-hierarchy.mermaid) | Standalone 4-Tier Rollback hierarchy & verification checklist | Operators, devs |
| [docs/update-lifecycle.mermaid](update-lifecycle.mermaid) | Standalone Daily Sync & Design Patterns diagram (Mermaid) | Maintainers, devs |
| [docs/APPENDIX.md](APPENDIX.md) | This index | Everyone |

### 🌐 Localized READMEs (16 Languages)
- [English (`README.md`)](../README.md) • [ภาษาไทย (`README.th.md`)](../README.th.md) • [简体中文 (`README.zh-CN.md`)](../README.zh-CN.md) • [العربية (`README.ar.md`)](../README.ar.md)
- [Deutsch (`README.de.md`)](../README.de.md) • [Ελληνικά (`README.el.md`)](../README.el.md) • [Español (`README.es.md`)](../README.es.md) • [Français (`README.fr.md`)](../README.fr.md)
- [עברית (`README.he.md`)](../README.he.md) • [Italiano (`README.it.md`)](../README.it.md) • [日本語 (`README.ja.md`)](../README.ja.md) • [Nederlands (`README.nl.md`)](../README.nl.md)
- [Português (`README.pt.md`)](../README.pt.md) • [Українська (`README.uk.md`)](../README.uk.md) • [Oʻzbekcha (`README.uz.md`)](../README.uz.md) • [Tiếng Việt (`README.vi.md`)](../README.vi.md)

---

## ⚙️ Configuration Files

| File | Description |
|------|-------------|
| [`config/adblock.conf`](../config/adblock.conf) | **Single source of truth** for all 29 blocklist URLs, CDN URL, and feature flags |
| [`config/whitelist.txt`](../config/whitelist.txt) | Domains **excluded** from blocking (Thai banks, AIS, TRUE, ISP infra, Apple/Google/MS NCSI connectivity) |

### `adblock.conf` Key Parameters

| Variable | Default | Purpose |
|----------|---------|---------|
| `PRIMARY_CDN_URL` | GitHub Pages URL (`hosts-balanced.txt`) | Tier 0 pre-compiled 175k balanced profile with 60/25/5/5/5 threat quota |
| `BLOCKLIST_URLS` | 29 raw GitHub URLs | Fallback multi-source feeds (Ad/Scam/Thai-SEA/IoT/PC Telemetry) |
| `UPDATE_INTERVAL_SECONDS` | `86400` (24h) | Autonomous sync cadence |
| `BLOCK_DOT` | `1` | Block DNS-over-TLS (`TCP/853`) & DNS-over-QUIC (`UDP/853`) |
| `BLOCK_CANARY_DOH` | `1` | Block Firefox DoH bypass domain |
| `BLOCK_APPLE_PRIVATE_RELAY` | `1` | Block Apple iCloud Private Relay |
| `LAN_BRIDGE_IFACE` | `"br0"` | LAN bridge interface for `iptables` / `ip6tables` rules |
| `TLS_VERIFY` | `"auto"` | TLS verification mode for `curl` (`"auto"`, `"1"` strict, `"0"` insecure) |
| `MEM_GUARD_LOW_KB` / `RECOVER_KB` | `20000` / `30000` | Memory Guard hysteresis thresholds (kB) |
| `DNSMASQ_MAX_RSS_KB` | `49152` (48 MB) | Auto-reclaim oversized `dnsmasq` heap via SIGTERM (1/hour cooldown) |
| `HOSTS_DUAL_STACK` / `HOSTS_PACK_SIZE` | `1` / `9` | Dual-stack (`0.0.0.0` + `::`) packed 9 domains/line (zero IPv6 leak, 79% less tmpfs) |
| `TUNE_KERNEL_VM` | `1` | Idempotent `min_free_kbytes=4096` + `vfs_cache_pressure=150` tuning |
| `UPSTREAM_SECURITY_DNS` | `0` (opt-in) | Prepend `1.1.1.2` + `9.9.9.9` (+ IPv6) to ZTE `default_resolv_proxy.conf` with ISP fallback |
| `AXIOM_INGEST_URL` / `AXIOM_TOKEN` | unset (opt-in) | Standalone Router → Axiom Cloud DVR incident shipping (0 KB ROM/TLS overhead) |
| `ENABLE_TTY_DISPLAY_HOOK` | `0` | Opt-in `/dev/ttyACM0` display power hook (`0` disabled by default) |
| `ENABLE_LEGACY_SUBNET_BRIDGE` | `0` | Opt-in legacy `192.168.168.0/24` bridge & NAT rules (`0` disabled) |

---

## 🗂️ Blocklist Sources (29 Live Feeds)

| # | Repository | File | Category |
|---|-----------|------|----------|
| 1 | hagezi/dns-blocklists | `adblock/multi.txt` | General ads & tracking |
| 2 | hagezi/dns-blocklists | `adblock/native.samsung.txt` | Samsung OEM telemetry |
| 3 | hagezi/dns-blocklists | `adblock/native.lgwebos.txt` | LG webOS TV telemetry |
| 4 | hagezi/dns-blocklists | `adblock/native.xiaomi.txt` | Xiaomi OEM telemetry |
| 5 | hagezi/dns-blocklists | `adblock/native.tiktok.txt` | TikTok tracking |
| 6 | hagezi/dns-blocklists | `adblock/popupads.txt` | Popup ads |
| 7 | StevenBlack/hosts | `alternates/fakenews-gambling/hosts` | Fake news & gambling |
| 8 | froggeric/DNS-blocklists | `NoYouTubeAdsDNS` | YouTube ads (DNS-level) |
| 9 | Turtlecute33/adblocktest | `src/d3host.txt` | TurtleCute test suite |
| 10 | Turtlecute33/adblocktest | `src/d3host.adblock` | TurtleCute test suite (Adblock+ format) |
| 11 | Johnshall/Shadowrocket-ADBlock-Rules-Forever | `release/sr_ad_only.conf` | Shadowrocket ad rules |
| 12 | hagezi/dns-blocklists | `adblock/fake.txt` | Fake/scam sites |
| 13 | hagezi/dns-blocklists | `adblock/gambling.medium.txt` | Gambling sites (medium) |
| 14 | hagezi/dns-blocklists | `adblock/tif.mini.txt` | Threat Intelligence (mini) |
| 15 | hagezi/dns-blocklists | `adblock/doh-vpn-proxy-bypass.txt` | DoH/VPN/proxy bypass |
| 16 | hagezi/dns-blocklists | `adblock/ultimate.txt` | Ultimate comprehensive list |
| 17 | h2y/Shadowrocket-ADBlock-Rules | `sr_top500_banlist.conf` | Top 500 ad domains |
| 18 | bigdargon/hostsVN | `hosts` | Vietnam & SEA ads/gambling |
| 19 | PhyschicWinter9/thai-adblock-list | `thai-adblock-list.txt` | Thai regional adblock list |
| 20 | Faelayis/AdBlock-Thai-Filters | `filters/ads.txt` | Thai ad & scam filters |
| 21 | Faelayis/AdBlock-Thai-Filters | `nextdns/abp.txt` | Thai streaming/gambling ABP rules |
| 22 | hagezi/dns-blocklists | `adblock/native.amazon.txt` | Amazon Echo/Alexa/FireTV telemetry |
| 23 | hagezi/dns-blocklists | `adblock/native.apple.txt` | Apple iOS/macOS/AppleTV telemetry |
| 24 | hagezi/dns-blocklists | `adblock/native.huawei.txt` | Huawei/HarmonyOS/IoT telemetry |
| 25 | hagezi/dns-blocklists | `adblock/native.oppo-realme.txt` | OPPO & Realme mobile telemetry |
| 26 | hagezi/dns-blocklists | `adblock/native.vivo.txt` | Vivo smartphone telemetry |
| 27 | hagezi/dns-blocklists | `adblock/native.roku.txt` | Roku Smart TV/stick telemetry |
| 28 | hagezi/dns-blocklists | `adblock/native.winoffice.txt` | Windows & Microsoft Office telemetry |
| 29 | crazy-max/WindowsSpyBlocker | `data/hosts/spy.txt` | Windows 10/11 telemetry & spyware |

---

## 🏗️ Code Architecture

### Python Layer (Management CLI)

| File | Lines | Purpose |
|------|-------|---------|
| [`homeshield.py`](../homeshield.py) | 880 | Main CLI: deploy, update, status, toggle, start, stop, check, whitelist, uninstall, unlock-config |
| [`core/__init__.py`](../core/__init__.py) | — | Package init |
| [`core/factory_mode.py`](../core/factory_mode.py) | — | ZTE factory mode credential negotiation |
| [`core/telnet_client.py`](../core/telnet_client.py) | — | Telnet session management |
| [`core/tv_manager.py`](../core/tv_manager.py) | — | CleanYourTV: ADB-based Android TV debloat |
| [`core/zte_crypto.py`](../core/zte_crypto.py) | — | ZTE router crypto utilities |

### Rust Management CLI (`rust/crates/cli`)

Native Rust management CLI (`homeshield-cli`) providing workstation parity for `compile`, `deploy`, `update`, `start`/`resume`, `stop`/`pause`, `check`, `status`, `toggle`, `whitelist list|add|remove`, `uninstall`, and `tv`/`device`.

| File | Purpose |
|------|---------|
| [`rust/crates/cli/src/main.rs`](../rust/crates/cli/src/main.rs) | CLI argument parsing (`clap`), router IP validation, subcommand dispatch |
| [`rust/crates/cli/src/server.rs`](../rust/crates/cli/src/server.rs) | Single-use, peer-IP-restricted ephemeral HTTP staging server |
| [`rust/crates/cli/src/commands/mod.rs`](../rust/crates/cli/src/commands/mod.rs) | Command module exports |
| [`rust/crates/cli/src/commands/compile.rs`](../rust/crates/cli/src/commands/compile.rs) | Tier 0 blocklist compiler command (`compile`) |
| [`rust/crates/cli/src/commands/deploy.rs`](../rust/crates/cli/src/commands/deploy.rs) | RAM canary staging, SHA-256 verification, Flash promotion & shell fallback |
| [`rust/crates/cli/src/commands/router.rs`](../rust/crates/cli/src/commands/router.rs) | Router operations (`start`/`stop`/`check`/`status`/`toggle`/`update`/`whitelist`/`uninstall`) |
| [`rust/crates/cli/src/commands/tv.rs`](../rust/crates/cli/src/commands/tv.rs) | Universal device & Smart TV ADB companion (`discover`/`analyze`/`clean`/`restore`) |
| [`rust/crates/cli/src/telnet/mod.rs`](../rust/crates/cli/src/telnet/mod.rs) | Telnet module exports |
| [`rust/crates/cli/src/telnet/client.rs`](../rust/crates/cli/src/telnet/client.rs) | Async Telnet client & shell prompt handling |
| [`rust/crates/cli/src/telnet/factory_mode.rs`](../rust/crates/cli/src/telnet/factory_mode.rs) | ZTE Factory Mode negotiation (`PON_2.0` / `--factory-user` / `--factory-pass`) |

### Shell Engine (Runs on Router)

| File | Lines | Purpose |
|------|-------|---------|
| [`scripts/adblock.sh`](../scripts/adblock.sh) | 553 | Blocklist engine: download, parse, apply, toggle |
| [`scripts/watchdog.sh`](../scripts/watchdog.sh) | 168 | Supervisor: self-healing loop + iptables/ip6tables anti-bypass rules |

### Rust Daemon (Embedded ARMv7 Binary)

| File | Purpose |
|------|---------|
| [`rust/crates/core/src/config.rs`](../rust/crates/core/src/config.rs) | Config parser (reads `adblock.conf`) |
| [`rust/crates/core/src/blocklist.rs`](../rust/crates/core/src/blocklist.rs) | Universal hosts/adblock/plain-domain parser |
| [`rust/crates/core/src/lib.rs`](../rust/crates/core/src/lib.rs) | Library root |
| [`rust/crates/daemon/src/engine.rs`](../rust/crates/daemon/src/engine.rs) | AdblockEngine: update, apply, check |
| [`rust/crates/daemon/src/supervisor.rs`](../rust/crates/daemon/src/supervisor.rs) | Supervisor tick loop & self-healing |
| [`rust/crates/daemon/src/system.rs`](../rust/crates/daemon/src/system.rs) | SystemOps trait (testable abstraction) |
| [`rust/crates/daemon/src/main.rs`](../rust/crates/daemon/src/main.rs) | Binary entrypoint |
| [`rust/crates/daemon/src/tests.rs`](../rust/crates/daemon/src/tests.rs) | Daemon integration tests |

### GitHub Actions Workflows

| File | Purpose and boundary |
|------|---------|
| [`rust-daemon.yml`](../.github/workflows/rust-daemon.yml) | Rust format/Clippy/tests, ARMv7 cross-build artifact, Python tests, and POSIX shell checks. Does not sign or deploy to a router. |
| [`compile-blocklist.yml`](../.github/workflows/compile-blocklist.yml) | Scheduled/manual/source-triggered blocklist compilation, metadata validation, and GitHub Pages publication. Does not deploy router firmware. |
| [`armv7-musl-ci-cd.yml`](../.github/workflows/armv7-musl-ci-cd.yml) | ARMv7 build, QEMU attempt, signing/attestation, release, and self-hosted private-LAN deploy. **Not yet validated for unattended production use**; see [CONTRIBUTING.md](../CONTRIBUTING.md) and [HANDOFF.md](HANDOFF.md) for known gate and runner prerequisites. |

---

## 📋 Architecture Decisions & Reviews

| File | Subject |
|------|---------|
| [`docs/router-deploy-fix-cross-functional-review.md`](router-deploy-fix-cross-functional-review.md) | Historical approved review for native deploy via a LAN self-hosted runner. This is a review/decision record, not a formal numbered ADR; implementation readiness and current workflow gaps are tracked in [HANDOFF.md](HANDOFF.md). |

---

## 🧪 Test Suite

| File | Coverage |
|------|---------|
| [`tests/test_scripts.py`](../tests/test_scripts.py) | Shell script syntax, awk parser, adblock.conf |
| [`tests/test_rust_daemon.py`](../tests/test_rust_daemon.py) | Rust daemon binary health check |
| [`tests/test_tier0_and_canary.py`](../tests/test_tier0_and_canary.py) | Tier 0 CDN + canary domain logic |
| [`tests/test_tv_manager.py`](../tests/test_tv_manager.py) | CleanYourTV manager |
| [`tests/test_firmware_compat.py`](../tests/test_firmware_compat.py) | ZTE F6107A `PON_2.0`/`PON_6.0`/`PON_7.0+`, `unlock-config` (`RemoteAccess=0`, `0600`), Factory Mode & Telnet compatibility |
| [`tests/test_pon7_simulator.py`](../tests/test_pon7_simulator.py) | Offline `PON_7.0` Protocol V3/Factory Mode simulator and failure cases |
| Rust unit tests (via `cargo test`) | Config parser, URL normalizer, blocklist parser, whitelist parity, CLI subcommand & deploy/TV tests |

---

## 🚀 Quick Start Reference

```bash
# 1. Deploy HomeShield to router
python3 homeshield.py deploy --ip 192.168.1.1

# 2. Force blocklist update
python3 homeshield.py update --ip 192.168.1.1

# 3. Check router status
python3 homeshield.py status --ip 192.168.1.1

# 4. Toggle active/paused
python3 homeshield.py toggle --ip 192.168.1.1

# 5. Uninstall
python3 homeshield.py uninstall --ip 192.168.1.1
```

---

## ✅ Recent Engineering Improvements (v1.6.0)

| Component | Improvement & Design Pattern | Status |
|-----------|------------------------------|--------|
| Power-Loss-Surviving Before+After Blackbox & Sleep-Aware Monitor (v1.6.0) | **3-Slot Full Raw Ring + 5-Slot Rolling History (`recorder.rs`, `supervisor.rs`, `blackbox.rs`, `monitor.rs`)**: Captures raw `BEFORE` state prior to self-heal, seals `AFTER` + `BEFORE -> AFTER` diff across manual power-cycles or in-place heals, ships `OPEN` + `COMPLETE` + `ROUTER_HEARTBEAT` to Axiom Cloud, and adds `homeshield blackbox` + sleep-gap `pre_context` reset | **Implemented & Verified** |
| Standalone Router Performance Pack | **v1.5.0–v1.5.2 field-verified on ZTE F6107A**: Dual-Stack Packed Hosts (`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, Zero IPv6 AAAA leak) + `hosts-balanced.txt` + `dnsmasq` Heap Auto-Reclaim (48 MB) + Kernel VM tuning (`min_free_kbytes=4096`, `vfs_cache_pressure=150`) — `MemAvailable` 24.7 → **97.1 MB (+3.9×)**, `dnsmasq` RSS 77.7 → **22.9 MB (-71%)**, `/var` 59% → **13% (-79%)**, `/userconfig` 77% → **33% (-57%)** | **Implemented & Field-Verified** |
| Outcome-Driven Threat Priority | **60/25/5/5/5 Per-Tier Quota + Subdomain Compression (`compile_blocklist.py`)**: P0 Thai/SEA Scam & Gambling (60%), P1 Malware/Phishing (25%), P2 Smart TV/IoT Telemetry (5%), P3 Anti-Bypass DoH/VPN (5%), P4 High-Consensus Ads (5%) + opt-in Layer 2 Security DNS (`1.1.1.2` + `9.9.9.9` with ISP fallback, AIS Playbox verified) | **Implemented & Field-Verified** |
| Standalone DVR Recorder & Axiom | **Zero-ROM-Overhead Router → Axiom Direct Shipper (`recorder.rs`, `supervisor.rs`)** + **Native Rust `homeshield monitor`** (8.6 MB RSS): RAM ring-buffer + tmpfs store-and-forward (max 5 files, `0 B` Flash wear, `TLS_VERIFY=auto`, E2E HTTP 200 verified) | **Implemented & Field-Verified** |
| PON 7.0 Factory Mode | **Protocol V3 (`re_rand=`) and offline simulator** with sanitized firmware snapshot and compatibility coverage; live hardware validation remains pending | **Implemented; hardware verification pending** |
| Release Documentation | **Multi-language release alignment**: all 16 localized README badges and “Latest Release” highlights link to the newest `CHANGELOG.md` entry; the enforced docs-sync hook prevents drift | **Implemented** |
| CI/CD & Router Recovery | **v1.4.0 hardening**: ARMv7 pipeline propagates QEMU test failures, limits releases to version tags, and protects opt-in router deployment; watchdog and Rust supervisor independently restore exact `ip_forward=0` | **Implemented** |
| Governance & Code Scanning | **v1.4.1–v1.4.2 release discipline**: formal DoD and clean-worktree/tag checks, least-privilege workflow permissions, removal of the hard-coded router `admin` fallback, and a Stop hook for open Code Scanning alerts | **Implemented** |
| Watchdog & Rust Supervisor | **Stuck Deceive & `ip_forward=0` Auto-Heal**: `ip_forward=0` signal & restore, multiline `--line-numbers` descending `DNAT` removal (`DEVWL match:LANDEV`), `INPUT` ICMP fallback, `ip_forward` forensics (`v1.3.3`) | **Implemented** |
| Tier 0 Compiler & Daemon | **Builder & Flyweight Patterns**: `with_capacity(300k+)` + `Arc<HashSet<String>>` whitelist sharing | **Implemented** |
| Hosts I/O & FNV-1a Hashing | **Buffer Reuse Pattern + 128 KB streaming buffers** eliminating 600k+ heap allocations | **Implemented** |
| Status Reporting & Watchdog | **Cache-Aside Pattern** (`domain_count` sidecar) + **Single-Pass `/proc` Visitor** | **Implemented** |
| Universal Device Telemetry | **Scatter-Gather (`JoinSet`) LAN probing** + **Device Classifier Strategy** + 29 Live Feeds (TV, Mobile, Camera, Speaker, Windows/macOS) | **Implemented** |

---

*Updated: 2026-12-23 | HomeShield v1.6.1*
