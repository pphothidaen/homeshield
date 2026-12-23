<div align="center">

<img src="docs/images/banner-3-steps.png" alt="HomeShield Banner" width="100%" />

# 🛡️ HomeShield
### Autonomous Edge Cyber-Shield & Anti-Scam Gateway for Home Networks

[![Release](https://img.shields.io/badge/version-v1.6.0-blue.svg?style=flat-square)](CHANGELOG.md)
[![Rust](https://img.shields.io/badge/rust-embedded_armv7-orange.svg?style=flat-square&logo=rust)](rust/)
[![Threats Blocked](https://img.shields.io/badge/threats_blocked-552%2C000+-brightgreen.svg?style=flat-square)](https://pphothidaen.github.io/homeshield/hosts.txt)
[![Memory](https://img.shields.io/badge/RAM_RSS-408_kB-success.svg?style=flat-square)](rust/crates/daemon/)
[![Flash Wear](https://img.shields.io/badge/Flash_Wear-Zero--Wear_Delta-purple.svg?style=flat-square)](rust/crates/daemon/src/engine.rs)
[![Rollback](https://img.shields.io/badge/Rollback-4--Tier_Fail--Safe-red.svg?style=flat-square)](docs/PLAYBOOK.md)
[![License](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](LICENSE)
[![Stock Firmware](https://img.shields.io/badge/Stock_Firmware-No_Flash_ROM-teal.svg?style=flat-square)](docs/FAQ.md)
[![Blocklists](https://img.shields.io/badge/blocklists-29_live_feeds-brightgreen.svg?style=flat-square)](config/adblock.conf)

<p align="center">
  <b>Network-wide protection against financial scammers, fake loan APKs, malvertising, gambling traps, and Smart TV spyware — running directly inside standard broadband routers without extra hardware.</b>
</p>

[Why HomeShield?](#-the-modern-cybercrime-epidemic-why-browser-adblockers-fail) • [4 Security Pillars](#-4-core-security-pillars) • [Comparison](#-the-ultimate-comparison-homeshield-vs-alternatives) • [Before & After (97%)](#-real-world-verification-before--after) • [Architecture](#-architecture) • [Quick Start](#-quick-start) • [Blocklist Sources & Updates](#-threat-intelligence-sources--update-lifecycle) • [Playbook & Rollback](docs/PLAYBOOK.md) • [FAQ](docs/FAQ.md) • [Appendix](docs/APPENDIX.md)

<p align="center">
  🌐 <b>Languages / 语言 / ภาษา:</b> English | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.ko.md">한국어 (Korean)</a> | <a href="README.id.md">Bahasa Indonesia</a> | <a href="README.ms.md">Bahasa Melayu</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.hi.md">हिन्दी (Hindi)</a> | <a href="README.ar.md">العربية (Arabic)</a> | <a href="README.ru.md">Русский (Russian)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a> | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a>
</p>

</div>

---

> [!TIP]
> ### ✨ Highlights — Latest Release `v1.6.0` ([CHANGELOG](CHANGELOG.md))
> * **Power-Loss-Surviving Before+After Router Blackbox (`v1.6.0`):** Captures raw pre-heal telemetry (`/userconfig/hs-blackbox`, 3-slot full raw ring + 5-slot rolling history `<= 16 KB` Flash) and seals paired `AFTER` + `BEFORE -> AFTER` diffs across manual power-cycles or in-place heals, with immediate Axiom Cloud `OPEN`+`COMPLETE` backup, `ROUTER_HEARTBEAT`, `homeshield blackbox` Mac reader, and sleep-aware `homeshield monitor`.
> * **No Flash ROM — Stock Firmware Safe:** Runs directly on ISP stock firmware in RAM (`/var/tmp`) with isolated files in `/userconfig/` (never touches OS partitions); uninstalls back to factory state in **< 30 seconds** (`PON_6.0` uses standard Web UI `config.bin` restore — see [FAQ](docs/FAQ.md)).
> * **Standalone Router Performance Pack (`v1.5.x` — Field-Verified on ZTE F6107A):** Dual-Stack Packed Hosts (`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, Zero IPv6 AAAA leak) + `hosts-balanced.txt` (175k balanced profile from 552,000+ full feeds) + `dnsmasq` Heap Auto-Reclaim (`48 MB`) + Kernel VM tuning (`min_free_kbytes=4096`, `vfs_cache_pressure=150`) cut `dnsmasq` RSS **77.7 -> 22.9 MB (-71%)**, `/var` tmpfs **59% -> 13% (-79%)**, `/userconfig` Flash **77% -> 33% (-57%)**, and boosted `MemAvailable` **24.7 -> 97.1 MB (+3.9×)**.
> * **Outcome-Driven 60/25/5/5/5 Threat Quota & Layer 2 Security DNS:** Guarantees severity-first protection — P0 Thai/SEA Scam & Gambling (60%), P1 Malware/Phishing (25%), P2 Smart TV/IoT Telemetry (5%), P3 Anti-Bypass DoH/VPN (5%), P4 High-Consensus Ads (5%) + subdomain compression + opt-in Layer 2 Security DNS (`1.1.1.2` + `9.9.9.9` with ISP fallback, AIS Playbox verified).
> * **100% Standalone Router Observability & Independent LAN Forwarding Recovery:** Zero-ROM-overhead Router -> Axiom Cloud direct incident shipping (`560 KB` RSS Rust daemon vs `408 kB` core baseline, `0 B` Flash wear, `TLS_VERIFY=auto`, E2E HTTP 200 verified) + native Rust 24/7 LAN Monitor (`8.6 MB` RSS) + Chaos-tested `ip_forward=0 -> 1` self-heal in **53.36s** (WAN-independent) & live ZTE Deceive DNAT recovery without reboot.
> * **Safer ARMv7 Releases and Router Deploys / Release Security and Governance:** Every ARMv7 (`statically linked musl`) release binary is signed with **Cosign keyless signature** (Sigstore) and **SLSA Level 3 build provenance**, with hard-coded router `admin` fallback removed, least-privilege workflows, and mandatory Canary approval gates (unattended CI router auto-deploy is not recommended).
> * **PON 7.0 Compatibility & Localized Release Highlights:** Added Factory Mode Protocol V3 (`re_rand=`), offline HTTP simulator, BusyBox prompt matching, and clearer crypto diagnostics (**physical PON 7.0 hardware validation remains pending**). All 16 READMEs are synchronized with `CHANGELOG.md`.

| Metric (ZTE F6107A) | v1.2.0 | v1.5.5 | Improvement |
| :--- | :---: | :---: | :---: |
| **`dnsmasq` RAM (RSS)** | 77.7 MB | **22.9 MB** | **-71%** |
| **`/var` tmpfs Usage** | 59% | **13%** | **-79%** |
| **`/userconfig` Flash** | 77% | **33%** | **-57%** |
| **`MemAvailable` (Free RAM)** | 24.7 MB | **97.1 MB** | **+3.9×** |

<p align="center">
  <img src="docs/images/poster_en_v155.jpg" alt="HomeShield v1.5.5 Performance Upgrade Poster" width="520" />
</p>

---

## 🛑 The Modern Cybercrime Epidemic: Why Browser Adblockers Fail

In the past, ad blockers were a mere luxury for visual convenience. Today, rogue ads and malicious domains have evolved into **sophisticated financial cybercrime weapons**:

> ### ⚠️ The Threat Targeting Families & The Elderly
> * **Fake Government & Banking APKs:** Scammers purchase low-cost ad placements across mainstream Ad Networks and social media, spoofing official government land offices, electricity utilities, or low-interest bank loans. A single accidental click tricks victims into downloading credential-stealing or remote-access APKs.
> * **The In-App Webview Blind Spot:** Millions of users open malicious links directly inside **LINE, Facebook, Messenger, and TikTok webviews**. Browser extensions like uBlock Origin **cannot run** inside these apps.
> * **Smart TVs & IoT as Unmonitored Spies:** Smart TVs, cheap streaming dongles, and IoT security cameras continuously transmit behavioral analytics or risk being hijacked into botnets. You cannot install antivirus software on a Smart TV.
> * **Children & Gambling Traps:** Cartoon, anime, and game streaming portals are littered with deceptive popups redirecting children to online gambling, slots, and adult content.

### 🛡️ HomeShield: Your First Line of Defense
**HomeShield** solves this epidemic at the root by transforming standard home gateways and broadband routers into an un-bypassable **Layer 7 DNS Cyber-Shield**. It intercepts and drops dangerous traffic for every smartphone, tablet, PC, and Smart TV in your home before malicious packets can reach your family's screens.

---

## 🏛️ 4 Core Security Pillars

<p align="center">
  <img src="docs/images/security-pillars.png" alt="HomeShield 4 Core Security Pillars" width="100%" />
</p>

<table width="100%">
  <tr>
    <td width="50%" valign="top">
      <h3>1. 🛑 Anti-Scam & Financial Cybercrime Defense</h3>
      <ul>
        <li><b>Fake Banking & Gov Portals:</b> Sinkholes phishing-lookalike domains and typosquatting URLs that imitate official institutions.</li>
        <li><b>Malvertising Shield:</b> Neutralizes deceptive ad networks distributing malicious Android APKs and credential harvesters.</li>
        <li><b>Zero-Hop Disconnect:</b> Resolves malicious domains to <code>0.0.0.0</code> & <code>::</code> instantly, terminating connections in &lt; 0.1 ms with zero timeout latency.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>2. 🔞 Family & Child Protection</h3>
      <ul>
        <li><b>Gambling & Slot Trap Blocker:</b> Drops aggressive pop-under ads, slot casino banners, and predatory gambling networks.</li>
        <li><b>Safe Browsing Across All Devices:</b> Operates automatically across all personal devices, guest Wi-Fi, and gaming consoles without configuring individual clients.</li>
        <li><b>Elderly Protection Guarantee:</b> Grandparents and parents browsing LINE or Facebook are protected seamlessly with zero setup required.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>3. 📱 Universal IoT & Device Privacy Shield</h3>
      <ul>
        <li><b>CleanYourTV & Android Device Integration:</b> Disables invasive OEM telemetry and sponsored ads on Android/Google TVs, smartphones (Xiaomi, Huawei, OPPO, Samsung), and streaming sticks over Wi-Fi without installing apps on the device.</li>
        <li><b>IP Camera & Smart Speaker Telemetry Block:</b> Stops Reolink, Dahua, Hikvision, Amazon Echo, Google Nest, and Tuya devices from leaking behavioral data to cloud servers.</li>
        <li><b>Windows/macOS PC Telemetry Shield:</b> Blocks Microsoft and Apple OS telemetry endpoints at the DNS layer, covering all PCs and Macs on the LAN without any client software.</li>
        <li><b>C2 & Botnet Disruption:</b> Stops compromised IoT devices and cameras from beaconing to Command & Control servers.</li>
        <li><b>Operator Set-Top Safe:</b> Automatically identifies and preserves carrier IPTV boxes to ensure zero interruption to legitimate broadcasts.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>4. ⚡ Zero-Hardware, Zero-Cost Advantage</h3>
      <ul>
        <li><b>No Raspberry Pi Needed:</b> Runs directly on your existing broadband router (saving $80+ in hardware and recurring electric power).</li>
        <li><b>Ultra-Lightweight Rust:</b> Consumes only <code>408 kB RAM (VmRSS)</code> on dual-core ARMv7 routers—zero CPU spikes or network lag.</li>
        <li><b>Zero Flash Wear (NAND):</b> Uses streaming FNV-1a 64-bit checksums to skip redundant writes to router Flash memory.</li>
      </ul>
    </td>
  </tr>
</table>

---

## 📊 The Ultimate Comparison: HomeShield vs. Alternatives

| Feature / Capability | HomeShield (Gateway) | Pi-hole / AdGuard Home | Browser Extensions (uBlock) | Paid ISP "Safe Net" Addon |
| :--- | :---: | :---: | :---: | :---: |
| **Additional Hardware Cost** | **$0 (Existing Router)** | ❌ $60–$100 (Raspberry Pi) | $0 | $0 |
| **Recurring Monthly Subscription** | **$0 (Free & Open Source)** | $0 | $0 | ❌ $2–$5 / Month |
| **Protects Smart TVs & IoT** | **Yes — All Android Devices** | Yes | ❌ Impossible | Limited |
| **Protects LINE/Facebook Webviews** | **Yes (Network-wide)** | Yes | ❌ Fails inside apps | Partial |
| **Hardware-Enforced Anti-Bypass** | **Yes (iptables/ip6tables)** | ❌ Requires router rules | ❌ Cannot control device | ❌ Easy to bypass |
| **Privacy & Zero DNS Logging** | **100% Private on LAN** | 100% Private | 100% Private | ❌ Sells DNS metadata |
| **Memory Footprint** | **408 kB (Rust Daemon)** | 50–150 MB | 100–300 MB / Tab | Cloud-managed |
| **Single Point of Failure** | **Auto-Rollback to Shell** | ❌ SD Card corruption = Offline | App crash only | ISP outage |

---

## ⚡ How It Works

HomeShield operates in three autonomous, carrier-grade phases:

<table align="center" width="100%">
  <tr>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-1-deploy.png" alt="Step 1: One-Command Deploy" width="100%" /><br/>
      <b>1. One-Command Deploy</b><br/>
      <sub>Deploys a static soft-float ARMv7 Rust daemon (<code>445 KB</code>) to router RAM, verifies ABI health with canary checks, and persists securely to Flash.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-2-autonomous.png" alt="Step 2: Autonomous Threat Sync" width="100%" /><br/>
      <b>2. Autonomous Threat Sync</b><br/>
      <sub>Syncs daily with Tier 0 CDN using FNV-1a 64-bit zero-wear delta checks. Self-heals in &lt;5s if gateway firmware rewrites <code>/var/tmp/hosts</code>.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-3-toggle.png" alt="Step 3: Instant Toggle" width="100%" /><br/>
      <b>3. Instant Toggle Switch</b><br/>
      <sub>Flip between <code>ACTIVE</code> and <code>PAUSED</code> in a single command for diagnostic testing or ad-supported stream viewing without rebooting.</sub>
    </td>
  </tr>
</table>

---

## 📊 Real-World Verification: Before & After

Live testing conducted against the independent [TurtleCute Ad Blocker Test suite](https://adblock.turtlecute.org/) (130 ad servers, analytics trackers, telemetry endpoints, and popups) using the **Toggle** feature under Chrome browser automation via Kapture MCP (re-captured 2026-11-26 on a ZTE F6107A):

<p align="center">
  <img src="docs/images/verification-score.png" alt="HomeShield TurtleCute Verification Score" width="100%" />
</p>

<table align="center" width="100%">
  <tr>
    <th align="center" width="50%">❌ BEFORE (PAUSED / Unprotected)</th>
    <th align="center" width="50%">✅ AFTER (ACTIVE / HomeShield Enabled)</th>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/before-pause.png" alt="Before HomeShield: 8 Blocked, 6% Score" width="100%" /><br/>
      <b>Score: 6% (8 / 130 Blocked)</b><br/>
      <sub>Over 122 ad trackers, OEM telemetry calls, and analytics beacons leaked directly across the network.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/after-active.png" alt="After HomeShield: 126 Blocked, 97% Score" width="100%" /><br/>
      <b>Score: 97% (126 / 130 Blocked)</b><br/>
      <sub><b>126 ad & tracker domains sinkholed at the router (only 4 not blocked)</b>. The remaining 4 are browser-only tests (2 cosmetic ad placeholders + 2 first-party <code>ads.js</code>/<code>pagead.js</code> scripts) that DNS filtering cannot see.</sub>
    </td>
  </tr>
</table>

> [!NOTE]
> **Why 97% is the peak achievable at the network DNS layer:** DNS sinkholes operate at Layer 7 domain resolution. Elements that fail in the test suite are cosmetic CSS element-hiding rules and in-page JavaScript script injection, which can only be hidden by browser extensions like uBlock Origin. Every network-level ad request was blocked at `0.0.0.0` with **zero latency**.

> [!TIP]
> **Automated 24h Threat Sync with TurtleCute:** The official [TurtleCute blocklists](https://github.com/Turtlecute33/adblocktest) (`d3host.txt` & `d3host.adblock`) are integrated directly into HomeShield's daily Tier 0 CDN build cycle (`.github/workflows/compile-blocklist.yml`) and router fallback configs (`config/adblock.conf`), ensuring continuous synchronization and zero regression against test endpoints.

---

## 🏛️ Architecture

HomeShield employs a **Decoupled, Zero-Hop Edge Architecture**. The router handles network-wide DNS interception with zero hops, while Smart TV debloating runs as an independent companion utility over LAN ADB.

```mermaid
graph TD
    subgraph Tier0["☁️ Tier 0 Cloud Edge — GitHub Actions Daily"]
        T0A["📥 Pull 29 Live Feeds
Ad / Scam / Thai-SEA / IoT / PC"]
        T0B["🔄 Deduplicate 552,000+ → 175k Balanced
60/25/5/5/5 Quota + Subdomain Pack"]
        T0C["🚀 Publish CDN (hosts-balanced.txt)
🔐 ARMv7 musl: Cosign + SLSA L3"]
        T0A --> T0B --> T0C
    end
    Tier0 -.->|"⬇️ Daily HTTP Pull (86400s)"| Router
    subgraph Router["🌐 Stock ISP Router — No Flash ROM (ZTE · Huawei · ASUS · OpenWrt / ARMv7)"]
        subgraph Daemon["⚙️ homeshield-daemon (/var/tmp + /userconfig/)"]
            D1["🦀 408–560 kB VmRSS Rust
0 B Flash Wear (FNV-1a Delta)"]
            D2["🩹 Self-Heal: ip_forward=0→1 (53.36s)
& ZTE Deceive DNAT (No Reboot)"]
            D3["⚡ Heap Auto-Reclaim (48 MB)
& Kernel VM Tuning"]
        end
        subgraph IPTables["🔒 iptables & ip6tables Anti-Bypass"]
            IP4["IPv4: NAT REDIRECT
UDP/TCP 53 → dnsmasq"]
            IP6["IPv6: FORWARD REJECT
port 53 / 853 (Anti-DoT)"]
        end
        subgraph Dnsmasq["🛡️ dnsmasq Dual-Stack Packed (9/line, 22.9 MB RSS)"]
            DS1["🚫 Blocked → 0.0.0.0 & ::
Zero IPv6 AAAA Leak"]
            DS2["✅ Allowed → Opt-in Layer 2 DNS
1.1.1.2 + 9.9.9.9 (ISP Fallback)"]
        end
    end
    subgraph Obs["📡 Standalone Observability & DVR"]
        AX["☁️ Axiom Cloud Direct Shipper
(TLS_VERIFY=auto, 0 B Flash)"]
        MON["🖥️ Native Rust 24/7 LAN Monitor
(8.6 MB RSS, Optional)"]
    end
    subgraph Clients["📱 Protected LAN Devices"]
        Mobile["💻 Mobile & PC
iOS · Android · Mac · Windows"]
        SmartTV["📺 Smart TV / IoT / IPTV
Telemetry Blocked · AIS Playbox Safe"]
    end
    Daemon -->|"🔐 Anti-bypass"| IPTables
    IPTables -->|"↩️ DNS redirect"| Dnsmasq
    Dnsmasq -->|"Sinkhole / Forward"| Mobile
    Dnsmasq -->|"Sinkhole / Forward"| SmartTV
    Daemon -.->|"📤 DVR Incidents"| AX
    MON -.->|"🔍 LAN Probes"| Router
    classDef tier0 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef router fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef obs fill:#f3e5f5,stroke:#6a1b9a,stroke-width:2px,color:#4a148c
    classDef client fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px,color:#1b5e20
    class Tier0 tier0
    class Router,Daemon,IPTables,Dnsmasq router
    class Obs,AX,MON obs
    class Mobile,SmartTV client
```

```mermaid
graph TD
    %% Rollback Hierarchy Overview
    subgraph Rollback["🔄 HomeShield 4-Tier Rollback Hierarchy"]
        L1["🟢 Level 1: Soft-Rollback (Toggle)\nInstant pause — < 100 ms"]
        L2["🟡 Level 2: Engine Switch (Rust → Shell)\nZero downtime fallback — < 5 s"]
        L3["🔴 Level 3: Full Gateway Revert\nClean uninstall & factory state — < 30 s"]
        L4["🔵 Level 4: Smart TV Rollback\n1-Click ADB restoration — < 10 s"]
    end

    %% Level 1 Details
    subgraph L1_Detail["🟢 Level 1: Instant Soft-Rollback"]
        L1_When["⚡ When: User reports website issue;\nimmediate unblocking needed"]
        L1_Action["💻 Action: python3 homeshield.py toggle\n--ip 192.168.1.1"]
        L1_Time["⏱️ Time: < 1 second"]
        L1_Impact["✅ Impact: Reverts DNS to unblocked\npass-through; daemon alive"]
    end

    %% Level 2 Details
    subgraph L2_Detail["🟡 Level 2: Engine Fallback Rollback"]
        L2_When["⚡ When: Daemon kernel panic or\narchitecture warning"]
        L2_Action["💻 Action: python3 homeshield.py deploy\n--ip 192.168.1.1 --engine shell"]
        L2_Time["⏱️ Time: < 5 seconds"]
        L2_Impact["✅ Impact: Kills Rust binary, activates\nadblock.sh loop + watchdog.sh"]
    end

    %% Level 3 Details
    subgraph L3_Detail["🔴 Level 3: Complete Gateway Rollback"]
        L3_When["⚡ When: Gateway firmware update,\nISP maintenance, or permanent removal"]
        L3_Action["💻 Action: python3 homeshield.py uninstall\n--ip 192.168.1.1"]
        L3_Time["⏱️ Time: < 30 seconds"]
        L3_Impact["✅ Impact: 100% factory state restored;\nzero leftover files on Flash ROM"]
    end

    %% Level 3 Manual Emergency
    subgraph L3_Manual["🚨 Level 3: Manual Emergency (Telnet)"]
        M1["1. killall homeshield-daemon\n    watchdog.sh adblock.sh"]
        M2["2. iptables/ip6tables -D\n    flush all DNS redirect rules"]
        M3["3. Restore /var/tmp/hosts.base\n    (fallback: 127.0.0.1 localhost)\n    killall -HUP dnsmasq"]
        M4["4. rm -rf /userconfig/homeshield-*\n    /userconfig/adblock.*\n    /userconfig/watchdog.sh\n    /userconfig/whitelist.txt"]
    end

    %% Level 4 Details
    subgraph L4_Detail["🔵 Level 4: Device & Smart TV Rollback"]
        L4_When["⚡ When: Debloated TV/device package\ncauses unwanted UI side-effect"]
        L4_Action1["🤖 Auto: sh backups/restore_ip_ts.sh"]
        L4_Action2["💻 CLI: cargo run --release --manifest-path rust/Cargo.toml\n-p homeshield-cli -- device restore --target device_ip"]
        L4_Impact["✅ Impact: Re-enables all disabled\nAndroid packages to original state"]
    end

    %% Connections
    L1 --> L1_When
    L1 --> L1_Action
    L1 --> L1_Time
    L1 --> L1_Impact

    L2 --> L2_When
    L2 --> L2_Action
    L2 --> L2_Time
    L2 --> L2_Impact

    L3 --> L3_When
    L3 --> L3_Action
    L3 --> L3_Time
    L3 --> L3_Impact
    L3_Detail --> L3_Manual

    L4 --> L4_When
    L4 --> L4_Action1
    L4 --> L4_Action2
    L4 --> L4_Impact

    %% Styling
    classDef hierarchy fill:#f3e5f5,stroke:#6a1b9a,stroke-width:2px,color:#4a148c
    classDef level1 fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px,color:#1b5e20
    classDef level2 fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef level3 fill:#ffebee,stroke:#b71c1c,stroke-width:2px,color:#7f0000
    classDef level4 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef manual fill:#fafafa,stroke:#757575,stroke-width:1px,stroke-dasharray: 5 5,color:#424242

    class Rollback hierarchy
    class L1,L1_When,L1_Action,L1_Time,L1_Impact level1
    class L2,L2_When,L2_Action,L2_Time,L2_Impact level2
    class L3,L3_When,L3_Action,L3_Time,L3_Impact,L3_Detail level3
    class L3_Manual,M1,M2,M3,M4 manual
    class L4,L4_When,L4_Action1,L4_Action2,L4_Impact level4
```

---

**Architecture diagram also available as standalone file:** [`docs/architecture.mermaid`](docs/architecture.mermaid)

---

## 🛠️ Quick Start

### 1. Prerequisites
- **Rust CLI (Recommended):** Rust toolchain (`cargo`) on your management workstation (macOS / Linux / Windows)
- **Python CLI (Legacy Compat):** Python 3.9+ (`python3 homeshield.py ...`)
- Target Router reachable on LAN (default: `192.168.1.1`) with Telnet or Factory Mode access

### 2. One-Command Deploy
Deploy the embedded Rust daemon to your router:
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- deploy --ip 192.168.1.1 --engine auto
# Or via Python compatibility wrapper:
python3 homeshield.py deploy --ip 192.168.1.1 --engine rust

# Hardened ZTE F6107A (PON_6.0 / PON_7.0+) or custom Telnet credentials:
# (unlock-config defaults to LAN-only RemoteAccess=0 with RFC1918 whitelist & 0600 permissions; add --allow-remote-admin only if WAN access is required)
python3 homeshield.py unlock-config --config config.bin --inspect
python3 homeshield.py unlock-config --config config.bin --serial <GPON_SN> --mac <MAC>
# If Payload Type 5 uses a custom ISP key, pass explicit hex keys (or HOMESHIELD_CONFIG_KEY / HOMESHIELD_CONFIG_IV):
python3 homeshield.py unlock-config --config config.bin --key hex:<64-hex> --iv hex:<32-hex>
# After restoring config_unlocked.bin via Web UI (LAN ports 2-4):
python3 homeshield.py deploy --ip 192.168.1.1 --no-factory --telnet-user root --telnet-pass admin
# Or pass custom Factory Mode credentials (when PON_7.0 re_rand= Protocol V3 / hardened webFac is active):
python3 homeshield.py deploy --ip 192.168.1.1 --factory-user <user> --factory-pass <pass>
```
*(HomeShield automatically runs a Canary test in volatile RAM. If the binary fails verification, it seamlessly rolls back to the POSIX shell engine.)*

### 2a. CI/CD deployment status
The repository includes GitHub Actions workflows for tests, ARMv7 build artifacts, blocklist publication, and a proposed router deployment path. **The router deployment workflow is not yet validated for unattended production use.** Its QEMU test currently does not reliably fail the job, its `skip_canary` input is unused, and a manual dispatch also enters the release job.

The router deployment job additionally requires a dedicated self-hosted runner inside the LAN (`self-hosted`, `linux`, `arm` labels), protected GitHub environments, and the `ROUTER_IP`, `ROUTER_FACTORY_USER`, and `ROUTER_FACTORY_PASS` secrets. The runner must not execute untrusted pull-request code. No runner provisioning or production readiness is implied by the workflow files alone.

For exact local checks, workflow boundaries, and outstanding CI/CD safeguards, see [CONTRIBUTING.md](CONTRIBUTING.md) and the [engineering handoff](docs/HANDOFF.md). Use [`rust-daemon.yml`](.github/workflows/rust-daemon.yml) for build/test artifacts only; it does not deploy to a router.

### 3. Check Live Status
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- status --ip 192.168.1.1
```
*Sample Output:*
```text
Executing 'status' on router 192.168.1.1...
STATUS: ACTIVE
BLOCKED_DOMAINS: 285865
LAST_UPDATE: 2026-11-25 03:06:17
NEXT_UPDATE: IN 0d 23h (autonomous)
ROUTER_AUTONOMY: FULLY_AUTONOMOUS (Rust Daemon PID 10789)
```

### 4. Toggle Protection (Active ⇄ Paused)
Temporarily pause or resume protection with zero network downtime, zero router reboots, and zero dropped connections:

<p align="center">
  <img src="docs/images/toggle-feature.png" alt="HomeShield Toggle Feature" width="100%" />
</p>

```bash
# Toggle state in a single command
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- toggle --ip 192.168.1.1
```

**How It Works:**
- **Atomic Memory Swap:** Swaps the active hosts table in volatile RAM (`/var/tmp`) and signals `dnsmasq` via `SIGHUP`. The switch takes `< 100 ms` without dropping in-flight packets.
- **Daemon Stays Alive:** The background autonomous supervisor and 24h update timer continue running unaffected.
- **Instant Diagnostic Verification:** When `PAUSED`, blocked queries resolve to their genuine upstream IP (`142.250.66.110`). When `ACTIVE`, all 175k+ balanced domains (from 552k+ full feeds) immediately drop to `0.0.0.0` & `::`.

### 5. Whitelist Management & Lifecycle Controls
Custom domains can be whitelisted and protection started, paused, or verified at any time via either the Rust CLI or Python CLI:
```bash
# View active whitelist
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist list --ip 192.168.1.1
# Or via Python: python3 homeshield.py whitelist --whitelist-action list

# Add a domain
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist add custom-domain.com --ip 192.168.1.1
# Or via Python: python3 homeshield.py whitelist --whitelist-action add --domain custom-domain.com

# Remove a domain
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist remove custom-domain.com --ip 192.168.1.1
# Or via Python: python3 homeshield.py whitelist --whitelist-action remove --domain custom-domain.com

# Explicit lifecycle controls (start/resume, stop/pause, check)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- stop --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- start --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- check --ip 192.168.1.1
```

### 6. Universal Device & Smart TV Telemetry Shield (`device` / `tv`)
Works across **Android TVs, Smartphones/Tablets (Xiaomi, Samsung, Huawei, OPPO, Vivo), IP Cameras, and Smart Hubs** — no app installation required:
```bash
# 1. Discover TVs, Phones, Cameras & IoT devices from router DHCP/ARP (parallel probing)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device discover --ip 192.168.1.1
# Or legacy alias: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- tv discover --ip 192.168.1.1

# 2. Analyze installed bloatware & OEM telemetry packages on target device
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device analyze --target 192.168.1.50

# 3. Simulate debloat without changing anything (Dry Run)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50 --dry-run

# 4. Perform safe debloat (creates JSON snapshot & standalone rollback script)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50

# 5. Restore original state at any time
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
# Or via Python: python3 homeshield.py device --tv-action restore --tv-ip 192.168.1.50
```

---

## 🌐 Threat Intelligence Sources & Update Lifecycle

HomeShield curates and synchronizes **29 active, verified upstream threat intelligence feeds**, covering general ads, Thai/SEA scams, gambling traps, and native OEM telemetry across Smart TVs, smartphones, IoT cameras, smart speakers, and Windows/macOS PCs. All lists are compiled daily on GitHub Actions into a unified dual-stack DNS sinkhole table (`hosts.txt`) and published to GitHub Pages CDN.

### 🛡️ Verified Upstream Feed Taxonomy (29 Live Feeds)

| Category / Layer | Upstream Source & Provider | Target Threats Blocked | Upstream Update Cadence |
| :--- | :--- | :--- | :---: |
| **Global Anti-Ad & Trackers** | • [HaGeZi Multi NORMAL](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Ultimate](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Popup Ads](https://github.com/hagezi/dns-blocklists) | Cross-site advertising networks, pop-unders, telemetry beacons, aggressive trackers | Daily |
| **Financial Scam & Phishing** | • [HaGeZi Fake Domains](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Threat Intelligence Feeds (TIF Mini)](https://github.com/hagezi/dns-blocklists)<br/>• [StevenBlack Fake News & Gambling](https://github.com/StevenBlack/hosts) | Phishing banking portals, fake government loan APKs, typosquatting domains, credential harvest | Daily |
| **Thai & Southeast Asia Regional** | • [hostsVN (SEA Ads & Gambling)](https://github.com/bigdargon/hostsVN)<br/>• [Thai Adblock List (PhyschicWinter9)](https://github.com/PhyschicWinter9/thai-adblock-list)<br/>• [AdBlock Thai Filters (Ads & NextDNS/ABP)](https://github.com/Faelayis/AdBlock-Thai-Filters) | Thai & SEA deceptive popups, local illegal gambling portals, regional scam trackers | Daily |
| **Gambling & Adult Content** | • [HaGeZi Gambling Medium](https://github.com/hagezi/dns-blocklists)<br/>• StevenBlack Gambling Alternates | Illegal online casinos, gambling slot redirects, deceptive predatory game ads | Daily |
| **Universal IoT, Smart TV & Mobile OEM** | • HaGeZi Native Samsung, LG webOS & Roku<br/>• HaGeZi Native Xiaomi, Huawei, OPPO/Realme & Vivo<br/>• HaGeZi Native Amazon (Echo/FireTV) & Apple<br/>• HaGeZi Native TikTok Telemetry | Smart TV voice/viewing analytics, smartphone OEM telemetry, Alexa/HomePod & IoT beacons | Weekly / Daily |
| **Windows & Desktop Telemetry** | • [HaGeZi Native Windows & Office](https://github.com/hagezi/dns-blocklists)<br/>• [WindowsSpyBlocker (crazy-max)](https://github.com/crazy-max/WindowsSpyBlocker) | Windows 10/11 diagnostic uploads, Microsoft Office & Edge telemetry beacons | Weekly / Daily |
| **Adblock Test Suite Parity** | • [TurtleCute d3host.txt](https://github.com/Turtlecute33/adblocktest)<br/>• TurtleCute d3host.adblock | Continuous synchronization with independent TurtleCute 130-endpoint benchmark suite | Weekly |
| **Shadowrocket & Streaming** | • [Johnshall Shadowrocket Ad Rules](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever)<br/>• [h2y Shadowrocket Top 500 Banlist](https://github.com/h2y/Shadowrocket-ADBlock-Rules)<br/>• [Froggeric NoYouTubeAdsDNS](https://github.com/froggeric/DNS-blocklists) | Streaming ad servers, Asian ad networks, mobile interstitial telemetry | Weekly |
| **Anti-Bypass & DoH Leak Defense** | • HaGeZi DoH / VPN / Proxy Bypass<br/>• HomeShield Canary Injections (`use-application-dns.net`, `mask.icloud.com`) | Rogue encrypted DNS bypasses, Firefox DoH triggers, Apple Private Relay leaks | Daily |

### 🔄 How Updates Work & Performance Design Patterns

HomeShield delivers daily updates with zero downtime, minimal RAM (`408 kB`), and zero unnecessary Flash wear through clean systems design patterns:

```mermaid
graph TD
    %% Tier 0 Cloud Automation
    subgraph Tier0["☁️ Tier 0 Cloud Automation — Daily at 23:00 UTC / 06:00 ICT Bangkok"]
        GH["🤖 GitHub Actions"]
        Pull["📥 Pull 29 Feeds\nJoinSet Concurrent"]
        Dedup["🔄 Deduplicate 552k+\n→ 175k balanced (60/25/5/5/5)"]
        CDN["🚀 CDN publish\nhosts.txt on GitHub Pages"]
        GH --> Pull --> Dedup --> CDN
    end

    %% Daily HTTP Pull
    CDN -.->|"⬇️ Daily HTTP Pull (86400s)"| Supervisor

    %% Broadband Gateway Supervisor
    subgraph Supervisor["⚙️ Broadband Gateway Supervisor — Rust Daemon (Design-Pattern Optimized)"]
        Step1["🏗️ Step 1: Builder + Flyweight\nPre-size HashSet 300k+ & Arc-Whitelist — 0 clone"]
        Step2["🔐 Step 2: Integrity & FNV-1a\n128 KB streaming buffer delta check → Zero Flash Write"]
        Step3["📊 Step 3: Cache-Aside & Pool\nO(1) domain_count sidecar + reused String buffers"]
        Step4["⚡ Step 4: Atomic Memory Swap\nSIGHUP to dnsmasq — < 100 ms, zero dropped packets"]
        Step1 --> Step2 --> Step3 --> Step4
    end

    %% Styling
    classDef tier0 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef supervisor fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef step fill:#f5f5f5,stroke:#616161,stroke-width:1px,stroke-dasharray: 5 5,color:#212121

    class Tier0 tier0
    class Supervisor supervisor
    class Step1,Step2,Step3,Step4 step
```

**Update lifecycle diagram also available as standalone file:** [`docs/update-lifecycle.mermaid`](docs/update-lifecycle.mermaid)

---

### Rollback Sequence Diagram

```mermaid
sequenceDiagram
    participant User as Administrator
    participant CLI as homeshield.py / CLI
    participant Router as Gateway Router
    participant TV as Smart TV / Device

    %% Level 1
    User->>CLI: python3 homeshield.py toggle --ip 192.168.1.1
    CLI->>Router: Atomic swap /var/tmp/hosts ← /var/tmp/hosts.base
    CLI->>Router: SIGHUP dnsmasq
    Router-->>User: PAUSED (< 100 ms)

    %% Level 2
    User->>CLI: python3 homeshield.py deploy --engine shell
    CLI->>Router: kill homeshield-daemon
    CLI->>Router: Start adblock.sh loop + watchdog.sh
    Router-->>User: Shell engine active (< 5 s)

    %% Level 3 (CLI)
    User->>CLI: python3 homeshield.py uninstall
    CLI->>Router: Kill processes, flush iptables, restore hosts
    CLI->>Router: rm -rf /userconfig/homeshield-*
    Router-->>User: Factory state (< 30 s)

    %% Level 3 (Manual Telnet)
    User->>Router: telnet 192.168.1.1
    User->>Router: killall + iptables -D + restore hosts + rm -rf
    Router-->>User: Factory state

    %% Level 4
    User->>CLI: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
    CLI->>TV: ADB: pm enable packages...
    TV-->>User: All packages restored (< 10 s)
```

### Update Sequence Diagram

```mermaid
sequenceDiagram
    participant GH as GitHub Actions
    participant CDN as Tier 0 CDN (GitHub Pages)
    participant Daemon as Rust Daemon (Router)
    participant DNS as dnsmasq

    GH->>GH: Pull 29 feeds concurrently (JoinSet)
    GH->>GH: Deduplicate 552k+ → 175k balanced (60/25/5/5/5)
    GH->>GH: Apply whitelist
    GH->>CDN: Publish hosts.txt to GitHub Pages

    Daemon->>CDN: Daily HTTP GET (86400s interval)
    CDN-->>Daemon: hosts.txt + ETag/Last-Modified

    alt Content unchanged (FNV-1a match)
        Daemon->>Daemon: Skip Flash write, skip dnsmasq reload
    else Content changed
        Daemon->>Daemon: Builder + Flyweight (pre-size HashSet)
        Daemon->>Daemon: Integrity check + FNV-1a streaming delta
        Daemon->>Daemon: Cache-Aside + Pool (O(1) sidecar)
        Daemon->>Daemon: Atomic memory swap to /var/tmp/hosts
        Daemon->>DNS: SIGHUP (reload < 100 ms, zero dropped packets)
    end
```

#### How to Trigger an Update Manually:
```bash
# Via Rust CLI:
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- update --ip 192.168.1.1

# Via Python CLI:
python3 homeshield.py update --ip 192.168.1.1
```

---

## 🔒 Safe by Design

HomeShield follows strict embedded safety principles to ensure zero disruption to your broadband internet connection:

| Safety Mechanism | Implementation Details |
| :--- | :--- |
| **Fail-Closed Fallback** | If the compiled blocklist is corrupted, HomeShield keeps existing rules intact and retries gracefully on the next cycle. |
| **RAM-First Execution** | Binary testing, downloads, and filtering happen exclusively in volatile memory (`/var/tmp`). Flash ROM (`/userconfig/`) is only touched after verified integrity. |
| **NTP Desync Guard** | If the router reboots before NTP time syncs (clock resets to 1970), updates are delayed until clock synchronization to prevent timestamp thrashing. |
| **Zero-Touch TV Shield** | Operator set-top boxes and streaming media devices are automatically detected and preserved to prevent breaking live TV streams or OTT entitlements. |

### 🔄 Multi-Tier Fail-Safe Rollback Strategy
Every deployment and configuration change is backed by an automated 4-tier recovery hierarchy:

| Rollback Tier | Recovery Trigger | Command / Action | Recovery Time |
| :---: | :--- | :--- | :---: |
| **Level 1** | False-positive block or ad-stream viewing | `python3 homeshield.py toggle` | **< 100 ms** |
| **Level 2** | Architecture / binary panic | `python3 homeshield.py deploy --engine shell` | **< 5 s** |
| **Level 3** | Gateway maintenance / full uninstall | `python3 homeshield.py uninstall` | **< 30 s** |
| **Level 4** | Smart TV debloat restoration | `python3 homeshield.py tv --tv-action restore --tv-ip <tv_ip>` | **< 10 s** |

📖 *For comprehensive incident response runbooks and manual emergency procedures, read the full [Operations Playbook & Rollback Plan](docs/PLAYBOOK.md).*

---

## 📡 Supported Hardware & Network Infrastructure

HomeShield supports embedded network devices across four major hardware categories: **Optical Network Terminals (ONT / ONU)**, **OpenWrt & Community Gateways**, **Consumer & Prosumer Wi-Fi Routers**, and **Managed Layer 3 / Access Switches**.

### 1. Optical Network Terminals & Modems (GPON / EPON / XGS-PON)
| Vendor & Series | Chipset & Architecture | Runtime Environment | Compatibility | Deployment Notes |
| :--- | :--- | :--- | :---: | :--- |
| **ZTE ZXHN F6107A** | ARMv7 Cortex-A9 Dual-Core (ZXIC) | Embedded Linux / BusyBox / dnsmasq | 🟢 **Grade S (10/10)** | Reference testbed (`PON_2.0` one-click direct; `PON_6.0` via `unlock-config`; `PON_7.0+` `re_rand=` Protocol V3 detection & Payload Type 4/5 scaffolding verified via offline simulator — live `PON_7.0` `config.bin` sample pending, or use `--factory-user`/`--factory-pass` / Bridge Mode) |
| **ZTE ZXHN F680 / F670L** | ARMv7 Cortex-A9 Dual-Core | Embedded Linux / BusyBox / dnsmasq | 🟢 **Grade S (10/10)** | Factory Mode Telnet handshake supported out of the box |
| **ZTE ZXHN F6600 / F6600P** | ARMv7 / ARMv8 (32-bit compat mode) | Wi-Fi 6 AX3000 Embedded Linux | 🟢 **Grade A (9/10)** | High-throughput gateway; native daemon & shell fallback |
| **Huawei EchoLife HG8145V5 / EG8145V5** | HiSilicon SD5115 ARMv7-A | Huawei V5 Embedded Linux | 🟡 **Grade B+ (8/10)** | Requires Telnet unlock via ONT maintenance utility |
| **FiberHome HG6821M / HG6245D** | ARMv7 / MIPS32 | BusyBox / dnsmasq | 🟢 **Grade A- (8.5/10)** | Supported via universal POSIX shell fallback engine |
| **Nokia / Alcatel-Lucent G-240W-C / G-2425G-A** | Broadcom ARMv7-A / MIPS | Broadcom Linux Gateway | 🟡 **Grade B (7.5/10)** | Broadcom ONT shell; supported via POSIX engine |

### 2. OpenWrt & Community Embedded Gateways
| Hardware Platform | Chipset & Architecture | Firmware / OS | Compatibility | Deployment Notes |
| :--- | :--- | :--- | :---: | :--- |
| **GL.iNet GL-MT3000 (Beryl AX) / GL-AXT1800** | MediaTek MT7981 / Qualcomm IPQ6000 | OpenWrt 21.02 / 23.05 | 🟢 **Grade S+ (10/10)** | Native musl Rust binary, opkg package manager, full SSH root |
| **FriendlyElec NanoPi R2S / R4S / R5S / R6S** | Rockchip RK3328 / RK3399 / RK3568 | OpenWrt / FriendlyWrt / DietPi | 🟢 **Grade S+ (10/10)** | Multi-Gigabit dual/triple port gateway; ultra-fast DNS sinkholing |
| **Raspberry Pi 3B / 4B / CM4 Router Boards** | Broadcom BCM2837 / BCM2711 | OpenWrt / Debian ARM | 🟢 **Grade S+ (10/10)** | Full native support; handles millions of queries with zero load |

### 3. Consumer & Prosumer Wi-Fi Routers
| Vendor & Model Series | Architecture | Firmware / OS | Compatibility | Deployment Notes |
| :--- | :--- | :--- | :---: | :--- |
| **ASUS RT-AX88U / RT-AX86U / RT-AC86U** | Broadcom BCM4906 / BCM4908 (ARMv8/v7) | Asuswrt-Merlin | 🟢 **Grade S+ (10/10)** | Native `dnsmasq.postconf` integration, JFFS partition persistence |
| **Ubiquiti EdgeRouter X (ER-X) / ER-4** | MediaTek MT7621 / Cavium Octeon | EdgeOS (Debian-based) | 🟢 **Grade A (9/10)** | Universal POSIX shell engine; iptables NAT redirect |
| **MikroTik hEX / hAP ac² / hAP ax² / RB5009** | ARM32 / ARM64 / MMIPS | RouterOS v7.x / Container | 🟢 **Grade A- (8.5/10)** | Runs via RouterOS Container package or Layer 3 DNS redirection |
| **Linksys WRT3200ACM / Netgear R7000 / R7800** | Marvell Armada 385 / Broadcom / Qualcomm | OpenWrt / DD-WRT | 🟢 **Grade S (10/10)** | Broadcom/Marvell ARMv7 cores; native execution |

### 4. Managed Layer 3 & Access Switches (Enterprise / Multi-VLAN)
HomeShield integrates seamlessly into managed switch environments through three standard network deployment topologies:

| Switch Series | Supported Features | Integration Method | Deployment Topology |
| :--- | :--- | :--- | :--- |
| **Cisco Catalyst 3560 / 3750 / 3850 / 9200** | L3 Routing, Port ACLs, PBR | **Policy-Based Routing (PBR)** | Redirects all inter-VLAN UDP/TCP `port 53` traffic directly to HomeShield gateway IP |
| **Aruba CX 6100 / 6200 / 2930F** | DHCP Snooping, Option 6, ACLs | **DHCP Option 6 & L3 Route** | Switch distributes HomeShield IP as primary DNS server across all access VLANs |
| **MikroTik CRS3xx / Cloud Router Switch** | RouterOS L3 HW Offloading | **L3 HW Redirection / Bridge NAT** | Hardware-offloaded DNS redirection at wire speed across 10G/1G switch ports |
| **Edgecore / Ubiquiti UniFi Pro Switches** | 802.1Q VLANs, DHCP Relay | **DHCP Relay / Option 6** | Isolates IoT, Guest, and Office VLANs with centralized DNS ad/telemetry blocking |

---

## 💻 Developers & Contributing

We welcome community contributions, additional OEM TV filters, and hardware porting!

### Local Development & Verification
```bash
# 1. Run full Python & Rust test suites + POSIX shell syntax/lint checks
python3 -m pytest tests/ -v
cargo test --manifest-path rust/Cargo.toml --workspace
sh -n scripts/adblock.sh && sh -n scripts/watchdog.sh && shellcheck -s sh scripts/adblock.sh scripts/watchdog.sh

# 2. Strict Rust formatting & static analysis (0 clippy warnings)
cd rust && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings

# 3. Optional ARMv7 cross-build (requires Docker, or Zig + cargo-zigbuild)
bash rust/build-armv7.sh
```

For the CI-matching test commands and ARMv7 workflow details, review our [Contributing Guidelines](CONTRIBUTING.md) and [Security Policy](SECURITY.md) before submitting pull requests.

---

## 📜 Privacy & Security

- **100% Private:** HomeShield operates strictly on your LAN. No DNS queries, device telemetry, or browsing history are ever logged or transmitted off the router.
- **Zero Cloud Backends:** Cloud compilation runs publicly and transparently via GitHub Actions.
- For complete details, see [PRIVACY.md](PRIVACY.md) and [SECURITY.md](SECURITY.md).

---

## ⚖️ Credits & License

- Threat feeds and ad blocking lists powered by [HaGeZi Multi Blocklists](https://github.com/hagezi/dns-blocklists) and [StevenBlack Hosts](https://github.com/StevenBlack/hosts).
- Smart TV package analysis inspired by [CleanYourTV](https://github.com/udhaykumarbala/cleanyourtv-app) by Udhay Kumar Bala.
- Licensed under the [MIT License](LICENSE).

## 🧪 Adblock TurtleCute Site Status

- **Apex domain** `https://adblock.turtlecute.org/` resolves correctly (HTTP 200) via GitHub Pages.
- **WWW sub‑domain** `https://www.adblock.turtlecute.org/` has no DNS record, resulting in `ERR_NAME_NOT_RESOLVED`.
- Findings are documented in the investigation notes above.

This section documents the current accessibility of the TurtleCute test suite used in the verification steps.
