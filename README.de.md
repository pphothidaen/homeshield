<!--
German translation of HomeShield README (machine-translated).
-->
<div align="center">
 <img src="docs/images/banner-3-steps.png" alt="HomeShield Banner" width="100%" />
</div>

# 🛡️ HomeShield
### Autonomer Edge-Cyber-Shield & Anti-Scam-Gateway für Heimnetzwerke

[![Release](https://img.shields.io/badge/version-v1.5.5-blue.svg?style=flat-square)](CHANGELOG.md)
[![Rust](https://img.shields.io/badge/rust-embedded_armv7-orange.svg?style=flat-square&logo=rust)](rust/)
[![Threats Blocked](https://img.shields.io/badge/threats_blocked-552%2C000+-brightgreen.svg?style=flat-square)](https://pphothidaen.github.io/homeshield/hosts.txt)
[![Memory](https://img.shields.io/badge/RAM_RSS-408_kB-success.svg?style=flat-square)](rust/crates/daemon/)
[![Flash Wear](https://img.shields.io/badge/Flash_Wear-Zero--Wear_Delta-purple.svg?style=flat-square)](rust/crates/daemon/src/engine.rs)
[![Rollback](https://img.shields.io/badge/Rollback-4--Tier_Fail--Safe-red.svg?style=flat-square)](docs/PLAYBOOK.md)
[![License](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](LICENSE)
[![Stock Firmware](https://img.shields.io/badge/Stock_Firmware-No_Flash_ROM-teal.svg?style=flat-square)](docs/FAQ.md)
[![Blocklists](https://img.shields.io/badge/blocklists-29_live_feeds-brightgreen.svg?style=flat-square)](config/adblock.conf)

<p align="center">
  <b>Vollständiger Schutz gegen Finanzbetrüger, gefälschte Kredit-Apps, Malvertising, Glücksspirallen und Smart-TV-Spyware — direkt in Standard-Breitband-Routern ohne zusätzliche Hardware.</b>
</p>

[Why HomeShield?](#why-homeshield) • [4 Security Pillars](#4-core-security-pillars) • [Comparison](#the-ultimate-comparison-homeshield-vs-alternatives) • [Before & After (97%)](#real-world-verification-before--after) • [Architecture](#architecture) • [Quick Start](#quick-start) • [Blocklist Sources & Updates](#threat-intelligence-sources--update-lifecycle) • [Playbook & Rollback](docs/PLAYBOOK.md) • [FAQ](docs/FAQ.md) • [Appendix](docs/APPENDIX.md)

<p align="center">
  🌐 <b>Sprachen:</b> <a href="README.md">English</a> | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | <a href="README.ar.md">العربية (Arabic)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | Deutsch (German) | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a>
</p>
---

> [!TIP]
> ### ✨ Highlights — Neuestes Release `v1.5.5` ([CHANGELOG](CHANGELOG.md))
> * **Kein ROM-Flashing — Stock-Firmware-sicher:** Läuft direkt im RAM (`/var/tmp`) mit isolierten Dateien in `/userconfig/` (Systempartitionen bleiben unberührt); Deinstallation auf Werkseinstellungen in **< 30 Sekunden** (`PON_6.0` per Web-UI `config.bin`-Restore — siehe [FAQ](docs/FAQ.md)).
> * **Standalone-Router-Leistungspaket (`v1.5.x` — verifiziert auf ZTE F6107A):** Dual-Stack Packed Hosts (`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, kein IPv6-AAAA-Leak) + `hosts-balanced.txt` (175k Domains) + `dnsmasq`-Heap-Auto-Reclaim (48 MB) + Kernel-VM-Tuning senken `dnsmasq` RSS **77,7 → 22,9 MB (-71 %)**, `/var` tmpfs **59 % → 13 % (-79 %)**, Flash **77 % → 33 % (-57 %)** und erhöhen `MemAvailable` **24,7 → 97,1 MB (+3,9×)**.
> * **60/25/5/5/5-Risikoquote & Layer-2-Sicherheits-DNS:** Schweregrad-orientierte Filterung (P0 Regionale Betrugs-/Glücksspielseiten 60 %, P1 Malware/Phishing 25 %, P2 TV/IoT-Telemetrie 5 %, P3 DoH/VPN-Schutz 5 %, P4 Werbung 5 %) + Subdomain-Komprimierung + optionales Layer-2-DNS (`1.1.1.2` + `9.9.9.9` mit ISP-Fallback).
> * **100 % Autonome Router-Observability & Rust-DVR:** Direkter Router → Axiom Cloud-Versand ohne ROM-Overhead (`560 KB` RSS, `0 B` Flash-Verschleiß, HTTP 200 E2E) + nativer Rust-LAN-Monitor (`8,6 MB` RSS) + `ip_forward=0 -> 1` Selbstheilung in 53,36 s.
> * **PON-7.0-Kompatibilität:** Factory-Mode-Protokoll V3 (`re_rand=`), Offline-HTTP-Simulator, BusyBox-Prompt-Erkennung und klarere Krypto-Diagnosen. Die Prüfung auf echter PON-7.0-Hardware steht noch aus.
> * **Sichere ARMv7-Releases und Router-Deployments:** CI übernimmt QEMU-Testfehler, erstellt GitHub-Releases nur für `v*`-Tags und schützt optionale Router-Deployments durch vertrauenswürdige Referenzen und Canary-Freigabe.
> * **Unabhängige Wiederherstellung der LAN-Weiterleitung:** Shell- und Rust-Supervisor setzen `ip_forward=1`, wenn der Wert genau `0` ist, unabhängig vom WAN-Status und mit Rückleseprüfung sowie `DRY_RUN`-/Kill-Switch-Schutz. Die Wiederherstellung eines festhängenden ZTE-Deceive-Modus wurde live ohne Neustart bestätigt.
> * **Release-Sicherheit und Governance:** Eingeschränkte Workflow-Berechtigungen, Entfernung des fest codierten Router-`admin`-Fallbacks, formale DoD- und Tag-Push-Prüfungen sowie ein Stop-Hook für offene Code-Scanning-Warnungen.
> * **Release-Highlights in allen Sprachen:** Alle 16 README-Übersetzungen fassen das aktuelle Release zusammen; ein Sync-Hook prüft Badges, Highlights, Appendix und Handoff gegen `CHANGELOG.md`.
> * **Supply-Chain-Sicherheit:** Alle ARMv7-Binaries (`statically linked musl`) sind mit **Cosign Keyless Signature** und **SLSA Level 3 Build Provenance** signiert (unbeaufsichtigtes CI-Auto-Deploy wird nicht empfohlen).

| Messwert (ZTE F6107A) | v1.2.0 | v1.5.5 | Verbesserung |
| :--- | :---: | :---: | :---: |
| **`dnsmasq` RAM (RSS)** | 77.7 MB | **22.9 MB** | **-71%** |
| **`/var` tmpfs** | 59% | **13%** | **-79%** |
| **`/userconfig` Flash** | 77% | **33%** | **-57%** |
| **`MemAvailable`** | 24.7 MB | **97.1 MB** | **+3.9×** |

---

## 🏛️ Architektur

HomeShield setzt auf eine **dezentrale Zero-Hop-Edge-Architektur**. Der Router übernimmt die netzwerkweite DNS-Umleitung ohne zusätzliche Hops.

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

➡️ Vollständige Dokumentation: [README.md](README.md)

