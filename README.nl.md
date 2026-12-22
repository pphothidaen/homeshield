<!--
Dutch translation of HomeShield README (machine-translated).
-->
<div align="center">
 <img src="docs/images/banner-3-steps.png" alt="HomeShield Banner" width="100%" />
</div>

# 🛡️ HomeShield
### Autonome Edge Cyber-Shield & Anti-Scam Gateway voor Thuisnetwerken

[![Release](https://img.shields.io/badge/version-v1.5.0-blue.svg?style=flat-square)](CHANGELOG.md)
[![Rust](https://img.shields.io/badge/rust-embedded_armv7-orange.svg?style=flat-square&logo=rust)](rust/)
[![Threats Blocked](https://img.shields.io/badge/threats_blocked-552%2C000+-brightgreen.svg?style=flat-square)](https://pphothidaen.github.io/homeshield/hosts.txt)
[![Memory](https://img.shields.io/badge/RAM_RSS-408_kB-success.svg?style=flat-square)](rust/crates/daemon/)
[![Flash Wear](https://img.shields.io/badge/Flash_Wear-Zero--Wear_Delta-purple.svg?style=flat-square)](rust/crates/daemon/src/engine.rs)
[![Rollback](https://img.shields.io/badge/Rollback-4--Tier_Fail--Safe-red.svg?style=flat-square)](docs/PLAYBOOK.md)
[![License](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](LICENSE)
[![Blocklists](https://img.shields.io/badge/blocklists-29_live_feeds-brightgreen.svg?style=flat-square)](config/adblock.conf)

<p align="center">
  <b>Volledige bescherming tegen financiële scammers, nep APK's, malvertising, gokkansen en Smart TV-spyware — direct uitgevoerd op standaard broadband routers zonder extra hardware.</b>
</p>

[Why HomeShield?](#why-homeshield) • [4 Security Pillars](#4-core-security-pillars) • [Comparison](#the-ultimate-comparison-homeshield-vs-alternatives) • [Before & After (97%)](#real-world-verification-before--after) • [Architecture](#architecture) • [Quick Start](#quick-start) • [Blocklist Sources & Updates](#threat-intelligence-sources--update-lifecycle) • [Playbook & Rollback](docs/PLAYBOOK.md) • [Appendix](docs/APPENDIX.md)

<p align="center">
  🌐 <b>Talen:</b> <a href="README.md">English</a> | Nederlands (Dutch) | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.uz.md">Özbekcha (Uzbek)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.ar.md">العربية (Arabic)</a>
</p>
---

> [!TIP]
> ### ✨ Hoogtepunten — Nieuwste release `v1.5.0` ([CHANGELOG](CHANGELOG.md))
> * **Standalone Router Performance Pack (`v1.5.0`):** Added Single-Stack Packed Hosts (`HOSTS_DUAL_STACK=0`, `HOSTS_PACK_SIZE=9` — ~62% smaller tmpfs & ~50% lower `dnsmasq` RAM), Kernel VM tuning (`min_free_kbytes=4096`, `vfs_cache_pressure=150`), opt-in Layer 2 Security DNS (`1.1.1.2` + `9.9.9.9` with ISP fallback), `dnsmasq` heap auto-reclaim (`48 MB`), and zero-ROM-overhead Router -> Axiom direct incident shipping.
> * **RAM-stabiliteit, 60/25/5/5/5-quotum & Rust Recorder (`v1.4.3`):** Standaardprofiel gewijzigd naar `hosts-balanced.txt` (175k domeinen) met `MEM_GUARD` 20/30 MB (`MemFree` 3,3 → 37,8 MB, `/var` 59% → 16% op ZTE F6107A), 60/25/5/5/5-risicoquotum + subdomeincompressie en Rust DVR `IncidentRecorder` + 72u LAN-monitor.
> * **PON 7.0-compatibiliteit:** Factory Mode Protocol V3 (`re_rand=`), een offline HTTP-simulator, BusyBox-promptdetectie en duidelijkere cryptodiagnostiek. Validatie op echte PON 7.0-hardware staat nog open.
> * **Veiligere ARMv7-releases en routerdeploys:** CI geeft QEMU-testfouten door, maakt GitHub Releases alleen voor `v*`-tags en beschermt optionele routerdeploys met vertrouwde refs en canary-goedkeuring.
> * **Onafhankelijk herstel van LAN-forwarding:** Shell- en Rust-supervisors herstellen `ip_forward=1` wanneer de waarde precies `0` is, onafhankelijk van WAN-status, met terugleescontrole en `DRY_RUN`-/Kill-Switch-beveiliging. Herstel van vastgelopen ZTE Deceive is live zonder herstart bevestigd.
> * **Releasebeveiliging en governance:** Minimale workflowrechten toegevoegd, vaste router-`admin`-fallback verwijderd en DoD/tagpush-controles plus een Stop-hook voor open Code Scanning-meldingen ingesteld.
> * **Release-highlights in alle talen:** Alle 16 README's vatten de huidige release samen; een synchronisatiehook controleert badges, highlights, Appendix en Handoff tegen `CHANGELOG.md`.

---

## 🏛️ Architectuur

HomeShield maakt gebruik van een **ontkoppelde Zero-Hop Edge-architectuur** — de router onderschept DNS-query's op netwerkniveau.

```mermaid
graph TD
    subgraph Tier0["☁️ Tier 0 Cloud Edge — GitHub Actions Daily"]
        T0A["📥 Pull 29 Live Feeds\nAd / Scam / Thai-SEA / IoT / PC Telemetry"]
        T0B["🔄 Deduplicate 552,000+ domains\n& apply Whitelist filter"]
        T0C["🚀 Publish to CDN\nGitHub Pages — hosts.txt"]
        T0A --> T0B --> T0C
    end
    Tier0 -.->|"⬇️ Daily HTTP Pull (86400s)"| Router
    subgraph Router["🌐 Broadband Gateway — ZTE · Huawei · ASUS · OpenWrt / ARMv7 / dnsmasq"]
        subgraph Daemon["⚙️ homeshield-daemon"]
            D1["408 kB VmRSS Rust"]
            D2["FNV-1a Flash Delta"]
            D3["5s Self-Healing"]
        end
        subgraph IPTables["🔒 iptables & ip6tables Anti-Bypass"]
            IP4["IPv4: NAT REDIRECT\nUDP/TCP 53 → dnsmasq"]
            IP6["IPv6: FORWARD REJECT\nport 53 / 853 (Anti-DoT)"]
        end
        subgraph Dnsmasq["🛡️ dnsmasq Dual-Stack Sinkhole"]
            DS1["🚫 Blocked → 0.0.0.0 & ::"]
            DS2["✅ Whitelisted → Forward to WAN"]
        end
    end
    subgraph Clients["📱 Protected Devices"]
        Mobile["💻 Mobile & PC\niOS · Android · Mac"]
        SmartTV["📺 Smart TV / Android TV\nTelemetry Blocked"]
    end
    Daemon -->|"🔐 Anti-bypass enforcement"| IPTables
    IPTables -->|"↩️ DNS redirection"| Dnsmasq
    Dnsmasq -->|"Sinkhole / Forward"| Mobile
    Dnsmasq -->|"Sinkhole / Forward"| SmartTV
    classDef tier0 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef router fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef daemon fill:#fff3e0,stroke:#ef6c00,stroke-width:1px,color:#bf360c
    classDef client fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px,color:#1b5e20
    class Tier0 tier0
    class Router router
    class Daemon,IPTables,Dnsmasq daemon
    class Mobile,SmartTV client
```

➡️ Volledige documentatie: [README.md](README.md)

