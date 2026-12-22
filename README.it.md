<!--
Italian translation of HomeShield README (machine-translated).
-->
<div align="center">
 <img src="docs/images/banner-3-steps.png" alt="HomeShield Banner" width="100%" />
</div>

# 🛡️ HomeShield
### Cyber-Shield Autonomo su Edge & Gateway Anti-Truffa per Reti Domestiche

[![Release](https://img.shields.io/badge/version-v1.5.0-blue.svg?style=flat-square)](CHANGELOG.md)
[![Rust](https://img.shields.io/badge/rust-embedded_armv7-orange.svg?style=flat-square&logo=rust)](rust/)
[![Threats Blocked](https://img.shields.io/badge/threats_blocked-552%2C000+-brightgreen.svg?style=flat-square)](https://pphothidaen.github.io/homeshield/hosts.txt)
[![Memory](https://img.shields.io/badge/RAM_RSS-408_kB-success.svg?style=flat-square)](rust/crates/daemon/)
[![Flash Wear](https://img.shields.io/badge/Flash_Wear-Zero--Wear_Delta-purple.svg?style=flat-square)](rust/crates/daemon/src/engine.rs)
[![Rollback](https://img.shields.io/badge/Rollback-4--Tier_Fail--Safe-red.svg?style=flat-square)](docs/PLAYBOOK.md)
[![License](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](LICENSE)
[![Blocklists](https://img.shields.io/badge/blocklists-29_live_feeds-brightgreen.svg?style=flat-square)](config/adblock.conf)

<p align="center">
  <b>Protezione completa contro truffatori finanziari, APK falsi di prestiti malevoli, malvertising, trappole di gioco e spyware Smart TV — eseguito direttamente sui router broadband standard senza hardware aggiuntivo.</b>
</p>

[Why HomeShield?](#why-homeshield) • [4 Security Pillars](#4-core-security-pillars) • [Comparison](#the-ultimate-comparison-homeshield-vs-alternatives) • [Before & After (97%)](#real-world-verification-before--after) • [Architecture](#architecture) • [Quick Start](#quick-start) • [Blocklist Sources & Updates](#threat-intelligence-sources--update-lifecycle) • [Playbook & Rollback](docs/PLAYBOOK.md) • [Appendix](docs/APPENDIX.md)

<p align="center">
  🌐 <b>Lingue:</b> <a href="README.md">English</a> | Italiano (Italian) | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.uz.md">Özbekcha (Uzbek)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.ar.md">العربية (Arabic)</a>
</p>
---

> [!TIP]
> ### ✨ Novità — Ultima release `v1.5.0` ([CHANGELOG](CHANGELOG.md))
> * **Standalone Router Performance Pack (`v1.5.0`):** Added Single-Stack Packed Hosts (`HOSTS_DUAL_STACK=0`, `HOSTS_PACK_SIZE=9` — ~62% smaller tmpfs & ~50% lower `dnsmasq` RAM), Kernel VM tuning (`min_free_kbytes=4096`, `vfs_cache_pressure=150`), opt-in Layer 2 Security DNS (`1.1.1.2` + `9.9.9.9` with ISP fallback), `dnsmasq` heap auto-reclaim (`48 MB`), and zero-ROM-overhead Router -> Axiom direct incident shipping.
> * **Stabilità RAM, Quota 60/25/5/5/5 e Registratore Rust (`v1.4.3`):** Profilo predefinito aggiornato a `hosts-balanced.txt` (175k domini) con `MEM_GUARD` 20/30 MB (`MemFree` 3,3 → 37,8 MB, `/var` 59% → 16% su ZTE F6107A), quota per gravità 60/25/5/5/5 + compressione sottodomini e `IncidentRecorder` DVR in Rust + monitor LAN 72 h.
> * **Compatibilità PON 7.0:** Aggiunti Factory Mode Protocol V3 (`re_rand=`), simulatore HTTP offline, rilevamento dei prompt BusyBox e diagnostica crittografica più chiara. La verifica su hardware PON 7.0 reale è ancora in sospeso.
> * **Release ARMv7 e deploy router più sicuri:** CI propaga gli errori dei test QEMU, crea GitHub Release solo per tag `v*` e protegge il deploy router opzionale con ref attendibili e approvazione canary.
> * **Ripristino indipendente dell'inoltro LAN:** I supervisor Shell e Rust ripristinano `ip_forward=1` quando il valore è esattamente `0`, indipendentemente dallo stato WAN, con verifica in lettura e protezioni `DRY_RUN`/Kill Switch. Il ripristino live del Deceive bloccato è stato verificato senza riavvio.
> * **Sicurezza e governance delle release:** Aggiunti permessi workflow minimi, rimosso il fallback router `admin` codificato, introdotti controlli DoD/tag push e un hook Stop per gli avvisi Code Scanning aperti.
> * **Highlights in tutte le lingue:** Tutti i 16 README riassumono la release corrente; un hook di sincronizzazione verifica badge, highlights, Appendix e Handoff rispetto a `CHANGELOG.md`.

---

## 🏛️ Architettura

HomeShield adotta un'**architettura decoupled Zero-Hop Edge** — il router gestisce l'intercettazione DNS a livello di rete.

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

➡️ Documentazione completa: [README.md](README.md)

