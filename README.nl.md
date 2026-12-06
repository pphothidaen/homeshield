<!--
Dutch translation of HomeShield README (machine-translated).
-->
<div align="center">
 <img src="docs/images/banner-3-steps.png" alt="HomeShield Banner" width="100%" />
</div>

# 🛡️ HomeShield
### Autonome Edge Cyber-Shield & Anti-Scam Gateway voor Thuisnetwerken

[![Release](https://img.shields.io/badge/version-v1.3.3-blue.svg?style=flat-square)](CHANGELOG.md)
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
> ### ✨ Hoogtepunten — Nieuwste release `v1.3.3` ([CHANGELOG](CHANGELOG.md))
> * **Zelfherstellende vastgelopen Deceive-modus & LAN-herstel (live geverifieerd op ZTE F6107A):** Herstelt automatisch stille LAN-storingen waarbij WAN (`ppp0`) actief is maar ZTE-firmware `ip_forward=0` en 3 `-m devwl` DNAT-regels (`443`/`80`/`53` → `192.168.1.1`) achterlaat — live hersteld **zonder herstart** (`nat_for_if` `0 → 184` pkts, `175,004` geblokkeerde domeinen, Rust-daemon `540 KB` RSS, `77 MB` vrij RAM, `/var` `21%`).
> * **Meerregelige ZTE `DEVWL` `--line-numbers`-parser:** Zowel `scripts/watchdog.sh` als `rust/crates/daemon/src/supervisor.rs` schakelen bij geweigerde `-D <rule-spec>`-verwijdering over op een meerregelige `--line-numbers`-parser (voegt doorlopende `to:192.168.1.1`-regels samen) die aflopend verwijdert, plus een `INPUT` ICMP-fallback.
> * **`ip_forward=1`-bewaking, forensiek & herstartbeveiliging:** Behandelt `ip_forward=0` als Deceive-signaal, herstelt `1`, controleert na herstel in Rust, legt `ip_forward` vast in `/var/tmp/hs-forensics/` en combineert standaard `AUTO_REBOOT=0` (Fase 1) met optionele `AUTO_REBOOT=1` (Fase 2: na 3 opeenvolgende mislukkingen, 6 uur cooldown).
> * **Testdekking met incidentsimulaties & `v1.3.2`-basis:** `120` Python- + `87` Rust-tests geslaagd (waaronder 2 Python- + 2 Rust-simulaties van exacte ZTE-uitvoer met behoud van `DRY_RUN` en Kill Switch) — voortbouwend op `v1.3.2` met P0–P4 CDN-profielen ([`hosts-lite.txt`](https://pphothidaen.github.io/homeshield/hosts-lite.txt) / [`hosts-balanced.txt`](https://pphothidaen.github.io/homeshield/hosts-balanced.txt) / [`hosts-medium.txt`](https://pphothidaen.github.io/homeshield/hosts-medium.txt)), Direct-Flash-streaming, Memory/tmpfs Guards en Kill Switch.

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

