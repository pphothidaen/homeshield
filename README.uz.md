<!--
Uzbek translation of HomeShield README (machine-translated).
-->
<div align="center">
 <img src="docs/images/banner-3-steps.png" alt="HomeShield Banner" width="100%" />
</div>

# 🛡️ HomeShield
### Avtonom Edge Kiber-Qalqon & Uy Tarmoqlari uchun Anti-Fraud Geteyi

[![Release](https://img.shields.io/badge/version-v1.3.3-blue.svg?style=flat-square)](CHANGELOG.md)
[![Rust](https://img.shields.io/badge/rust-embedded_armv7-orange.svg?style=flat-square&logo=rust)](rust/)
[![Threats Blocked](https://img.shields.io/badge/threats_blocked-552%2C000+-brightgreen.svg?style=flat-square)](https://pphothidaen.github.io/homeshield/hosts.txt)
[![Memory](https://img.shields.io/badge/RAM_RSS-408_kB-success.svg?style=flat-square)](rust/crates/daemon/)
[![Flash Wear](https://img.shields.io/badge/Flash_Wear-Zero--Wear_Delta-purple.svg?style=flat-square)](rust/crates/daemon/src/engine.rs)
[![Rollback](https://img.shields.io/badge/Rollback-4--Tier_Fail--Safe-red.svg?style=flat-square)](docs/PLAYBOOK.md)
[![License](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](LICENSE)
[![Blocklists](https://img.shields.io/badge/blocklists-29_live_feeds-brightgreen.svg?style=flat-square)](config/adblock.conf)

<p align="center">
  <b>Moliya aldashchilardan, jaltqaruvchi kredit APK-lardan, malvertising-dan, qimor urinishlaridan va Smart TV jasoqligidan to'liq himoya — standart broadband router ichida qo'shimcha vosita yozmasdan amal qiladi.</b>
</p>

[Why HomeShield?](#why-homeshield) • [4 Security Pillars](#4-core-security-pillars) • [Comparison](#the-ultimate-comparison-homeshield-vs-alternatives) • [Before & After (97%)](#real-world-verification-before--after) • [Architecture](#architecture) • [Quick Start](#quick-start) • [Blocklist Sources & Updates](#threat-intelligence-sources--update-lifecycle) • [Playbook & Rollback](docs/PLAYBOOK.md) • [Appendix](docs/APPENDIX.md)

<p align="center">
  🌐 <b>Tillar:</b> <a href="README.md">English</a> | Özbekcha (Uzbek) | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.ar.md">العربية (Arabic)</a>
</p>
---

> [!TIP]
> ### ✨ Asosiy yangiliklar — So‘nggi reliz `v1.3.3` ([CHANGELOG](CHANGELOG.md))
> * **Qotib qolgan Deceive rejimi va LAN tiklanishini o‘z-o‘zidan davolash (ZTE F6107A’da jonli tekshirilgan):** WAN (`ppp0`) ishlab turgan, biroq ZTE proshivkasi `ip_forward=0` va 3 ta `-m devwl` DNAT qoidasini (`443`/`80`/`53` → `192.168.1.1`) qoldirgan yashirin LAN uzilishlarini avtomatik tuzatadi — **qayta yuklamasdan** jonli tiklandi (`nat_for_if` `0 → 184` paket, `175,004` bloklangan domen, Rust daemon `540 KB` RSS, `77 MB` bo‘sh RAM, `/var` `21%`).
> * **Ko‘p qatorli ZTE `DEVWL` `--line-numbers` tahlilchisi:** `scripts/watchdog.sh` ham, `rust/crates/daemon/src/supervisor.rs` ham `-D <rule-spec>` rad etilganda ko‘p qatorli `--line-numbers` parserga o‘tadi (ajratilgan `to:192.168.1.1` davom qatorlarini birlashtirib, kamayish tartibida o‘chiradi) va `INPUT` ICMP zaxirasini qo‘llaydi.
> * **`ip_forward=1` himoyasi, forensika va qayta yuklash cheklovlari:** `ip_forward=0` holatini Deceive signali deb hisoblaydi, `1` ga tiklaydi, Rust’da tiklashdan keyin qayta tekshiradi, `/var/tmp/hs-forensics/` ichiga `ip_forward` ni yozadi hamda standart `AUTO_REBOOT=0` (1-bosqich) va ixtiyoriy `AUTO_REBOOT=1` (2-bosqich: ketma-ket 3 muvaffaqiyatsizlik, 6 soat tanaffus) ni birlashtiradi.
> * **Hodisa simulyatsiyasi test qamrovi va `v1.3.2` bazasi:** `120` ta Python + `87` ta Rust testi muvaffaqiyatli o‘tdi (`DRY_RUN` va Kill Switch’ga amal qiladigan 2 ta Python + 2 ta Rust aniq ZTE chiqish simulyatsiyasi bilan) — `v1.3.2` dagi P0–P4 CDN profillari ([`hosts-lite.txt`](https://pphothidaen.github.io/homeshield/hosts-lite.txt) / [`hosts-balanced.txt`](https://pphothidaen.github.io/homeshield/hosts-balanced.txt) / [`hosts-medium.txt`](https://pphothidaen.github.io/homeshield/hosts-medium.txt)), Direct-Flash oqimi, xotira/`tmpfs` himoyalari va Kill Switch asosida.

---

## 🏛️ Arxitektura

HomeShield **ajratilgan Zero-Hop Edge arxitekturasi**dan foydalanadi — router tarmoq darajasida DNS so'rovlarini ushlab qoladi.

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

➡️ To'liq hujjatlar: [README.md](README.md)

