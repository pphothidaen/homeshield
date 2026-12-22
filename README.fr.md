<!--
French translation of HomeShield README (machine-translated).
-->
<div align="center">
 <img src="docs/images/banner-3-steps.png" alt="HomeShield Banner" width="100%" />
</div>

# 🛡️ HomeShield
### Cyber-Shield Autonome en Edge & Passerelle Anti-Arnaque pour Réseaux Domestiques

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
  <b>Protection complète contre les escrocs financiers, les APKs d'emprunt falses, le malvertising, les pièges de jeu et le spyware Smart TV — exécutée directement sur les routeurs broadband standards sans matériel supplémentaire.</b>
</p>

[Why HomeShield?](#why-homeshield) • [4 Security Pillars](#4-core-security-pillars) • [Comparison](#the-ultimate-comparison-homeshield-vs-alternatives) • [Before & After (97%)](#real-world-verification-before--after) • [Architecture](#architecture) • [Quick Start](#quick-start) • [Blocklist Sources & Updates](#threat-intelligence-sources--update-lifecycle) • [Playbook & Rollback](docs/PLAYBOOK.md) • [FAQ](docs/FAQ.md) • [Appendix](docs/APPENDIX.md)

<p align="center">
  🌐 <b>Langues:</b> <a href="README.md">English</a> | Français (French) | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.uz.md">Özbekcha (Uzbek)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.ar.md">العربية (Arabic)</a>
</p>
---

> [!TIP]
> ### ✨ Points forts — Dernière version `v1.5.5` ([CHANGELOG](CHANGELOG.md))
> * **Sans flash ROM — Compatible Stock Firmware :** S'exécute en RAM (`/var/tmp`) avec fichiers isolés dans `/userconfig/` sans toucher aux partitions système ; désinstallation d'usine en **< 30 secondes** (`PON_6.0` via restauration `config.bin` dans l'interface Web — [FAQ](docs/FAQ.md)).
> * **Pack de Performance Routeur Autonome (`v1.5.x` — vérifié sur ZTE F6107A) :** Dual-Stack Packed Hosts (`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, zéro fuite IPv6 AAAA) + `hosts-balanced.txt` (175k domaines) + récupération auto du heap `dnsmasq` (48 Mo) + réglage Kernel VM : réduit `dnsmasq` RSS **77,7 → 22,9 Mo (-71 %)**, `/var` tmpfs **59 % → 13 % (-79 %)**, Flash **77 % → 33 % (-57 %)** et porte `MemAvailable` de **24,7 à 97,1 Mo (+3,9×)**.
> * **Quota de Menaces 60/25/5/5/5 & DNS Sécurisé Couche 2 :** Priorité par gravité (P0 Arnaques/Jeux régionaux 60 %, P1 Malware/Phishing 25 %, P2 Télémétrie TV/IoT 5 %, P3 Anti-contournement DoH/VPN 5 %, P4 Pubs 5 %) + compression de sous-domaines + DNS Couche 2 optionnel (`1.1.1.2` + `9.9.9.9` avec secours FAI).
> * **Observabilité 100 % Autonome & DVR Rust :** Envoi direct Routeur → Axiom Cloud sans surcoût ROM (`560 Ko` RSS, `0 o` d'usure Flash, HTTP 200 E2E) + moniteur LAN Rust (`8,6 Mo` RSS) + auto-guérison `ip_forward=0 -> 1` en 53,36 s.
> * **Compatibilité PON 7.0 :** Ajout du Factory Mode Protocol V3 (`re_rand=`), d'un simulateur HTTP hors ligne, de la détection des invites BusyBox et de diagnostics crypto plus clairs. La validation sur matériel PON 7.0 réel reste en attente.
> * **Releases ARMv7 et déploiements routeur plus sûrs :** Le CI transmet les échecs des tests QEMU, crée les GitHub Releases uniquement pour les tags `v*` et protège le déploiement routeur optionnel avec des refs de confiance et une approbation canary.
> * **Rétablissement indépendant du routage LAN :** Les superviseurs Shell et Rust rétablissent `ip_forward=1` uniquement lorsque la valeur est `0`, sans dépendre du WAN, avec vérification de lecture et protections `DRY_RUN`/Kill Switch. La récupération du mode Deceive bloqué a été vérifiée en direct sans redémarrage.
> * **Sécurité et gouvernance des releases :** Ajout de permissions minimales aux workflows, suppression du fallback routeur `admin` codé en dur, contrôles DoD et de push des tags, et hook Stop pour les alertes Code Scanning ouvertes.
> * **Highlights dans toutes les langues :** Les 16 README résument la release actuelle ; un hook de synchronisation contrôle badges, highlights, Appendix et Handoff par rapport à `CHANGELOG.md`.
> * **Sécurité Supply-Chain :** Chaque binaire ARMv7 (`statically linked musl`) dispose d'une **signature Cosign keyless** et d'une **provenance SLSA Level 3** (le déploiement CI sans surveillance n'est pas recommandé).

| Mesure (ZTE F6107A) | v1.2.0 | v1.5.5 | Gain |
| :--- | :---: | :---: | :---: |
| **`dnsmasq` RAM (RSS)** | 77.7 MB | **22.9 MB** | **-71%** |
| **`/var` tmpfs** | 59% | **13%** | **-79%** |
| **`/userconfig` Flash** | 77% | **33%** | **-57%** |
| **`MemAvailable`** | 24.7 MB | **97.1 MB** | **+3.9×** |

---

## 🏛️ Architecture

HomeShield utilise une **architecture décentralisée Zero-Hop Edge** — le routeur intercepte les requêtes DNS au niveau réseau.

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

➡️ Documentation complète : [README.md](README.md)

