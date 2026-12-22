<!--
Spanish translation of HomeShield README (machine-translated).
-->
<div align="center">
 <img src="docs/images/banner-3-steps.png" alt="HomeShield Banner" width="100%" />
</div>

# 🛡️ HomeShield
### Cyber-Shield Autónomo en el Edge & Gateway Anti-Scam para Redes Domésticas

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
  <b>Protección integral contra estafadores financieros, APKs de préstamos falsos, malvertising, trampas de juego y spyware de Smart TV — que se ejecuta directamente en routers broadband estándar sin hardware adicional.</b>
</p>

[Why HomeShield?](#why-homeshield) • [4 Security Pillars](#4-core-security-pillars) • [Comparison](#the-ultimate-comparison-homeshield-vs-alternatives) • [Before & After (97%)](#real-world-verification-before--after) • [Architecture](#architecture) • [Quick Start](#quick-start) • [Blocklist Sources & Updates](#threat-intelligence-sources--update-lifecycle) • [Playbook & Rollback](docs/PLAYBOOK.md) • [FAQ](docs/FAQ.md) • [Appendix](docs/APPENDIX.md)

<p align="center">
  🌐 <b>Idiomas:</b> <a href="README.md">English</a> | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | <a href="README.ar.md">العربية (Arabic)</a> | Español (Spanish) | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a>
</p>
---

> [!TIP]
> ### ✨ Novedades — Última versión `v1.5.5` ([CHANGELOG](CHANGELOG.md))
> * **Sin flashear ROM — Seguro en Stock Firmware:** Se ejecuta en RAM (`/var/tmp`) con archivos aislados en `/userconfig/` sin tocar particiones del sistema; desinstalación de fábrica en **< 30 segundos** (`PON_6.0` mediante restauración de `config.bin` en Web UI — [FAQ](docs/FAQ.md)).
> * **Paquete de Rendimiento Autónomo para Router (`v1.5.x` — verificado en ZTE F6107A):** Dual-Stack Packed Hosts (`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, cero fugas IPv6 AAAA) + `hosts-balanced.txt` (175k dominios) + liberación automática de heap de `dnsmasq` (48 MB) + ajuste Kernel VM: reduce `dnsmasq` RSS **77.7 → 22.9 MB (-71%)**, `/var` tmpfs **59% → 13% (-79%)**, Flash **77% → 33% (-57%)** y eleva `MemAvailable` **24.7 → 97.1 MB (+3.9×)**.
> * **Cuota de Amenazas 60/25/5/5/5 y DNS de Seguridad Capa 2:** Priorización por severidad (P0 Estafas/Apuestas regionales 60%, P1 Malware/Phishing 25%, P2 Telemetría TV/IoT 5%, P3 Anti-Bypass DoH/VPN 5%, P4 Anuncios 5%) + compresión de subdominios + DNS Capa 2 opcional (`1.1.1.2` + `9.9.9.9` con respaldo ISP).
> * **Observabilidad 100% Autónoma en Router y DVR Rust:** Envío directo Router → Axiom Cloud sin sobrecoste de ROM (`560 KB` RSS, `0 B` desgaste Flash, HTTP 200 E2E) + monitor LAN Rust (`8.6 MB` RSS) + autorrecuperación `ip_forward=0 -> 1` en 53.36 s.
> * **Compatibilidad con PON 7.0:** Añade Factory Mode Protocol V3 (`re_rand=`), simulador HTTP sin conexión, detección de prompts BusyBox y diagnósticos criptográficos más claros. La validación en hardware PON 7.0 real sigue pendiente.
> * **Versiones ARMv7 y despliegues al router más seguros:** CI propaga fallos de pruebas QEMU, crea GitHub Releases solo para tags `v*` y protege el despliegue opcional al router con refs confiables y aprobación canary.
> * **Recuperación independiente del reenvío LAN:** Los supervisores Shell y Rust restauran `ip_forward=1` cuando el valor es exactamente `0`, sin depender del estado WAN, con verificación de lectura y protecciones `DRY_RUN`/Kill Switch. La recuperación del Deceive atascado de ZTE se verificó en vivo sin reiniciar.
> * **Seguridad y gobernanza de releases:** Se añadieron permisos mínimos a los workflows, se eliminó el fallback fijo `admin` del router y se establecieron controles DoD/de etiquetas y un hook Stop para alertas abiertas de Code Scanning.
> * **Highlights de release en todos los idiomas:** Los 16 README resumen la versión actual; un hook de sincronización comprueba badges, highlights, Appendix y Handoff frente a `CHANGELOG.md`.
> * **Seguridad Supply-Chain:** Cada binario ARMv7 (`statically linked musl`) incluye **Cosign keyless signature** y **SLSA Level 3 build provenance** (no se recomienda auto-deploy desatendido en CI).

| Métrica (ZTE F6107A) | v1.2.0 | v1.5.5 | Mejora |
| :--- | :---: | :---: | :---: |
| **`dnsmasq` RAM (RSS)** | 77.7 MB | **22.9 MB** | **-71%** |
| **`/var` tmpfs** | 59% | **13%** | **-79%** |
| **`/userconfig` Flash** | 77% | **33%** | **-57%** |
| **`MemAvailable`** | 24.7 MB | **97.1 MB** | **+3.9×** |

---

## 🏛️ Arquitectura

HomeShield emplea una **arquitectura de borde desacoplada Zero-Hop** — el router intercepta las consultas DNS a nivel de red.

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

➡️ Documentación completa: [README.md](README.md)

