<!--
Portuguese translation of HomeShield README (machine-translated).
-->
<div align="center">
 <img src="docs/images/banner-3-steps.png" alt="HomeShield Banner" width="100%" />
</div>

# 🛡️ HomeShield
### Cyber-Shield Autônomo no Edge & Gateway Anti-Golpe para Redes Domésticas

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
  <b>Proteção completa contra golpistas financeiros, APKs falsos de empréstimo, malvertising, armadilhas de jogo e spyware Smart TV — executado diretamente em roteadores broadband padrão sem hardware adicional.</b>
</p>

[Why HomeShield?](#why-homeshield) • [4 Security Pillars](#4-core-security-pillars) • [Comparison](#the-ultimate-comparison-homeshield-vs-alternatives) • [Before & After (97%)](#real-world-verification-before--after) • [Architecture](#architecture) • [Quick Start](#quick-start) • [Blocklist Sources & Updates](#threat-intelligence-sources--update-lifecycle) • [Playbook & Rollback](docs/PLAYBOOK.md) • [FAQ](docs/FAQ.md) • [Appendix](docs/APPENDIX.md)

<p align="center">
  🌐 <b>Idiomas:</b> <a href="README.md">English</a> | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | <a href="README.ar.md">العربية (Arabic)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.it.md">Italiano (Italian)</a> | Português (Portuguese) | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a>
</p>
---

> [!TIP]
> ### ✨ Destaques — Última versão `v1.5.5` ([CHANGELOG](CHANGELOG.md))
> * **Sem Flash de ROM — Seguro em Stock Firmware:** Roda na RAM (`/var/tmp`) com arquivos isolados em `/userconfig/` sem alterar partições do sistema; desinstalação de fábrica em **< 30 segundos** (`PON_6.0` via restauração de `config.bin` na Web UI — [FAQ](docs/FAQ.md)).
> * **Pacote de Desempenho Autônomo para Roteador (`v1.5.x` — verificado no ZTE F6107A):** Dual-Stack Packed Hosts (`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, zero vazamento IPv6 AAAA) + `hosts-balanced.txt` (175k domínios) + liberação automática de heap do `dnsmasq` (48 MB) + ajuste Kernel VM: reduz `dnsmasq` RSS **77,7 → 22,9 MB (-71%)**, `/var` tmpfs **59% → 13% (-79%)**, Flash **77% → 33% (-57%)** e amplia `MemAvailable` **24,7 → 97,1 MB (+3,9×)**.
> * **Cota de Ameaças 60/25/5/5/5 e DNS de Segurança Camada 2:** Proteção por severidade (P0 Golpes/Apostas regionais 60%, P1 Malware/Phishing 25%, P2 Telemetria TV/IoT 5%, P3 Anti-Bypass DoH/VPN 5%, P4 Anúncios 5%) + compactação de subdomínios + DNS Camada 2 opcional (`1.1.1.2` + `9.9.9.9` com fallback ISP).
> * **Observabilidade 100% Autônoma e DVR Rust:** Envio direto Roteador → Axiom Cloud sem custo de ROM (`560 KB` RSS, `0 B` desgaste Flash, HTTP 200 E2E) + monitor LAN Rust (`8,6 MB` RSS) + autorrecuperação `ip_forward=0 -> 1` em 53,36 s.
> * **Compatibilidade com PON 7.0:** Adiciona Factory Mode Protocol V3 (`re_rand=`), simulador HTTP offline, detecção de prompts BusyBox e diagnósticos de criptografia mais claros. A validação em hardware PON 7.0 real ainda está pendente.
> * **Releases ARMv7 e deploys de roteador mais seguros:** CI propaga falhas dos testes QEMU, cria GitHub Releases apenas para tags `v*` e protege deploys opcionais com refs confiáveis e aprovação canary.
> * **Recuperação independente do encaminhamento LAN:** Supervisores Shell e Rust restauram `ip_forward=1` quando o valor é exatamente `0`, sem depender do estado WAN, com verificação de leitura e proteções `DRY_RUN`/Kill Switch. A recuperação do Deceive travado foi verificada ao vivo sem reinicialização.
> * **Segurança e governança de releases:** Permissões mínimas nos workflows, remoção do fallback fixo `admin` do roteador, controles DoD/tag push e hook Stop para alertas abertos de Code Scanning.
> * **Destaques em todos os idiomas:** Os 16 README resumem a versão atual; um hook de sincronização verifica badges, destaques, Appendix e Handoff com base no `CHANGELOG.md`.
> * **Segurança Supply-Chain:** Todo binário ARMv7 (`statically linked musl`) possui **assinatura Cosign keyless** e **proveniência SLSA Level 3** (auto-deploy não supervisionado em CI não é recomendado).

| Métrica (ZTE F6107A) | v1.2.0 | v1.5.5 | Melhoria |
| :--- | :---: | :---: | :---: |
| **`dnsmasq` RAM (RSS)** | 77.7 MB | **22.9 MB** | **-71%** |
| **`/var` tmpfs** | 59% | **13%** | **-79%** |
| **`/userconfig` Flash** | 77% | **33%** | **-57%** |
| **`MemAvailable`** | 24.7 MB | **97.1 MB** | **+3.9×** |

---

## 🏛️ Arquitetura

HomeShield emprega uma **arquitetura Edge desacoplada Zero-Hop** — o roteador intercepta consultas DNS em nível de rede.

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

➡️ Documentação completa: [README.md](README.md)

