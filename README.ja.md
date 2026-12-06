<!--
Japanese translation of HomeShield README (machine-translated).
-->
<div align="center">
 <img src="docs/images/banner-3-steps.png" alt="HomeShield Banner" width="100%" />
</div>

# 🛡️ HomeShield
### ホームネットワーク向け自動エッジサイバーシールド＆詐欺対策ゲートウェイ

[![Release](https://img.shields.io/badge/version-v1.3.3-blue.svg?style=flat-square)](CHANGELOG.md)
[![Rust](https://img.shields.io/badge/rust-embedded_armv7-orange.svg?style=flat-square&logo=rust)](rust/)
[![Threats Blocked](https://img.shields.io/badge/threats_blocked-552%2C000+-brightgreen.svg?style=flat-square)](https://pphothidaen.github.io/homeshield/hosts.txt)
[![Memory](https://img.shields.io/badge/RAM_RSS-408_kB-success.svg?style=flat-square)](rust/crates/daemon/)
[![Flash Wear](https://img.shields.io/badge/Flash_Wear-Zero--Wear_Delta-purple.svg?style=flat-square)](rust/crates/daemon/src/engine.rs)
[![Rollback](https://img.shields.io/badge/Rollback-4--Tier_Fail--Safe-red.svg?style=flat-square)](docs/PLAYBOOK.md)
[![License](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](LICENSE)
[![Blocklists](https://img.shields.io/badge/blocklists-29_live_feeds-brightgreen.svg?style=flat-square)](config/adblock.conf)

<p align="center">
  <b>金融詐欺師、偽の融資 APK、マルウェア広告、ギャンブル罠、Smart TV スパイウェアから家庭内ネットワーク全体を保護 — 標準ブロードバンドルーター内で直接動作、追加ハードウェア不要。</b>
</p>

[Why HomeShield?](#why-homeshield) • [4 Security Pillars](#4-core-security-pillars) • [Comparison](#the-ultimate-comparison-homeshield-vs-alternatives) • [Before & After (97%)](#real-world-verification-before--after) • [Architecture](#architecture) • [Quick Start](#quick-start) • [Blocklist Sources & Updates](#threat-intelligence-sources--update-lifecycle) • [Playbook & Rollback](docs/PLAYBOOK.md) • [Appendix](docs/APPENDIX.md)

<p align="center">
  🌐 <b>言語:</b> <a href="README.md">English</a> | 日本語 (Japanese) | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.uz.md">Özbekcha (Uzbek)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.ar.md">アラビア語 (Arabic)</a>
</p>
---

> [!TIP]
> ### ✨ ハイライト — 最新リリース `v1.3.3` ([CHANGELOG](CHANGELOG.md))
> * **Deceive モード固着と LAN 通信断の自己修復（ZTE F6107A 実機検証済み）：** WAN（`ppp0`）は正常ながら ZTE ファームウェアが `ip_forward=0` と 3 件の `-m devwl` DNAT ルール（`443`/`80`/`53` → `192.168.1.1`）を残すサイレントな LAN 障害を自動修復 — **再起動なし**で復旧（`nat_for_if` `0 → 184` pkts、`175,004` ドメインブロック、Rust デーモン `540 KB` RSS、空き RAM `77 MB`、`/var` `21%`）。
> * **ZTE 複数行 `DEVWL` `--line-numbers` パーサー：** `scripts/watchdog.sh` と `rust/crates/daemon/src/supervisor.rs` の双方で、`-D <rule-spec>` 削除が拒否された場合に折り返された継続行 `to:192.168.1.1` を結合する複数行対応 `--line-numbers` 削除（降順）へフォールバックし、`INPUT` ICMP フォールバックも追加。
> * **`ip_forward=1` ガード・フォレンジック・再起動ガードレール：** `ip_forward=0` を Deceive シグナルとして `1` へ復元し、Rust で修復後検証を実施、`/var/tmp/hs-forensics/` に `ip_forward` を記録。Stage 1 は `AUTO_REBOOT=0`（既定）、Stage 2 は連続 3 回失敗・6 時間クールダウンでのオプトイン `AUTO_REBOOT=1` に対応。
> * **インシデント再現テスト網羅と `v1.3.2` 基盤：** Python `120` 件 + Rust `87` 件のテスト全通過（`DRY_RUN` と Kill Switch を尊重する ZTE 出力完全再現シミュレーション各 2 件を含む）— `v1.3.2` の P0–P4 CDN プロファイル（[`hosts-lite.txt`](https://pphothidaen.github.io/homeshield/hosts-lite.txt) / [`hosts-balanced.txt`](https://pphothidaen.github.io/homeshield/hosts-balanced.txt) / [`hosts-medium.txt`](https://pphothidaen.github.io/homeshield/hosts-medium.txt)）、Direct-Flash ストリーミング、メモリ/`tmpfs` ガード、Kill Switch を継承。

---

## 🏛️ アーキテクチャ

HomeShieldは**分離型ゼロホップエッジアーキテクチャ**を採用 — ルーターがネットワーク全体のDNSインターセプトを担当します。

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

➡️ 完全なドキュメント: [README.md](README.md)

