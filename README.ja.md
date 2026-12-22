<!--
Japanese translation of HomeShield README (machine-translated).
-->
<div align="center">
 <img src="docs/images/banner-3-steps.png" alt="HomeShield Banner" width="100%" />
</div>

# 🛡️ HomeShield
### ホームネットワーク向け自動エッジサイバーシールド＆詐欺対策ゲートウェイ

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
  <b>金融詐欺師、偽の融資 APK、マルウェア広告、ギャンブル罠、Smart TV スパイウェアから家庭内ネットワーク全体を保護 — 標準ブロードバンドルーター内で直接動作、追加ハードウェア不要。</b>
</p>

[Why HomeShield?](#why-homeshield) • [4 Security Pillars](#4-core-security-pillars) • [Comparison](#the-ultimate-comparison-homeshield-vs-alternatives) • [Before & After (97%)](#real-world-verification-before--after) • [Architecture](#architecture) • [Quick Start](#quick-start) • [Blocklist Sources & Updates](#threat-intelligence-sources--update-lifecycle) • [Playbook & Rollback](docs/PLAYBOOK.md) • [FAQ](docs/FAQ.md) • [Appendix](docs/APPENDIX.md)

<p align="center">
  🌐 <b>言語:</b> <a href="README.md">English</a> | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | <a href="README.ar.md">العربية (Arabic)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | 日本語 (Japanese) | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a>
</p>
---

> [!TIP]
> ### ✨ ハイライト — 最新リリース `v1.5.5` ([CHANGELOG](CHANGELOG.md))
> * **ROM 書き換え不要 — 純正ファームウェア（Stock Firmware）対応：** RAM（`/var/tmp`）上で実行し `/userconfig/` のみに配置（システム領域は無変更）。**30秒未満**で工場出荷状態へ戻せます（`PON_6.0` は Web UI の `config.bin` 復元で対応 — [FAQ](docs/FAQ.md)）。
> * **スタンドアロンルーター性能パック（`v1.5.x` — ZTE F6107A 実機検証済み）：** デュアルスタック圧縮 Hosts（`HOSTS_DUAL_STACK=1`、`HOSTS_PACK_SIZE=9`、IPv6 AAAA リークゼロ）+ `hosts-balanced.txt`（175k）+ `dnsmasq` ヒープ自動解放（48 MB）+ カーネル VM 調整により、`dnsmasq` RSS **77.7→22.9 MB (-71%)**、`/var` tmpfs **59%→13% (-79%)**、Flash **77%→33% (-57%)**、`MemAvailable` **24.7→97.1 MB (+3.9×)** を達成。
> * **60/25/5/5/5 脅威優先クォータ & 第2層セキュリティ DNS：** 深刻度優先の配分（P0 地域詐欺・違法賭博 60%、P1 マルウェア/フィッシング 25%、P2 TV/IoT テレメトリ 5%、P3 DoH/VPN 迂回防止 5%、P4 広告 5%）+ サブドメイン圧縮 + オプション第2層 DNS（`1.1.1.2` + `9.9.9.9`、ISP フォールバック付き）。
> * **100% ルーター完結型 DVR レコーダー & Axiom 連携：** 追加 ROM コストゼロのルーター→Axiom 直接送信（`560 KB` RSS、Flash 書き込み `0 B`、HTTP 200 実機確認）+ ネイティブ Rust LAN 監視（`8.6 MB` RSS）+ `ip_forward=0 -> 1` 53.36秒自動復旧。
> * **PON 7.0 対応：** Factory Mode Protocol V3（`re_rand=`）、オフライン HTTP シミュレーター、BusyBox プロンプト検出、暗号診断の改善を追加。実機 PON 7.0 での検証は保留中です。
> * **より安全な ARMv7 リリースとルーター展開：** CI が QEMU テスト失敗を反映し、`v*` タグのみで GitHub Release を作成。ルーター展開は既定で無効とし、信頼できる ref と canary 承認で保護します。
> * **LAN 転送の独立復旧：** Shell と Rust の監視処理は、値が厳密に `0` の場合に WAN 状態と独立して `ip_forward=1` に戻し、読み戻し検証と `DRY_RUN`/Kill Switch 保護を行います。ZTE の Deceive 固着からの復旧は再起動なしで実機確認済みです。
> * **リリースのセキュリティとガバナンス：** ワークフロー権限を最小化し、固定のルーター `admin` フォールバックを削除。DoD とタグ push 検査、未解決 Code Scanning アラート用 Stop hook を追加しました。
> * **全言語のリリースハイライト：** 16 言語の README が現行リリースを要約し、同期 hook がバッジ、ハイライト、Appendix、Handoff を `CHANGELOG.md` と照合します。
> * **サプライチェーンセキュリティ：** すべての ARMv7 バイナリ（`statically linked musl`）に **Cosign キーレス署名** と **SLSA Level 3 ビルド来歴** を付与（CI の無人自動デプロイは非推奨）。

| 実測値 (ZTE F6107A) | v1.2.0 | v1.5.5 | 改善 |
| :--- | :---: | :---: | :---: |
| **`dnsmasq` RAM (RSS)** | 77.7 MB | **22.9 MB** | **-71%** |
| **`/var` tmpfs** | 59% | **13%** | **-79%** |
| **`/userconfig` Flash** | 77% | **33%** | **-57%** |
| **`MemAvailable`** | 24.7 MB | **97.1 MB** | **+3.9×** |

---

## 🏛️ アーキテクチャ

HomeShieldは**分離型ゼロホップエッジアーキテクチャ**を採用 — ルーターがネットワーク全体のDNSインターセプトを担当します。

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

➡️ 完全なドキュメント: [README.md](README.md)

