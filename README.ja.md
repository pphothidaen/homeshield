<div align="center">

<img src="docs/images/banner-3-steps.png" alt="HomeShield Banner" width="100%" />

# 🛡️ HomeShield
### ホームネットワーク向け自律型エッジ・サイバーシールド＆詐欺対策ゲートウェイ

[![Release](https://img.shields.io/badge/version-v1.6.0-blue.svg?style=flat-square)](CHANGELOG.md)
[![Rust](https://img.shields.io/badge/rust-embedded_armv7-orange.svg?style=flat-square&logo=rust)](rust/)
[![Threats Blocked](https://img.shields.io/badge/threats_blocked-552%2C000+-brightgreen.svg?style=flat-square)](https://pphothidaen.github.io/homeshield/hosts.txt)
[![Memory](https://img.shields.io/badge/RAM_RSS-408_kB-success.svg?style=flat-square)](rust/crates/daemon/)
[![Flash Wear](https://img.shields.io/badge/Flash_Wear-Zero--Wear_Delta-purple.svg?style=flat-square)](rust/crates/daemon/src/engine.rs)
[![Rollback](https://img.shields.io/badge/Rollback-4--Tier_Fail--Safe-red.svg?style=flat-square)](docs/PLAYBOOK.md)
[![License](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](LICENSE)
[![Stock Firmware](https://img.shields.io/badge/Stock_Firmware-No_Flash_ROM-teal.svg?style=flat-square)](docs/FAQ.md)
[![Blocklists](https://img.shields.io/badge/blocklists-29_live_feeds-brightgreen.svg?style=flat-square)](config/adblock.conf)

<p align="center">
  <b>金融詐欺サイト、偽融資 APK、悪質広告（マルバタイジング）、オンラインカジノ誘導、スマートTVのスパイウェアからネットワーク全体を保護 — 追加ハードウェア不要で、標準的なブロードバンドルーター上で直接動作します。</b>
</p>

[なぜ HomeShield なのか？](#-現代のサイバー犯罪の蔓延なぜブラウザ用広告ブロッカーでは防げないのか) • [4つのセキュリティの柱](#-4つのコアセキュリティの柱) • [他方式との比較](#-徹底比較homeshield-vs-代替手段) • [導入前後の検証 (97%)](#-実環境での検証導入前-vs-導入後) • [アーキテクチャ](#-アーキテクチャ) • [クイックスタート](#-クイックスタート) • [ブロックリストと更新](#-脅威インテリジェンスソースと更新ライフサイクル) • [運用・ロールバック手順書](docs/PLAYBOOK.md) • [よくある質問 (FAQ)](docs/FAQ.md) • [付録 (Appendix)](docs/APPENDIX.md)

<p align="center">
  🌐 <b>言語 / Languages:</b> <a href="README.md">English</a> | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | 日本語 (Japanese) | <a href="README.ko.md">한국어 (Korean)</a> | <a href="README.id.md">Bahasa Indonesia</a> | <a href="README.ms.md">Bahasa Melayu</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.hi.md">हिन्दी (Hindi)</a> | <a href="README.ar.md">العربية (Arabic)</a> | <a href="README.ru.md">Русский (Russian)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a> | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a>
</p>

</div>

---

> [!TIP]
> ### ✨ ハイライト — 最新リリース `v1.6.0` ([CHANGELOG](CHANGELOG.md))
> * **電源断耐性 Before+After ルーターブラックボックス (`v1.6.0`):** 自己修復前の生テレメトリ（`/userconfig/hs-blackbox`、3スロット完全版＋5スロット履歴 `<= 16 KB` Flash）を保存し、手動電源再投入や自動復旧後に `AFTER` と `DIFF` を自動記録。Axiom Cloud への即時 `OPEN`+`COMPLETE` バックアップ、`ROUTER_HEARTBEAT`、`homeshield blackbox`、スリープ対応 `homeshield monitor` を搭載。
> * **ROM 書き換え不要（No Flash ROM）— 純正ファームウェア対応：** ISP 純正ファームウェアの RAM（`/var/tmp`）上で直接動作し、`/userconfig/` 内の隔離されたファイルのみを使用します（OS パーティションには一切触れません）。**30秒未満**でアンインストールして工場出荷時の状態に戻せます（`PON_6.0` では標準 Web UI の `config.bin` リストアを使用 — 詳細は [FAQ](docs/FAQ.md) を参照）。
> * **スタンドアロン・ルーター向けパフォーマンスパック（`v1.5.x` — ZTE F6107A 実機検証済み）：** デュアルスタック圧縮 Hosts（`HOSTS_DUAL_STACK=1`、`HOSTS_PACK_SIZE=9`、IPv6 AAAA リークゼロ）+ `hosts-balanced.txt`（552,000件以上の全量フィードから175kのバランスプロファイルを厳選）+ `dnsmasq` ヒープ自動回収（`48 MB`）+ カーネル VM チューニング（`min_free_kbytes=4096`、`vfs_cache_pressure=150`）により、`dnsmasq` RSS を **77.7 -> 22.9 MB (-71%)**、`/var` tmpfs を **59% -> 13% (-79%)**、`/userconfig` Flash を **77% -> 33% (-57%)** へと削減し、`MemAvailable` を **24.7 -> 97.1 MB (+3.9倍)** へ向上させました。
> * **成果重視の 60/25/5/5/5 脅威クォータ＆レイヤー2 セキュリティ DNS：** 深刻度優先の保護を保証 — P0 タイ・東南アジア詐欺＆賭博（60%）、P1 マルウェア/フィッシング（25%）、P2 スマートTV/IoT テレメトリ（5%）、P3 バイパス防止 DoH/VPN（5%）、P4 高コンセンサス広告（5%）+ サブドメイン圧縮 + オプトイン式レイヤー2 セキュリティ DNS（`1.1.1.2` + `9.9.9.9`、ISP フォールバック付き、AIS Playbox 動作確認済み）。
> * **100% スタンドアロン・ルーター可観測性＆WAN 非依存の LAN フォワーディング復旧：** ROM 負荷ゼロのルーター -> Axiom Cloud 直接インシデント送信（Rust デーモン `560 KB` RSS vs コアベースライン `408 kB`、Flash 摩耗 `0 B`、`TLS_VERIFY=auto`、E2E HTTP 200 検証済み）+ ネイティブ Rust 24時間365日 LAN モニター（`8.6 MB` RSS）+ カオステスト済みの `ip_forward=0 -> 1` 自動復旧（**53.36秒**、WAN 非依存）および再起動なしのライブ ZTE Deceive DNAT 復旧。
> * **より安全な ARMv7 リリース＆ルーターデプロイ / リリースセキュリティとガバナンス：** すべての ARMv7（`statically linked musl`）リリースバイナリに **Cosign キーレス署名**（Sigstore）および **SLSA Level 3 ビルドプロヴェナンス**を付与。ハードコードされたルーターの `admin` フォールバックを削除し、最小権限ワークフローと必須の Canary 承認ゲートを導入しました（CI による無人ルーター自動デプロイは非推奨）。
> * **PON 7.0 互換性＆多言語リリースハイライト：** Factory Mode Protocol V3（`re_rand=`）、オフライン HTTP シミュレーター、BusyBox プロンプトマッチング、およびより明確な暗号診断を追加しました（**PON 7.0 実機ハードウェアでの検証は未完了**）。全16言語の README を `CHANGELOG.md` と同期済みです。

| 指標 (ZTE F6107A) | v1.2.0 | v1.5.5 | 改善率 |
| :--- | :---: | :---: | :---: |
| **`dnsmasq` RAM (RSS)** | 77.7 MB | **22.9 MB** | **-71%** |
| **`/var` tmpfs 使用率** | 59% | **13%** | **-79%** |
| **`/userconfig` Flash 使用率** | 77% | **33%** | **-57%** |
| **`MemAvailable` (空き RAM)** | 24.7 MB | **97.1 MB** | **+3.9×** |

<p align="center">
  <img src="docs/images/poster_en_v155.jpg" alt="HomeShield v1.5.5 Performance Upgrade Poster" width="520" />
</p>

---

## 🛑 現代のサイバー犯罪の蔓延：なぜブラウザ用広告ブロッカーでは防げないのか

かつて広告ブロッカーは、画面を見やすくするための単なる便利ツールに過ぎませんでした。しかし今日、悪質広告と不正ドメインは**巧妙な金融サイバー犯罪の兵器**へと進化しています：

> ### ⚠️ 家族と高齢者を狙う脅威
> * **偽の行政機関・銀行 APK：** 詐欺グループは主流の広告ネットワークや SNS 上で安価な広告枠を購入し、法務局・電力会社・低金利銀行ローンなどを装います。誤って1回タップするだけで、認証情報を盗み取る不正 APK や遠隔操作 APK をダウンロードさせられてしまいます。
> * **アプリ内 WebView の盲点：** 数多くのユーザーが **LINE、Facebook、Messenger、TikTok のアプリ内ブラウザ（WebView）**から直接悪質なリンクを開いています。uBlock Origin などのブラウザ拡張機能は、こうしたアプリ内では**動作できません**。
> * **監視されないスパイと化すスマートTV＆IoT：** スマートTV、安価なストリーミングドングル、IoT 防犯カメラは、ユーザーの行動分析データを絶えず送信したり、ボットネットに乗っ取られるリスクを抱えています。スマートTVにウイルス対策ソフトをインストールすることはできません。
> * **子どもを狙うギャンブルの罠：** アニメやゲームの配信ポータルサイトには、子どもたちをオンラインカジノやスロット、アダルトサイトへ誘導する悪質なポップアップが溢れています。

### 🛡️ HomeShield：家庭を守る最前線の防衛線
**HomeShield** は、標準的なホームゲートウェイやブロードバンドルーターをバイパス不可能な**レイヤー7 DNS サイバーシールド**へと変貌させることで、この問題を根本から解決します。悪質なパケットが家族の画面に届く前に、自宅内のすべてのスマートフォン、タブレット、PC、スマートTVの危険な通信を遮断・破棄します。

---

## 🏛️ 4つのコアセキュリティの柱

<p align="center">
  <img src="docs/images/security-pillars.png" alt="HomeShield 4 Core Security Pillars" width="100%" />
</p>

<table width="100%">
  <tr>
    <td width="50%" valign="top">
      <h3>1. 🛑 詐欺対策＆金融サイバー犯罪防御</h3>
      <ul>
        <li><b>偽銀行・偽行政ポータル遮断：</b> 公式機関になりすましたフィッシング類似ドメインやタイポスクワッティング URL をシンクホール化します。</li>
        <li><b>マルバタイジング防御：</b> 悪質な Android APK や認証情報搾取ツールを配布する詐欺広告ネットワークを無力化します。</li>
        <li><b>ゼロホップ即時遮断：</b> 悪質ドメインを即座に <code>0.0.0.0</code> ＆ <code>::</code> へ解決し、タイムアウト待ち時間ゼロ・0.1 ms 未満で接続を終了します。</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>2. 🔞 ファミリー＆児童保護</h3>
      <ul>
        <li><b>賭博・スロット広告トラップ遮断：</b> 執拗なポップアンダー広告、スロット・カジノのバナー、悪質な賭博ネットワークを遮断します。</li>
        <li><b>全デバイスで安全ブラウジング：</b> 個々の端末を設定することなく、すべての個人デバイス、ゲスト Wi-Fi、ゲーム機で自動的に機能します。</li>
        <li><b>高齢者保護を保証：</b> 祖父母や両親が LINE や Facebook を閲覧する際も、設定不要でシームレスに保護されます。</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>3. 📱 ユニバーサル IoT＆デバイス・プライバシー保護</h3>
      <ul>
        <li><b>CleanYourTV ＆ Android デバイス連携：</b> デバイスにアプリをインストールすることなく、Wi-Fi 経由で Android/Google TV、スマートフォン（Xiaomi、Huawei、OPPO、Samsung）、ストリーミングスティック上の不要な OEM テレメトリや広告表示を無効化します。</li>
        <li><b>IP カメラ＆スマートスピーカーのテレメトリ遮断：</b> Reolink、Dahua、Hikvision、Amazon Echo、Google Nest、Tuya デバイスが行動データをクラウドサーバーへ漏洩するのを防ぎます。</li>
        <li><b>Windows/macOS PC テレメトリシールド：</b> クライアントソフトなしで、LAN 上のすべての PC および Mac について Microsoft や Apple OS のテレメトリ接続先を DNS レイヤーで遮断します。</li>
        <li><b>C2＆ボットネット通信遮断：</b> 侵害された IoT デバイスやカメラが Command & Control（C2）サーバーへビーコン送信するのを阻止します。</li>
        <li><b>通信事業者 STB を安全に保護：</b> キャリア提供の IPTV セットトップボックスを自動識別して保護対象外に保ち、正規放送の視聴を妨げません。</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>4. ⚡ ハードウェア不要・コストゼロの優位性</h3>
      <ul>
        <li><b>Raspberry Pi 不要：</b> 既存のブロードバンドルーター上で直接稼働します（80ドル以上の機器購入費と電気代を節約）。</li>
        <li><b>超軽量 Rust 実装：</b> デュアルコア ARMv7 ルーター上で消費メモリはわずか <code>408 kB RAM (VmRSS)</code> — CPU スパイクや通信遅延は一切ありません。</li>
        <li><b>Flash 摩耗ゼロ（NAND 保護）：</b> ストリーミング FNV-1a 64-bit チェックサムを用い、ルーターの Flash メモリへの冗長な書き込みをスキップします。</li>
      </ul>
    </td>
  </tr>
</table>

---

## 📊 徹底比較：HomeShield vs 代替手段

| 機能 / 能力 | HomeShield (ゲートウェイ型) | Pi-hole / AdGuard Home | ブラウザ拡張 (uBlock) | ISP 有料「セーフネット」オプション |
| :--- | :---: | :---: | :---: | :---: |
| **追加ハードウェア費用** | **$0 (既存ルーターを利用)** | ❌ $60–$100 (Raspberry Pi) | $0 | $0 |
| **月額課金・サブスク費用** | **$0 (無料・オープンソース)** | $0 | $0 | ❌ 月額 $2–$5 |
| **スマートTV＆IoT の保護** | **対応 — すべての Android 機器含む** | 対応 | ❌ 不可能 | 限定的 |
| **LINE/Facebook WebView 保護** | **対応 (ネットワーク全体)** | 対応 | ❌ アプリ内では無効 | 一部のみ |
| **ハードウェア強制のバイパス防止** | **対応 (iptables/ip6tables)** | ❌ ルーター側ルールが別途必要 | ❌ 端末制御不可 | ❌ 容易にバイパス可能 |
| **プライバシー＆DNSログ非収集** | **LAN 内で 100% 完結** | 100% プライベート | 100% プライベート | ❌ DNS メタデータを販売・利用 |
| **メモリ使用量** | **408 kB (Rust デーモン)** | 50–150 MB | 100–300 MB / タブ | クラウド管理 |
| **単一障害点対策** | **Shell へ自動ロールバック** | ❌ SD カード破損 = ネット断 | アプリクラッシュのみ | ISP 障害の影響を受ける |

---

## ⚡ 仕組み

HomeShield は、キャリアグレードの3つの自律フェーズで動作します：

<table align="center" width="100%">
  <tr>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-1-deploy.png" alt="Step 1: One-Command Deploy" width="100%" /><br/>
      <b>1. ワンコマンド・デプロイ</b><br/>
      <sub>静的リンクされたソフトフロート ARMv7 Rust デーモン（<code>445 KB</code>）をルーターの RAM へ配備し、Canary チェックで ABI の健全性を検証した上で、Flash へ安全に永続化します。</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-2-autonomous.png" alt="Step 2: Autonomous Threat Sync" width="100%" /><br/>
      <b>2. 自律型・脅威データ同期</b><br/>
      <sub>FNV-1a 64-bit ゼロウェア差分チェックを用いて Tier 0 CDN と毎日同期します。ゲートウェイのファームウェアが <code>/var/tmp/hosts</code> を上書きしても 5秒未満で自動復旧します。</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-3-toggle.png" alt="Step 3: Instant Toggle" width="100%" /><br/>
      <b>3. インスタント・トグル切替</b><br/>
      <sub>診断テストや広告付き配信の視聴が必要な場合でも、ルーターを再起動せずコマンド1つで <code>ACTIVE</code> と <code>PAUSED</code> を瞬時に切り替えられます。</sub>
    </td>
  </tr>
</table>

---

## 📊 実環境での検証：導入前 vs 導入後

独立した検証スイート [TurtleCute Ad Blocker Test suite](https://adblock.turtlecute.org/)（130種の広告サーバー、分析トラッカー、テレメトリ送信先、ポップアップ）に対し、Kapture MCP 経由の Chrome ブラウザ自動化を用いて **Toggle** 機能のテストを実施しました（2026-11-26 に ZTE F6107A 実機にて再計測）：

<p align="center">
  <img src="docs/images/verification-score.png" alt="HomeShield TurtleCute Verification Score" width="100%" />
</p>

<table align="center" width="100%">
  <tr>
    <th align="center" width="50%">❌ 導入前 (PAUSED / 無防備)</th>
    <th align="center" width="50%">✅ 導入後 (ACTIVE / HomeShield 有効)</th>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/before-pause.png" alt="Before HomeShield: 8 Blocked, 6% Score" width="100%" /><br/>
      <b>スコア：6% (8 / 130 件ブロック)</b><br/>
      <sub>122件以上の広告トラッカー、OEM テレメトリ通信、分析ビーコンがネットワーク全体へそのまま流出していました。</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/after-active.png" alt="After HomeShield: 126 Blocked, 97% Score" width="100%" /><br/>
      <b>スコア：97% (126 / 130 件ブロック)</b><br/>
      <sub><b>126件の広告＆トラッカードメインをルーターでシンクホール遮断（未ブロックはわずか4件）</b>。残りの4件はブラウザ専用テスト（コスメティック広告プレースホルダー2件 ＋ ファーストパーティの <code>ads.js</code>/<code>pagead.js</code> スクリプト2件）であり、DNS フィルタリングからは不可視な領域です。</sub>
    </td>
  </tr>
</table>

> [!NOTE]
> **なぜネットワーク DNS レイヤーで達成可能な上限が 97% なのか：** DNS シンクホールはレイヤー7のドメイン名前解決で動作します。テストスイートで通過する要素は、CSS による要素非表示ルールやページ内 JavaScript スクリプト注入であり、これらは uBlock Origin のようなブラウザ拡張機能でしか隠すことができません。ネットワークレベルの広告リクエストはすべて `0.0.0.0` で**遅延ゼロ**のままブロックされました。

> [!TIP]
> **TurtleCute との24時間自動脅威同期：** 公式の [TurtleCute ブロックリスト](https://github.com/Turtlecute33/adblocktest)（`d3host.txt` ＆ `d3host.adblock`）は、HomeShield の毎日の Tier 0 CDN ビルドサイクル（`.github/workflows/compile-blocklist.yml`）およびルーターのフォールバック設定（`config/adblock.conf`）に直接統合されており、継続的な同期とテストエンドポイントに対するデグレードゼロを保証します。

---

## 🏛️ アーキテクチャ

HomeShield は**疎結合・ゼロホップ・エッジアーキテクチャ**を採用しています。ルーターがホップ数ゼロでネットワーク全体の DNS インターセプトを担当し、スマートTVの不要アプリ削除（デブロート）は LAN ADB 経由の独立したコンパニオンユーティリティとして動作します。

```mermaid
graph TD
    subgraph Tier0["☁️ Tier 0 クラウドエッジ — GitHub Actions 毎日実行"]
        T0A["📥 29のライブフィードを取得
広告 / 詐欺 / タイ・東南アジア / IoT / PC"]
        T0B["🔄 552,000+ を重複排除 → 175k バランス版
60/25/5/5/5 クォータ + サブドメイン圧縮"]
        T0C["🚀 CDN 公開 (hosts-balanced.txt)
🔐 ARMv7 musl: Cosign + SLSA L3"]
        T0A --> T0B --> T0C
    end
    Tier0 -.->|"⬇️ 毎日 HTTP プル (86400秒)"| Router
    subgraph Router["🌐 ISP 純正ルーター — ROM 書換不要 (ZTE · Huawei · ASUS · OpenWrt / ARMv7)"]
        subgraph Daemon["⚙️ homeshield-daemon (/var/tmp + /userconfig/)"]
            D1["🦀 408–560 kB VmRSS Rust
Flash 摩耗 0 B (FNV-1a 差分)"]
            D2["🩹 自動復旧: ip_forward=0→1 (53.36秒)
＆ ZTE Deceive DNAT (再起動不要)"]
            D3["⚡ ヒープ自動回収 (48 MB)
＆ カーネル VM チューニング"]
        end
        subgraph IPTables["🔒 iptables ＆ ip6tables バイパス防止"]
            IP4["IPv4: NAT REDIRECT
UDP/TCP 53 → dnsmasq"]
            IP6["IPv6: FORWARD REJECT
port 53 / 853 (DoT 対策)"]
        end
        subgraph Dnsmasq["🛡️ dnsmasq デュアルスタック圧縮 (9件/行, 22.9 MB RSS)"]
            DS1["🚫 ブロック対象 → 0.0.0.0 ＆ ::
IPv6 AAAA リークゼロ"]
            DS2["✅ 許可対象 → オプトイン L2 DNS
1.1.1.2 + 9.9.9.9 (ISP フォールバック)"]
        end
    end
    subgraph Obs["📡 スタンドアロン可観測性＆DVR"]
        AX["☁️ Axiom Cloud 直接送信
(TLS_VERIFY=auto, Flash 0 B)"]
        MON["🖥️ ネイティブ Rust 24/7 LAN モニター
(8.6 MB RSS, オプション)"]
    end
    subgraph Clients["📱 保護対象の LAN デバイス"]
        Mobile["💻 モバイル＆PC
iOS · Android · Mac · Windows"]
        SmartTV["📺 スマートTV / IoT / IPTV
テレメトリ遮断 · AIS Playbox 安全"]
    end
    Daemon -->|"🔐 バイパス防止"| IPTables
    IPTables -->|"↩️ DNS リダイレクト"| Dnsmasq
    Dnsmasq -->|"シンクホール / 転送"| Mobile
    Dnsmasq -->|"シンクホール / 転送"| SmartTV
    Daemon -.->|"📤 DVR インシデント"| AX
    MON -.->|"🔍 LAN プローブ"| Router
    classDef tier0 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef router fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef obs fill:#f3e5f5,stroke:#6a1b9a,stroke-width:2px,color:#4a148c
    classDef client fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px,color:#1b5e20
    class Tier0 tier0
    class Router,Daemon,IPTables,Dnsmasq router
    class Obs,AX,MON obs
    class Mobile,SmartTV client
```

```mermaid
graph TD
    %% ロールバック階層の概要
    subgraph Rollback["🔄 HomeShield 4層ロールバック階層"]
        L1["🟢 レベル 1: ソフトロールバック (トグル)\n即時一時停止 — < 100 ms"]
        L2["🟡 レベル 2: エンジン切替 (Rust → Shell)\n無停止フォールバック — < 5 秒"]
        L3["🔴 レベル 3: ゲートウェイ完全復旧\n完全アンインストール＆出荷時状態 — < 30 秒"]
        L4["🔵 レベル 4: スマートTV ロールバック\nワンクリック ADB 復元 — < 10 秒"]
    end

    %% レベル 1 詳細
    subgraph L1_Detail["🟢 レベル 1: 即時ソフトロールバック"]
        L1_When["⚡ 発動条件: ユーザーがサイトの不具合を報告し、\n即座にブロック解除が必要な場合"]
        L1_Action["💻 操作: python3 homeshield.py toggle\n--ip 192.168.1.1"]
        L1_Time["⏱️ 所要時間: 1秒未満"]
        L1_Impact["✅ 影響: デーモンを起動したまま、\nDNS を非ブロックのパススルーへ戻す"]
    end

    %% レベル 2 詳細
    subgraph L2_Detail["🟡 レベル 2: エンジンフォールバック・ロールバック"]
        L2_When["⚡ 発動条件: デーモンのカーネルパニックや\nアーキテクチャ警告が発生した場合"]
        L2_Action["💻 操作: python3 homeshield.py deploy\n--ip 192.168.1.1 --engine shell"]
        L2_Time["⏱️ 所要時間: 5秒未満"]
        L2_Impact["✅ 影響: Rust バイナリを停止し、\nadblock.sh ループ + watchdog.sh を起動"]
    end

    %% レベル 3 詳細
    subgraph L3_Detail["🔴 レベル 3: 完全ゲートウェイ・ロールバック"]
        L3_When["⚡ 発動条件: ゲートウェイのファームウェア更新、\nISP メンテナンス、または恒久的な削除"]
        L3_Action["💻 操作: python3 homeshield.py uninstall\n--ip 192.168.1.1"]
        L3_Time["⏱️ 所要時間: 30秒未満"]
        L3_Impact["✅ 影響: 100% 工場出荷時状態へ復元。\nFlash ROM 上に残存ファイルなし"]
    end

    %% レベル 3 手動緊急対応
    subgraph L3_Manual["🚨 レベル 3: 手動緊急復旧 (Telnet)"]
        M1["1. killall homeshield-daemon\n    watchdog.sh adblock.sh"]
        M2["2. iptables/ip6tables -D\n    全 DNS リダイレクトルールを消去"]
        M3["3. /var/tmp/hosts.base を復元\n    (フォールバック: 127.0.0.1 localhost)\n    killall -HUP dnsmasq"]
        M4["4. rm -rf /userconfig/homeshield-*\n    /userconfig/adblock.*\n    /userconfig/watchdog.sh\n    /userconfig/whitelist.txt"]
    end

    %% レベル 4 詳細
    subgraph L4_Detail["🔵 レベル 4: デバイス＆スマートTV ロールバック"]
        L4_When["⚡ 発動条件: デブロートした TV/デバイスの\nパッケージが UI に予期しない副作用を起こした場合"]
        L4_Action1["🤖 自動スクリプト: sh backups/restore_ip_ts.sh"]
        L4_Action2["💻 CLI: cargo run --release --manifest-path rust/Cargo.toml\n-p homeshield-cli -- device restore --target device_ip"]
        L4_Impact["✅ 影響: 無効化されたすべての Android パッケージを\n元の有効な状態へ戻す"]
    end

    %% 接続
    L1 --> L1_When
    L1 --> L1_Action
    L1 --> L1_Time
    L1 --> L1_Impact

    L2 --> L2_When
    L2 --> L2_Action
    L2 --> L2_Time
    L2 --> L2_Impact

    L3 --> L3_When
    L3 --> L3_Action
    L3 --> L3_Time
    L3 --> L3_Impact
    L3_Detail --> L3_Manual

    L4 --> L4_When
    L4 --> L4_Action1
    L4 --> L4_Action2
    L4 --> L4_Impact

    %% スタイリング
    classDef hierarchy fill:#f3e5f5,stroke:#6a1b9a,stroke-width:2px,color:#4a148c
    classDef level1 fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px,color:#1b5e20
    classDef level2 fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef level3 fill:#ffebee,stroke:#b71c1c,stroke-width:2px,color:#7f0000
    classDef level4 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef manual fill:#fafafa,stroke:#757575,stroke-width:1px,stroke-dasharray: 5 5,color:#424242

    class Rollback hierarchy
    class L1,L1_When,L1_Action,L1_Time,L1_Impact level1
    class L2,L2_When,L2_Action,L2_Time,L2_Impact level2
    class L3,L3_When,L3_Action,L3_Time,L3_Impact,L3_Detail level3
    class L3_Manual,M1,M2,M3,M4 manual
    class L4,L4_When,L4_Action1,L4_Action2,L4_Impact level4
```

---

**アーキテクチャ図は独立したファイルとしても参照できます：** [`docs/architecture.mermaid`](docs/architecture.mermaid)

---

## 🛠️ クイックスタート

### 1. 前提条件
- **Rust CLI（推奨）：** 管理用ワークステーション上の Rust ツールチェーン（`cargo`）（macOS / Linux / Windows）
- **Python CLI（レガシー互換）：** Python 3.9+（`python3 homeshield.py ...`）
- LAN 上からアクセス可能（デフォルト：`192.168.1.1`）で、Telnet または Factory Mode にアクセス可能なターゲットルーター

### 2. ワンコマンド・デプロイ
組み込み Rust デーモンをルーターにデプロイします：
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- deploy --ip 192.168.1.1 --engine auto
# または Python 互換ラッパー経由で実行：
python3 homeshield.py deploy --ip 192.168.1.1 --engine rust

# 強化された ZTE F6107A (PON_6.0 / PON_7.0+) またはカスタム Telnet 認証情報を使う場合：
# (unlock-config はデフォルトで RFC1918 ホワイトリスト＆0600 パーミッション付きの LAN 限定 RemoteAccess=0 に設定されます。WAN アクセスが必要な場合のみ --allow-remote-admin を追加してください)
python3 homeshield.py unlock-config --config config.bin --inspect
python3 homeshield.py unlock-config --config config.bin --serial <GPON_SN> --mac <MAC>
# Payload Type 5 が独自の ISP キーを使用している場合は、明示的な 16進キー（または HOMESHIELD_CONFIG_KEY / HOMESHIELD_CONFIG_IV）を指定してください：
python3 homeshield.py unlock-config --config config.bin --key hex:<64-hex> --iv hex:<32-hex>
# Web UI（LAN ポート 2-4）経由で config_unlocked.bin をリストアした後：
python3 homeshield.py deploy --ip 192.168.1.1 --no-factory --telnet-user root --telnet-pass admin
# またはカスタムの Factory Mode 認証情報を渡す場合（PON_7.0 re_rand= Protocol V3 / 強化版 webFac が有効な場合）：
python3 homeshield.py deploy --ip 192.168.1.1 --factory-user <user> --factory-pass <pass>
```
*(HomeShield は揮発性 RAM 上で自動的に Canary テストを実行します。バイナリが検証に失敗した場合は、シームレスに POSIX シェルエンジンへロールバックします。)*

### 2a. CI/CD デプロイステータス
リポジトリには、テスト、ARMv7 ビルド成果物、ブロックリスト公開、および提案されたルーターデプロイ経路用の GitHub Actions ワークフローが含まれています。**このルーターデプロイ用ワークフローは、無人の本番運用向けにはまだ検証されていません。** 現在の QEMU テストではジョブを確実に失敗させることができず、`skip_canary` 入力は未使用であり、手動ディスパッチもリリースジョブに入ります。

さらに、ルーターデプロイジョブには LAN 内の専用セルフホストランナー（`self-hosted`、`linux`、`arm` ラベル）、保護された GitHub 環境、および `ROUTER_IP`、`ROUTER_FACTORY_USER`、`ROUTER_FACTORY_PASS` シークレットが必要です。このランナーでは、信頼できないプルリクエストのコードを実行してはなりません。ワークフローファイルが存在すること自体が、ランナーのプロビジョニング完了や本番対応済みを意味するものではありません。

正確なローカルチェック手順、ワークフローの境界、および未解決の CI/CD セーフガードについては、[CONTRIBUTING.md](CONTRIBUTING.md) および [エンジニアリング・ハンドオフ](docs/HANDOFF.md) を参照してください。ビルド・テスト成果物の生成のみを行う場合は [`rust-daemon.yml`](.github/workflows/rust-daemon.yml) を使用してください（ルーターへのデプロイは行いません）。

### 3. ライブステータスの確認
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- status --ip 192.168.1.1
```
*出力例：*
```text
Executing 'status' on router 192.168.1.1...
STATUS: ACTIVE
BLOCKED_DOMAINS: 285865
LAST_UPDATE: 2026-11-25 03:06:17
NEXT_UPDATE: IN 0d 23h (autonomous)
ROUTER_AUTONOMY: FULLY_AUTONOMOUS (Rust Daemon PID 10789)
```

### 4. 保護の切り替え（有効 ⇄ 一時停止）
ネットワーク停止ゼロ、ルーター再起動ゼロ、既存接続の切断ゼロで、保護機能を一時停止・再開できます：

<p align="center">
  <img src="docs/images/toggle-feature.png" alt="HomeShield Toggle Feature" width="100%" />
</p>

```bash
# コマンド1つで状態を切り替え
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- toggle --ip 192.168.1.1
```

**仕組み：**
- **アトミック・メモリスワップ：** 揮発性 RAM（`/var/tmp`）内のアクティブな hosts テーブルを切り替え、`SIGHUP` 経由で `dnsmasq` に通知します。切り替えは `100 ms` 未満で完了し、処理中のパケットもドロップしません。
- **デーモンは稼働を継続：** バックグラウンドの自律スーパーバイザーと24時間更新タイマーは影響を受けず動作し続けます。
- **即座に可能な診断検証：** `PAUSED` 時はブロック対象のクエリが本来のアップストリーム IP（`142.250.66.110`）へ解決されます。`ACTIVE` 時は、175k以上のバランス済みドメイン（552k以上の全量フィード由来）が即座に `0.0.0.0` ＆ `::` へ落とされます。

### 5. ホワイトリスト管理とライフサイクル制御
Rust CLI または Python CLI のいずれを使用しても、カスタムドメインのホワイトリスト登録や、保護の開始・一時停止・検証をいつでも実行できます：
```bash
# 有効なホワイトリストを表示
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist list --ip 192.168.1.1
# または Python 経由：python3 homeshield.py whitelist --whitelist-action list

# ドメインを追加
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist add custom-domain.com --ip 192.168.1.1
# または Python 経由：python3 homeshield.py whitelist --whitelist-action add --domain custom-domain.com

# ドメインを削除
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist remove custom-domain.com --ip 192.168.1.1
# または Python 経由：python3 homeshield.py whitelist --whitelist-action remove --domain custom-domain.com

# 明示的なライフサイクル制御（開始/再開、停止/一時停止、確認）
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- stop --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- start --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- check --ip 192.168.1.1
```

### 6. ユニバーサルデバイス＆スマートTV テレメトリシールド（`device` / `tv`）
**Android TV、スマートフォン/タブレット（Xiaomi、Samsung、Huawei、OPPO、Vivo）、IP カメラ、スマートハブ**に対応 — アプリのインストールは一切不要です：
```bash
# 1. ルーターの DHCP/ARP から TV、スマホ、カメラ、IoT デバイスを検出（並列プロービング）
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device discover --ip 192.168.1.1
# またはレガシーエイリアス：cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- tv discover --ip 192.168.1.1

# 2. 対象デバイスにインストール済みのブロートウェア＆OEM テレメトリパッケージを解析
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device analyze --target 192.168.1.50

# 3. 何も変更せずにデブロートをシミュレーション（ドライラン）
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50 --dry-run

# 4. 安全なデブロートを実行（JSON スナップショットとスタンドアロンのロールバックスクリプトを作成）
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50

# 5. いつでも元の状態へ復元
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
# または Python 経由：python3 homeshield.py device --tv-action restore --tv-ip 192.168.1.50
```

---

## 🌐 脅威インテリジェンスソースと更新ライフサイクル

HomeShield は **29の有効で検証済みのアップストリーム脅威インテリジェンスフィード** をキュレーション・同期しており、一般広告、タイ・東南アジア地域の詐欺、賭博トラップ、そしてスマートTV・スマートフォン・IoT カメラ・スマートスピーカー・Windows/macOS PC にわたるネイティブ OEM テレメトリを網羅しています。すべてのリストは GitHub Actions 上で毎日統合・コンパイルされてデュアルスタック DNS シンクホールテーブル（`hosts.txt`）となり、GitHub Pages CDN へ公開されます。

### 🛡️ 検証済みアップストリームフィード分類（29のライブフィード）

| カテゴリ / レイヤー | アップストリームソース＆提供元 | ブロック対象の脅威 | 更新頻度 |
| :--- | :--- | :--- | :---: |
| **グローバル広告＆トラッカー対策** | • [HaGeZi Multi NORMAL](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Ultimate](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Popup Ads](https://github.com/hagezi/dns-blocklists) | クロスサイト広告ネットワーク、ポップアンダー、テレメトリビーコン、悪質なトラッカー | 毎日 |
| **金融詐欺＆フィッシング** | • [HaGeZi Fake Domains](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Threat Intelligence Feeds (TIF Mini)](https://github.com/hagezi/dns-blocklists)<br/>• [StevenBlack Fake News & Gambling](https://github.com/StevenBlack/hosts) | 偽銀行ポータル、偽行政ローン APK、タイポスクワッティングドメイン、認証情報搾取 | 毎日 |
| **タイ＆東南アジア地域特化** | • [hostsVN (SEA Ads & Gambling)](https://github.com/bigdargon/hostsVN)<br/>• [Thai Adblock List (PhyschicWinter9)](https://github.com/PhyschicWinter9/thai-adblock-list)<br/>• [AdBlock Thai Filters (Ads & NextDNS/ABP)](https://github.com/Faelayis/AdBlock-Thai-Filters) | タイ・東南アジアの悪質ポップアップ、地域の違法賭博ポータル、地域特化型詐欺トラッカー | 毎日 |
| **賭博＆アダルトコンテンツ** | • [HaGeZi Gambling Medium](https://github.com/hagezi/dns-blocklists)<br/>• StevenBlack Gambling Alternates | 違法オンラインカジノ、賭博スロットリダイレクト、悪質・搾取的なゲーム広告 | 毎日 |
| **ユニバーサル IoT・スマートTV＆モバイル OEM** | • HaGeZi Native Samsung, LG webOS & Roku<br/>• HaGeZi Native Xiaomi, Huawei, OPPO/Realme & Vivo<br/>• HaGeZi Native Amazon (Echo/FireTV) & Apple<br/>• HaGeZi Native TikTok Telemetry | スマートTVの音声・視聴履歴分析、スマホ OEM テレメトリ、Alexa/HomePod＆IoT ビーコン | 毎週 / 毎日 |
| **Windows＆デスクトップ・テレメトリ** | • [HaGeZi Native Windows & Office](https://github.com/hagezi/dns-blocklists)<br/>• [WindowsSpyBlocker (crazy-max)](https://github.com/crazy-max/WindowsSpyBlocker) | Windows 10/11 診断データ送信、Microsoft Office ＆ Edge テレメトリビーコン | 毎週 / 毎日 |
| **Adblock テストスイート準拠** | • [TurtleCute d3host.txt](https://github.com/Turtlecute33/adblocktest)<br/>• TurtleCute d3host.adblock | 独立系 TurtleCute 130エンドポイント・ベンチマークスイートとの継続的な同期 | 毎週 |
| **Shadowrocket＆ストリーミング** | • [Johnshall Shadowrocket Ad Rules](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever)<br/>• [h2y Shadowrocket Top 500 Banlist](https://github.com/h2y/Shadowrocket-ADBlock-Rules)<br/>• [Froggeric NoYouTubeAdsDNS](https://github.com/froggeric/DNS-blocklists) | ストリーミング広告サーバー、アジア系広告ネットワーク、モバイルインタースティシャル・テレメトリ | 毎週 |
| **バイパス防止＆DoH リーク防御** | • HaGeZi DoH / VPN / Proxy Bypass<br/>• HomeShield Canary Injections (`use-application-dns.net`, `mask.icloud.com`) | 不正な暗号化 DNS バイパス、Firefox DoH トリガー、Apple プライベートリレーのリーク | 毎日 |

### 🔄 更新の仕組みとパフォーマンス設計パターン

HomeShield はクリーンなシステム設計パターンにより、無停止、最小限の RAM（`408 kB`）、そして不要な Flash 摩耗ゼロで毎日の更新を提供します：

```mermaid
graph TD
    %% Tier 0 クラウド自動化
    subgraph Tier0["☁️ Tier 0 クラウド自動化 — 毎日 23:00 UTC / 06:00 ICT (バンコク) 実行"]
        GH["🤖 GitHub Actions"]
        Pull["📥 29フィードを取得\nJoinSet 並列処理"]
        Dedup["🔄 552k+ を重複排除\n→ 175k バランス版 (60/25/5/5/5)"]
        CDN["🚀 CDN 公開\nGitHub Pages 上の hosts.txt"]
        GH --> Pull --> Dedup --> CDN
    end

    %% 毎日の HTTP プル
    CDN -.->|"⬇️ 毎日 HTTP プル (86400秒)"| Supervisor

    %% ブロードバンドゲートウェイ・スーパーバイザー
    subgraph Supervisor["⚙️ ブロードバンドゲートウェイ・スーパーバイザー — Rust デーモン (設計パターン最適化済み)"]
        Step1["🏗️ Step 1: Builder + Flyweight\nHashSet 300k+ 事前確保 ＆ Arc-Whitelist — クローンゼロ"]
        Step2["🔐 Step 2: 整合性＆FNV-1a\n128 KB ストリーミングバッファ差分チェック → Flash 書込ゼロ"]
        Step3["📊 Step 3: Cache-Aside + Pool\nO(1) domain_count サイドカー + 再利用 String バッファ"]
        Step4["⚡ Step 4: アトミック・メモリスワップ\ndnsmasq へ SIGHUP — 100 ms 未満、パケットロスゼロ"]
        Step1 --> Step2 --> Step3 --> Step4
    end

    %% スタイリング
    classDef tier0 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef supervisor fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef step fill:#f5f5f5,stroke:#616161,stroke-width:1px,stroke-dasharray: 5 5,color:#212121

    class Tier0 tier0
    class Supervisor supervisor
    class Step1,Step2,Step3,Step4 step
```

**更新ライフサイクル図も独立したファイルとして利用できます：** [`docs/update-lifecycle.mermaid`](docs/update-lifecycle.mermaid)

---

### ロールバック・シーケンス図

```mermaid
sequenceDiagram
    participant User as 管理者
    participant CLI as homeshield.py / CLI
    participant Router as ゲートウェイルーター
    participant TV as スマートTV / デバイス

    %% レベル 1
    User->>CLI: python3 homeshield.py toggle --ip 192.168.1.1
    CLI->>Router: /var/tmp/hosts ← /var/tmp/hosts.base をアトミック交換
    CLI->>Router: SIGHUP dnsmasq
    Router-->>User: PAUSED (100 ms 未満)

    %% レベル 2
    User->>CLI: python3 homeshield.py deploy --engine shell
    CLI->>Router: kill homeshield-daemon
    CLI->>Router: adblock.sh ループ + watchdog.sh を開始
    Router-->>User: Shell エンジン稼働 (5秒未満)

    %% レベル 3 (CLI)
    User->>CLI: python3 homeshield.py uninstall
    CLI->>Router: プロセス停止、iptables フラッシュ、hosts 復元
    CLI->>Router: rm -rf /userconfig/homeshield-*
    Router-->>User: 工場出荷時状態 (30秒未満)

    %% レベル 3 (手動 Telnet)
    User->>Router: telnet 192.168.1.1
    User->>Router: killall + iptables -D + hosts 復元 + rm -rf
    Router-->>User: 工場出荷時状態

    %% レベル 4
    User->>CLI: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
    CLI->>TV: ADB: pm enable packages...
    TV-->>User: 全パッケージ復元 (10秒未満)
```

### アップデート・シーケンス図

```mermaid
sequenceDiagram
    participant GH as GitHub Actions
    participant CDN as Tier 0 CDN (GitHub Pages)
    participant Daemon as Rust デーモン (ルーター)
    participant DNS as dnsmasq

    GH->>GH: 29フィードを並列取得 (JoinSet)
    GH->>GH: 552k+ を重複排除 → 175k バランス版 (60/25/5/5/5)
    GH->>GH: ホワイトリストを適用
    GH->>CDN: hosts.txt を GitHub Pages へ公開

    Daemon->>CDN: 毎日 HTTP GET (86400秒間隔)
    CDN-->>Daemon: hosts.txt + ETag/Last-Modified

    alt コンテンツ未変更 (FNV-1a 一致)
        Daemon->>Daemon: Flash 書込スキップ、dnsmasq 再読込スキップ
    else コンテンツ変更あり
        Daemon->>Daemon: Builder + Flyweight (HashSet 事前確保)
        Daemon->>Daemon: 整合性チェック + FNV-1a ストリーミング差分確認
        Daemon->>Daemon: Cache-Aside + Pool (O(1) サイドカー)
        Daemon->>Daemon: /var/tmp/hosts へアトミック・メモリスワップ
        Daemon->>DNS: SIGHUP (100 ms 未満で再読込、パケットロスゼロ)
    end
```

#### 手動でアップデートを実行する方法：
```bash
# Rust CLI 経由：
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- update --ip 192.168.1.1

# Python CLI 経由：
python3 homeshield.py update --ip 192.168.1.1
```

---

## 🔒 安全性を重視した設計

HomeShield は、ご家庭のブロードバンド接続を一切中断させないため、厳格な組み込み安全原則に従っています：

| 安全メカニズム | 実装詳細 |
| :--- | :--- |
| **フェイルクローズド・フォールバック** | コンパイルされたブロックリストが破損していた場合でも、既存のルールをそのまま維持し、次のサイクルで安全に再試行します。 |
| **RAM ファースト実行** | バイナリテスト、ダウンロード、フィルタリングはすべて揮発性メモリ（`/var/tmp`）上で実行されます。Flash ROM（`/userconfig/`）は整合性が検証された後にのみ書き込まれます。 |
| **NTP 時刻ズレ防止ガード** | NTP 同期前にルーターが再起動した場合（時刻が 1970 年にリセットされた場合）、タイムスタンプの異常更新を防ぐため時刻同期完了までアップデートを待機します。 |
| **ゼロタッチ TV シールド** | 通信事業者のセットトップボックスやストリーミングメディア機器を自動検出して保護対象から除外し、ライブ TV 放送や OTT 視聴権限が途切れないようにします。 |

### 🔄 多層フェイルセーフ・ロールバック戦略
すべてのデプロイと設定変更は、自動化された4層の復旧階層によって保護されています：

| ロールバック層 | 復旧トリガー | コマンド / 操作 | 復旧時間 |
| :---: | :--- | :--- | :---: |
| **レベル 1** | 誤検知ブロックや広告付き配信の視聴 | `python3 homeshield.py toggle` | **< 100 ms** |
| **レベル 2** | アーキテクチャ / バイナリパニック | `python3 homeshield.py deploy --engine shell` | **< 5 秒** |
| **レベル 3** | ゲートウェイメンテナンス / 完全アンインストール | `python3 homeshield.py uninstall` | **< 30 秒** |
| **レベル 4** | スマートTV デブロートの復元 | `python3 homeshield.py tv --tv-action restore --tv-ip <tv_ip>` | **< 10 秒** |

📖 *包括的なインシデント対応ランブックと手動緊急復旧手順については、完全版の [運用プレイブック＆ロールバック計画](docs/PLAYBOOK.md) をご覧ください。*

---

## 📡 対応ハードウェア＆ネットワークインフラ

HomeShield は、**光回線終端装置（ONT / ONU）**、**OpenWrt ＆ コミュニティ製ゲートウェイ**、**コンシューマー＆プロシューマー向け Wi-Fi ルーター**、**マネージド・レイヤー3 / アクセススイッチ** の4つの主要ハードウェアカテゴリにおける組み込みネットワーク機器をサポートしています。

### 1. 光回線終端装置およびモデム（GPON / EPON / XGS-PON）
| ベンダー＆シリーズ | チップセット＆アーキテクチャ | 実行環境 | 互換性 | デプロイに関する注記 |
| :--- | :--- | :--- | :---: | :--- |
| **ZTE ZXHN F6107A** | ARMv7 Cortex-A9 Dual-Core (ZXIC) | Embedded Linux / BusyBox / dnsmasq | 🟢 **Grade S (10/10)** | リファレンス検証機（`PON_2.0` はワンクリック直接対応、`PON_6.0` は `unlock-config` 経由、`PON_7.0+` の `re_rand=` Protocol V3 検出＆Payload Type 4/5 スキャフォールディングはオフラインシミュレーターで検証済み — `PON_7.0` 実機の `config.bin` サンプルは検証待ち、または `--factory-user`/`--factory-pass` やブリッジモードを使用） |
| **ZTE ZXHN F680 / F670L** | ARMv7 Cortex-A9 Dual-Core | Embedded Linux / BusyBox / dnsmasq | 🟢 **Grade S (10/10)** | Factory Mode Telnet ハンドシェイクに標準対応 |
| **ZTE ZXHN F6600 / F6600P** | ARMv7 / ARMv8 (32-bit compat mode) | Wi-Fi 6 AX3000 Embedded Linux | 🟢 **Grade A (9/10)** | 高スループットゲートウェイ。ネイティブデーモン＆シェルフォールバック対応 |
| **Huawei EchoLife HG8145V5 / EG8145V5** | HiSilicon SD5115 ARMv7-A | Huawei V5 Embedded Linux | 🟡 **Grade B+ (8/10)** | ONT メンテナンスユーティリティ経由での Telnet ロック解除が必要 |
| **FiberHome HG6821M / HG6245D** | ARMv7 / MIPS32 | BusyBox / dnsmasq | 🟢 **Grade A- (8.5/10)** | 汎用 POSIX シェルフォールバックエンジン経由で対応 |
| **Nokia / Alcatel-Lucent G-240W-C / G-2425G-A** | Broadcom ARMv7-A / MIPS | Broadcom Linux Gateway | 🟡 **Grade B (7.5/10)** | Broadcom ONT シェル。POSIX エンジン経由で対応 |

### 2. OpenWrt およびコミュニティ製組み込みゲートウェイ
| ハードウェアプラットフォーム | チップセット＆アーキテクチャ | ファームウェア / OS | 互換性 | デプロイに関する注記 |
| :--- | :--- | :--- | :---: | :--- |
| **GL.iNet GL-MT3000 (Beryl AX) / GL-AXT1800** | MediaTek MT7981 / Qualcomm IPQ6000 | OpenWrt 21.02 / 23.05 | 🟢 **Grade S+ (10/10)** | ネイティブ musl Rust バイナリ、opkg パッケージマネージャー、完全な SSH root 対応 |
| **FriendlyElec NanoPi R2S / R4S / R5S / R6S** | Rockchip RK3328 / RK3399 / RK3568 | OpenWrt / FriendlyWrt / DietPi | 🟢 **Grade S+ (10/10)** | マルチギガビット 2/3ポート・ゲートウェイ。超高速 DNS シンクホール処理 |
| **Raspberry Pi 3B / 4B / CM4 Router Boards** | Broadcom BCM2837 / BCM2711 | OpenWrt / Debian ARM | 🟢 **Grade S+ (10/10)** | 完全ネイティブサポート。数百万件のクエリを負荷ゼロで処理 |

### 3. コンシューマー＆プロシューマー向け Wi-Fi ルーター
| ベンダー＆モデルシリーズ | アーキテクチャ | ファームウェア / OS | 互換性 | デプロイに関する注記 |
| :--- | :--- | :--- | :---: | :--- |
| **ASUS RT-AX88U / RT-AX86U / RT-AC86U** | Broadcom BCM4906 / BCM4908 (ARMv8/v7) | Asuswrt-Merlin | 🟢 **Grade S+ (10/10)** | ネイティブ `dnsmasq.postconf` 統合、JFFS パーティション永続化 |
| **Ubiquiti EdgeRouter X (ER-X) / ER-4** | MediaTek MT7621 / Cavium Octeon | EdgeOS (Debian-based) | 🟢 **Grade A (9/10)** | 汎用 POSIX シェルエンジン、iptables NAT リダイレクト |
| **MikroTik hEX / hAP ac² / hAP ax² / RB5009** | ARM32 / ARM64 / MMIPS | RouterOS v7.x / Container | 🟢 **Grade A- (8.5/10)** | RouterOS Container パッケージまたはレイヤー3 DNS リダイレクト経由で稼働 |
| **Linksys WRT3200ACM / Netgear R7000 / R7800** | Marvell Armada 385 / Broadcom / Qualcomm | OpenWrt / DD-WRT | 🟢 **Grade S (10/10)** | Broadcom/Marvell ARMv7 コア。ネイティブ実行 |

### 4. マネージド・レイヤー3＆アクセススイッチ（エンタープライズ / マルチ VLAN）
HomeShield は、3つの標準的なネットワークデプロイ・トポロジーを通じて、マネージドスイッチ環境へシームレスに統合できます：

| スイッチシリーズ | サポート機能 | 統合方式 | デプロイ・トポロジー |
| :--- | :--- | :--- | :--- |
| **Cisco Catalyst 3560 / 3750 / 3850 / 9200** | L3 ルーティング、Port ACL、PBR | **ポリシーベースルーティング (PBR)** | VLAN 間のすべての UDP/TCP `port 53` 通信を HomeShield ゲートウェイ IP へ直接リダイレクト |
| **Aruba CX 6100 / 6200 / 2930F** | DHCP スヌーピング、Option 6、ACL | **DHCP Option 6 ＆ L3 ルート** | スイッチがすべてのアクセス VLAN へプライマリ DNS サーバーとして HomeShield IP を配布 |
| **MikroTik CRS3xx / Cloud Router Switch** | RouterOS L3 HW オフロード | **L3 HW リダイレクト / Bridge NAT** | 10G/1G スイッチポート全体でワイヤスピードのハードウェアオフロード DNS リダイレクトを実行 |
| **Edgecore / Ubiquiti UniFi Pro Switches** | 802.1Q VLAN、DHCP リレー | **DHCP リレー / Option 6** | IoT、ゲスト、オフィス VLAN を分離しつつ、一元化された DNS 広告/テレメトリ遮断を適用 |

---

## 💻 開発者向け情報とコントリビューション

コミュニティからのコントリビューション、追加の OEM TV フィルターの提供、ハードウェアへのポーティングを歓迎します！

### ローカルでの開発と検証
```bash
# 1. Python および Rust の全テストスイートと POSIX シェル構文/Lint チェックを実行
python3 -m pytest tests/ -v
cargo test --manifest-path rust/Cargo.toml --workspace
sh -n scripts/adblock.sh && sh -n scripts/watchdog.sh && shellcheck -s sh scripts/adblock.sh scripts/watchdog.sh

# 2. 厳格な Rust フォーマット＆静的解析（clippy 警告ゼロ）
cd rust && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings

# 3. オプションの ARMv7 クロスビルド（Docker または Zig + cargo-zigbuild が必要）
bash rust/build-armv7.sh
```

プルリクエストを提出する前に、CI と一致するテストコマンドおよび ARMv7 ワークフローの詳細について、[コントリビューションガイドライン](CONTRIBUTING.md) と [セキュリティポリシー](SECURITY.md) をご確認ください。

---

## 📜 プライバシーとセキュリティ

- **100% プライベート：** HomeShield は完全にあなたの LAN 内で動作します。DNS クエリ、デバイスのテレメトリ、閲覧履歴が記録されたり、ルーター外へ送信されたりすることは一切ありません。
- **クラウドバックエンド不要：** クラウドでのリスト編集・コンパイルは GitHub Actions を通じて公開かつ透明性をもって実行されます。
- 完全な詳細については、[PRIVACY.md](PRIVACY.md) および [SECURITY.md](SECURITY.md) をご覧ください。

---

## ⚖️ クレジットとライセンス

- 脅威フィードおよび広告ブロックリストは [HaGeZi Multi Blocklists](https://github.com/hagezi/dns-blocklists) および [StevenBlack Hosts](https://github.com/StevenBlack/hosts) によって提供されています。
- スマートTV パッケージ解析は Udhay Kumar Bala 氏による [CleanYourTV](https://github.com/udhaykumarbala/cleanyourtv-app) に着想を得ています。
- [MIT License](LICENSE) の下でライセンスされています。

## 🧪 Adblock TurtleCute サイトステータス

- **Apex ドメイン** `https://adblock.turtlecute.org/` は GitHub Pages 経由で正常に名前解決（HTTP 200）されます。
- **WWW サブドメイン** `https://www.adblock.turtlecute.org/` には DNS レコードがなく、`ERR_NAME_NOT_RESOLVED` となります。
- 調査結果は上記の検証メモに記録されています。

本セクションは、検証手順で使用した TurtleCute テストスイートの現在のアクセス可否状況を記録したものです。
