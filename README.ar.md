<!--
Arabic translation of HomeShield README (machine-translated).
For official localized versions, consider contributing native translations.
-->
<div align="center">
 <img src="docs/images/banner-3-steps.png" alt="HomeShield Banner" width="100%" />
</div>

# 🛡️ HomeShield
### درع سيبراني ذاتي على الحافة وبوابة مكافحة الاحتيال للشبكات المنزلية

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
  <b>حماية شاملة ضد المحتالين الماليين، ملفات APK المزيفة للمصارف، البرامج الخبيثة، فخوط المقامرة، وبرمجيات التجسس الخاصة بـ Smart TV — تعمل مباشرة داخل راوترات broadband القياسية دون أجهزة إضافية.</b>
</p>

[Why HomeShield?](#why-homeshield) • [4 Security Pillars](#4-core-security-pillars) • [Comparison](#the-ultimate-comparison-homeshield-vs-alternatives) • [Before & After (97%)](#real-world-verification-before--after) • [Architecture](#architecture) • [Quick Start](#quick-start) • [Blocklist Sources & Updates](#threat-intelligence-sources--update-lifecycle) • [Playbook & Rollback](docs/PLAYBOOK.md) • [FAQ](docs/FAQ.md) • [Appendix](docs/APPENDIX.md)

<p align="center">
  🌐 <b>اللغات:</b> <a href="README.md">English</a> | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | العربية (Arabic) | <a href="README.es.md">Español (Spanish)</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a>
</p>

---

> [!TIP]
> ### ✨ أبرز المستجدات — أحدث إصدار `v1.5.5` ([CHANGELOG](CHANGELOG.md))
> * **بدون تفليش ROM — آمن على الفيرموير الأصلي (Stock Firmware):** يعمل مباشرة في الذاكرة (`/var/tmp`) ويحفظ الملفات في `/userconfig/` فقط دون المساس بأقسام النظام؛ يمكن إزالته والعودة لضبط المصنع في **أقل من 30 ثانية** (و`PON_6.0` عبر استعادة `config.bin` من صفحة الراوتر — [FAQ](docs/FAQ.md)).
> * **حزمة أداء الراوتر المستقل (`v1.5.x` — مُتحقق منها ميدانيًا على ZTE F6107A):** تنسيق Dual-Stack Packed Hosts (`HOSTS_DUAL_STACK=1`، `HOSTS_PACK_SIZE=9` دون أي تسريب IPv6 AAAA) + `hosts-balanced.txt` (175 ألف نطاق) + استرداد ذاكرة `dnsmasq` تلقائيًا (48 ميجابايت) + ضبط Kernel VM، مما خفض `dnsmasq` RSS **77.7 → 22.9 ميجابايت (-71%)** و`/var` tmpfs **59% → 13% (-79%)** وFlash **77% → 33% (-57%)** ورفع `MemAvailable` **24.7 → 97.1 ميجابايت (+3.9×)**.
> * **حصة أولوية التهديدات 60/25/5/5/5 وDNS أمني للطبقة الثانية:** توزيع قائم على الخطورة (P0 الاحتيال والمقامرة الإقليمية 60%، P1 البرمجيات الخبيثة والتصيد 25%، P2 تتبع التلفاز/IoT 5%، P3 منع تجاوز DoH/VPN 5%، P4 الإعلانات 5%) + ضغط النطاقات الفرعية + DNS طبقة ثانية اختياري (`1.1.1.2` + `9.9.9.9` مع احتياطي مزود الخدمة).
> * **مراقبة مستقلة 100% على الراوتر ومسجل Rust DVR:** إرسال مباشر من الراوتر إلى Axiom Cloud دون زيادة ROM (`560 كيلوبايت` RSS، `0 بايت` تآكل Flash، تأكيد HTTP 200) + مراقب LAN بلغة Rust (`8.6 ميجابايت` RSS) + استعادة `ip_forward=0 -> 1` خلال 53.36 ثانية.
> * **توافق PON 7.0:** إضافة Factory Mode Protocol V3 (`re_rand=`) ومحاكي HTTP غير متصل ومطابقة مطالبات BusyBox وتشخيصات تشفير أوضح. ما زال التحقق على جهاز PON 7.0 فعليًا معلقًا.
> * **إصدارات ARMv7 ونشر الراوتر بأمان:** يمرر CI إخفاقات اختبارات QEMU، وينشئ GitHub Release لوسوم `v*` فقط، ويجعل نشر الراوتر اختياريًا خلف فحوص المرجع الموثوق وموافقة canary.
> * **استعادة مستقلة لتمرير LAN:** يعيد مشرفا Shell وRust قيمة `ip_forward=1` عندما تكون القيمة `0` تمامًا، بصرف النظر عن حالة WAN، مع تحقق القراءة وضوابط `DRY_RUN` وKill Switch. وتم التحقق ميدانيًا من استعادة تعليق Deceive وقواعد DNAT في ZTE F6107A دون إعادة تشغيل.
> * **أمن الإصدار والحوكمة:** أضيفت صلاحيات سير عمل محدودة، وأزيلت القيمة الاحتياطية الثابتة `admin` للراوتر، ووُضعت معايير DoD وفحوص دفع الوسوم وخطاف Stop للتنبيهات المفتوحة في Code Scanning.
> * **أبرز المستجدات للغات المحلية:** تلخص ملفات README الستة عشر الإصدار الحالي؛ ويتحقق خطاف مزامنة الوثائق من شارات الإصدار والملخصات وملفي Appendix وHandoff مقابل `CHANGELOG.md`.
> * **أمان سلسلة الإمداد (Supply-Chain):** كل ملفات ARMv7 (`statically linked musl`) موقّعة عبر **Cosign keyless signature** مع **SLSA Level 3 build provenance** (ولا يُنصح بتشغيل النشر التلقائي في CI دون إشراف).

| المؤشر (ZTE F6107A) | v1.2.0 | v1.5.5 | التحسن |
| :--- | :---: | :---: | :---: |
| **`dnsmasq` RAM (RSS)** | 77.7 MB | **22.9 MB** | **-71%** |
| **`/var` tmpfs** | 59% | **13%** | **-79%** |
| **`/userconfig` Flash** | 77% | **33%** | **-57%** |
| **`MemAvailable`** | 24.7 MB | **97.1 MB** | **+3.9×** |

---

## 🏛️ المعمارية

HomeShield يستخدم **بنية حافة بدون قفزات ومفصولة** — الموجّه يتولى اعتراض DNS على مستوى الشبكة.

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

➡️ التوثيق الكامل: [README.md](README.md)

