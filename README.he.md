<!--
This is a machine-translated README for HomeShield in Hebrew.
For official support, please use the English version or contribute translations.
-->
<div align="center">
 <img src="docs/images/banner-3-steps.png" alt="HomeShield Banner" width="100%" />
</div>

# 🛡️ HomeShield
### מגן סייבר אוטונומי בקצה וגשר אנטי-הונאה לרשתות ביתיות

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
  <b>הגנה על כל הרשת מפני נוכלים פיננסיים, APK מזויפים של הלוואות, פרסום זדוני, מלכודות הימורים ותוכנות ריגול של Smart TV — פועל ישירות בתוך נתבי פס רחב סטנדרטיים ללא חומרה נוספת.</b>
</p>

[Why HomeShield?](#why-homeshield) • [4 Security Pillars](#4-core-security-pillars) • [Comparison](#the-ultimate-comparison-homeshield-vs-alternatives) • [Before & After (97%)](#real-world-verification-before--after) • [Architecture](#architecture) • [Quick Start](#quick-start) • [Blocklist Sources & Updates](#threat-intelligence-sources--update-lifecycle) • [Playbook & Rollback](docs/PLAYBOOK.md) • [FAQ](docs/FAQ.md) • [Appendix](docs/APPENDIX.md)

<p align="center">
  🌐 <b>שפות:</b> <a href="README.md">English</a> | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | <a href="README.ar.md">العربية (Arabic)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | עברית (Hebrew)
</p>

---

> [!TIP]
> ### ✨ דגשים — גרסה אחרונה `v1.5.5` ([CHANGELOG](CHANGELOG.md))
> * **ללא צריבת ROM — בטוח על Stock Firmware:** רץ בזיכרון (`/var/tmp`) עם קבצים מבודדים ב-`/userconfig/` ללא נגיעה במחיצות המערכת; הסרה למצב יצרן תוך **פחות מ-30 שניות** (`PON_6.0` באמצעות שחזור `config.bin` בממשק הרשת — [FAQ](docs/FAQ.md)).
> * **חבילת ביצועים לראוטר עצמאי (`v1.5.x` — מאומת על ZTE F6107A):** Dual-Stack Packed Hosts (`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, אפס דליפות IPv6 AAAA) + `hosts-balanced.txt` (175k דומיינים) + שחרור אוטומטי של `dnsmasq` heap (48 MB) + כוונון Kernel VM: הורדת `dnsmasq` RSS **77.7 → 22.9 MB (-71%)**, `/var` tmpfs **59% → 13% (-79%)**, Flash **77% → 33% (-57%)** והעלאת `MemAvailable` **24.7 → 97.1 MB (+3.9×)**.
> * **מכסת איומים 60/25/5/5/5 ו-Layer 2 Security DNS:** תעדוף לפי חומרה (P0 הונאות/הימורים אזוריים 60%, P1 נוזקות/פישינג 25%, P2 טלמטריית TV/IoT 5%, P3 מניעת עקיפת DoH/VPN 5%, P4 פרסומות 5%) + דחיסת תת-דומיינים + Layer 2 DNS אופציונלי (`1.1.1.2` + `9.9.9.9` עם גיבוי ISP).
> * **ניטור עצמאי 100% על הראוטר ומקליט Rust DVR:** שליחה ישירה Router → Axiom Cloud ללא ניפוח ROM (`560 KB` RSS, `0 B` שחיקת Flash, אימות HTTP 200) + מוניטור LAN ב-Rust (`8.6 MB` RSS) + שחזור אוטומטי `ip_forward=0 -> 1` ב-53.36 שניות.
> * **תאימות PON 7.0:** נוספו Factory Mode Protocol V3 (`re_rand=`), סימולטור HTTP לא מקוון, זיהוי prompt של BusyBox ואבחון הצפנה ברור יותר. אימות בחומרת PON 7.0 אמיתית עדיין ממתין.
> * **גרסאות ARMv7 ופריסות נתב בטוחות יותר:** CI מעביר כשלי בדיקות QEMU, יוצר GitHub Releases רק עבור תגיות `v*` ומגן על פריסת נתב אופציונלית באמצעות refs מהימנים ואישור canary.
> * **שחזור עצמאי של העברת LAN:** מפקחי Shell ו-Rust משחזרים `ip_forward=1` כאשר הערך הוא בדיוק `0`, ללא תלות במצב WAN, עם בדיקת קריאה והגנות `DRY_RUN`/Kill Switch. שחזור Deceive תקוע אומת בזמן אמת ללא אתחול.
> * **אבטחה וממשל של releases:** נוספו הרשאות workflow מצומצמות, הוסר fallback קשיח של `admin` לנתב, ונקבעו בדיקות DoD ודחיפת תגיות וכן Stop hook להתראות Code Scanning פתוחות.
> * **Highlights בכל השפות:** כל 16 קובצי README מסכמים את הגרסה הנוכחית; hook סנכרון בודק badges, highlights, Appendix ו-Handoff מול `CHANGELOG.md`.
> * **אבטחת Supply-Chain:** כל קובץ ARMv7 (`statically linked musl`) חתום ב-**Cosign keyless signature** וכולל **SLSA Level 3 build provenance** (פריסה אוטומטית ללא השגחה ב-CI אינה מומלצת).

| מדד (ZTE F6107A) | v1.2.0 | v1.5.5 | שיפור |
| :--- | :---: | :---: | :---: |
| **`dnsmasq` RAM (RSS)** | 77.7 MB | **22.9 MB** | **-71%** |
| **`/var` tmpfs** | 59% | **13%** | **-79%** |
| **`/userconfig` Flash** | 77% | **33%** | **-57%** |
| **`MemAvailable`** | 24.7 MB | **97.1 MB** | **+3.9×** |

---

## 🏛️ ארכיטקטורה

HomeShield משתמש ב**ארכיטקטורת קצה מנותקת ללא קפיצות** — הנתב מטפל ביירוט DNS ברמת הרשת.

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

➡️ תיעוד מלא: [README.md](README.md)

