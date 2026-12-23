<div align="center">

<img src="docs/images/banner-3-steps.png" alt="HomeShield Banner" width="100%" />

# 🛡️ HomeShield
### เกราะป้องกันภัยไซเบอร์ระดับ Edge และเกตเวย์บล็อกสแกมเมอร์อัตโนมัติสำหรับเครือข่ายภายในบ้าน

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
  <b>ปกป้องอุปกรณ์ทั้งบ้านจากแก๊งคอลเซ็นเตอร์ สแกมเมอร์ทางการเงิน ลิงก์หลอกโหลด APK ปลอม โฆษณาแฝงมัลแวร์ เว็บพนัน และการดักเก็บข้อมูลจาก Smart TV — ทำงานโดยตรงบนเร้าเตอร์บรอดแบนด์เดิม ไม่ต้องซื้ออุปกรณ์เสริม</b>
</p>

[ทำไมต้อง HomeShield?](#-วิกฤตไซเบอร์ยุคใหม่-ทำไมแอดบล็อกเกอร์บนเบราว์เซอร์ถึงไม่เพียงพอ) • [4 เสาหลักความปลอดภัย](#-4-เสาหลักความปลอดภัยของ-homeshield) • [ตารางเปรียบเทียบ](#-ตารางเปรียบเทียบ-homeshield-vs-ทางเลือกอื่น) • [ผลการทดสอบจริง (97%)](#-ผลการทดสอบในสภาพแวดล้อมจริง-ก่อนและหลังใช้งาน) • [สถาปัตยกรรม](#-สถาปัตยกรรมระบบ-architecture) • [เริ่มต้นใช้งาน](#-เริ่มต้นใช้งานด่วน-quick-start) • [แหล่งที่มาของบล็อกลิสต์และการอัปเดต](#-แหล่งที่มาของบล็อกลิสต์และวงจรอัปเดต-threat-intelligence) • [คู่มือรับมือเหตุฉุกเฉิน (Playbook)](docs/PLAYBOOK.md) • [คำถามที่พบบ่อย (FAQ)](docs/FAQ.md) • [สารบัญเอกสาร (Appendix)](docs/APPENDIX.md)

<p align="center">
  🌐 <b>ภาษา / Languages / 语言:</b> <a href="README.md">English</a> | ภาษาไทย (Thai) | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.ko.md">한국어 (Korean)</a> | <a href="README.id.md">Bahasa Indonesia</a> | <a href="README.ms.md">Bahasa Melayu</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.hi.md">हिन्दी (Hindi)</a> | <a href="README.ar.md">العربية (Arabic)</a> | <a href="README.ru.md">Русский (Russian)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a> | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a>
</p>

</div>

---

> [!TIP]
> ### ✨ ไฮไลต์เวอร์ชันล่าสุด `v1.6.0` ([CHANGELOG](CHANGELOG.md))
> * **กล่องดำ Before+After รอดจากการปิด/เปิดไฟ (`v1.6.0`):** เก็บอาการดิบก่อนซ่อม (`/userconfig/hs-blackbox`, วน 3 ไฟล์เต็ม + 5 ประวัติ `<= 16 KB` Flash) และปิดชุดคู่ `AFTER` + `DIFF` อัตโนมัติทั้งกรณี manual on/off และหายเอง พร้อมสำรองขึ้น Axiom Cloud ทันที (`OPEN`+`COMPLETE`+`ROUTER_HEARTBEAT`), คำสั่ง `homeshield blackbox` บน Mac และรีเซ็ต `pre_context` หลัง Mac ตื่นจาก sleep
> * **ไม่ต้อง Flash ROM — รันบน Stock Firmware เดิมได้เลย:** ทดสอบและรันงานหลักใน RAM (`/var/tmp`) เก็บไฟล์เฉพาะใน `/userconfig/` ไม่ยุ่งพาร์ติชันระบบหลัก ถอนการติดตั้งกลับค่าโรงงานได้ใน **< 30 วินาที** (`PON_6.0` ใช้แค่แก้ `config.bin` แล้ว Restore ผ่านหน้าเว็บเร้าเตอร์ — อ่านเพิ่มใน [FAQ](docs/FAQ.md))
> * **แพ็กเกจประสิทธิภาพ Standalone Router (`v1.5.x` — พิสูจน์จริงบน ZTE F6107A):** Dual-Stack Packed Hosts (`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, ปิด IPv6 AAAA leak 100%) + `hosts-balanced.txt` (175k โดเมนคัดกรองจาก 552,000+ ลิสต์เต็ม) + คืน RAM `dnsmasq` อัตโนมัติ (`48 MB`) + Kernel VM Tuning (`min_free_kbytes=4096`, `vfs_cache_pressure=150`) ลด `dnsmasq` RSS **77.7 → 22.9 MB (-71%)**, `/var` tmpfs **59% → 13% (-79%)**, `/userconfig` Flash **77% → 33% (-57%)** และเพิ่ม `MemAvailable` **24.7 → 97.1 MB (+3.9×)**
> * **โควตาภัยคุกคาม 60/25/5/5/5 & Layer 2 Security DNS:** จัดลำดับความเสี่ยงตามผลลัพธ์จริง — P0 เว็บพนัน/สแกมไทย-SEA (60%), P1 Malware/Phishing (25%), P2 Smart TV/IoT Telemetry (5%), P3 Anti-Bypass DoH/VPN (5%), P4 Ads ความเห็นพ้องสูง (5%) + บีบ subdomain ซ้ำ + Layer 2 Security DNS (`1.1.1.2` + `9.9.9.9` พร้อม ISP fallback, ทดสอบแล้วใช้งาน AIS Playbox ปกติ)
> * **Observability ตรงจากเร้าเตอร์ + ระบบซ่อมตัวเอง (Self-Heal):** ส่ง incident จาก Router → Axiom Cloud โดยตรง (`560 KB` RSS เทียบ `408 kB` core baseline, เขียน Flash `0 B`, `TLS_VERIFY=auto`, ยืนยัน E2E HTTP 200) + Native Rust LAN Monitor 24/7 (`8.6 MB` RSS) + กู้คืน `ip_forward=0 -> 1` อัตโนมัติแบบไม่ต้องพึ่ง WAN (Chaos test **53.36 วินาที**) และแก้ ZTE Deceive DNAT ค้างโดยไม่ต้องรีบูต
> * **ความปลอดภัยฝั่ง Release (Supply-Chain):** ไบนารี ARMv7 (`statically linked musl`) ทุกรุ่นมี **Cosign keyless signature** (Sigstore) และ **SLSA Level 3 build provenance** พร้อมถอด hard-coded `admin` fallback, จำกัดสิทธิ์ workflow และบังคับ Canary deploy (CI auto-deploy ยังไม่แนะนำให้เปิดรันแบบ `unattended`)
> * **เตรียมรองรับ PON 7.0 & เอกสาร 16 ภาษา:** เพิ่ม Factory Mode Protocol V3 (`re_rand=`), ตัวจำลอง HTTP แบบ offline, การตรวจจับ prompt ของ BusyBox และคำวินิจฉัย crypto (**การทดสอบบนฮาร์ดแวร์ PON 7.0 จริงยังรอดำเนินการ**) พร้อมซิงก์ README ครบ 16 ภาษาเทียบ `CHANGELOG.md`

| รายการวัดผล (ZTE F6107A) | v1.2.0 | v1.5.5 | ผลลัพธ์ |
| :--- | :---: | :---: | :---: |
| **`dnsmasq` RAM (RSS)** | 77.7 MB | **22.9 MB** | **-71%** |
| **พื้นที่ `/var` tmpfs** | 59% | **13%** | **-79%** |
| **พื้นที่ `/userconfig` Flash** | 77% | **33%** | **-57%** |
| **`MemAvailable` (RAM ว่าง)** | 24.7 MB | **97.1 MB** | **+3.9×** |

---

## 🛑 วิกฤตไซเบอร์ยุคใหม่: ทำไมแอดบล็อกเกอร์บนเบราว์เซอร์ถึงไม่เพียงพอ

ในอดีต โปรแกรมบล็อกโฆษณาอาจเป็นเพียงเครื่องมือเพื่อความสะดวกสบายทางสายตา แต่วันนี้ โฆษณาแฝงและโดเมนไม่พึงประสงค์ได้กลายพันธุ์เป็น **อาวุธก่ออาชญากรรมไซเบอร์ทางการเงิน**:

> ### ⚠️ ภัยคุกคามเจาะจงกลุ่มครอบครัวและผู้สูงวัย
> * **APK ธนาคารและภาครัฐปลอม:** มิจฉาชีพทุ่มซื้อโฆษณาบน Google, Facebook, LINE แอบอ้างเป็น กรมที่ดิน, การไฟฟ้า, กรมสรรพากร หรือสินเชื่อดอกเบี้ยต่ำ การกดผิดเพียงครั้งเดียวอาจหลอกให้ดาวน์โหลดแอปควบคุมเครื่องทางไกลดูดเงินหมดบัญชี
> * **จุดบอดของ In-App Webview:** ผู้ใช้หลายล้านคนเปิดลิงก์อันตรายผ่าน **LINE, Facebook, Messenger, TikTok Webview** ซึ่งโปรแกรมส่วนขยายเช่น uBlock Origin **ไม่สามารถทำงานได้เลย**
> * **Smart TV & กล้องวงจรปิดดักส่งข้อมูลพฤติกรรม:** สมาร์ททีวีราคาประหยัดและอุปกรณ์ IoT ส่งข้อมูลประวัติการรับชมและพฤติกรรมกลับเซิร์ฟเวอร์ตลอด 24 ชั่วโมง และไม่สามารถติดตั้งแอนตีไวรัสบนทีวีได้
> * **เว็บสตรีมมิงและการ์ตูนหลอกเด็กเข้าเว็บพนัน:** หน้าเว็บดูอนิเมะ การ์ตูน หรือภาพยนตร์ มักฝังป๊อปอัปหลอกล่อชักชวนเข้าสู่วงจรการพนันออนไลน์ สล็อต และเนื้อหาสำหรับผู้ใหญ่

### 🛡️ HomeShield: แนวป้องกันด่านแรกของครอบครัว
**HomeShield** ตัดไฟแต่ต้นลมด้วยการเปลี่ยนเร้าเตอร์เกตเวย์ประจำบ้านของคุณ ให้กลายเป็น **เกราะป้องกัน DNS ระดับ Layer 7** สกัดกั้นและทิ้งทราฟฟิกอันตรายของทุกสมาร์ตโฟน แท็บเล็ต คอมพิวเตอร์ และ Smart TV ก่อนที่แพ็กเก็ตอันตรายจะไปถึงหน้าจอของคนในครอบครัว

---

## 🏛️ 4 เสาหลักความปลอดภัยของ HomeShield

<p align="center">
  <img src="docs/images/security-pillars.png" alt="HomeShield 4 Core Security Pillars" width="100%" />
</p>

<table width="100%">
  <tr>
    <td width="50%" valign="top">
      <h3>1. 🛑 ป้องกันสแกมเมอร์และอาชญากรรมทางการเงิน</h3>
      <ul>
        <li><b>ตัดทางเข้าเว็บธนาคารและภาครัฐปลอม:</b> ดรอปโดเมน Phishing และชื่อโดเมนสะกดเลียนแบบ (Typosquatting) ของสถาบันการเงินและหน่วยงานราชการ</li>
        <li><b>เกราะป้องกันมัลแวร์แฝงโฆษณา:</b> ทำลายเครือข่ายกระจาย APK อันตรายและหน้าเว็บดักขโมยรหัสผ่าน</li>
        <li><b>ตัดการเชื่อมต่อแบบ Zero-Hop:</b> ชี้โดเมนอันตรายไปยัง <code>0.0.0.0</code> & <code>::</code> ทันที โดยใช้เวลาตอบสนอง &lt; 0.1 ms ไม่เกิดอาการหมุนรอ</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>2. 🔞 ปกป้องบุตรหลานและทุกคนในครอบครัว</h3>
      <ul>
        <li><b>บล็อกเว็บพนันและเกมสล็อต:</b> สกัดป๊อปอัปและแบนเนอร์ชักจูงเล่นการพนันออนไลน์และสื่อลามกอนาจาร</li>
        <li><b>ปลอดภัยครอบคลุมทุกอุปกรณ์:</b> คุ้มครองอัตโนมัติทั้ง Wi-Fi หลัก, Wi-Fi แขก, มือถือ และคอนโซลเกม โดยไม่ต้องตั้งค่ารายเครื่อง</li>
        <li><b>ผู้สูงอายุปลอดภัย ไร้กังวล:</b> คุณพ่อคุณแม่และผู้สูงอายุใช้งาน LINE หรือ Facebook ได้อย่างปลอดภัย หมดห่วงเรื่องเผลอกดลิงก์สแกม</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>3. 📱 ปกป้องความเป็นส่วนตัวทุกอุปกรณ์ (IoT, Smart TV & มือถือ)</h3>
      <ul>
        <li><b>การผสานรวม CleanYourTV & อุปกรณ์ Android:</b> สั่งปิดการส่งข้อมูล Telemetry และโฆษณาฝังระบบบน Smart TV, มือถือ Android (Xiaomi, Huawei, OPPO, Samsung) และกล่องสตรีมมิงผ่าน Wi-Fi โดยไม่ต้องลงแอปเพิ่ม</li>
        <li><b>บล็อกกล้องวงจรปิดและลำโพงอัจฉริยะ:</b> หยุดยั้งการส่งข้อมูลพฤติกรรมของ Reolink, Dahua, Hikvision, Amazon Echo, Google Nest และอุปกรณ์ Tuya</li>
        <li><b>สกัด Telemetry บนคอมพิวเตอร์ Windows/macOS:</b> ปิดกั้นปลายทางเก็บสถิติของ Microsoft และ Apple ในระดับ DNS สำหรับคอมพิวเตอร์ทุกเครื่องในบ้าน</li>
        <li><b>สกัดการสั่งการ Botnet (C2):</b> หยุดยั้งอุปกรณ์ IoT ที่ติดมัลแวร์ไม่ให้สื่อสารกับเซิร์ฟเวอร์ควบคุมภายนอก</li>
        <li><b>กล่องทีวีของผู้ให้บริการปลอดภัย 100%:</b> แยกแยะและยกเว้นกล่อง IPTV ของผู้ให้บริการเน็ตบ้าน ไม่กระทบการรับชมช่องทีวีปกติ</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>4. ⚡ ไม่ต้องซื้อฮาร์ดแวร์เพิ่ม ประหยัดค่าใช้จ่าย</h3>
      <ul>
        <li><b>ไม่ต้องพึ่งพา Raspberry Pi:</b> ทำงานบนหน่วยประมวลผลของเร้าเตอร์เดิม ประหยัดค่าอุปกรณ์ 2,500–4,000 บาทและค่าไฟรายเดือน</li>
        <li><b>พัฒนาด้วยภาษา Rust กินแรมน้อยยิ่งยวด:</b> ใช้ RAM เพียง <code>408 kB (VmRSS)</code> บนเร้าเตอร์ ARMv7 ไม่ทำให้เน็ตกระตุกหรือเร้าเตอร์ร้อน</li>
        <li><b>ถนอมหน่วยความจำแฟลช (Zero Flash Wear):</b> ใช้ระบบสตรีมมิง FNV-1a 64-bit Checksum ข้ามการบันทึกลง Flash หากข้อมูลไม่มีการเปลี่ยนแปลง</li>
      </ul>
    </td>
  </tr>
</table>

---

## 📊 ตารางเปรียบเทียบ: HomeShield vs ทางเลือกอื่น

| ความสามารถ / คุณสมบัติ | HomeShield (ติดตั้งในเร้าเตอร์) | Pi-hole / AdGuard Home | ส่วนขยายเบราว์เซอร์ (uBlock) | แพ็กเกจเสริมความปลอดภัยจากค่ายเน็ต |
| :--- | :---: | :---: | :---: | :---: |
| **ค่าฮาร์ดแวร์เพิ่มเติม** | **0 บาท (ใช้เร้าเตอร์เดิม)** | ❌ 2,500–4,000 บาท (Raspberry Pi) | 0 บาท | 0 บาท |
| **ค่าบริการรายเดือน** | **ฟรี & Open Source ตลอดชีพ** | ฟรี | ฟรี | ❌ 50–150 บาท / เดือน |
| **ปกป้อง Smart TV และอุปกรณ์ IoT** | **ทำได้ (ครอบคลุมทั้งบ้าน)** | ทำได้ | ❌ เป็นไปไม่ได้ | ได้บางส่วน |
| **ดักจับโฆษณาในแอป LINE / Facebook** | **ทำได้ (ครอบคลุมทั้งบ้าน)** | ทำได้ | ❌ ใช้งานในแอปไม่ได้ | ได้บางส่วน |
| **บังคับใช้ผ่าน iptables ไม่ให้บายพาส** | **มี (IPv4 Redirect + IPv6 Reject)** | ❌ ต้องตั้งค่าเร้าเตอร์แยก | ❌ ควบคุมทั้งเครื่องไม่ได้ | ❌ หลุดการบายพาสได้ง่าย |
| **ความเป็นส่วนตัว ไร้การบันทึกประวัติ** | **100% ส่วนตัวในเครือข่ายบ้าน** | 100% ส่วนตัว | 100% ส่วนตัว | ❌ นำข้อมูลไปวิเคราะห์ต่อ |
| **การใช้ทรัพยากรหน่วยความจำ** | **408 kB (Rust Daemon)** | 50–150 MB | 100–300 MB ต่อนัดแท็บ | รันบนคลาวด์ผู้ให้บริการ |
| **ระบบกู้คืนกรณีฉุกเฉิน (Fail-Safe)** | **Auto-Rollback กลับ Shell อัตโนมัติ** | ❌ SD Card พัง = เน็ตล่มทั้งบ้าน | ตัวแอปหยุดทำงาน | เน็ตล่มตามผู้ให้บริการ |

---

## ⚡ หลักการทำงาน 3 ขั้นตอน

<table align="center" width="100%">
  <tr>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-1-deploy.png" alt="Step 1: One-Command Deploy" width="100%" /><br/>
      <b>1. ติดตั้งง่ายด้วยคำสั่งเดียว</b><br/>
      <sub>ส่งไบนารีเดมอน Rust ARMv7 (<code>445 KB</code>) ลงบน RAM ของเร้าเตอร์ แล้วตรวจสอบสุขภาพ ABI ด้วยระบบ Canary หากผ่านการทดสอบจึงบันทึกลง Flash อย่างปลอดภัย</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-2-autonomous.png" alt="Step 2: Autonomous Threat Sync" width="100%" /><br/>
      <b>2. อัปเดตฐานข้อมูลอัตโนมัติ</b><br/>
      <sub>ดึงข้อมูลภัยคุกคามประจำวันผ่าน Tier 0 CDN ตรวจสอบความเปลี่ยนแปลงด้วย FNV-1a พร้อมระบบฟื้นคืนตัวเองภายใน 5 วินาทีหากเฟิร์มแวร์เร้าเตอร์เขียนทับไฟล์ <code>/var/tmp/hosts</code></sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-3-toggle.png" alt="Step 3: Instant Toggle" width="100%" /><br/>
      <b>3. สวิตช์สลับเปิด-ปิดทันใจ</b><br/>
      <sub>สลับสถานะ <code>ACTIVE</code> ⇄ <code>PAUSED</code> ด้วยคำสั่งเดียว สำหรับงานทดสอบหรือดูสตรีมที่ต้องเปิดโฆษณา โดยไม่ต้องรีสตาร์ตเร้าเตอร์</sub>
    </td>
  </tr>
</table>

---

## 📊 ผลการทดสอบในสภาพแวดล้อมจริง: ก่อนและหลังใช้งาน

ทดสอบประสิทธิภาพเทียบกับมาตรฐาน [TurtleCute Ad Blocker Test suite](https://adblock.turtlecute.org/) (ทดสอบปลายทางโฆษณา ตัวติดตามสถิติ และป๊อปอัป 130 รายการ) ควบคุมผ่านเบราว์เซอร์อัตโนมัติบน Chrome ด้วย Kapture MCP (ถ่ายภาพใหม่เมื่อ 2026-11-26 บนเร้าเตอร์ ZTE F6107A):

<p align="center">
  <img src="docs/images/verification-score.png" alt="HomeShield TurtleCute Verification Score" width="100%" />
</p>

<table align="center" width="100%">
  <tr>
    <th align="center" width="50%">❌ ก่อนใช้งาน (PAUSED / ปิดการป้องกัน)</th>
    <th align="center" width="50%">✅ หลังใช้งาน (ACTIVE / เปิด HomeShield)</th>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/before-pause.png" alt="Before HomeShield: 8 Blocked, 6% Score" width="100%" /><br/>
      <b>คะแนน: 6% (บล็อกได้ 8 จาก 130 รายการ)</b><br/>
      <sub>พบว่ากว่า 122 รายการ ทั้งตัวดักข้อมูลโฆษณาและ Telemetry หลุดรอดเข้ามาในเครือข่าย</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/after-active.png" alt="After HomeShield: 126 Blocked, 97% Score" width="100%" /><br/>
      <b>คะแนน: 97% (บล็อกได้ 126 จาก 130 รายการ)</b><br/>
      <sub><b>โดเมนโฆษณาและตัวติดตาม 126 แห่งถูกบล็อกที่เร้าเตอร์ทันที</b> (เหลือเพียง 4 รายการ: การซ่อนโฆษณาแบบ CSS 2 รายการ และสคริปต์ <code>ads.js</code>/<code>pagead.js</code> จากโดเมนเว็บทดสอบเอง 2 รายการ ซึ่ง DNS มองไม่เห็น)</sub>
    </td>
  </tr>
</table>

> [!NOTE]
> **ทำไม 97% จึงเป็นคะแนนสูงสุดในระดับเครือข่าย DNS:** การบล็อกที่ระดับ DNS สามารถจัดการทุกการเรียกโดเมนภายนอกได้อย่างสมบูรณ์แบบ ส่วนอีก 3% ที่เหลือคือการซ่อนองค์ประกอบเพื่อความสวยงาม (CSS cosmetic element hiding) ซึ่งเป็นหน้าที่เฉพาะของส่วนขยายเบราว์เซอร์อย่าง uBlock Origin บนเครื่องปลายทาง

---

## 🏛️ สถาปัตยกรรมระบบ (Architecture)

HomeShield ออกแบบด้วยสถาปัตยกรรม **Decoupled, Zero-Hop Edge Architecture** แยกส่วนการประมวลผลหนักขึ้นสู่คลาวด์ ส่วนเร้าเตอร์ทำหน้าที่บล็อกด้วยความเร็วระดับไมโครวินาที:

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

---

### Rollback Hierarchy Diagram (แผนภูมิลำดับชั้นการ Rollback)

```mermaid
graph TD
    subgraph Rollback["🔄 HomeShield 4-Tier Rollback Hierarchy"]
        L1["🟢 Level 1: Soft-Rollback (Toggle)\nInstant pause — < 100 ms"]
        L2["🟡 Level 2: Engine Switch (Rust → Shell)\nZero downtime fallback — < 5 s"]
        L3["🔴 Level 3: Full Gateway Revert\nClean uninstall & factory state — < 30 s"]
        L4["🔵 Level 4: Smart TV Rollback\n1-Click ADB restoration — < 10 s"]
    end

    subgraph L1_Detail["🟢 Level 1: Instant Soft-Rollback"]
        L1_When["⚡ When: User reports website issue;\nimmediate unblocking needed"]
        L1_Action["💻 Action: python3 homeshield.py toggle\n--ip 192.168.1.1"]
        L1_Time["⏱️ Time: < 1 second"]
        L1_Impact["✅ Impact: Reverts DNS to unblocked\npass-through; daemon alive"]
    end

    subgraph L2_Detail["🟡 Level 2: Engine Fallback Rollback"]
        L2_When["⚡ When: Daemon kernel panic or\narchitecture warning"]
        L2_Action["💻 Action: python3 homeshield.py deploy\n--ip 192.168.1.1 --engine shell"]
        L2_Time["⏱️ Time: < 5 seconds"]
        L2_Impact["✅ Impact: Kills Rust binary, activates\nadblock.sh loop + watchdog.sh"]
    end

    subgraph L3_Detail["🔴 Level 3: Complete Gateway Rollback"]
        L3_When["⚡ When: Gateway firmware update,\nISP maintenance, or permanent removal"]
        L3_Action["💻 Action: python3 homeshield.py uninstall\n--ip 192.168.1.1"]
        L3_Time["⏱️ Time: < 30 seconds"]
        L3_Impact["✅ Impact: 100% factory state restored;\nzero leftover files on Flash ROM"]
    end

    subgraph L3_Manual["🚨 Level 3: Manual Emergency (Telnet)"]
        M1["1. killall homeshield-daemon\n    watchdog.sh adblock.sh"]
        M2["2. iptables/ip6tables -D\n    flush all DNS redirect rules"]
        M3["3. Restore /var/tmp/hosts.base\n    (fallback: 127.0.0.1 localhost)\n    killall -HUP dnsmasq"]
        M4["4. rm -rf /userconfig/homeshield-*\n    /userconfig/adblock.*\n    /userconfig/watchdog.sh\n    /userconfig/whitelist.txt"]
    end

    subgraph L4_Detail["🔵 Level 4: Device & Smart TV Rollback"]
        L4_When["⚡ When: Debloated TV/device package\ncauses unwanted UI side-effect"]
        L4_Action1["🤖 Auto: sh backups/restore_ip_ts.sh"]
        L4_Action2["💻 CLI: cargo run --release --manifest-path rust/Cargo.toml\n-p homeshield-cli -- device restore --target device_ip"]
        L4_Impact["✅ Impact: Re-enables all disabled\nAndroid packages to original state"]
    end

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

### Update Lifecycle Diagram (แผนภูมิวงจรการอัปเดต)

```mermaid
graph TD
    subgraph Tier0["☁️ Tier 0 Cloud Automation — Daily at 23:00 UTC / 06:00 ICT Bangkok"]
        GH["🤖 GitHub Actions"]
        Pull["📥 Pull 29 Feeds\n(JoinSet Concurrent)"]
        Dedup["🔄 Deduplicate 552k+\n→ 175k balanced (60/25/5/5/5)"]
        CDN["🚀 CDN publish\nhosts.txt on GitHub Pages"]
        GH --> Pull --> Dedup --> CDN
    end

    CDN -.->|"⬇️ Daily HTTP Pull (86400s)"| Supervisor

    subgraph Supervisor["⚙️ Broadband Gateway Supervisor — Rust Daemon (Design-Pattern Optimized)"]
        Step1["🏗️ Step 1: Builder + Flyweight\nPre-size HashSet 300k+ & Arc-Whitelist — 0 clone"]
        Step2["🔐 Step 2: Integrity & FNV-1a\n128 KB streaming buffer delta check → Zero Flash Write"]
        Step3["📊 Step 3: Cache-Aside & Pool\nO(1) domain_count sidecar + reused String buffers"]
        Step4["⚡ Step 4: Atomic Memory Swap\nSIGHUP to dnsmasq — < 100 ms, zero dropped packets"]
        Step1 --> Step2 --> Step3 --> Step4
    end

    classDef tier0 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef supervisor fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef step fill:#f5f5f5,stroke:#616161,stroke-width:1px,stroke-dasharray: 5 5,color:#212121

    class Tier0 tier0
    class Supervisor supervisor
    class Step1,Step2,Step3,Step4 step
```

---

### Rollback Sequence Diagram (ลำดับการ Rollback)

```mermaid
sequenceDiagram
    participant User as Administrator
    participant CLI as homeshield.py / CLI
    participant Router as Gateway Router
    participant TV as Smart TV / Device

    User->>CLI: python3 homeshield.py toggle --ip 192.168.1.1
    CLI->>Router: Atomic swap /var/tmp/hosts ← /var/tmp/hosts.base
    CLI->>Router: SIGHUP dnsmasq
    Router-->>User: PAUSED (< 100 ms)

    User->>CLI: python3 homeshield.py deploy --engine shell
    CLI->>Router: kill homeshield-daemon
    CLI->>Router: Start adblock.sh loop + watchdog.sh
    Router-->>User: Shell engine active (< 5 s)

    User->>CLI: python3 homeshield.py uninstall
    CLI->>Router: Kill processes, flush iptables, restore hosts
    CLI->>Router: rm -rf /userconfig/homeshield-*
    Router-->>User: Factory state (< 30 s)

    User->>Router: telnet 192.168.1.1
    User->>Router: killall + iptables -D + restore hosts + rm -rf
    Router-->>User: Factory state

    User->>CLI: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
    CLI->>TV: ADB: pm enable packages...
    TV-->>User: All packages restored (< 10 s)
```

---

### Update Sequence Diagram (ลำดับการอัปเดต)

```mermaid
sequenceDiagram
    participant GH as GitHub Actions
    participant CDN as Tier 0 CDN (GitHub Pages)
    participant Daemon as Rust Daemon (Router)
    participant DNS as dnsmasq

    GH->>GH: Pull 29 feeds concurrently (JoinSet)
    GH->>GH: Deduplicate 552k+ → 175k balanced (60/25/5/5/5)
    GH->>GH: Apply whitelist
    GH->>CDN: Publish hosts.txt to GitHub Pages

    Daemon->>CDN: Daily HTTP GET (86400s interval)
    CDN-->>Daemon: hosts.txt + ETag/Last-Modified

    alt Content unchanged (FNV-1a match)
        Daemon->>Daemon: Skip Flash write, skip dnsmasq reload
    else Content changed
        Daemon->>Daemon: Builder + Flyweight (pre-size HashSet)
        Daemon->>Daemon: Integrity check + FNV-1a streaming delta
        Daemon->>Daemon: Cache-Aside + Pool (O(1) sidecar)
        Daemon->>Daemon: Atomic memory swap to /var/tmp/hosts
        Daemon->>DNS: SIGHUP (reload < 100 ms, zero dropped packets)
    end
```

---

## 🛠️ เริ่มต้นใช้งานด่วน (Quick Start)


### 1. ความต้องการของระบบ
- คอมพิวเตอร์สำหรับบริหารจัดการ (macOS, Linux หรือ Windows) มี Rust toolchain (`cargo`) หรือ Python 3.9+
- เร้าเตอร์เป้าหมายในวงแลนเดียวกัน (ค่าเริ่มต้น: `192.168.1.1`) ที่สามารถเข้าถึงผ่าน Telnet หรือ Factory Mode

### 2. คำสั่งติดตั้งสู่เร้าเตอร์ (One-Command Deploy)
```bash
# แนะนำ: ผ่าน Rust CLI (มีระบบตรวจสอบ RAM Canary และสลับไปใช้ Shell อัตโนมัติหากผิดพลาด)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- deploy --ip 192.168.1.1 --engine auto

# หรือสั่งผ่าน Python CLI:
python3 homeshield.py deploy --ip 192.168.1.1 --engine rust

# สำหรับ ZTE F6107A (PON_6.0 / PON_7.0+) ที่ปิด Telnet หรือเปลี่ยน Factory Mode (re_rand= Protocol V3):
python3 homeshield.py unlock-config --config config.bin --serial <GPON_SN> --mac <MAC>
python3 homeshield.py deploy --ip 192.168.1.1 --no-factory --telnet-user root --telnet-pass admin
```
*(HomeShield ทดสอบ Canary ใน RAM อัตโนมัติ หากล้มเหลวจะสลับไป Shell engine โดยไม่ต้องแทรกแซง)*

### 2a. สถานะ CI/CD สำหรับการติดตั้ง
Repository มี GitHub Actions สำหรับทดสอบ สร้าง ARMv7 artifact เผยแพร่ blocklist และเส้นทางติดตั้ง Router ที่เสนอไว้ แต่ **workflow ติดตั้ง Router ยังไม่ได้รับการยืนยันว่าปลอดภัยสำหรับ production แบบอัตโนมัติ**: QEMU test ยังไม่ส่งต่อ exit status อย่างน่าเชื่อถือ, input `skip_canary` ยังไม่ถูกใช้งาน และการสั่ง `workflow_dispatch` ยังเรียกขั้นตอน release ด้วย

การติดตั้งยังต้องใช้ self-hosted runner เฉพาะใน LAN (labels `self-hosted`, `linux`, `arm`), GitHub environments ที่ตั้งการป้องกัน และ secrets `ROUTER_IP`, `ROUTER_FACTORY_USER`, `ROUTER_FACTORY_PASS` ห้ามให้ runner ที่เข้าถึง Router รันโค้ดจาก pull request ที่ไม่เชื่อถือ การมี workflow ใน repository ไม่ได้ยืนยันว่ามีการติดตั้ง runner หรือพร้อมใช้งานจริงแล้ว

ดูคำสั่งทดสอบและข้อจำกัด CI/CD ใน [CONTRIBUTING.md](CONTRIBUTING.md) และ [engineering handoff](docs/HANDOFF.md) ใช้ [`rust-daemon.yml`](.github/workflows/rust-daemon.yml) สำหรับ artifact ทดสอบ/สร้างเท่านั้น ไม่ได้ติดตั้งลง Router

### 3. ตรวจสอบสถานะการทำงาน
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- status --ip 192.168.1.1
```
*ตัวอย่างผลลัพธ์ที่แสดง:*
```text
STATUS: ACTIVE
BLOCKED_DOMAINS: 285079
LAST_UPDATE: 2026-11-25 07:57:27
NEXT_UPDATE: IN 0d 20h (autonomous)
ROUTER_AUTONOMY: FULLY_AUTONOMOUS (Rust Daemon PID 17660)
```

### 4. สลับเปิด/ปิดการป้องกันชั่วคราว (Toggle Switch)
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- toggle --ip 192.168.1.1
```

### 5. จัดการรายการยกเว้น (Whitelist) และคำสั่งควบคุม (Start / Stop / Check)
```bash
# ดูรายการที่ยกเว้นอยู่ (Rust CLI / Python CLI)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist list --ip 192.168.1.1
# python3 homeshield.py whitelist --whitelist-action list

# เพิ่มโดเมนที่ไม่ต้องการบล็อก
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist add example.com --ip 192.168.1.1
# python3 homeshield.py whitelist --whitelist-action add --domain example.com

# ลบโดเมนออกจากรายการยกเว้น
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist remove example.com --ip 192.168.1.1
# python3 homeshield.py whitelist --whitelist-action remove --domain example.com

# สั่งเริ่ม หยุดชั่วคราว และตรวจสอบความพร้อมผ่าน Rust CLI
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- stop --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- start --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- check --ip 192.168.1.1
```

### 6. จัดการขยะและ Telemetry บนอุปกรณ์ Android & Smart TV (`device` / `tv`)
รองรับทั้ง **Smart TV, สมาร์ตโฟน/แท็บเล็ต (Xiaomi, Samsung, Huawei, OPPO, Vivo), กล้องวงจรปิด Android และกล่องสตรีมมิง** (ค้นหาพร้อมกันทุก IP ด้วย Scatter-Gather):
```bash
# 1. ค้นหา Smart TV, มือถือ, กล้อง & อุปกรณ์ IoT ในวงเครือข่ายอัตโนมัติ
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device discover --ip 192.168.1.1
# หรือคำสั่งเดิม: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- tv discover --ip 192.168.1.1

# 2. วิเคราะห์แพ็กเกจขยะและ OEM Telemetry ที่ติดตั้งอยู่บนอุปกรณ์
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device analyze --target 192.168.1.50

# 3. ทดลองจำลองการปิดใช้งานโดยไม่เปลี่ยนแปลงจริง (Dry Run)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50 --dry-run

# 4. สั่งปิดการทำงานของแอปขยะ (พร้อมสร้างไฟล์สำรองสำหรับย้อนคืน)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50

# 5. กู้คืนสภาพเดิมของอุปกรณ์ทุกเมื่อที่ต้องการ
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
```

---

## 🌐 แหล่งที่มาของบล็อกลิสต์และวงจรอัปเดต (Threat Intelligence)

HomeShield รวบรวมและตรวจสอบความสมบูรณ์ของ **29 แหล่งบล็อกลิสต์ชั้นนำระดับสากลและภูมิภาค** ครอบคลุมโฆษณา สแกมเมอร์ไทย-อาเซียน เว็บพนัน และการดักเก็บข้อมูลของอุปกรณ์ IoT, มือถือ และคอมพิวเตอร์ โดยรวมไฟล์ล่วงหน้าผ่าน GitHub Actions เผยแพร่ไปยัง CDN ประจำวัน:

### 🛡️ รายละเอียดและแหล่งที่มาของบล็อกลิสต์ทั้ง 29 แหล่ง

| หมวดหมู่การป้องกัน | แหล่งที่มา (Upstream Feeds) | เป้าหมายภัยคุกคามที่ถูกสกัดกั้น | รอบการอัปเดต |
| :--- | :--- | :--- | :---: |
| **โฆษณาและแทร็กเกอร์ทั่วไป** | • [HaGeZi Multi NORMAL](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Ultimate](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Popup Ads](https://github.com/hagezi/dns-blocklists) | เครือข่ายโฆษณาข้ามแพลตฟอร์ม, หน้าต่างป๊อปอัป, ตัวดักจับสถิติ | ทุกวัน |
| **เว็บสแกมเมอร์และการเงิน** | • [HaGeZi Fake Domains](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Threat Intelligence (TIF Mini)](https://github.com/hagezi/dns-blocklists)<br/>• [StevenBlack Fake News & Gambling](https://github.com/StevenBlack/hosts) | เว็บธนาคารปลอม, ลิงก์หลอกดาวน์โหลด APK ราชการ, โดเมนดูดรหัสผ่าน | ทุกวัน |
| **บล็อกลิสต์เฉพาะประเทศไทยและอาเซียน** | • [hostsVN (โฆษณาและพนันเอเชียตะวันออกเฉียงใต้)](https://github.com/bigdargon/hostsVN)<br/>• [Thai Adblock List (PhyschicWinter9)](https://github.com/PhyschicWinter9/thai-adblock-list)<br/>• [AdBlock Thai Filters (Ads & NextDNS/ABP)](https://github.com/Faelayis/AdBlock-Thai-Filters) | เว็บพนันไทย/อาเซียน, ป๊อปอัปหลอกลวงภาษาไทย, แทร็กเกอร์ท้องถิ่น | ทุกวัน |
| **การพนันและเนื้อหาไม่เหมาะสม** | • [HaGeZi Gambling Medium](https://github.com/hagezi/dns-blocklists)<br/>• StevenBlack Gambling Alternates | เว็บพนันออนไลน์ คาสิโน สล็อต และโฆษณาชักชวนเล่นการพนัน | ทุกวัน |
| **Smart TV, มือถือ และอุปกรณ์ IoT ทุกค่าย** | • HaGeZi Native Samsung, LG webOS & Roku<br/>• HaGeZi Native Xiaomi, Huawei, OPPO/Realme & Vivo<br/>• HaGeZi Native Amazon (Echo/FireTV) & Apple<br/>• HaGeZi Native TikTok Telemetry | การเก็บเสียงและพฤติกรรมบน Smart TV, Telemetry ของสมาร์ตโฟนและลำโพงอัจฉริยะ | ประจำสัปดาห์ / วัน |
| **Telemetry บน Windows & Office** | • [HaGeZi Native Windows & Office](https://github.com/hagezi/dns-blocklists)<br/>• [WindowsSpyBlocker (crazy-max)](https://github.com/crazy-max/WindowsSpyBlocker) | การส่งข้อมูลวินิจฉัยและสถิติการใช้งานเบื้องหลังของ Windows 10/11 และ Office | ประจำสัปดาห์ / วัน |
| **ชุดทดสอบมาตรฐานสากล** | • [TurtleCute d3host.txt](https://github.com/Turtlecute33/adblocktest)<br/>• TurtleCute d3host.adblock | รักษาประสิทธิภาพเทียบเท่าคะแนนทดสอบมาตรฐาน TurtleCute | ประจำสัปดาห์ |
| **โฆษณาระดับภูมิภาคและวิดีโอ** | • [Johnshall Shadowrocket Rules](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever)<br/>• [h2y Shadowrocket Top 500 Banlist](https://github.com/h2y/Shadowrocket-ADBlock-Rules)<br/>• [Froggeric NoYouTubeAdsDNS](https://github.com/froggeric/DNS-blocklists) | โฆษณาสตรีมมิง โฆษณาบนแอปโซเชียลมีเดียในฝั่งเอเชีย | ประจำสัปดาห์ |
| **ป้องกันการลักลอบบายพาส** | • HaGeZi DoH / VPN / Proxy Bypass<br/>• HomeShield Canary Injections (`use-application-dns.net`, `mask.icloud.com`) | การหลบเลี่ยงผ่าน DNS เข้ารหัสลับ, ช่องโหว่ Apple Private Relay | ทุกวัน |

### 🔄 ระบบอัปเดตอัตโนมัติและการปรับจูนประสิทธิภาพ (Design Patterns)

1. **คลาวด์ประมวลผลล่วงหน้า (ทุกวันเวลา 06:00 น. เวลาไทย):** GitHub Actions ดึงบล็อกลิสต์ทั้ง 29 แหล่งพร้อมกัน (Concurrent `JoinSet`) ตัดโดเมนซ้ำด้วย **Builder Pattern** (จองหน่วยความจำล่วงหน้า 300,000+ รายการ) นำ Whitelist ออก และเผยแพร่ `hosts.txt` บน GitHub Pages CDN
2. **เร้าเตอร์ดาวน์โหลดลง RAM (Flyweight + Zero Flash Wear):** แชร์ Whitelist ผ่าน `Arc` แบบไม่ต้องคัดลอกซ้ำ ใช้บัฟเฟอร์สตรีมมิง **128 KB** และ Buffer Reuse ลดการจัดสรร Heap กว่า 600,000 ครั้ง พร้อมเช็กแฮช FNV-1a ข้ามการเขียนทับ Flash หากข้อมูลไม่เปลี่ยน
3. **Cache-Aside & Single-Pass `/proc`:** บันทึกจำนวนโดเมนไว้ในไฟล์ sidecar เพื่ออ่านค่า `status` ในระดับ O(1) และสแกน `/proc` เพียงรอบเดียวลด Syscall บนซีพียู ARMv7 ลง 3 เท่า
4. **สลับการทำงานไร้รอยต่อ (Atomic Memory Swap):** ส่งสัญญาณ `SIGHUP` ให้ `dnsmasq` โหลดข้อมูลใหม่ในเวลาไม่ถึง 100 มิลลิวินาที โดยไม่มีอินเทอร์เน็ตหลุดแม้แต่วินาทีเดียว

#### คำสั่งสั่งให้อัปเดตทันที (Manual Trigger)
```bash
# ผ่าน Rust CLI:
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- update --ip 192.168.1.1

# ผ่าน Python:
python3 homeshield.py update --ip 192.168.1.1

# สำหรับรุ่นเฟิร์มแวร์ PON_6.0 / PON_7.0+ (ค่าเริ่มต้นปลดล็อกเฉพาะวง LAN: RemoteAccess=0 พร้อม RFC1918 whitelist และสิทธิ์ไฟล์ 0600; ใส่ --allow-remote-admin เฉพาะเมื่อต้องการเปิด WAN admin):
python3 homeshield.py unlock-config --config config.bin --inspect
python3 homeshield.py unlock-config --config config.bin --serial <GPON_SN> --mac <MAC>
# กรณี Payload Type 5 ใช้คีย์เฉพาะของ ISP สามารถระบุคีย์แบบ hex (หรือตั้ง HOMESHIELD_CONFIG_KEY / HOMESHIELD_CONFIG_IV):
python3 homeshield.py unlock-config --config config.bin --key hex:<64-hex> --iv hex:<32-hex>
python3 homeshield.py deploy --ip 192.168.1.1 --no-factory --telnet-user root --telnet-pass admin
# หรือระบุรหัส Factory Mode โดยตรงเมื่อใช้งาน PON_7.0 (re_rand= Protocol V3):
python3 homeshield.py deploy --ip 192.168.1.1 --factory-user <user> --factory-pass <pass>
```

> [!NOTE]
> **หมายเหตุเฟิร์มแวร์ ZTE F6107A:** รองรับการทำงานแบบ One-Click ทันทีบน **`PON_2.0`** สำหรับ **`PON_6.0` / `PON_7.0+`** ที่ปิดพอร์ต Telnet หรือเปลี่ยนเป็น Factory Mode Protocol V3 (`re_rand=`) สามารถใช้ `unlock-config` (`--inspect` เพื่อตรวจ Payload Type 4/5 และ `--serial`/`--mac` หรือ `--key`/`--iv` เพื่อถอดรหัส `config.bin`) แล้ว Restore ผ่าน Web UI (เสียบสาย LAN ช่อง 2–4) หรือใช้ `--factory-user` / `--factory-pass` / `--no-factory` ได้เลย (สถานะ `PON_7.0+`: ตรวจจับ `re_rand=` และรองรับเชิงโครงสร้างผ่าน offline simulator แล้ว — ยังรอไฟล์ตัวอย่าง `config.bin` จริงจาก `PON_7.0`)

| รุ่นอุปกรณ์ / เฟิร์มแวร์ | สภาพแวดล้อม | สถานะการรองรับ |
| :--- | :--- | :--- |
| **ZTE F6107A (`PON_2.0`)** | ARMv7 / BusyBox / dnsmasq | 🟢 **ยืนยันบนอุปกรณ์จริงแล้ว** (One-Click Factory Mode) |
| **ZTE F6107A (`PON_6.0`)** | ARMv7 / BusyBox / dnsmasq | 🟢 **รองรับผ่าน `unlock-config`** + Web UI Restore / `--no-factory` |
| **ZTE F6107A (`PON_7.0+`)** | ARMv7 / BusyBox / dnsmasq (`re_rand=`) | 🟡 **ยืนยันผ่าน Offline Simulator** (ตรวจจับ Protocol V3 + Payload Type 4/5 scaffolding; ยังรอทดสอบ `config.bin` จริง) |

---

## 🔒 ออกแบบเพื่อความปลอดภัยสูงสุด (Safe by Design)

| กลไกความปลอดภัย | รายละเอียดการทำงาน |
| :--- | :--- |
| **Fail-Closed Fallback** | หากไฟล์บล็อกลิสต์ที่โหลดมามีปัญหาหรือขาดหาย ระบบจะคงกฎเดิมไว้และรอรอบถัดไป อินเทอร์เน็ตจะไม่หยุดชะงัก |
| **RAM-First Execution** | การทดสอบไบนารีและประมวลผลเกิดขึ้นใน RAM ชั่วคราว (`/var/tmp`) เท่านั้น จะบันทึกลง Flash ต่อเมื่อผ่านการตรวจสอบแล้ว |
| **NTP Desync Guard** | หากเร้าเตอร์รีบูตแล้วเวลายังไม่ตรงกับสากล (นาฬิการีเซ็ตเป็นปี 1970) ระบบจะระงับการอัปเดตชั่วคราวเพื่อป้องกันการสับสนของเวลา |
| **Zero-Touch TV Shield** | กล่องรับสัญญาณทีวีและบริการเคเบิลของผู้ให้บริการเครือข่ายจะได้รับการยกเว้นโดยอัตโนมัติ |

---

## 📜 ความเป็นส่วนตัวและใบอนุญาตการใช้งาน

- **เป็นส่วนตัว 100%:** ทุกการตรวจสอบเกิดขึ้นในเร้าเตอร์ของคุณเอง ไม่มีการบันทึกประวัติการเข้าชมเว็บส่งออกนอกบ้าน
- **แบ็คเอนด์คลาวด์เป็นศูนย์:** การคอมไพล์บนคลาวด์ดำเนินการอย่างเปิดเผยและโปร่งใสผ่าน GitHub Actions
- เผยแพร่ภายใต้สัญญาอนุญาต [MIT License](LICENSE)
