<div align="center">

<img src="docs/images/banner-3-steps.png" alt="HomeShield Banner" width="100%" />

# 🛡️ HomeShield
### Uy tarmoqlari uchun avtonom perimetr kiber-qalqoni va firibgarlikka qarshi shlyuz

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
  <b>Moliyaviy firibgarlar, soxta kredit APK fayllari, zararli reklama (malvertising), qimor tuzoqlari va Smart TV josuslik dasturlaridan butun tarmoq boʻylab himoya — qoʻshimcha qurilmasiz, bevosita standart keng polosali router ichida ishlaydi.</b>
</p>

[Nega HomeShield?](#-zamonaviy-kiberjinoyat-epidemiyasi-brauzer-reklama-bloklagichlari-nega-samara-bermaydi) • [4 ta xavfsizlik ustuni](#-4-ta-asosiy-xavfsizlik-ustuni) • [Taqqoslash](#-yakuniy-taqqoslash-homeshield-va-muqobil-yechimlar) • [Oldin va keyin (97%)](#-amaliy-tekshiruv-oldin-va-keyin) • [Arxitektura](#-arxitektura) • [Tezkor ishga tushirish](#-tezkor-ishga-tushirish) • [Blok-roʻyxat manbalari va yangilanishlar](#-tahdid-razvedkasi-manbalari-va-yangilanish-sikli) • [Qoʻllanma va ortga qaytarish](docs/PLAYBOOK.md) • [FAQ](docs/FAQ.md) • [Ilova](docs/APPENDIX.md)

<p align="center">
  🌐 <b>Tillar / Languages:</b> <a href="README.md">English</a> | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.ko.md">한국어 (Korean)</a> | <a href="README.id.md">Bahasa Indonesia</a> | <a href="README.ms.md">Bahasa Melayu</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.hi.md">हिन्दी (Hindi)</a> | <a href="README.ar.md">العربية (Arabic)</a> | <a href="README.ru.md">Русский (Russian)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a> | Oʻzbekcha (Uzbek)
</p>

</div>

---

> [!TIP]
> ### ✨ Asosiy yangiliklar — Soʻnggi reliz `v1.6.0` ([CHANGELOG](CHANGELOG.md))
> * **Elektr uzilishiga chidamli Before+After Router Blackbox (`v1.6.0`):** Oʻz-oʻzini tiklashdan oldingi xom holatni (`/userconfig/hs-blackbox`, 3 toʻliq slot + 5 tarix `<= 16 KB` Flash) saqlaydi va qoʻlda qayta yoqish yoki tiklanishdan soʻng `AFTER` + `DIFF` ni muhrlaydi; Axiom Cloud (`OPEN`+`COMPLETE`) zaxirasi, `ROUTER_HEARTBEAT`, `homeshield blackbox` va `homeshield monitor` bilan.
> * **ROM qayta yozilmaydi — Stock Firmware uchun xavfsiz:** Bevosita ISP zavod proshivkasida RAM (`/var/tmp`) xotirada va `/userconfig/` ichidagi ajratilgan fayllar bilan ishlaydi (OS boʻlimlariga hech qachon tegmaydi); **< 30 soniyada** zavod holatiga toʻliq qaytariladi (`PON_6.0` standart Web UI `config.bin` tiklashidan foydalanadi — [FAQ](docs/FAQ.md) ga qarang).
> * **Mustaqil router unumdorligi toʻplami (`v1.5.x` — ZTE F6107A da amalda tasdiqlangan):** Dual-Stack Packed Hosts (`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, nol IPv6 AAAA sizib chiqishi) + `hosts-balanced.txt` (552 000+ toʻliq oqimdan 175 ming muvozanatli profil) + `dnsmasq` Heap Auto-Reclaim (`48 MB`) + Kernel VM sozlamalari (`min_free_kbytes=4096`, `vfs_cache_pressure=150`) natijasida `dnsmasq` RSS **77.7 -> 22.9 MB (-71%)**, `/var` tmpfs **59% -> 13% (-79%)**, `/userconfig` Flash **77% -> 33% (-57%)** gacha kamaydi va `MemAvailable` **24.7 -> 97.1 MB (+3.9×)** gacha oshdi.
> * **Natijaga yoʻnaltirilgan 60/25/5/5/5 tahdid kvotasi va 2-qatlam xavfsiz DNS:** Xavf darajasi boʻyicha ustuvor himoyani kafolatlaydi — P0 Tailand/JShO firibgarlik va qimor (60%), P1 zararli dastur/fishing (25%), P2 Smart TV/IoT telemetriyasi (5%), P3 Anti-Bypass DoH/VPN (5%), P4 yuqori ishonchli reklamalar (5%) + subdomenlarni siqish + ixtiyoriy Layer 2 Security DNS (`1.1.1.2` + `9.9.9.9` ISP zaxirasi bilan, AIS Playbox da tekshirilgan).
> * **100% mustaqil router kuzatuvi va mustaqil LAN yoʻnaltirish tiklanishi:** ROM ga qoʻshimcha yuklamasiz Router -> Axiom Cloud toʻgʻridan-toʻgʻri hodisa yuborishi (`408 kB` bazaviy darajaga nisbatan `560 KB` RSS Rust demoni, `0 B` Flash yeyilishi, `TLS_VERIFY=auto`, E2E HTTP 200 tasdiqlangan) + mahalliy Rust 24/7 LAN Monitor (`8.6 MB` RSS) + tartibsizlik sinovidan oʻtgan `ip_forward=0 -> 1` **53.36 s** da oʻzini tiklash (WAN dan mustaqil) va jonli ZTE Deceive DNAT ni qayta yuklamasdan tiklash.
> * **Xavfsizroq ARMv7 relizlari va router oʻrnatishlari / Reliz xavfsizligi va boshqaruvi:** Har bir ARMv7 (`statically linked musl`) reliz binnar fayli **Cosign kalitsiz imzosi** (Sigstore) va **SLSA Level 3 yigʻish kelib chiqishi (build provenance)** bilan imzolanadi; routerdagi qattiq kodlangan `admin` zaxirasi olib tashlangan, eng kam imtiyozli ish oqimlari va majburiy Canary tasdiqlash darvozalari joriy etilgan (nazoratsiz CI router avto-oʻrnatishi tavsiya etilmaydi).
> * **PON 7.0 mosligi va mahalliylashtirilgan reliz yangiliklari:** Factory Mode Protocol V3 (`re_rand=`), oflayn HTTP simulyatori, BusyBox soʻrov satrlarini aniqlash va aniqroq kripto-diagnostika qoʻshildi (**jismoniy PON 7.0 qurilmasida tekshirish hali kutilmoqda**). Barcha 16 ta README fayllari `CHANGELOG.md` bilan sinxronlashtirilgan.

| Koʻrsatkich (ZTE F6107A) | v1.2.0 | v1.5.5 | Yaxshilanish |
| :--- | :---: | :---: | :---: |
| **`dnsmasq` RAM (RSS)** | 77.7 MB | **22.9 MB** | **-71%** |
| **`/var` tmpfs bandligi** | 59% | **13%** | **-79%** |
| **`/userconfig` Flash** | 77% | **33%** | **-57%** |
| **`MemAvailable` (Boʻsh RAM)** | 24.7 MB | **97.1 MB** | **+3.9×** |

<p align="center">
  <img src="docs/images/poster_en_v155.jpg" alt="HomeShield v1.5.5 unumdorlik yangilanishi posteri" width="520" />
</p>

---

## 🛑 Zamonaviy kiberjinoyat epidemiyasi: brauzer reklama bloklagichlari nega samara bermaydi

Ilgari reklama bloklagichlari shunchaki vizual qulaylik uchun vosita edi. Bugungi kunda esa yovuz niyatli reklamalar va zararli domenlar **murakkab moliyaviy kiberjinoyat qurollariga** aylangan:

> ### ⚠️ Oilalar va keksalarga qaratilgan tahdid
> * **Soxta davlat va bank APK fayllari:** Firibgarlar ommabop reklama tarmoqlari va ijtimoiy tarmoqlarda arzon reklama joylarini sotib olib, rasmiy kadastr idoralari, elektr taʼminoti korxonalari yoki past foizli bank kreditlari niqobi ostida harakat qiladi. Bitta tasodifiy bosish qurbonlarni parol oʻgʻirlovchi yoki masofaviy boshqaruv APK fayllarini yuklab olishga undaydi.
> * **Ilova ichidagi Webview koʻr hududi:** Millionlab foydalanuvchilar zararli havolalarni bevosita **LINE, Facebook, Messenger va TikTok webview** oynalarida ochadilar. uBlock Origin kabi brauzer kengaytmalari bu ilovalar ichida **ishlay olmaydi**.
> * **Smart TV va IoT nazoratsiz josus sifatida:** Smart TV lar, arzon striming pristavkalari va IoT kuzatuv kameralari uzluksiz ravishda xulq-atvor tahlillarini uzatadi yoki botnetlarga qoʻshib olinish xavfi ostida qoladi. Smart TV ga antivirus dasturini oʻrnatib boʻlmaydi.
> * **Bolalar va qimor tuzoqlari:** Multfilm, anime va oʻyin striming portallari bolalarni onlayn qimor, slotlar va kattalar kontentiga yoʻnaltiruvchi aldamchi qalqib chiquvchi oynalar bilan toʻlib ketgan.

### 🛡️ HomeShield: Sizning birinchi himoya chizigʻingiz
**HomeShield** ushbu epidemiyani ildizidan hal qiladi — u oddiy uy shlyuzlari va keng polosali routerlarni chetlab oʻtib boʻlmaydigan **7-qatlam (Layer 7) DNS kiber-qalqoniga** aylantiradi. Zararli paketlar oilangiz ekranlariga yetib bormasdan oldin uyingizdagi har bir smartfon, planshet, kompyuter va Smart TV uchun xavfli trafikni ushlab qoladi va toʻxtatadi.

---

## 🏛️ 4 ta asosiy xavfsizlik ustuni

<p align="center">
  <img src="docs/images/security-pillars.png" alt="HomeShield 4 ta asosiy xavfsizlik ustuni" width="100%" />
</p>

<table width="100%">
  <tr>
    <td width="50%" valign="top">
      <h3>1. 🛑 Firibgarlikka va moliyaviy kiberjinoyatga qarshi himoya</h3>
      <ul>
        <li><b>Soxta bank va davlat portallari:</b> Rasmiy muassasalarga taqlid qiluvchi fishing domenlari va typosquatting URL manzillarini sinkhole (tuzoq) ga yoʻnaltiradi.</li>
        <li><b>Malvertising qalqoni:</b> Zararli Android APK fayllari va maʼlumot yigʻuvchilarni tarqatuvchi aldamchi reklama tarmoqlarini zararsizlantiradi.</li>
        <li><b>Nol-sakrashli uzish (Zero-Hop):</b> Zararli domenlarni darhol <code>0.0.0.0</code> va <code>::</code> ga hal qiladi, ulanishlarni &lt; 0.1 ms ichida kutish kechikishisiz tugatadi.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>2. 🔞 Oila va bolalar himoyasi</h3>
      <ul>
        <li><b>Qimor va slot tuzoqlarini bloklagich:</b> Tajovuzkor pop-under reklamalarni, slot-kazino bannerlarini va yirtqich qimor tarmoqlarini toʻsadi.</li>
        <li><b>Barcha qurilmalarda xavfsiz koʻrish:</b> Har bir mijozni alohida sozlamasdan barcha shaxsiy qurilmalar, mehmon Wi-Fi va oʻyin konsollarida avtomatik ishlaydi.</li>
        <li><b>Keksalar himoyasi kafolati:</b> LINE yoki Facebook dan foydalanayotgan buvi-buvalar va ota-onalar hech qanday sozlashsiz uzluksiz himoyalanadi.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>3. 📱 Universal IoT va qurilma maxfiyligi qalqoni</h3>
      <ul>
        <li><b>CleanYourTV va Android qurilmalari integratsiyasi:</b> Qurilmaga ilova oʻrnatmasdan Wi-Fi orqali Android/Google TV, smartfonlar (Xiaomi, Huawei, OPPO, Samsung) va striming tayoqchalaridagi bezovta qiluvchi OEM telemetriyasi va homiylik reklamalarini oʻchiradi.</li>
        <li><b>IP kamera va aqlli karnay telemetriyasini bloklash:</b> Reolink, Dahua, Hikvision, Amazon Echo, Google Nest va Tuya qurilmalarining bulut serverlariga xulq-atvor maʼlumotlarini sizdirishini toʻxtatadi.</li>
        <li><b>Windows/macOS kompyuter telemetriya qalqoni:</b> DNS qatlamida Microsoft va Apple OS telemetriya nuqtalarini bloklaydi va LAN dagi barcha PC hamda Mac larni mijoz dasturisiz qamrab oladi.</li>
        <li><b>C2 va botnetni uzish:</b> Buzilgan IoT qurilmalari va kameralarning Command & Control serverlariga signal yuborishini toʻxtatadi.</li>
        <li><b>Operator pristavkalari uchun xavfsiz:</b> Qonuniy translyatsiyalarda uzilish boʻlmasligi uchun operator IPTV pristavkalarini avtomatik aniqlaydi va saqlab qoladi.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>4. ⚡ Qoʻshimcha apparatsiz va bepul ustunlik</h3>
      <ul>
        <li><b>Raspberry Pi kerak emas:</b> Bevosita mavjud keng polosali routeringizda ishlaydi (apparat xarajati uchun $80+ va doimiy elektr energiyasini tejaydi).</li>
        <li><b>Oʻta yengil Rust:</b> Ikki yadroli ARMv7 routerlarda atigi <code>408 kB RAM (VmRSS)</code> isteʼmol qiladi — protsessor yuklanishi va tarmoq kechikishi nolga teng.</li>
        <li><b>Nol Flash yeyilishi (NAND):</b> Router Flash xotirasiga ortiqcha yozishlarni oʻtkazib yuborish uchun oqimli FNV-1a 64-bitli nazorat summalaridan foydalanadi.</li>
      </ul>
    </td>
  </tr>
</table>

---

## 📊 Yakuniy taqqoslash: HomeShield va muqobil yechimlar

| Xususiyat / Imkoniyat | HomeShield (Shlyuz) | Pi-hole / AdGuard Home | Brauzer kengaytmalari (uBlock) | Pullik ISP «Xavfsiz tarmoq» qoʻshimchasi |
| :--- | :---: | :---: | :---: | :---: |
| **Qoʻshimcha apparat narxi** | **$0 (Mavjud router)** | ❌ $60–$100 (Raspberry Pi) | $0 | $0 |
| **Oylik obuna toʻlovi** | **$0 (Bepul va ochiq kodli)** | $0 | $0 | ❌ Oyiga $2–$5 |
| **Smart TV va IoT ni himoyalaydi** | **Ha — barcha Android qurilmalar** | Ha | ❌ Imkonsiz | Cheklangan |
| **LINE/Facebook Webview larni himoyalaydi** | **Ha (Butun tarmoq boʻylab)** | Ha | ❌ Ilovalar ichida ishlamaydi | Qisman |
| **Apparat darajasida chetlab oʻtishga qarshi** | **Ha (iptables/ip6tables)** | ❌ Router qoidalari kerak | ❌ Qurilmani boshqara olmaydi | ❌ Chetlab oʻtish oson |
| **Maxfiylik va DNS jurnalsizligi** | **LAN da 100% maxfiy** | 100% maxfiy | 100% maxfiy | ❌ DNS metamaʼlumotlarini sotadi |
| **Xotira sarfi** | **408 kB (Rust demoni)** | 50–150 MB | Har bir varaq uchun 100–300 MB | Bulutda boshqariladi |
| **Yagona nosozlik nuqtasi** | **Shell ga avto-qaytarish** | ❌ SD karta buzilishi = Oflayn | Faqat ilova qulashi | ISP uzilishi |

---

## ⚡ Qanday ishlaydi

HomeShield uchta avtonom, operator darajasidagi bosqichda ishlaydi:

<table align="center" width="100%">
  <tr>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-1-deploy.png" alt="1-qadam: Bitta buyruq bilan oʻrnatish" width="100%" /><br/>
      <b>1. Bitta buyruq bilan oʻrnatish</b><br/>
      <sub>Statik soft-float ARMv7 Rust demonini (<code>445 KB</code>) router RAM xotirasiga joylashtiradi, canary tekshiruvlari bilan ABI sogʻligʻini tasdiqlaydi va Flash ga xavfsiz saqlaydi.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-2-autonomous.png" alt="2-qadam: Avtonom tahdid sinxronizatsiyasi" width="100%" /><br/>
      <b>2. Avtonom tahdid sinxronizatsiyasi</b><br/>
      <sub>FNV-1a 64-bitli nol-yeyilishli delta tekshiruvlari yordamida Tier 0 CDN bilan har kuni sinxronlanadi. Agar shlyuz proshivkasi <code>/var/tmp/hosts</code> ni qayta yozsa, &lt;5 s da oʻzini tiklaydi.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-3-toggle.png" alt="3-qadam: Tezkor almashtirish" width="100%" /><br/>
      <b>3. Tezkor almashtirgich (Toggle)</b><br/>
      <sub>Diagnostika tekshiruvi yoki reklama bilan qoʻllab-quvvatlanadigan strimlarni koʻrish uchun routerni qayta yuklamasdan bitta buyruq bilan <code>ACTIVE</code> va <code>PAUSED</code> holatlari orasida almashing.</sub>
    </td>
  </tr>
</table>

---

## 📊 Amaliy tekshiruv: oldin va keyin

Jonli sinov mustaqil [TurtleCute Ad Blocker Test toʻplami](https://adblock.turtlecute.org/) (130 ta reklama serverlari, tahlil kuzatuvchilari, telemetriya nuqtalari va qalqib chiquvchi oynalar) asosida Kapture MCP orqali Chrome brauzer avtomatizatsiyasida **Toggle** funksiyasidan foydalanib oʻtkazildi (ZTE F6107A da 2026-11-26 sanasida qayta qayd etilgan):

<p align="center">
  <img src="docs/images/verification-score.png" alt="HomeShield TurtleCute tekshiruv balli" width="100%" />
</p>

<table align="center" width="100%">
  <tr>
    <th align="center" width="50%">❌ OLDIN (PAUSED / Himoyalanmagan)</th>
    <th align="center" width="50%">✅ KEYIN (ACTIVE / HomeShield yoqilgan)</th>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/before-pause.png" alt="HomeShield dan oldin: 8 ta bloklangan, 6% ball" width="100%" /><br/>
      <b>Ball: 6% (8 / 130 bloklangan)</b><br/>
      <sub>122 dan ortiq reklama kuzatuvchilari, OEM telemetriya chaqiruvlari va tahlil mayoqlari bevosita tarmoq orqali sizib chiqdi.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/after-active.png" alt="HomeShield dan keyin: 126 ta bloklangan, 97% ball" width="100%" /><br/>
      <b>Ball: 97% (126 / 130 bloklangan)</b><br/>
      <sub><b>126 ta reklama va kuzatuvchi domen routerda sinkhole qilindi (atigi 4 tasi bloklanmadi)</b>. Qolgan 4 tasi DNS filtrlash koʻra olmaydigan faqat brauzer darajasidagi testlardir (2 ta kosmetik reklama joy tutuvchisi + 2 ta birinchi tomon <code>ads.js</code>/<code>pagead.js</code> skripti).</sub>
    </td>
  </tr>
</table>

> [!NOTE]
> **Nima uchun 97% tarmoq DNS qatlamida erishish mumkin boʻlgan eng yuqori koʻrsatkich:** DNS sinkhole lari 7-qatlam domen hal qilish darajasida ishlaydi. Test toʻplamida oʻtmagan elementlar kosmetik CSS element yashirish qoidalari va sahifa ichidagi JavaScript skript inyeksiyasi boʻlib, ularni faqat uBlock Origin kabi brauzer kengaytmalari yashira oladi. Tarmoq darajasidagi har bir reklama soʻrovi **nol kechikish** bilan `0.0.0.0` da bloklandi.

> [!TIP]
> **TurtleCute bilan avtomatlashtirilgan 24 soatlik tahdid sinxronizatsiyasi:** Rasmiy [TurtleCute blok-roʻyxatlari](https://github.com/Turtlecute33/adblocktest) (`d3host.txt` va `d3host.adblock`) bevosita HomeShield ning kunlik Tier 0 CDN yigʻish sikliga (`.github/workflows/compile-blocklist.yml`) va routerning zaxira konfiguratsiyalariga (`config/adblock.conf`) integratsiya qilingan boʻlib, test nuqtalariga nisbatan uzluksiz sinxronizatsiya va nol regressiyani taʼminlaydi.

---

## 🏛️ Arxitektura

HomeShield **ajratilgan, nol-sakrashli perimetr arxitekturasidan (Decoupled, Zero-Hop Edge Architecture)** foydalanadi. Router nol kechikish bilan butun tarmoq boʻylab DNS ushlashni bajaradi, Smart TV ni ortiqcha ilovalardan tozalash esa LAN ADB orqali mustaqil hamroh utilita sifatida ishlaydi.

```mermaid
graph TD
    subgraph Tier0["☁️ Tier 0 Bulut perimetri — GitHub Actions kunlik"]
        T0A["📥 29 ta jonli oqimni yuklash
Reklama / Firibgarlik / Tailand-JShO / IoT / PC"]
        T0B["🔄 Dublikatlarni olib tashlash 552,000+ → 175k muvozanatli
60/25/5/5/5 kvota + Subdomen paketi"]
        T0C["🚀 CDN nashr etish (hosts-balanced.txt)
🔐 ARMv7 musl: Cosign + SLSA L3"]
        T0A --> T0B --> T0C
    end
    Tier0 -.->|"⬇️ Kunlik HTTP yuklash (86400s)"| Router
    subgraph Router["🌐 ISP zavod routeri — ROM yozilmaydi (ZTE · Huawei · ASUS · OpenWrt / ARMv7)"]
        subgraph Daemon["⚙️ homeshield-daemon (/var/tmp + /userconfig/)"]
            D1["🦀 408–560 kB VmRSS Rust
0 B Flash yeyilishi (FNV-1a Delta)"]
            D2["🩹 Oʻzini tiklash: ip_forward=0→1 (53.36s)
va ZTE Deceive DNAT (qayta yuklamasdan)"]
            D3["⚡ Heap avto-tozalash (48 MB)
va Kernel VM sozlash"]
        end
        subgraph IPTables["🔒 iptables va ip6tables chetlab oʻtishga qarshi"]
            IP4["IPv4: NAT REDIRECT
UDP/TCP 53 → dnsmasq"]
            IP6["IPv6: FORWARD REJECT
port 53 / 853 (Anti-DoT)"]
        end
        subgraph Dnsmasq["🛡️ dnsmasq Dual-Stack Packed (9/qator, 22.9 MB RSS)"]
            DS1["🚫 Bloklangan → 0.0.0.0 va ::
Nol IPv6 AAAA sizib chiqishi"]
            DS2["✅ Ruxsat etilgan → Ixtiyoriy Layer 2 DNS
1.1.1.2 + 9.9.9.9 (ISP zaxirasi)"]
        end
    end
    subgraph Obs["📡 Mustaqil kuzatuv va DVR"]
        AX["☁️ Axiom Cloud toʻgʻridan-toʻgʻri uzatuvchi
(TLS_VERIFY=auto, 0 B Flash)"]
        MON["🖥️ Mahalliy Rust 24/7 LAN Monitor
(8.6 MB RSS, Ixtiyoriy)"]
    end
    subgraph Clients["📱 Himoyalangan LAN qurilmalari"]
        Mobile["💻 Mobil va kompyuter
iOS · Android · Mac · Windows"]
        SmartTV["📺 Smart TV / IoT / IPTV
Telemetriya bloklangan · AIS Playbox xavfsiz"]
    end
    Daemon -->|"🔐 Chetlab oʻtishga qarshi"| IPTables
    IPTables -->|"↩️ DNS yoʻnaltirish"| Dnsmasq
    Dnsmasq -->|"Sinkhole / Yoʻnaltirish"| Mobile
    Dnsmasq -->|"Sinkhole / Yoʻnaltirish"| SmartTV
    Daemon -.->|"📤 DVR hodisalari"| AX
    MON -.->|"🔍 LAN zondlari"| Router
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
    %% Ortga qaytarish iyerarxiyasi umumiy koʻrinishi
    subgraph Rollback["🔄 HomeShield 4 darajali ortga qaytarish iyerarxiyasi"]
        L1["🟢 1-daraja: Yumshoq qaytarish (Toggle)\nTezkor pauza — < 100 ms"]
        L2["🟡 2-daraja: Dvigatelni almashtirish (Rust → Shell)\nUzilishsiz zaxira — < 5 s"]
        L3["🔴 3-daraja: Shlyuzni toʻliq tiklash\nToza oʻchirish va zavod holati — < 30 s"]
        L4["🔵 4-daraja: Smart TV ni qaytarish\n1 bosishda ADB tiklash — < 10 s"]
    end

    %% 1-daraja tafsilotlari
    subgraph L1_Detail["🟢 1-daraja: Tezkor yumshoq qaytarish"]
        L1_When["⚡ Qachon: Foydalanuvchi sayt muammosini bildirsa;\ndarhol blokdan chiqarish kerak"]
        L1_Action["💻 Harakat: python3 homeshield.py toggle\n--ip 192.168.1.1"]
        L1_Time["⏱️ Vaqt: < 1 soniya"]
        L1_Impact["✅ Taʼsir: DNS ni bloklanmagan oʻtishga\nqaytaradi; demon tirik qoladi"]
    end

    %% 2-daraja tafsilotlari
    subgraph L2_Detail["🟡 2-daraja: Dvigatel zaxira qaytarishi"]
        L2_When["⚡ Qachon: Demon yadro xatoligi yoki\narxitektura ogohlantirishi"]
        L2_Action["💻 Harakat: python3 homeshield.py deploy\n--ip 192.168.1.1 --engine shell"]
        L2_Time["⏱️ Vaqt: < 5 soniya"]
        L2_Impact["✅ Taʼsir: Rust binar faylini toʻxtatadi,\nadblock.sh sikli + watchdog.sh ni yoqadi"]
    end

    %% 3-daraja tafsilotlari
    subgraph L3_Detail["🔴 3-daraja: Shlyuzni toʻliq qaytarish"]
        L3_When["⚡ Qachon: Shlyuz proshivkasi yangilanishi,\nISP xizmati yoki butunlay oʻchirish"]
        L3_Action["💻 Harakat: python3 homeshield.py uninstall\n--ip 192.168.1.1"]
        L3_Time["⏱️ Vaqt: < 30 soniya"]
        L3_Impact["✅ Taʼsir: 100% zavod holati tiklanadi;\nFlash ROM da qoldiq fayllar nol"]
    end

    %% 3-daraja qoʻlda favqulodda
    subgraph L3_Manual["🚨 3-daraja: Qoʻlda favqulodda tiklash (Telnet)"]
        M1["1. killall homeshield-daemon\n    watchdog.sh adblock.sh"]
        M2["2. iptables/ip6tables -D\n    barcha DNS yoʻnaltirish qoidalarini tozalash"]
        M3["3. /var/tmp/hosts.base ni tiklash\n    (zaxira: 127.0.0.1 localhost)\n    killall -HUP dnsmasq"]
        M4["4. rm -rf /userconfig/homeshield-*\n    /userconfig/adblock.*\n    /userconfig/watchdog.sh\n    /userconfig/whitelist.txt"]
    end

    %% 4-daraja tafsilotlari
    subgraph L4_Detail["🔵 4-daraja: Qurilma va Smart TV ni qaytarish"]
        L4_When["⚡ Qachon: Tozalangan TV/qurilma paketi\nkeraksiz UI taʼsirini keltirib chiqarsa"]
        L4_Action1["🤖 Avto: sh backups/restore_ip_ts.sh"]
        L4_Action2["💻 CLI: cargo run --release --manifest-path rust/Cargo.toml\n-p homeshield-cli -- device restore --target device_ip"]
        L4_Impact["✅ Taʼsir: Oʻchirilgan barcha Android\npaketlarini asl holatiga qayta yoqadi"]
    end

    %% Bogʻlanishlar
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

    %% Uslublar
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

**Arxitektura diagrammasi alohida fayl sifatida ham mavjud:** [`docs/architecture.mermaid`](docs/architecture.mermaid)

---

## 🛠️ Tezkor ishga tushirish

### 1. Dastlabki talablar
- **Rust CLI (Tavsiya etiladi):** Boshqaruv ish stansiyangizda (macOS / Linux / Windows) Rust asboblar toʻplami (`cargo`)
- **Python CLI (Eski moslik):** Python 3.9+ (`python3 homeshield.py ...`)
- LAN tarmogʻida ulanish mumkin boʻlgan maqsadli router (sukut boʻyicha: `192.168.1.1`) va Telnet yoki Factory Mode kirish imkoniyati

### 2. Bitta buyruq bilan oʻrnatish
Oʻrnatilgan Rust demonini routeringizga joylashtiring:
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- deploy --ip 192.168.1.1 --engine auto
# Yoki Python moslik oʻrami orqali:
python3 homeshield.py deploy --ip 192.168.1.1 --engine rust

# Qattiqlashtirilgan ZTE F6107A (PON_6.0 / PON_7.0+) yoki maxsus Telnet maʼlumotlari:
# (unlock-config sukut boʻyicha RFC1918 oq roʻyxati va 0600 ruxsatlari bilan faqat LAN uchun RemoteAccess=0 ni oʻrnatadi; agar WAN kirishi kerak boʻlsa, faqat oʻshanda --allow-remote-admin qoʻshing)
python3 homeshield.py unlock-config --config config.bin --inspect
python3 homeshield.py unlock-config --config config.bin --serial <GPON_SN> --mac <MAC>
# Agar Payload Type 5 maxsus ISP kalitidan foydalansa, aniq hex kalitlarni uzating (yoki HOMESHIELD_CONFIG_KEY / HOMESHIELD_CONFIG_IV):
python3 homeshield.py unlock-config --config config.bin --key hex:<64-hex> --iv hex:<32-hex>
# Web UI (2-4 LAN portlari) orqali config_unlocked.bin ni tiklagandan soʻng:
python3 homeshield.py deploy --ip 192.168.1.1 --no-factory --telnet-user root --telnet-pass admin
# Yoki maxsus Factory Mode maʼlumotlarini uzating (PON_7.0 re_rand= Protocol V3 / qattiqlashtirilgan webFac faol boʻlganda):
python3 homeshield.py deploy --ip 192.168.1.1 --factory-user <user> --factory-pass <pass>
```
*(HomeShield avtomatik ravishda oʻzgaruvchan RAM da Canary testini ishga tushiradi. Agar binar fayl tekshiruvdan oʻta olmasa, u muammosiz POSIX shell dvigateliga qaytadi.)*

### 2a. CI/CD oʻrnatish holati
Repozitoriy testlar, ARMv7 yigʻish artefaktlari, blok-roʻyxat nashri va taklif qilingan router oʻrnatish yoʻli uchun GitHub Actions ish oqimlarini oʻz ichiga oladi. **Routerga oʻrnatish ish oqimi hali nazoratsiz ishlab chiqarish (production) foydalanishi uchun tasdiqlanmagan.** Uning QEMU testi hozircha vazifani ishonchli tarzda muvaffaqiyatsiz yakunlamaydi, `skip_canary` kirish parametri ishlatilmaydi va qoʻlda ishga tushirish reliz vazifasiga ham kiradi.

Routerga oʻrnatish vazifasi qoʻshimcha ravishda LAN ichidagi maxsus self-hosted runner (`self-hosted`, `linux`, `arm` teglari), himoyalangan GitHub muhitlari hamda `ROUTER_IP`, `ROUTER_FACTORY_USER` va `ROUTER_FACTORY_PASS` sirlarini (secrets) talab qiladi. Runner ishonchsiz pull-request kodini bajarmasligi kerak. Faqat ish oqimi fayllari mavjudligidan hech qanday runner taʼminoti yoki ishlab chiqarishga tayyorlik nazarda tutilmaydi.

Aniq mahalliy tekshiruvlar, ish oqimi chegaralari va hal qilinmagan CI/CD himoya choralari uchun [CONTRIBUTING.md](CONTRIBUTING.md) va [muhandislik topshirish hujjati](docs/HANDOFF.md) ga qarang. Faqat yigʻish/test artefaktlari uchun [`rust-daemon.yml`](.github/workflows/rust-daemon.yml) dan foydalaning; u routerga oʻrnatmaydi.

### 3. Jonli holatni tekshirish
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- status --ip 192.168.1.1
```
*Namuna chiqishi:*
```text
Executing 'status' on router 192.168.1.1...
STATUS: ACTIVE
BLOCKED_DOMAINS: 285865
LAST_UPDATE: 2026-11-25 03:06:17
NEXT_UPDATE: IN 0d 23h (autonomous)
ROUTER_AUTONOMY: FULLY_AUTONOMOUS (Rust Daemon PID 10789)
```

### 4. Himoyani almashtirish (Faol ⇄ Toʻxtatilgan)
Tarmoq uzilishisiz, routerni qayta yuklamasdan va ulanishlarni uzmasdan himoyani vaqtincha toʻxtatib turing yoki davom ettiring:

<p align="center">
  <img src="docs/images/toggle-feature.png" alt="HomeShield Toggle funksiyasi" width="100%" />
</p>

```bash
# Holatni bitta buyruq bilan almashtirish
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- toggle --ip 192.168.1.1
```

**Qanday ishlaydi:**
- **Atomik xotira almashinuvi:** Oʻzgaruvchan RAM (`/var/tmp`) dagi faol hosts jadvalini almashtiradi va `dnsmasq` ga `SIGHUP` orqali signal beradi. Almashinuv uzatilayotgan paketlarni yoʻqotmasdan `< 100 ms` ichida amalga oshadi.
- **Demon tirik qoladi:** Fonda ishlayotgan avtonom nazoratchi va 24 soatlik yangilanish taymeri taʼsirlanmasdan ishlashda davom etadi.
- **Tezkor diagnostik tekshiruv:** `PAUSED` holatida bloklangan soʻrovlar oʻzining haqiqiy yuqori oqim IP manziliga (`142.250.66.110`) hal qilinadi. `ACTIVE` holatida barcha 175k+ muvozanatli domenlar (552k+ toʻliq oqimdan) darhol `0.0.0.0` va `::` ga tushiriladi.

### 5. Oq roʻyxatni boshqarish va hayotiy sikl nazorati
Maxsus domenlarni oq roʻyxatga kiritish va himoyani istalgan vaqtda Rust CLI yoki Python CLI orqali ishga tushirish, toʻxtatish yoki tekshirish mumkin:
```bash
# Faol oq roʻyxatni koʻrish
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist list --ip 192.168.1.1
# Yoki Python orqali: python3 homeshield.py whitelist --whitelist-action list

# Domen qoʻshish
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist add custom-domain.com --ip 192.168.1.1
# Yoki Python orqali: python3 homeshield.py whitelist --whitelist-action add --domain custom-domain.com

# Domenni olib tashlash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist remove custom-domain.com --ip 192.168.1.1
# Yoki Python orqali: python3 homeshield.py whitelist --whitelist-action remove --domain custom-domain.com

# Aniq hayotiy sikl boshqaruvlari (ishga tushirish/davom ettirish, toʻxtatish/pauza, tekshirish)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- stop --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- start --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- check --ip 192.168.1.1
```

### 6. Universal qurilma va Smart TV telemetriya qalqoni (`device` / `tv`)
**Android TV, Smartfon/Planshetlar (Xiaomi, Samsung, Huawei, OPPO, Vivo), IP kameralar va aqlli xablar** boʻylab ishlaydi — ilova oʻrnatish talab qilinmaydi:
```bash
# 1. Router DHCP/ARP orqali TV, telefon, kamera va IoT qurilmalarni aniqlash (parallel tekshiruv)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device discover --ip 192.168.1.1
# Yoki eski taxallus: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- tv discover --ip 192.168.1.1

# 2. Maqsadli qurilmada oʻrnatilgan keraksiz dasturlar (bloatware) va OEM telemetriya paketlarini tahlil qilish
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device analyze --target 192.168.1.50

# 3. Hech narsani oʻzgartirmasdan tozalashni simulyatsiya qilish (Dry Run)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50 --dry-run

# 4. Xavfsiz tozalashni bajarish (JSON surat va mustaqil qaytarish skriptini yaratadi)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50

# 5. Istalgan vaqtda asl holatni tiklash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
# Yoki Python orqali: python3 homeshield.py device --tv-action restore --tv-ip 192.168.1.50
```

---

## 🌐 Tahdid razvedkasi manbalari va yangilanish sikli

HomeShield umumiy reklamalar, Tailand/JShO firibgarliklari, qimor tuzoqlari hamda Smart TV, smartfonlar, IoT kameralar, aqlli karnaylar va Windows/macOS kompyuterlaridagi mahalliy OEM telemetriyasini qamrab oluvchi **29 ta faol, tasdiqlangan yuqori oqim tahdid razvedkasi manbalarini** saralaydi va sinxronlashtiradi. Barcha roʻyxatlar har kuni GitHub Actions da yagona ikki-stekli DNS sinkhole jadvaliga (`hosts.txt`) yigʻiladi va GitHub Pages CDN da eʼlon qilinadi.

### 🛡️ Tasdiqlangan yuqori oqim manbalari tasnifi (29 ta jonli oqim)

| Toifa / Qatlam | Yuqori oqim manbasi va taʼminotchi | Bloklanadigan maqsadli tahdidlar | Yuqori oqim yangilanish chastotasi |
| :--- | :--- | :--- | :---: |
| **Global reklama va kuzatuvchilarga qarshi** | • [HaGeZi Multi NORMAL](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Ultimate](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Popup Ads](https://github.com/hagezi/dns-blocklists) | Saytlararo reklama tarmoqlari, pop-underlar, telemetriya mayoqlari, tajovuzkor kuzatuvchilar | Kunlik |
| **Moliyaviy firibgarlik va fishing** | • [HaGeZi Fake Domains](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Threat Intelligence Feeds (TIF Mini)](https://github.com/hagezi/dns-blocklists)<br/>• [StevenBlack Fake News & Gambling](https://github.com/StevenBlack/hosts) | Fishing bank portallari, soxta davlat krediti APK lari, typosquatting domenlar, parol yigʻish | Kunlik |
| **Tailand va Janubi-Sharqiy Osiyo mintaqaviy** | • [hostsVN (SEA Ads & Gambling)](https://github.com/bigdargon/hostsVN)<br/>• [Thai Adblock List (PhyschicWinter9)](https://github.com/PhyschicWinter9/thai-adblock-list)<br/>• [AdBlock Thai Filters (Ads & NextDNS/ABP)](https://github.com/Faelayis/AdBlock-Thai-Filters) | Tailand va JShO aldamchi qalqib chiquvchi oynalari, mahalliy noqonuniy qimor portallari, mintaqaviy firibgar kuzatuvchilari | Kunlik |
| **Qimor va kattalar kontenti** | • [HaGeZi Gambling Medium](https://github.com/hagezi/dns-blocklists)<br/>• StevenBlack Gambling Alternates | Noqonuniy onlayn kazinolar, qimor slot yoʻnaltirishlari, aldamchi yirtqich oʻyin reklamalari | Kunlik |
| **Universal IoT, Smart TV va mobil OEM** | • HaGeZi Native Samsung, LG webOS & Roku<br/>• HaGeZi Native Xiaomi, Huawei, OPPO/Realme & Vivo<br/>• HaGeZi Native Amazon (Echo/FireTV) & Apple<br/>• HaGeZi Native TikTok Telemetry | Smart TV ovoz/koʻrish tahlillari, smartfon OEM telemetriyasi, Alexa/HomePod va IoT mayoqlari | Haftalik / Kunlik |
| **Windows va ish stoli telemetriyasi** | • [HaGeZi Native Windows & Office](https://github.com/hagezi/dns-blocklists)<br/>• [WindowsSpyBlocker (crazy-max)](https://github.com/crazy-max/WindowsSpyBlocker) | Windows 10/11 diagnostika yuklamalari, Microsoft Office va Edge telemetriya mayoqlari | Haftalik / Kunlik |
| **Adblock test toʻplami pariteti** | • [TurtleCute d3host.txt](https://github.com/Turtlecute33/adblocktest)<br/>• TurtleCute d3host.adblock | Mustaqil TurtleCute 130-nuqtali etalon test toʻplami bilan uzluksiz sinxronizatsiya | Haftalik |
| **Shadowrocket va striming** | • [Johnshall Shadowrocket Ad Rules](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever)<br/>• [h2y Shadowrocket Top 500 Banlist](https://github.com/h2y/Shadowrocket-ADBlock-Rules)<br/>• [Froggeric NoYouTubeAdsDNS](https://github.com/froggeric/DNS-blocklists) | Striming reklama serverlari, Osiyo reklama tarmoqlari, mobil oraliq (interstitial) telemetriya | Haftalik |
| **Chetlab oʻtishga qarshi va DoH sizishi himoyasi** | • HaGeZi DoH / VPN / Proxy Bypass<br/>• HomeShield Canary kiritmalari (`use-application-dns.net`, `mask.icloud.com`) | Yovuz shifrlangan DNS chetlab oʻtishlari, Firefox DoH triggerlari, Apple Private Relay sizishlari | Kunlik |

### 🔄 Yangilanishlar qanday ishlaydi va unumdorlik dizayn andozalari

HomeShield toza tizimli dizayn andozalari orqali nol uzilish, minimal RAM (`408 kB`) va ortiqcha Flash yeyilishisiz kunlik yangilanishlarni yetkazib beradi:

```mermaid
graph TD
    %% Tier 0 Bulut avtomatizatsiyasi
    subgraph Tier0["☁️ Tier 0 Bulut avtomatizatsiyasi — Har kuni 23:00 UTC / 06:00 ICT Bangkok"]
        GH["🤖 GitHub Actions"]
        Pull["📥 29 ta oqimni yuklash\nJoinSet parallel"]
        Dedup["🔄 Dublikatlarni olib tashlash 552k+\n→ 175k muvozanatli (60/25/5/5/5)"]
        CDN["🚀 CDN nashr etish\nGitHub Pages da hosts.txt"]
        GH --> Pull --> Dedup --> CDN
    end

    %% Kunlik HTTP yuklash
    CDN -.->|"⬇️ Kunlik HTTP yuklash (86400s)"| Supervisor

    %% Keng polosali shlyuz nazoratchisi
    subgraph Supervisor["⚙️ Keng polosali shlyuz nazoratchisi — Rust demoni (Dizayn andozalari bilan optimallashtirilgan)"]
        Step1["🏗️ 1-qadam: Builder + Flyweight\nHashSet 300k+ oldindan oʻlchash va Arc-Oq roʻyxat — 0 nusxa"]
        Step2["🔐 2-qadam: Yaxlitlik va FNV-1a\n128 KB oqimli bufer delta tekshiruvi → Nol Flash yozish"]
        Step3["📊 3-qadam: Cache-Aside va Pool\nO(1) domain_count yon fayli + qayta ishlatilgan String buferlari"]
        Step4["⚡ 4-qadam: Atomik xotira almashinuvi\ndnsmasq ga SIGHUP — < 100 ms, nol yoʻqotilgan paket"]
        Step1 --> Step2 --> Step3 --> Step4
    end

    %% Uslublar
    classDef tier0 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef supervisor fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef step fill:#f5f5f5,stroke:#616161,stroke-width:1px,stroke-dasharray: 5 5,color:#212121

    class Tier0 tier0
    class Supervisor supervisor
    class Step1,Step2,Step3,Step4 step
```

**Yangilanish sikli diagrammasi alohida fayl sifatida ham mavjud:** [`docs/update-lifecycle.mermaid`](docs/update-lifecycle.mermaid)

---

### Ortga qaytarish ketma-ketligi diagrammasi

```mermaid
sequenceDiagram
    participant User as Maʼmur
    participant CLI as homeshield.py / CLI
    participant Router as Shlyuz routeri
    participant TV as Smart TV / Qurilma

    %% 1-daraja
    User->>CLI: python3 homeshield.py toggle --ip 192.168.1.1
    CLI->>Router: Atomik almashinuv /var/tmp/hosts ← /var/tmp/hosts.base
    CLI->>Router: SIGHUP dnsmasq
    Router-->>User: PAUSED (< 100 ms)

    %% 2-daraja
    User->>CLI: python3 homeshield.py deploy --engine shell
    CLI->>Router: kill homeshield-daemon
    CLI->>Router: adblock.sh sikli + watchdog.sh ni ishga tushirish
    Router-->>User: Shell dvigateli faol (< 5 s)

    %% 3-daraja (CLI)
    User->>CLI: python3 homeshield.py uninstall
    CLI->>Router: Jarayonlarni toʻxtatish, iptables tozalash, hosts tiklash
    CLI->>Router: rm -rf /userconfig/homeshield-*
    Router-->>User: Zavod holati (< 30 s)

    %% 3-daraja (Qoʻlda Telnet)
    User->>Router: telnet 192.168.1.1
    User->>Router: killall + iptables -D + hosts tiklash + rm -rf
    Router-->>User: Zavod holati

    %% 4-daraja
    User->>CLI: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
    CLI->>TV: ADB: pm enable packages...
    TV-->>User: Barcha paketlar tiklandi (< 10 s)
```

### Yangilanish ketma-ketligi diagrammasi

```mermaid
sequenceDiagram
    participant GH as GitHub Actions
    participant CDN as Tier 0 CDN (GitHub Pages)
    participant Daemon as Rust demoni (Router)
    participant DNS as dnsmasq

    GH->>GH: 29 ta oqimni parallel yuklash (JoinSet)
    GH->>GH: Dublikatlarni olib tashlash 552k+ → 175k muvozanatli (60/25/5/5/5)
    GH->>GH: Oq roʻyxatni qoʻllash
    GH->>CDN: hosts.txt ni GitHub Pages ga nashr etish

    Daemon->>CDN: Kunlik HTTP GET (86400s oraliq)
    CDN-->>Daemon: hosts.txt + ETag/Last-Modified

    alt Kontent oʻzgarmagan (FNV-1a mos)
        Daemon->>Daemon: Flash yozishni oʻtkazib yuborish, dnsmasq qayta yuklashni oʻtkazib yuborish
    else Kontent oʻzgargan
        Daemon->>Daemon: Builder + Flyweight (HashSet oldindan oʻlchash)
        Daemon->>Daemon: Yaxlitlik tekshiruvi + FNV-1a oqimli delta
        Daemon->>Daemon: Cache-Aside + Pool (O(1) yon fayl)
        Daemon->>Daemon: /var/tmp/hosts ga atomik xotira almashinuvi
        Daemon->>DNS: SIGHUP (qayta yuklash < 100 ms, nol yoʻqotilgan paket)
    end
```

#### Yangilanishni qoʻlda qanday ishga tushirish mumkin:
```bash
# Rust CLI orqali:
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- update --ip 192.168.1.1

# Python CLI orqali:
python3 homeshield.py update --ip 192.168.1.1
```

---

## 🔒 Tuzilishidan xavfsiz

HomeShield keng polosali internet ulanishingizda nol uzilishni taʼminlash uchun qatʼiy oʻrnatilgan xavfsizlik tamoyillariga amal qiladi:

| Xavfsizlik mexanizmi | Amalga oshirish tafsilotlari |
| :--- | :--- |
| **Yopiq xatolik zaxirasi (Fail-Closed)** | Agar tuzilgan blok-roʻyxat buzilgan boʻlsa, HomeShield mavjud qoidalarni saqlab qoladi va keyingi siklda xavfsiz qayta urinib koʻradi. |
| **Avval RAM da bajarish** | Binar sinovlar, yuklab olishlar va filtrlash faqat oʻzgaruvchan xotirada (`/var/tmp`) amalga oshiriladi. Flash ROM (`/userconfig/`) ga faqat yaxlitlik tasdiqlangandan keyin tegiladi. |
| **NTP sinxronizatsiyasi buzilishidan himoya** | Agar router NTP vaqti sinxronlanishidan oldin qayta yuklansa (soat 1970-yilga qaytsa), vaqt belgilari buzilishining oldini olish uchun yangilanishlar soat sinxronlanguncha kechiktiriladi. |
| **TV ga tegmaslik qalqoni** | Operator pristavkalari va striming media qurilmalari jonli TV oqimlari yoki OTT huquqlari buzilmasligi uchun avtomatik aniqlanadi va saqlab qolinadi. |

### 🔄 Koʻp darajali xavfsiz ortga qaytarish strategiyasi
Har bir oʻrnatish va konfiguratsiya oʻzgarishi avtomatlashtirilgan 4 darajali tiklash iyerarxiyasi bilan himoyalangan:

| Qaytarish darajasi | Tiklash sababi | Buyruq / Harakat | Tiklash vaqti |
| :---: | :--- | :--- | :---: |
| **1-daraja** | Notoʻgʻri ijobiy bloklash yoki reklama oqimini koʻrish | `python3 homeshield.py toggle` | **< 100 ms** |
| **2-daraja** | Arxitektura / binar xatoligi | `python3 homeshield.py deploy --engine shell` | **< 5 s** |
| **3-daraja** | Shlyuzga xizmat koʻrsatish / toʻliq oʻchirish | `python3 homeshield.py uninstall` | **< 30 s** |
| **4-daraja** | Smart TV tozalashini qaytarish | `python3 homeshield.py tv --tv-action restore --tv-ip <tv_ip>` | **< 10 s** |

📖 *Hodisalarga javob berish boʻyicha toʻliq qoʻllanmalar va qoʻlda favqulodda tartib-qoidalar uchun toʻliq [Operatsiyalar qoʻllanmasi va ortga qaytarish rejasini](docs/PLAYBOOK.md) oʻqing.*

---

## 📡 Qoʻllab-quvvatlanadigan apparat va tarmoq infratuzilmasi

HomeShield toʻrtta asosiy apparat toifasidagi oʻrnatilgan tarmoq qurilmalarini qoʻllab-quvvatlaydi: **Optik tarmoq terminallari (ONT / ONU)**, **OpenWrt va hamjamiyat shlyuzlari**, **Isteʼmolchi va yarim-professional Wi-Fi routerlar** hamda **Boshqariladigan Layer 3 / Kirish kommutatorlari**.

### 1. Optik tarmoq terminallari va modemlar (GPON / EPON / XGS-PON)
| Ishlab chiqaruvchi va seriya | Chipset va arxitektura | Ishlash muhiti | Moslik | Oʻrnatish eslatmalari |
| :--- | :--- | :--- | :---: | :--- |
| **ZTE ZXHN F6107A** | ARMv7 Cortex-A9 Dual-Core (ZXIC) | Embedded Linux / BusyBox / dnsmasq | 🟢 **S daraja (10/10)** | Etalon sinov stendi (`PON_2.0` bir bosishda toʻgʻridan-toʻgʻri; `PON_6.0` `unlock-config` orqali; `PON_7.0+` `re_rand=` Protocol V3 aniqlash va Payload Type 4/5 karkasi oflayn simulyator orqali tasdiqlangan — jonli `PON_7.0` `config.bin` namunasi kutilmoqda, yoki `--factory-user`/`--factory-pass` / Bridge Mode dan foydalaning) |
| **ZTE ZXHN F680 / F670L** | ARMv7 Cortex-A9 Dual-Core | Embedded Linux / BusyBox / dnsmasq | 🟢 **S daraja (10/10)** | Factory Mode Telnet qoʻl siqishi qutidan chiqqan holatda qoʻllab-quvvatlanadi |
| **ZTE ZXHN F6600 / F6600P** | ARMv7 / ARMv8 (32-bitli moslik rejimi) | Wi-Fi 6 AX3000 Embedded Linux | 🟢 **A daraja (9/10)** | Yuqori oʻtkazuvchanlik shlyuzi; mahalliy demon va shell zaxirasi |
| **Huawei EchoLife HG8145V5 / EG8145V5** | HiSilicon SD5115 ARMv7-A | Huawei V5 Embedded Linux | 🟡 **B+ daraja (8/10)** | ONT xizmat koʻrsatish utilitasi orqali Telnet ochishni talab qiladi |
| **FiberHome HG6821M / HG6245D** | ARMv7 / MIPS32 | BusyBox / dnsmasq | 🟢 **A- daraja (8.5/10)** | Universal POSIX shell zaxira dvigateli orqali qoʻllab-quvvatlanadi |
| **Nokia / Alcatel-Lucent G-240W-C / G-2425G-A** | Broadcom ARMv7-A / MIPS | Broadcom Linux Gateway | 🟡 **B daraja (7.5/10)** | Broadcom ONT shell; POSIX dvigateli orqali qoʻllab-quvvatlanadi |

### 2. OpenWrt va hamjamiyat oʻrnatilgan shlyuzlari
| Apparat platformasi | Chipset va arxitektura | Proshivka / OS | Moslik | Oʻrnatish eslatmalari |
| :--- | :--- | :--- | :---: | :--- |
| **GL.iNet GL-MT3000 (Beryl AX) / GL-AXT1800** | MediaTek MT7981 / Qualcomm IPQ6000 | OpenWrt 21.02 / 23.05 | 🟢 **S+ daraja (10/10)** | Mahalliy musl Rust binari, opkg paket menejeri, toʻliq SSH root |
| **FriendlyElec NanoPi R2S / R4S / R5S / R6S** | Rockchip RK3328 / RK3399 / RK3568 | OpenWrt / FriendlyWrt / DietPi | 🟢 **S+ daraja (10/10)** | Koʻp gigabitli ikki/uch portli shlyuz; oʻta tezkor DNS sinkholing |
| **Raspberry Pi 3B / 4B / CM4 Router Boards** | Broadcom BCM2837 / BCM2711 | OpenWrt / Debian ARM | 🟢 **S+ daraja (10/10)** | Toʻliq mahalliy qoʻllab-quvvatlash; nol yuklama bilan millionlab soʻrovlarni qayta ishlaydi |

### 3. Isteʼmolchi va yarim-professional Wi-Fi routerlar
| Ishlab chiqaruvchi va model seriyasi | Arxitektura | Proshivka / OS | Moslik | Oʻrnatish eslatmalari |
| :--- | :--- | :--- | :---: | :--- |
| **ASUS RT-AX88U / RT-AX86U / RT-AC86U** | Broadcom BCM4906 / BCM4908 (ARMv8/v7) | Asuswrt-Merlin | 🟢 **S+ daraja (10/10)** | Mahalliy `dnsmasq.postconf` integratsiyasi, JFFS boʻlimida saqlanish |
| **Ubiquiti EdgeRouter X (ER-X) / ER-4** | MediaTek MT7621 / Cavium Octeon | EdgeOS (Debian asosida) | 🟢 **A daraja (9/10)** | Universal POSIX shell dvigateli; iptables NAT yoʻnaltirish |
| **MikroTik hEX / hAP ac² / hAP ax² / RB5009** | ARM32 / ARM64 / MMIPS | RouterOS v7.x / Container | 🟢 **A- daraja (8.5/10)** | RouterOS Container paketi yoki Layer 3 DNS yoʻnaltirish orqali ishlaydi |
| **Linksys WRT3200ACM / Netgear R7000 / R7800** | Marvell Armada 385 / Broadcom / Qualcomm | OpenWrt / DD-WRT | 🟢 **S daraja (10/10)** | Broadcom/Marvell ARMv7 yadrolari; mahalliy bajarilish |

### 4. Boshqariladigan 3-qatlam (Layer 3) va kirish kommutatorlari (Korporativ / Koʻp VLAN)
HomeShield uchta standart tarmoq joylashtirish topologiyasi orqali boshqariladigan kommutator muhitlariga muammosiz integratsiya qilinadi:

| Kommutator seriyasi | Qoʻllab-quvvatlanadigan funksiyalar | Integratsiya usuli | Joylashtirish topologiyasi |
| :--- | :--- | :--- | :--- |
| **Cisco Catalyst 3560 / 3750 / 3850 / 9200** | L3 Routing, Port ACLs, PBR | **Siyosatga asoslangan marshrutlash (PBR)** | Barcha VLAN lararo UDP/TCP `port 53` trafigini toʻgʻridan-toʻgʻri HomeShield shlyuz IP manziliga yoʻnaltiradi |
| **Aruba CX 6100 / 6200 / 2930F** | DHCP Snooping, Option 6, ACLs | **DHCP Option 6 va L3 Route** | Kommutator barcha kirish VLAN lariga HomeShield IP manzilini asosiy DNS server sifatida tarqatadi |
| **MikroTik CRS3xx / Cloud Router Switch** | RouterOS L3 HW Offloading | **L3 HW Redirection / Bridge NAT** | 10G/1G kommutator portlari boʻylab sim tezligida apparat-tezlashtirilgan DNS yoʻnaltirish |
| **Edgecore / Ubiquiti UniFi Pro Switches** | 802.1Q VLANs, DHCP Relay | **DHCP Relay / Option 6** | Markazlashtirilgan DNS reklama/telemetriya bloklashi bilan IoT, Mehmon va Ofis VLAN larini ajratadi |

---

## 💻 Dasturchilar va hissa qoʻshish

Hamjamiyat hissalarini, qoʻshimcha OEM TV filtrlarini va apparat portlashlarini mamnuniyat bilan qabul qilamiz!

### Mahalliy ishlab chiqish va tekshirish
```bash
# 1. Toʻliq Python va Rust test toʻplamlarini + POSIX shell sintaksis/lint tekshiruvlarini ishga tushirish
python3 -m pytest tests/ -v
cargo test --manifest-path rust/Cargo.toml --workspace
sh -n scripts/adblock.sh && sh -n scripts/watchdog.sh && shellcheck -s sh scripts/adblock.sh scripts/watchdog.sh

# 2. Qatʼiy Rust formatlash va statik tahlil (0 clippy ogohlantirish)
cd rust && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings

# 3. Ixtiyoriy ARMv7 kross-yigʻish (Docker yoki Zig + cargo-zigbuild talab qilinadi)
bash rust/build-armv7.sh
```

Pull request yuborishdan oldin CI ga mos test buyruqlari va ARMv7 ish oqimi tafsilotlari uchun [Hissa qoʻshish boʻyicha koʻrsatmalar](CONTRIBUTING.md) hamda [Xavfsizlik siyosati](SECURITY.md) bilan tanishib chiqing.

---

## 📜 Maxfiylik va xavfsizlik

- **100% Maxfiy:** HomeShield qatʼiy ravishda sizning LAN tarmogʻingizda ishlaydi. Hech qanday DNS soʻrovlari, qurilma telemetriyasi yoki koʻrish tarixi hech qachon jurnallanmaydi va routerdan tashqariga uzatilmaydi.
- **Nol bulutli backendlar:** Bulutli yigʻish GitHub Actions orqali ochiq va shaffof tarzda amalga oshiriladi.
- Toʻliq tafsilotlar uchun [PRIVACY.md](PRIVACY.md) va [SECURITY.md](SECURITY.md) ga qarang.

---

## ⚖️ Minnatdorchilik va litsenziya

- Tahdid oqimlari va reklama bloklash roʻyxatlari [HaGeZi Multi Blocklists](https://github.com/hagezi/dns-blocklists) hamda [StevenBlack Hosts](https://github.com/StevenBlack/hosts) tomonidan taqdim etilgan.
- Smart TV paket tahlili Udhay Kumar Bala tomonidan yaratilgan [CleanYourTV](https://github.com/udhaykumarbala/cleanyourtv-app) loyihasidan ilhomlangan.
- [MIT litsenziyasi](LICENSE) ostida litsenziyalangan.

## 🧪 Adblock TurtleCute sayt holati

- **Apex domen** `https://adblock.turtlecute.org/` GitHub Pages orqali toʻgʻri hal qilinadi (HTTP 200).
- **WWW subdomeni** `https://www.adblock.turtlecute.org/` DNS yozuviga ega emas, bu `ERR_NAME_NOT_RESOLVED` xatoligiga olib keladi.
- Natijalar yuqoridagi tekshiruv eslatmalarida hujjatlashtirilgan.

Ushbu boʻlim tekshiruv bosqichlarida qoʻllanilgan TurtleCute test toʻplamining joriy foydalanish imkoniyatini hujjatlashtiradi.
