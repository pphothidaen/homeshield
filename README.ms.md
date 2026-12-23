<div align="center">

<img src="docs/images/banner-3-steps.png" alt="Sepanduk HomeShield" width="100%" />

# 🛡️ HomeShield
### Perisai Siber Pinggir Autonomi & Gerbang Anti-Penipuan untuk Rangkaian Rumah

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
  <b>Perlindungan menyeluruh untuk seluruh rangkaian daripada penipu kewangan, APK pinjaman palsu, pengiklanan berniat jahat, perangkap perjudian dan perisian intip Smart TV — berjalan terus di dalam penghala jalur lebar standard tanpa perkakasan tambahan.</b>
</p>

[Mengapa HomeShield?](#-wabak-jenayah-siber-moden-mengapa-penyekat-iklan-pelayar-gagal) • [4 Teras Keselamatan](#-4-teras-keselamatan-utama) • [Perbandingan](#-perbandingan-muktamad-homeshield-lwn-alternatif) • [Sebelum & Selepas (97%)](#-pengesahan-dunia-sebenar-sebelum--selepas) • [Seni Bina](#-seni-bina) • [Mula Pantas](#-mula-pantas) • [Sumber Senarai Sekatan & Kemas Kini](#-sumber-risikan-ancaman--kitaran-hayat-kemas-kini) • [Buku Panduan & Pemulihan](docs/PLAYBOOK.md) • [Soalan Lazim](docs/FAQ.md) • [Lampiran](docs/APPENDIX.md)

<p align="center">
  🌐 <b>Bahasa / Languages / 语言 / ภาษา:</b> <a href="README.md">English</a> | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.ko.md">한국어 (Korean)</a> | <a href="README.id.md">Bahasa Indonesia</a> | Bahasa Melayu | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.hi.md">हिन्दी (Hindi)</a> | <a href="README.ar.md">العربية (Arabic)</a> | <a href="README.ru.md">Русский (Russian)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a> | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a>
</p>

</div>

---

> [!TIP]
> ### ✨ Sorotan Utama — Keluaran Terkini `v1.6.0` ([CHANGELOG](CHANGELOG.md))
> * **Kotak Hitam Penghala Before+After Kalis Putus Kuasa (`v1.6.0`):** Menyimpan telemetri mentah sebelum pemulihan (`/userconfig/hs-blackbox`, 3 slot penuh + 5 sejarah `<= 16 KB` Flash) dan memeterai `AFTER` + `DIFF` selepas but semula manual atau pemulihan automatik, dengan sandaran Axiom Cloud `OPEN`+`COMPLETE` segera, `ROUTER_HEARTBEAT`, pembaca Mac `homeshield blackbox`, dan `homeshield monitor`.
> * **Tiada Flash ROM — Selamat untuk Perisian Tegar Asal (Stock Firmware):** Berjalan terus di atas perisian tegar asal ISP dalam RAM (`/var/tmp`) dengan fail terasing di dalam `/userconfig/` (tidak pernah menyentuh partisi OS); nyahpasang semula ke keadaan kilang dalam **< 30 saat** (`PON_6.0` menggunakan pemulihan `config.bin` UI Web standard — lihat [FAQ](docs/FAQ.md)).
> * **Pek Prestasi Penghala Kendiri (`v1.5.x` — Disahkan di Lapangan pada ZTE F6107A):** Dual-Stack Packed Hosts (`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, kebocoran IPv6 AAAA sifar) + `hosts-balanced.txt` (profil seimbang 175k daripada 552,000+ suapan penuh) + Penebusan Auto Timbunan `dnsmasq` (`48 MB`) + Penalaan Kernel VM (`min_free_kbytes=4096`, `vfs_cache_pressure=150`) mengurangkan RSS `dnsmasq` **77.7 -> 22.9 MB (-71%)**, tmpfs `/var` **59% -> 13% (-79%)**, Flash `/userconfig` **77% -> 33% (-57%)**, dan meningkatkan `MemAvailable` **24.7 -> 97.1 MB (+3.9×)**.
> * **Kuota Ancaman Berpandukan Hasil 60/25/5/5/5 & DNS Keselamatan Lapisan 2:** Menjamin perlindungan mengikut tahap keterukan dahulu — P0 Penipuan & Perjudian Thai/Asia Tenggara (60%), P1 Perisian Hasad/Pancingan Data (25%), P2 Telemetri Smart TV/IoT (5%), P3 Anti-Pintas DoH/VPN (5%), P4 Iklan Konsensus Tinggi (5%) + pemampatan subdomain + DNS Keselamatan Lapisan 2 pilihan (`1.1.1.2` + `9.9.9.9` dengan sandaran ISP, disahkan bersama AIS Playbox).
> * **Kebolehcerapan Penghala Kendiri 100% & Pemulihan Pemajuan LAN Bebas:** Penghantaran insiden terus Penghala -> Axiom Cloud tanpa beban ROM (`560 KB` RSS daemon Rust berbanding garis dasar teras `408 kB`, haus Flash `0 B`, `TLS_VERIFY=auto`, disahkan E2E HTTP 200) + Pemantau LAN 24/7 Rust asli (`8.6 MB` RSS) + pemulihan kendiri `ip_forward=0 -> 1` yang diuji kacau dalam **53.36s** (bebas WAN) & pemulihan DNAT Deceive ZTE secara langsung tanpa but semula.
> * **Keluaran ARMv7 & Atur Letak Penghala Lebih Selamat / Keselamatan & Tadbir Urus Keluaran:** Setiap binari keluaran ARMv7 (`statically linked musl`) ditandatangani dengan **tandatangan tanpa kunci Cosign** (Sigstore) dan **asal-usul binaan SLSA Level 3**, dengan sandaran `admin` penghala berkod keras dibuang, aliran kerja keistimewaan paling rendah, dan pintu kelulusan Canary mandatori (atur letak auto penghala CI tanpa pengawasan tidak disyorkan).
> * **Keserasian PON 7.0 & Sorotan Keluaran Setempat:** Menambah Protokol Mod Kilang V3 (`re_rand=`), simulator HTTP luar talian, padanan gesaan BusyBox, dan diagnostik kripto yang lebih jelas (**pengesahan perkakasan fizikal PON 7.0 masih tertangguh**). Semua 16 README disegerakkan dengan `CHANGELOG.md`.

| Metrik (ZTE F6107A) | v1.2.0 | v1.5.5 | Penambahbaikan |
| :--- | :---: | :---: | :---: |
| **`dnsmasq` RAM (RSS)** | 77.7 MB | **22.9 MB** | **-71%** |
| **Penggunaan tmpfs `/var`** | 59% | **13%** | **-79%** |
| **Flash `/userconfig`** | 77% | **33%** | **-57%** |
| **`MemAvailable` (RAM Bebas)** | 24.7 MB | **97.1 MB** | **+3.9×** |

<p align="center">
  <img src="docs/images/poster_en_v155.jpg" alt="Poster Naik Taraf Prestasi HomeShield v1.5.5" width="520" />
</p>

---

## 🛑 Wabak Jenayah Siber Moden: Mengapa Penyekat Iklan Pelayar Gagal

Dahulu, penyekat iklan hanyalah kemudahan tambahan untuk keselesaan visual. Kini, iklan penyangak dan domain berniat jahat telah berevolusi menjadi **senjata jenayah siber kewangan yang canggih**:

> ### ⚠️ Ancaman yang Menyasarkan Keluarga & Warga Emas
> * **APK Kerajaan & Perbankan Palsu:** Penipu membeli penempatan iklan berkos rendah merentasi rangkaian iklan arus perdana dan media sosial, menyamar sebagai pejabat tanah kerajaan rasmi, utiliti elektrik, atau pinjaman bank berfaedah rendah. Satu klik secara tidak sengaja memperdaya mangsa untuk memuat turun APK pencuri kelayakan atau capaian jauh.
> * **Titik Buta Paparan Web Dalam Aplikasi:** Berjuta-juta pengguna membuka pautan berniat jahat terus di dalam **paparan web LINE, Facebook, Messenger, dan TikTok**. Sambungan pelayar seperti uBlock Origin **tidak boleh berjalan** di dalam aplikasi ini.
> * **Smart TV & IoT sebagai Pengintip Tidak Dipantau:** Smart TV, dongle penstriman murah, dan kamera keselamatan IoT sentiasa menghantar analitik tingkah laku atau berisiko dirampas menjadi botnet. Anda tidak boleh memasang perisian antivirus pada Smart TV.
> * **Kanak-kanak & Perangkap Perjudian:** Portal penstriman kartun, anime, dan permainan dipenuhi tetingkap timbul yang mengelirukan yang mengarahkan kanak-kanak ke perjudian dalam talian, slot, dan kandungan dewasa.

### 🛡️ HomeShield: Barisan Pertahanan Pertama Anda
**HomeShield** menyelesaikan wabak ini dari akarnya dengan mengubah gerbang rumah standard dan penghala jalur lebar menjadi **Perisai Siber DNS Lapisan 7** yang tidak boleh dipintas. Ia memintas dan menggugurkan trafik berbahaya bagi setiap telefon pintar, tablet, PC, dan Smart TV di rumah anda sebelum paket berniat jahat sempat sampai ke skrin keluarga anda.

---

## 🏛️ 4 Teras Keselamatan Utama

<p align="center">
  <img src="docs/images/security-pillars.png" alt="4 Teras Keselamatan Utama HomeShield" width="100%" />
</p>

<table width="100%">
  <tr>
    <td width="50%" valign="top">
      <h3>1. 🛑 Pertahanan Anti-Penipuan & Jenayah Siber Kewangan</h3>
      <ul>
        <li><b>Portal Perbankan & Kerajaan Palsu:</b> Memasukkan domain menyerupai pancingan data dan URL salah taip (typosquatting) yang meniru institusi rasmi ke dalam lubang hitam DNS (sinkhole).</li>
        <li><b>Perisai Pengiklanan Berniat Jahat:</b> Meneutralkan rangkaian iklan yang memperdaya yang mengedarkan APK Android berniat jahat dan pengumpul kelayakan.</li>
        <li><b>Pemutusan Sifar-Lompatan:</b> Menyelesaikan domain berniat jahat kepada <code>0.0.0.0</code> &amp; <code>::</code> serta-merta, menamatkan sambungan dalam &lt; 0.1 ms tanpa kependaman tamat masa.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>2. 🔞 Perlindungan Keluarga & Kanak-kanak</h3>
      <ul>
        <li><b>Penyekat Perangkap Perjudian &amp; Slot:</b> Menggugurkan iklan pop-bawah agresif, sepanduk kasino slot, dan rangkaian perjudian pemangsa.</li>
        <li><b>Pelayaran Selamat Merentasi Semua Peranti:</b> Beroperasi secara automatik merentasi semua peranti peribadi, Wi-Fi tetamu, dan konsol permainan tanpa mengkonfigurasi klien secara berasingan.</li>
        <li><b>Jaminan Perlindungan Warga Emas:</b> Datuk nenek dan ibu bapa yang melayari LINE atau Facebook dilindungi secara lancar tanpa perlu sebarang persediaan.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>3. 📱 Perisai Privasi Peranti & IoT Sejagat</h3>
      <ul>
        <li><b>Integrasi CleanYourTV &amp; Peranti Android:</b> Melumpuhkan telemetri OEM yang mengganggu dan iklan tajaan pada Android/Google TV, telefon pintar (Xiaomi, Huawei, OPPO, Samsung), dan kayu penstriman melalui Wi-Fi tanpa memasang aplikasi pada peranti.</li>
        <li><b>Sekatan Telemetri Kamera IP &amp; Pembesar Suara Pintar:</b> Menghentikan peranti Reolink, Dahua, Hikvision, Amazon Echo, Google Nest, dan Tuya daripada membocorkan data tingkah laku ke pelayan awan.</li>
        <li><b>Perisai Telemetri PC Windows/macOS:</b> Menyekat titik akhir telemetri OS Microsoft dan Apple pada lapisan DNS, melindungi semua PC dan Mac pada LAN tanpa sebarang perisian klien.</li>
        <li><b>Gangguan C2 &amp; Botnet:</b> Menghentikan peranti IoT dan kamera yang terjejas daripada menghantar isyarat ke pelayan Arahan &amp; Kawalan (C2).</li>
        <li><b>Selamat untuk Set-Top Pengendali:</b> Mengenal pasti dan memelihara kotak IPTV pembawa secara automatik untuk memastikan tiada gangguan terhadap siaran yang sah.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>4. ⚡ Kelebihan Sifar-Perkakasan, Sifar-Kos</h3>
      <ul>
        <li><b>Tiada Raspberry Pi Diperlukan:</b> Berjalan terus pada penghala jalur lebar sedia ada anda (menjimatkan $80+ kos perkakasan dan bil elektrik berulang).</li>
        <li><b>Rust Ultra-Ringan:</b> Hanya menggunakan <code>408 kB RAM (VmRSS)</code> pada penghala ARMv7 dwi-teras—sifar lonjakan CPU atau kelengahan rangkaian.</li>
        <li><b>Haus Flash Sifar (NAND):</b> Menggunakan hasil tambah semak penstriman FNV-1a 64-bit untuk melangkau penulisan berulang ke memori Flash penghala.</li>
      </ul>
    </td>
  </tr>
</table>

---

## 📊 Perbandingan Muktamad: HomeShield lwn. Alternatif

| Ciri / Keupayaan | HomeShield (Gerbang) | Pi-hole / AdGuard Home | Sambungan Pelayar (uBlock) | Tambahan "Safe Net" ISP Berbayar |
| :--- | :---: | :---: | :---: | :---: |
| **Kos Perkakasan Tambahan** | **$0 (Penghala Sedia Ada)** | ❌ $60–$100 (Raspberry Pi) | $0 | $0 |
| **Langganan Bulanan Berulang** | **$0 (Percuma & Sumber Terbuka)** | $0 | $0 | ❌ $2–$5 / Bulan |
| **Melindungi Smart TV & IoT** | **Ya — Semua Peranti Android** | Ya | ❌ Mustahil | Terhad |
| **Melindungi Paparan Web LINE/Facebook** | **Ya (Seluruh Rangkaian)** | Ya | ❌ Gagal dalam aplikasi | Separa |
| **Anti-Pintas Dikuatkuasa Perkakasan** | **Ya (iptables/ip6tables)** | ❌ Memerlukan peraturan penghala | ❌ Tidak boleh mengawal peranti | ❌ Mudah dipintas |
| **Privasi & Sifar Pengelogan DNS** | **100% Peribadi di LAN** | 100% Peribadi | 100% Peribadi | ❌ Menjual metadata DNS |
| **Jejak Memori** | **408 kB (Daemon Rust)** | 50–150 MB | 100–300 MB / Tab | Diuruskan awan |
| **Titik Kegagalan Tunggal** | **Pemulihan Auto ke Shell** | ❌ Kerosakan Kad SD = Luar talian | Kerosakan aplikasi sahaja | Gangguan ISP |

---

## ⚡ Cara Ia Berfungsi

HomeShield beroperasi dalam tiga fasa autonomi bertaraf pembawa:

<table align="center" width="100%">
  <tr>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-1-deploy.png" alt="Langkah 1: Atur Letak Satu Perintah" width="100%" /><br/>
      <b>1. Atur Letak Satu Perintah</b><br/>
      <sub>Mengatur letak daemon Rust ARMv7 soft-float statik (<code>445 KB</code>) ke RAM penghala, mengesahkan kesihatan ABI dengan semakan canary, dan mengekalkannya dengan selamat ke Flash.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-2-autonomous.png" alt="Langkah 2: Penyegerakan Ancaman Autonomi" width="100%" /><br/>
      <b>2. Penyegerakan Ancaman Autonomi</b><br/>
      <sub>Menyegerak setiap hari dengan CDN Tahap 0 menggunakan semakan delta sifar-haus FNV-1a 64-bit. Memulih kendiri dalam &lt;5s jika perisian tegar gerbang menulis semula <code>/var/tmp/hosts</code>.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-3-toggle.png" alt="Langkah 3: Togol Segera" width="100%" /><br/>
      <b>3. Suis Togol Segera</b><br/>
      <sub>Tukar antara <code>ACTIVE</code> dan <code>PAUSED</code> dengan satu perintah untuk ujian diagnostik atau tontonan strim yang disokong iklan tanpa but semula.</sub>
    </td>
  </tr>
</table>

---

## 📊 Pengesahan Dunia Sebenar: Sebelum & Selepas

Ujian langsung dijalankan terhadap [suite Ujian Penyekat Iklan TurtleCute](https://adblock.turtlecute.org/) bebas (130 pelayan iklan, penjejak analitik, titik akhir telemetri, dan tetingkap timbul) menggunakan ciri **Togol** di bawah automasi pelayar Chrome melalui Kapture MCP (dirakam semula pada 2026-11-26 pada ZTE F6107A):

<p align="center">
  <img src="docs/images/verification-score.png" alt="Skor Pengesahan TurtleCute HomeShield" width="100%" />
</p>

<table align="center" width="100%">
  <tr>
    <th align="center" width="50%">❌ SEBELUM (DIJEDA / Tidak Dilindungi)</th>
    <th align="center" width="50%">✅ SELEPAS (AKTIF / HomeShield Didayakan)</th>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/before-pause.png" alt="Sebelum HomeShield: 8 Disekat, Skor 6%" width="100%" /><br/>
      <b>Skor: 6% (8 / 130 Disekat)</b><br/>
      <sub>Lebih daripada 122 penjejak iklan, panggilan telemetri OEM, dan suar analitik bocor terus merentasi rangkaian.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/after-active.png" alt="Selepas HomeShield: 126 Disekat, Skor 97%" width="100%" /><br/>
      <b>Skor: 97% (126 / 130 Disekat)</b><br/>
      <sub><b>126 domain iklan &amp; penjejak dimasukkan ke lubang hitam pada penghala (hanya 4 tidak disekat)</b>. Baki 4 lagi ialah ujian pelayar sahaja (2 pemegang tempat iklan kosmetik + 2 skrip pihak pertama <code>ads.js</code>/<code>pagead.js</code>) yang tidak dapat dilihat oleh penapisan DNS.</sub>
    </td>
  </tr>
</table>

> [!NOTE]
> **Mengapa 97% ialah puncak yang boleh dicapai pada lapisan DNS rangkaian:** Lubang hitam DNS beroperasi pada penyelesaian domain Lapisan 7. Elemen yang gagal dalam suite ujian ialah peraturan penyembunyian elemen CSS kosmetik dan suntikan skrip JavaScript dalam halaman, yang hanya boleh disembunyikan oleh sambungan pelayar seperti uBlock Origin. Setiap permintaan iklan peringkat rangkaian disekat pada `0.0.0.0` dengan **kependaman sifar**.

> [!TIP]
> **Penyegerakan Ancaman 24j Automatik dengan TurtleCute:** [Senarai sekatan TurtleCute](https://github.com/Turtlecute33/adblocktest) rasmi (`d3host.txt` & `d3host.adblock`) disepadukan terus ke dalam kitaran binaan CDN Tahap 0 harian HomeShield (`.github/workflows/compile-blocklist.yml`) dan konfigurasi sandaran penghala (`config/adblock.conf`), memastikan penyegerakan berterusan dan sifar regresi terhadap titik akhir ujian.

---

## 🏛️ Seni Bina

HomeShield menggunakan **Seni Bina Pinggir Sifar-Lompatan Terpisah**. Penghala mengendalikan pemintasan DNS seluruh rangkaian tanpa sebarang lompatan, manakala penyahpepijatan Smart TV berjalan sebagai utiliti pendamping bebas melalui LAN ADB.

```mermaid
graph TD
    subgraph Tier0["☁️ Pinggir Awan Tahap 0 — GitHub Actions Harian"]
        T0A["📥 Tarik 29 Suapan Langsung
Iklan / Penipuan / Thai-SEA / IoT / PC"]
        T0B["🔄 Nyahduplikasi 552,000+ → 175k Seimbang
Kuota 60/25/5/5/5 + Pek Subdomain"]
        T0C["🚀 Terbit CDN (hosts-balanced.txt)
🔐 ARMv7 musl: Cosign + SLSA L3"]
        T0A --> T0B --> T0C
    end
    Tier0 -.->|"⬇️ Tarikan HTTP Harian (86400s)"| Router
    subgraph Router["🌐 Penghala ISP Asal — Tiada Flash ROM (ZTE · Huawei · ASUS · OpenWrt / ARMv7)"]
        subgraph Daemon["⚙️ homeshield-daemon (/var/tmp + /userconfig/)"]
            D1["🦀 Rust 408–560 kB VmRSS
Haus Flash 0 B (Delta FNV-1a)"]
            D2["🩹 Pulih Kendiri: ip_forward=0→1 (53.36s)
& ZTE Deceive DNAT (Tanpa But Semula)"]
            D3["⚡ Penebusan Auto Timbunan (48 MB)
& Penalaan Kernel VM"]
        end
        subgraph IPTables["🔒 Anti-Pintas iptables & ip6tables"]
            IP4["IPv4: NAT REDIRECT
UDP/TCP 53 → dnsmasq"]
            IP6["IPv6: FORWARD REJECT
port 53 / 853 (Anti-DoT)"]
        end
        subgraph Dnsmasq["🛡️ dnsmasq Dual-Stack Packed (9/baris, 22.9 MB RSS)"]
            DS1["🚫 Disekat → 0.0.0.0 & ::
Kebocoran IPv6 AAAA Sifar"]
            DS2["✅ Dibenarkan → DNS Lapisan 2 Pilihan
1.1.1.2 + 9.9.9.9 (Sandaran ISP)"]
        end
    end
    subgraph Obs["📡 Kebolehcerapan Kendiri & DVR"]
        AX["☁️ Penghantar Terus Axiom Cloud
(TLS_VERIFY=auto, Flash 0 B)"]
        MON["🖥️ Pemantau LAN 24/7 Rust Asli
(8.6 MB RSS, Pilihan)"]
    end
    subgraph Clients["📱 Peranti LAN Dilindungi"]
        Mobile["💻 Mudah Alih & PC
iOS · Android · Mac · Windows"]
        SmartTV["📺 Smart TV / IoT / IPTV
Telemetri Disekat · AIS Playbox Selamat"]
    end
    Daemon -->|"🔐 Anti-pintas"| IPTables
    IPTables -->|"↩️ Ubah hala DNS"| Dnsmasq
    Dnsmasq -->|"Lubang Hitam / Maju"| Mobile
    Dnsmasq -->|"Lubang Hitam / Maju"| SmartTV
    Daemon -.->|"📤 Insiden DVR"| AX
    MON -.->|"🔍 Kuar LAN"| Router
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
    %% Gambaran Keseluruhan Hierarki Pemulihan
    subgraph Rollback["🔄 Hierarki Pemulihan 4-Peringkat HomeShield"]
        L1["🟢 Peringkat 1: Pemulihan Lembut (Togol)\nJeda segera — < 100 ms"]
        L2["🟡 Peringkat 2: Tukar Enjin (Rust → Shell)\nSandaran masa henti sifar — < 5 s"]
        L3["🔴 Peringkat 3: Pengembalian Gerbang Penuh\nNyahpasang bersih & keadaan kilang — < 30 s"]
        L4["🔵 Peringkat 4: Pemulihan Smart TV\nPemulihan ADB 1-Klik — < 10 s"]
    end

    %% Butiran Peringkat 1
    subgraph L1_Detail["🟢 Peringkat 1: Pemulihan Lembut Segera"]
        L1_When["⚡ Bila: Pengguna melaporkan isu tapak web;\npenyahsekatan segera diperlukan"]
        L1_Action["💻 Tindakan: python3 homeshield.py toggle\n--ip 192.168.1.1"]
        L1_Time["⏱️ Masa: < 1 saat"]
        L1_Impact["✅ Kesan: Mengembalikan DNS kepada laluan\ntanpa sekatan; daemon kekal aktif"]
    end

    %% Butiran Peringkat 2
    subgraph L2_Detail["🟡 Peringkat 2: Pemulihan Sandaran Enjin"]
        L2_When["⚡ Bila: Kernel panic daemon atau\namaran seni bina"]
        L2_Action["💻 Tindakan: python3 homeshield.py deploy\n--ip 192.168.1.1 --engine shell"]
        L2_Time["⏱️ Masa: < 5 saat"]
        L2_Impact["✅ Kesan: Menamatkan binari Rust, mengaktifkan\ngelung adblock.sh + watchdog.sh"]
    end

    %% Butiran Peringkat 3
    subgraph L3_Detail["🔴 Peringkat 3: Pemulihan Gerbang Lengkap"]
        L3_When["⚡ Bila: Kemas kini perisian tegar gerbang,\npenyelenggaraan ISP, atau penyingkiran kekal"]
        L3_Action["💻 Tindakan: python3 homeshield.py uninstall\n--ip 192.168.1.1"]
        L3_Time["⏱️ Masa: < 30 saat"]
        L3_Impact["✅ Kesan: 100% keadaan kilang dipulihkan;\nsifar fail tertinggal pada Flash ROM"]
    end

    %% Kecemasan Manual Peringkat 3
    subgraph L3_Manual["🚨 Peringkat 3: Kecemasan Manual (Telnet)"]
        M1["1. killall homeshield-daemon\n    watchdog.sh adblock.sh"]
        M2["2. iptables/ip6tables -D\n    kosongkan semua peraturan ubah hala DNS"]
        M3["3. Pulihkan /var/tmp/hosts.base\n    (sandaran: 127.0.0.1 localhost)\n    killall -HUP dnsmasq"]
        M4["4. rm -rf /userconfig/homeshield-*\n    /userconfig/adblock.*\n    /userconfig/watchdog.sh\n    /userconfig/whitelist.txt"]
    end

    %% Butiran Peringkat 4
    subgraph L4_Detail["🔵 Peringkat 4: Pemulihan Peranti & Smart TV"]
        L4_When["⚡ Bila: Pakej TV/peranti yang dinyahserabutkan\nmenyebabkan kesan sampingan UI yang tidak diingini"]
        L4_Action1["🤖 Auto: sh backups/restore_ip_ts.sh"]
        L4_Action2["💻 CLI: cargo run --release --manifest-path rust/Cargo.toml\n-p homeshield-cli -- device restore --target device_ip"]
        L4_Impact["✅ Kesan: Mendayakan semula semua pakej Android\nyang dilumpuhkan kepada keadaan asal"]
    end

    %% Sambungan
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

    %% Penggayaan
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

**Gambar rajah seni bina juga tersedia sebagai fail kendiri:** [`docs/architecture.mermaid`](docs/architecture.mermaid)

---

## 🛠️ Mula Pantas

### 1. Prasyarat
- **Rust CLI (Disyorkan):** Rantaian alat Rust (`cargo`) pada stesen kerja pengurusan anda (macOS / Linux / Windows)
- **Python CLI (Keserasian Legasi):** Python 3.9+ (`python3 homeshield.py ...`)
- Penghala sasaran boleh dicapai pada LAN (lalai: `192.168.1.1`) dengan capaian Telnet atau Mod Kilang

### 2. Atur Letak Satu Perintah
Atur letak daemon Rust terbenam ke penghala anda:
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- deploy --ip 192.168.1.1 --engine auto
# Atau melalui pembalut keserasian Python:
python3 homeshield.py deploy --ip 192.168.1.1 --engine rust

# ZTE F6107A diperkukuh (PON_6.0 / PON_7.0+) atau kelayakan Telnet tersuai:
# (unlock-config lalai kepada RemoteAccess=0 LAN-sahaja dengan senarai putih RFC1918 & keizinan 0600; tambah --allow-remote-admin hanya jika capaian WAN diperlukan)
python3 homeshield.py unlock-config --config config.bin --inspect
python3 homeshield.py unlock-config --config config.bin --serial <GPON_SN> --mac <MAC>
# Jika Payload Type 5 menggunakan kunci ISP tersuai, hantar kunci heks eksplisit (atau HOMESHIELD_CONFIG_KEY / HOMESHIELD_CONFIG_IV):
python3 homeshield.py unlock-config --config config.bin --key hex:<64-hex> --iv hex:<32-hex>
# Selepas memulihkan config_unlocked.bin melalui UI Web (port LAN 2-4):
python3 homeshield.py deploy --ip 192.168.1.1 --no-factory --telnet-user root --telnet-pass admin
# Atau hantar kelayakan Mod Kilang tersuai (apabila PON_7.0 re_rand= Protocol V3 / webFac diperkukuh aktif):
python3 homeshield.py deploy --ip 192.168.1.1 --factory-user <user> --factory-pass <pass>
```
*(HomeShield menjalankan ujian Canary secara automatik dalam RAM meruap. Jika binari gagal pengesahan, ia berundur secara lancar ke enjin shell POSIX.)*

### 2a. Status atur letak CI/CD
Repositori ini menyertakan aliran kerja GitHub Actions untuk ujian, artifak binaan ARMv7, penerbitan senarai sekatan, dan laluan atur letak penghala yang dicadangkan. **Aliran kerja atur letak penghala belum disahkan untuk kegunaan pengeluaran tanpa pengawasan.** Ujian QEMU-nya pada masa ini tidak menggagalkan kerja secara konsisten, input `skip_canary` tidak digunakan, dan penghantaran manual juga memasuki kerja keluaran.

Kerja atur letak penghala turut memerlukan pelari hos sendiri khusus di dalam LAN (label `self-hosted`, `linux`, `arm`), persekitaran GitHub terlindung, dan rahsia `ROUTER_IP`, `ROUTER_FACTORY_USER`, dan `ROUTER_FACTORY_PASS`. Pelari tidak boleh melaksanakan kod pull-request yang tidak dipercayai. Tiada penyediaan pelari atau kesediaan pengeluaran tersirat oleh fail aliran kerja semata-mata.

Untuk semakan setempat yang tepat, sempadan aliran kerja, dan perlindungan CI/CD yang tertunggak, lihat [CONTRIBUTING.md](CONTRIBUTING.md) dan [serahan kejuruteraan](docs/HANDOFF.md). Gunakan [`rust-daemon.yml`](.github/workflows/rust-daemon.yml) untuk artifak binaan/ujian sahaja; ia tidak membuat atur letak ke penghala.

### 3. Semak Status Langsung
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- status --ip 192.168.1.1
```
*Contoh Output:*
```text
Executing 'status' on router 192.168.1.1...
STATUS: ACTIVE
BLOCKED_DOMAINS: 285865
LAST_UPDATE: 2026-11-25 03:06:17
NEXT_UPDATE: IN 0d 23h (autonomous)
ROUTER_AUTONOMY: FULLY_AUTONOMOUS (Rust Daemon PID 10789)
```

### 4. Togol Perlindungan (Aktif ⇄ Dijeda)
Jeda atau sambung semula perlindungan buat sementara waktu dengan masa henti rangkaian sifar, but semula penghala sifar, dan sambungan terputus sifar:

<p align="center">
  <img src="docs/images/toggle-feature.png" alt="Ciri Togol HomeShield" width="100%" />
</p>

```bash
# Togol keadaan dalam satu perintah
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- toggle --ip 192.168.1.1
```

**Cara Ia Berfungsi:**
- **Tukar Ganti Memori Atomik:** Menukar ganti jadual hos aktif dalam RAM meruap (`/var/tmp`) dan memberi isyarat kepada `dnsmasq` melalui `SIGHUP`. Pertukaran mengambil masa `< 100 ms` tanpa menggugurkan paket yang sedang dalam perjalanan.
- **Daemon Kekal Hidup:** Penyelia autonomi latar belakang dan pemasa kemas kini 24j terus berjalan tanpa terjejas.
- **Pengesahan Diagnostik Segera:** Apabila `PAUSED`, pertanyaan yang disekat diselesaikan kepada IP huluan sebenar mereka (`142.250.66.110`). Apabila `ACTIVE`, semua 175k+ domain seimbang (daripada 552k+ suapan penuh) terus jatuh ke `0.0.0.0` & `::`.

### 5. Pengurusan Senarai Putih & Kawalan Kitaran Hayat
Domain tersuai boleh dimasukkan ke senarai putih dan perlindungan boleh dimulakan, dijeda, atau disahkan pada bila-bila masa melalui sama ada Rust CLI atau Python CLI:
```bash
# Lihat senarai putih aktif
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist list --ip 192.168.1.1
# Atau melalui Python: python3 homeshield.py whitelist --whitelist-action list

# Tambah domain
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist add custom-domain.com --ip 192.168.1.1
# Atau melalui Python: python3 homeshield.py whitelist --whitelist-action add --domain custom-domain.com

# Buang domain
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist remove custom-domain.com --ip 192.168.1.1
# Atau melalui Python: python3 homeshield.py whitelist --whitelist-action remove --domain custom-domain.com

# Kawalan kitaran hayat eksplisit (mula/sambung semula, henti/jeda, semak)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- stop --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- start --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- check --ip 192.168.1.1
```

### 6. Perisai Telemetri Peranti & Smart TV Sejagat (`device` / `tv`)
Berfungsi merentasi **Android TV, Telefon Pintar/Tablet (Xiaomi, Samsung, Huawei, OPPO, Vivo), Kamera IP, dan Hab Pintar** — tiada pemasangan aplikasi diperlukan:
```bash
# 1. Kesan TV, Telefon, Kamera & peranti IoT daripada DHCP/ARP penghala (pengkuaran selari)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device discover --ip 192.168.1.1
# Atau alias legasi: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- tv discover --ip 192.168.1.1

# 2. Analisis perisian berlebihan (bloatware) & pakej telemetri OEM yang dipasang pada peranti sasaran
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device analyze --target 192.168.1.50

# 3. Simulasi nyahserabut tanpa mengubah apa-apa (Larian Kering)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50 --dry-run

# 4. Lakukan nyahserabut selamat (mencipta syot kilat JSON & skrip pemulihan kendiri)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50

# 5. Pulihkan keadaan asal pada bila-bila masa
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
# Atau melalui Python: python3 homeshield.py device --tv-action restore --tv-ip 192.168.1.50
```

---

## 🌐 Sumber Risikan Ancaman & Kitaran Hayat Kemas Kini

HomeShield mengurus dan menyegerakkan **29 suapan risikan ancaman huluan yang aktif dan disahkan**, merangkumi iklan umum, penipuan Thai/Asia Tenggara, perangkap perjudian, dan telemetri OEM asli merentasi Smart TV, telefon pintar, kamera IoT, pembesar suara pintar, dan PC Windows/macOS. Semua senarai dikompilasi setiap hari di GitHub Actions menjadi jadual lubang hitam DNS dwi-tindanan bersatu (`hosts.txt`) dan diterbitkan ke CDN GitHub Pages.

### 🛡️ Taksonomi Suapan Huluan Disahkan (29 Suapan Langsung)

| Kategori / Lapisan | Sumber & Penyedia Huluan | Ancaman Sasaran Disekat | Kekerapan Kemas Kini Huluan |
| :--- | :--- | :--- | :---: |
| **Anti-Iklan & Penjejak Global** | • [HaGeZi Multi NORMAL](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Ultimate](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Popup Ads](https://github.com/hagezi/dns-blocklists) | Rangkaian pengiklanan rentas tapak, pop-bawah, suar telemetri, penjejak agresif | Harian |
| **Penipuan Kewangan & Pancingan Data** | • [HaGeZi Fake Domains](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Threat Intelligence Feeds (TIF Mini)](https://github.com/hagezi/dns-blocklists)<br/>• [StevenBlack Fake News & Gambling](https://github.com/StevenBlack/hosts) | Portal perbankan pancingan data, APK pinjaman kerajaan palsu, domain typosquatting, pengumpul kelayakan | Harian |
| **Serantau Thai & Asia Tenggara** | • [hostsVN (SEA Ads & Gambling)](https://github.com/bigdargon/hostsVN)<br/>• [Thai Adblock List (PhyschicWinter9)](https://github.com/PhyschicWinter9/thai-adblock-list)<br/>• [AdBlock Thai Filters (Ads & NextDNS/ABP)](https://github.com/Faelayis/AdBlock-Thai-Filters) | Tetingkap timbul memperdaya Thai & Asia Tenggara, portal perjudian haram tempatan, penjejak penipuan serantau | Harian |
| **Perjudian & Kandungan Dewasa** | • [HaGeZi Gambling Medium](https://github.com/hagezi/dns-blocklists)<br/>• StevenBlack Gambling Alternates | Kasino dalam talian haram, pengalihan slot perjudian, iklan permainan pemangsa yang memperdaya | Harian |
| **IoT Sejagat, Smart TV & OEM Mudah Alih** | • HaGeZi Native Samsung, LG webOS & Roku<br/>• HaGeZi Native Xiaomi, Huawei, OPPO/Realme & Vivo<br/>• HaGeZi Native Amazon (Echo/FireTV) & Apple<br/>• HaGeZi Native TikTok Telemetry | Analitik suara/tontonan Smart TV, telemetri OEM telefon pintar, suar Alexa/HomePod & IoT | Mingguan / Harian |
| **Telemetri Windows & Desktop** | • [HaGeZi Native Windows & Office](https://github.com/hagezi/dns-blocklists)<br/>• [WindowsSpyBlocker (crazy-max)](https://github.com/crazy-max/WindowsSpyBlocker) | Muat naik diagnostik Windows 10/11, suar telemetri Microsoft Office & Edge | Mingguan / Harian |
| **Kesetaraan Suite Ujian Adblock** | • [TurtleCute d3host.txt](https://github.com/Turtlecute33/adblocktest)<br/>• TurtleCute d3host.adblock | Penyegerakan berterusan dengan suite penanda aras 130-titik akhir TurtleCute bebas | Mingguan |
| **Shadowrocket & Penstriman** | • [Johnshall Shadowrocket Ad Rules](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever)<br/>• [h2y Shadowrocket Top 500 Banlist](https://github.com/h2y/Shadowrocket-ADBlock-Rules)<br/>• [Froggeric NoYouTubeAdsDNS](https://github.com/froggeric/DNS-blocklists) | Pelayan iklan penstriman, rangkaian iklan Asia, telemetri celahan mudah alih | Mingguan |
| **Anti-Pintas & Pertahanan Kebocoran DoH** | • HaGeZi DoH / VPN / Proxy Bypass<br/>• Suntikan Canary HomeShield (`use-application-dns.net`, `mask.icloud.com`) | Pintasan DNS disulitkan penyangak, pencetus DoH Firefox, kebocoran Apple Private Relay | Harian |

### 🔄 Cara Kemas Kini Berfungsi & Corak Reka Bentuk Prestasi

HomeShield menyampaikan kemas kini harian dengan masa henti sifar, RAM minimum (`408 kB`), dan sifar haus Flash yang tidak perlu melalui corak reka bentuk sistem yang kemas:

```mermaid
graph TD
    %% Automasi Awan Tahap 0
    subgraph Tier0["☁️ Automasi Awan Tahap 0 — Setiap Hari pada 23:00 UTC / 06:00 ICT Bangkok"]
        GH["🤖 GitHub Actions"]
        Pull["📥 Tarik 29 Suapan\nJoinSet Serentak"]
        Dedup["🔄 Nyahduplikasi 552k+\n→ 175k seimbang (60/25/5/5/5)"]
        CDN["🚀 Terbitan CDN\nhosts.txt di GitHub Pages"]
        GH --> Pull --> Dedup --> CDN
    end

    %% Tarikan HTTP Harian
    CDN -.->|"⬇️ Tarikan HTTP Harian (86400s)"| Supervisor

    %% Penyelia Gerbang Jalur Lebar
    subgraph Supervisor["⚙️ Penyelia Gerbang Jalur Lebar — Daemon Rust (Dioptimumkan Corak Reka Bentuk)"]
        Step1["🏗️ Langkah 1: Builder + Flyweight\nPrasaiz HashSet 300k+ & Arc-Whitelist — 0 klon"]
        Step2["🔐 Langkah 2: Integriti & FNV-1a\nSemakan delta penimbal penstriman 128 KB → Penulisan Flash Sifar"]
        Step3["📊 Langkah 3: Cache-Aside & Pool\nFail sisi domain_count O(1) + penimbal String diguna semula"]
        Step4["⚡ Langkah 4: Tukar Ganti Memori Atomik\nSIGHUP kepada dnsmasq — < 100 ms, sifar paket digugurkan"]
        Step1 --> Step2 --> Step3 --> Step4
    end

    %% Penggayaan
    classDef tier0 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef supervisor fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef step fill:#f5f5f5,stroke:#616161,stroke-width:1px,stroke-dasharray: 5 5,color:#212121

    class Tier0 tier0
    class Supervisor supervisor
    class Step1,Step2,Step3,Step4 step
```

**Gambar rajah kitaran hayat kemas kini juga tersedia sebagai fail kendiri:** [`docs/update-lifecycle.mermaid`](docs/update-lifecycle.mermaid)

---

### Gambar Rajah Jujukan Pemulihan

```mermaid
sequenceDiagram
    participant User as Pentadbir
    participant CLI as homeshield.py / CLI
    participant Router as Penghala Gerbang
    participant TV as Smart TV / Peranti

    %% Peringkat 1
    User->>CLI: python3 homeshield.py toggle --ip 192.168.1.1
    CLI->>Router: Tukar ganti atomik /var/tmp/hosts ← /var/tmp/hosts.base
    CLI->>Router: SIGHUP dnsmasq
    Router-->>User: PAUSED (< 100 ms)

    %% Peringkat 2
    User->>CLI: python3 homeshield.py deploy --engine shell
    CLI->>Router: kill homeshield-daemon
    CLI->>Router: Mulakan gelung adblock.sh + watchdog.sh
    Router-->>User: Enjin shell aktif (< 5 s)

    %% Peringkat 3 (CLI)
    User->>CLI: python3 homeshield.py uninstall
    CLI->>Router: Tamatkan proses, kosongkan iptables, pulihkan hosts
    CLI->>Router: rm -rf /userconfig/homeshield-*
    Router-->>User: Keadaan kilang (< 30 s)

    %% Peringkat 3 (Telnet Manual)
    User->>Router: telnet 192.168.1.1
    User->>Router: killall + iptables -D + pulihkan hosts + rm -rf
    Router-->>User: Keadaan kilang

    %% Peringkat 4
    User->>CLI: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
    CLI->>TV: ADB: pm enable packages...
    TV-->>User: Semua pakej dipulihkan (< 10 s)
```

### Gambar Rajah Jujukan Kemas Kini

```mermaid
sequenceDiagram
    participant GH as GitHub Actions
    participant CDN as CDN Tahap 0 (GitHub Pages)
    participant Daemon as Daemon Rust (Penghala)
    participant DNS as dnsmasq

    GH->>GH: Tarik 29 suapan secara serentak (JoinSet)
    GH->>GH: Nyahduplikasi 552k+ → 175k seimbang (60/25/5/5/5)
    GH->>GH: Terapkan senarai putih
    GH->>CDN: Terbitkan hosts.txt ke GitHub Pages

    Daemon->>CDN: HTTP GET harian (selang 86400s)
    CDN-->>Daemon: hosts.txt + ETag/Last-Modified

    alt Kandungan tidak berubah (padanan FNV-1a)
        Daemon->>Daemon: Langkau penulisan Flash, langkau muat semula dnsmasq
    else Kandungan berubah
        Daemon->>Daemon: Builder + Flyweight (prasaiz HashSet)
        Daemon->>Daemon: Semakan integriti + delta penstriman FNV-1a
        Daemon->>Daemon: Cache-Aside + Pool (fail sisi O(1))
        Daemon->>Daemon: Tukar ganti memori atomik ke /var/tmp/hosts
        Daemon->>DNS: SIGHUP (muat semula < 100 ms, sifar paket digugurkan)
    end
```

#### Cara Mencetuskan Kemas Kini Secara Manual:
```bash
# Melalui Rust CLI:
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- update --ip 192.168.1.1

# Melalui Python CLI:
python3 homeshield.py update --ip 192.168.1.1
```

---

## 🔒 Selamat Secara Reka Bentuk

HomeShield mematuhi prinsip keselamatan terbenam yang ketat bagi memastikan sifar gangguan kepada sambungan internet jalur lebar anda:

| Mekanisme Keselamatan | Butiran Pelaksanaan |
| :--- | :--- |
| **Sandaran Gagal-Tutup** | Jika senarai sekatan yang dikompilasi rosak, HomeShield mengekalkan peraturan sedia ada dan mencuba semula dengan teratur pada kitaran seterusnya. |
| **Pelaksanaan RAM-Dahulu** | Pengujian binari, muat turun, dan penapisan berlaku secara eksklusif dalam memori meruap (`/var/tmp`). Flash ROM (`/userconfig/`) hanya disentuh selepas integriti disahkan. |
| **Pengawal Nyahsegerak NTP** | Jika penghala but semula sebelum masa NTP disegerakkan (jam ditetapkan semula ke 1970), kemas kini ditangguhkan sehingga penyegerakan jam untuk mengelakkan pergelutan cap masa. |
| **Perisai TV Sifar-Sentuhan** | Kotak set-top pengendali dan peranti media penstriman dikesan dan dipelihara secara automatik untuk mengelakkan gangguan pada strim TV langsung atau kelayakan OTT. |

### 🔄 Strategi Pemulihan Gagal-Selamat Berbilang Peringkat
Setiap atur letak dan perubahan konfigurasi disokong oleh hierarki pemulihan 4-peringkat automatik:

| Peringkat Pemulihan | Pencetus Pemulihan | Perintah / Tindakan | Masa Pemulihan |
| :---: | :--- | :--- | :---: |
| **Peringkat 1** | Sekatan positif palsu atau tontonan strim iklan | `python3 homeshield.py toggle` | **< 100 ms** |
| **Peringkat 2** | Panik seni bina / binari | `python3 homeshield.py deploy --engine shell` | **< 5 s** |
| **Peringkat 3** | Penyelenggaraan gerbang / nyahpasang penuh | `python3 homeshield.py uninstall` | **< 30 s** |
| **Peringkat 4** | Pemulihan nyahserabut Smart TV | `python3 homeshield.py tv --tv-action restore --tv-ip <tv_ip>` | **< 10 s** |

📖 *Untuk buku panduan tindak balas insiden yang komprehensif dan prosedur kecemasan manual, baca [Buku Panduan Operasi & Pelan Pemulihan](docs/PLAYBOOK.md) yang lengkap.*

---

## 📡 Perkakasan & Infrastruktur Rangkaian Disokong

HomeShield menyokong peranti rangkaian terbenam merentasi empat kategori perkakasan utama: **Terminal Rangkaian Optik (ONT / ONU)**, **Gerbang OpenWrt & Komuniti**, **Penghala Wi-Fi Pengguna & Prosumer**, dan **Suis Lapisan 3 Terurus / Akses**.

### 1. Terminal Rangkaian Optik & Modem (GPON / EPON / XGS-PON)
| Vendor & Siri | Set Cip & Seni Bina | Persekitaran Masa Jalan | Keserasian | Nota Atur Letak |
| :--- | :--- | :--- | :---: | :--- |
| **ZTE ZXHN F6107A** | ARMv7 Cortex-A9 Dwi-Teras (ZXIC) | Embedded Linux / BusyBox / dnsmasq | 🟢 **Gred S (10/10)** | Medan ujian rujukan (`PON_2.0` satu klik terus; `PON_6.0` melalui `unlock-config`; pengesanan Protokol V3 `re_rand=` `PON_7.0+` & perancah Payload Type 4/5 disahkan melalui simulator luar talian — sampel `config.bin` `PON_7.0` langsung masih tertangguh, atau guna `--factory-user`/`--factory-pass` / Mod Jambatan) |
| **ZTE ZXHN F680 / F670L** | ARMv7 Cortex-A9 Dwi-Teras | Embedded Linux / BusyBox / dnsmasq | 🟢 **Gred S (10/10)** | Jabat tangan Telnet Mod Kilang disokong terus dari kotak |
| **ZTE ZXHN F6600 / F6600P** | ARMv7 / ARMv8 (mod serasi 32-bit) | Wi-Fi 6 AX3000 Embedded Linux | 🟢 **Gred A (9/10)** | Gerbang daya pemprosesan tinggi; daemon asli & sandaran shell |
| **Huawei EchoLife HG8145V5 / EG8145V5** | HiSilicon SD5115 ARMv7-A | Huawei V5 Embedded Linux | 🟡 **Gred B+ (8/10)** | Memerlukan buka kunci Telnet melalui utiliti penyelenggaraan ONT |
| **FiberHome HG6821M / HG6245D** | ARMv7 / MIPS32 | BusyBox / dnsmasq | 🟢 **Gred A- (8.5/10)** | Disokong melalui enjin sandaran shell POSIX sejagat |
| **Nokia / Alcatel-Lucent G-240W-C / G-2425G-A** | Broadcom ARMv7-A / MIPS | Broadcom Linux Gateway | 🟡 **Gred B (7.5/10)** | Shell ONT Broadcom; disokong melalui enjin POSIX |

### 2. Gerbang Terbenam OpenWrt & Komuniti
| Platform Perkakasan | Set Cip & Seni Bina | Perisian Tegar / OS | Keserasian | Nota Atur Letak |
| :--- | :--- | :--- | :---: | :--- |
| **GL.iNet GL-MT3000 (Beryl AX) / GL-AXT1800** | MediaTek MT7981 / Qualcomm IPQ6000 | OpenWrt 21.02 / 23.05 | 🟢 **Gred S+ (10/10)** | Binari Rust musl asli, pengurus pakej opkg, root SSH penuh |
| **FriendlyElec NanoPi R2S / R4S / R5S / R6S** | Rockchip RK3328 / RK3399 / RK3568 | OpenWrt / FriendlyWrt / DietPi | 🟢 **Gred S+ (10/10)** | Gerbang dwi/tiga port Multi-Gigabit; lubang hitam DNS ultra-pantas |
| **Papan Penghala Raspberry Pi 3B / 4B / CM4** | Broadcom BCM2837 / BCM2711 | OpenWrt / Debian ARM | 🟢 **Gred S+ (10/10)** | Sokongan asli penuh; mengendalikan jutaan pertanyaan dengan beban sifar |

### 3. Penghala Wi-Fi Pengguna & Prosumer
| Vendor & Siri Model | Seni Bina | Perisian Tegar / OS | Keserasian | Nota Atur Letak |
| :--- | :--- | :--- | :---: | :--- |
| **ASUS RT-AX88U / RT-AX86U / RT-AC86U** | Broadcom BCM4906 / BCM4908 (ARMv8/v7) | Asuswrt-Merlin | 🟢 **Gred S+ (10/10)** | Integrasi `dnsmasq.postconf` asli, pengekalan partisi JFFS |
| **Ubiquiti EdgeRouter X (ER-X) / ER-4** | MediaTek MT7621 / Cavium Octeon | EdgeOS (berasaskan Debian) | 🟢 **Gred A (9/10)** | Enjin shell POSIX sejagat; ubah hala NAT iptables |
| **MikroTik hEX / hAP ac² / hAP ax² / RB5009** | ARM32 / ARM64 / MMIPS | RouterOS v7.x / Container | 🟢 **Gred A- (8.5/10)** | Berjalan melalui pakej RouterOS Container atau pengalihan DNS Lapisan 3 |
| **Linksys WRT3200ACM / Netgear R7000 / R7800** | Marvell Armada 385 / Broadcom / Qualcomm | OpenWrt / DD-WRT | 🟢 **Gred S (10/10)** | Teras Broadcom/Marvell ARMv7; pelaksanaan asli |

### 4. Suis Lapisan 3 Terurus & Akses (Perusahaan / Berbilang-VLAN)
HomeShield berintegrasi dengan lancar ke dalam persekitaran suis terurus melalui tiga topologi atur letak rangkaian standard:

| Siri Suis | Ciri Disokong | Kaedah Integrasi | Topologi Atur Letak |
| :--- | :--- | :--- | :--- |
| **Cisco Catalyst 3560 / 3750 / 3850 / 9200** | Penghalaan L3, ACL Port, PBR | **Penghalaan Berasaskan Dasar (PBR)** | Mengubah hala semua trafik UDP/TCP `port 53` antara-VLAN terus ke IP gerbang HomeShield |
| **Aruba CX 6100 / 6200 / 2930F** | DHCP Snooping, Pilihan 6, ACL | **Pilihan DHCP 6 & Laluan L3** | Suis mengedarkan IP HomeShield sebagai pelayan DNS utama merentasi semua VLAN akses |
| **MikroTik CRS3xx / Cloud Router Switch** | Pemunggahan HW L3 RouterOS | **Pengalihan HW L3 / NAT Jambatan** | Pengalihan DNS dimunggahkan perkakasan pada kelajuan wayar merentasi port suis 10G/1G |
| **Suis Edgecore / Ubiquiti UniFi Pro** | VLAN 802.1Q, Geganti DHCP | **Geganti DHCP / Pilihan 6** | Mengasingkan VLAN IoT, Tetamu, dan Pejabat dengan sekatan iklan/telemetri DNS berpusat |

---

## 💻 Pembangun & Penyumbangan

Kami mengalu-alukan sumbangan komuniti, penapis TV OEM tambahan, dan pemportan perkakasan!

### Pembangunan & Pengesahan Setempat
```bash
# 1. Jalankan suite ujian penuh Python & Rust + semakan sintaks/lint shell POSIX
python3 -m pytest tests/ -v
cargo test --manifest-path rust/Cargo.toml --workspace
sh -n scripts/adblock.sh && sh -n scripts/watchdog.sh && shellcheck -s sh scripts/adblock.sh scripts/watchdog.sh

# 2. Pemformatan Rust ketat & analisis statik (0 amaran clippy)
cd rust && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings

# 3. Binaan silang ARMv7 pilihan (memerlukan Docker, atau Zig + cargo-zigbuild)
bash rust/build-armv7.sh
```

Untuk perintah ujian yang sepadan dengan CI dan butiran aliran kerja ARMv7, semak [Garis Panduan Penyumbangan](CONTRIBUTING.md) dan [Dasar Keselamatan](SECURITY.md) kami sebelum menyerahkan pull request.

---

## 📜 Privasi & Keselamatan

- **100% Peribadi:** HomeShield beroperasi secara ketat pada LAN anda. Tiada pertanyaan DNS, telemetri peranti, atau sejarah pelayaran pernah dilog atau dihantar keluar dari penghala.
- **Sifar Bahagian Belakang Awan:** Pengkompilasian awan berjalan secara terbuka dan telus melalui GitHub Actions.
- Untuk butiran lengkap, lihat [PRIVACY.md](PRIVACY.md) dan [SECURITY.md](SECURITY.md).

---

## ⚖️ Kredit & Lesen

- Suapan ancaman dan senarai sekatan iklan dikuasakan oleh [HaGeZi Multi Blocklists](https://github.com/hagezi/dns-blocklists) dan [StevenBlack Hosts](https://github.com/StevenBlack/hosts).
- Analisis pakej Smart TV diilhamkan oleh [CleanYourTV](https://github.com/udhaykumarbala/cleanyourtv-app) oleh Udhay Kumar Bala.
- Dilesenkan di bawah [Lesen MIT](LICENSE).

## 🧪 Status Tapak Adblock TurtleCute

- **Domain apeks** `https://adblock.turtlecute.org/` diselesaikan dengan betul (HTTP 200) melalui GitHub Pages.
- **Subdomain WWW** `https://www.adblock.turtlecute.org/` tidak mempunyai rekod DNS, mengakibatkan `ERR_NAME_NOT_RESOLVED`.
- Penemuan didokumenkan dalam nota penyiasatan di atas.

Bahagian ini mendokumenkan kebolehcapaian semasa suite ujian TurtleCute yang digunakan dalam langkah pengesahan.
