<div align="center">

<img src="docs/images/banner-3-steps.png" alt="Spanduk HomeShield" width="100%" />

# 🛡️ HomeShield
### Perisai Siber Edge Otonom & Gerbang Anti-Penipuan untuk Jaringan Rumah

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
  <b>Perlindungan menyeluruh di seluruh jaringan terhadap penipu keuangan, APK pinjaman palsu, malvertising, jebakan judi, dan spyware Smart TV — berjalan langsung di dalam router broadband standar tanpa perangkat keras tambahan.</b>
</p>

[Mengapa HomeShield?](#-wabah-kejahatan-siber-modern-mengapa-pemblokir-iklan-browser-gagal) • [4 Pilar Keamanan](#-4-pilar-keamanan-inti) • [Perbandingan](#-perbandingan-terbaik-homeshield-vs-alternatif) • [Sebelum & Sesudah (97%)](#-verifikasi-dunia-nyata-sebelum--sesudah) • [Arsitektur](#-arsitektur) • [Mulai Cepat](#-mulai-cepat) • [Sumber Daftar Blokir & Pembaruan](#-sumber-intelijen-ancaman--siklus-pembaruan) • [Playbook & Rollback](docs/PLAYBOOK.md) • [FAQ](docs/FAQ.md) • [Lampiran](docs/APPENDIX.md)

<p align="center">
  🌐 <b>Bahasa / Languages / 语言:</b> <a href="README.md">English</a> | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.ko.md">한국어 (Korean)</a> | Bahasa Indonesia | <a href="README.ms.md">Bahasa Melayu</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.hi.md">हिन्दी (Hindi)</a> | <a href="README.ar.md">العربية (Arabic)</a> | <a href="README.ru.md">Русский (Russian)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a> | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a>
</p>

</div>

---

> [!TIP]
> ### ✨ Sorotan — Rilis Terbaru `v1.6.0` ([CHANGELOG](CHANGELOG.md))
> * **Kotak Hitam Router Before+After Tahan Mati Listrik (`v1.6.0`):** Menyimpan telemetri mentah sebelum perbaikan (`/userconfig/hs-blackbox`, 3 slot penuh + 5 riwayat `<= 16 KB` Flash) dan menyegel `AFTER` + `DIFF` setelah reboot manual atau pemulihan otomatis, lengkap dengan cadangan Axiom Cloud `OPEN`+`COMPLETE` instan, `ROUTER_HEARTBEAT`, pembaca Mac `homeshield blackbox`, dan `homeshield monitor` sadar-tidur.
> * **Tanpa Flash ROM — Aman untuk Firmware Bawaan:** Berjalan langsung pada firmware bawaan ISP di RAM (`/var/tmp`) dengan berkas terisolasi di `/userconfig/` (tidak pernah menyentuh partisi OS); penghapusan instalasi kembali ke kondisi pabrik dalam **< 30 detik** (`PON_6.0` menggunakan pemulihan `config.bin` Web UI standar — lihat [FAQ](docs/FAQ.md)).
> * **Paket Performa Router Mandiri (`v1.5.x` — Terverifikasi Lapangan pada ZTE F6107A):** Dual-Stack Packed Hosts (`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, bebas kebocoran IPv6 AAAA) + `hosts-balanced.txt` (profil seimbang 175k dari 552.000+ umpan penuh) + Reklamasi Heap Otomatis `dnsmasq` (`48 MB`) + Penyetelan VM Kernel (`min_free_kbytes=4096`, `vfs_cache_pressure=150`) memangkas RSS `dnsmasq` **77.7 -> 22.9 MB (-71%)**, `/var` tmpfs **59% -> 13% (-79%)**, `/userconfig` Flash **77% -> 33% (-57%)**, serta meningkatkan `MemAvailable` **24.7 -> 97.1 MB (+3.9×)**.
> * **Kuota Ancaman Berbasis Hasil 60/25/5/5/5 & Security DNS Lapisan 2:** Menjamin perlindungan dengan prioritas tingkat keparahan terlebih dahulu — P0 Penipuan & Judi Thailand/Asia Tenggara (60%), P1 Malware/Phishing (25%), P2 Telemetri Smart TV/IoT (5%), P3 Anti-Bypass DoH/VPN (5%), P4 Iklan Konsensus Tinggi (5%) + kompresi subdomain + Security DNS Lapisan 2 opsional (`1.1.1.2` + `9.9.9.9` dengan cadangan ISP, terverifikasi pada AIS Playbox).
> * **Observabilitas Router 100% Mandiri & Pemulihan Penerusan LAN Independen:** Pengiriman insiden langsung Router -> Axiom Cloud tanpa beban tambahan ROM (`560 KB` RSS daemon Rust vs baseline inti `408 kB`, keausan Flash `0 B`, `TLS_VERIFY=auto`, terverifikasi HTTP 200 E2E) + Pemantau LAN Rust Bawaan 24/7 (`8.6 MB` RSS) + Pemulihan mandiri teruji chaos `ip_forward=0 -> 1` dalam **53.36 detik** (independen dari WAN) & pemulihan ZTE Deceive DNAT langsung tanpa muat ulang (reboot).
> * **Rilis ARMv7 & Penerapan Router yang Lebih Aman / Keamanan & Tata Kelola Rilis:** Setiap biner rilis ARMv7 (`statically linked musl`) ditandatangani dengan **tanda tangan tanpa kunci Cosign** (Sigstore) dan **asal-usul build SLSA Level 3**, dengan penghapusan cadangan `admin` router yang tertanam (hard-coded), alur kerja hak istimewa terkecil, dan gerbang persetujuan Canary wajib (penerapan otomatis router CI tanpa pengawasan tidak disarankan).
> * **Kompatibilitas PON 7.0 & Sorotan Rilis Terlokalisasi:** Menambahkan Factory Mode Protocol V3 (`re_rand=`), simulator HTTP luring, pencocokan prompt BusyBox, dan diagnostik kripto yang lebih jelas (**validasi perangkat keras fisik PON 7.0 masih menunggu**). Seluruh 16 README telah disinkronkan dengan `CHANGELOG.md`.

| Metrik (ZTE F6107A) | v1.2.0 | v1.5.5 | Peningkatan |
| :--- | :---: | :---: | :---: |
| **RAM `dnsmasq` (RSS)** | 77.7 MB | **22.9 MB** | **-71%** |
| **Penggunaan tmpfs `/var`** | 59% | **13%** | **-79%** |
| **Flash `/userconfig`** | 77% | **33%** | **-57%** |
| **`MemAvailable` (RAM Bebas)** | 24.7 MB | **97.1 MB** | **+3.9×** |

<p align="center">
  <img src="docs/images/poster_en_v155.jpg" alt="Poster Peningkatan Performa HomeShield v1.5.5" width="520" />
</p>

---

## 🛑 Wabah Kejahatan Siber Modern: Mengapa Pemblokir Iklan Browser Gagal

Dahulu, pemblokir iklan hanyalah kemewahan untuk kenyamanan visual. Saat ini, iklan nakal dan domain berbahaya telah berevolusi menjadi **senjata kejahatan siber finansial yang canggih**:

> ### ⚠️ Ancaman yang Menargetkan Keluarga & Lansia
> * **APK Pemerintah & Perbankan Palsu:** Para penipu membeli penempatan iklan berbiaya rendah di jaringan iklan arus utama dan media sosial, meniru kantor pertanahan resmi pemerintah, layanan listrik, atau pinjaman bank berbunga rendah. Satu klik yang tidak disengaja menipu korban untuk mengunduh APK pencuri kredensial atau pengendali jarak jauh.
> * **Titik Buta Webview Dalam Aplikasi:** Jutaan pengguna membuka tautan berbahaya langsung di dalam **webview LINE, Facebook, Messenger, dan TikTok**. Ekstensi browser seperti uBlock Origin **tidak dapat berjalan** di dalam aplikasi-aplikasi ini.
> * **Smart TV & IoT sebagai Mata-Mata Tak Terpantau:** Smart TV, dongle streaming murah, dan kamera keamanan IoT terus-menerus mengirimkan analitik perilaku atau berisiko dibajak menjadi botnet. Anda tidak dapat memasang perangkat lunak antivirus di Smart TV.
> * **Anak-Anak & Jebakan Judi:** Portal streaming kartun, anime, dan gim dipenuhi popup menipu yang mengarahkan anak-anak ke judi daring, slot, dan konten dewasa.

### 🛡️ HomeShield: Lini Pertahanan Pertama Anda
**HomeShield** menuntaskan wabah ini hingga ke akarnya dengan mengubah gerbang rumah standar dan router broadband menjadi **Perisai Siber DNS Lapisan 7** yang tidak dapat dilewati (un-bypassable). Sistem ini mencegat dan menjatuhkan lalu lintas berbahaya untuk setiap ponsel pintar, tablet, PC, dan Smart TV di rumah Anda sebelum paket berbahaya sempat mencapai layar keluarga Anda.

---

## 🏛️ 4 Pilar Keamanan Inti

<p align="center">
  <img src="docs/images/security-pillars.png" alt="4 Pilar Keamanan Inti HomeShield" width="100%" />
</p>

<table width="100%">
  <tr>
    <td width="50%" valign="top">
      <h3>1. 🛑 Pertahanan Anti-Penipuan & Kejahatan Siber Finansial</h3>
      <ul>
        <li><b>Portal Perbankan & Pemerintah Palsu:</b> Melakukan sinkhole terhadap domain mirip phishing dan URL typosquatting yang meniru institusi resmi.</li>
        <li><b>Perisai Malvertising:</b> Menetralkan jaringan iklan menipu yang mendistribusikan APK Android berbahaya dan pemanen kredensial.</li>
        <li><b>Pemutusan Zero-Hop:</b> Menyelesaikan domain berbahaya ke <code>0.0.0.0</code> &amp; <code>::</code> secara instan, memutus koneksi dalam &lt; 0,1 ms tanpa latensi timeout.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>2. 🔞 Perlindungan Keluarga & Anak</h3>
      <ul>
        <li><b>Pemblokir Jebakan Judi & Slot:</b> Menjatuhkan iklan pop-under agresif, spanduk kasino slot, dan jaringan judi predatoris.</li>
        <li><b>Penjelajahan Aman di Semua Perangkat:</b> Bekerja otomatis di seluruh perangkat pribadi, Wi-Fi tamu, dan konsol gim tanpa mengonfigurasi klien satu per satu.</li>
        <li><b>Jaminan Perlindungan Lansia:</b> Kakek-nenek dan orang tua yang menjelajahi LINE atau Facebook terlindungi dengan mulus tanpa perlu pengaturan apa pun.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>3. 📱 Perisai Privasi Perangkat & IoT Universal</h3>
      <ul>
        <li><b>Integrasi CleanYourTV & Perangkat Android:</b> Menonaktifkan telemetri OEM yang invasif dan iklan bersponsor pada Android/Google TV, ponsel pintar (Xiaomi, Huawei, OPPO, Samsung), serta streaming stick melalui Wi-Fi tanpa memasang aplikasi di perangkat.</li>
        <li><b>Blokir Telemetri Kamera IP & Smart Speaker:</b> Menghentikan perangkat Reolink, Dahua, Hikvision, Amazon Echo, Google Nest, dan Tuya agar tidak membocorkan data perilaku ke server cloud.</li>
        <li><b>Perisai Telemetri PC Windows/macOS:</b> Memblokir titik akhir telemetri OS Microsoft dan Apple di lapisan DNS, melindungi seluruh PC dan Mac di LAN tanpa perangkat lunak klien apa pun.</li>
        <li><b>Gangguan C2 & Botnet:</b> Menghentikan perangkat IoT dan kamera yang terkompromi agar tidak mengirim beacon ke server Command &amp; Control.</li>
        <li><b>Aman untuk Set-Top Box Operator:</b> Secara otomatis mengidentifikasi dan menjaga kotak IPTV operator untuk memastikan tidak ada gangguan pada siaran resmi.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>4. ⚡ Keunggulan Tanpa Perangkat Keras, Tanpa Biaya</h3>
      <ul>
        <li><b>Tidak Perlu Raspberry Pi:</b> Berjalan langsung pada router broadband Anda yang sudah ada (menghemat $80+ biaya perangkat keras dan listrik rutin).</li>
        <li><b>Rust Ultra-Ringan:</b> Hanya mengonsumsi <code>408 kB RAM (VmRSS)</code> pada router dual-core ARMv7—tanpa lonjakan CPU atau lag jaringan.</li>
        <li><b>Nol Keausan Flash (NAND):</b> Menggunakan checksum streaming FNV-1a 64-bit untuk melewati penulisan berulang yang tidak perlu ke memori Flash router.</li>
      </ul>
    </td>
  </tr>
</table>

---

## 📊 Perbandingan Terbaik: HomeShield vs. Alternatif

| Fitur / Kemampuan | HomeShield (Gateway) | Pi-hole / AdGuard Home | Ekstensi Browser (uBlock) | Addon Berbayar ISP "Safe Net" |
| :--- | :---: | :---: | :---: | :---: |
| **Biaya Perangkat Keras Tambahan** | **$0 (Router yang Ada)** | ❌ $60–$100 (Raspberry Pi) | $0 | $0 |
| **Langganan Bulanan Rutin** | **$0 (Gratis & Open Source)** | $0 | $0 | ❌ $2–$5 / Bulan |
| **Melindungi Smart TV & IoT** | **Ya — Semua Perangkat Android** | Ya | ❌ Mustahil | Terbatas |
| **Melindungi Webview LINE/Facebook** | **Ya (Seluruh Jaringan)** | Ya | ❌ Gagal di dalam aplikasi | Sebagian |
| **Anti-Bypass Berbasis Perangkat Keras** | **Ya (iptables/ip6tables)** | ❌ Memerlukan aturan router | ❌ Tidak dapat mengontrol perangkat | ❌ Mudah dilewati |
| **Privasi & Tanpa Pencatatan DNS** | **100% Privat di LAN** | 100% Privat | 100% Privat | ❌ Menjual metadata DNS |
| **Jejak Memori** | **408 kB (Daemon Rust)** | 50–150 MB | 100–300 MB / Tab | Dikelola Cloud |
| **Titik Kegagalan Tunggal** | **Auto-Rollback ke Shell** | ❌ Kerusakan Kartu SD = Offline | Hanya crash aplikasi | Gangguan ISP |

---

## ⚡ Cara Kerja

HomeShield beroperasi dalam tiga fase otonom berkelas operator:

<table align="center" width="100%">
  <tr>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-1-deploy.png" alt="Langkah 1: Penerapan Satu Perintah" width="100%" /><br/>
      <b>1. Penerapan Satu Perintah</b><br/>
      <sub>Menerapkan daemon Rust ARMv7 soft-float statis (<code>445 KB</code>) ke RAM router, memverifikasi kesehatan ABI dengan pemeriksaan canary, dan menyimpannya secara aman ke Flash.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-2-autonomous.png" alt="Langkah 2: Sinkronisasi Ancaman Otonom" width="100%" /><br/>
      <b>2. Sinkronisasi Ancaman Otonom</b><br/>
      <sub>Melakukan sinkronisasi harian dengan CDN Tier 0 menggunakan pemeriksaan delta zero-wear FNV-1a 64-bit. Memulihkan diri sendiri dalam &lt;5 detik jika firmware gateway menulis ulang <code>/var/tmp/hosts</code>.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-3-toggle.png" alt="Langkah 3: Sakelar Toggle Instan" width="100%" /><br/>
      <b>3. Sakelar Toggle Instan</b><br/>
      <sub>Beralih antara <code>ACTIVE</code> dan <code>PAUSED</code> dalam satu perintah untuk pengujian diagnostik atau menonton tayangan bersponsor iklan tanpa perlu muat ulang router.</sub>
    </td>
  </tr>
</table>

---

## 📊 Verifikasi Dunia Nyata: Sebelum & Sesudah

Pengujian langsung dilakukan terhadap rangkaian [TurtleCute Ad Blocker Test](https://adblock.turtlecute.org/) independen (130 server iklan, pelacak analitik, titik akhir telemetri, dan popup) menggunakan fitur **Toggle** di bawah otomatisasi browser Chrome melalui Kapture MCP (diambil ulang 2026-11-26 pada ZTE F6107A):

<p align="center">
  <img src="docs/images/verification-score.png" alt="Skor Verifikasi TurtleCute HomeShield" width="100%" />
</p>

<table align="center" width="100%">
  <tr>
    <th align="center" width="50%">❌ SEBELUM (PAUSED / Tidak Terlindungi)</th>
    <th align="center" width="50%">✅ SESUDAH (ACTIVE / HomeShield Aktif)</th>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/before-pause.png" alt="Sebelum HomeShield: 8 Diblokir, Skor 6%" width="100%" /><br/>
      <b>Skor: 6% (8 / 130 Diblokir)</b><br/>
      <sub>Lebih dari 122 pelacak iklan, panggilan telemetri OEM, dan beacon analitik bocor langsung melintasi jaringan.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/after-active.png" alt="Sesudah HomeShield: 126 Diblokir, Skor 97%" width="100%" /><br/>
      <b>Skor: 97% (126 / 130 Diblokir)</b><br/>
      <sub><b>126 domain iklan &amp; pelacak di-sinkhole di router (hanya 4 yang tidak terblokir)</b>. Keempat sisanya adalah pengujian khusus browser (2 placeholder iklan kosmetik + 2 skrip pihak pertama <code>ads.js</code>/<code>pagead.js</code>) yang tidak dapat dilihat oleh penyaringan DNS.</sub>
    </td>
  </tr>
</table>

> [!NOTE]
> **Mengapa 97% merupakan puncak yang dapat dicapai pada lapisan DNS jaringan:** Sinkhole DNS bekerja pada resolusi domain Lapisan 7. Elemen yang lolos dalam rangkaian pengujian adalah aturan penyembunyian elemen CSS kosmetik dan injeksi skrip JavaScript dalam halaman, yang hanya dapat disembunyikan oleh ekstensi browser seperti uBlock Origin. Setiap permintaan iklan tingkat jaringan diblokir di `0.0.0.0` dengan **latensi nol**.

> [!TIP]
> **Sinkronisasi Ancaman 24 Jam Otomatis dengan TurtleCute:** Daftar blokir resmi [TurtleCute blocklists](https://github.com/Turtlecute33/adblocktest) (`d3host.txt` & `d3host.adblock`) terintegrasi langsung ke dalam siklus build CDN Tier 0 harian HomeShield (`.github/workflows/compile-blocklist.yml`) dan konfigurasi cadangan router (`config/adblock.conf`), memastikan sinkronisasi berkelanjutan dan bebas regresi terhadap titik akhir pengujian.

---

## 🏛️ Arsitektur

HomeShield menggunakan **Arsitektur Edge Zero-Hop yang Terpisah (Decoupled)**. Router menangani intersepsi DNS di seluruh jaringan dengan nol lompatan (zero hops), sementara penghapusan bloatware Smart TV berjalan sebagai utilitas pendamping independen melalui ADB LAN.

```mermaid
graph TD
    subgraph Tier0["☁️ Tier 0 Cloud Edge — GitHub Actions Harian"]
        T0A["📥 Tarik 29 Umpan Aktif
Iklan / Penipuan / Thai-SEA / IoT / PC"]
        T0B["🔄 Deduplikasi 552.000+ → 175k Seimbang
Kuota 60/25/5/5/5 + Paket Subdomain"]
        T0C["🚀 Terbitkan CDN (hosts-balanced.txt)
🔐 ARMv7 musl: Cosign + SLSA L3"]
        T0A --> T0B --> T0C
    end
    Tier0 -.->|"⬇️ Tarik HTTP Harian (86400s)"| Router
    subgraph Router["🌐 Router ISP Bawaan — Tanpa Flash ROM (ZTE · Huawei · ASUS · OpenWrt / ARMv7)"]
        subgraph Daemon["⚙️ homeshield-daemon (/var/tmp + /userconfig/)"]
            D1["🦀 Rust 408–560 kB VmRSS
Keausan Flash 0 B (Delta FNV-1a)"]
            D2["🩹 Pemulihan Mandiri: ip_forward=0→1 (53.36s)
& ZTE Deceive DNAT (Tanpa Reboot)"]
            D3["⚡ Reklamasi Heap Otomatis (48 MB)
& Penyetelan VM Kernel"]
        end
        subgraph IPTables["🔒 Anti-Bypass iptables & ip6tables"]
            IP4["IPv4: NAT REDIRECT
UDP/TCP 53 → dnsmasq"]
            IP6["IPv6: FORWARD REJECT
port 53 / 853 (Anti-DoT)"]
        end
        subgraph Dnsmasq["🛡️ dnsmasq Dual-Stack Terkompresi (9/baris, 22.9 MB RSS)"]
            DS1["🚫 Diblokir → 0.0.0.0 & ::
Bebas Kebocoran IPv6 AAAA"]
            DS2["✅ Diizinkan → Security DNS Lapisan 2 Opsional
1.1.1.2 + 9.9.9.9 (Cadangan ISP)"]
        end
    end
    subgraph Obs["📡 Observabilitas Mandiri & DVR"]
        AX["☁️ Pengirim Langsung Axiom Cloud
(TLS_VERIFY=auto, Flash 0 B)"]
        MON["🖥️ Pemantau LAN Rust Bawaan 24/7
(8.6 MB RSS, Opsional)"]
    end
    subgraph Clients["📱 Perangkat LAN Terlindungi"]
        Mobile["💻 Ponsel & PC
iOS · Android · Mac · Windows"]
        SmartTV["📺 Smart TV / IoT / IPTV
Telemetri Diblokir · AIS Playbox Aman"]
    end
    Daemon -->|"🔐 Anti-bypass"| IPTables
    IPTables -->|"↩️ Pengalihan DNS"| Dnsmasq
    Dnsmasq -->|"Sinkhole / Teruskan"| Mobile
    Dnsmasq -->|"Sinkhole / Teruskan"| SmartTV
    Daemon -.->|"📤 Insiden DVR"| AX
    MON -.->|"🔍 Probe LAN"| Router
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
    %% Ringkasan Hierarki Rollback
    subgraph Rollback["🔄 Hierarki Rollback 4-Tingkat HomeShield"]
        L1["🟢 Tingkat 1: Soft-Rollback (Toggle)\nJeda instan — < 100 ms"]
        L2["🟡 Tingkat 2: Alih Mesin (Rust → Shell)\nCadangan tanpa henti — < 5 dtk"]
        L3["🔴 Tingkat 3: Pemulihan Penuh Gateway\nHapus bersih & kondisi pabrik — < 30 dtk"]
        L4["🔵 Tingkat 4: Rollback Smart TV\nPemulihan ADB 1-Klik — < 10 dtk"]
    end

    %% Detail Tingkat 1
    subgraph L1_Detail["🟢 Tingkat 1: Soft-Rollback Instan"]
        L1_When["⚡ Kapan: Pengguna melaporkan masalah situs web;\npembukaan blokir segera diperlukan"]
        L1_Action["💻 Aksi: python3 homeshield.py toggle\n--ip 192.168.1.1"]
        L1_Time["⏱️ Waktu: < 1 detik"]
        L1_Impact["✅ Dampak: Mengembalikan DNS ke pass-through\ntanpa blokir; daemon tetap hidup"]
    end

    %% Detail Tingkat 2
    subgraph L2_Detail["🟡 Tingkat 2: Rollback Cadangan Mesin"]
        L2_When["⚡ Kapan: Kernel panic daemon atau\nperingatan arsitektur"]
        L2_Action["💻 Aksi: python3 homeshield.py deploy\n--ip 192.168.1.1 --engine shell"]
        L2_Time["⏱️ Waktu: < 5 detik"]
        L2_Impact["✅ Dampak: Menghentikan biner Rust, mengaktifkan\nloop adblock.sh + watchdog.sh"]
    end

    %% Detail Tingkat 3
    subgraph L3_Detail["🔴 Tingkat 3: Rollback Lengkap Gateway"]
        L3_When["⚡ Kapan: Pembaruan firmware gateway,\npemeliharaan ISP, atau penghapusan permanen"]
        L3_Action["💻 Aksi: python3 homeshield.py uninstall\n--ip 192.168.1.1"]
        L3_Time["⏱️ Waktu: < 30 detik"]
        L3_Impact["✅ Dampak: Kondisi pabrik 100% dipulihkan;\nnol berkas tersisa di Flash ROM"]
    end

    %% Darurat Manual Tingkat 3
    subgraph L3_Manual["🚨 Tingkat 3: Darurat Manual (Telnet)"]
        M1["1. killall homeshield-daemon\n    watchdog.sh adblock.sh"]
        M2["2. iptables/ip6tables -D\n    hapus semua aturan pengalihan DNS"]
        M3["3. Pulihkan /var/tmp/hosts.base\n    (cadangan: 127.0.0.1 localhost)\n    killall -HUP dnsmasq"]
        M4["4. rm -rf /userconfig/homeshield-*\n    /userconfig/adblock.*\n    /userconfig/watchdog.sh\n    /userconfig/whitelist.txt"]
    end

    %% Detail Tingkat 4
    subgraph L4_Detail["🔵 Tingkat 4: Rollback Perangkat & Smart TV"]
        L4_When["⚡ Kapan: Paket TV/perangkat yang di-debloat\nmenimbulkan efek samping UI yang tidak diinginkan"]
        L4_Action1["🤖 Otomatis: sh backups/restore_ip_ts.sh"]
        L4_Action2["💻 CLI: cargo run --release --manifest-path rust/Cargo.toml\n-p homeshield-cli -- device restore --target device_ip"]
        L4_Impact["✅ Dampak: Mengaktifkan kembali seluruh paket\nAndroid yang dinonaktifkan ke kondisi semula"]
    end

    %% Koneksi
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

    %% Pewarnaan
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

**Diagram arsitektur juga tersedia sebagai berkas terpisah:** [`docs/architecture.mermaid`](docs/architecture.mermaid)

---

## 🛠️ Mulai Cepat

### 1. Prasyarat
- **Rust CLI (Direkomendasikan):** Toolchain Rust (`cargo`) di stasiun kerja manajemen Anda (macOS / Linux / Windows)
- **Python CLI (Kompatibilitas Lama):** Python 3.9+ (`python3 homeshield.py ...`)
- Router Target dapat dijangkau di LAN (default: `192.168.1.1`) dengan akses Telnet atau Factory Mode

### 2. Penerapan Satu Perintah
Terapkan daemon Rust tertanam ke router Anda:
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- deploy --ip 192.168.1.1 --engine auto
# Atau melalui pembungkus kompatibilitas Python:
python3 homeshield.py deploy --ip 192.168.1.1 --engine rust

# ZTE F6107A yang diperketat (PON_6.0 / PON_7.0+) atau kredensial Telnet kustom:
# (unlock-config secara default menggunakan RemoteAccess=0 khusus LAN dengan daftar putih RFC1918 & izin 0600; tambahkan --allow-remote-admin hanya jika akses WAN diperlukan)
python3 homeshield.py unlock-config --config config.bin --inspect
python3 homeshield.py unlock-config --config config.bin --serial <GPON_SN> --mac <MAC>
# Jika Payload Type 5 menggunakan kunci ISP kustom, berikan kunci hex eksplisit (atau HOMESHIELD_CONFIG_KEY / HOMESHIELD_CONFIG_IV):
python3 homeshield.py unlock-config --config config.bin --key hex:<64-hex> --iv hex:<32-hex>
# Setelah memulihkan config_unlocked.bin melalui Web UI (port LAN 2-4):
python3 homeshield.py deploy --ip 192.168.1.1 --no-factory --telnet-user root --telnet-pass admin
# Atau berikan kredensial Factory Mode kustom (ketika PON_7.0 re_rand= Protocol V3 / webFac yang diperketat aktif):
python3 homeshield.py deploy --ip 192.168.1.1 --factory-user <user> --factory-pass <pass>
```
*(HomeShield secara otomatis menjalankan pengujian Canary di RAM volatil. Jika biner gagal verifikasi, sistem akan melakukan rollback secara mulus ke mesin shell POSIX.)*

### 2a. Status penerapan CI/CD
Repositori ini menyertakan alur kerja GitHub Actions untuk pengujian, artefak build ARMv7, publikasi daftar blokir, dan jalur penerapan router yang diusulkan. **Alur kerja penerapan router belum tervalidasi untuk penggunaan produksi tanpa pengawasan.** Pengujian QEMU-nya saat ini tidak menggagalkan job secara andal, input `skip_canary`-nya tidak digunakan, dan pemicuan manual (dispatch) juga masuk ke job rilis.

Job penerapan router juga memerlukan self-hosted runner khusus di dalam LAN (label `self-hosted`, `linux`, `arm`), environment GitHub yang dilindungi, serta rahasia `ROUTER_IP`, `ROUTER_FACTORY_USER`, dan `ROUTER_FACTORY_PASS`. Runner tersebut tidak boleh mengeksekusi kode pull-request yang tidak tepercaya. Tidak ada penyediaan runner atau kesiapan produksi yang tersirat hanya dari berkas alur kerja saja.

Untuk pemeriksaan lokal yang tepat, batasan alur kerja, dan pengamanan CI/CD yang masih perlu diselesaikan, lihat [CONTRIBUTING.md](CONTRIBUTING.md) dan [serah terima rekayasa](docs/HANDOFF.md). Gunakan [`rust-daemon.yml`](.github/workflows/rust-daemon.yml) hanya untuk artefak build/pengujian; alur kerja tersebut tidak melakukan penerapan ke router.

### 3. Periksa Status Langsung
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- status --ip 192.168.1.1
```
*Contoh Keluaran:*
```text
Executing 'status' on router 192.168.1.1...
STATUS: ACTIVE
BLOCKED_DOMAINS: 285865
LAST_UPDATE: 2026-11-25 03:06:17
NEXT_UPDATE: IN 0d 23h (autonomous)
ROUTER_AUTONOMY: FULLY_AUTONOMOUS (Rust Daemon PID 10789)
```

### 4. Sakelar Perlindungan (Active ⇄ Paused)
Jeda sementara atau lanjutkan kembali perlindungan tanpa waktu henti jaringan, tanpa muat ulang router, dan tanpa koneksi terputus:

<p align="center">
  <img src="docs/images/toggle-feature.png" alt="Fitur Toggle HomeShield" width="100%" />
</p>

```bash
# Ubah status dalam satu perintah
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- toggle --ip 192.168.1.1
```

**Cara Kerja:**
- **Pertukaran Memori Atomik:** Menukar tabel hosts aktif di RAM volatil (`/var/tmp`) dan mengirim sinyal `SIGHUP` ke `dnsmasq`. Peralihan memakan waktu `< 100 ms` tanpa menjatuhkan paket yang sedang berjalan.
- **Daemon Tetap Hidup:** Pengawas otonom latar belakang dan pengatur waktu pembaruan 24 jam terus berjalan tanpa terpengaruh.
- **Verifikasi Diagnostik Instan:** Saat `PAUSED`, kueri yang diblokir diselesaikan ke IP upstream aslinya (`142.250.66.110`). Saat `ACTIVE`, seluruh 175k+ domain seimbang (dari 552k+ umpan penuh) langsung dijatuhkan ke `0.0.0.0` & `::`.

### 5. Manajemen Daftar Putih & Kontrol Siklus Hidup
Domain kustom dapat dimasukkan ke daftar putih dan perlindungan dapat dimulai, dijeda, atau diverifikasi kapan saja melalui Rust CLI maupun Python CLI:
```bash
# Lihat daftar putih aktif
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist list --ip 192.168.1.1
# Atau via Python: python3 homeshield.py whitelist --whitelist-action list

# Tambah domain
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist add custom-domain.com --ip 192.168.1.1
# Atau via Python: python3 homeshield.py whitelist --whitelist-action add --domain custom-domain.com

# Hapus domain
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist remove custom-domain.com --ip 192.168.1.1
# Atau via Python: python3 homeshield.py whitelist --whitelist-action remove --domain custom-domain.com

# Kontrol siklus hidup eksplisit (start/resume, stop/pause, check)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- stop --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- start --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- check --ip 192.168.1.1
```

### 6. Perisai Telemetri Perangkat & Smart TV Universal (`device` / `tv`)
Bekerja di **Android TV, Ponsel Pintar/Tablet (Xiaomi, Samsung, Huawei, OPPO, Vivo), Kamera IP, dan Smart Hub** — tanpa perlu pemasangan aplikasi:
```bash
# 1. Temukan TV, Ponsel, Kamera & perangkat IoT dari DHCP/ARP router (pemindaian paralel)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device discover --ip 192.168.1.1
# Atau alias lama: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- tv discover --ip 192.168.1.1

# 2. Analisis bloatware terpasang & paket telemetri OEM pada perangkat target
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device analyze --target 192.168.1.50

# 3. Simulasikan pembersihan bloatware tanpa mengubah apa pun (Dry Run)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50 --dry-run

# 4. Lakukan pembersihan bloatware aman (membuat snapshot JSON & skrip rollback mandiri)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50

# 5. Pulihkan kondisi semula kapan saja
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
# Atau via Python: python3 homeshield.py device --tv-action restore --tv-ip 192.168.1.50
```

---

## 🌐 Sumber Intelijen Ancaman & Siklus Pembaruan

HomeShield mengkurasi dan menyinkronkan **29 umpan intelijen ancaman upstream yang aktif dan terverifikasi**, mencakup iklan umum, penipuan Thailand/Asia Tenggara, jebakan judi, serta telemetri OEM bawaan pada Smart TV, ponsel pintar, kamera IoT, smart speaker, dan PC Windows/macOS. Seluruh daftar dikompilasi setiap hari di GitHub Actions menjadi tabel sinkhole DNS dual-stack terpadu (`hosts.txt`) dan diterbitkan ke CDN GitHub Pages.

### 🛡️ Taksonomi Umpan Upstream Terverifikasi (29 Umpan Aktif)

| Kategori / Lapisan | Sumber & Penyedia Upstream | Target Ancaman yang Diblokir | Irama Pembaruan Upstream |
| :--- | :--- | :--- | :---: |
| **Anti-Iklan & Pelacak Global** | • [HaGeZi Multi NORMAL](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Ultimate](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Popup Ads](https://github.com/hagezi/dns-blocklists) | Jaringan iklan lintas situs, pop-under, beacon telemetri, pelacak agresif | Harian |
| **Penipuan Finansial & Phishing** | • [HaGeZi Fake Domains](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Threat Intelligence Feeds (TIF Mini)](https://github.com/hagezi/dns-blocklists)<br/>• [StevenBlack Fake News & Gambling](https://github.com/StevenBlack/hosts) | Portal perbankan phishing, APK pinjaman pemerintah palsu, domain typosquatting, pemanen kredensial | Harian |
| **Regional Thailand & Asia Tenggara** | • [hostsVN (SEA Ads & Gambling)](https://github.com/bigdargon/hostsVN)<br/>• [Thai Adblock List (PhyschicWinter9)](https://github.com/PhyschicWinter9/thai-adblock-list)<br/>• [AdBlock Thai Filters (Ads & NextDNS/ABP)](https://github.com/Faelayis/AdBlock-Thai-Filters) | Popup menipu Thailand & Asia Tenggara, portal judi ilegal lokal, pelacak penipuan regional | Harian |
| **Judi & Konten Dewasa** | • [HaGeZi Gambling Medium](https://github.com/hagezi/dns-blocklists)<br/>• StevenBlack Gambling Alternates | Kasino daring ilegal, pengalihan slot judi, iklan gim predatoris yang menipu | Harian |
| **IoT Universal, Smart TV & OEM Seluler** | • HaGeZi Native Samsung, LG webOS & Roku<br/>• HaGeZi Native Xiaomi, Huawei, OPPO/Realme & Vivo<br/>• HaGeZi Native Amazon (Echo/FireTV) & Apple<br/>• HaGeZi Native TikTok Telemetry | Analitik suara/tontonan Smart TV, telemetri OEM ponsel pintar, beacon Alexa/HomePod & IoT | Mingguan / Harian |
| **Telemetri Windows & Desktop** | • [HaGeZi Native Windows & Office](https://github.com/hagezi/dns-blocklists)<br/>• [WindowsSpyBlocker (crazy-max)](https://github.com/crazy-max/WindowsSpyBlocker) | Unggahan diagnostik Windows 10/11, beacon telemetri Microsoft Office & Edge | Mingguan / Harian |
| **Kesetaraan Rangkaian Tes Adblock** | • [TurtleCute d3host.txt](https://github.com/Turtlecute33/adblocktest)<br/>• TurtleCute d3host.adblock | Sinkronisasi berkelanjutan dengan rangkaian benchmark 130 titik akhir independen TurtleCute | Mingguan |
| **Shadowrocket & Streaming** | • [Johnshall Shadowrocket Ad Rules](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever)<br/>• [h2y Shadowrocket Top 500 Banlist](https://github.com/h2y/Shadowrocket-ADBlock-Rules)<br/>• [Froggeric NoYouTubeAdsDNS](https://github.com/froggeric/DNS-blocklists) | Server iklan streaming, jaringan iklan Asia, telemetri interstisial seluler | Mingguan |
| **Pertahanan Anti-Bypass & Kebocoran DoH** | • HaGeZi DoH / VPN / Proxy Bypass<br/>• Injeksi Canary HomeShield (`use-application-dns.net`, `mask.icloud.com`) | Bypass DNS terenkripsi nakal, pemicu DoH Firefox, kebocoran Apple Private Relay | Harian |

### 🔄 Cara Kerja Pembaruan & Pola Desain Performa

HomeShield menghadirkan pembaruan harian tanpa waktu henti, penggunaan RAM minimal (`408 kB`), dan tanpa keausan Flash yang tidak perlu melalui pola desain sistem yang bersih:

```mermaid
graph TD
    %% Otomatisasi Cloud Tier 0
    subgraph Tier0["☁️ Otomatisasi Cloud Tier 0 — Harian pukul 23:00 UTC / 06:00 ICT Bangkok"]
        GH["🤖 GitHub Actions"]
        Pull["📥 Tarik 29 Umpan\nJoinSet Konkuren"]
        Dedup["🔄 Deduplikasi 552k+\n→ 175k seimbang (60/25/5/5/5)"]
        CDN["🚀 Terbit ke CDN\nhosts.txt di GitHub Pages"]
        GH --> Pull --> Dedup --> CDN
    end

    %% Tarik HTTP Harian
    CDN -.->|"⬇️ Tarik HTTP Harian (86400s)"| Supervisor

    %% Pengawas Gateway Broadband
    subgraph Supervisor["⚙️ Pengawas Gateway Broadband — Daemon Rust (Dioptimalkan Pola Desain)"]
        Step1["🏗️ Langkah 1: Builder + Flyweight\nPra-ukur HashSet 300k+ & Arc-Whitelist — 0 klon"]
        Step2["🔐 Langkah 2: Integritas & FNV-1a\nCek delta buffer streaming 128 KB → Nol Tulis Flash"]
        Step3["📊 Langkah 3: Cache-Aside & Pool\nSidecar domain_count O(1) + buffer String pakai ulang"]
        Step4["⚡ Langkah 4: Pertukaran Memori Atomik\nSIGHUP ke dnsmasq — < 100 ms, nol paket jatuh"]
        Step1 --> Step2 --> Step3 --> Step4
    end

    %% Pewarnaan
    classDef tier0 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef supervisor fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef step fill:#f5f5f5,stroke:#616161,stroke-width:1px,stroke-dasharray: 5 5,color:#212121

    class Tier0 tier0
    class Supervisor supervisor
    class Step1,Step2,Step3,Step4 step
```

**Diagram siklus pembaruan juga tersedia sebagai berkas terpisah:** [`docs/update-lifecycle.mermaid`](docs/update-lifecycle.mermaid)

---

### Diagram Urutan Rollback

```mermaid
sequenceDiagram
    participant User as Administrator
    participant CLI as homeshield.py / CLI
    participant Router as Router Gateway
    participant TV as Smart TV / Perangkat

    %% Tingkat 1
    User->>CLI: python3 homeshield.py toggle --ip 192.168.1.1
    CLI->>Router: Pertukaran atomik /var/tmp/hosts ← /var/tmp/hosts.base
    CLI->>Router: SIGHUP dnsmasq
    Router-->>User: PAUSED (< 100 ms)

    %% Tingkat 2
    User->>CLI: python3 homeshield.py deploy --engine shell
    CLI->>Router: kill homeshield-daemon
    CLI->>Router: Jalankan loop adblock.sh + watchdog.sh
    Router-->>User: Mesin shell aktif (< 5 dtk)

    %% Tingkat 3 (CLI)
    User->>CLI: python3 homeshield.py uninstall
    CLI->>Router: Hentikan proses, bersihkan iptables, pulihkan hosts
    CLI->>Router: rm -rf /userconfig/homeshield-*
    Router-->>User: Kondisi pabrik (< 30 dtk)

    %% Tingkat 3 (Telnet Manual)
    User->>Router: telnet 192.168.1.1
    User->>Router: killall + iptables -D + pulihkan hosts + rm -rf
    Router-->>User: Kondisi pabrik

    %% Tingkat 4
    User->>CLI: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
    CLI->>TV: ADB: pm enable packages...
    TV-->>User: Seluruh paket dipulihkan (< 10 dtk)
```

### Diagram Urutan Pembaruan

```mermaid
sequenceDiagram
    participant GH as GitHub Actions
    participant CDN as CDN Tier 0 (GitHub Pages)
    participant Daemon as Daemon Rust (Router)
    participant DNS as dnsmasq

    GH->>GH: Tarik 29 umpan secara konkuren (JoinSet)
    GH->>GH: Deduplikasi 552k+ → 175k seimbang (60/25/5/5/5)
    GH->>GH: Terapkan daftar putih
    GH->>CDN: Terbitkan hosts.txt ke GitHub Pages

    Daemon->>CDN: HTTP GET Harian (interval 86400s)
    CDN-->>Daemon: hosts.txt + ETag/Last-Modified

    alt Konten tidak berubah (FNV-1a cocok)
        Daemon->>Daemon: Lewati penulisan Flash, lewati muat ulang dnsmasq
    else Konten berubah
        Daemon->>Daemon: Builder + Flyweight (pra-ukur HashSet)
        Daemon->>Daemon: Pemeriksaan integritas + delta streaming FNV-1a
        Daemon->>Daemon: Cache-Aside + Pool (sidecar O(1))
        Daemon->>Daemon: Pertukaran memori atomik ke /var/tmp/hosts
        Daemon->>DNS: SIGHUP (muat ulang < 100 ms, nol paket jatuh)
    end
```

#### Cara Memicu Pembaruan Secara Manual:
```bash
# Melalui Rust CLI:
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- update --ip 192.168.1.1

# Melalui Python CLI:
python3 homeshield.py update --ip 192.168.1.1
```

---

## 🔒 Aman Secara Desain

HomeShield mengikuti prinsip keselamatan tertanam yang ketat untuk memastikan tidak ada gangguan pada koneksi internet broadband Anda:

| Mekanisme Keselamatan | Detail Implementasi |
| :--- | :--- |
| **Cadangan Fail-Closed** | Jika daftar blokir terkompilasi rusak, HomeShield mempertahankan aturan yang ada tetap utuh dan mencoba kembali dengan aman pada siklus berikutnya. |
| **Eksekusi Utamakan RAM** | Pengujian biner, pengunduhan, dan penyaringan terjadi secara eksklusif di memori volatil (`/var/tmp`). Flash ROM (`/userconfig/`) hanya disentuh setelah integritas terverifikasi. |
| **Penjaga Desinkronisasi NTP** | Jika router melakukan muat ulang sebelum waktu NTP tersinkronisasi (jam kembali ke 1970), pembaruan ditunda hingga sinkronisasi jam untuk mencegah lonjakan stempel waktu. |
| **Perisai TV Tanpa Sentuhan** | Kotak set-top operator dan perangkat media streaming terdeteksi serta dijaga secara otomatis agar tidak merusak siaran TV langsung atau hak akses OTT. |

### 🔄 Strategi Rollback Fail-Safe Multi-Tingkat
Setiap penerapan dan perubahan konfigurasi didukung oleh hierarki pemulihan otomatis 4 tingkat:

| Tingkat Rollback | Pemicu Pemulihan | Perintah / Aksi | Waktu Pemulihan |
| :---: | :--- | :--- | :---: |
| **Tingkat 1** | Pemblokiran positif palsu atau menonton tayangan beriklan | `python3 homeshield.py toggle` | **< 100 ms** |
| **Tingkat 2** | Kepanikan arsitektur / biner | `python3 homeshield.py deploy --engine shell` | **< 5 dtk** |
| **Tingkat 3** | Pemeliharaan gateway / penghapusan instalasi penuh | `python3 homeshield.py uninstall` | **< 30 dtk** |
| **Tingkat 4** | Pemulihan debloat Smart TV | `python3 homeshield.py tv --tv-action restore --tv-ip <tv_ip>` | **< 10 dtk** |

📖 *Untuk buku panduan respons insiden lengkap dan prosedur darurat manual, baca [Buku Panduan Operasi & Rencana Rollback](docs/PLAYBOOK.md) selengkapnya.*

---

## 📡 Perangkat Keras & Infrastruktur Jaringan yang Didukung

HomeShield mendukung perangkat jaringan tertanam di empat kategori perangkat keras utama: **Optical Network Terminals (ONT / ONU)**, **OpenWrt & Community Gateways**, **Router Wi-Fi Konsumen & Prosumer**, serta **Switch Lapisan 3 / Akses Terkelola**.

### 1. Terminal Jaringan Optik & Modem (GPON / EPON / XGS-PON)
| Vendor & Seri | Chipset & Arsitektur | Lingkungan Runtime | Kompatibilitas | Catatan Penerapan |
| :--- | :--- | :--- | :---: | :--- |
| **ZTE ZXHN F6107A** | ARMv7 Cortex-A9 Dual-Core (ZXIC) | Embedded Linux / BusyBox / dnsmasq | 🟢 **Peringkat S (10/10)** | Testbed referensi (`PON_2.0` langsung satu klik; `PON_6.0` melalui `unlock-config`; deteksi `PON_7.0+` `re_rand=` Protocol V3 & kerangka Payload Type 4/5 terverifikasi lewat simulator luring — sampel `config.bin` `PON_7.0` langsung masih menunggu, atau gunakan `--factory-user`/`--factory-pass` / Bridge Mode) |
| **ZTE ZXHN F680 / F670L** | ARMv7 Cortex-A9 Dual-Core | Embedded Linux / BusyBox / dnsmasq | 🟢 **Peringkat S (10/10)** | Jabat tangan Telnet Factory Mode didukung langsung tanpa konfigurasi tambahan |
| **ZTE ZXHN F6600 / F6600P** | ARMv7 / ARMv8 (mode kompatibilitas 32-bit) | Wi-Fi 6 AX3000 Embedded Linux | 🟢 **Peringkat A (9/10)** | Gateway berkapasitas tinggi; daemon bawaan & cadangan shell |
| **Huawei EchoLife HG8145V5 / EG8145V5** | HiSilicon SD5115 ARMv7-A | Huawei V5 Embedded Linux | 🟡 **Peringkat B+ (8/10)** | Memerlukan buka kunci Telnet melalui utilitas pemeliharaan ONT |
| **FiberHome HG6821M / HG6245D** | ARMv7 / MIPS32 | BusyBox / dnsmasq | 🟢 **Peringkat A- (8.5/10)** | Didukung melalui mesin cadangan shell POSIX universal |
| **Nokia / Alcatel-Lucent G-240W-C / G-2425G-A** | Broadcom ARMv7-A / MIPS | Broadcom Linux Gateway | 🟡 **Peringkat B (7.5/10)** | Shell ONT Broadcom; didukung melalui mesin POSIX |

### 2. OpenWrt & Gateway Tertanam Komunitas
| Platform Perangkat Keras | Chipset & Arsitektur | Firmware / OS | Kompatibilitas | Catatan Penerapan |
| :--- | :--- | :--- | :---: | :--- |
| **GL.iNet GL-MT3000 (Beryl AX) / GL-AXT1800** | MediaTek MT7981 / Qualcomm IPQ6000 | OpenWrt 21.02 / 23.05 | 🟢 **Peringkat S+ (10/10)** | Biner Rust musl bawaan, manajer paket opkg, root SSH penuh |
| **FriendlyElec NanoPi R2S / R4S / R5S / R6S** | Rockchip RK3328 / RK3399 / RK3568 | OpenWrt / FriendlyWrt / DietPi | 🟢 **Peringkat S+ (10/10)** | Gateway multi-port Multi-Gigabit; sinkhole DNS ultra-cepat |
| **Raspberry Pi 3B / 4B / CM4 Router Boards** | Broadcom BCM2837 / BCM2711 | OpenWrt / Debian ARM | 🟢 **Peringkat S+ (10/10)** | Dukungan bawaan penuh; menangani jutaan kueri tanpa beban berlebih |

### 3. Router Wi-Fi Konsumen & Prosumer
| Vendor & Seri Model | Arsitektur | Firmware / OS | Kompatibilitas | Catatan Penerapan |
| :--- | :--- | :--- | :---: | :--- |
| **ASUS RT-AX88U / RT-AX86U / RT-AC86U** | Broadcom BCM4906 / BCM4908 (ARMv8/v7) | Asuswrt-Merlin | 🟢 **Peringkat S+ (10/10)** | Integrasi `dnsmasq.postconf` bawaan, persistensi partisi JFFS |
| **Ubiquiti EdgeRouter X (ER-X) / ER-4** | MediaTek MT7621 / Cavium Octeon | EdgeOS (berbasis Debian) | 🟢 **Peringkat A (9/10)** | Mesin shell POSIX universal; pengalihan NAT iptables |
| **MikroTik hEX / hAP ac² / hAP ax² / RB5009** | ARM32 / ARM64 / MMIPS | RouterOS v7.x / Container | 🟢 **Peringkat A- (8.5/10)** | Berjalan melalui paket RouterOS Container atau pengalihan DNS Lapisan 3 |
| **Linksys WRT3200ACM / Netgear R7000 / R7800** | Marvell Armada 385 / Broadcom / Qualcomm | OpenWrt / DD-WRT | 🟢 **Peringkat S (10/10)** | Inti Broadcom/Marvell ARMv7; eksekusi bawaan |

### 4. Switch Lapisan 3 & Akses Terkelola (Enterprise / Multi-VLAN)
HomeShield terintegrasi secara mulus ke lingkungan switch terkelola melalui tiga topologi penerapan jaringan standar:

| Seri Switch | Fitur yang Didukung | Metode Integrasi | Topologi Penerapan |
| :--- | :--- | :--- | :--- |
| **Cisco Catalyst 3560 / 3750 / 3850 / 9200** | L3 Routing, Port ACL, PBR | **Policy-Based Routing (PBR)** | Mengalihkan seluruh lalu lintas UDP/TCP `port 53` antar-VLAN langsung ke IP gateway HomeShield |
| **Aruba CX 6100 / 6200 / 2930F** | DHCP Snooping, Option 6, ACL | **DHCP Option 6 & L3 Route** | Switch mendistribusikan IP HomeShield sebagai server DNS utama di seluruh VLAN akses |
| **MikroTik CRS3xx / Cloud Router Switch** | RouterOS L3 HW Offloading | **L3 HW Redirection / Bridge NAT** | Pengalihan DNS dengan akselerasi perangkat keras berkecepatan kabel di seluruh port switch 10G/1G |
| **Edgecore / Ubiquiti UniFi Pro Switches** | 802.1Q VLAN, DHCP Relay | **DHCP Relay / Option 6** | Mengisolasi VLAN IoT, Tamu, dan Kantor dengan pemblokiran iklan/telemetri DNS terpusat |

---

## 💻 Pengembang & Kontribusi

Kami menyambut kontribusi komunitas, filter TV OEM tambahan, dan porting perangkat keras!

### Pengembangan & Verifikasi Lokal
```bash
# 1. Jalankan rangkaian pengujian Python & Rust lengkap + pemeriksaan sintaks/lint shell POSIX
python3 -m pytest tests/ -v
cargo test --manifest-path rust/Cargo.toml --workspace
sh -n scripts/adblock.sh && sh -n scripts/watchdog.sh && shellcheck -s sh scripts/adblock.sh scripts/watchdog.sh

# 2. Pemformatan Rust ketat & analisis statis (0 peringatan clippy)
cd rust && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings

# 3. Cross-build ARMv7 opsional (memerlukan Docker, atau Zig + cargo-zigbuild)
bash rust/build-armv7.sh
```

Untuk perintah pengujian yang cocok dengan CI dan detail alur kerja ARMv7, tinjau [Panduan Kontribusi](CONTRIBUTING.md) dan [Kebijakan Keamanan](SECURITY.md) kami sebelum mengajukan pull request.

---

## 📜 Privasi & Keamanan

- **100% Privat:** HomeShield beroperasi secara ketat di LAN Anda. Tidak ada kueri DNS, telemetri perangkat, atau riwayat penjelajahan yang pernah dicatat atau dikirim keluar dari router.
- **Tanpa Backend Cloud:** Kompilasi cloud berjalan secara publik dan transparan melalui GitHub Actions.
- Untuk detail selengkapnya, lihat [PRIVACY.md](PRIVACY.md) dan [SECURITY.md](SECURITY.md).

---

## ⚖️ Kredit & Lisensi

- Umpan ancaman dan daftar pemblokiran iklan didukung oleh [HaGeZi Multi Blocklists](https://github.com/hagezi/dns-blocklists) dan [StevenBlack Hosts](https://github.com/StevenBlack/hosts).
- Analisis paket Smart TV terinspirasi oleh [CleanYourTV](https://github.com/udhaykumarbala/cleanyourtv-app) karya Udhay Kumar Bala.
- Dilisensikan di bawah [Lisensi MIT](LICENSE).

## 🧪 Status Situs Adblock TurtleCute

- **Domain apex** `https://adblock.turtlecute.org/` dapat diresolusi dengan benar (HTTP 200) melalui GitHub Pages.
- **Subdomain WWW** `https://www.adblock.turtlecute.org/` tidak memiliki catatan DNS, sehingga menghasilkan `ERR_NAME_NOT_RESOLVED`.
- Temuan ini didokumentasikan dalam catatan investigasi di atas.

Bagian ini mendokumentasikan aksesibilitas terkini dari rangkaian pengujian TurtleCute yang digunakan dalam langkah-langkah verifikasi.
