<div align="center">

<img src="docs/images/banner-3-steps.png" alt="HomeShield-banner" width="100%" />

# 🛡️ HomeShield
### Autonoom Edge Cyber-Shield & Anti-Scam Gateway voor Thuisnetwerken

[![Release](https://img.shields.io/badge/version-v1.6.1-blue.svg?style=flat-square)](CHANGELOG.md)
[![Rust](https://img.shields.io/badge/rust-embedded_armv7-orange.svg?style=flat-square&logo=rust)](rust/)
[![Threats Blocked](https://img.shields.io/badge/threats_blocked-552%2C000+-brightgreen.svg?style=flat-square)](https://pphothidaen.github.io/homeshield/hosts.txt)
[![Memory](https://img.shields.io/badge/RAM_RSS-408_kB-success.svg?style=flat-square)](rust/crates/daemon/)
[![Flash Wear](https://img.shields.io/badge/Flash_Wear-Zero--Wear_Delta-purple.svg?style=flat-square)](rust/crates/daemon/src/engine.rs)
[![Rollback](https://img.shields.io/badge/Rollback-4--Tier_Fail--Safe-red.svg?style=flat-square)](docs/PLAYBOOK.md)
[![License](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](LICENSE)
[![Stock Firmware](https://img.shields.io/badge/Stock_Firmware-No_Flash_ROM-teal.svg?style=flat-square)](docs/FAQ.md)
[![Blocklists](https://img.shields.io/badge/blocklists-29_live_feeds-brightgreen.svg?style=flat-square)](config/adblock.conf)

<p align="center">
  <b>Netwerkbrede bescherming tegen financiële oplichters, nep-lenings-APK's, malvertising, gokvallen en Smart TV-spyware — rechtstreeks draaiend op standaard breedbandrouters zonder extra hardware.</b>
</p>

[Waarom HomeShield?](#-de-moderne-cybercrime-epidemie-waarom-browser-adblockers-falen) • [4 Beveiligingspijlers](#-4-kernpijlers-van-beveiliging) • [Vergelijking](#-de-ultieme-vergelijking-homeshield-vs-alternatieven) • [Voor en Na (97%)](#-praktijkverificatie-voor-en-na) • [Architectuur](#-architectuur) • [Snelstartgids](#-snelstartgids) • [Bronnen & Updates](#-bronnen-voor-dreigingsinformatie-en-updatecyclus) • [Playbook & Rollback](docs/PLAYBOOK.md) • [FAQ](docs/FAQ.md) • [Appendix](docs/APPENDIX.md)

<p align="center">
  🌐 <b>Talen / Languages:</b> <a href="README.md">English</a> | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.ko.md">한국어 (Korean)</a> | <a href="README.id.md">Bahasa Indonesia</a> | <a href="README.ms.md">Bahasa Melayu</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.hi.md">हिन्दी (Hindi)</a> | <a href="README.ar.md">العربية (Arabic)</a> | <a href="README.ru.md">Русский (Russian)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.it.md">Italiano (Italian)</a> | Nederlands (Dutch) | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a> | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a>
</p>

</div>

---

> [!TIP]
> ### ✨ Hoogtepunten — Nieuwste release `v1.6.1` ([CHANGELOG](CHANGELOG.md))
> * **Stroomuitvalbestendige Before+After Router-Blackbox (`v1.6.0`):** Slaat ruwe telemetrie op vóór zelfherstel (`/userconfig/hs-blackbox`, 3 volledige slots + 5 historie `<= 16 KB` Flash) en verzegelt `AFTER` + `DIFF` na handmatige herstart of lokaal herstel, met directe Axiom Cloud-back-up (`OPEN`+`COMPLETE`), `ROUTER_HEARTBEAT`, `homeshield blackbox` en `homeshield monitor`.
> * **Geen Flash-ROM nodig — Veilig voor Stock Firmware:** Draait rechtstreeks op originele ISP-firmware in RAM (`/var/tmp`) met geïsoleerde bestanden in `/userconfig/` (raakt nooit besturingssysteempartities aan); verwijdering terug naar fabrieksinstellingen duurt **< 30 seconden** (`PON_6.0` gebruikt standaard Web UI `config.bin`-herstel — zie [FAQ](docs/FAQ.md)).
> * **Zelfstandig Routerprestatiepakket (`v1.5.x` — in de praktijk geverifieerd op ZTE F6107A):** Dual-Stack Packed Hosts (`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, geen IPv6 AAAA-lek) + `hosts-balanced.txt` (175k gebalanceerd profiel uit 552.000+ volledige feeds) + automatische `dnsmasq` Heap-vrijgave (`48 MB`) + Kernel VM-afstemming (`min_free_kbytes=4096`, `vfs_cache_pressure=150`) verlagen `dnsmasq` RSS van **77,7 -> 22,9 MB (-71%)**, `/var` tmpfs van **59% -> 13% (-79%)**, `/userconfig` Flash van **77% -> 33% (-57%)**, en verhogen `MemAvailable` van **24,7 -> 97,1 MB (+3,9×)**.
> * **Resultaatgericht 60/25/5/5/5-dreigingsquotum & Laag 2 Beveiligings-DNS:** Garandeert bescherming op basis van ernst — P0 Thaise/Zuidoost-Aziatische Scam & Gokken (60%), P1 Malware/Phishing (25%), P2 Smart TV/IoT-telemetrie (5%), P3 Anti-Bypass DoH/VPN (5%), P4 High-Consensus Advertenties (5%) + subdomeincompressie + optionele Laag 2 Beveiligings-DNS (`1.1.1.2` + `9.9.9.9` met ISP-fallback, geverifieerd op AIS Playbox).
> * **100% Zelfstandige Router-observability & Onafhankelijk Herstel van LAN-doorsturing:** Directe incidentverzending van Router -> Axiom Cloud zonder ROM-overhead (`560 KB` RSS Rust-daemon tegenover `408 kB` basislijn, `0 B` Flash-slijtage, `TLS_VERIFY=auto`, E2E HTTP 200 geverifieerd) + native Rust 24/7 LAN Monitor (`8,6 MB` RSS) + via chaostest geverifieerd zelfherstel van `ip_forward=0 -> 1` in **53,36s** (onafhankelijk van WAN) & live herstel van ZTE Deceive DNAT zonder herstart.
> * **Veiligere ARMv7-releases en router-implementaties / Releasebeveiliging en Governance:** Elke ARMv7 (`statically linked musl`) release-binary wordt ondertekend met een **Cosign keyless signature** (Sigstore) en **SLSA Level 3 build provenance**, waarbij de hardgecodeerde `admin`-fallback voor routers is verwijderd, met least-privilege workflows en verplichte Canary-goedkeuringsstappen (onbeheerde CI-auto-implementatie naar routers wordt afgeraden).
> * **PON 7.0-compatibiliteit & Gelokaliseerde Release-hoogtepunten:** Factory Mode Protocol V3 (`re_rand=`), offline HTTP-simulator, BusyBox-promptmatching en duidelijkere cryptodiagnostiek toegevoegd (**fysieke validatie op PON 7.0-hardware staat nog open**). Alle 16 README-bestanden zijn gesynchroniseerd met `CHANGELOG.md`.

| Metriek (ZTE F6107A) | v1.2.0 | v1.5.5 | Verbetering |
| :--- | :---: | :---: | :---: |
| **`dnsmasq` RAM (RSS)** | 77,7 MB | **22,9 MB** | **-71%** |
| **`/var` tmpfs-gebruik** | 59% | **13%** | **-79%** |
| **`/userconfig` Flash** | 77% | **33%** | **-57%** |
| **`MemAvailable` (Vrij RAM)** | 24,7 MB | **97,1 MB** | **+3,9×** |

<p align="center">
  <img src="docs/images/poster_en_v155.jpg" alt="HomeShield v1.5.5 Prestatie-upgrade Poster" width="520" />
</p>

---

## 🛑 De moderne cybercrime-epidemie: waarom browser-adblockers falen

Vroeger waren advertentieblokkers louter een luxe voor visueel gemak. Tegenwoordig zijn kwaadaardige advertenties en malafide domeinen geëvolueerd tot **geavanceerde wapens voor financiële cybercriminaliteit**:

> ### ⚠️ De dreiging gericht op gezinnen en ouderen
> * **Nep-overheids- en bank-APK's:** Oplichters kopen goedkope advertentieruimte via reguliere advertentienetwerken en sociale media en doen zich voor als officiële overheidsinstanties, nutsbedrijven of aanbieders van leningen met lage rente. Eén enkele onbedoelde klik misleidt slachtoffers om APK's te downloaden die inloggegevens stelen of toegang op afstand geven.
> * **De blinde vlek van in-app webviews:** Miljoenen gebruikers openen kwaadaardige links rechtstreeks binnen **LINE-, Facebook-, Messenger- en TikTok-webviews**. Browserextensies zoals uBlock Origin **kunnen niet draaien** binnen deze apps.
> * **Smart TV's en IoT als onbewaakte spionnen:** Smart TV's, goedkope streamingsticks en IoT-beveiligingscamera's verzenden continu gedragsanalyses of lopen het risico te worden gekaapt voor botnets. Op een Smart TV kunt u geen antivirussoftware installeren.
> * **Kinderen en gokvallen:** Portalen voor tekenfilms, anime en games zitten vol misleidende pop-ups die kinderen doorsturen naar online goksites, gokkasten en inhoud voor volwassenen.

### 🛡️ HomeShield: uw eerste verdedigingslinie
**HomeShield** pakt deze epidemie bij de wortel aan door standaard thuisgateways en breedbandrouters om te vormen tot een niet te omzeilen **Laag 7 DNS Cyber-Shield**. Het onderschept en blokkeert gevaarlijk verkeer voor elke smartphone, tablet, pc en Smart TV in huis voordat kwaadaardige pakketten de schermen van uw gezin kunnen bereiken.

---

## 🏛️ 4 kernpijlers van beveiliging

<p align="center">
  <img src="docs/images/security-pillars.png" alt="HomeShield 4 Kernpijlers van Beveiliging" width="100%" />
</p>

<table width="100%">
  <tr>
    <td width="50%" valign="top">
      <h3>1. 🛑 Verdediging tegen oplichting en financiële cybercrime</h3>
      <ul>
        <li><b>Nep-bank- en overheidsportalen:</b> Stuurt phishing-domeinen en typosquatting-URL's die officiële instellingen nabootsen rechtstreeks naar een sinkhole.</li>
        <li><b>Malvertising-schild:</b> Neutraliseert misleidende advertentienetwerken die schadelijke Android-APK's en diefstal van inloggegevens verspreiden.</li>
        <li><b>Zero-Hop Verbreking:</b> Zet kwaadaardige domeinen direct om naar <code>0.0.0.0</code> &amp; <code>::</code>, waardoor verbindingen binnen &lt; 0,1 ms worden afgebroken zonder time-outvertraging.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>2. 🔞 Bescherming voor gezin en kinderen</h3>
      <ul>
        <li><b>Blokkeerder voor gok- en casinovallen:</b> Blokkeert agressieve pop-under-advertenties, gokkastbanners en roofzuchtige goknetwerken.</li>
        <li><b>Veilig browsen op alle apparaten:</b> Werkt automatisch op alle persoonlijke apparaten, gasten-wifi en spelconsoles zonder configuratie per apparaat.</li>
        <li><b>Beschermingsgarantie voor ouderen:</b> Ouders en grootouders die LINE of Facebook gebruiken worden naadloos beschermd zonder dat er iets ingesteld hoeft te worden.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>3. 📱 Universeel IoT- en apparaat-privacyschild</h3>
      <ul>
        <li><b>CleanYourTV &amp; Android-apparaatintegratie:</b> Schakelt ingrijpende OEM-telemetrie en gesponsorde advertenties uit op Android/Google TV's, smartphones (Xiaomi, Huawei, OPPO, Samsung) en streamingsticks via wifi, zonder apps op het apparaat te installeren.</li>
        <li><b>Telemetrieblokkering voor IP-camera's en slimme speakers:</b> Voorkomt dat apparaten van Reolink, Dahua, Hikvision, Amazon Echo, Google Nest en Tuya gedragsgegevens lekken naar cloudservers.</li>
        <li><b>Windows/macOS pc-telemetrieschild:</b> Blokkeert telemetrie-eindpunten van Microsoft- en Apple-besturingssystemen op DNS-niveau voor alle pc's en Macs in het LAN, zonder clientsoftware.</li>
        <li><b>C2- &amp; botnetverstoring:</b> Voorkomt dat gecompromitteerde IoT-apparaten en camera's contact leggen met Command &amp; Control-servers.</li>
        <li><b>Veilig voor provider-settopboxen:</b> Herkent en ontziet automatisch IPTV-kastjes van providers om onderbreking van legitieme uitzendingen te voorkomen.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>4. ⚡ Voordeel zonder hardware en zonder kosten</h3>
      <ul>
        <li><b>Geen Raspberry Pi nodig:</b> Draait rechtstreeks op uw bestaande breedbandrouter (bespaart €75+ aan hardware en doorlopend stroomverbruik).</li>
        <li><b>Ultralichte Rust-engine:</b> Verbruikt slechts <code>408 kB RAM (VmRSS)</code> op dual-core ARMv7-routers — geen CPU-pieken of netwerkvertraging.</li>
        <li><b>Geen Flash-slijtage (NAND):</b> Gebruikt streaming FNV-1a 64-bit controlesommen om overbodige schrijfacties naar het Flash-geheugen van de router over te slaan.</li>
      </ul>
    </td>
  </tr>
</table>

---

## 📊 De ultieme vergelijking: HomeShield vs. alternatieven

| Functie / Mogelijkheid | HomeShield (Gateway) | Pi-hole / AdGuard Home | Browserextensies (uBlock) | Betaalde ISP "Veilig Net"-add-on |
| :--- | :---: | :---: | :---: | :---: |
| **Extra hardwarekosten** | **$0 (Bestaande router)** | ❌ $60–$100 (Raspberry Pi) | $0 | $0 |
| **Terugkerend maandabonnement** | **$0 (Gratis & Open Source)** | $0 | $0 | ❌ $2–$5 / maand |
| **Beschermt Smart TV's & IoT** | **Ja — Alle Android-apparaten** | Ja | ❌ Onmogelijk | Beperkt |
| **Beschermt LINE/Facebook-webviews** | **Ja (Netwerkbreed)** | Ja | ❌ Werkt niet in apps | Gedeeltelijk |
| **Hardwarematige anti-bypass** | **Ja (iptables/ip6tables)** | ❌ Vereist routerregels | ❌ Geen controle over apparaat | ❌ Eenvoudig te omzeilen |
| **Privacy & geen DNS-logging** | **100% privé op het LAN** | 100% privé | 100% privé | ❌ Verkoopt DNS-metadata |
| **Geheugengebruik** | **408 kB (Rust Daemon)** | 50–150 MB | 100–300 MB / tabblad | Cloudbeheerd |
| **Single Point of Failure** | **Auto-rollback naar Shell** | ❌ SD-kaartcorruptie = Offline | Alleen app-crash | ISP-storing |

---

## ⚡ Hoe het werkt

HomeShield werkt in drie autonome fasen van providerkwaliteit:

<table align="center" width="100%">
  <tr>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-1-deploy.png" alt="Stap 1: Implementatie met één commando" width="100%" /><br/>
      <b>1. Implementatie met één commando</b><br/>
      <sub>Installeert een statische soft-float ARMv7 Rust-daemon (<code>445 KB</code>) in het RAM-geheugen van de router, verifieert de ABI-gezondheid met canary-controles en slaat veilig op in Flash.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-2-autonomous.png" alt="Stap 2: Autonome dreigingssynchronisatie" width="100%" /><br/>
      <b>2. Autonome dreigingssynchronisatie</b><br/>
      <sub>Synchroniseert dagelijks met Tier 0 CDN via FNV-1a 64-bit delta-controles zonder slijtage. Herstelt zichzelf binnen &lt;5s als de gateway-firmware <code>/var/tmp/hosts</code> overschrijft.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-3-toggle.png" alt="Stap 3: Directe schakelaar" width="100%" /><br/>
      <b>3. Directe schakelaar</b><br/>
      <sub>Schakel met één commando tussen <code>ACTIVE</code> en <code>PAUSED</code> voor diagnostische tests of door advertenties ondersteunde streams zonder opnieuw op te starten.</sub>
    </td>
  </tr>
</table>

---

## 📊 Praktijkverificatie: voor en na

Livetests uitgevoerd tegen de onafhankelijke [TurtleCute Ad Blocker Test-suite](https://adblock.turtlecute.org/) (130 advertentieservers, analysetrackers, telemetrie-eindpunten en pop-ups) met gebruik van de **Toggle**-functie onder Chrome-browserautomatisering via Kapture MCP (opnieuw vastgelegd op 2026-11-26 op een ZTE F6107A):

<p align="center">
  <img src="docs/images/verification-score.png" alt="HomeShield TurtleCute Verificatiescore" width="100%" />
</p>

<table align="center" width="100%">
  <tr>
    <th align="center" width="50%">❌ VOOR (PAUSED / Onbeschermd)</th>
    <th align="center" width="50%">✅ NA (ACTIVE / HomeShield Ingeschakeld)</th>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/before-pause.png" alt="Voor HomeShield: 8 geblokkeerd, 6% score" width="100%" /><br/>
      <b>Score: 6% (8 / 130 Geblokkeerd)</b><br/>
      <sub>Meer dan 122 advertentietrackers, OEM-telemetrieverzoeken en analyse-beacons lekten rechtstreeks over het netwerk.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/after-active.png" alt="Na HomeShield: 126 geblokkeerd, 97% score" width="100%" /><br/>
      <b>Score: 97% (126 / 130 Geblokkeerd)</b><br/>
      <sub><b>126 advertentie- en trackerdomeinen naar een sinkhole geleid op de router (slechts 4 niet geblokkeerd)</b>. De overige 4 zijn tests uitsluitend in de browser (2 cosmetische advertentie-placeholders + 2 first-party <code>ads.js</code>/<code>pagead.js</code>-scripts) die DNS-filtering niet kan zien.</sub>
    </td>
  </tr>
</table>

> [!NOTE]
> **Waarom 97% het hoogst haalbare is op het DNS-netwerkniveau:** DNS-sinkholes werken op Laag 7-domeinresolutie. Elementen die in de testsuite doorgelaten worden zijn cosmetische CSS-regels voor het verbergen van elementen en in-pagina JavaScript-scriptinjecties, die alleen kunnen worden verborgen door browserextensies zoals uBlock Origin. Elk advertentieverzoek op netwerkniveau werd geblokkeerd op `0.0.0.0` met **nul vertraging**.

> [!TIP]
> **Geautomatiseerde 24-uurs dreigingssynchronisatie met TurtleCute:** De officiële [TurtleCute-blokkeerlijsten](https://github.com/Turtlecute33/adblocktest) (`d3host.txt` & `d3host.adblock`) zijn rechtstreeks geïntegreerd in de dagelijkse Tier 0 CDN-buildcyclus van HomeShield (`.github/workflows/compile-blocklist.yml`) en router-fallbackconfiguraties (`config/adblock.conf`), wat zorgt voor continue synchronisatie en nul regressie ten opzichte van testeindpunten.

---

## 🏛️ Architectuur

HomeShield maakt gebruik van een **ontkoppelde Zero-Hop Edge-architectuur**. De router verzorgt netwerkbrede DNS-onderschepping zonder extra hops, terwijl de opschoning van Smart TV's draait als een onafhankelijk hulpprogramma via LAN ADB.

```mermaid
graph TD
    subgraph Tier0["☁️ Tier 0 Cloud Edge — GitHub Actions Dagelijks"]
        T0A["📥 Haal 29 live feeds op
Advertenties / Scam / Thai-SEA / IoT / PC"]
        T0B["🔄 Ontdubbel 552.000+ → 175k gebalanceerd
60/25/5/5/5-quotum + Subdomein-pack"]
        T0C["🚀 Publiceer CDN (hosts-balanced.txt)
🔐 ARMv7 musl: Cosign + SLSA L3"]
        T0A --> T0B --> T0C
    end
    Tier0 -.->|"⬇️ Dagelijkse HTTP Pull (86400s)"| Router
    subgraph Router["🌐 Stock ISP Router — Geen Flash-ROM (ZTE · Huawei · ASUS · OpenWrt / ARMv7)"]
        subgraph Daemon["⚙️ homeshield-daemon (/var/tmp + /userconfig/)"]
            D1["🦀 408–560 kB VmRSS Rust
0 B Flash-slijtage (FNV-1a Delta)"]
            D2["🩹 Zelfherstel: ip_forward=0→1 (53,36s)
& ZTE Deceive DNAT (Zonder herstart)"]
            D3["⚡ Heap Auto-Reclaim (48 MB)
& Kernel VM-afstemming"]
        end
        subgraph IPTables["🔒 iptables & ip6tables Anti-Bypass"]
            IP4["IPv4: NAT REDIRECT
UDP/TCP 53 → dnsmasq"]
            IP6["IPv6: FORWARD REJECT
poort 53 / 853 (Anti-DoT)"]
        end
        subgraph Dnsmasq["🛡️ dnsmasq Dual-Stack Packed (9/regel, 22,9 MB RSS)"]
            DS1["🚫 Geblokkeerd → 0.0.0.0 & ::
Geen IPv6 AAAA-lek"]
            DS2["✅ Toegestaan → Opt-in Laag 2 DNS
1.1.1.2 + 9.9.9.9 (ISP-fallback)"]
        end
    end
    subgraph Obs["📡 Zelfstandige Observability & DVR"]
        AX["☁️ Axiom Cloud Direct Shipper
(TLS_VERIFY=auto, 0 B Flash)"]
        MON["🖥️ Native Rust 24/7 LAN Monitor
(8,6 MB RSS, Optioneel)"]
    end
    subgraph Clients["📱 Beschermde LAN-apparaten"]
        Mobile["💻 Mobiel & PC
iOS · Android · Mac · Windows"]
        SmartTV["📺 Smart TV / IoT / IPTV
Telemetrie geblokkeerd · AIS Playbox veilig"]
    end
    Daemon -->|"🔐 Anti-bypass"| IPTables
    IPTables -->|"↩️ DNS-omleiding"| Dnsmasq
    Dnsmasq -->|"Sinkhole / Doorsturen"| Mobile
    Dnsmasq -->|"Sinkhole / Doorsturen"| SmartTV
    Daemon -.->|"📤 DVR-incidenten"| AX
    MON -.->|"🔍 LAN-probes"| Router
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
    %% Overzicht rollback-hiërarchie
    subgraph Rollback["🔄 HomeShield 4-Laags Rollback-hiërarchie"]
        L1["🟢 Niveau 1: Soft-Rollback (Toggle)\nDirect pauzeren — < 100 ms"]
        L2["🟡 Niveau 2: Engine-wissel (Rust → Shell)\nFallback zonder downtime — < 5 s"]
        L3["🔴 Niveau 3: Volledig Gateway-herstel\nSchone de-installatie & fabrieksstaat — < 30 s"]
        L4["🔵 Niveau 4: Smart TV Rollback\n1-klik ADB-herstel — < 10 s"]
    end

    %% Niveau 1 Details
    subgraph L1_Detail["🟢 Niveau 1: Directe Soft-Rollback"]
        L1_When["⚡ Wanneer: Gebruiker meldt websiteprobleem;\ndirecte deblokkering vereist"]
        L1_Action["💻 Actie: python3 homeshield.py toggle\n--ip 192.168.1.1"]
        L1_Time["⏱️ Tijd: < 1 seconde"]
        L1_Impact["✅ Impact: Zet DNS terug naar ongeblokkeerde\ndoorvoer; daemon blijft actief"]
    end

    %% Niveau 2 Details
    subgraph L2_Detail["🟡 Niveau 2: Engine Fallback-rollback"]
        L2_When["⚡ Wanneer: Daemon kernel panic of\narchitectuurwaarschuwing"]
        L2_Action["💻 Actie: python3 homeshield.py deploy\n--ip 192.168.1.1 --engine shell"]
        L2_Time["⏱️ Tijd: < 5 seconden"]
        L2_Impact["✅ Impact: Stopt Rust-binary, activeert\nadblock.sh-lus + watchdog.sh"]
    end

    %% Niveau 3 Details
    subgraph L3_Detail["🔴 Niveau 3: Volledige Gateway-rollback"]
        L3_When["⚡ Wanneer: Firmware-update gateway,\nISP-onderhoud of permanente verwijdering"]
        L3_Action["💻 Actie: python3 homeshield.py uninstall\n--ip 192.168.1.1"]
        L3_Time["⏱️ Tijd: < 30 seconden"]
        L3_Impact["✅ Impact: 100% fabrieksstaat hersteld;\ngeen restbestanden op Flash-ROM"]
    end

    %% Niveau 3 Handmatige noodprocedure
    subgraph L3_Manual["🚨 Niveau 3: Handmatige noodprocedure (Telnet)"]
        M1["1. killall homeshield-daemon\n    watchdog.sh adblock.sh"]
        M2["2. iptables/ip6tables -D\n    verwijder alle DNS-omleidingsregels"]
        M3["3. Herstel /var/tmp/hosts.base\n    (fallback: 127.0.0.1 localhost)\n    killall -HUP dnsmasq"]
        M4["4. rm -rf /userconfig/homeshield-*\n    /userconfig/adblock.*\n    /userconfig/watchdog.sh\n    /userconfig/whitelist.txt"]
    end

    %% Niveau 4 Details
    subgraph L4_Detail["🔵 Niveau 4: Apparaat- & Smart TV-rollback"]
        L4_When["⚡ Wanneer: Opgeschoond TV/apparaatpakket\nveroorzaakt ongewenste UI-bijwerking"]
        L4_Action1["🤖 Auto: sh backups/restore_ip_ts.sh"]
        L4_Action2["💻 CLI: cargo run --release --manifest-path rust/Cargo.toml\n-p homeshield-cli -- device restore --target device_ip"]
        L4_Impact["✅ Impact: Schakelt alle uitgeschakelde\nAndroid-pakketten weer in naar originele staat"]
    end

    %% Verbindingen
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

    %% Opmaak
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

**Architectuurdiagram ook beschikbaar als los bestand:** [`docs/architecture.mermaid`](docs/architecture.mermaid)

---

## 🛠️ Snelstartgids

### 1. Vereisten
- **Rust CLI (Aanbevolen):** Rust toolchain (`cargo`) op uw beheerwerkstation (macOS / Linux / Windows)
- **Python CLI (Legacy Compat):** Python 3.9+ (`python3 homeshield.py ...`)
- Doelrouter bereikbaar via het LAN (standaard: `192.168.1.1`) met Telnet- of Factory Mode-toegang

### 2. Implementatie met één commando
Implementeer de embedded Rust-daemon naar uw router:
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- deploy --ip 192.168.1.1 --engine auto
# Of via de Python-compatibiliteitswrapper:
python3 homeshield.py deploy --ip 192.168.1.1 --engine rust

# Beveiligde ZTE F6107A (PON_6.0 / PON_7.0+) of aangepaste Telnet-inloggegevens:
# (unlock-config kiest standaard voor LAN-only RemoteAccess=0 met RFC1918-whitelist & 0600-rechten; voeg alleen --allow-remote-admin toe als WAN-toegang vereist is)
python3 homeshield.py unlock-config --config config.bin --inspect
python3 homeshield.py unlock-config --config config.bin --serial <GPON_SN> --mac <MAC>
# Als Payload Type 5 een aangepaste ISP-sleutel gebruikt, geef expliciete hex-sleutels op (of HOMESHIELD_CONFIG_KEY / HOMESHIELD_CONFIG_IV):
python3 homeshield.py unlock-config --config config.bin --key hex:<64-hex> --iv hex:<32-hex>
# Na het herstellen van config_unlocked.bin via de Web UI (LAN-poorten 2-4):
python3 homeshield.py deploy --ip 192.168.1.1 --no-factory --telnet-user root --telnet-pass admin
# Of geef aangepaste Factory Mode-inloggegevens door (wanneer PON_7.0 re_rand= Protocol V3 / geharde webFac actief is):
python3 homeshield.py deploy --ip 192.168.1.1 --factory-user <user> --factory-pass <pass>
```
*(HomeShield voert automatisch een Canary-test uit in vluchtig RAM-geheugen. Als de binary niet door de verificatie komt, valt het naadloos terug op de POSIX shell-engine.)*

### 2a. CI/CD-implementatiestatus
De repository bevat GitHub Actions-workflows voor tests, ARMv7 build-artefacten, publicatie van blokkeerlijsten en een voorgesteld router-implementatietraject. **De workflow voor router-implementatie is nog niet gevalideerd voor onbeheerd productiegebruik.** De QEMU-test laat de taak momenteel niet betrouwbaar falen, de invoer `skip_canary` wordt niet gebruikt en een handmatige dispatch komt ook in de release-taak terecht.

De router-implementatietaak vereist bovendien een toegewijde self-hosted runner binnen het LAN (labels `self-hosted`, `linux`, `arm`), beschermde GitHub-omgevingen en de secrets `ROUTER_IP`, `ROUTER_FACTORY_USER` en `ROUTER_FACTORY_PASS`. De runner mag geen onbetrouwde pull-request-code uitvoeren. Alleen op basis van de workflowbestanden wordt geen runner-provisioning of productiegereedheid geïmpliceerd.

Zie voor exacte lokale controles, workflowgrenzen en openstaande CI/CD-waarborgen [CONTRIBUTING.md](CONTRIBUTING.md) en de [technische overdracht](docs/HANDOFF.md). Gebruik [`rust-daemon.yml`](.github/workflows/rust-daemon.yml) uitsluitend voor build-/testartefacten; deze implementeert niet naar een router.

### 3. Live-status controleren
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- status --ip 192.168.1.1
```
*Voorbeelduitvoer:*
```text
Executing 'status' on router 192.168.1.1...
STATUS: ACTIVE
BLOCKED_DOMAINS: 285865
LAST_UPDATE: 2026-11-25 03:06:17
NEXT_UPDATE: IN 0d 23h (autonomous)
ROUTER_AUTONOMY: FULLY_AUTONOMOUS (Rust Daemon PID 10789)
```

### 4. Bescherming schakelen (Active ⇄ Paused)
Pauzeer of hervat de bescherming tijdelijk zonder netwerkdowntime, zonder router-herstarts en zonder verbroken verbindingen:

<p align="center">
  <img src="docs/images/toggle-feature.png" alt="HomeShield Toggle-functie" width="100%" />
</p>

```bash
# Status omschakelen met één commando
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- toggle --ip 192.168.1.1
```

**Hoe het werkt:**
- **Atomaire geheugenwissel:** Wisselt de actieve hoststabel om in vluchtig RAM-geheugen (`/var/tmp`) en geeft `dnsmasq` een signaal via `SIGHUP`. De omschakeling duurt `< 100 ms` zonder dat actieve pakketten verloren gaan.
- **Daemon blijft actief:** De autonome achtergrondsupervisor en de 24-uurs updatetimer blijven ongestoord doorlopen.
- **Directe diagnostische verificatie:** Wanneer `PAUSED`, worden geblokkeerde opvragingen omgezet naar hun echte upstream IP (`142.250.66.110`). Wanneer `ACTIVE`, vallen alle 175k+ gebalanceerde domeinen (uit 552k+ volledige feeds) onmiddellijk terug naar `0.0.0.0` & `::`.

### 5. Whitelist-beheer en levenscyclusbeheer
Aangepaste domeinen kunnen op elk moment worden gewhitelist en de bescherming kan worden gestart, gepauzeerd of geverifieerd via de Rust CLI of Python CLI:
```bash
# Actieve whitelist bekijken
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist list --ip 192.168.1.1
# Of via Python: python3 homeshield.py whitelist --whitelist-action list

# Een domein toevoegen
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist add custom-domain.com --ip 192.168.1.1
# Of via Python: python3 homeshield.py whitelist --whitelist-action add --domain custom-domain.com

# Een domein verwijderen
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist remove custom-domain.com --ip 192.168.1.1
# Of via Python: python3 homeshield.py whitelist --whitelist-action remove --domain custom-domain.com

# Expliciet levenscyclusbeheer (start/hervatten, stop/pauzeren, controleren)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- stop --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- start --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- check --ip 192.168.1.1
```

### 6. Universeel Telemetrieschild voor apparaten en Smart TV's (`device` / `tv`)
Werkt op **Android TV's, smartphones/tablets (Xiaomi, Samsung, Huawei, OPPO, Vivo), IP-camera's en Smart Hubs** — geen app-installatie vereist:
```bash
# 1. Ontdek TV's, telefoons, camera's en IoT-apparaten via router DHCP/ARP (parallelle probing)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device discover --ip 192.168.1.1
# Of oudere alias: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- tv discover --ip 192.168.1.1

# 2. Analyseer geïnstalleerde bloatware en OEM-telemetriepakketten op doelapparaat
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device analyze --target 192.168.1.50

# 3. Simuleer opschoning zonder iets te wijzigen (Dry Run)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50 --dry-run

# 4. Voer veilige opschoning uit (maakt JSON-momentopname & zelfstandig rollback-script)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50

# 5. Herstel op elk moment de oorspronkelijke staat
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
# Of via Python: python3 homeshield.py device --tv-action restore --tv-ip 192.168.1.50
```

---

## 🌐 Bronnen voor dreigingsinformatie en updatecyclus

HomeShield selecteert en synchroniseert **29 actieve, geverifieerde upstream-feeds voor dreigingsinformatie**, die algemene advertenties, Thaise/Zuidoost-Aziatische scams, gokvallen en ingebouwde OEM-telemetrie op Smart TV's, smartphones, IoT-camera's, slimme speakers en Windows/macOS-pc's dekken. Alle lijsten worden dagelijks gecompileerd op GitHub Actions tot één verenigde dual-stack DNS-sinkholetabel (`hosts.txt`) en gepubliceerd naar GitHub Pages CDN.

### 🛡️ Geverifieerde upstream feed-taxonomie (29 live feeds)

| Categorie / Laag | Upstream-bron en aanbieder | Geblokkeerde doeldreigingen | Upstream-updatefrequentie |
| :--- | :--- | :--- | :---: |
| **Wereldwijde anti-advertenties & trackers** | • [HaGeZi Multi NORMAL](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Ultimate](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Popup Ads](https://github.com/hagezi/dns-blocklists) | Cross-site advertentienetwerken, pop-unders, telemetrie-beacons, agressieve trackers | Dagelijks |
| **Financiële oplichting & phishing** | • [HaGeZi Fake Domains](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Threat Intelligence Feeds (TIF Mini)](https://github.com/hagezi/dns-blocklists)<br/>• [StevenBlack Fake News & Gambling](https://github.com/StevenBlack/hosts) | Phishing-bankportalen, nep-lenings-APK's van overheden, typosquatting-domeinen, diefstal van inloggegevens | Dagelijks |
| **Thais & Zuidoost-Azië (regionaal)** | • [hostsVN (SEA Ads & Gambling)](https://github.com/bigdargon/hostsVN)<br/>• [Thai Adblock List (PhyschicWinter9)](https://github.com/PhyschicWinter9/thai-adblock-list)<br/>• [AdBlock Thai Filters (Ads & NextDNS/ABP)](https://github.com/Faelayis/AdBlock-Thai-Filters) | Thaise & Zuidoost-Aziatische misleidende pop-ups, lokale illegale gokportalen, regionale scam-trackers | Dagelijks |
| **Gokken & inhoud voor volwassenen** | • [HaGeZi Gambling Medium](https://github.com/hagezi/dns-blocklists)<br/>• StevenBlack Gambling Alternates | Illegale online casino's, doorverwijzingen naar gokkasten, misleidende roofzuchtige game-advertenties | Dagelijks |
| **Universele IoT, Smart TV & mobiele OEM's** | • HaGeZi Native Samsung, LG webOS & Roku<br/>• HaGeZi Native Xiaomi, Huawei, OPPO/Realme & Vivo<br/>• HaGeZi Native Amazon (Echo/FireTV) & Apple<br/>• HaGeZi Native TikTok Telemetry | Spraak-/kijkanalyses van Smart TV's, OEM-telemetrie van smartphones, Alexa/HomePod & IoT-beacons | Wekelijks / Dagelijks |
| **Windows- & desktoptelemetrie** | • [HaGeZi Native Windows & Office](https://github.com/hagezi/dns-blocklists)<br/>• [WindowsSpyBlocker (crazy-max)](https://github.com/crazy-max/WindowsSpyBlocker) | Diagnostische uploads van Windows 10/11, telemetrie-beacons van Microsoft Office & Edge | Wekelijks / Dagelijks |
| **Pariteit met Adblock Test-suite** | • [TurtleCute d3host.txt](https://github.com/Turtlecute33/adblocktest)<br/>• TurtleCute d3host.adblock | Continue synchronisatie met de onafhankelijke TurtleCute 130-eindpunt benchmarksuite | Wekelijks |
| **Shadowrocket & streaming** | • [Johnshall Shadowrocket Ad Rules](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever)<br/>• [h2y Shadowrocket Top 500 Banlist](https://github.com/h2y/Shadowrocket-ADBlock-Rules)<br/>• [Froggeric NoYouTubeAdsDNS](https://github.com/froggeric/DNS-blocklists) | Streaming-advertentieservers, Aziatische advertentienetwerken, mobiele interstitial-telemetrie | Wekelijks |
| **Anti-bypass & verdediging tegen DoH-lekken** | • HaGeZi DoH / VPN / Proxy Bypass<br/>• HomeShield Canary-injecties (`use-application-dns.net`, `mask.icloud.com`) | Ongeautoriseerde versleutelde DNS-omzeilingen, Firefox DoH-triggers, Apple Private Relay-lekken | Dagelijks |

### 🔄 Hoe updates werken en prestatie-ontwerppatronen

HomeShield levert dagelijkse updates met nul downtime, minimaal RAM-gebruik (`408 kB`) en zonder onnodige Flash-slijtage dankzij strakke systeemontwerppatronen:

```mermaid
graph TD
    %% Tier 0 Cloud-automatisering
    subgraph Tier0["☁️ Tier 0 Cloud-automatisering — Dagelijks om 23:00 UTC / 06:00 ICT Bangkok"]
        GH["🤖 GitHub Actions"]
        Pull["📥 Haal 29 feeds op\nJoinSet Concurrent"]
        Dedup["🔄 Ontdubbel 552k+\n→ 175k gebalanceerd (60/25/5/5/5)"]
        CDN["🚀 CDN-publicatie\nhosts.txt op GitHub Pages"]
        GH --> Pull --> Dedup --> CDN
    end

    %% Dagelijkse HTTP Pull
    CDN -.->|"⬇️ Dagelijkse HTTP Pull (86400s)"| Supervisor

    %% Breedband Gateway Supervisor
    subgraph Supervisor["⚙️ Breedband Gateway Supervisor — Rust Daemon (Geoptimaliseerd met ontwerppatronen)"]
        Step1["🏗️ Stap 1: Builder + Flyweight\nPre-size HashSet 300k+ & Arc-Whitelist — 0 clones"]
        Step2["🔐 Stap 2: Integriteit & FNV-1a\n128 KB streamingbuffer delta-controle → Zero Flash Write"]
        Step3["📊 Stap 3: Cache-Aside & Pool\nO(1) domain_count sidecar + hergebruikte String-buffers"]
        Step4["⚡ Stap 4: Atomaire geheugenwissel\nSIGHUP naar dnsmasq — < 100 ms, nul verloren pakketten"]
        Step1 --> Step2 --> Step3 --> Step4
    end

    %% Opmaak
    classDef tier0 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef supervisor fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef step fill:#f5f5f5,stroke:#616161,stroke-width:1px,stroke-dasharray: 5 5,color:#212121

    class Tier0 tier0
    class Supervisor supervisor
    class Step1,Step2,Step3,Step4 step
```

**Updatecyclus-diagram ook beschikbaar als los bestand:** [`docs/update-lifecycle.mermaid`](docs/update-lifecycle.mermaid)

---

### Volgordediagram voor rollback

```mermaid
sequenceDiagram
    participant User as Beheerder
    participant CLI as homeshield.py / CLI
    participant Router as Gateway-router
    participant TV as Smart TV / Apparaat

    %% Niveau 1
    User->>CLI: python3 homeshield.py toggle --ip 192.168.1.1
    CLI->>Router: Atomaire wissel /var/tmp/hosts ← /var/tmp/hosts.base
    CLI->>Router: SIGHUP dnsmasq
    Router-->>User: PAUSED (< 100 ms)

    %% Niveau 2
    User->>CLI: python3 homeshield.py deploy --engine shell
    CLI->>Router: kill homeshield-daemon
    CLI->>Router: Start adblock.sh-lus + watchdog.sh
    Router-->>User: Shell-engine actief (< 5 s)

    %% Niveau 3 (CLI)
    User->>CLI: python3 homeshield.py uninstall
    CLI->>Router: Stop processen, flush iptables, herstel hosts
    CLI->>Router: rm -rf /userconfig/homeshield-*
    Router-->>User: Fabrieksstaat (< 30 s)

    %% Niveau 3 (Handmatige Telnet)
    User->>Router: telnet 192.168.1.1
    User->>Router: killall + iptables -D + herstel hosts + rm -rf
    Router-->>User: Fabrieksstaat

    %% Niveau 4
    User->>CLI: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
    CLI->>TV: ADB: pm enable packages...
    TV-->>User: Alle pakketten hersteld (< 10 s)
```

### Volgordediagram voor updates

```mermaid
sequenceDiagram
    participant GH as GitHub Actions
    participant CDN as Tier 0 CDN (GitHub Pages)
    participant Daemon as Rust Daemon (Router)
    participant DNS as dnsmasq

    GH->>GH: Haal 29 feeds gelijktijdig op (JoinSet)
    GH->>GH: Ontdubbel 552k+ → 175k gebalanceerd (60/25/5/5/5)
    GH->>GH: Pas whitelist toe
    GH->>CDN: Publiceer hosts.txt naar GitHub Pages

    Daemon->>CDN: Dagelijkse HTTP GET (interval van 86400s)
    CDN-->>Daemon: hosts.txt + ETag/Last-Modified

    alt Inhoud ongewijzigd (FNV-1a komt overeen)
        Daemon->>Daemon: Sla Flash-schrijfactie en dnsmasq-herlading over
    else Inhoud gewijzigd
        Daemon->>Daemon: Builder + Flyweight (pre-size HashSet)
        Daemon->>Daemon: Integriteitscontrole + FNV-1a streaming-delta
        Daemon->>Daemon: Cache-Aside + Pool (O(1) sidecar)
        Daemon->>Daemon: Atomaire geheugenwissel naar /var/tmp/hosts
        Daemon->>DNS: SIGHUP (herlading < 100 ms, nul verloren pakketten)
    end
```

#### Handmatig een update starten:
```bash
# Via Rust CLI:
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- update --ip 192.168.1.1

# Via Python CLI:
python3 homeshield.py update --ip 192.168.1.1
```

---

## 🔒 Veilig door ontwerp

HomeShield volgt strikte veiligheidsprincipes voor embedded systemen om nul onderbreking van uw breedbandinternetverbinding te garanderen:

| Veiligheidsmechanisme | Implementatiedetails |
| :--- | :--- |
| **Fail-Closed Fallback** | Als de gecompileerde blokkeerlijst beschadigd is, behoudt HomeShield de bestaande regels en probeert het op een gecontroleerde manier opnieuw in de volgende cyclus. |
| **RAM-eerst uitvoering** | Het testen van binaries, downloads en filtering vinden uitsluitend plaats in vluchtig geheugen (`/var/tmp`). Flash-ROM (`/userconfig/`) wordt pas aangeraakt na geverifieerde integriteit. |
| **NTP-desynchronisatiebeveiliging** | Als de router opnieuw opstart voordat NTP-tijd is gesynchroniseerd (klok springt terug naar 1970), worden updates uitgesteld tot de klok gesynchroniseerd is om onnodige tijdstempelwijzigingen te voorkomen. |
| **Zero-Touch TV-schild** | Settopboxen van providers en streamingmedia-apparaten worden automatisch gedetecteerd en ontzien om te voorkomen dat live tv-streams of OTT-rechten worden verbroken. |

### 🔄 Meerlagige fail-safe rollback-strategie
Elke implementatie en configuratiewijziging wordt ondersteund door een geautomatiseerde herstelhiërarchie met 4 niveaus:

| Rollback-niveau | Hersteltrigger | Commando / Actie | Hersteltijd |
| :---: | :--- | :--- | :---: |
| **Niveau 1** | Fout-positieve blokkering of ad-stream bekijken | `python3 homeshield.py toggle` | **< 100 ms** |
| **Niveau 2** | Architectuur- / binary-panic | `python3 homeshield.py deploy --engine shell` | **< 5 s** |
| **Niveau 3** | Gateway-onderhoud / volledige de-installatie | `python3 homeshield.py uninstall` | **< 30 s** |
| **Niveau 4** | Herstel na Smart TV-opschoning | `python3 homeshield.py tv --tv-action restore --tv-ip <tv_ip>` | **< 10 s** |

📖 *Lees voor uitgebreide draaiboeken voor incidentrespons en handmatige noodprocedures het volledige [Operationeel Playbook & Rollback-plan](docs/PLAYBOOK.md).*

---

## 📡 Ondersteunde hardware en netwerkinfrastructuur

HomeShield ondersteunt embedded netwerkapparaten in vier belangrijke hardwarecategorieën: **Optical Network Terminals (ONT / ONU)**, **OpenWrt & community-gateways**, **consumenten- en prosumer-wifi-routers** en **beheerde Layer 3- / access-switches**.

### 1. Optical Network Terminals en modems (GPON / EPON / XGS-PON)
| Fabrikant & Serie | Chipset & Architectuur | Runtime-omgeving | Compatibiliteit | Opmerkingen bij implementatie |
| :--- | :--- | :--- | :---: | :--- |
| **ZTE ZXHN F6107A** | ARMv7 Cortex-A9 Dual-Core (ZXIC) | Embedded Linux / BusyBox / dnsmasq | 🟢 **Klasse S (10/10)** | Referentie-testopstelling (`PON_2.0` direct met één klik; `PON_6.0` via `unlock-config`; `PON_7.0+` `re_rand=` Protocol V3-detectie & Payload Type 4/5-scaffolding geverifieerd via offline simulator — live `PON_7.0` `config.bin`-voorbeeld nog in afwachting, of gebruik `--factory-user`/`--factory-pass` / Bridge Mode) |
| **ZTE ZXHN F680 / F670L** | ARMv7 Cortex-A9 Dual-Core | Embedded Linux / BusyBox / dnsmasq | 🟢 **Klasse S (10/10)** | Factory Mode Telnet-handshake standaard ondersteund |
| **ZTE ZXHN F6600 / F6600P** | ARMv7 / ARMv8 (32-bit compat-modus) | Wi-Fi 6 AX3000 Embedded Linux | 🟢 **Klasse A (9/10)** | Gateway met hoge doorvoer; native daemon en shell-fallback |
| **Huawei EchoLife HG8145V5 / EG8145V5** | HiSilicon SD5115 ARMv7-A | Huawei V5 Embedded Linux | 🟡 **Klasse B+ (8/10)** | Vereist Telnet-ontgrendeling via ONT-onderhoudstool |
| **FiberHome HG6821M / HG6245D** | ARMv7 / MIPS32 | BusyBox / dnsmasq | 🟢 **Klasse A- (8,5/10)** | Ondersteund via universele POSIX shell fallback-engine |
| **Nokia / Alcatel-Lucent G-240W-C / G-2425G-A** | Broadcom ARMv7-A / MIPS | Broadcom Linux Gateway | 🟡 **Klasse B (7,5/10)** | Broadcom ONT-shell; ondersteund via POSIX-engine |

### 2. OpenWrt en embedded community-gateways
| Hardwareplatform | Chipset & Architectuur | Firmware / OS | Compatibiliteit | Opmerkingen bij implementatie |
| :--- | :--- | :--- | :---: | :--- |
| **GL.iNet GL-MT3000 (Beryl AX) / GL-AXT1800** | MediaTek MT7981 / Qualcomm IPQ6000 | OpenWrt 21.02 / 23.05 | 🟢 **Klasse S+ (10/10)** | Native musl Rust-binary, opkg-pakketbeheerder, volledige SSH root-toegang |
| **FriendlyElec NanoPi R2S / R4S / R5S / R6S** | Rockchip RK3328 / RK3399 / RK3568 | OpenWrt / FriendlyWrt / DietPi | 🟢 **Klasse S+ (10/10)** | Multi-Gigabit dual/triple-poort gateway; razendsnelle DNS-sinkholing |
| **Raspberry Pi 3B / 4B / CM4 Router Boards** | Broadcom BCM2837 / BCM2711 | OpenWrt / Debian ARM | 🟢 **Klasse S+ (10/10)** | Volledige native ondersteuning; verwerkt miljoenen query's zonder belasting |

### 3. Consumenten- en prosumer-wifi-routers
| Fabrikant & Modelserie | Architectuur | Firmware / OS | Compatibiliteit | Opmerkingen bij implementatie |
| :--- | :--- | :--- | :---: | :--- |
| **ASUS RT-AX88U / RT-AX86U / RT-AC86U** | Broadcom BCM4906 / BCM4908 (ARMv8/v7) | Asuswrt-Merlin | 🟢 **Klasse S+ (10/10)** | Native `dnsmasq.postconf`-integratie, persistentie op JFFS-partitie |
| **Ubiquiti EdgeRouter X (ER-X) / ER-4** | MediaTek MT7621 / Cavium Octeon | EdgeOS (gebaseerd op Debian) | 🟢 **Klasse A (9/10)** | Universele POSIX shell-engine; iptables NAT-omleiding |
| **MikroTik hEX / hAP ac² / hAP ax² / RB5009** | ARM32 / ARM64 / MMIPS | RouterOS v7.x / Container | 🟢 **Klasse A- (8,5/10)** | Draait via RouterOS Container-pakket of Laag 3 DNS-omleiding |
| **Linksys WRT3200ACM / Netgear R7000 / R7800** | Marvell Armada 385 / Broadcom / Qualcomm | OpenWrt / DD-WRT | 🟢 **Klasse S (10/10)** | Broadcom/Marvell ARMv7-cores; native uitvoering |

### 4. Beheerde Layer 3- en access-switches (Enterprise / Multi-VLAN)
HomeShield integreert naadloos in beheerde switchomgevingen via drie standaard netwerkimplementatie-topologieën:

| Switchserie | Ondersteunde functies | Integratiemethode | Implementatietopologie |
| :--- | :--- | :--- | :--- |
| **Cisco Catalyst 3560 / 3750 / 3850 / 9200** | L3-routing, Port ACL's, PBR | **Policy-Based Routing (PBR)** | Stuurt al het inter-VLAN UDP/TCP `port 53`-verkeer rechtstreeks door naar het gateway-IP van HomeShield |
| **Aruba CX 6100 / 6200 / 2930F** | DHCP Snooping, Option 6, ACL's | **DHCP Option 6 & L3-route** | Switch deelt HomeShield-IP uit als primaire DNS-server over alle access-VLAN's |
| **MikroTik CRS3xx / Cloud Router Switch** | RouterOS L3 HW Offloading | **L3 HW-omleiding / Bridge NAT** | Hardware-offloaded DNS-omleiding op wire speed over 10G/1G switchpoorten |
| **Edgecore / Ubiquiti UniFi Pro Switches** | 802.1Q VLAN's, DHCP Relay | **DHCP Relay / Option 6** | Isoleert IoT-, gasten- en kantoor-VLAN's met gecentraliseerde blokkering van DNS-advertenties/telemetrie |

---

## 💻 Ontwikkelaars en bijdragen

We verwelkomen bijdragen uit de community, aanvullende OEM TV-filters en hardware-ports!

### Lokale ontwikkeling en verificatie
```bash
# 1. Voer volledige Python- & Rust-testsuites uit + POSIX shell syntax/lint-controles
python3 -m pytest tests/ -v
cargo test --manifest-path rust/Cargo.toml --workspace
sh -n scripts/adblock.sh && sh -n scripts/watchdog.sh && shellcheck -s sh scripts/adblock.sh scripts/watchdog.sh

# 2. Strikte Rust-formattering en statische analyse (0 clippy-waarschuwingen)
cd rust && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings

# 3. Optionele ARMv7 cross-build (vereist Docker, of Zig + cargo-zigbuild)
bash rust/build-armv7.sh
```

Lees voor de testcommando's die overeenkomen met CI en details over de ARMv7-workflow onze [Richtlijnen voor bijdragen](CONTRIBUTING.md) en het [Beveiligingsbeleid](SECURITY.md) voordat u pull requests indient.

---

## 📜 Privacy en beveiliging

- **100% privé:** HomeShield werkt strikt binnen uw LAN. Er worden nooit DNS-query's, apparaattelemetrie of browsegeschiedenis gelogd of van de router verzonden.
- **Geen cloud-backends:** Cloudcompilatie draait openbaar en transparant via GitHub Actions.
- Zie voor volledige details [PRIVACY.md](PRIVACY.md) en [SECURITY.md](SECURITY.md).

---

## ⚖️ Dankbetuigingen en licentie

- Dreigingsfeeds en advertentieblokkeerlijsten mogelijk gemaakt door [HaGeZi Multi Blocklists](https://github.com/hagezi/dns-blocklists) en [StevenBlack Hosts](https://github.com/StevenBlack/hosts).
- Smart TV-pakketanalyse geïnspireerd door [CleanYourTV](https://github.com/udhaykumarbala/cleanyourtv-app) van Udhay Kumar Bala.
- Gelicentieerd onder de [MIT-licentie](LICENSE).

## 🧪 Status van de Adblock TurtleCute-site

- **Apex-domein** `https://adblock.turtlecute.org/` wordt correct omgezet (HTTP 200) via GitHub Pages.
- **WWW-subdomein** `https://www.adblock.turtlecute.org/` heeft geen DNS-record, wat resulteert in `ERR_NAME_NOT_RESOLVED`.
- Bevindingen zijn gedocumenteerd in de bovenstaande onderzoeksnotities.

Deze sectie documenteert de huidige bereikbaarheid van de TurtleCute-testsuite die in de verificatiestappen wordt gebruikt.
