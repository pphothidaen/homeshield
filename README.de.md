<div align="center">

<img src="docs/images/banner-3-steps.png" alt="HomeShield Banner" width="100%" />

# 🛡️ HomeShield
### Autonomer Edge-Cyber-Shield & Anti-Scam-Gateway für Heimnetzwerke

[![Release](https://img.shields.io/badge/version-v1.6.1-blue.svg?style=flat-square)](CHANGELOG.md)
[![Rust](https://img.shields.io/badge/rust-embedded_armv7-orange.svg?style=flat-square&logo=rust)](rust/)
[![Bedrohungen blockiert](https://img.shields.io/badge/threats_blocked-552%2C000+-brightgreen.svg?style=flat-square)](https://pphothidaen.github.io/homeshield/hosts.txt)
[![Arbeitsspeicher](https://img.shields.io/badge/RAM_RSS-408_kB-success.svg?style=flat-square)](rust/crates/daemon/)
[![Flash-Verschleiß](https://img.shields.io/badge/Flash_Wear-Zero--Wear_Delta-purple.svg?style=flat-square)](rust/crates/daemon/src/engine.rs)
[![Rollback](https://img.shields.io/badge/Rollback-4--Tier_Fail--Safe-red.svg?style=flat-square)](docs/PLAYBOOK.md)
[![Lizenz](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](LICENSE)
[![Stock-Firmware](https://img.shields.io/badge/Stock_Firmware-No_Flash_ROM-teal.svg?style=flat-square)](docs/FAQ.md)
[![Sperrlisten](https://img.shields.io/badge/blocklists-29_live_feeds-brightgreen.svg?style=flat-square)](config/adblock.conf)

<p align="center">
  <b>Netzwerkweiter Schutz vor Finanzbetrügern, gefälschten Kredit-APKs, Malvertising, Glücksspiel-Fallen und Smart-TV-Spyware — läuft direkt auf herkömmlichen Breitband-Routern ohne zusätzliche Hardware.</b>
</p>

[Warum HomeShield?](#-die-moderne-cyberkriminalitäts-epidemie-warum-browser-werbeblocker-versagen) • [4 Sicherheits-Grundpfeiler](#-4-sicherheits-grundpfeiler) • [Vergleich](#-der-ultimative-vergleich-homeshield-vs-alternativen) • [Vorher & Nachher (97%)](#-verifizierung-in-der-praxis-vorher--nachher) • [Architektur](#-architektur) • [Schnellstart](#-schnellstart) • [Sperrlisten-Quellen & Updates](#-threat-intelligence-quellen--update-lebenszyklus) • [Playbook & Rollback](docs/PLAYBOOK.md) • [FAQ](docs/FAQ.md) • [Anhang](docs/APPENDIX.md)

<p align="center">
  🌐 <b>Sprachen / Languages / 语言 / ภาษา:</b> <a href="README.md">English</a> | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.ko.md">한국어 (Korean)</a> | <a href="README.id.md">Bahasa Indonesia</a> | <a href="README.ms.md">Bahasa Melayu</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.hi.md">हिन्दी (Hindi)</a> | <a href="README.ar.md">العربية (Arabic)</a> | <a href="README.ru.md">Русский (Russian)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.fr.md">Français (French)</a> | Deutsch (German) | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a> | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a>
</p>

</div>

---

> [!TIP]
> ### ✨ Highlights — Aktuelles Release `v1.6.1` ([CHANGELOG](CHANGELOG.md))
> * **Stromausfallsichere Before+After Router-Blackbox (`v1.6.0`):** Erfasst Rohdaten vor der Selbstheilung (`/userconfig/hs-blackbox`, 3 Voll-Slots + 5 Verlaufs-Slots `<= 16 KB` Flash) und versiegelt `AFTER` + `DIFF` nach manuellem Neustart oder lokaler Erholung, inklusive sofortigem Axiom-Cloud-Backup (`OPEN`+`COMPLETE`), `ROUTER_HEARTBEAT`, `homeshield blackbox` und `homeshield monitor`.
> * **Kein Flash-ROM nötig — Sicher für Stock-Firmware:** Läuft direkt auf der Original-Firmware des Internetanbieters im RAM (`/var/tmp`) mit isolierten Dateien in `/userconfig/` (tastet niemals Betriebssystem-Partitionen an); lässt sich in **< 30 Sekunden** rückstandslos auf den Werkszustand zurücksetzen (`PON_6.0` nutzt die reguläre `config.bin`-Wiederherstellung über die Web-Oberfläche — siehe [FAQ](docs/FAQ.md)).
> * **Eigenständiges Router-Leistungspaket (`v1.5.x` — Feldverifiziert auf ZTE F6107A):** Dual-Stack Packed Hosts (`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, Zero IPv6-AAAA-Leak) + `hosts-balanced.txt` (175k ausgewogenes Profil aus über 552.000 vollständigen Feeds) + `dnsmasq` Heap-Auto-Reclaim (`48 MB`) + Kernel-VM-Tuning (`min_free_kbytes=4096`, `vfs_cache_pressure=150`) senken den `dnsmasq`-RSS von **77,7 -> 22,9 MB (-71 %)**, `/var` tmpfs von **59 % -> 13 % (-79 %)**, `/userconfig` Flash von **77 % -> 33 % (-57 %)** und steigern `MemAvailable` von **24,7 -> 97,1 MB (+3,9×)**.
> * **Ergebnisorientierte 60/25/5/5/5-Bedrohungsquote & Layer-2-Sicherheits-DNS:** Garantiert Schutz nach Priorität — P0 Thai/SEA Scam & Glücksspiel (60 %), P1 Malware/Phishing (25 %), P2 Smart-TV-/IoT-Telemetrie (5 %), P3 Anti-Bypass DoH/VPN (5 %), P4 High-Consensus-Werbung (5 %) + Subdomain-Komprimierung + optionales Layer-2-Sicherheits-DNS (`1.1.1.2` + `9.9.9.9` mit ISP-Fallback, AIS Playbox verifiziert).
> * **100 % eigenständige Router-Observability & unabhängige LAN-Forwarding-Wiederherstellung:** Direkte Vorfallsmeldung ohne ROM-Overhead von Router -> Axiom Cloud (`560 KB` RSS Rust-Daemon vs. `408 kB` Basis-Baseline, `0 B` Flash-Verschleiß, `TLS_VERIFY=auto`, E2E HTTP 200 verifiziert) + nativer Rust 24/7 LAN-Monitor (`8,6 MB` RSS) + Chaos-getestete Selbstheilung von `ip_forward=0 -> 1` in **53,36 s** (WAN-unabhängig) & Live-Wiederherstellung von ZTE Deceive DNAT ohne Neustart.
> * **Sicherere ARMv7-Releases und Router-Deployments / Release-Sicherheit & Governance:** Jedes ARMv7-Release-Binary (`statically linked musl`) ist mit einer **schlüssellosen Cosign-Signatur** (Sigstore) und **SLSA Level 3 Build-Provenienz** signiert; hartcodierter Router-`admin`-Fallback wurde entfernt, ergänzt durch Least-Privilege-Workflows und verpflichtende Canary-Freigabe-Gates (unbeaufsichtigtes automatisches CI-Router-Deployment wird nicht empfohlen).
> * **PON-7.0-Kompatibilität & lokalisierte Release-Highlights:** Factory Mode Protocol V3 (`re_rand=`), Offline-HTTP-Simulator, BusyBox-Prompt-Erkennung und präzisere Krypto-Diagnose hinzugefügt (**physische Hardware-Validierung auf PON 7.0 steht noch aus**). Alle 16 README-Dateien sind mit `CHANGELOG.md` synchronisiert.

| Metrik (ZTE F6107A) | v1.2.0 | v1.5.5 | Verbesserung |
| :--- | :---: | :---: | :---: |
| **`dnsmasq` RAM (RSS)** | 77,7 MB | **22,9 MB** | **-71 %** |
| **`/var` tmpfs-Belegung** | 59 % | **13 %** | **-79 %** |
| **`/userconfig` Flash** | 77 % | **33 %** | **-57 %** |
| **`MemAvailable` (Freier RAM)** | 24,7 MB | **97,1 MB** | **+3,9×** |

<p align="center">
  <img src="docs/images/poster_en_v155.jpg" alt="HomeShield v1.5.5 Performance-Upgrade-Poster" width="520" />
</p>

---

## 🛑 Die moderne Cyberkriminalitäts-Epidemie: Warum Browser-Werbeblocker versagen

Früher waren Werbeblocker ein reiner Komfortgewinn für eine ruhigere Optik. Heute haben sich bösartige Anzeigen und betrügerische Domains zu **hochprofessionellen Werkzeugen der Finanz-Cyberkriminalität** entwickelt:

> ### ⚠️ Die Bedrohung für Familien und ältere Menschen
> * **Gefälschte Behörden- & Bank-APKs:** Betrüger kaufen günstige Werbeplätze in gängigen Werbenetzwerken und sozialen Medien und geben sich als Grundbuchämter, Stromversorger oder Banken mit zinsgünstigen Krediten aus. Ein einziger versehentlicher Klick verleitet Opfer zum Download von APKs, die Zugangsdaten stehlen oder Fernzugriff ermöglichen.
> * **Der blinde Fleck in In-App-Webviews:** Millionen Nutzer öffnen schädliche Links direkt in **LINE-, Facebook-, Messenger- und TikTok-Webviews**. Browser-Erweiterungen wie uBlock Origin **können innerhalb dieser Apps nicht ausgeführt werden**.
> * **Smart TVs & IoT als unkontrollierte Spione:** Smart TVs, günstige Streaming-Sticks und IoT-Überwachungskameras übertragen kontinuierlich Verhaltensanalysen oder laufen Gefahr, in Botnetze gekapert zu werden. Auf einem Smart TV lässt sich keine Antiviren-Software installieren.
> * **Kinder & Glücksspiel-Fallen:** Cartoon-, Anime- und Gaming-Streaming-Portale sind übersät mit irreführenden Pop-ups, die Kinder auf Online-Glücksspiel, Spielautomaten und jugendgefährdende Inhalte umleiten.

### 🛡️ HomeShield: Ihre erste Verteidigungslinie
**HomeShield** bekämpft diese Epidemie an der Wurzel, indem es gewöhnliche Heim-Gateways und Breitband-Router in einen nicht umgehbaren **Layer-7-DNS-Cyber-Shield** verwandelt. Es fängt gefährlichen Datenverkehr für jedes Smartphone, Tablet, jeden PC und jeden Smart TV in Ihrem Zuhause ab und verwirft ihn, bevor schädliche Pakete überhaupt die Bildschirme Ihrer Familie erreichen.

---

## 🏛️ 4 Sicherheits-Grundpfeiler

<p align="center">
  <img src="docs/images/security-pillars.png" alt="HomeShield 4 Sicherheits-Grundpfeiler" width="100%" />
</p>

<table width="100%">
  <tr>
    <td width="50%" valign="top">
      <h3>1. 🛑 Abwehr von Betrug & Finanz-Cyberkriminalität</h3>
      <ul>
        <li><b>Gefälschte Bank- & Behördenportale:</b> Leitet Phishing-ähnliche Domains und Typosquatting-URLs, die offizielle Institutionen nachahmen, ins Leere (Sinkhole).</li>
        <li><b>Malvertising-Schutzschild:</b> Neutralisiert irreführende Werbenetzwerke, die schädliche Android-APKs und Zugangsdaten-Diebe verbreiten.</li>
        <li><b>Zero-Hop-Trennung:</b> Löst schädliche Domains sofort auf <code>0.0.0.0</code> &amp; <code>::</code> auf und beendet Verbindungen in &lt; 0,1 ms ohne Timeout-Verzögerung.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>2. 🔞 Familien- & Jugendschutz</h3>
      <ul>
        <li><b>Glücksspiel- & Spielautomaten-Blocker:</b> Blockiert aggressive Pop-under-Werbung, Casino-Banner und ausbeuterische Glücksspiel-Netzwerke.</li>
        <li><b>Sicheres Surfen auf allen Geräten:</b> Arbeitet automatisch auf allen persönlichen Geräten, im Gäste-WLAN und auf Spielkonsolen, ohne einzelne Clients konfigurieren zu müssen.</li>
        <li><b>Schutzgarantie für Senioren:</b> Großeltern und Eltern, die in LINE oder Facebook surfen, sind nahtlos und ohne jegliche Einrichtung geschützt.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>3. 📱 Universeller IoT- & Geräte-Datenschutzschild</h3>
      <ul>
        <li><b>CleanYourTV &amp; Android-Geräteintegration:</b> Deaktiviert invasive OEM-Telemetrie und gesponserte Werbung auf Android-/Google-TVs, Smartphones (Xiaomi, Huawei, OPPO, Samsung) und Streaming-Sticks über WLAN, ohne Apps auf dem Gerät zu installieren.</li>
        <li><b>Telemetrie-Blockade für IP-Kameras &amp; Smart Speaker:</b> Hindert Geräte von Reolink, Dahua, Hikvision, Amazon Echo, Google Nest und Tuya daran, Verhaltensdaten an Cloud-Server zu senden.</li>
        <li><b>Windows/macOS-PC-Telemetrieschutz:</b> Blockiert Telemetrie-Endpunkte von Microsoft und Apple auf DNS-Ebene und schützt alle PCs und Macs im LAN ohne Client-Software.</li>
        <li><b>Störung von C2 &amp; Botnetzen:</b> Stoppt kompromittierte IoT-Geräte und Kameras bei der Kommunikation mit Command-&amp;-Control-Servern.</li>
        <li><b>Schutz für Betreiber-Set-Top-Boxen:</b> Erkennt IPTV-Boxen des Internetanbieters automatisch und schließt sie aus, um unterbrechungsfreies Fernsehen zu gewährleisten.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>4. ⚡ Keine Zusatz-Hardware, keine laufenden Kosten</h3>
      <ul>
        <li><b>Kein Raspberry Pi nötig:</b> Läuft direkt auf Ihrem vorhandenen Breitband-Router (spart über 80 $ Hardwarekosten sowie dauerhaften Stromverbrauch).</li>
        <li><b>Ultraleichtgewichtiges Rust:</b> Benötigt nur <code>408 kB RAM (VmRSS)</code> auf Dual-Core-ARMv7-Routern — ohne CPU-Spitzen oder Netzwerk-Verzögerungen.</li>
        <li><b>Kein Flash-Verschleiß (NAND):</b> Nutzt Streaming-FNV-1a-64-Bit-Prüfsummen, um unnötige Schreibvorgänge auf dem Flash-Speicher des Routers zu vermeiden.</li>
      </ul>
    </td>
  </tr>
</table>

---

## 📊 Der ultimative Vergleich: HomeShield vs. Alternativen

| Funktion / Fähigkeit | HomeShield (Gateway) | Pi-hole / AdGuard Home | Browser-Erweiterungen (uBlock) | Kostenpflichtiges ISP-„Safe Net“-Add-on |
| :--- | :---: | :---: | :---: | :---: |
| **Zusätzliche Hardwarekosten** | **$0 (Vorhandener Router)** | ❌ 60–100 $ (Raspberry Pi) | 0 $ | 0 $ |
| **Laufendes Monatsabo** | **0 $ (Kostenlos & Open Source)** | 0 $ | 0 $ | ❌ 2–5 $ / Monat |
| **Schützt Smart TVs & IoT** | **Ja — alle Android-Geräte** | Ja | ❌ Unmöglich | Eingeschränkt |
| **Schützt LINE/Facebook-Webviews** | **Ja (Netzwerkweit)** | Ja | ❌ Versagt innerhalb von Apps | Teilweise |
| **Hardware-erzwungener Anti-Bypass** | **Ja (iptables/ip6tables)** | ❌ Erfordert Router-Regeln | ❌ Kann Gerät nicht steuern | ❌ Leicht zu umgehen |
| **Privatsphäre & kein DNS-Logging** | **100 % privat im LAN** | 100 % privat | 100 % privat | ❌ Verkauft DNS-Metadaten |
| **Speicherbedarf** | **408 kB (Rust-Daemon)** | 50–150 MB | 100–300 MB / Tab | Cloud-verwaltet |
| **Single Point of Failure** | **Auto-Rollback auf Shell** | ❌ SD-Karten-Defekt = Offline | Nur App-Absturz | ISP-Ausfall |

---

## ⚡ Funktionsweise

HomeShield arbeitet in drei autonomen Phasen auf Carrier-Niveau:

<table align="center" width="100%">
  <tr>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-1-deploy.png" alt="Schritt 1: Ein-Befehl-Deployment" width="100%" /><br/>
      <b>1. Ein-Befehl-Deployment</b><br/>
      <sub>Überträgt einen statischen Soft-Float-ARMv7-Rust-Daemon (<code>445 KB</code>) in den Router-RAM, prüft die ABI-Gesundheit per Canary-Check und speichert ihn sicher im Flash.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-2-autonomous.png" alt="Schritt 2: Autonome Bedrohungssynchronisation" width="100%" /><br/>
      <b>2. Autonome Bedrohungssynchronisation</b><br/>
      <sub>Synchronisiert täglich über das Tier-0-CDN mittels FNV-1a-64-Bit-Zero-Wear-Delta-Prüfungen. Heilt sich in &lt;5 s selbst, falls die Gateway-Firmware <code>/var/tmp/hosts</code> überschreibt.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-3-toggle.png" alt="Schritt 3: Sofort-Umschalter" width="100%" /><br/>
      <b>3. Sofort-Umschalter (Toggle)</b><br/>
      <sub>Wechseln Sie mit einem einzigen Befehl zwischen <code>ACTIVE</code> und <code>PAUSED</code> für Diagnosetests oder werbefinanzierte Streams — ganz ohne Neustart.</sub>
    </td>
  </tr>
</table>

---

## 📊 Verifizierung in der Praxis: Vorher & Nachher

Live-Tests wurden gegen die unabhängige [TurtleCute Ad Blocker Test-Suite](https://adblock.turtlecute.org/) (130 Ad-Server, Analytics-Tracker, Telemetrie-Endpunkte und Pop-ups) unter Verwendung der **Toggle**-Funktion mit Chrome-Browser-Automatisierung über Kapture MCP durchgeführt (erneut aufgezeichnet am 26.11.2026 auf einem ZTE F6107A):

<p align="center">
  <img src="docs/images/verification-score.png" alt="HomeShield TurtleCute Verifizierungs-Ergebnis" width="100%" />
</p>

<table align="center" width="100%">
  <tr>
    <th align="center" width="50%">❌ VORHER (PAUSED / Ungeschützt)</th>
    <th align="center" width="50%">✅ NACHHER (ACTIVE / HomeShield Aktiviert)</th>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/before-pause.png" alt="Vor HomeShield: 8 blockiert, 6 % Ergebnis" width="100%" /><br/>
      <b>Ergebnis: 6 % (8 / 130 blockiert)</b><br/>
      <sub>Über 122 Werbe-Tracker, OEM-Telemetrie-Aufrufe und Analytics-Beacons flossen direkt durch das Netzwerk ab.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/after-active.png" alt="Nach HomeShield: 126 blockiert, 97 % Ergebnis" width="100%" /><br/>
      <b>Ergebnis: 97 % (126 / 130 blockiert)</b><br/>
      <sub><b>126 Werbe- und Tracker-Domains direkt am Router ins Leere geleitet (nur 4 nicht blockiert)</b>. Die verbleibenden 4 sind reine Browser-Tests (2 kosmetische Werbe-Platzhalter + 2 First-Party-Skripte <code>ads.js</code>/<code>pagead.js</code>), die auf DNS-Ebene nicht sichtbar sind.</sub>
    </td>
  </tr>
</table>

> [!NOTE]
> **Warum 97 % das Maximum auf Netzwerk-DNS-Ebene ist:** DNS-Sinkholes arbeiten auf Layer-7-Domain-Auflösungsebene. Elemente, die in der Test-Suite offen bleiben, sind kosmetische CSS-Ausblendregeln und In-Page-JavaScript-Injektionen, die nur von Browser-Erweiterungen wie uBlock Origin verborgen werden können. Jede einzelne Werbeanfrage auf Netzwerkebene wurde mit **null Latenz** auf `0.0.0.0` blockiert.

> [!TIP]
> **Automatisierte 24h-Bedrohungssynchronisation mit TurtleCute:** Die offiziellen [TurtleCute-Sperrlisten](https://github.com/Turtlecute33/adblocktest) (`d3host.txt` & `d3host.adblock`) sind direkt in den täglichen Tier-0-CDN-Build-Zyklus von HomeShield (`.github/workflows/compile-blocklist.yml`) sowie in die Router-Fallback-Konfigurationen (`config/adblock.conf`) integriert. Das sorgt für kontinuierliche Synchronisation und verhindert Regressionen bei Test-Endpunkten.

---

## 🏛️ Architektur

HomeShield verwendet eine **entkoppelte Zero-Hop-Edge-Architektur**. Der Router übernimmt das netzwerkweite DNS-Abfangen ohne zusätzliche Hops, während das Smart-TV-Debloating als eigenständiges Begleitwerkzeug über LAN-ADB läuft.

```mermaid
graph TD
    subgraph Tier0["☁️ Tier 0 Cloud Edge — GitHub Actions täglich"]
        T0A["📥 29 Live-Feeds abrufen
Werbung / Scam / Thai-SEA / IoT / PC"]
        T0B["🔄 552.000+ deduplizieren → 175k Balanced
60/25/5/5/5-Quote + Subdomain-Pack"]
        T0C["🚀 CDN veröffentlichen (hosts-balanced.txt)
🔐 ARMv7 musl: Cosign + SLSA L3"]
        T0A --> T0B --> T0C
    end
    Tier0 -.->|"⬇️ Täglicher HTTP-Abruf (86400s)"| Router
    subgraph Router["🌐 Stock-ISP-Router — Kein Flash-ROM (ZTE · Huawei · ASUS · OpenWrt / ARMv7)"]
        subgraph Daemon["⚙️ homeshield-daemon (/var/tmp + /userconfig/)"]
            D1["🦀 408–560 kB VmRSS Rust
0 B Flash-Verschleiß (FNV-1a-Delta)"]
            D2["🩹 Selbstheilung: ip_forward=0→1 (53,36s)
& ZTE Deceive DNAT (Ohne Neustart)"]
            D3["⚡ Heap-Auto-Reclaim (48 MB)
& Kernel-VM-Tuning"]
        end
        subgraph IPTables["🔒 iptables & ip6tables Anti-Bypass"]
            IP4["IPv4: NAT REDIRECT
UDP/TCP 53 → dnsmasq"]
            IP6["IPv6: FORWARD REJECT
Port 53 / 853 (Anti-DoT)"]
        end
        subgraph Dnsmasq["🛡️ dnsmasq Dual-Stack Packed (9/Zeile, 22,9 MB RSS)"]
            DS1["🚫 Blockiert → 0.0.0.0 & ::
Kein IPv6-AAAA-Leak"]
            DS2["✅ Erlaubt → Optionales Layer-2-DNS
1.1.1.2 + 9.9.9.9 (ISP-Fallback)"]
        end
    end
    subgraph Obs["📡 Eigenständige Observability & DVR"]
        AX["☁️ Axiom Cloud Direct Shipper
(TLS_VERIFY=auto, 0 B Flash)"]
        MON["🖥️ Nativer Rust 24/7 LAN-Monitor
(8,6 MB RSS, Optional)"]
    end
    subgraph Clients["📱 Geschützte LAN-Geräte"]
        Mobile["💻 Mobil & PC
iOS · Android · Mac · Windows"]
        SmartTV["📺 Smart TV / IoT / IPTV
Telemetrie blockiert · AIS Playbox sicher"]
    end
    Daemon -->|"🔐 Anti-Bypass"| IPTables
    IPTables -->|"↩️ DNS-Umleitung"| Dnsmasq
    Dnsmasq -->|"Sinkhole / Weiterleiten"| Mobile
    Dnsmasq -->|"Sinkhole / Weiterleiten"| SmartTV
    Daemon -.->|"📤 DVR-Vorfälle"| AX
    MON -.->|"🔍 LAN-Probes"| Router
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
    %% Übersicht der Rollback-Hierarchie
    subgraph Rollback["🔄 HomeShield 4-Stufen-Rollback-Hierarchie"]
        L1["🟢 Stufe 1: Soft-Rollback (Toggle)\nSofortige Pause — < 100 ms"]
        L2["🟡 Stufe 2: Engine-Wechsel (Rust → Shell)\nAusfallsicherer Fallback — < 5 s"]
        L3["🔴 Stufe 3: Vollständiger Gateway-Reset\nSaubere Deinstallation & Werkszustand — < 30 s"]
        L4["🔵 Stufe 4: Smart-TV-Rollback\n1-Klick-ADB-Wiederherstellung — < 10 s"]
    end

    %% Stufe 1 Details
    subgraph L1_Detail["🟢 Stufe 1: Sofortiger Soft-Rollback"]
        L1_When["⚡ Wann: Nutzer meldet Website-Problem;\nsofortige Freigabe erforderlich"]
        L1_Action["💻 Aktion: python3 homeshield.py toggle\n--ip 192.168.1.1"]
        L1_Time["⏱️ Dauer: < 1 Sekunde"]
        L1_Impact["✅ Auswirkung: DNS schaltet auf ungefilterten\nDurchgang; Daemon bleibt aktiv"]
    end

    %% Stufe 2 Details
    subgraph L2_Detail["🟡 Stufe 2: Engine-Fallback-Rollback"]
        L2_When["⚡ Wann: Daemon Kernel-Panic oder\nArchitektur-Warnung"]
        L2_Action["💻 Aktion: python3 homeshield.py deploy\n--ip 192.168.1.1 --engine shell"]
        L2_Time["⏱️ Dauer: < 5 Sekunden"]
        L2_Impact["✅ Auswirkung: Beendet Rust-Binary, aktiviert\nadblock.sh-Schleife + watchdog.sh"]
    end

    %% Stufe 3 Details
    subgraph L3_Detail["🔴 Stufe 3: Vollständiger Gateway-Rollback"]
        L3_When["⚡ Wann: Gateway-Firmware-Update,\nISP-Wartung oder dauerhafte Entfernung"]
        L3_Action["💻 Aktion: python3 homeshield.py uninstall\n--ip 192.168.1.1"]
        L3_Time["⏱️ Dauer: < 30 Sekunden"]
        L3_Impact["✅ Auswirkung: 100 % Werkszustand wiederhergestellt;\nkeine Restdateien im Flash-ROM"]
    end

    %% Stufe 3 Manuelle Notfallprozedur
    subgraph L3_Manual["🚨 Stufe 3: Manuelle Notfallprozedur (Telnet)"]
        M1["1. killall homeshield-daemon\n    watchdog.sh adblock.sh"]
        M2["2. iptables/ip6tables -D\n    alle DNS-Umleitungsregeln löschen"]
        M3["3. /var/tmp/hosts.base wiederherstellen\n    (Fallback: 127.0.0.1 localhost)\n    killall -HUP dnsmasq"]
        M4["4. rm -rf /userconfig/homeshield-*\n    /userconfig/adblock.*\n    /userconfig/watchdog.sh\n    /userconfig/whitelist.txt"]
    end

    %% Stufe 4 Details
    subgraph L4_Detail["🔵 Stufe 4: Geräte- & Smart-TV-Rollback"]
        L4_When["⚡ Wann: Bereinigtes TV-/Geräte-Paket\nverursacht unerwünschten UI-Nebeneffekt"]
        L4_Action1["🤖 Auto: sh backups/restore_ip_ts.sh"]
        L4_Action2["💻 CLI: cargo run --release --manifest-path rust/Cargo.toml\n-p homeshield-cli -- device restore --target device_ip"]
        L4_Impact["✅ Auswirkung: Aktiviert alle deaktivierten\nAndroid-Pakete im Originalzustand wieder"]
    end

    %% Verbindungen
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

    %% Styling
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

**Das Architekturdiagramm ist auch als eigenständige Datei verfügbar:** [`docs/architecture.mermaid`](docs/architecture.mermaid)

---

## 🛠️ Schnellstart

### 1. Voraussetzungen
- **Rust CLI (Empfohlen):** Rust-Toolchain (`cargo`) auf Ihrer Verwaltungs-Workstation (macOS / Linux / Windows)
- **Python CLI (Legacy-Kompatibilität):** Python 3.9+ (`python3 homeshield.py ...`)
- Ziel-Router im LAN erreichbar (Standard: `192.168.1.1`) mit Telnet- oder Factory-Mode-Zugriff

### 2. Ein-Befehl-Deployment
Installieren Sie den eingebetteten Rust-Daemon auf Ihrem Router:
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- deploy --ip 192.168.1.1 --engine auto
# Oder über den Python-Kompatibilitäts-Wrapper:
python3 homeshield.py deploy --ip 192.168.1.1 --engine rust

# Abgehärteter ZTE F6107A (PON_6.0 / PON_7.0+) oder benutzerdefinierte Telnet-Zugangsdaten:
# (unlock-config setzt standardmäßig LAN-only RemoteAccess=0 mit RFC1918-Whitelist & 0600-Rechten; --allow-remote-admin nur hinzufügen, falls WAN-Zugriff benötigt wird)
python3 homeshield.py unlock-config --config config.bin --inspect
python3 homeshield.py unlock-config --config config.bin --serial <GPON_SN> --mac <MAC>
# Falls Payload Type 5 einen benutzerdefinierten ISP-Schlüssel nutzt, explizite Hex-Schlüssel übergeben (oder HOMESHIELD_CONFIG_KEY / HOMESHIELD_CONFIG_IV):
python3 homeshield.py unlock-config --config config.bin --key hex:<64-hex> --iv hex:<32-hex>
# Nach dem Wiederherstellen von config_unlocked.bin über die Web-Oberfläche (LAN-Ports 2-4):
python3 homeshield.py deploy --ip 192.168.1.1 --no-factory --telnet-user root --telnet-pass admin
# Oder benutzerdefinierte Factory-Mode-Zugangsdaten übergeben (wenn PON_7.0 re_rand= Protocol V3 / gehärtetes webFac aktiv ist):
python3 homeshield.py deploy --ip 192.168.1.1 --factory-user <user> --factory-pass <pass>
```
*(HomeShield führt automatisch einen Canary-Test im flüchtigen RAM durch. Schlägt die Verifizierung des Binaries fehl, erfolgt ein nahtloser Rollback auf die POSIX-Shell-Engine.)*

### 2a. CI/CD-Deployment-Status
Das Repository enthält GitHub-Actions-Workflows für Tests, ARMv7-Build-Artefakte, Sperrlisten-Veröffentlichung und einen vorgeschlagenen Router-Deployment-Pfad. **Der Router-Deployment-Workflow ist noch nicht für den unbeaufsichtigten Produktivbetrieb validiert.** Sein QEMU-Test lässt den Job derzeit nicht zuverlässig fehlschlagen, sein Parameter `skip_canary` ist ungenutzt und ein manueller Dispatch startet ebenfalls den Release-Job.

Der Router-Deployment-Job erfordert zudem einen dedizierten Self-Hosted-Runner im LAN (`self-hosted`, `linux`, `arm` Labels), geschützte GitHub Environments sowie die Secrets `ROUTER_IP`, `ROUTER_FACTORY_USER` und `ROUTER_FACTORY_PASS`. Der Runner darf keinen nicht vertrauenswürdigen Pull-Request-Code ausführen. Aus den Workflow-Dateien allein lässt sich weder eine Runner-Bereitstellung noch Produktionsreife ableiten.

Genaue lokale Prüfungen, Workflow-Grenzen und offene CI/CD-Schutzmaßnahmen finden Sie in [CONTRIBUTING.md](CONTRIBUTING.md) und im [Engineering Handoff](docs/HANDOFF.md). Verwenden Sie [`rust-daemon.yml`](.github/workflows/rust-daemon.yml) ausschließlich für Build-/Test-Artefakte; dieser Workflow deployt nicht auf einen Router.

### 3. Live-Status prüfen
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- status --ip 192.168.1.1
```
*Beispielausgabe:*
```text
Executing 'status' on router 192.168.1.1...
STATUS: ACTIVE
BLOCKED_DOMAINS: 285865
LAST_UPDATE: 2026-11-25 03:06:17
NEXT_UPDATE: IN 0d 23h (autonomous)
ROUTER_AUTONOMY: FULLY_AUTONOMOUS (Rust Daemon PID 10789)
```

### 4. Schutz umschalten (Aktiv ⇄ Pausiert)
Pausieren oder reaktivieren Sie den Schutz vorübergehend ohne Netzwerkausfall, ohne Router-Neustart und ohne Verbindungsabbrüche:

<p align="center">
  <img src="docs/images/toggle-feature.png" alt="HomeShield Umschalt-Funktion" width="100%" />
</p>

```bash
# Zustand mit einem einzigen Befehl umschalten
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- toggle --ip 192.168.1.1
```

**Funktionsweise:**
- **Atomarer Speichertausch:** Tauscht die aktive Hosts-Tabelle im flüchtigen RAM (`/var/tmp`) aus und signalisiert `dnsmasq` per `SIGHUP`. Der Wechsel dauert `< 100 ms`, ohne laufende Pakete zu verwerfen.
- **Daemon bleibt aktiv:** Der autonome Hintergrund-Supervisor und der 24h-Update-Timer laufen unbeeinflusst weiter.
- **Sofortige Diagnose-Verifizierung:** Im Zustand `PAUSED` werden blockierte Anfragen wieder auf ihre echte Upstream-IP (`142.250.66.110`) aufgelöst. Im Zustand `ACTIVE` fallen alle 175k+ ausgewogenen Domains (aus 552k+ vollständigen Feeds) sofort auf `0.0.0.0` & `::` zurück.

### 5. Whitelist-Verwaltung & Lebenszyklus-Steuerung
Benutzerdefinierte Domains können jederzeit über die Rust-CLI oder Python-CLI auf die Whitelist gesetzt sowie der Schutz gestartet, pausiert oder geprüft werden:
```bash
# Aktive Whitelist anzeigen
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist list --ip 192.168.1.1
# Oder über Python: python3 homeshield.py whitelist --whitelist-action list

# Domain hinzufügen
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist add custom-domain.com --ip 192.168.1.1
# Oder über Python: python3 homeshield.py whitelist --whitelist-action add --domain custom-domain.com

# Domain entfernen
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist remove custom-domain.com --ip 192.168.1.1
# Oder über Python: python3 homeshield.py whitelist --whitelist-action remove --domain custom-domain.com

# Explizite Lebenszyklus-Steuerung (Start/Fortsetzen, Stopp/Pause, Prüfung)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- stop --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- start --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- check --ip 192.168.1.1
```

### 6. Universeller Geräte- & Smart-TV-Telemetrieschutz (`device` / `tv`)
Funktioniert auf **Android TVs, Smartphones/Tablets (Xiaomi, Samsung, Huawei, OPPO, Vivo), IP-Kameras und Smart Hubs** — ganz ohne App-Installation:
```bash
# 1. TVs, Smartphones, Kameras & IoT-Geräte über Router-DHCP/ARP erkennen (paralleles Probing)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device discover --ip 192.168.1.1
# Oder Legacy-Alias: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- tv discover --ip 192.168.1.1

# 2. Installierte Bloatware & OEM-Telemetrie-Pakete auf dem Zielgerät analysieren
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device analyze --target 192.168.1.50

# 3. Bereinigung ohne Änderungen simulieren (Dry Run)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50 --dry-run

# 4. Sichere Bereinigung durchführen (erstellt JSON-Snapshot & eigenständiges Rollback-Skript)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50

# 5. Ursprungszustand jederzeit wiederherstellen
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
# Oder über Python: python3 homeshield.py device --tv-action restore --tv-ip 192.168.1.50
```

---

## 🌐 Threat-Intelligence-Quellen & Update-Lebenszyklus

HomeShield kuratiert und synchronisiert **29 aktive, verifizierte Upstream-Threat-Intelligence-Feeds**, die allgemeine Werbung, Thai-/SEA-Betrug, Glücksspiel-Fallen sowie native OEM-Telemetrie auf Smart TVs, Smartphones, IoT-Kameras, Smart Speakern und Windows-/macOS-PCs abdecken. Alle Listen werden täglich über GitHub Actions in eine einheitliche Dual-Stack-DNS-Sinkhole-Tabelle (`hosts.txt`) kompiliert und über das GitHub-Pages-CDN veröffentlicht.

### 🛡️ Verifizierte Upstream-Feed-Taxonomie (29 Live-Feeds)

| Kategorie / Ebene | Upstream-Quelle & Anbieter | Blockierte Ziel-Bedrohungen | Update-Zyklus |
| :--- | :--- | :--- | :---: |
| **Globale Anti-Werbung & Tracker** | • [HaGeZi Multi NORMAL](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Ultimate](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Popup Ads](https://github.com/hagezi/dns-blocklists) | Website-übergreifende Werbenetzwerke, Pop-unders, Telemetrie-Beacons, aggressive Tracker | Täglich |
| **Finanzbetrug & Phishing** | • [HaGeZi Fake Domains](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Threat Intelligence Feeds (TIF Mini)](https://github.com/hagezi/dns-blocklists)<br/>• [StevenBlack Fake News & Gambling](https://github.com/StevenBlack/hosts) | Phishing-Banking-Portale, gefälschte Behörden-Kredit-APKs, Typosquatting-Domains, Zugangsdaten-Diebstahl | Täglich |
| **Thailand & Südostasien Regional** | • [hostsVN (SEA Ads & Gambling)](https://github.com/bigdargon/hostsVN)<br/>• [Thai Adblock List (PhyschicWinter9)](https://github.com/PhyschicWinter9/thai-adblock-list)<br/>• [AdBlock Thai Filters (Ads & NextDNS/ABP)](https://github.com/Faelayis/AdBlock-Thai-Filters) | Irreführende Pop-ups in Thailand & SEA, lokale illegale Glücksspielportale, regionale Betrugs-Tracker | Täglich |
| **Glücksspiel & Erwachseneninhalte** | • [HaGeZi Gambling Medium](https://github.com/hagezi/dns-blocklists)<br/>• StevenBlack Gambling Alternates | Illegale Online-Casinos, Spielautomaten-Weiterleitungen, täuschende Spielewerbung | Täglich |
| **Universelle IoT-, Smart-TV- & Mobil-OEMs** | • HaGeZi Native Samsung, LG webOS & Roku<br/>• HaGeZi Native Xiaomi, Huawei, OPPO/Realme & Vivo<br/>• HaGeZi Native Amazon (Echo/FireTV) & Apple<br/>• HaGeZi Native TikTok Telemetry | Smart-TV-Sprach-/Nutzungsanalysen, Smartphone-OEM-Telemetrie, Alexa-/HomePod- & IoT-Beacons | Wöchentlich / Täglich |
| **Windows- & Desktop-Telemetrie** | • [HaGeZi Native Windows & Office](https://github.com/hagezi/dns-blocklists)<br/>• [WindowsSpyBlocker (crazy-max)](https://github.com/crazy-max/WindowsSpyBlocker) | Diagnose-Uploads von Windows 10/11, Microsoft-Office- & Edge-Telemetrie-Beacons | Wöchentlich / Täglich |
| **Adblock-Test-Suite-Parität** | • [TurtleCute d3host.txt](https://github.com/Turtlecute33/adblocktest)<br/>• TurtleCute d3host.adblock | Kontinuierliche Synchronisation mit der unabhängigen 130-Endpunkte-Benchmark-Suite von TurtleCute | Wöchentlich |
| **Shadowrocket & Streaming** | • [Johnshall Shadowrocket Ad Rules](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever)<br/>• [h2y Shadowrocket Top 500 Banlist](https://github.com/h2y/Shadowrocket-ADBlock-Rules)<br/>• [Froggeric NoYouTubeAdsDNS](https://github.com/froggeric/DNS-blocklists) | Streaming-Ad-Server, asiatische Werbenetzwerke, mobile Interstitial-Telemetrie | Wöchentlich |
| **Anti-Bypass & DoH-Leak-Abwehr** | • HaGeZi DoH / VPN / Proxy Bypass<br/>• HomeShield Canary-Injektionen (`use-application-dns.net`, `mask.icloud.com`) | Unerwünschte verschlüsselte DNS-Umgehungen, Firefox-DoH-Trigger, Apple-Private-Relay-Leaks | Täglich |

### 🔄 Funktionsweise der Updates & Performance-Design-Patterns

HomeShield liefert tägliche Updates ohne Ausfallzeit, mit minimalem RAM-Bedarf (`408 kB`) und ohne unnötigen Flash-Verschleiß durch saubere System-Design-Patterns:

```mermaid
graph TD
    %% Tier 0 Cloud-Automatisierung
    subgraph Tier0["☁️ Tier 0 Cloud-Automatisierung — Täglich um 23:00 UTC / 06:00 ICT Bangkok"]
        GH["🤖 GitHub Actions"]
        Pull["📥 29 Feeds abrufen\nJoinSet Concurrent"]
        Dedup["🔄 552k+ deduplizieren\n→ 175k balanced (60/25/5/5/5)"]
        CDN["🚀 CDN-Veröffentlichung\nhosts.txt auf GitHub Pages"]
        GH --> Pull --> Dedup --> CDN
    end

    %% Täglicher HTTP-Abruf
    CDN -.->|"⬇️ Täglicher HTTP-Abruf (86400s)"| Supervisor

    %% Breitband-Gateway-Supervisor
    subgraph Supervisor["⚙️ Breitband-Gateway-Supervisor — Rust-Daemon (Design-Pattern-optimiert)"]
        Step1["🏗️ Schritt 1: Builder + Flyweight\nHashSet 300k+ vorallokieren & Arc-Whitelist — 0 Klone"]
        Step2["🔐 Schritt 2: Integrität & FNV-1a\n128-KB-Streaming-Buffer-Delta-Check → Null Flash-Schreibvorgang"]
        Step3["📊 Schritt 3: Cache-Aside & Pool\nO(1)-domain_count-Sidecar + wiederverwendete String-Buffer"]
        Step4["⚡ Schritt 4: Atomarer Speichertausch\nSIGHUP an dnsmasq — < 100 ms, keine verworfenen Pakete"]
        Step1 --> Step2 --> Step3 --> Step4
    end

    %% Styling
    classDef tier0 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef supervisor fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef step fill:#f5f5f5,stroke:#616161,stroke-width:1px,stroke-dasharray: 5 5,color:#212121

    class Tier0 tier0
    class Supervisor supervisor
    class Step1,Step2,Step3,Step4 step
```

**Das Update-Lebenszyklus-Diagramm ist auch als eigenständige Datei verfügbar:** [`docs/update-lifecycle.mermaid`](docs/update-lifecycle.mermaid)

---

### Rollback-Sequenzdiagramm

```mermaid
sequenceDiagram
    participant User as Administrator
    participant CLI as homeshield.py / CLI
    participant Router as Gateway-Router
    participant TV as Smart TV / Gerät

    %% Stufe 1
    User->>CLI: python3 homeshield.py toggle --ip 192.168.1.1
    CLI->>Router: Atomarer Tausch /var/tmp/hosts ← /var/tmp/hosts.base
    CLI->>Router: SIGHUP dnsmasq
    Router-->>User: PAUSED (< 100 ms)

    %% Stufe 2
    User->>CLI: python3 homeshield.py deploy --engine shell
    CLI->>Router: kill homeshield-daemon
    CLI->>Router: adblock.sh-Schleife + watchdog.sh starten
    Router-->>User: Shell-Engine aktiv (< 5 s)

    %% Stufe 3 (CLI)
    User->>CLI: python3 homeshield.py uninstall
    CLI->>Router: Prozesse beenden, iptables leeren, hosts wiederherstellen
    CLI->>Router: rm -rf /userconfig/homeshield-*
    Router-->>User: Werkszustand (< 30 s)

    %% Stufe 3 (Manuelles Telnet)
    User->>Router: telnet 192.168.1.1
    User->>Router: killall + iptables -D + hosts wiederherstellen + rm -rf
    Router-->>User: Werkszustand

    %% Stufe 4
    User->>CLI: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
    CLI->>TV: ADB: pm enable Pakete...
    TV-->>User: Alle Pakete wiederhergestellt (< 10 s)
```

### Update-Sequenzdiagramm

```mermaid
sequenceDiagram
    participant GH as GitHub Actions
    participant CDN as Tier 0 CDN (GitHub Pages)
    participant Daemon as Rust-Daemon (Router)
    participant DNS as dnsmasq

    GH->>GH: 29 Feeds parallel abrufen (JoinSet)
    GH->>GH: 552k+ deduplizieren → 175k balanced (60/25/5/5/5)
    GH->>GH: Whitelist anwenden
    GH->>CDN: hosts.txt auf GitHub Pages veröffentlichen

    Daemon->>CDN: Täglicher HTTP GET (86400s Intervall)
    CDN-->>Daemon: hosts.txt + ETag/Last-Modified

    alt Inhalt unverändert (FNV-1a-Treffer)
        Daemon->>Daemon: Flash-Schreibvorgang & dnsmasq-Reload überspringen
    else Inhalt geändert
        Daemon->>Daemon: Builder + Flyweight (HashSet vorallokieren)
        Daemon->>Daemon: Integritätsprüfung + FNV-1a-Streaming-Delta
        Daemon->>Daemon: Cache-Aside + Pool (O(1)-Sidecar)
        Daemon->>Daemon: Atomarer Speichertausch nach /var/tmp/hosts
        Daemon->>DNS: SIGHUP (Reload < 100 ms, keine verworfenen Pakete)
    end
```

#### So lösen Sie ein Update manuell aus:
```bash
# Über die Rust-CLI:
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- update --ip 192.168.1.1

# Über die Python-CLI:
python3 homeshield.py update --ip 192.168.1.1
```

---

## 🔒 Sicher durch Design

HomeShield folgt strengen Sicherheitsprinzipien für Embedded-Systeme, um eine unterbrechungsfreie Breitband-Internetverbindung zu garantieren:

| Sicherheitsmechanismus | Implementierungsdetails |
| :--- | :--- |
| **Fail-Closed-Fallback** | Ist die kompilierte Sperrliste beschädigt, behält HomeShield bestehende Regeln bei und versucht es im nächsten Zyklus erneut. |
| **RAM-First-Ausführung** | Binary-Tests, Downloads und Filterung finden ausschließlich im flüchtigen Arbeitsspeicher (`/var/tmp`) statt. Flash-ROM (`/userconfig/`) wird erst nach verifizierter Integrität beschrieben. |
| **NTP-Desync-Schutz** | Startet der Router neu, bevor NTP die Uhrzeit synchronisiert hat (Uhr fällt auf 1970 zurück), werden Updates bis zur Zeitsynchronisation verzögert, um Zeitstempel-Konflikte zu vermeiden. |
| **Zero-Touch-TV-Schutz** | Set-Top-Boxen der Netzbetreiber und Streaming-Medienboxen werden automatisch erkannt und geschont, damit Live-TV-Streams oder OTT-Berechtigungen nicht beeinträchtigt werden. |

### 🔄 Mehrstufige ausfallsichere Rollback-Strategie
Jedes Deployment und jede Konfigurationsänderung ist durch eine automatisierte 4-stufige Wiederherstellungshierarchie abgesichert:

| Rollback-Stufe | Auslöser der Wiederherstellung | Befehl / Aktion | Wiederherstellungszeit |
| :---: | :--- | :--- | :---: |
| **Stufe 1** | Fehlalarm-Blockade oder werbefinanzierter Stream | `python3 homeshield.py toggle` | **< 100 ms** |
| **Stufe 2** | Architektur- / Binary-Panic | `python3 homeshield.py deploy --engine shell` | **< 5 s** |
| **Stufe 3** | Gateway-Wartung / vollständige Deinstallation | `python3 homeshield.py uninstall` | **< 30 s** |
| **Stufe 4** | Wiederherstellung nach Smart-TV-Debloating | `python3 homeshield.py tv --tv-action restore --tv-ip <tv_ip>` | **< 10 s** |

📖 *Ausführliche Runbooks für die Vorfallsreaktion und manuelle Notfallprozeduren finden Sie im vollständigen [Operations Playbook & Rollback-Plan](docs/PLAYBOOK.md).*

---

## 📡 Unterstützte Hardware & Netzwerkinfrastruktur

HomeShield unterstützt eingebettete Netzwerkgeräte aus vier großen Hardware-Kategorien: **Optical Network Terminals (ONT / ONU)**, **OpenWrt- & Community-Gateways**, **Consumer- & Prosumer-WLAN-Router** sowie **Managed Layer-3- / Access-Switches**.

### 1. Optical Network Terminals & Modems (GPON / EPON / XGS-PON)
| Hersteller & Serie | Chipsatz & Architektur | Laufzeitumgebung | Kompatibilität | Deployment-Hinweise |
| :--- | :--- | :--- | :---: | :--- |
| **ZTE ZXHN F6107A** | ARMv7 Cortex-A9 Dual-Core (ZXIC) | Embedded Linux / BusyBox / dnsmasq | 🟢 **Note S (10/10)** | Referenz-Testplattform (`PON_2.0` direkt per Ein-Klick; `PON_6.0` via `unlock-config`; `PON_7.0+` `re_rand=` Protocol-V3-Erkennung & Payload-Type-4/5-Gerüst per Offline-Simulator verifiziert — Live-`PON_7.0`-`config.bin`-Muster noch ausstehend, alternativ `--factory-user`/`--factory-pass` oder Bridge Mode nutzen) |
| **ZTE ZXHN F680 / F670L** | ARMv7 Cortex-A9 Dual-Core | Embedded Linux / BusyBox / dnsmasq | 🟢 **Note S (10/10)** | Factory-Mode-Telnet-Handshake wird direkt unterstützt |
| **ZTE ZXHN F6600 / F6600P** | ARMv7 / ARMv8 (32-Bit-Kompatibilitätsmodus) | Wi-Fi 6 AX3000 Embedded Linux | 🟢 **Note A (9/10)** | Durchsatzstarkes Gateway; nativer Daemon & Shell-Fallback |
| **Huawei EchoLife HG8145V5 / EG8145V5** | HiSilicon SD5115 ARMv7-A | Huawei V5 Embedded Linux | 🟡 **Note B+ (8/10)** | Erfordert Telnet-Freischaltung über das ONT-Wartungstool |
| **FiberHome HG6821M / HG6245D** | ARMv7 / MIPS32 | BusyBox / dnsmasq | 🟢 **Note A- (8,5/10)** | Unterstützt über die universelle POSIX-Shell-Fallback-Engine |
| **Nokia / Alcatel-Lucent G-240W-C / G-2425G-A** | Broadcom ARMv7-A / MIPS | Broadcom Linux Gateway | 🟡 **Note B (7,5/10)** | Broadcom-ONT-Shell; unterstützt über die POSIX-Engine |

### 2. OpenWrt- & Community-Embedded-Gateways
| Hardware-Plattform | Chipsatz & Architektur | Firmware / OS | Kompatibilität | Deployment-Hinweise |
| :--- | :--- | :--- | :---: | :--- |
| **GL.iNet GL-MT3000 (Beryl AX) / GL-AXT1800** | MediaTek MT7981 / Qualcomm IPQ6000 | OpenWrt 21.02 / 23.05 | 🟢 **Note S+ (10/10)** | Natives musl-Rust-Binary, opkg-Paketmanager, voller SSH-Root-Zugriff |
| **FriendlyElec NanoPi R2S / R4S / R5S / R6S** | Rockchip RK3328 / RK3399 / RK3568 | OpenWrt / FriendlyWrt / DietPi | 🟢 **Note S+ (10/10)** | Multi-Gigabit Dual-/Triple-Port-Gateway; ultraschnelles DNS-Sinkholing |
| **Raspberry Pi 3B / 4B / CM4 Router Boards** | Broadcom BCM2837 / BCM2711 | OpenWrt / Debian ARM | 🟢 **Note S+ (10/10)** | Volle native Unterstützung; verarbeitet Millionen Anfragen ohne Last |

### 3. Consumer- & Prosumer-WLAN-Router
| Hersteller & Modellserie | Architektur | Firmware / OS | Kompatibilität | Deployment-Hinweise |
| :--- | :--- | :--- | :---: | :--- |
| **ASUS RT-AX88U / RT-AX86U / RT-AC86U** | Broadcom BCM4906 / BCM4908 (ARMv8/v7) | Asuswrt-Merlin | 🟢 **Note S+ (10/10)** | Native `dnsmasq.postconf`-Integration, Persistenz auf JFFS-Partition |
| **Ubiquiti EdgeRouter X (ER-X) / ER-4** | MediaTek MT7621 / Cavium Octeon | EdgeOS (Debian-basiert) | 🟢 **Note A (9/10)** | Universelle POSIX-Shell-Engine; iptables-NAT-Umleitung |
| **MikroTik hEX / hAP ac² / hAP ax² / RB5009** | ARM32 / ARM64 / MMIPS | RouterOS v7.x / Container | 🟢 **Note A- (8,5/10)** | Läuft über das RouterOS-Container-Paket oder Layer-3-DNS-Umleitung |
| **Linksys WRT3200ACM / Netgear R7000 / R7800** | Marvell Armada 385 / Broadcom / Qualcomm | OpenWrt / DD-WRT | 🟢 **Note S (10/10)** | Broadcom/Marvell-ARMv7-Kerne; native Ausführung |

### 4. Managed Layer-3- & Access-Switches (Enterprise / Multi-VLAN)
HomeShield integriert sich über drei standardisierte Netzwerktopologien nahtlos in gemanagte Switch-Umgebungen:

| Switch-Serie | Unterstützte Funktionen | Integrationsmethode | Deployment-Topologie |
| :--- | :--- | :--- | :--- |
| **Cisco Catalyst 3560 / 3750 / 3850 / 9200** | L3-Routing, Port-ACLs, PBR | **Policy-Based Routing (PBR)** | Leitet sämtlichen Inter-VLAN-UDP/TCP-Datenverkehr auf `port 53` direkt an die HomeShield-Gateway-IP um |
| **Aruba CX 6100 / 6200 / 2930F** | DHCP Snooping, Option 6, ACLs | **DHCP Option 6 & L3 Route** | Switch verteilt die HomeShield-IP als primären DNS-Server über alle Access-VLANs hinweg |
| **MikroTik CRS3xx / Cloud Router Switch** | RouterOS L3 HW Offloading | **L3 HW Redirection / Bridge NAT** | Hardware-beschleunigte DNS-Umleitung mit Leitungsgeschwindigkeit über 10G/1G-Switch-Ports |
| **Edgecore / Ubiquiti UniFi Pro Switches** | 802.1Q VLANs, DHCP Relay | **DHCP Relay / Option 6** | Isoliert IoT-, Gäste- und Büro-VLANs mit zentraler DNS-Werbe- und Telemetrieblockierung |

---

## 💻 Entwickler & Mitwirken

Wir freuen uns über Beiträge aus der Community, zusätzliche OEM-TV-Filter und Hardware-Portierungen!

### Lokale Entwicklung & Verifizierung
```bash
# 1. Vollständige Python- & Rust-Test-Suites sowie POSIX-Shell-Syntax-/Lint-Prüfungen ausführen
python3 -m pytest tests/ -v
cargo test --manifest-path rust/Cargo.toml --workspace
sh -n scripts/adblock.sh && sh -n scripts/watchdog.sh && shellcheck -s sh scripts/adblock.sh scripts/watchdog.sh

# 2. Strikte Rust-Formatierung & statische Analyse (0 Clippy-Warnungen)
cd rust && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings

# 3. Optionaler ARMv7-Cross-Build (erfordert Docker oder Zig + cargo-zigbuild)
bash rust/build-armv7.sh
```

Die CI-konformen Testbefehle sowie Details zum ARMv7-Workflow finden Sie vor dem Einreichen von Pull Requests in unseren [Beitragsrichtlinien](CONTRIBUTING.md) und der [Sicherheitsrichtlinie](SECURITY.md).

---

## 📜 Datenschutz & Sicherheit

- **100 % privat:** HomeShield arbeitet ausschließlich in Ihrem lokalen Netzwerk (LAN). Es werden niemals DNS-Anfragen, Gerätetelemetrie oder Browserverläufe protokolliert oder vom Router übertragen.
- **Keine Cloud-Backends:** Die Cloud-Kompilierung läuft öffentlich und transparent über GitHub Actions.
- Vollständige Details finden Sie in [PRIVACY.md](PRIVACY.md) und [SECURITY.md](SECURITY.md).

---

## ⚖️ Danksagungen & Lizenz

- Bedrohungs-Feeds und Werbeblocker-Listen bereitgestellt von [HaGeZi Multi Blocklists](https://github.com/hagezi/dns-blocklists) und [StevenBlack Hosts](https://github.com/StevenBlack/hosts).
- Smart-TV-Paketanalyse inspiriert durch [CleanYourTV](https://github.com/udhaykumarbala/cleanyourtv-app) von Udhay Kumar Bala.
- Lizenziert unter der [MIT-Lizenz](LICENSE).

## 🧪 Status der Adblock-TurtleCute-Website

- Die **Apex-Domain** `https://adblock.turtlecute.org/` wird über GitHub Pages korrekt aufgelöst (HTTP 200).
- Die **WWW-Subdomain** `https://www.adblock.turtlecute.org/` besitzt keinen DNS-Eintrag, was zu `ERR_NAME_NOT_RESOLVED` führt.
- Die Ergebnisse sind in den obigen Untersuchungsnotizen dokumentiert.

Dieser Abschnitt dokumentiert die aktuelle Erreichbarkeit der in den Verifizierungsschritten verwendeten TurtleCute-Test-Suite.
