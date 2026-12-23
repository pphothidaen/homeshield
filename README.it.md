<div align="center">

<img src="docs/images/banner-3-steps.png" alt="Banner di HomeShield" width="100%" />

# 🛡️ HomeShield
### Cyber-Shield Edge Autonomo e Gateway Anti-Truffa per Reti Domestiche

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
  <b>Protezione per l'intera rete contro truffatori finanziari, APK di falsi prestiti, malvertising, trappole di gioco d'azzardo e spyware delle Smart TV — eseguita direttamente all'interno dei normali router a banda larga senza hardware aggiuntivo.</b>
</p>

[Perché HomeShield?](#-lepidemia-moderna-di-crimine-informatico-perché-gli-adblocker-per-browser-falliscono) • [4 Pilastri di Sicurezza](#-4-pilastri-fondamentali-di-sicurezza) • [Confronto](#-il-confronto-definitivo-homeshield-vs-alternative) • [Prima e Dopo (97%)](#-verifica-nel-mondo-reale-prima-e-dopo) • [Architettura](#-architettura) • [Avvio Rapido](#-avvio-rapido) • [Fonti Blocklist e Aggiornamenti](#-fonti-di-threat-intelligence-e-ciclo-di-vita-degli-aggiornamenti) • [Playbook e Rollback](docs/PLAYBOOK.md) • [FAQ](docs/FAQ.md) • [Appendice](docs/APPENDIX.md)

<p align="center">
  🌐 <b>Lingue / Languages / 语言 / ภาษา:</b> <a href="README.md">English</a> | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.ko.md">한국어 (Korean)</a> | <a href="README.id.md">Bahasa Indonesia</a> | <a href="README.ms.md">Bahasa Melayu</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.hi.md">हिन्दी (Hindi)</a> | <a href="README.ar.md">العربية (Arabic)</a> | <a href="README.ru.md">Русский (Russian)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.de.md">Deutsch (German)</a> | Italiano (Italian) | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a> | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a>
</p>

</div>

---

> [!TIP]
> ### ✨ Novità Principali — Ultima Versione `v1.6.0` ([CHANGELOG](CHANGELOG.md))
> * **Scatola Nera Router Before+After Anti-Blackout (`v1.6.0`):** Acquisisce i dati grezzi prima dell'autoriparazione (`/userconfig/hs-blackbox`, 3 slot completi + 5 storici `<= 16 KB` Flash) e sigilla `AFTER` + `DIFF` dopo riavvio manuale o ripristino locale, con backup immediato su Axiom Cloud (`OPEN`+`COMPLETE`), `ROUTER_HEARTBEAT`, `homeshield blackbox` e `homeshield monitor`.
> * **Nessun Flash ROM — Sicuro per Firmware Stock:** Funziona direttamente sul firmware stock dell'ISP in RAM (`/var/tmp`) con file isolati in `/userconfig/` (non tocca mai le partizioni del sistema operativo); la disinstallazione ripristina lo stato di fabbrica in **< 30 secondi** (`PON_6.0` utilizza il ripristino standard `config.bin` dall'interfaccia Web — consulta le [FAQ](docs/FAQ.md)).
> * **Pacchetto Prestazioni per Router Standalone (`v1.5.x` — Verificato sul campo su ZTE F6107A):** Host Dual-Stack Impacchettati (`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, zero leak IPv6 AAAA) + `hosts-balanced.txt` (profilo bilanciato da 175k dai 552.000+ feed completi) + Recupero Automatico Heap `dnsmasq` (`48 MB`) + ottimizzazione VM Kernel (`min_free_kbytes=4096`, `vfs_cache_pressure=150`) riducono la RSS di `dnsmasq` da **77.7 -> 22.9 MB (-71%)**, tmpfs `/var` da **59% -> 13% (-79%)**, Flash `/userconfig` da **77% -> 33% (-57%)** e aumentano `MemAvailable` da **24.7 -> 97.1 MB (+3.9×)**.
> * **Quota Minacce 60/25/5/5/5 Orientata ai Risultati e DNS di Sicurezza Layer 2:** Garantisce protezione basata sulla gravità — P0 Truffe e Gioco d'Azzardo Thailandia/SEA (60%), P1 Malware/Phishing (25%), P2 Telemetria Smart TV/IoT (5%), P3 Anti-Bypass DoH/VPN (5%), P4 Pubblicità ad Alto Consenso (5%) + compressione sottodomini + DNS di Sicurezza Layer 2 opzionale (`1.1.1.2` + `9.9.9.9` con fallback ISP, verificato su AIS Playbox).
> * **Osservabilità Router 100% Standalone e Ripristino Indipendente dell'Inoltro LAN:** Invio diretto degli incidenti Router -> Axiom Cloud con zero overhead su ROM (demone Rust RSS `560 KB` contro baseline core `408 kB`, usura Flash `0 B`, `TLS_VERIFY=auto`, HTTP 200 E2E verificato) + Monitor LAN Rust nativo 24/7 (`8.6 MB` RSS) + autoriparazione `ip_forward=0 -> 1` testata con Chaos in **53.36s** (indipendente dalla WAN) e ripristino live ZTE Deceive DNAT senza riavvio.
> * **Release ARMv7 e Distribuzioni su Router più Sicure / Sicurezza e Governance delle Release:** Ogni binario di release ARMv7 (`statically linked musl`) è firmato con **firma keyless Cosign** (Sigstore) e **provenienza build SLSA Level 3**, con rimozione del fallback hardcoded `admin` sul router, workflow con privilegi minimi e gate di approvazione Canary obbligatori (il deploy automatico non presidiato su router tramite CI non è raccomandato).
> * **Compatibilità PON 7.0 e Note di Rilascio Localizzate:** Aggiunti Factory Mode Protocol V3 (`re_rand=`), simulatore HTTP offline, matching del prompt BusyBox e diagnostica crittografica più chiara (**la validazione su hardware fisico PON 7.0 rimane in sospeso**). Tutti i 16 README sono sincronizzati con `CHANGELOG.md`.

| Metrica (ZTE F6107A) | v1.2.0 | v1.5.5 | Miglioramento |
| :--- | :---: | :---: | :---: |
| **`dnsmasq` RAM (RSS)** | 77.7 MB | **22.9 MB** | **-71%** |
| **Utilizzo `/var` tmpfs** | 59% | **13%** | **-79%** |
| **Flash `/userconfig`** | 77% | **33%** | **-57%** |
| **`MemAvailable` (RAM Libera)** | 24.7 MB | **97.1 MB** | **+3.9×** |

<p align="center">
  <img src="docs/images/poster_en_v155.jpg" alt="Poster Aggiornamento Prestazioni HomeShield v1.5.5" width="520" />
</p>

---

## 🛑 L'Epidemia Moderna di Crimine Informatico: Perché gli Adblocker per Browser Falliscono

In passato, i blocchi pubblicitari erano un semplice lusso per la comodità visiva. Oggi, gli annunci malevoli e i domini compromessi si sono evoluti in **sofisticate armi di criminalità informatica finanziaria**:

> ### ⚠️ La Minaccia per Famiglie e Anziani
> * **Falsi APK Governativi e Bancari:** I truffatori acquistano spazi pubblicitari a basso costo sulle principali reti pubblicitarie e sui social media, imitando uffici catastali governativi, aziende elettriche o prestiti bancari a basso tasso di interesse. Un singolo clic accidentale induce le vittime a scaricare APK per il furto di credenziali o l'accesso remoto.
> * **Il Punto Cieco delle Webview In-App:** Milioni di utenti aprono link dannosi direttamente all'interno delle **webview di LINE, Facebook, Messenger e TikTok**. Le estensioni del browser come uBlock Origin **non possono essere eseguite** all'interno di queste app.
> * **Smart TV e IoT come Spie Non Monitorate:** Smart TV, chiavette di streaming economiche e telecamere di sicurezza IoT trasmettono continuamente analisi comportamentali o rischiano di essere dirottate in botnet. Non è possibile installare un antivirus su una Smart TV.
> * **Bambini e Trappole di Gioco d'Azzardo:** I portali di streaming di cartoni animati, anime e giochi sono pieni di popup ingannevoli che reindirizzano i bambini verso il gioco d'azzardo online, le slot machine e i contenuti per adulti.

### 🛡️ HomeShield: La Tua Prima Linea di Difesa
**HomeShield** risolve questa epidemia alla radice trasformando i normali gateway domestici e i router a banda larga in un **Cyber-Shield DNS Layer 7** non aggirabile. Intercetta ed elimina il traffico pericoloso per ogni smartphone, tablet, PC e Smart TV di casa tua prima che i pacchetti dannosi possano raggiungere gli schermi della tua famiglia.

---

## 🏛️ 4 Pilastri Fondamentali di Sicurezza

<p align="center">
  <img src="docs/images/security-pillars.png" alt="I 4 Pilastri Fondamentali di Sicurezza di HomeShield" width="100%" />
</p>

<table width="100%">
  <tr>
    <td width="50%" valign="top">
      <h3>1. 🛑 Difesa Anti-Truffa e contro il Crimine Informatico Finanziario</h3>
      <ul>
        <li><b>Falsi Portali Bancari e Governativi:</b> Blocca tramite sinkhole i domini simili al phishing e gli URL di typosquatting che imitano istituzioni ufficiali.</li>
        <li><b>Scudo contro il Malvertising:</b> Neutralizza le reti pubblicitarie ingannevoli che distribuiscono APK Android dannosi e strumenti di raccolta credenziali.</li>
        <li><b>Disconnessione Zero-Hop:</b> Risolve istantaneamente i domini dannosi verso <code>0.0.0.0</code> e <code>::</code>, terminando le connessioni in &lt; 0.1 ms senza latenza da timeout.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>2. 🔞 Protezione della Famiglia e dei Minori</h3>
      <ul>
        <li><b>Blocco di Gioco d'Azzardo e Slot:</b> Elimina annunci pop-under aggressivi, banner di casinò/slot e reti di gioco d'azzardo predatorie.</li>
        <li><b>Navigazione Sicura su Tutti i Dispositivi:</b> Opera automaticamente su tutti i dispositivi personali, Wi-Fi ospiti e console di gioco senza configurare i singoli client.</li>
        <li><b>Garanzia di Protezione per gli Anziani:</b> Nonni e genitori che navigano su LINE o Facebook sono protetti in modo trasparente senza alcuna configurazione richiesta.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>3. 📱 Scudo Universale per Privacy di IoT e Dispositivi</h3>
      <ul>
        <li><b>Integrazione CleanYourTV e Dispositivi Android:</b> Disattiva la telemetria OEM invasiva e gli annunci sponsorizzati su Android/Google TV, smartphone (Xiaomi, Huawei, OPPO, Samsung) e chiavette streaming tramite Wi-Fi senza installare app sul dispositivo.</li>
        <li><b>Blocco Telemetria Telecamere IP e Smart Speaker:</b> Impedisce a dispositivi Reolink, Dahua, Hikvision, Amazon Echo, Google Nest e Tuya di inviare dati comportamentali ai server cloud.</li>
        <li><b>Scudo Telemetria PC Windows/macOS:</b> Blocca gli endpoint di telemetria dei sistemi operativi Microsoft e Apple a livello DNS, proteggendo tutti i PC e Mac sulla LAN senza alcun software client.</li>
        <li><b>Interruzione di C2 e Botnet:</b> Impedisce ai dispositivi IoT e alle telecamere compromesse di comunicare con i server Command &amp; Control.</li>
        <li><b>Sicurezza per Set-Top Box dell'Operatore:</b> Identifica e preserva automaticamente i box IPTV dell'operatore per garantire zero interruzioni alle trasmissioni legittime.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>4. ⚡ Vantaggio Zero-Hardware e Zero-Costi</h3>
      <ul>
        <li><b>Nessun Raspberry Pi Necessario:</b> Funziona direttamente sul tuo router a banda larga esistente (risparmiando oltre $80 di hardware e il consumo elettrico ricorrente).</li>
        <li><b>Rust Ultra-Leggero:</b> Consuma solo <code>408 kB di RAM (VmRSS)</code> su router ARMv7 dual-core — zero picchi di CPU o rallentamenti di rete.</li>
        <li><b>Usura Flash Zero (NAND):</b> Utilizza checksum in streaming FNV-1a a 64 bit per evitare scritture ridondanti sulla memoria Flash del router.</li>
      </ul>
    </td>
  </tr>
</table>

---

## 📊 Il Confronto Definitivo: HomeShield vs. Alternative

| Funzionalità / Capacità | HomeShield (Gateway) | Pi-hole / AdGuard Home | Estensioni Browser (uBlock) | Opzione ISP a Pagamento "Safe Net" |
| :--- | :---: | :---: | :---: | :---: |
| **Costo Hardware Aggiuntivo** | **$0 (Router Esistente)** | ❌ $60–$100 (Raspberry Pi) | $0 | $0 |
| **Abbonamento Mensile Ricorrente** | **$0 (Gratuito & Open Source)** | $0 | $0 | ❌ $2–$5 / Mese |
| **Protegge Smart TV e IoT** | **Sì — Tutti i Dispositivi Android** | Sì | ❌ Impossibile | Limitato |
| **Protegge Webview LINE/Facebook** | **Sì (Tutta la Rete)** | Sì | ❌ Fallisce nelle app | Parziale |
| **Anti-Bypass Imposto dall'Hardware** | **Sì (iptables/ip6tables)** | ❌ Richiede regole sul router | ❌ Non controlla il dispositivo | ❌ Facile da aggirare |
| **Privacy e Zero Log DNS** | **100% Privato su LAN** | 100% Privato | 100% Privato | ❌ Vende metadati DNS |
| **Impronta di Memoria** | **408 kB (Demone Rust)** | 50–150 MB | 100–300 MB / Scheda | Gestito su Cloud |
| **Punto Singolo di Fallimento** | **Auto-Rollback su Shell** | ❌ Corruzione SD = Offline | Solo crash dell'app | Guasto dell'ISP |

---

## ⚡ Come Funziona

HomeShield opera in tre fasi autonome di livello operatore:

<table align="center" width="100%">
  <tr>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-1-deploy.png" alt="Fase 1: Distribuzione con un Solo Comando" width="100%" /><br/>
      <b>1. Distribuzione con un Solo Comando</b><br/>
      <sub>Distribuisce un demone Rust ARMv7 soft-float statico (<code>445 KB</code>) nella RAM del router, verifica l'integrità ABI con controlli canary e lo salva in modo sicuro nella Flash.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-2-autonomous.png" alt="Fase 2: Sincronizzazione Autonoma delle Minacce" width="100%" /><br/>
      <b>2. Sincronizzazione Autonoma delle Minacce</b><br/>
      <sub>Si sincronizza giornalmente con la CDN Tier 0 tramite controlli delta FNV-1a a 64 bit senza usura Flash. Si autoripara in &lt;5s se il firmware del gateway riscrive <code>/var/tmp/hosts</code>.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-3-toggle.png" alt="Fase 3: Interruttore Istantaneo" width="100%" /><br/>
      <b>3. Interruttore Istantaneo</b><br/>
      <sub>Alterna tra <code>ACTIVE</code> e <code>PAUSED</code> con un singolo comando per test diagnostici o per visualizzare streaming supportati da pubblicità senza riavviare.</sub>
    </td>
  </tr>
</table>

---

## 📊 Verifica nel Mondo Reale: Prima e Dopo

Test dal vivo condotti contro la suite indipendente [TurtleCute Ad Blocker Test](https://adblock.turtlecute.org/) (130 ad server, tracker di analisi, endpoint di telemetria e popup) utilizzando la funzione **Toggle** sotto automazione del browser Chrome tramite Kapture MCP (ricatturati il 2026-11-26 su uno ZTE F6107A):

<p align="center">
  <img src="docs/images/verification-score.png" alt="Punteggio di Verifica HomeShield TurtleCute" width="100%" />
</p>

<table align="center" width="100%">
  <tr>
    <th align="center" width="50%">❌ PRIMA (PAUSED / Non Protetto)</th>
    <th align="center" width="50%">✅ DOPO (ACTIVE / HomeShield Attivo)</th>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/before-pause.png" alt="Prima di HomeShield: 8 Bloccati, Punteggio 6%" width="100%" /><br/>
      <b>Punteggio: 6% (8 / 130 Bloccati)</b><br/>
      <sub>Oltre 122 tracker pubblicitari, chiamate di telemetria OEM e beacon di analisi sono passati direttamente attraverso la rete.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/after-active.png" alt="Dopo HomeShield: 126 Bloccati, Punteggio 97%" width="100%" /><br/>
      <b>Punteggio: 97% (126 / 130 Bloccati)</b><br/>
      <sub><b>126 domini pubblicitari e di tracciamento bloccati via sinkhole sul router (solo 4 non bloccati)</b>. I restanti 4 sono test esclusivi lato browser (2 segnaposto pubblicitari cosmetici + 2 script first-party <code>ads.js</code>/<code>pagead.js</code>) che il filtraggio DNS non può vedere.</sub>
    </td>
  </tr>
</table>

> [!NOTE]
> **Perché il 97% è il massimo raggiungibile a livello DNS di rete:** I sinkhole DNS operano a livello di risoluzione dei domini Layer 7. Gli elementi che non vengono bloccati nella suite di test sono regole cosmetiche CSS di occultamento degli elementi e iniezioni di script JavaScript interni alla pagina, che possono essere nascosti solo da estensioni del browser come uBlock Origin. Ogni richiesta pubblicitaria a livello di rete è stata bloccata su `0.0.0.0` con **zero latenza**.

> [!TIP]
> **Sincronizzazione Automatica 24h delle Minacce con TurtleCute:** Le [blocklist ufficiali di TurtleCute](https://github.com/Turtlecute33/adblocktest) (`d3host.txt` e `d3host.adblock`) sono integrate direttamente nel ciclo di build giornaliero della CDN Tier 0 di HomeShield (`.github/workflows/compile-blocklist.yml`) e nelle configurazioni di fallback del router (`config/adblock.conf`), garantendo una sincronizzazione continua e zero regressioni rispetto agli endpoint di test.

---

## 🏛️ Architettura

HomeShield adotta un'**Architettura Edge Disaccoppiata Zero-Hop**. Il router gestisce l'intercettazione DNS su tutta la rete con zero hop, mentre il debloating delle Smart TV viene eseguito come utility indipendente su ADB in LAN.

```mermaid
graph TD
    subgraph Tier0["☁️ Tier 0 Cloud Edge — GitHub Actions Giornaliero"]
        T0A["📥 Scarica 29 Feed Live
Pubblicità / Truffe / Thai-SEA / IoT / PC"]
        T0B["🔄 Deduplica 552.000+ → 175k Bilanciati
Quota 60/25/5/5/5 + Pack Sottodomini"]
        T0C["🚀 Pubblica CDN (hosts-balanced.txt)
🔐 ARMv7 musl: Cosign + SLSA L3"]
        T0A --> T0B --> T0C
    end
    Tier0 -.->|"⬇️ Pull HTTP Giornaliero (86400s)"| Router
    subgraph Router["🌐 Router Stock ISP — Nessun Flash ROM (ZTE · Huawei · ASUS · OpenWrt / ARMv7)"]
        subgraph Daemon["⚙️ homeshield-daemon (/var/tmp + /userconfig/)"]
            D1["🦀 408–560 kB VmRSS Rust
0 B Usura Flash (Delta FNV-1a)"]
            D2["🩹 Autoriparazione: ip_forward=0→1 (53.36s)
& ZTE Deceive DNAT (Senza Riavvio)"]
            D3["⚡ Auto-Reclaim Heap (48 MB)
& Tuning VM Kernel"]
        end
        subgraph IPTables["🔒 Anti-Bypass iptables & ip6tables"]
            IP4["IPv4: NAT REDIRECT
UDP/TCP 53 → dnsmasq"]
            IP6["IPv6: FORWARD REJECT
porta 53 / 853 (Anti-DoT)"]
        end
        subgraph Dnsmasq["🛡️ dnsmasq Dual-Stack Impacchettato (9/riga, 22.9 MB RSS)"]
            DS1["🚫 Bloccati → 0.0.0.0 & ::
Zero Leak IPv6 AAAA"]
            DS2["✅ Consentiti → DNS Layer 2 Opt-in
1.1.1.2 + 9.9.9.9 (Fallback ISP)"]
        end
    end
    subgraph Obs["📡 Osservabilità Standalone e DVR"]
        AX["☁️ Invio Diretto Axiom Cloud
(TLS_VERIFY=auto, 0 B Flash)"]
        MON["🖥️ Monitor LAN Rust Nativo 24/7
(8.6 MB RSS, Opzionale)"]
    end
    subgraph Clients["📱 Dispositivi LAN Protetti"]
        Mobile["💻 Mobile & PC
iOS · Android · Mac · Windows"]
        SmartTV["📺 Smart TV / IoT / IPTV
Telemetria Bloccata · AIS Playbox Sicuro"]
    end
    Daemon -->|"🔐 Anti-bypass"| IPTables
    IPTables -->|"↩️ Reindirizzamento DNS"| Dnsmasq
    Dnsmasq -->|"Sinkhole / Inoltra"| Mobile
    Dnsmasq -->|"Sinkhole / Inoltra"| SmartTV
    Daemon -.->|"📤 Incidenti DVR"| AX
    MON -.->|"🔍 Sonde LAN"| Router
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
    %% Panoramica Gerarchia di Rollback
    subgraph Rollback["🔄 Gerarchia di Rollback a 4 Livelli di HomeShield"]
        L1["🟢 Livello 1: Soft-Rollback (Toggle)\nPausa istantanea — < 100 ms"]
        L2["🟡 Livello 2: Cambio Motore (Rust → Shell)\nFallback senza interruzioni — < 5 s"]
        L3["🔴 Livello 3: Ripristino Completo Gateway\nDisinstallazione pulita e stato di fabbrica — < 30 s"]
        L4["🔵 Livello 4: Rollback Smart TV\nRipristino ADB in 1 clic — < 10 s"]
    end

    %% Dettagli Livello 1
    subgraph L1_Detail["🟢 Livello 1: Soft-Rollback Istantaneo"]
        L1_When["⚡ Quando: L'utente segnala un problema su un sito;\nè necessario lo sblocco immediato"]
        L1_Action["💻 Azione: python3 homeshield.py toggle\n--ip 192.168.1.1"]
        L1_Time["⏱️ Tempo: < 1 secondo"]
        L1_Impact["✅ Impatto: Ripristina il DNS in pass-through\nsenza blocchi; demone attivo"]
    end

    %% Dettagli Livello 2
    subgraph L2_Detail["🟡 Livello 2: Rollback con Fallback del Motore"]
        L2_When["⚡ Quando: Kernel panic del demone o\navviso di architettura"]
        L2_Action["💻 Azione: python3 homeshield.py deploy\n--ip 192.168.1.1 --engine shell"]
        L2_Time["⏱️ Tempo: < 5 secondi"]
        L2_Impact["✅ Impatto: Termina il binario Rust, attiva\nil ciclo adblock.sh + watchdog.sh"]
    end

    %% Dettagli Livello 3
    subgraph L3_Detail["🔴 Livello 3: Rollback Completo del Gateway"]
        L3_When["⚡ Quando: Aggiornamento firmware del gateway,\nmanutenzione ISP o rimozione permanente"]
        L3_Action["💻 Azione: python3 homeshield.py uninstall\n--ip 192.168.1.1"]
        L3_Time["⏱️ Tempo: < 30 secondi"]
        L3_Impact["✅ Impatto: Stato di fabbrica ripristinato al 100%;\nzero file residui sulla Flash ROM"]
    end

    %% Emergenza Manuale Livello 3
    subgraph L3_Manual["🚨 Livello 3: Emergenza Manuale (Telnet)"]
        M1["1. killall homeshield-daemon\n    watchdog.sh adblock.sh"]
        M2["2. iptables/ip6tables -D\n    svuota tutte le regole di reindirizzamento DNS"]
        M3["3. Ripristina /var/tmp/hosts.base\n    (fallback: 127.0.0.1 localhost)\n    killall -HUP dnsmasq"]
        M4["4. rm -rf /userconfig/homeshield-*\n    /userconfig/adblock.*\n    /userconfig/watchdog.sh\n    /userconfig/whitelist.txt"]
    end

    %% Dettagli Livello 4
    subgraph L4_Detail["🔵 Livello 4: Rollback Dispositivi e Smart TV"]
        L4_When["⚡ Quando: Un pacchetto TV/dispositivo rimosso\ncausa effetti collaterali indesiderati nell'UI"]
        L4_Action1["🤖 Auto: sh backups/restore_ip_ts.sh"]
        L4_Action2["💻 CLI: cargo run --release --manifest-path rust/Cargo.toml\n-p homeshield-cli -- device restore --target device_ip"]
        L4_Impact["✅ Impatto: Riabilita tutti i pacchetti Android\ndisattivati riportandoli allo stato originale"]
    end

    %% Connessioni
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

    %% Stili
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

**Il diagramma dell'architettura è disponibile anche come file standalone:** [`docs/architecture.mermaid`](docs/architecture.mermaid)

---

## 🛠️ Avvio Rapido

### 1. Prerequisiti
- **Rust CLI (Consigliata):** Toolchain Rust (`cargo`) sulla tua workstation di gestione (macOS / Linux / Windows)
- **Python CLI (Compatibilità Legacy):** Python 3.9+ (`python3 homeshield.py ...`)
- Router di destinazione raggiungibile sulla LAN (predefinito: `192.168.1.1`) con accesso Telnet o Factory Mode

### 2. Distribuzione con un Solo Comando
Distribuisci il demone Rust embedded sul tuo router:
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- deploy --ip 192.168.1.1 --engine auto
# Oppure tramite wrapper di compatibilità Python:
python3 homeshield.py deploy --ip 192.168.1.1 --engine rust

# ZTE F6107A protetto (PON_6.0 / PON_7.0+) o credenziali Telnet personalizzate:
# (unlock-config imposta in modo predefinito RemoteAccess=0 solo su LAN con whitelist RFC1918 e permessi 0600; aggiungi --allow-remote-admin solo se è richiesto l'accesso WAN)
python3 homeshield.py unlock-config --config config.bin --inspect
python3 homeshield.py unlock-config --config config.bin --serial <GPON_SN> --mac <MAC>
# Se il Payload Type 5 utilizza una chiave ISP personalizzata, passa chiavi esadecimali esplicite (o HOMESHIELD_CONFIG_KEY / HOMESHIELD_CONFIG_IV):
python3 homeshield.py unlock-config --config config.bin --key hex:<64-hex> --iv hex:<32-hex>
# Dopo aver ripristinato config_unlocked.bin tramite Web UI (porte LAN 2-4):
python3 homeshield.py deploy --ip 192.168.1.1 --no-factory --telnet-user root --telnet-pass admin
# Oppure passa credenziali Factory Mode personalizzate (quando è attivo PON_7.0 re_rand= Protocol V3 / webFac protetto):
python3 homeshield.py deploy --ip 192.168.1.1 --factory-user <user> --factory-pass <pass>
```
*(HomeShield esegue automaticamente un test Canary nella RAM volatile. Se il binario non supera la verifica, esegue in modo trasparente il rollback al motore shell POSIX.)*

### 2a. Stato della distribuzione CI/CD
Il repository include workflow di GitHub Actions per test, artefatti di build ARMv7, pubblicazione delle blocklist e un percorso proposto per la distribuzione su router. **Il workflow di distribuzione su router non è ancora validato per l'uso non presidiato in produzione.** Il suo test QEMU attualmente non fa fallire il job in modo affidabile, il suo input `skip_canary` non viene utilizzato e un avvio manuale entra anche nel job di release.

Il job di distribuzione su router richiede inoltre un runner self-hosted dedicato all'interno della LAN (etichette `self-hosted`, `linux`, `arm`), ambienti GitHub protetti e i secret `ROUTER_IP`, `ROUTER_FACTORY_USER` e `ROUTER_FACTORY_PASS`. Il runner non deve eseguire codice proveniente da pull request non attendibili. I file del workflow da soli non implicano alcun provisioning del runner o idoneità alla produzione.

Per i controlli locali esatti, i limiti dei workflow e le misure di sicurezza CI/CD ancora da completare, consulta [CONTRIBUTING.md](CONTRIBUTING.md) e la [documentazione di passaggio di consegne ingegneristico](docs/HANDOFF.md). Utilizza [`rust-daemon.yml`](.github/workflows/rust-daemon.yml) solo per artefatti di build/test; non esegue alcuna distribuzione su router.

### 3. Verifica dello Stato in Tempo Reale
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- status --ip 192.168.1.1
```
*Output di Esempio:*
```text
Executing 'status' on router 192.168.1.1...
STATUS: ACTIVE
BLOCKED_DOMAINS: 285865
LAST_UPDATE: 2026-11-25 03:06:17
NEXT_UPDATE: IN 0d 23h (autonomous)
ROUTER_AUTONOMY: FULLY_AUTONOMOUS (Rust Daemon PID 10789)
```

### 4. Attiva/Disattiva Protezione (Attiva ⇄ In Pausa)
Metti in pausa o riprendi temporaneamente la protezione senza tempi di inattività della rete, senza riavvii del router e senza cadute di connessione:

<p align="center">
  <img src="docs/images/toggle-feature.png" alt="Funzionalità Toggle di HomeShield" width="100%" />
</p>

```bash
# Cambia stato con un singolo comando
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- toggle --ip 192.168.1.1
```

**Come Funziona:**
- **Scambio Atomico in Memoria:** Scambia la tabella hosts attiva nella RAM volatile (`/var/tmp`) e invia il segnale `SIGHUP` a `dnsmasq`. Il cambio richiede `< 100 ms` senza perdere pacchetti in transito.
- **Il Demone Resta Attivo:** Il supervisore autonomo in background e il timer di aggiornamento a 24 ore continuano a funzionare senza interruzioni.
- **Verifica Diagnostica Istantanea:** Quando è `PAUSED`, le query bloccate si risolvono nel loro IP upstream reale (`142.250.66.110`). Quando è `ACTIVE`, tutti i 175k+ domini bilanciati (dai 552k+ feed completi) vengono immediatamente bloccati su `0.0.0.0` e `::`.

### 5. Gestione della Whitelist e Controlli del Ciclo di Vita
È possibile inserire domini personalizzati nella whitelist e avviare, mettere in pausa o verificare la protezione in qualsiasi momento tramite Rust CLI o Python CLI:
```bash
# Visualizza la whitelist attiva
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist list --ip 192.168.1.1
# Oppure tramite Python: python3 homeshield.py whitelist --whitelist-action list

# Aggiungi un dominio
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist add custom-domain.com --ip 192.168.1.1
# Oppure tramite Python: python3 homeshield.py whitelist --whitelist-action add --domain custom-domain.com

# Rimuovi un dominio
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist remove custom-domain.com --ip 192.168.1.1
# Oppure tramite Python: python3 homeshield.py whitelist --whitelist-action remove --domain custom-domain.com

# Controlli espliciti del ciclo di vita (avvia/riprendi, arresta/pausa, verifica)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- stop --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- start --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- check --ip 192.168.1.1
```

### 6. Scudo Universale per Telemetria di Dispositivi e Smart TV (`device` / `tv`)
Funziona su **Android TV, Smartphone/Tablet (Xiaomi, Samsung, Huawei, OPPO, Vivo), Telecamere IP e Smart Hub** — nessuna installazione di app richiesta:
```bash
# 1. Rileva TV, Telefoni, Telecamere e dispositivi IoT da DHCP/ARP del router (scansione parallela)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device discover --ip 192.168.1.1
# Oppure alias legacy: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- tv discover --ip 192.168.1.1

# 2. Analizza bloatware installato e pacchetti di telemetria OEM sul dispositivo di destinazione
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device analyze --target 192.168.1.50

# 3. Simula la pulizia (debloat) senza modificare nulla (Dry Run)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50 --dry-run

# 4. Esegui una pulizia sicura (crea uno snapshot JSON e uno script di rollback standalone)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50

# 5. Ripristina lo stato originale in qualsiasi momento
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
# Oppure tramite Python: python3 homeshield.py device --tv-action restore --tv-ip 192.168.1.50
```

---

## 🌐 Fonti di Threat Intelligence e Ciclo di Vita degli Aggiornamenti

HomeShield seleziona e sincronizza **29 feed di threat intelligence upstream attivi e verificati**, coprendo pubblicità generiche, truffe in Thailandia e Sud-est asiatico, trappole di gioco d'azzardo e telemetria OEM nativa su Smart TV, smartphone, telecamere IoT, smart speaker e PC Windows/macOS. Tutte le liste vengono compilate giornalmente su GitHub Actions in un'unica tabella sinkhole DNS dual-stack (`hosts.txt`) e pubblicate sulla CDN di GitHub Pages.

### 🛡️ Tassonomia delle Fonti Upstream Verificate (29 Feed Live)

| Categoria / Livello | Fonte Upstream e Fornitore | Minacce Target Bloccate | Cadenza Aggiornamento Upstream |
| :--- | :--- | :--- | :---: |
| **Anti-Pubblicità e Tracker Globali** | • [HaGeZi Multi NORMAL](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Ultimate](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Popup Ads](https://github.com/hagezi/dns-blocklists) | Reti pubblicitarie cross-site, pop-under, beacon di telemetria, tracker aggressivi | Giornaliera |
| **Truffe Finanziarie e Phishing** | • [HaGeZi Fake Domains](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Threat Intelligence Feeds (TIF Mini)](https://github.com/hagezi/dns-blocklists)<br/>• [StevenBlack Fake News & Gambling](https://github.com/StevenBlack/hosts) | Portali bancari di phishing, falsi APK di prestiti governativi, domini typosquatting, furto credenziali | Giornaliera |
| **Regionale Thailandia e Sud-Est Asiatico** | • [hostsVN (SEA Ads & Gambling)](https://github.com/bigdargon/hostsVN)<br/>• [Thai Adblock List (PhyschicWinter9)](https://github.com/PhyschicWinter9/thai-adblock-list)<br/>• [AdBlock Thai Filters (Ads & NextDNS/ABP)](https://github.com/Faelayis/AdBlock-Thai-Filters) | Popup ingannevoli thailandesi e SEA, portali locali di gioco d'azzardo illegale, tracker truffa regionali | Giornaliera |
| **Gioco d'Azzardo e Contenuti per Adulti** | • [HaGeZi Gambling Medium](https://github.com/hagezi/dns-blocklists)<br/>• StevenBlack Gambling Alternates | Casinò online illegali, reindirizzamenti a slot di gioco d'azzardo, annunci di giochi predatori ingannevoli | Giornaliera |
| **IoT Universale, Smart TV e OEM Mobile** | • HaGeZi Native Samsung, LG webOS & Roku<br/>• HaGeZi Native Xiaomi, Huawei, OPPO/Realme & Vivo<br/>• HaGeZi Native Amazon (Echo/FireTV) & Apple<br/>• HaGeZi Native TikTok Telemetry | Analisi vocale/visione Smart TV, telemetria OEM smartphone, beacon Alexa/HomePod e IoT | Settimanale / Giornaliera |
| **Telemetria Windows e Desktop** | • [HaGeZi Native Windows & Office](https://github.com/hagezi/dns-blocklists)<br/>• [WindowsSpyBlocker (crazy-max)](https://github.com/crazy-max/WindowsSpyBlocker) | Caricamenti diagnostici di Windows 10/11, beacon di telemetria Microsoft Office ed Edge | Settimanale / Giornaliera |
| **Parità con la Suite di Test Adblock** | • [TurtleCute d3host.txt](https://github.com/Turtlecute33/adblocktest)<br/>• TurtleCute d3host.adblock | Sincronizzazione continua con la suite benchmark indipendente TurtleCute da 130 endpoint | Settimanale |
| **Shadowrocket e Streaming** | • [Johnshall Shadowrocket Ad Rules](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever)<br/>• [h2y Shadowrocket Top 500 Banlist](https://github.com/h2y/Shadowrocket-ADBlock-Rules)<br/>• [Froggeric NoYouTubeAdsDNS](https://github.com/froggeric/DNS-blocklists) | Ad server di streaming, reti pubblicitarie asiatiche, telemetria interstitial mobile | Settimanale |
| **Anti-Bypass e Difesa da Leak DoH** | • HaGeZi DoH / VPN / Proxy Bypass<br/>• HomeShield Canary Injections (`use-application-dns.net`, `mask.icloud.com`) | Bypass DNS crittografati non autorizzati, trigger DoH di Firefox, leak Apple Private Relay | Giornaliera |

### 🔄 Come Funzionano gli Aggiornamenti e Design Pattern delle Prestazioni

HomeShield distribuisce aggiornamenti giornalieri con zero tempi di inattività, RAM minima (`408 kB`) e zero usura Flash non necessaria attraverso design pattern di sistema puliti:

```mermaid
graph TD
    %% Automazione Cloud Tier 0
    subgraph Tier0["☁️ Automazione Cloud Tier 0 — Ogni giorno alle 23:00 UTC / 06:00 ICT Bangkok"]
        GH["🤖 GitHub Actions"]
        Pull["📥 Scarica 29 Feed\nJoinSet Concorrente"]
        Dedup["🔄 Deduplica 552k+\n→ 175k bilanciati (60/25/5/5/5)"]
        CDN["🚀 Pubblicazione CDN\nhosts.txt su GitHub Pages"]
        GH --> Pull --> Dedup --> CDN
    end

    %% Pull HTTP Giornaliero
    CDN -.->|"⬇️ Pull HTTP Giornaliero (86400s)"| Supervisor

    %% Supervisore Gateway a Banda Larga
    subgraph Supervisor["⚙️ Supervisore Gateway Banda Larga — Demone Rust (Ottimizzato con Design Pattern)"]
        Step1["🏗️ Fase 1: Builder + Flyweight\nPre-dimensionamento HashSet 300k+ & Arc-Whitelist — 0 cloni"]
        Step2["🔐 Fase 2: Integrità e FNV-1a\nControllo delta buffer streaming 128 KB → Zero Scrittura Flash"]
        Step3["📊 Fase 3: Cache-Aside e Pool\nSidecar domain_count O(1) + buffer String riutilizzati"]
        Step4["⚡ Fase 4: Scambio Atomico in Memoria\nSIGHUP a dnsmasq — < 100 ms, zero pacchetti persi"]
        Step1 --> Step2 --> Step3 --> Step4
    end

    %% Stili
    classDef tier0 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef supervisor fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef step fill:#f5f5f5,stroke:#616161,stroke-width:1px,stroke-dasharray: 5 5,color:#212121

    class Tier0 tier0
    class Supervisor supervisor
    class Step1,Step2,Step3,Step4 step
```

**Il diagramma del ciclo di vita degli aggiornamenti è disponibile anche come file standalone:** [`docs/update-lifecycle.mermaid`](docs/update-lifecycle.mermaid)

---

### Diagramma di Sequenza del Rollback

```mermaid
sequenceDiagram
    participant User as Amministratore
    participant CLI as homeshield.py / CLI
    participant Router as Router Gateway
    participant TV as Smart TV / Dispositivo

    %% Livello 1
    User->>CLI: python3 homeshield.py toggle --ip 192.168.1.1
    CLI->>Router: Scambio atomico /var/tmp/hosts ← /var/tmp/hosts.base
    CLI->>Router: SIGHUP dnsmasq
    Router-->>User: PAUSED (< 100 ms)

    %% Livello 2
    User->>CLI: python3 homeshield.py deploy --engine shell
    CLI->>Router: kill homeshield-daemon
    CLI->>Router: Avvia ciclo adblock.sh + watchdog.sh
    Router-->>User: Motore shell attivo (< 5 s)

    %% Livello 3 (CLI)
    User->>CLI: python3 homeshield.py uninstall
    CLI->>Router: Termina processi, svuota iptables, ripristina hosts
    CLI->>Router: rm -rf /userconfig/homeshield-*
    Router-->>User: Stato di fabbrica (< 30 s)

    %% Livello 3 (Telnet Manuale)
    User->>Router: telnet 192.168.1.1
    User->>Router: killall + iptables -D + ripristina hosts + rm -rf
    Router-->>User: Stato di fabbrica

    %% Livello 4
    User->>CLI: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
    CLI->>TV: ADB: pm enable pacchetti...
    TV-->>User: Tutti i pacchetti ripristinati (< 10 s)
```

### Diagramma di Sequenza dell'Aggiornamento

```mermaid
sequenceDiagram
    participant GH as GitHub Actions
    participant CDN as CDN Tier 0 (GitHub Pages)
    participant Daemon as Demone Rust (Router)
    participant DNS as dnsmasq

    GH->>GH: Scarica 29 feed in modo concorrente (JoinSet)
    GH->>GH: Deduplica 552k+ → 175k bilanciati (60/25/5/5/5)
    GH->>GH: Applica whitelist
    GH->>CDN: Pubblica hosts.txt su GitHub Pages

    Daemon->>CDN: HTTP GET giornaliero (intervallo 86400s)
    CDN-->>Daemon: hosts.txt + ETag/Last-Modified

    alt Contenuto invariato (corrispondenza FNV-1a)
        Daemon->>Daemon: Salta scrittura Flash, salta ricaricamento dnsmasq
    else Contenuto modificato
        Daemon->>Daemon: Builder + Flyweight (pre-dimensionamento HashSet)
        Daemon->>Daemon: Controllo integrità + delta streaming FNV-1a
        Daemon->>Daemon: Cache-Aside + Pool (sidecar O(1))
        Daemon->>Daemon: Scambio atomico in memoria su /var/tmp/hosts
        Daemon->>DNS: SIGHUP (ricaricamento < 100 ms, zero pacchetti persi)
    end
```

#### Come Attivare Manualmente un Aggiornamento:
```bash
# Tramite Rust CLI:
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- update --ip 192.168.1.1

# Tramite Python CLI:
python3 homeshield.py update --ip 192.168.1.1
```

---

## 🔒 Sicuro per Progettazione

HomeShield segue rigorosi principi di sicurezza embedded per garantire zero interruzioni alla tua connessione internet a banda larga:

| Meccanismo di Sicurezza | Dettagli di Implementazione |
| :--- | :--- |
| **Fallback Fail-Closed** | Se la blocklist compilata è corrotta, HomeShield mantiene intatte le regole esistenti e riprova senza errori al ciclo successivo. |
| **Esecuzione RAM-First** | Test dei binari, download e filtraggio avvengono esclusivamente nella memoria volatile (`/var/tmp`). La Flash ROM (`/userconfig/`) viene toccata solo dopo averne verificato l'integrità. |
| **Protezione da Desincronizzazione NTP** | Se il router si riavvia prima che l'ora NTP sia sincronizzata (l'orologio si resetta al 1970), gli aggiornamenti vengono ritardati fino alla sincronizzazione dell'orologio per evitare cicli continui sui timestamp. |
| **Scudo TV Zero-Touch** | I set-top box degli operatori e i dispositivi di streaming multimediale vengono rilevati e preservati automaticamente per evitare di interrompere i flussi TV in diretta o i diritti OTT. |

### 🔄 Strategia di Rollback Fail-Safe Multi-Livello
Ogni distribuzione e modifica alla configurazione è supportata da una gerarchia di ripristino automatizzata a 4 livelli:

| Livello di Rollback | Causa di Ripristino | Comando / Azione | Tempo di Ripristino |
| :---: | :--- | :--- | :---: |
| **Livello 1** | Blocco falso positivo o visione di stream con pubblicità | `python3 homeshield.py toggle` | **< 100 ms** |
| **Livello 2** | Errore di architettura / panic del binario | `python3 homeshield.py deploy --engine shell` | **< 5 s** |
| **Livello 3** | Manutenzione gateway / disinstallazione completa | `python3 homeshield.py uninstall` | **< 30 s** |
| **Livello 4** | Ripristino debloating Smart TV | `python3 homeshield.py tv --tv-action restore --tv-ip <tv_ip>` | **< 10 s** |

📖 *Per i runbook completi di risposta agli incidenti e le procedure di emergenza manuali, leggi il [Manuale Operativo e Piano di Rollback](docs/PLAYBOOK.md) completo.*

---

## 📡 Hardware e Infrastrutture di Rete Supportati

HomeShield supporta dispositivi di rete embedded in quattro principali categorie hardware: **Optical Network Terminals (ONT / ONU)**, **Gateway OpenWrt e Community**, **Router Wi-Fi Consumer e Prosumer**, e **Switch Managed Layer 3 / Access Switch**.

### 1. Optical Network Terminals e Modem (GPON / EPON / XGS-PON)
| Produttore e Serie | Chipset e Architettura | Ambiente di Esecuzione | Compatibilità | Note di Distribuzione |
| :--- | :--- | :--- | :---: | :--- |
| **ZTE ZXHN F6107A** | ARMv7 Cortex-A9 Dual-Core (ZXIC) | Embedded Linux / BusyBox / dnsmasq | 🟢 **Grado S (10/10)** | Banco di prova di riferimento (`PON_2.0` diretto con un clic; `PON_6.0` tramite `unlock-config`; rilevamento `PON_7.0+` `re_rand=` Protocol V3 e struttura Payload Type 4/5 verificati tramite simulatore offline — campione reale `PON_7.0` `config.bin` in attesa, oppure usa `--factory-user`/`--factory-pass` / Bridge Mode) |
| **ZTE ZXHN F680 / F670L** | ARMv7 Cortex-A9 Dual-Core | Embedded Linux / BusyBox / dnsmasq | 🟢 **Grado S (10/10)** | Handshake Telnet in Factory Mode supportato nativamente |
| **ZTE ZXHN F6600 / F6600P** | ARMv7 / ARMv8 (modalità compatibilità 32-bit) | Wi-Fi 6 AX3000 Embedded Linux | 🟢 **Grado A (9/10)** | Gateway ad alto throughput; demone nativo e fallback shell |
| **Huawei EchoLife HG8145V5 / EG8145V5** | HiSilicon SD5115 ARMv7-A | Huawei V5 Embedded Linux | 🟡 **Grado B+ (8/10)** | Richiede lo sblocco Telnet tramite l'utility di manutenzione ONT |
| **FiberHome HG6821M / HG6245D** | ARMv7 / MIPS32 | BusyBox / dnsmasq | 🟢 **Grado A- (8.5/10)** | Supportato tramite il motore universale shell POSIX di fallback |
| **Nokia / Alcatel-Lucent G-240W-C / G-2425G-A** | Broadcom ARMv7-A / MIPS | Broadcom Linux Gateway | 🟡 **Grado B (7.5/10)** | Shell ONT Broadcom; supportato tramite motore POSIX |

### 2. Gateway Embedded OpenWrt e Community
| Piattaforma Hardware | Chipset e Architettura | Firmware / OS | Compatibilità | Note di Distribuzione |
| :--- | :--- | :--- | :---: | :--- |
| **GL.iNet GL-MT3000 (Beryl AX) / GL-AXT1800** | MediaTek MT7981 / Qualcomm IPQ6000 | OpenWrt 21.02 / 23.05 | 🟢 **Grado S+ (10/10)** | Binario Rust musl nativo, gestore pacchetti opkg, pieno accesso root SSH |
| **FriendlyElec NanoPi R2S / R4S / R5S / R6S** | Rockchip RK3328 / RK3399 / RK3568 | OpenWrt / FriendlyWrt / DietPi | 🟢 **Grado S+ (10/10)** | Gateway multi-Gigabit a doppia/tripla porta; sinkhole DNS ultra-rapido |
| **Schede Router Raspberry Pi 3B / 4B / CM4** | Broadcom BCM2837 / BCM2711 | OpenWrt / Debian ARM | 🟢 **Grado S+ (10/10)** | Supporto nativo completo; gestisce milioni di query con carico nullo |

### 3. Router Wi-Fi Consumer e Prosumer
| Produttore e Serie Modelli | Architettura | Firmware / OS | Compatibilità | Note di Distribuzione |
| :--- | :--- | :--- | :---: | :--- |
| **ASUS RT-AX88U / RT-AX86U / RT-AC86U** | Broadcom BCM4906 / BCM4908 (ARMv8/v7) | Asuswrt-Merlin | 🟢 **Grado S+ (10/10)** | Integrazione nativa `dnsmasq.postconf`, persistenza su partizione JFFS |
| **Ubiquiti EdgeRouter X (ER-X) / ER-4** | MediaTek MT7621 / Cavium Octeon | EdgeOS (basato su Debian) | 🟢 **Grado A (9/10)** | Motore shell POSIX universale; reindirizzamento NAT con iptables |
| **MikroTik hEX / hAP ac² / hAP ax² / RB5009** | ARM32 / ARM64 / MMIPS | RouterOS v7.x / Container | 🟢 **Grado A- (8.5/10)** | Eseguibile tramite pacchetto Container RouterOS o reindirizzamento DNS Layer 3 |
| **Linksys WRT3200ACM / Netgear R7000 / R7800** | Marvell Armada 385 / Broadcom / Qualcomm | OpenWrt / DD-WRT | 🟢 **Grado S (10/10)** | Core Broadcom/Marvell ARMv7; esecuzione nativa |

### 4. Switch Managed Layer 3 e Access Switch (Enterprise / Multi-VLAN)
HomeShield si integra perfettamente negli ambienti con switch managed attraverso tre topologie di distribuzione di rete standard:

| Serie Switch | Funzionalità Supportate | Metodo di Integrazione | Topologia di Distribuzione |
| :--- | :--- | :--- | :--- |
| **Cisco Catalyst 3560 / 3750 / 3850 / 9200** | Routing L3, Port ACL, PBR | **Policy-Based Routing (PBR)** | Reindirizza tutto il traffico inter-VLAN UDP/TCP `port 53` direttamente all'IP del gateway HomeShield |
| **Aruba CX 6100 / 6200 / 2930F** | DHCP Snooping, Option 6, ACL | **DHCP Option 6 & Rotta L3** | Lo switch distribuisce l'IP di HomeShield come server DNS primario su tutte le VLAN di accesso |
| **MikroTik CRS3xx / Cloud Router Switch** | Offloading HW L3 RouterOS | **Reindirizzamento HW L3 / Bridge NAT** | Reindirizzamento DNS accelerato in hardware a velocità wire-speed sulle porte switch 10G/1G |
| **Switch Edgecore / Ubiquiti UniFi Pro** | VLAN 802.1Q, DHCP Relay | **DHCP Relay / Option 6** | Isola le VLAN IoT, Ospiti e Ufficio con blocco centralizzato di pubblicità e telemetria DNS |

---

## 💻 Sviluppatori e Contributi

Accogliamo con piacere i contributi della community, filtri aggiuntivi per TV OEM e il porting su nuovi dispositivi hardware!

### Sviluppo Locale e Verifica
```bash
# 1. Esegui le suite di test complete Python e Rust + controlli di sintassi/lint shell POSIX
python3 -m pytest tests/ -v
cargo test --manifest-path rust/Cargo.toml --workspace
sh -n scripts/adblock.sh && sh -n scripts/watchdog.sh && shellcheck -s sh scripts/adblock.sh scripts/watchdog.sh

# 2. Formattazione rigorosa Rust e analisi statica (0 warning clippy)
cd rust && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings

# 3. Cross-build ARMv7 opzionale (richiede Docker, oppure Zig + cargo-zigbuild)
bash rust/build-armv7.sh
```

Per i comandi di test corrispondenti alla CI e i dettagli del workflow ARMv7, consulta le nostre [Linee Guida per i Contributi](CONTRIBUTING.md) e la [Politica di Sicurezza](SECURITY.md) prima di inviare pull request.

---

## 📜 Privacy e Sicurezza

- **100% Privato:** HomeShield opera rigorosamente sulla tua LAN. Nessuna query DNS, telemetria del dispositivo o cronologia di navigazione viene mai registrata o trasmessa al di fuori del router.
- **Zero Backend Cloud:** La compilazione su cloud viene eseguita in modo pubblico e trasparente tramite GitHub Actions.
- Per i dettagli completi, consulta [PRIVACY.md](PRIVACY.md) e [SECURITY.md](SECURITY.md).

---

## ⚖️ Crediti e Licenza

- Feed delle minacce e liste di blocco pubblicitario forniti da [HaGeZi Multi Blocklists](https://github.com/hagezi/dns-blocklists) e [StevenBlack Hosts](https://github.com/StevenBlack/hosts).
- Analisi dei pacchetti Smart TV ispirata a [CleanYourTV](https://github.com/udhaykumarbala/cleanyourtv-app) di Udhay Kumar Bala.
- Distribuito sotto [Licenza MIT](LICENSE).

## 🧪 Stato del Sito Adblock TurtleCute

- **Il dominio apex** `https://adblock.turtlecute.org/` si risolve correttamente (HTTP 200) tramite GitHub Pages.
- **Il sottodominio WWW** `https://www.adblock.turtlecute.org/` non dispone di alcun record DNS, generando l'errore `ERR_NAME_NOT_RESOLVED`.
- I risultati sono documentati nelle note di indagine riportate sopra.

Questa sezione documenta l'accessibilità attuale della suite di test TurtleCute utilizzata nei passaggi di verifica.
