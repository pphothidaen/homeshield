<div align="center">

<img src="docs/images/banner-3-steps.png" alt="Bannière HomeShield" width="100%" />

# 🛡️ HomeShield
### Cyber-bouclier périphérique autonome et passerelle anti-arnaque pour réseaux domestiques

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
  <b>Protection à l'échelle du réseau contre les escrocs financiers, les faux APK de prêts, le malvertising, les pièges de jeux d'argent et les logiciels espions de Smart TV — directement intégrée aux routeurs haut débit standard, sans matériel supplémentaire.</b>
</p>

[Pourquoi HomeShield ?](#-lépidémie-moderne-de-cybercriminalité--pourquoi-les-bloqueurs-de-publicités-sur-navigateur-échouent) • [4 piliers de sécurité](#-4-piliers-de-sécurité-fondamentaux) • [Comparatif](#-le-comparatif-ultime--homeshield-face-aux-alternatives) • [Avant et après (97 %)](#-vérification-en-conditions-réelles--avant-et-après) • [Architecture](#-architecture) • [Démarrage rapide](#-démarrage-rapide) • [Sources de listes et mises à jour](#-sources-de-renseignements-sur-les-menaces-et-cycle-de-mise-à-jour) • [Playbook et Rollback](docs/PLAYBOOK.md) • [FAQ](docs/FAQ.md) • [Annexe](docs/APPENDIX.md)

<p align="center">
  🌐 <b>Langues / Languages / ภาษา :</b> <a href="README.md">English</a> | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.ko.md">한국어 (Korean)</a> | <a href="README.id.md">Bahasa Indonesia</a> | <a href="README.ms.md">Bahasa Melayu</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.hi.md">हिन्दी (Hindi)</a> | <a href="README.ar.md">العربية (Arabic)</a> | <a href="README.ru.md">Русский (Russian)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.pt.md">Português (Portuguese)</a> | Français (French) | <a href="README.de.md">Deutsch (German)</a> | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a> | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a>
</p>

</div>

---

> [!TIP]
> ### ✨ Points forts — Dernière version `v1.6.0` ([CHANGELOG](CHANGELOG.md))
> * **Boîte Noire Routeur Before+After Résistante aux Coupures (`v1.6.0`) :** Capture la télémétrie brute avant auto-réparation (`/userconfig/hs-blackbox`, 3 journaux complets + 5 historiques `<= 16 KB` Flash) et scelle `AFTER` + `DIFF` après redémarrage manuel ou reprise sur place, avec sauvegarde Axiom Cloud immédiate (`OPEN`+`COMPLETE`), `ROUTER_HEARTBEAT`, `homeshield blackbox` et `homeshield monitor`.
> * **Sans flashage de ROM — Sûr sur le firmware d'origine :** S'exécute directement sur le firmware d'origine du FAI en RAM (`/var/tmp`) avec des fichiers isolés dans `/userconfig/` (ne touche jamais aux partitions du système d'exploitation) ; se désinstalle pour revenir à l'état d'usine en **< 30 secondes** (`PON_6.0` utilise la restauration standard `config.bin` via l'interface Web — voir la [FAQ](docs/FAQ.md)).
> * **Pack de performances pour routeur autonome (`v1.5.x` — vérifié sur le terrain sur ZTE F6107A) :** Fichier hosts compressé double pile (`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, zéro fuite IPv6 AAAA) + `hosts-balanced.txt` (profil équilibré de 175k domaines issu de plus de 552 000 flux complets) + récupération automatique du tas `dnsmasq` (`48 MB`) + réglage VM du noyau (`min_free_kbytes=4096`, `vfs_cache_pressure=150`) réduisant le RSS de `dnsmasq` de **77.7 -> 22.9 MB (-71%)**, le tmpfs `/var` de **59% -> 13% (-79%)**, la Flash `/userconfig` de **77% -> 33% (-57%)** et augmentant `MemAvailable` de **24.7 -> 97.1 MB (+3.9×)**.
> * **Quota de menaces orienté résultats 60/25/5/5/5 et DNS de sécurité couche 2 :** Garantit une protection prioritaire selon la gravité — P0 Arnaques et jeux d'argent Thaïlande/Asie du Sud-Est (60 %), P1 Malwares/Phishing (25 %), P2 Télémétrie Smart TV/IoT (5 %), P3 Contournement anti-DoH/VPN (5 %), P4 Publicités à fort consensus (5 %) + compression de sous-domaines + DNS de sécurité couche 2 en option (`1.1.1.2` + `9.9.9.9` avec bascule FAI, vérifié sur AIS Playbox).
> * **Observabilité 100 % autonome sur routeur et récupération indépendante du transfert LAN :** Expédition directe des incidents Routeur -> Axiom Cloud sans surcoût ROM (démon Rust `560 KB` RSS contre `408 kB` de base, `0 B` d'usure Flash, `TLS_VERIFY=auto`, HTTP 200 E2E vérifié) + moniteur LAN Rust natif 24/7 (`8.6 MB` RSS) + autoréparation `ip_forward=0 -> 1` testée sous chaos en **53.36s** (indépendante du WAN) et récupération en direct du DNAT ZTE Deceive sans redémarrage.
> * **Versions ARMv7 et déploiements sur routeur plus sûrs / Sécurité et gouvernance des releases :** Chaque binaire de release ARMv7 (`statically linked musl`) est signé avec une **signature sans clé Cosign** (Sigstore) et une **provenance de build SLSA Level 3**, avec suppression du repli `admin` codé en dur sur le routeur, workflows à privilèges minimaux et jalons d'approbation Canary obligatoires (l'auto-déploiement CI sans surveillance sur routeur n'est pas recommandé).
> * **Compatibilité PON 7.0 et points forts localisés des versions :** Ajout du protocole Factory Mode V3 (`re_rand=`), d'un simulateur HTTP hors ligne, de la détection d'invites BusyBox et de diagnostics cryptographiques plus clairs (**la validation physique sur matériel PON 7.0 reste en attente**). Les 16 README sont synchronisés avec `CHANGELOG.md`.

| Métrique (ZTE F6107A) | v1.2.0 | v1.5.5 | Amélioration |
| :--- | :---: | :---: | :---: |
| **RAM (RSS) de `dnsmasq`** | 77.7 MB | **22.9 MB** | **-71%** |
| **Utilisation tmpfs `/var`** | 59% | **13%** | **-79%** |
| **Flash `/userconfig`** | 77% | **33%** | **-57%** |
| **`MemAvailable` (RAM libre)** | 24.7 MB | **97.1 MB** | **+3.9×** |

<p align="center">
  <img src="docs/images/poster_en_v155.jpg" alt="Affiche de mise à niveau des performances HomeShield v1.5.5" width="520" />
</p>

---

## 🛑 L'épidémie moderne de cybercriminalité : pourquoi les bloqueurs de publicités sur navigateur échouent

Par le passé, les bloqueurs de publicités n'étaient qu'un simple confort visuel. Aujourd'hui, les annonces malveillantes et les domaines frauduleux se sont transformés en **armes sophistiquées de cybercriminalité financière** :

> ### ⚠️ La menace qui cible les familles et les personnes âgées
> * **Faux APK gouvernementaux et bancaires :** Les escrocs achètent des espaces publicitaires à bas coût sur les grands réseaux publicitaires et les réseaux sociaux, en usurpant l'identité de bureaux fonciers gouvernementaux, de fournisseurs d'électricité ou d'organismes de prêts bancaires à faible taux. Un seul clic accidentel pousse les victimes à télécharger des APK voleurs d'identifiants ou d'accès à distance.
> * **L'angle mort des Webviews intégrées aux applications :** Des millions d'utilisateurs ouvrent des liens malveillants directement dans les **webviews de LINE, Facebook, Messenger et TikTok**. Les extensions de navigateur comme uBlock Origin **ne peuvent pas s'exécuter** dans ces applications.
> * **Smart TV et IoT comme espions non surveillés :** Les téléviseurs connectés, les clés de streaming bon marché et les caméras de sécurité IoT transmettent en continu des données d'analyse comportementale ou risquent d'être détournés au sein de botnets. Il est impossible d'installer un antivirus sur une Smart TV.
> * **Enfants et pièges de jeux d'argent :** Les portails de streaming de dessins animés, d'animes et de jeux sont truffés de fenêtres contextuelles trompeuses redirigeant les enfants vers des sites de paris en ligne, de machines à sous et de contenus pour adultes.

### 🛡️ HomeShield : votre première ligne de défense
**HomeShield** s'attaque à cette épidémie à la racine en transformant les passerelles domestiques et routeurs haut débit standard en un **cyber-bouclier DNS de couche 7** impossible à contourner. Il intercepte et bloque le trafic dangereux pour chaque smartphone, tablette, PC et Smart TV de votre foyer avant même que les paquets malveillants n'atteignent les écrans de votre famille.

---

## 🏛️ 4 piliers de sécurité fondamentaux

<p align="center">
  <img src="docs/images/security-pillars.png" alt="Les 4 piliers de sécurité fondamentaux de HomeShield" width="100%" />
</p>

<table width="100%">
  <tr>
    <td width="50%" valign="top">
      <h3>1. 🛑 Défense anti-arnaque et contre la cybercriminalité financière</h3>
      <ul>
        <li><b>Faux portails bancaires et gouvernementaux :</b> Redirige vers un trou noir (sinkhole) les domaines imitant des sites de phishing et les URL de typosquatting qui copient des institutions officielles.</li>
        <li><b>Bouclier contre le malvertising :</b> Neutralise les réseaux publicitaires trompeurs qui distribuent des APK Android malveillants et des collecteurs d'identifiants.</li>
        <li><b>Déconnexion sans saut (Zero-Hop) :</b> Résout instantanément les domaines malveillants vers <code>0.0.0.0</code> et <code>::</code>, mettant fin aux connexions en &lt; 0,1 ms sans latence de dépassement de délai.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>2. 🔞 Protection de la famille et des enfants</h3>
      <ul>
        <li><b>Bloqueur de jeux d'argent et de machines à sous :</b> Coupe les fenêtres pop-under agressives, les bannières de casinos et les réseaux de jeux d'argent prédateurs.</li>
        <li><b>Navigation sûre sur tous les appareils :</b> Fonctionne automatiquement sur tous les appareils personnels, le Wi-Fi invité et les consoles de jeux sans aucune configuration sur les clients.</li>
        <li><b>Garantie de protection des seniors :</b> Les grands-parents et les parents qui naviguent sur LINE ou Facebook sont protégés en toute transparence, sans aucun réglage requis.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>3. 📱 Bouclier universel de confidentialité pour IoT et appareils</h3>
      <ul>
        <li><b>Intégration CleanYourTV et appareils Android :</b> Désactive la télémétrie intrusive des constructeurs (OEM) et les publicités sponsorisées sur Android/Google TV, smartphones (Xiaomi, Huawei, OPPO, Samsung) et clés de streaming via Wi-Fi sans installer d'application sur l'appareil.</li>
        <li><b>Blocage de télémétrie des caméras IP et enceintes connectées :</b> Empêche les appareils Reolink, Dahua, Hikvision, Amazon Echo, Google Nest et Tuya d'envoyer des données comportementales vers des serveurs cloud.</li>
        <li><b>Bouclier de télémétrie PC Windows/macOS :</b> Bloque les points de terminaison de télémétrie Microsoft et Apple au niveau de la couche DNS, couvrant tous les PC et Mac du LAN sans logiciel client.</li>
        <li><b>Perturbation des C2 et botnets :</b> Empêche les appareils IoT et caméras compromis de communiquer avec les serveurs de commande et contrôle (C2).</li>
        <li><b>Compatibilité décodeur opérateur :</b> Identifie et préserve automatiquement les boîtiers IPTV des opérateurs afin de garantir zéro interruption des diffusions légitimes.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>4. ⚡ Avantage zéro matériel, coût zéro</h3>
      <ul>
        <li><b>Pas besoin de Raspberry Pi :</b> Tourne directement sur votre routeur haut débit existant (économisant plus de 80 $ de matériel et la consommation électrique continue).</li>
        <li><b>Rust ultra-léger :</b> Ne consomme que <code>408 kB de RAM (VmRSS)</code> sur les routeurs ARMv7 double cœur — aucun pic CPU ni latence réseau.</li>
        <li><b>Usure nulle de la Flash (NAND) :</b> Utilise des sommes de contrôle FNV-1a 64 bits en streaming pour éviter les écritures redondantes dans la mémoire Flash du routeur.</li>
      </ul>
    </td>
  </tr>
</table>

---

## 📊 Le comparatif ultime : HomeShield face aux alternatives

| Fonctionnalité / Capacité | HomeShield (Passerelle) | Pi-hole / AdGuard Home | Extensions navigateur (uBlock) | Option payante « Safe Net » du FAI |
| :--- | :---: | :---: | :---: | :---: |
| **Coût matériel supplémentaire** | **0 $ (Routeur existant)** | ❌ 60–100 $ (Raspberry Pi) | 0 $ | 0 $ |
| **Abonnement mensuel récurrent** | **0 $ (Gratuit et Open Source)** | 0 $ | 0 $ | ❌ 2–5 $ / mois |
| **Protège les Smart TV et l'IoT** | **Oui — Tous appareils Android** | Oui | ❌ Impossible | Limité |
| **Protège les Webviews LINE/Facebook** | **Oui (À l'échelle du réseau)** | Oui | ❌ Échoue dans les apps | Partiel |
| **Anti-contournement matériel** | **Oui (iptables/ip6tables)** | ❌ Exige des règles routeur | ❌ Ne contrôle pas l'appareil | ❌ Facile à contourner |
| **Confidentialité et zéro journal DNS** | **100 % privé sur le LAN** | 100 % privé | 100 % privé | ❌ Vend les métadonnées DNS |
| **Empreinte mémoire** | **408 kB (Démon Rust)** | 50–150 MB | 100–300 MB / onglet | Géré dans le cloud |
| **Point de défaillance unique** | **Repli auto vers Shell** | ❌ Carte SD corrompue = Hors ligne | Crash app uniquement | Panne FAI |

---

## ⚡ Comment ça fonctionne

HomeShield opère en trois phases autonomes de niveau opérateur :

<table align="center" width="100%">
  <tr>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-1-deploy.png" alt="Étape 1 : Déploiement en une commande" width="100%" /><br/>
      <b>1. Déploiement en une commande</b><br/>
      <sub>Déploie un démon Rust statique soft-float ARMv7 (<code>445 KB</code>) dans la RAM du routeur, vérifie la santé ABI par contrôles canary et persiste en toute sécurité sur Flash.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-2-autonomous.png" alt="Étape 2 : Synchronisation autonome des menaces" width="100%" /><br/>
      <b>2. Synchronisation autonome des menaces</b><br/>
      <sub>Se synchronise quotidiennement avec le CDN Tier 0 via des contrôles différentiels FNV-1a 64 bits sans usure. S'autorépare en &lt; 5 s si le firmware réécrit <code>/var/tmp/hosts</code>.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-3-toggle.png" alt="Étape 3 : Bascule instantanée" width="100%" /><br/>
      <b>3. Bascule instantanée</b><br/>
      <sub>Basculez entre <code>ACTIVE</code> et <code>PAUSED</code> en une seule commande pour des tests de diagnostic ou pour regarder un flux financé par la publicité sans redémarrer.</sub>
    </td>
  </tr>
</table>

---

## 📊 Vérification en conditions réelles : avant et après

Tests en conditions réelles menés avec la suite indépendante [TurtleCute Ad Blocker Test](https://adblock.turtlecute.org/) (130 serveurs publicitaires, traqueurs analytiques, points de terminaison de télémétrie et fenêtres contextuelles) à l'aide de la fonction **Toggle** sous automatisation de navigateur Chrome via Kapture MCP (re-capturé le 2026-11-26 sur un ZTE F6107A) :

<p align="center">
  <img src="docs/images/verification-score.png" alt="Score de vérification TurtleCute de HomeShield" width="100%" />
</p>

<table align="center" width="100%">
  <tr>
    <th align="center" width="50%">❌ AVANT (PAUSED / Non protégé)</th>
    <th align="center" width="50%">✅ APRÈS (ACTIVE / HomeShield activé)</th>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/before-pause.png" alt="Avant HomeShield : 8 bloqués, score de 6 %" width="100%" /><br/>
      <b>Score : 6 % (8 / 130 bloqués)</b><br/>
      <sub>Plus de 122 traqueurs publicitaires, appels de télémétrie OEM et balises analytiques ont fuité directement sur le réseau.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/after-active.png" alt="Après HomeShield : 126 bloqués, score de 97 %" width="100%" /><br/>
      <b>Score : 97 % (126 / 130 bloqués)</b><br/>
      <sub><b>126 domaines publicitaires et de suivi redirigés vers le sinkhole au niveau du routeur (seulement 4 non bloqués)</b>. Les 4 restants sont des tests uniquement côté navigateur (2 emplacements publicitaires cosmétiques + 2 scripts internes <code>ads.js</code>/<code>pagead.js</code>) invisibles au filtrage DNS.</sub>
    </td>
  </tr>
</table>

> [!NOTE]
> **Pourquoi 97 % est le maximum atteignable au niveau de la couche DNS réseau :** Les sinkholes DNS opèrent au niveau de la résolution de domaines de couche 7. Les éléments qui échouent dans la suite de tests sont des règles CSS cosmétiques de masquage d'éléments et des injections de scripts JavaScript intégrés à la page, qui ne peuvent être masqués que par des extensions de navigateur comme uBlock Origin. Chaque requête publicitaire de niveau réseau a été bloquée sur `0.0.0.0` avec **zéro latence**.

> [!TIP]
> **Synchronisation automatisée des menaces toutes les 24 h avec TurtleCute :** Les [listes de blocage officielles TurtleCute](https://github.com/Turtlecute33/adblocktest) (`d3host.txt` et `d3host.adblock`) sont intégrées directement dans le cycle de build quotidien du CDN Tier 0 de HomeShield (`.github/workflows/compile-blocklist.yml`) ainsi que dans les configurations de repli du routeur (`config/adblock.conf`), garantissant une synchronisation continue et zéro régression face aux points de terminaison de test.

---

## 🏛️ Architecture

HomeShield emploie une **architecture périphérique découplée sans saut (Decoupled, Zero-Hop Edge)**. Le routeur gère l'interception DNS à l'échelle du réseau sans aucun saut supplémentaire, tandis que le nettoyage (debloating) des Smart TV s'exécute comme un utilitaire compagnon indépendant via ADB sur le LAN.

```mermaid
graph TD
    subgraph Tier0["☁️ Périphérie Cloud Tier 0 — GitHub Actions Quotidien"]
        T0A["📥 Récupérer 29 flux en direct
Pub / Arnaque / Thaï-SEA / IoT / PC"]
        T0B["🔄 Dédupliquer 552 000+ → 175k équilibrés
Quota 60/25/5/5/5 + Pack sous-domaines"]
        T0C["🚀 Publier CDN (hosts-balanced.txt)
🔐 ARMv7 musl : Cosign + SLSA L3"]
        T0A --> T0B --> T0C
    end
    Tier0 -.->|"⬇️ Téléchargement HTTP quotidien (86400s)"| Router
    subgraph Router["🌐 Routeur FAI d'origine — Sans flashage ROM (ZTE · Huawei · ASUS · OpenWrt / ARMv7)"]
        subgraph Daemon["⚙️ homeshield-daemon (/var/tmp + /userconfig/)"]
            D1["🦀 Rust 408–560 kB VmRSS
0 B usure Flash (Delta FNV-1a)"]
            D2["🩹 Autoréparation : ip_forward=0→1 (53.36s)
& ZTE Deceive DNAT (Sans redémarrage)"]
            D3["⚡ Récupération auto du tas (48 MB)
& Réglage VM du noyau"]
        end
        subgraph IPTables["🔒 Anti-contournement iptables & ip6tables"]
            IP4["IPv4 : NAT REDIRECT
UDP/TCP 53 → dnsmasq"]
            IP6["IPv6 : FORWARD REJECT
port 53 / 853 (Anti-DoT)"]
        end
        subgraph Dnsmasq["🛡️ dnsmasq double pile compressé (9/ligne, 22.9 MB RSS)"]
            DS1["🚫 Bloqué → 0.0.0.0 & ::
Zéro fuite IPv6 AAAA"]
            DS2["✅ Autorisé → DNS couche 2 en option
1.1.1.2 + 9.9.9.9 (Repli FAI)"]
        end
    end
    subgraph Obs["📡 Observabilité autonome & DVR"]
        AX["☁️ Expéditeur direct Axiom Cloud
(TLS_VERIFY=auto, 0 B Flash)"]
        MON["🖥️ Moniteur LAN Rust natif 24/7
(8.6 MB RSS, Optionnel)"]
    end
    subgraph Clients["📱 Appareils LAN protégés"]
        Mobile["💻 Mobile & PC
iOS · Android · Mac · Windows"]
        SmartTV["📺 Smart TV / IoT / IPTV
Télémétrie bloquée · AIS Playbox sûr"]
    end
    Daemon -->|"🔐 Anti-contournement"| IPTables
    IPTables -->|"↩️ Redirection DNS"| Dnsmasq
    Dnsmasq -->|"Sinkhole / Transfert"| Mobile
    Dnsmasq -->|"Sinkhole / Transfert"| SmartTV
    Daemon -.->|"📤 Incidents DVR"| AX
    MON -.->|"🔍 Sondes LAN"| Router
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
    %% Vue d'ensemble de la hiérarchie de restauration
    subgraph Rollback["🔄 Hiérarchie de restauration à 4 niveaux HomeShield"]
        L1["🟢 Niveau 1 : Restauration douce (Toggle)\nPause instantanée — < 100 ms"]
        L2["🟡 Niveau 2 : Changement de moteur (Rust → Shell)\nBascule sans interruption — < 5 s"]
        L3["🔴 Niveau 3 : Réinitialisation complète de la passerelle\nDésinstallation propre & état d'usine — < 30 s"]
        L4["🔵 Niveau 4 : Restauration Smart TV\nRestauration ADB en 1 clic — < 10 s"]
    end

    %% Détails Niveau 1
    subgraph L1_Detail["🟢 Niveau 1 : Restauration douce instantanée"]
        L1_When["⚡ Quand : L'utilisateur signale un problème sur un site ;\ndéblocage immédiat nécessaire"]
        L1_Action["💻 Action : python3 homeshield.py toggle\n--ip 192.168.1.1"]
        L1_Time["⏱️ Délai : < 1 seconde"]
        L1_Impact["✅ Impact : Repasse le DNS en mode direct\nsans blocage ; le démon reste actif"]
    end

    %% Détails Niveau 2
    subgraph L2_Detail["🟡 Niveau 2 : Restauration par repli de moteur"]
        L2_When["⚡ Quand : Kernel panic du démon ou\navertissement d'architecture"]
        L2_Action["💻 Action : python3 homeshield.py deploy\n--ip 192.168.1.1 --engine shell"]
        L2_Time["⏱️ Délai : < 5 secondes"]
        L2_Impact["✅ Impact : Arrête le binaire Rust, active\nla boucle adblock.sh + watchdog.sh"]
    end

    %% Détails Niveau 3
    subgraph L3_Detail["🔴 Niveau 3 : Restauration complète de la passerelle"]
        L3_When["⚡ Quand : Mise à jour firmware passerelle,\nmaintenance FAI ou suppression définitive"]
        L3_Action["💻 Action : python3 homeshield.py uninstall\n--ip 192.168.1.1"]
        L3_Time["⏱️ Délai : < 30 secondes"]
        L3_Impact["✅ Impact : État d'usine restauré à 100 % ;\naucun fichier résiduel sur la Flash ROM"]
    end

    %% Niveau 3 Manuel d'urgence
    subgraph L3_Manual["🚨 Niveau 3 : Urgence manuelle (Telnet)"]
        M1["1. killall homeshield-daemon\n    watchdog.sh adblock.sh"]
        M2["2. iptables/ip6tables -D\n    purger toutes les règles de redirection DNS"]
        M3["3. Restaurer /var/tmp/hosts.base\n    (repli : 127.0.0.1 localhost)\n    killall -HUP dnsmasq"]
        M4["4. rm -rf /userconfig/homeshield-*\n    /userconfig/adblock.*\n    /userconfig/watchdog.sh\n    /userconfig/whitelist.txt"]
    end

    %% Détails Niveau 4
    subgraph L4_Detail["🔵 Niveau 4 : Restauration Appareil & Smart TV"]
        L4_When["⚡ Quand : Un paquet TV/appareil désactivé\nprovoque un effet indésirable sur l'interface"]
        L4_Action1["🤖 Auto : sh backups/restore_ip_ts.sh"]
        L4_Action2["💻 CLI : cargo run --release --manifest-path rust/Cargo.toml\n-p homeshield-cli -- device restore --target device_ip"]
        L4_Impact["✅ Impact : Réactive tous les paquets\nAndroid désactivés vers leur état d'origine"]
    end

    %% Connexions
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

    %% Styles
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

**Le diagramme d'architecture est également disponible en fichier autonome :** [`docs/architecture.mermaid`](docs/architecture.mermaid)

---

## 🛠️ Démarrage rapide

### 1. Prérequis
- **CLI Rust (recommandé) :** Chaîne d'outils Rust (`cargo`) sur votre poste de gestion (macOS / Linux / Windows)
- **CLI Python (compatibilité héritée) :** Python 3.9+ (`python3 homeshield.py ...`)
- Routeur cible accessible sur le LAN (par défaut : `192.168.1.1`) avec accès Telnet ou Factory Mode

### 2. Déploiement en une commande
Déployez le démon Rust embarqué sur votre routeur :
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- deploy --ip 192.168.1.1 --engine auto
# Ou via l'enveloppe de compatibilité Python :
python3 homeshield.py deploy --ip 192.168.1.1 --engine rust

# ZTE F6107A durci (PON_6.0 / PON_7.0+) ou identifiants Telnet personnalisés :
# (unlock-config utilise par défaut RemoteAccess=0 limité au LAN avec liste blanche RFC1918 et permissions 0600 ; ajoutez --allow-remote-admin uniquement si un accès WAN est requis)
python3 homeshield.py unlock-config --config config.bin --inspect
python3 homeshield.py unlock-config --config config.bin --serial <GPON_SN> --mac <MAC>
# Si Payload Type 5 utilise une clé FAI personnalisée, passez des clés hexadécimales explicites (ou HOMESHIELD_CONFIG_KEY / HOMESHIELD_CONFIG_IV) :
python3 homeshield.py unlock-config --config config.bin --key hex:<64-hex> --iv hex:<32-hex>
# Après avoir restauré config_unlocked.bin via l'interface Web (ports LAN 2-4) :
python3 homeshield.py deploy --ip 192.168.1.1 --no-factory --telnet-user root --telnet-pass admin
# Ou passez des identifiants Factory Mode personnalisés (lorsque PON_7.0 re_rand= Protocol V3 / webFac durci est actif) :
python3 homeshield.py deploy --ip 192.168.1.1 --factory-user <user> --factory-pass <pass>
```
*(HomeShield exécute automatiquement un test Canary en RAM volatile. Si le binaire échoue à la vérification, il rebascule de manière transparente sur le moteur shell POSIX.)*

### 2a. État du déploiement CI/CD
Le dépôt inclut des workflows GitHub Actions pour les tests, les artefacts de build ARMv7, la publication des listes de blocage et une proposition de chemin de déploiement sur routeur. **Le workflow de déploiement sur routeur n'est pas encore validé pour une utilisation en production sans surveillance.** Son test QEMU ne fait actuellement pas échouer le job de manière fiable, son paramètre d'entrée `skip_canary` est inutilisé, et un déclenchement manuel entre également dans le job de release.

Le job de déploiement sur routeur exige en outre un runner auto-hébergé dédié à l'intérieur du LAN (étiquettes `self-hosted`, `linux`, `arm`), des environnements GitHub protégés ainsi que les secrets `ROUTER_IP`, `ROUTER_FACTORY_USER` et `ROUTER_FACTORY_PASS`. Le runner ne doit pas exécuter de code issu de pull requests non fiables. Aucune mise à disposition de runner ni aptitude à la production ne saurait être déduite des seuls fichiers de workflow.

Pour connaître les vérifications locales exactes, les limites des workflows et les garde-fous CI/CD en attente, consultez [CONTRIBUTING.md](CONTRIBUTING.md) et le [document de passation technique](docs/HANDOFF.md). Utilisez [`rust-daemon.yml`](.github/workflows/rust-daemon.yml) uniquement pour les artefacts de build/test ; il ne déploie pas sur un routeur.

### 3. Vérifier l'état en direct
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- status --ip 192.168.1.1
```
*Exemple de sortie :*
```text
Executing 'status' on router 192.168.1.1...
STATUS: ACTIVE
BLOCKED_DOMAINS: 285865
LAST_UPDATE: 2026-11-25 03:06:17
NEXT_UPDATE: IN 0d 23h (autonomous)
ROUTER_AUTONOMY: FULLY_AUTONOMOUS (Rust Daemon PID 10789)
```

### 4. Basculer la protection (Active ⇄ Paused)
Mettez en pause ou reprenez temporairement la protection sans aucune coupure réseau, sans redémarrage du routeur et sans perte de connexions :

<p align="center">
  <img src="docs/images/toggle-feature.png" alt="Fonctionnalité de bascule HomeShield" width="100%" />
</p>

```bash
# Basculer l'état en une seule commande
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- toggle --ip 192.168.1.1
```

**Comment ça fonctionne :**
- **Échange atomique en mémoire :** Échange la table hosts active en RAM volatile (`/var/tmp`) et envoie `SIGHUP` à `dnsmasq`. La bascule s'effectue en `< 100 ms` sans perdre de paquets en cours de transmission.
- **Le démon reste actif :** Le superviseur autonome en arrière-plan et le minuteur de mise à jour de 24 h continuent de fonctionner sans interruption.
- **Vérification diagnostique instantanée :** À l'état `PAUSED`, les requêtes bloquées se résolvent vers leur véritable IP en amont (`142.250.66.110`). À l'état `ACTIVE`, les plus de 175k domaines équilibrés (issus de plus de 552k flux complets) basculent immédiatement vers `0.0.0.0` et `::`.

### 5. Gestion de la liste blanche et contrôles du cycle de vie
Des domaines personnalisés peuvent être ajoutés en liste blanche et la protection peut être démarrée, mise en pause ou vérifiée à tout moment via la CLI Rust ou la CLI Python :
```bash
# Afficher la liste blanche active
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist list --ip 192.168.1.1
# Ou via Python : python3 homeshield.py whitelist --whitelist-action list

# Ajouter un domaine
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist add custom-domain.com --ip 192.168.1.1
# Ou via Python : python3 homeshield.py whitelist --whitelist-action add --domain custom-domain.com

# Supprimer un domaine
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist remove custom-domain.com --ip 192.168.1.1
# Ou via Python : python3 homeshield.py whitelist --whitelist-action remove --domain custom-domain.com

# Contrôles explicites du cycle de vie (démarrer/reprendre, arrêter/mettre en pause, vérifier)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- stop --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- start --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- check --ip 192.168.1.1
```

### 6. Bouclier de télémétrie universel pour appareils et Smart TV (`device` / `tv`)
Fonctionne sur **Android TV, smartphones/tablettes (Xiaomi, Samsung, Huawei, OPPO, Vivo), caméras IP et hubs connectés** — aucune installation d'application requise :
```bash
# 1. Découvrir les TV, téléphones, caméras et appareils IoT depuis le DHCP/ARP du routeur (sondage parallèle)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device discover --ip 192.168.1.1
# Ou alias hérité : cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- tv discover --ip 192.168.1.1

# 2. Analyser les bloatwares et paquets de télémétrie OEM installés sur l'appareil cible
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device analyze --target 192.168.1.50

# 3. Simuler le nettoyage sans rien modifier (Dry Run)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50 --dry-run

# 4. Effectuer un nettoyage sûr (crée un instantané JSON et un script de restauration autonome)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50

# 5. Restaurer l'état d'origine à tout moment
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
# Ou via Python : python3 homeshield.py device --tv-action restore --tv-ip 192.168.1.50
```

---

## 🌐 Sources de renseignements sur les menaces et cycle de mise à jour

HomeShield sélectionne et synchronise **29 flux actifs et vérifiés de renseignements sur les menaces**, couvrant les publicités générales, les arnaques en Thaïlande/Asie du Sud-Est, les pièges de jeux d'argent et la télémétrie OEM native des Smart TV, smartphones, caméras IoT, enceintes connectées et PC Windows/macOS. Toutes les listes sont compilées chaque jour sur GitHub Actions dans une table sinkhole DNS double pile unifiée (`hosts.txt`) et publiées sur le CDN GitHub Pages.

### 🛡️ Taxonomie des flux en amont vérifiés (29 flux actifs)

| Catégorie / Couche | Source en amont et fournisseur | Menaces ciblées bloquées | Fréquence de mise à jour en amont |
| :--- | :--- | :--- | :---: |
| **Anti-pub et traqueurs mondiaux** | • [HaGeZi Multi NORMAL](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Ultimate](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Popup Ads](https://github.com/hagezi/dns-blocklists) | Réseaux publicitaires intersites, pop-unders, balises de télémétrie, traqueurs agressifs | Quotidienne |
| **Arnaques financières et phishing** | • [HaGeZi Fake Domains](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Threat Intelligence Feeds (TIF Mini)](https://github.com/hagezi/dns-blocklists)<br/>• [StevenBlack Fake News & Gambling](https://github.com/StevenBlack/hosts) | Faux portails bancaires, faux APK de prêts gouvernementaux, domaines de typosquatting, vol d'identifiants | Quotidienne |
| **Régional Thaïlande et Asie du Sud-Est** | • [hostsVN (SEA Ads & Gambling)](https://github.com/bigdargon/hostsVN)<br/>• [Thai Adblock List (PhyschicWinter9)](https://github.com/PhyschicWinter9/thai-adblock-list)<br/>• [AdBlock Thai Filters (Ads & NextDNS/ABP)](https://github.com/Faelayis/AdBlock-Thai-Filters) | Popups trompeurs Thaïlande/SEA, portails locaux de jeux d'argent illégaux, traqueurs d'arnaques régionales | Quotidienne |
| **Jeux d'argent et contenus pour adultes** | • [HaGeZi Gambling Medium](https://github.com/hagezi/dns-blocklists)<br/>• StevenBlack Gambling Alternates | Casinos en ligne illégaux, redirections vers des machines à sous, publicités de jeux prédatrices | Quotidienne |
| **IoT universel, Smart TV et OEM mobiles** | • HaGeZi Native Samsung, LG webOS & Roku<br/>• HaGeZi Native Xiaomi, Huawei, OPPO/Realme & Vivo<br/>• HaGeZi Native Amazon (Echo/FireTV) & Apple<br/>• HaGeZi Native TikTok Telemetry | Analyse vocale/de visionnage Smart TV, télémétrie OEM smartphone, balises Alexa/HomePod et IoT | Hebdomadaire / Quotidienne |
| **Télémétrie Windows et bureau** | • [HaGeZi Native Windows & Office](https://github.com/hagezi/dns-blocklists)<br/>• [WindowsSpyBlocker (crazy-max)](https://github.com/crazy-max/WindowsSpyBlocker) | Envois de diagnostics Windows 10/11, balises de télémétrie Microsoft Office et Edge | Hebdomadaire / Quotidienne |
| **Parité avec la suite de test Adblock** | • [TurtleCute d3host.txt](https://github.com/Turtlecute33/adblocktest)<br/>• TurtleCute d3host.adblock | Synchronisation continue avec la suite de référence indépendante TurtleCute à 130 points | Hebdomadaire |
| **Shadowrocket et streaming** | • [Johnshall Shadowrocket Ad Rules](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever)<br/>• [h2y Shadowrocket Top 500 Banlist](https://github.com/h2y/Shadowrocket-ADBlock-Rules)<br/>• [Froggeric NoYouTubeAdsDNS](https://github.com/froggeric/DNS-blocklists) | Serveurs publicitaires de streaming, réseaux publicitaires asiatiques, télémétrie interstitielle mobile | Hebdomadaire |
| **Anti-contournement et défense contre les fuites DoH** | • HaGeZi DoH / VPN / Proxy Bypass<br/>• HomeShield Canary Injections (`use-application-dns.net`, `mask.icloud.com`) | Contournements DNS chiffrés illégitimes, déclencheurs DoH Firefox, fuites Apple Private Relay | Quotidienne |

### 🔄 Fonctionnement des mises à jour et patrons de conception pour la performance

HomeShield assure des mises à jour quotidiennes sans interruption de service, avec une RAM minimale (`408 kB`) et zéro usure inutile de la Flash grâce à des patrons de conception système épurés :

```mermaid
graph TD
    %% Automatisation Cloud Tier 0
    subgraph Tier0["☁️ Automatisation Cloud Tier 0 — Tous les jours à 23:00 UTC / 06:00 ICT Bangkok"]
        GH["🤖 GitHub Actions"]
        Pull["📥 Récupérer 29 flux\nJoinSet concurrent"]
        Dedup["🔄 Dédupliquer 552k+\n→ 175k équilibrés (60/25/5/5/5)"]
        CDN["🚀 Publication CDN\nhosts.txt sur GitHub Pages"]
        GH --> Pull --> Dedup --> CDN
    end

    %% Téléchargement HTTP quotidien
    CDN -.->|"⬇️ Téléchargement HTTP quotidien (86400s)"| Supervisor

    %% Superviseur passerelle haut débit
    subgraph Supervisor["⚙️ Superviseur passerelle haut débit — Démon Rust (Optimisé par patrons de conception)"]
        Step1["🏗️ Étape 1 : Builder + Flyweight\nPré-dimensionner HashSet 300k+ & Arc-Whitelist — 0 clone"]
        Step2["🔐 Étape 2 : Intégrité & FNV-1a\nContrôle delta tampon flux 128 KB → Zéro écriture Flash"]
        Step3["📊 Étape 3 : Cache-Aside & Pool\nFichier annexe domain_count O(1) + tampons String réutilisés"]
        Step4["⚡ Étape 4 : Échange atomique en mémoire\nSIGHUP vers dnsmasq — < 100 ms, zéro paquet perdu"]
        Step1 --> Step2 --> Step3 --> Step4
    end

    %% Styles
    classDef tier0 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef supervisor fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef step fill:#f5f5f5,stroke:#616161,stroke-width:1px,stroke-dasharray: 5 5,color:#212121

    class Tier0 tier0
    class Supervisor supervisor
    class Step1,Step2,Step3,Step4 step
```

**Le diagramme du cycle de mise à jour est également disponible en fichier autonome :** [`docs/update-lifecycle.mermaid`](docs/update-lifecycle.mermaid)

---

### Diagramme de séquence de restauration (Rollback)

```mermaid
sequenceDiagram
    participant User as Administrateur
    participant CLI as homeshield.py / CLI
    participant Router as Routeur passerelle
    participant TV as Smart TV / Appareil

    %% Niveau 1
    User->>CLI: python3 homeshield.py toggle --ip 192.168.1.1
    CLI->>Router: Échange atomique /var/tmp/hosts ← /var/tmp/hosts.base
    CLI->>Router: SIGHUP dnsmasq
    Router-->>User: PAUSED (< 100 ms)

    %% Niveau 2
    User->>CLI: python3 homeshield.py deploy --engine shell
    CLI->>Router: kill homeshield-daemon
    CLI->>Router: Démarrer boucle adblock.sh + watchdog.sh
    Router-->>User: Moteur Shell actif (< 5 s)

    %% Niveau 3 (CLI)
    User->>CLI: python3 homeshield.py uninstall
    CLI->>Router: Tuer processus, purger iptables, restaurer hosts
    CLI->>Router: rm -rf /userconfig/homeshield-*
    Router-->>User: État d'usine (< 30 s)

    %% Niveau 3 (Telnet manuel)
    User->>Router: telnet 192.168.1.1
    User->>Router: killall + iptables -D + restaurer hosts + rm -rf
    Router-->>User: État d'usine

    %% Niveau 4
    User->>CLI: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
    CLI->>TV: ADB: pm enable packages...
    TV-->>User: Tous les paquets restaurés (< 10 s)
```

### Diagramme de séquence de mise à jour

```mermaid
sequenceDiagram
    participant GH as GitHub Actions
    participant CDN as CDN Tier 0 (GitHub Pages)
    participant Daemon as Démon Rust (Routeur)
    participant DNS as dnsmasq

    GH->>GH: Récupérer 29 flux en parallèle (JoinSet)
    GH->>GH: Dédupliquer 552k+ → 175k équilibrés (60/25/5/5/5)
    GH->>GH: Appliquer la liste blanche
    GH->>CDN: Publier hosts.txt sur GitHub Pages

    Daemon->>CDN: HTTP GET quotidien (intervalle 86400s)
    CDN-->>Daemon: hosts.txt + ETag/Last-Modified

    alt Contenu inchangé (correspondance FNV-1a)
        Daemon->>Daemon: Ignorer l'écriture Flash, ignorer le rechargement dnsmasq
    else Contenu modifié
        Daemon->>Daemon: Builder + Flyweight (pré-dimensionner HashSet)
        Daemon->>Daemon: Contrôle d'intégrité + delta en flux FNV-1a
        Daemon->>Daemon: Cache-Aside + Pool (fichier annexe O(1))
        Daemon->>Daemon: Échange atomique en mémoire vers /var/tmp/hosts
        Daemon->>DNS: SIGHUP (rechargement < 100 ms, zéro paquet perdu)
    end
```

#### Comment déclencher une mise à jour manuellement :
```bash
# Via la CLI Rust :
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- update --ip 192.168.1.1

# Via la CLI Python :
python3 homeshield.py update --ip 192.168.1.1
```

---

## 🔒 Sûr par conception

HomeShield suit des principes stricts de sûreté embarquée afin de garantir zéro perturbation de votre connexion Internet haut débit :

| Mécanisme de sécurité | Détails d'implémentation |
| :--- | :--- |
| **Repli à sécurité intégrée (Fail-Closed)** | Si la liste de blocage compilée est corrompue, HomeShield conserve les règles existantes intactes et réessaie proprement au cycle suivant. |
| **Exécution en RAM d'abord** | Les tests binaires, les téléchargements et le filtrage s'effectuent exclusivement en mémoire volatile (`/var/tmp`). La Flash ROM (`/userconfig/`) n'est modifiée qu'après vérification de l'intégrité. |
| **Protection contre la désynchronisation NTP** | Si le routeur redémarre avant la synchronisation horaire NTP (l'horloge revient à 1970), les mises à jour sont différées jusqu'à la synchronisation de l'horloge pour éviter les écritures intempestives d'horodatage. |
| **Bouclier TV sans intervention** | Les décodeurs opérateurs et lecteurs multimédias en streaming sont automatiquement détectés et préservés afin d'éviter d'interrompre les flux TV en direct ou les droits OTT. |

### 🔄 Stratégie de restauration multi-niveaux à sécurité intégrée
Chaque déploiement et modification de configuration est couvert par une hiérarchie automatisée de reprise à 4 niveaux :

| Niveau de restauration | Déclencheur de reprise | Commande / Action | Délai de reprise |
| :---: | :--- | :--- | :---: |
| **Niveau 1** | Faux positif ou visionnage de flux publicitaire | `python3 homeshield.py toggle` | **< 100 ms** |
| **Niveau 2** | Panique d'architecture / binaire | `python3 homeshield.py deploy --engine shell` | **< 5 s** |
| **Niveau 3** | Maintenance passerelle / désinstallation complète | `python3 homeshield.py uninstall` | **< 30 s** |
| **Niveau 4** | Restauration du nettoyage Smart TV | `python3 homeshield.py tv --tv-action restore --tv-ip <tv_ip>` | **< 10 s** |

📖 *Pour les procédures complètes de réponse aux incidents et les manuels d'urgence manuels, consultez le [Plan d'exploitation et de restauration complet](docs/PLAYBOOK.md).*

---

## 📡 Matériel pris en charge et infrastructure réseau

HomeShield prend en charge les équipements réseau embarqués dans quatre grandes catégories matérielles : **terminaux de réseau optique (ONT / ONU)**, **passerelles OpenWrt et communautaires**, **routeurs Wi-Fi grand public et prosumer** et **commutateurs managés de couche 3 / d'accès**.

### 1. Terminaux de réseau optique et modems (GPON / EPON / XGS-PON)
| Constructeur et série | Chipset et architecture | Environnement d'exécution | Compatibilité | Notes de déploiement |
| :--- | :--- | :--- | :---: | :--- |
| **ZTE ZXHN F6107A** | ARMv7 Cortex-A9 Dual-Core (ZXIC) | Linux embarqué / BusyBox / dnsmasq | 🟢 **Note S (10/10)** | Banc de test de référence (`PON_2.0` direct en un clic ; `PON_6.0` via `unlock-config` ; détection `PON_7.0+` `re_rand=` Protocol V3 et ossature Payload Type 4/5 vérifiés via simulateur hors ligne — échantillon `config.bin` `PON_7.0` réel en attente, ou utilisez `--factory-user`/`--factory-pass` / mode Bridge) |
| **ZTE ZXHN F680 / F670L** | ARMv7 Cortex-A9 Dual-Core | Linux embarqué / BusyBox / dnsmasq | 🟢 **Note S (10/10)** | Poignée de main Telnet Factory Mode prise en charge nativement |
| **ZTE ZXHN F6600 / F6600P** | ARMv7 / ARMv8 (mode compat 32 bits) | Linux embarqué Wi-Fi 6 AX3000 | 🟢 **Note A (9/10)** | Passerelle haut débit ; démon natif et repli shell |
| **Huawei EchoLife HG8145V5 / EG8145V5** | HiSilicon SD5115 ARMv7-A | Linux embarqué Huawei V5 | 🟡 **Note B+ (8/10)** | Nécessite le déverrouillage Telnet via l'utilitaire de maintenance ONT |
| **FiberHome HG6821M / HG6245D** | ARMv7 / MIPS32 | BusyBox / dnsmasq | 🟢 **Note A- (8.5/10)** | Pris en charge via le moteur de repli shell POSIX universel |
| **Nokia / Alcatel-Lucent G-240W-C / G-2425G-A** | Broadcom ARMv7-A / MIPS | Passerelle Linux Broadcom | 🟡 **Note B (7.5/10)** | Shell ONT Broadcom ; pris en charge via le moteur POSIX |

### 2. Passerelles embarquées OpenWrt et communautaires
| Plateforme matérielle | Chipset et architecture | Firmware / OS | Compatibilité | Notes de déploiement |
| :--- | :--- | :--- | :---: | :--- |
| **GL.iNet GL-MT3000 (Beryl AX) / GL-AXT1800** | MediaTek MT7981 / Qualcomm IPQ6000 | OpenWrt 21.02 / 23.05 | 🟢 **Note S+ (10/10)** | Binaire Rust musl natif, gestionnaire de paquets opkg, SSH root complet |
| **FriendlyElec NanoPi R2S / R4S / R5S / R6S** | Rockchip RK3328 / RK3399 / RK3568 | OpenWrt / FriendlyWrt / DietPi | 🟢 **Note S+ (10/10)** | Passerelle multi-Gigabit double/triple port ; sinkholing DNS ultra-rapide |
| **Cartes routeurs Raspberry Pi 3B / 4B / CM4** | Broadcom BCM2837 / BCM2711 | OpenWrt / Debian ARM | 🟢 **Note S+ (10/10)** | Prise en charge native complète ; gère des millions de requêtes sans charge |

### 3. Routeurs Wi-Fi grand public et prosumer
| Constructeur et série de modèles | Architecture | Firmware / OS | Compatibilité | Notes de déploiement |
| :--- | :--- | :--- | :---: | :--- |
| **ASUS RT-AX88U / RT-AX86U / RT-AC86U** | Broadcom BCM4906 / BCM4908 (ARMv8/v7) | Asuswrt-Merlin | 🟢 **Note S+ (10/10)** | Intégration native `dnsmasq.postconf`, persistance sur partition JFFS |
| **Ubiquiti EdgeRouter X (ER-X) / ER-4** | MediaTek MT7621 / Cavium Octeon | EdgeOS (basé sur Debian) | 🟢 **Note A (9/10)** | Moteur shell POSIX universel ; redirection NAT iptables |
| **MikroTik hEX / hAP ac² / hAP ax² / RB5009** | ARM32 / ARM64 / MMIPS | RouterOS v7.x / Container | 🟢 **Note A- (8.5/10)** | S'exécute via le paquet Container de RouterOS ou redirection DNS couche 3 |
| **Linksys WRT3200ACM / Netgear R7000 / R7800** | Marvell Armada 385 / Broadcom / Qualcomm | OpenWrt / DD-WRT | 🟢 **Note S (10/10)** | Cœurs ARMv7 Broadcom/Marvell ; exécution native |

### 4. Commutateurs managés de couche 3 et d'accès (Entreprise / Multi-VLAN)
HomeShield s'intègre en toute transparence dans les environnements de commutateurs managés selon trois topologies réseau standard :

| Série de commutateurs | Fonctionnalités prises en charge | Méthode d'intégration | Topologie de déploiement |
| :--- | :--- | :--- | :--- |
| **Cisco Catalyst 3560 / 3750 / 3850 / 9200** | Routage L3, ACL de port, PBR | **Routage basé sur les politiques (PBR)** | Redirige tout le trafic inter-VLAN UDP/TCP `port 53` directement vers l'IP de la passerelle HomeShield |
| **Aruba CX 6100 / 6200 / 2930F** | DHCP Snooping, Option 6, ACL | **Option DHCP 6 et route L3** | Le commutateur distribue l'IP de HomeShield comme serveur DNS principal sur tous les VLAN d'accès |
| **MikroTik CRS3xx / Cloud Router Switch** | Déchargement matériel L3 RouterOS | **Redirection matérielle L3 / NAT de pont** | Redirection DNS déchargée matériellement à débit filaire sur les ports de commutation 10G/1G |
| **Commutateurs Edgecore / Ubiquiti UniFi Pro** | VLAN 802.1Q, relais DHCP | **Relais DHCP / Option 6** | Isole les VLAN IoT, Invité et Bureau avec blocage DNS centralisé des publicités et de la télémétrie |

---

## 💻 Développeurs et contribution

Nous accueillons volontiers les contributions de la communauté, les filtres de TV OEM supplémentaires et les portages matériels !

### Développement local et vérification
```bash
# 1. Exécuter l'ensemble des suites de tests Python et Rust + contrôles de syntaxe/lint shell POSIX
python3 -m pytest tests/ -v
cargo test --manifest-path rust/Cargo.toml --workspace
sh -n scripts/adblock.sh && sh -n scripts/watchdog.sh && shellcheck -s sh scripts/adblock.sh scripts/watchdog.sh

# 2. Formatage strict et analyse statique Rust (0 avertissement clippy)
cd rust && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings

# 3. Compilation croisée ARMv7 optionnelle (nécessite Docker, ou Zig + cargo-zigbuild)
bash rust/build-armv7.sh
```

Pour les commandes de test correspondant à la CI et les détails du workflow ARMv7, consultez nos [directives de contribution](CONTRIBUTING.md) et notre [politique de sécurité](SECURITY.md) avant de soumettre des pull requests.

---

## 📜 Confidentialité et sécurité

- **100 % privé :** HomeShield fonctionne strictement sur votre LAN. Aucune requête DNS, télémétrie d'appareil ou historique de navigation n'est jamais journalisé ni transmis hors du routeur.
- **Zéro backend cloud :** La compilation dans le cloud s'exécute publiquement et en toute transparence via GitHub Actions.
- Pour plus de détails, consultez [PRIVACY.md](PRIVACY.md) et [SECURITY.md](SECURITY.md).

---

## ⚖️ Crédits et licence

- Flux de menaces et listes de blocage publicitaire propulsés par [HaGeZi Multi Blocklists](https://github.com/hagezi/dns-blocklists) et [StevenBlack Hosts](https://github.com/StevenBlack/hosts).
- Analyse des paquets Smart TV inspirée par [CleanYourTV](https://github.com/udhaykumarbala/cleanyourtv-app) d'Udhay Kumar Bala.
- Distribué sous la [licence MIT](LICENSE).

## 🧪 État du site Adblock TurtleCute

- **Le domaine apex** `https://adblock.turtlecute.org/` se résout correctement (HTTP 200) via GitHub Pages.
- **Le sous-domaine WWW** `https://www.adblock.turtlecute.org/` ne possède pas d'enregistrement DNS, ce qui entraîne `ERR_NAME_NOT_RESOLVED`.
- Ces constatations sont documentées dans les notes d'investigation ci-dessus.

Cette section documente l'accessibilité actuelle de la suite de tests TurtleCute utilisée dans les étapes de vérification.
