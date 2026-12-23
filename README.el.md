<div align="center">

<img src="docs/images/banner-3-steps.png" alt="HomeShield Banner" width="100%" />

# 🛡️ HomeShield
### Αυτόνομη Κυβερνοασπίδα Δικτύου & Πύλη Προστασίας κατά της Απάτης για Οικιακά Δίκτυα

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
  <b>Προστασία σε επίπεδο ολόκληρου δικτύου από οικονομικές απάτες, ψεύτικες εφαρμογές δανείων (APK), κακόβουλες διαφημίσεις, παγίδες τζόγου και λογισμικό κατασκοπείας σε Smart TV — εκτελείται απευθείας σε τυπικούς ευρυζωνικούς δρομολογητές χωρίς πρόσθετο εξοπλισμό.</b>
</p>

[Γιατί HomeShield;](#-η-σύγχρονη-επιδημία-κυβερνοεγκλήματος-γιατί-αποτυγχάνουν-τα-adblockers-περιηγητή) • [4 Πυλώνες Ασφαλείας](#-4-βασικοί-πυλώνες-ασφαλείας) • [Σύγκριση](#-η-απόλυτη-σύγκριση-homeshield-έναντι-εναλλακτικών) • [Πριν & Μετά (97%)](#-επαλήθευση-σε-πραγματικές-συνθήκες-πριν--μετά) • [Αρχιτεκτονική](#-αρχιτεκτονική) • [Γρήγορη Εκκίνηση](#-γρήγορη-εκκίνηση) • [Πηγές Blocklist & Ενημερώσεις](#-πηγές-πληροφοριών-απειλών--κύκλος-ζωής-ενημερώσεων) • [Εγχειρίδιο & Επαναφορά](docs/PLAYBOOK.md) • [Συχνές Ερωτήσεις](docs/FAQ.md) • [Παράρτημα](docs/APPENDIX.md)

<p align="center">
  🌐 <b>Γλώσσες / Languages:</b> <a href="README.md">English</a> | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.ko.md">한국어 (Korean)</a> | <a href="README.id.md">Bahasa Indonesia</a> | <a href="README.ms.md">Bahasa Melayu</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.hi.md">हिन्दी (Hindi)</a> | <a href="README.ar.md">العربية (Arabic)</a> | <a href="README.ru.md">Русский (Russian)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | Ελληνικά (Greek) | <a href="README.he.md">עברית (Hebrew)</a> | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a>
</p>

</div>

---

> [!TIP]
> ### ✨ Κύρια Σημεία — Τελευταία Έκδοση `v1.6.1` ([CHANGELOG](CHANGELOG.md))
> * **Μαύρο Κουτί Δρομολογητή Before+After Ανθεκτικό σε Διακοπή Ρεύματος (`v1.6.0`):** Καταγράφει ακατέργαστη τηλεμετρία πριν την αυτο-επιδιόρθωση (`/userconfig/hs-blackbox`, 3 πλήρεις εγγραφές + 5 ιστορικό `<= 16 KB` Flash) και σφραγίζει `AFTER` + `DIFF` μετά από χειροκίνητη επανεκκίνηση ή τοπική ανάκαμψη, με άμεσο αντίγραφο Axiom Cloud (`OPEN`+`COMPLETE`), `ROUTER_HEARTBEAT`, `homeshield blackbox` και `homeshield monitor`.
> * **Χωρίς Flash ROM — Ασφαλές για Stock Firmware:** Εκτελείται απευθείας στο εργοστασιακό firmware του παρόχου (ISP) στη RAM (`/var/tmp`) με απομονωμένα αρχεία στο `/userconfig/` (δεν αγγίζει ποτέ τα διαμερίσματα του λειτουργικού συστήματος)· απεγκαθίσταται επαναφέροντας την εργοστασιακή κατάσταση σε **< 30 δευτερόλεπτα** (το `PON_6.0` χρησιμοποιεί τυπική επαναφορά `config.bin` μέσω Web UI — δείτε [docs/FAQ.md](docs/FAQ.md)).
> * **Πακέτο Απόδοσης Αυτόνομου Δρομολογητή (`v1.5.x` — Επαληθευμένο στο πεδίο σε ZTE F6107A):** Συμπιεσμένα Dual-Stack Hosts (`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, μηδενική διαρροή IPv6 AAAA) + `hosts-balanced.txt` (ισορροπημένο προφίλ 175k από 552.000+ πλήρεις ροές) + Αυτόματη Ανάκτηση Heap του `dnsmasq` (`48 MB`) + Βελτιστοποίηση Kernel VM (`min_free_kbytes=4096`, `vfs_cache_pressure=150`) μείωσαν τη μνήμη RSS του `dnsmasq` από **77.7 -> 22.9 MB (-71%)**, τη χρήση `/var` tmpfs από **59% -> 13% (-79%)**, τη Flash `/userconfig` από **77% -> 33% (-57%)**, και αύξησαν τη διαθέσιμη RAM (`MemAvailable`) από **24.7 -> 97.1 MB (+3.9×)**.
> * **Ποσόστωση Απειλών 60/25/5/5/5 Βάσει Αποτελέσματος & Layer 2 Security DNS:** Εγγυάται προστασία με προτεραιότητα στη σοβαρότητα — P0 Απάτες & Τζόγος Ταϊλάνδης/ΝΑ Ασίας (60%), P1 Κακόβουλο Λογισμικό/Phishing (25%), P2 Τηλεμετρία Smart TV/IoT (5%), P3 Αποτροπή Παράκαμψης DoH/VPN (5%), P4 Διαφημίσεις Υψηλής Συναίνεσης (5%) + συμπίεση υποτομέων (subdomain compression) + προαιρετικό Layer 2 Security DNS (`1.1.1.2` + `9.9.9.9` με εφεδρικό DNS παρόχου, επαληθευμένο σε AIS Playbox).
> * **100% Αυτόνομη Παρατηρησιμότητα Δρομολογητή & Ανεξάρτητη Ανάκτηση Προώθησης LAN:** Άμεση αποστολή συμβάντων από τον Δρομολογητή -> Axiom Cloud χωρίς επιβάρυνση ROM (`560 KB` RSS Rust daemon έναντι `408 kB` βασικής γραμμής πυρήνα, `0 B` φθορά Flash, `TLS_VERIFY=auto`, επαληθευμένο E2E HTTP 200) + εγγενής Rust 24/7 LAN Monitor (`8.6 MB` RSS) + δοκιμασμένη σε συνθήκες χάους αυτο-ίαση `ip_forward=0 -> 1` σε **53.36s** (ανεξάρτητη από WAN) & ζωντανή ανάκτηση ZTE Deceive DNAT χωρίς επανεκκίνηση.
> * **Ασφαλέστερες Εκδόσεις ARMv7 και Εγκαταστάσεις Δρομολογητή / Ασφάλεια και Διακυβέρνηση Εκδόσεων:** Κάθε εκτελέσιμο έκδοσης ARMv7 (`statically linked musl`) υπογράφεται με **υπογραφή χωρίς κλειδί Cosign** (Sigstore) και **προέλευση κατασκευής SLSA Level 3**, με κατάργηση του προεπιλεγμένου κωδικού fallback `admin` στον δρομολογητή, ροές εργασίας ελάχιστων προνομίων και υποχρεωτικές πύλες έγκρισης Canary (δεν συνιστάται η αυτόματη εγκατάσταση σε δρομολογητή μέσω CI χωρίς επίβλεψη).
> * **Συμβατότητα PON 7.0 & Τοπικοποιημένα Σημεία Έκδοσης:** Προστέθηκε το Factory Mode Protocol V3 (`re_rand=`), προσομοιωτής HTTP εκτός σύνδεσης, αντιστοίχιση προτροπής BusyBox και σαφέστερα διαγνωστικά κρυπτογράφησης (**η φυσική επικύρωση σε υλικό PON 7.0 παραμένει σε εκκρεμότητα**). Και τα 16 αρχεία README είναι συγχρονισμένα με το `CHANGELOG.md`.

| Μετρική (ZTE F6107A) | v1.2.0 | v1.5.5 | Βελτίωση |
| :--- | :---: | :---: | :---: |
| **`dnsmasq` RAM (RSS)** | 77.7 MB | **22.9 MB** | **-71%** |
| **Χρήση `/var` tmpfs** | 59% | **13%** | **-79%** |
| **Flash `/userconfig`** | 77% | **33%** | **-57%** |
| **`MemAvailable` (Ελεύθερη RAM)** | 24.7 MB | **97.1 MB** | **+3.9×** |

<p align="center">
  <img src="docs/images/poster_en_v155.jpg" alt="Αφίσα Αναβάθμισης Απόδοσης HomeShield v1.5.5" width="520" />
</p>

---

## 🛑 Η Σύγχρονη Επιδημία Κυβερνοεγκλήματος: Γιατί Αποτυγχάνουν τα Adblockers Περιηγητή

Στο παρελθόν, οι αποκλειστές διαφημίσεων (ad blockers) ήταν απλώς μια πολυτέλεια για οπτική άνεση. Σήμερα, οι κακόβουλες διαφημίσεις και τα επιβλαβή domains έχουν εξελιχθεί σε **εξελιγμένα όπλα οικονομικού κυβερνοεγκλήματος**:

> ### ⚠️ Η Απειλή που Στοχεύει Οικογένειες & Ηλικιωμένους
> * **Ψεύτικα Κρατικά & Τραπεζικά APK:** Οι απατεώνες αγοράζουν φθηνές θέσεις διαφήμισης σε μεγάλα δίκτυα διαφημίσεων και μέσα κοινωνικής δικτύωσης, υποδυόμενοι επίσημες κρατικές υπηρεσίες (όπως κτηματολόγια), παρόχους ηλεκτρικής ενέργειας ή τραπεζικά δάνεια χαμηλού επιτοκίου. Ένα μόνο τυχαίο κλικ εξαπατά τα θύματα ώστε να κατεβάσουν αρχεία APK κλοπής διαπιστευτηρίων ή απομακρυσμένης πρόσβασης.
> * **Το Τυφλό Σημείο των Webview Εντός Εφαρμογών:** Εκατομμύρια χρήστες ανοίγουν κακόβουλους συνδέσμους απευθείας μέσα από τα **webviews των LINE, Facebook, Messenger και TikTok**. Επεκτάσεις περιηγητή όπως το uBlock Origin **δεν μπορούν να εκτελεστούν** μέσα σε αυτές τις εφαρμογές.
> * **Smart TVs & IoT ως Ανεξέλεγκτοι Κατάσκοποι:** Οι Smart TVs, τα φθηνά streaming dongles και οι κάμερες ασφαλείας IoT μεταδίδουν συνεχώς αναλυτικά στοιχεία συμπεριφοράς ή κινδυνεύουν να καταληφθούν και να ενταχθούν σε botnets. Δεν μπορείτε να εγκαταστήσετε λογισμικό antivirus σε μια Smart TV.
> * **Παιδιά & Παγίδες Τζόγου:** Οι πύλες ροής κινουμένων σχεδίων, anime και παιχνιδιών είναι γεμάτες από παραπλανητικά αναδυόμενα παράθυρα που ανακατευθύνουν τα παιδιά σε διαδικτυακό τζόγο, φρουτάκια και περιεχόμενο για ενηλίκους.

### 🛡️ HomeShield: Η Πρώτη σας Γραμμή Άμυνας
Το **HomeShield** λύνει αυτή την επιδημία στη ρίζα της, μετατρέποντας τις τυπικές οικιακές πύλες και τους ευρυζωνικούς δρομολογητές σε μια αδύνατη προς παράκαμψη **Κυβερνοασπίδα DNS Layer 7**. Αναχαιτίζει και απορρίπτει την επικίνδυνη κίνηση για κάθε smartphone, tablet, υπολογιστή και Smart TV στο σπίτι σας πριν φτάσουν τα κακόβουλα πακέτα στις οθόνες της οικογένειάς σας.

---

## 🏛️ 4 Βασικοί Πυλώνες Ασφαλείας

<p align="center">
  <img src="docs/images/security-pillars.png" alt="Οι 4 Βασικοί Πυλώνες Ασφαλείας του HomeShield" width="100%" />
</p>

<table width="100%">
  <tr>
    <td width="50%" valign="top">
      <h3>1. 🛑 Άμυνα κατά της Απάτης & του Οικονομικού Κυβερνοεγκλήματος</h3>
      <ul>
        <li><b>Ψεύτικες Τραπεζικές & Κυβερνητικές Πύλες:</b> Οδηγεί σε sinkhole domains τύπου phishing και διευθύνσεις URL typosquatting που μιμούνται επίσημους οργανισμούς.</li>
        <li><b>Ασπίδα κατά του Malvertising:</b> Εξουδετερώνει παραπλανητικά διαφημιστικά δίκτυα που διανέμουν κακόβουλα Android APK και εργαλεία υποκλοπής διαπιστευτηρίων.</li>
        <li><b>Αποσύνδεση Μηδενικών Αλμάτων (Zero-Hop):</b> Επιλύει τα κακόβουλα domains σε <code>0.0.0.0</code> &amp; <code>::</code> άμεσα, τερματίζοντας τις συνδέσεις σε &lt; 0.1 ms χωρίς καθυστέρηση λήξης χρονικού ορίου (timeout).</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>2. 🔞 Προστασία Οικογένειας & Παιδιών</h3>
      <ul>
        <li><b>Αποκλεισμός Παγίδων Τζόγου & Φρουτακίων:</b> Απορρίπτει επιθετικές διαφημίσεις pop-under, banners διαδικτυακών καζίνο και ληστρικά δίκτυα τυχερών παιχνιδιών.</li>
        <li><b>Ασφαλής Περιήγηση σε Όλες τις Συσκευές:</b> Λειτουργεί αυτόματα σε όλες τις προσωπικές συσκευές, το Wi-Fi επισκεπτών και τις κονσόλες παιχνιδιών χωρίς ρύθμιση σε μεμονωμένους πελάτες.</li>
        <li><b>Εγγύηση Προστασίας Ηλικιωμένων:</b> Οι παππούδες και οι γονείς που περιηγούνται στο LINE ή το Facebook προστατεύονται απρόσκοπτα χωρίς καμία απαίτηση ρύθμισης.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>3. 📱 Καθολική Ασπίδα Ιδιωτικότητας IoT & Συσκευών</h3>
      <ul>
        <li><b>Ενσωμάτωση CleanYourTV & Συσκευών Android:</b> Απενεργοποιεί την παρεμβατική τηλεμετρία OEM και τις χορηγούμενες διαφημίσεις σε Android/Google TVs, smartphones (Xiaomi, Huawei, OPPO, Samsung) και streaming sticks μέσω Wi-Fi χωρίς εγκατάσταση εφαρμογών στη συσκευή.</li>
        <li><b>Αποκλεισμός Τηλεμετρίας IP Καμερών & Έξυπνων Ηχείων:</b> Εμποδίζει συσκευές Reolink, Dahua, Hikvision, Amazon Echo, Google Nest και Tuya από το να διαρρέουν δεδομένα συμπεριφοράς σε cloud διακομιστές.</li>
        <li><b>Ασπίδα Τηλεμετρίας Windows/macOS PC:</b> Αποκλείει τα τερματικά τηλεμετρίας των λειτουργικών συστημάτων Microsoft και Apple στο επίπεδο DNS, καλύπτοντας όλους τους υπολογιστές και Mac στο τοπικό δίκτυο (LAN) χωρίς λογισμικό πελάτη.</li>
        <li><b>Διακοπή C2 & Botnet:</b> Εμποδίζει παραβιασμένες συσκευές IoT και κάμερες από το να επικοινωνούν με διακομιστές Command &amp; Control.</li>
        <li><b>Ασφάλεια για Αποκωδικοποιητές Παρόχου (STB):</b> Αναγνωρίζει και διατηρεί αυτόματα τους αποκωδικοποιητές IPTV των παρόχων, εξασφαλίζοντας μηδενική διακοπή στις νόμιμες μεταδόσεις.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>4. ⚡ Πλεονέκτημα Μηδενικού Υλικού, Μηδενικού Κόστους</h3>
      <ul>
        <li><b>Χωρίς Ανάγκη για Raspberry Pi:</b> Εκτελείται απευθείας στον υπάρχοντα ευρυζωνικό δρομολογητή σας (εξοικονομώντας $80+ σε υλικό και το συνεχές κόστος ηλεκτρικού ρεύματος).</li>
        <li><b>Εξαιρετικά Ελαφρύ Rust:</b> Καταναλώνει μόλις <code>408 kB RAM (VmRSS)</code> σε διπύρηνους δρομολογητές ARMv7 — μηδενικές αιχμές CPU ή καθυστερήσεις δικτύου.</li>
        <li><b>Μηδενική Φθορά Flash (NAND):</b> Χρησιμοποιεί αθροίσματα ελέγχου streaming FNV-1a 64-bit για να παραλείπει περιττές εγγραφές στη μνήμη Flash του δρομολογητή.</li>
      </ul>
    </td>
  </tr>
</table>

---

## 📊 Η Απόλυτη Σύγκριση: HomeShield έναντι Εναλλακτικών

| Χαρακτηριστικό / Δυνατότητα | HomeShield (Πύλη / Gateway) | Pi-hole / AdGuard Home | Επεκτάσεις Περιηγητή (uBlock) | Πληρωμένο Πρόσθετο "Safe Net" Παρόχου |
| :--- | :---: | :---: | :---: | :---: |
| **Κόστος Πρόσθετου Υλικού** | **$0 (Υπάρχων Δρομολογητής)** | ❌ $60–$100 (Raspberry Pi) | $0 | $0 |
| **Επαναλαμβανόμενη Μηνιαία Συνδρομή** | **$0 (Δωρεάν & Ανοιχτού Κώδικα)** | $0 | $0 | ❌ $2–$5 / Μήνα |
| **Προστατεύει Smart TVs & IoT** | **Ναι — Όλες οι Συσκευές Android** | Ναι | ❌ Αδύνατο | Περιορισμένο |
| **Προστατεύει Webviews LINE/Facebook** | **Ναι (Σε όλο το δίκτυο)** | Ναι | ❌ Αποτυγχάνει εντός εφαρμογών | Μερικώς |
| **Αποτροπή Παράκαμψης σε Επίπεδο Υλικού** | **Ναι (iptables/ip6tables)** | ❌ Απαιτεί κανόνες δρομολογητή | ❌ Δεν ελέγχει τη συσκευή | ❌ Εύκολη παράκαμψη |
| **Ιδιωτικότητα & Μηδενική Καταγραφή DNS** | **100% Ιδιωτικό στο LAN** | 100% Ιδιωτικό | 100% Ιδιωτικό | ❌ Πουλά μεταδεδομένα DNS |
| **Αποτύπωμα Μνήμης** | **408 kB (Rust Daemon)** | 50–150 MB | 100–300 MB / Καρτέλα | Διαχείριση στο Cloud |
| **Μοναδικό Σημείο Αστοχίας (SPOF)** | **Αυτόματη Επαναφορά σε Shell** | ❌ Φθορά κάρτας SD = Εκτός σύνδεσης | Μόνο κατάρρευση εφαρμογής | Διακοπή παρόχου (ISP) |

---

## ⚡ Πώς Λειτουργεί

Το HomeShield λειτουργεί σε τρεις αυτόνομες φάσεις επιπέδου τηλεπικοινωνιακού παρόχου:

<table align="center" width="100%">
  <tr>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-1-deploy.png" alt="Βήμα 1: Εγκατάσταση με Μία Εντολή" width="100%" /><br/>
      <b>1. Εγκατάσταση με Μία Εντολή</b><br/>
      <sub>Εγκαθιστά ένα στατικό soft-float ARMv7 Rust daemon (<code>445 KB</code>) στη RAM του δρομολογητή, επαληθεύει την υγεία ABI με ελέγχους canary και αποθηκεύεται με ασφάλεια στη Flash.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-2-autonomous.png" alt="Βήμα 2: Αυτόνομος Συγχρονισμός Απειλών" width="100%" /><br/>
      <b>2. Αυτόνομος Συγχρονισμός Απειλών</b><br/>
      <sub>Συγχρονίζεται καθημερινά με το Tier 0 CDN χρησιμοποιώντας ελέγχους δέλτα FNV-1a 64-bit μηδενικής φθοράς. Αυτο-επιδιορθώνεται σε &lt;5s αν το firmware του δρομολογητή ξαναγράψει το <code>/var/tmp/hosts</code>.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-3-toggle.png" alt="Βήμα 3: Άμεσος Διακόπτης Εναλλαγής" width="100%" /><br/>
      <b>3. Άμεσος Διακόπτης Εναλλαγής</b><br/>
      <sub>Εναλλαγή μεταξύ <code>ACTIVE</code> και <code>PAUSED</code> με μία μόνο εντολή για διαγνωστικές δοκιμές ή προβολή ροών που υποστηρίζονται από διαφημίσεις χωρίς επανεκκίνηση.</sub>
    </td>
  </tr>
</table>

---

## 📊 Επαλήθευση σε Πραγματικές Συνθήκες: Πριν & Μετά

Ζωντανές δοκιμές που πραγματοποιήθηκαν έναντι της ανεξάρτητης σουίτας [TurtleCute Ad Blocker Test suite](https://adblock.turtlecute.org/) (130 διακομιστές διαφημίσεων, ιχνηλάτες αναλυτικών στοιχείων, τερματικά τηλεμετρίας και αναδυόμενα παράθυρα) χρησιμοποιώντας τη λειτουργία **Toggle** υπό αυτοματοποίηση περιηγητή Chrome μέσω Kapture MCP (επαναλήφθηκε η καταγραφή στις 2026-11-26 σε ZTE F6107A):

<p align="center">
  <img src="docs/images/verification-score.png" alt="Βαθμολογία Επαλήθευσης TurtleCute του HomeShield" width="100%" />
</p>

<table align="center" width="100%">
  <tr>
    <th align="center" width="50%">❌ ΠΡΙΝ (PAUSED / Απροστάτευτο)</th>
    <th align="center" width="50%">✅ ΜΕΤΑ (ACTIVE / Ενεργοποιημένο HomeShield)</th>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/before-pause.png" alt="Πριν το HomeShield: 8 Αποκλεισμένα, Βαθμολογία 6%" width="100%" /><br/>
      <b>Βαθμολογία: 6% (8 / 130 Αποκλεισμένα)</b><br/>
      <sub>Πάνω από 122 ιχνηλάτες διαφημίσεων, κλήσεις τηλεμετρίας OEM και beacons αναλυτικών στοιχείων διέρρευσαν απευθείας στο δίκτυο.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/after-active.png" alt="Μετά το HomeShield: 126 Αποκλεισμένα, Βαθμολογία 97%" width="100%" /><br/>
      <b>Βαθμολογία: 97% (126 / 130 Αποκλεισμένα)</b><br/>
      <sub><b>126 domains διαφημίσεων &amp; ιχνηλατών οδηγήθηκαν σε sinkhole στον δρομολογητή (μόνο 4 δεν αποκλείστηκαν)</b>. Τα υπόλοιπα 4 είναι δοκιμές αποκλειστικά σε επίπεδο περιηγητή (2 αισθητικά placeholders διαφημίσεων + 2 first-party σενάρια <code>ads.js</code>/<code>pagead.js</code>) που το φιλτράρισμα DNS δεν μπορεί να δει.</sub>
    </td>
  </tr>
</table>

> [!NOTE]
> **Γιατί το 97% είναι το μέγιστο εφικτό στο επίπεδο DNS δικτύου:** Τα DNS sinkholes λειτουργούν στην επίλυση domains του Layer 7. Τα στοιχεία που αποτυγχάνουν στη σουίτα δοκιμών είναι αισθητικοί κανόνες απόκρυψης στοιχείων CSS και ενσωματωμένα σενάρια JavaScript εντός της σελίδας, τα οποία μπορούν να αποκρυφθούν μόνο από επεκτάσεις περιηγητή όπως το uBlock Origin. Κάθε αίτημα διαφήμισης σε επίπεδο δικτύου αποκλείστηκε στο `0.0.0.0` με **μηδενική καθυστέρηση**.

> [!TIP]
> **Αυτοματοποιημένος 24ωρος Συγχρονισμός Απειλών με το TurtleCute:** Οι επίσημες [λίστες αποκλεισμού TurtleCute](https://github.com/Turtlecute33/adblocktest) (`d3host.txt` & `d3host.adblock`) είναι ενσωματωμένες απευθείας στον ημερήσιο κύκλο κατασκευής Tier 0 CDN του HomeShield (`.github/workflows/compile-blocklist.yml`) και στις εφεδρικές ρυθμίσεις δρομολογητή (`config/adblock.conf`), εξασφαλίζοντας συνεχή συγχρονισμό και μηδενική υποχώρηση έναντι των τερματικών δοκιμών.

---

## 🏛️ Αρχιτεκτονική

Το HomeShield χρησιμοποιεί μια **Αποσυζευγμένη Αρχιτεκτονική Ακμής Μηδενικών Αλμάτων (Decoupled, Zero-Hop Edge Architecture)**. Ο δρομολογητής διαχειρίζεται την αναχαίτιση DNS σε ολόκληρο το δίκτυο με μηδενικά άλματα, ενώ η απομάκρυνση ανεπιθύμητων εφαρμογών (debloating) στις Smart TVs εκτελείται ως ανεξάρτητο βοηθητικό πρόγραμμα μέσω LAN ADB.

```mermaid
graph TD
    subgraph Tier0["☁️ Tier 0 Cloud Edge — Καθημερινά μέσω GitHub Actions"]
        T0A["📥 Λήψη 29 Ζωντανών Ροών
Διαφημίσεις / Απάτες / Thai-SEA / IoT / PC"]
        T0B["🔄 Αποδιπλασιασμός 552,000+ → 175k Ισορροπημένο
Ποσόστωση 60/25/5/5/5 + Συμπίεση Υποτομέων"]
        T0C["🚀 Δημοσίευση CDN (hosts-balanced.txt)
🔐 ARMv7 musl: Cosign + SLSA L3"]
        T0A --> T0B --> T0C
    end
    Tier0 -.->|"⬇️ Καθημερινή Λήψη HTTP (86400s)"| Router
    subgraph Router["🌐 Stock ISP Router — Χωρίς Flash ROM (ZTE · Huawei · ASUS · OpenWrt / ARMv7)"]
        subgraph Daemon["⚙️ homeshield-daemon (/var/tmp + /userconfig/)"]
            D1["🦀 408–560 kB VmRSS Rust
0 B Φθορά Flash (FNV-1a Δέλτα)"]
            D2["🩹 Αυτο-Ίαση: ip_forward=0→1 (53.36s)
& ZTE Deceive DNAT (Χωρίς Επανεκκίνηση)"]
            D3["⚡ Αυτόματη Ανάκτηση Heap (48 MB)
& Βελτιστοποίηση Kernel VM"]
        end
        subgraph IPTables["🔒 Αποτροπή Παράκαμψης iptables & ip6tables"]
            IP4["IPv4: NAT REDIRECT
UDP/TCP 53 → dnsmasq"]
            IP6["IPv6: FORWARD REJECT
θύρα 53 / 853 (Anti-DoT)"]
        end
        subgraph Dnsmasq["🛡️ dnsmasq Dual-Stack Packed (9/γραμμή, 22.9 MB RSS)"]
            DS1["🚫 Αποκλεισμένα → 0.0.0.0 & ::
Μηδενική Διαρροή IPv6 AAAA"]
            DS2["✅ Επιτρεπόμενα → Προαιρετικό Layer 2 DNS
1.1.1.2 + 9.9.9.9 (Εφεδρικό ISP)"]
        end
    end
    subgraph Obs["📡 Αυτόνομη Παρατηρησιμότητα & DVR"]
        AX["☁️ Άμεσος Αποστολέας Axiom Cloud
(TLS_VERIFY=auto, 0 B Flash)"]
        MON["🖥️ Εγγενής Rust 24/7 LAN Monitor
(8.6 MB RSS, Προαιρετικό)"]
    end
    subgraph Clients["📱 Προστατευμένες Συσκευές LAN"]
        Mobile["💻 Κινητά & Υπολογιστές
iOS · Android · Mac · Windows"]
        SmartTV["📺 Smart TV / IoT / IPTV
Τηλεμετρία Αποκλεισμένη · AIS Playbox Ασφαλές"]
    end
    Daemon -->|"🔐 Αποτροπή παράκαμψης"| IPTables
    IPTables -->|"↩️ Ανακατεύθυνση DNS"| Dnsmasq
    Dnsmasq -->|"Sinkhole / Προώθηση"| Mobile
    Dnsmasq -->|"Sinkhole / Προώθηση"| SmartTV
    Daemon -.->|"📤 Συμβάντα DVR"| AX
    MON -.->|"🔍 Έλεγχοι LAN"| Router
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
    %% Επισκόπηση Ιεραρχίας Επαναφοράς (Rollback)
    subgraph Rollback["🔄 Ιεραρχία Επαναφοράς 4 Επιπέδων HomeShield"]
        L1["🟢 Επίπεδο 1: Ήπια Επαναφορά (Toggle)\nΆμεση παύση — < 100 ms"]
        L2["🟡 Επίπεδο 2: Εναλλαγή Μηχανής (Rust → Shell)\nΕφεδρική λειτουργία μηδενικού downtime — < 5 s"]
        L3["🔴 Επίπεδο 3: Πλήρης Επαναφορά Πύλης\nΚαθαρή απεγκατάσταση & εργοστασιακή κατάσταση — < 30 s"]
        L4["🔵 Επίπεδο 4: Επαναφορά Smart TV\nΕπαναφορά ADB με 1 κλικ — < 10 s"]
    end

    %% Λεπτομέρειες Επιπέδου 1
    subgraph L1_Detail["🟢 Επίπεδο 1: Άμεση Ήπια Επαναφορά"]
        L1_When["⚡ Πότε: Ο χρήστης αναφέρει πρόβλημα ιστοτόπου·\nαπαιτείται άμεση άρση αποκλεισμού"]
        L1_Action["💻 Ενέργεια: python3 homeshield.py toggle\n--ip 192.168.1.1"]
        L1_Time["⏱️ Χρόνος: < 1 δευτερόλεπτο"]
        L1_Impact["✅ Αντίκτυπος: Επαναφέρει το DNS σε ελεύθερη διέλευση\nχωρίς αποκλεισμό· το daemon παραμένει ενεργό"]
    end

    %% Λεπτομέρειες Επιπέδου 2
    subgraph L2_Detail["🟡 Επίπεδο 2: Επαναφορά σε Εφεδρική Μηχανή"]
        L2_When["⚡ Πότε: Kernel panic του daemon ή\nπροειδοποίηση αρχιτεκτονικής"]
        L2_Action["💻 Ενέργεια: python3 homeshield.py deploy\n--ip 192.168.1.1 --engine shell"]
        L2_Time["⏱️ Χρόνος: < 5 δευτερόλεπτα"]
        L2_Impact["✅ Αντίκτυπος: Τερματίζει το εκτελέσιμο Rust, ενεργοποιεί\nτον βρόχο adblock.sh + watchdog.sh"]
    end

    %% Λεπτομέρειες Επιπέδου 3
    subgraph L3_Detail["🔴 Επίπεδο 3: Πλήρης Επαναφορά Πύλης"]
        L3_When["⚡ Πότε: Ενημέρωση firmware πύλης,\nσυντήρηση ISP ή μόνιμη αφαίρεση"]
        L3_Action["💻 Ενέργεια: python3 homeshield.py uninstall\n--ip 192.168.1.1"]
        L3_Time["⏱️ Χρόνος: < 30 δευτερόλεπτα"]
        L3_Impact["✅ Αντίκτυπος: 100% επαναφορά εργοστασιακής κατάστασης·\nμηδενικά υπολειπόμενα αρχεία στη Flash ROM"]
    end

    %% Επίπεδο 3 Χειροκίνητη Έκτακτη Ανάγκη
    subgraph L3_Manual["🚨 Επίπεδο 3: Χειροκίνητη Έκτακτη Ανάγκη (Telnet)"]
        M1["1. killall homeshield-daemon\n    watchdog.sh adblock.sh"]
        M2["2. iptables/ip6tables -D\n    εκκαθάριση όλων των κανόνων ανακατεύθυνσης DNS"]
        M3["3. Επαναφορά /var/tmp/hosts.base\n    (εφεδρικό: 127.0.0.1 localhost)\n    killall -HUP dnsmasq"]
        M4["4. rm -rf /userconfig/homeshield-*\n    /userconfig/adblock.*\n    /userconfig/watchdog.sh\n    /userconfig/whitelist.txt"]
    end

    %% Λεπτομέρειες Επιπέδου 4
    subgraph L4_Detail["🔵 Επίπεδο 4: Επαναφορά Συσκευής & Smart TV"]
        L4_When["⚡ Πότε: Αφαιρεμένο πακέτο TV/συσκευής\nπροκαλεί ανεπιθύμητη παρενέργεια στο UI"]
        L4_Action1["🤖 Αυτόματα: sh backups/restore_ip_ts.sh"]
        L4_Action2["💻 CLI: cargo run --release --manifest-path rust/Cargo.toml\n-p homeshield-cli -- device restore --target device_ip"]
        L4_Impact["✅ Αντίκτυπος: Επανενεργοποιεί όλα τα απενεργοποιημένα\nπακέτα Android στην αρχική τους κατάσταση"]
    end

    %% Συνδέσεις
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

    %% Μορφοποίηση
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

**Το διάγραμμα αρχιτεκτονικής είναι επίσης διαθέσιμο ως αυτόνομο αρχείο:** [`docs/architecture.mermaid`](docs/architecture.mermaid)

---

## 🛠️ Γρήγορη Εκκίνηση

### 1. Προαπαιτούμενα
- **Rust CLI (Συνιστάται):** Εργαλειοθήκη Rust (`cargo`) στον σταθμό εργασίας διαχείρισής σας (macOS / Linux / Windows)
- **Python CLI (Συμβατότητα Legacy):** Python 3.9+ (`python3 homeshield.py ...`)
- Ο δρομολογητής-στόχος να είναι προσβάσιμος στο τοπικό δίκτυο LAN (προεπιλογή: `192.168.1.1`) με πρόσβαση Telnet ή Factory Mode

### 2. Εγκατάσταση με Μία Εντολή
Εγκαταστήστε το ενσωματωμένο Rust daemon στον δρομολογητή σας:
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- deploy --ip 192.168.1.1 --engine auto
# Ή μέσω του περιβλήματος συμβατότητας Python:
python3 homeshield.py deploy --ip 192.168.1.1 --engine rust

# Ενισχυμένο ZTE F6107A (PON_6.0 / PON_7.0+) ή προσαρμοσμένα διαπιστευτήρια Telnet:
# (το unlock-config ορίζει από προεπιλογή RemoteAccess=0 μόνο για LAN με λίστα επιτρεπόμενων RFC1918 & δικαιώματα 0600· προσθέστε --allow-remote-admin μόνο αν απαιτείται πρόσβαση WAN)
python3 homeshield.py unlock-config --config config.bin --inspect
python3 homeshield.py unlock-config --config config.bin --serial <GPON_SN> --mac <MAC>
# Αν το Payload Type 5 χρησιμοποιεί προσαρμοσμένο κλειδί παρόχου (ISP), δώστε ρητά δεκαεξαδικά κλειδιά (ή HOMESHIELD_CONFIG_KEY / HOMESHIELD_CONFIG_IV):
python3 homeshield.py unlock-config --config config.bin --key hex:<64-hex> --iv hex:<32-hex>
# Μετά την επαναφορά του config_unlocked.bin μέσω Web UI (θύρες LAN 2-4):
python3 homeshield.py deploy --ip 192.168.1.1 --no-factory --telnet-user root --telnet-pass admin
# Ή δώστε προσαρμοσμένα διαπιστευτήρια Factory Mode (όταν είναι ενεργό το PON_7.0 re_rand= Protocol V3 / hardened webFac):
python3 homeshield.py deploy --ip 192.168.1.1 --factory-user <user> --factory-pass <pass>
```
*(Το HomeShield εκτελεί αυτόματα μια δοκιμή Canary σε πτητική μνήμη RAM. Εάν το εκτελέσιμο αποτύχει στην επαλήθευση, επανέρχεται απρόσκοπτα στη μηχανή POSIX shell.)*

### 2α. Κατάσταση Εγκατάστασης CI/CD
Το αποθετήριο περιλαμβάνει ροές εργασίας GitHub Actions για δοκιμές, artifacts κατασκευής ARMv7, δημοσίευση blocklists και μια προτεινόμενη διαδρομή εγκατάστασης σε δρομολογητή. **Η ροή εργασίας εγκατάστασης στον δρομολογητή δεν έχει ακόμη επικυρωθεί για χρήση παραγωγής χωρίς επίβλεψη.** Η δοκιμή QEMU της προς το παρόν δεν αποτυγχάνει αξιόπιστα την εργασία, η είσοδος `skip_canary` δεν χρησιμοποιείται, και μια χειροκίνητη εκκίνηση εισέρχεται επίσης στην εργασία έκδοσης (release job).

Η εργασία εγκατάστασης δρομολογητή απαιτεί επιπλέον έναν αποκλειστικό self-hosted runner εντός του LAN (ετικέτες `self-hosted`, `linux`, `arm`), προστατευμένα περιβάλλοντα GitHub και τα μυστικά `ROUTER_IP`, `ROUTER_FACTORY_USER` και `ROUTER_FACTORY_PASS`. Ο runner δεν πρέπει να εκτελεί μη αξιόπιστο κώδικα από pull-requests. Καμία παροχή runner ή ετοιμότητα παραγωγής δεν υπονοείται μόνο από τα αρχεία ροής εργασίας.

Για ακριβείς τοπικούς ελέγχους, όρια ροών εργασίας και εκκρεμείς δικλίδες ασφαλείας CI/CD, ανατρέξτε στα [CONTRIBUTING.md](CONTRIBUTING.md) και στο [τεχνικό σημείωμα παράδοσης](docs/HANDOFF.md). Χρησιμοποιήστε το [`rust-daemon.yml`](.github/workflows/rust-daemon.yml) μόνο για artifacts κατασκευής/δοκιμής· δεν εκτελεί εγκατάσταση σε δρομολογητή.

### 3. Έλεγχος Ζωντανής Κατάστασης
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- status --ip 192.168.1.1
```
*Δείγμα Εξόδου:*
```text
Executing 'status' on router 192.168.1.1...
STATUS: ACTIVE
BLOCKED_DOMAINS: 285865
LAST_UPDATE: 2026-11-25 03:06:17
NEXT_UPDATE: IN 0d 23h (autonomous)
ROUTER_AUTONOMY: FULLY_AUTONOMOUS (Rust Daemon PID 10789)
```

### 4. Εναλλαγή Προστασίας (Active ⇄ Paused)
Θέστε προσωρινά σε παύση ή συνεχίστε την προστασία με μηδενικό χρόνο διακοπής δικτύου, μηδενικές επανεκκινήσεις δρομολογητή και μηδενικές αποσυνδέσεις:

<p align="center">
  <img src="docs/images/toggle-feature.png" alt="Λειτουργία Εναλλαγής HomeShield" width="100%" />
</p>

```bash
# Εναλλαγή κατάστασης με μία μόνο εντολή
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- toggle --ip 192.168.1.1
```

**Πώς Λειτουργεί:**
- **Ατομική Εναλλαγή Μνήμης:** Εναλλάσσει τον ενεργό πίνακα hosts στην πτητική RAM (`/var/tmp`) και στέλνει σήμα `SIGHUP` στο `dnsmasq`. Η εναλλαγή διαρκεί `< 100 ms` χωρίς απώλεια πακέτων εν πτήσει.
- **Το Daemon Παραμένει Ενεργό:** Ο αυτόνομος επόπτης παρασκηνίου και ο 24ωρος χρονοδιακόπτης ενημερώσεων συνεχίζουν να εκτελούνται ανεπηρέαστοι.
- **Άμεση Διαγνωστική Επαλήθευση:** Όταν είναι σε κατάσταση `PAUSED`, τα αποκλεισμένα ερωτήματα επιλύονται στην πραγματική τους upstream IP (`142.250.66.110`). Όταν είναι σε κατάσταση `ACTIVE`, και τα 175k+ ισορροπημένα domains (από 552k+ πλήρεις ροές) απορρίπτονται αμέσως στο `0.0.0.0` & `::`.

### 5. Διαχείριση Λίστας Επιτρεπόμενων (Whitelist) & Έλεγχοι Κύκλου Ζωής
Προσαρμοσμένα domains μπορούν να προστεθούν στη λίστα επιτρεπόμενων και η προστασία να ξεκινήσει, να τεθεί σε παύση ή να επαληθευτεί ανά πάσα στιγμή μέσω του Rust CLI ή του Python CLI:
```bash
# Προβολή ενεργής λίστας επιτρεπόμενων
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist list --ip 192.168.1.1
# Ή μέσω Python: python3 homeshield.py whitelist --whitelist-action list

# Προσθήκη ενός domain
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist add custom-domain.com --ip 192.168.1.1
# Ή μέσω Python: python3 homeshield.py whitelist --whitelist-action add --domain custom-domain.com

# Αφαίρεση ενός domain
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist remove custom-domain.com --ip 192.168.1.1
# Ή μέσω Python: python3 homeshield.py whitelist --whitelist-action remove --domain custom-domain.com

# Ρητοί έλεγχοι κύκλου ζωής (έναρξη/συνέχιση, διακοπή/παύση, έλεγχος)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- stop --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- start --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- check --ip 192.168.1.1
```

### 6. Καθολική Ασπίδα Τηλεμετρίας Συσκευών & Smart TV (`device` / `tv`)
Λειτουργεί σε **Android TVs, Smartphones/Tablets (Xiaomi, Samsung, Huawei, OPPO, Vivo), IP Κάμερες και Smart Hubs** — δεν απαιτείται εγκατάσταση εφαρμογής:
```bash
# 1. Ανακάλυψη TVs, Τηλεφώνων, Καμερών & συσκευών IoT από το DHCP/ARP του δρομολογητή (παράλληλη ανίχνευση)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device discover --ip 192.168.1.1
# Ή παλαιότερο ψευδώνυμο: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- tv discover --ip 192.168.1.1

# 2. Ανάλυση εγκατεστημένου bloatware & πακέτων τηλεμετρίας OEM στη συσκευή-στόχο
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device analyze --target 192.168.1.50

# 3. Προσομοίωση καθαρισμού (debloat) χωρίς καμία αλλαγή (Dry Run)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50 --dry-run

# 4. Εκτέλεση ασφαλούς καθαρισμού (δημιουργεί στιγμιότυπο JSON & αυτόνομο σενάριο επαναφοράς)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50

# 5. Επαναφορά στην αρχική κατάσταση ανά πάσα στιγμή
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
# Ή μέσω Python: python3 homeshield.py device --tv-action restore --tv-ip 192.168.1.50
```

---

## 🌐 Πηγές Πληροφοριών Απειλών & Κύκλος Ζωής Ενημερώσεων

Το HomeShield επιμελείται και συγχρονίζει **29 ενεργές, επαληθευμένες upstream ροές πληροφοριών απειλών**, καλύπτοντας γενικές διαφημίσεις, απάτες Ταϊλάνδης/ΝΑ Ασίας, παγίδες τζόγου και εγγενή τηλεμετρία OEM σε Smart TVs, smartphones, κάμερες IoT, έξυπνα ηχεία και υπολογιστές Windows/macOS. Όλες οι λίστες μεταγλωττίζονται καθημερινά στο GitHub Actions σε έναν ενοποιημένο πίνακα dual-stack DNS sinkhole (`hosts.txt`) και δημοσιεύονται στο GitHub Pages CDN.

### 🛡️ Ταξινομία Επαληθευμένων Upstream Ροών (29 Ζωντανές Ροές)

| Κατηγορία / Επίπεδο | Upstream Πηγή & Πάροχος | Στοχευμένες Απειλές που Αποκλείονται | Ρυθμός Ενημέρωσης Upstream |
| :--- | :--- | :--- | :---: |
| **Παγκόσμιο Anti-Ad & Ιχνηλάτες** | • [HaGeZi Multi NORMAL](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Ultimate](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Popup Ads](https://github.com/hagezi/dns-blocklists) | Διαφημιστικά δίκτυα μεταξύ ιστοτόπων, pop-unders, beacons τηλεμετρίας, επιθετικοί ιχνηλάτες | Καθημερινά |
| **Οικονομική Απάτη & Phishing** | • [HaGeZi Fake Domains](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Threat Intelligence Feeds (TIF Mini)](https://github.com/hagezi/dns-blocklists)<br/>• [StevenBlack Fake News & Gambling](https://github.com/StevenBlack/hosts) | Τραπεζικές πύλες phishing, ψεύτικα κρατικά APK δανείων, domains typosquatting, υποκλοπή διαπιστευτηρίων | Καθημερινά |
| **Περιφερειακά Ταϊλάνδης & ΝΑ Ασίας** | • [hostsVN (SEA Ads & Gambling)](https://github.com/bigdargon/hostsVN)<br/>• [Thai Adblock List (PhyschicWinter9)](https://github.com/PhyschicWinter9/thai-adblock-list)<br/>• [AdBlock Thai Filters (Ads & NextDNS/ABP)](https://github.com/Faelayis/AdBlock-Thai-Filters) | Παραπλανητικά αναδυόμενα παράθυρα Ταϊλάνδης & ΝΑ Ασίας, τοπικές παράνομες πύλες τζόγου, περιφερειακοί ιχνηλάτες απάτης | Καθημερινά |
| **Τζόγος & Περιεχόμενο Ενηλίκων** | • [HaGeZi Gambling Medium](https://github.com/hagezi/dns-blocklists)<br/>• StevenBlack Gambling Alternates | Παράνομα διαδικτυακά καζίνο, ανακατευθύνσεις φρουτακίων τζόγου, παραπλανητικές ληστρικές διαφημίσεις παιχνιδιών | Καθημερινά |
| **Καθολικό IoT, Smart TV & Κινητά OEM** | • HaGeZi Native Samsung, LG webOS & Roku<br/>• HaGeZi Native Xiaomi, Huawei, OPPO/Realme & Vivo<br/>• HaGeZi Native Amazon (Echo/FireTV) & Apple<br/>• HaGeZi Native TikTok Telemetry | Αναλυτικά φωνής/θέασης Smart TV, τηλεμετρία OEM σε smartphone, beacons Alexa/HomePod & IoT | Εβδομαδιαία / Καθημερινά |
| **Τηλεμετρία Windows & Επιφάνειας Εργασίας** | • [HaGeZi Native Windows & Office](https://github.com/hagezi/dns-blocklists)<br/>• [WindowsSpyBlocker (crazy-max)](https://github.com/crazy-max/WindowsSpyBlocker) | Μεταφορτώσεις διαγνωστικών Windows 10/11, beacons τηλεμετρίας Microsoft Office & Edge | Εβδομαδιαία / Καθημερινά |
| **Ισοτιμία Σουίτας Δοκιμών Adblock** | • [TurtleCute d3host.txt](https://github.com/Turtlecute33/adblocktest)<br/>• TurtleCute d3host.adblock | Συνεχής συγχρονισμός με την ανεξάρτητη σουίτα αναφοράς 130 τερματικών TurtleCute | Εβδομαδιαία |
| **Shadowrocket & Streaming** | • [Johnshall Shadowrocket Ad Rules](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever)<br/>• [h2y Shadowrocket Top 500 Banlist](https://github.com/h2y/Shadowrocket-ADBlock-Rules)<br/>• [Froggeric NoYouTubeAdsDNS](https://github.com/froggeric/DNS-blocklists) | Διακομιστές διαφημίσεων streaming, ασιατικά διαφημιστικά δίκτυα, παρεμβατική τηλεμετρία κινητών | Εβδομαδιαία |
| **Αποτροπή Παράκαμψης & Άμυνα Διαρροής DoH** | • HaGeZi DoH / VPN / Proxy Bypass<br/>• HomeShield Canary Injections (`use-application-dns.net`, `mask.icloud.com`) | Παρακάμψεις κρυπτογραφημένου DNS, εναύσματα Firefox DoH, διαρροές Apple Private Relay | Καθημερινά |

### 🔄 Πώς Λειτουργούν οι Ενημερώσεις & Μοτίβα Σχεδίασης Απόδοσης

Το HomeShield παρέχει καθημερινές ενημερώσεις με μηδενικό χρόνο διακοπής, ελάχιστη RAM (`408 kB`) και μηδενική περιττή φθορά Flash μέσω καθαρών μοτίβων σχεδίασης συστημάτων:

```mermaid
graph TD
    %% Tier 0 Cloud Automation
    subgraph Tier0["☁️ Αυτοματισμός Cloud Tier 0 — Καθημερινά στις 23:00 UTC / 06:00 ICT Μπανγκόκ"]
        GH["🤖 GitHub Actions"]
        Pull["📥 Λήψη 29 Ροών\nJoinSet Concurrent"]
        Dedup["🔄 Αποδιπλασιασμός 552k+\n→ 175k ισορροπημένο (60/25/5/5/5)"]
        CDN["🚀 Δημοσίευση CDN\nhosts.txt στο GitHub Pages"]
        GH --> Pull --> Dedup --> CDN
    end

    %% Καθημερινή Λήψη HTTP
    CDN -.->|"⬇️ Καθημερινή Λήψη HTTP (86400s)"| Supervisor

    %% Επόπτης Ευρυζωνικής Πύλης
    subgraph Supervisor["⚙️ Επόπτης Ευρυζωνικής Πύλης — Rust Daemon (Βελτιστοποιημένο με Design-Patterns)"]
        Step1["🏗️ Βήμα 1: Builder + Flyweight\nΠρο-διαστασιολόγηση HashSet 300k+ & Arc-Whitelist — 0 clone"]
        Step2["🔐 Βήμα 2: Ακεραιότητα & FNV-1a\nΈλεγχος δέλτα 128 KB streaming buffer → Μηδενική Εγγραφή Flash"]
        Step3["📊 Βήμα 3: Cache-Aside & Pool\nO(1) domain_count sidecar + επαναχρησιμοποιούμενα String buffers"]
        Step4["⚡ Βήμα 4: Ατομική Εναλλαγή Μνήμης\nSIGHUP στο dnsmasq — < 100 ms, μηδενική απώλεια πακέτων"]
        Step1 --> Step2 --> Step3 --> Step4
    end

    %% Μορφοποίηση
    classDef tier0 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef supervisor fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef step fill:#f5f5f5,stroke:#616161,stroke-width:1px,stroke-dasharray: 5 5,color:#212121

    class Tier0 tier0
    class Supervisor supervisor
    class Step1,Step2,Step3,Step4 step
```

**Το διάγραμμα κύκλου ζωής ενημερώσεων είναι επίσης διαθέσιμο ως αυτόνομο αρχείο:** [`docs/update-lifecycle.mermaid`](docs/update-lifecycle.mermaid)

---

### Διάγραμμα Ακολουθίας Επαναφοράς (Rollback)

```mermaid
sequenceDiagram
    participant User as Διαχειριστής
    participant CLI as homeshield.py / CLI
    participant Router as Δρομολογητής Πύλης
    participant TV as Smart TV / Συσκευή

    %% Επίπεδο 1
    User->>CLI: python3 homeshield.py toggle --ip 192.168.1.1
    CLI->>Router: Ατομική εναλλαγή /var/tmp/hosts ← /var/tmp/hosts.base
    CLI->>Router: SIGHUP dnsmasq
    Router-->>User: PAUSED (< 100 ms)

    %% Επίπεδο 2
    User->>CLI: python3 homeshield.py deploy --engine shell
    CLI->>Router: kill homeshield-daemon
    CLI->>Router: Εκκίνηση βρόχου adblock.sh + watchdog.sh
    Router-->>User: Ενεργή μηχανή Shell (< 5 s)

    %% Επίπεδο 3 (CLI)
    User->>CLI: python3 homeshield.py uninstall
    CLI->>Router: Τερματισμός διεργασιών, εκκαθάριση iptables, επαναφορά hosts
    CLI->>Router: rm -rf /userconfig/homeshield-*
    Router-->>User: Εργοστασιακή κατάσταση (< 30 s)

    %% Επίπεδο 3 (Χειροκίνητο Telnet)
    User->>Router: telnet 192.168.1.1
    User->>Router: killall + iptables -D + επαναφορά hosts + rm -rf
    Router-->>User: Εργοστασιακή κατάσταση

    %% Επίπεδο 4
    User->>CLI: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
    CLI->>TV: ADB: pm enable packages...
    TV-->>User: Όλα τα πακέτα επαναφέρθηκαν (< 10 s)
```

### Διάγραμμα Ακολουθίας Ενημέρωσης

```mermaid
sequenceDiagram
    participant GH as GitHub Actions
    participant CDN as Tier 0 CDN (GitHub Pages)
    participant Daemon as Rust Daemon (Δρομολογητής)
    participant DNS as dnsmasq

    GH->>GH: Παράλληλη λήψη 29 ροών (JoinSet)
    GH->>GH: Αποδιπλασιασμός 552k+ → 175k ισορροπημένο (60/25/5/5/5)
    GH->>GH: Εφαρμογή λίστας επιτρεπόμενων (whitelist)
    GH->>CDN: Δημοσίευση hosts.txt στο GitHub Pages

    Daemon->>CDN: Καθημερινό HTTP GET (διάστημα 86400s)
    CDN-->>Daemon: hosts.txt + ETag/Last-Modified

    alt Αμετάβλητο περιεχόμενο (ταύτιση FNV-1a)
        Daemon->>Daemon: Παράλειψη εγγραφής Flash, παράλειψη επαναφόρτωσης dnsmasq
    else Μεταβληθέν περιεχόμενο
        Daemon->>Daemon: Builder + Flyweight (προ-διαστασιολόγηση HashSet)
        Daemon->>Daemon: Έλεγχος ακεραιότητας + FNV-1a streaming δέλτα
        Daemon->>Daemon: Cache-Aside + Pool (O(1) sidecar)
        Daemon->>Daemon: Ατομική εναλλαγή μνήμης στο /var/tmp/hosts
        Daemon->>DNS: SIGHUP (επαναφόρτωση < 100 ms, μηδενική απώλεια πακέτων)
    end
```

#### Πώς να Ενεργοποιήσετε Χειροκίνητα μια Ενημέρωση:
```bash
# Μέσω Rust CLI:
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- update --ip 192.168.1.1

# Μέσω Python CLI:
python3 homeshield.py update --ip 192.168.1.1
```

---

## 🔒 Ασφαλές εκ Σχεδιασμού

Το HomeShield ακολουθεί αυστηρές αρχές ασφαλείας ενσωματωμένων συστημάτων για να εξασφαλίσει μηδενική διακοπή στην ευρυζωνική σας σύνδεση στο διαδίκτυο:

| Μηχανισμός Ασφαλείας | Λεπτομέρειες Υλοποίησης |
| :--- | :--- |
| **Εφεδρεία Fail-Closed** | Εάν η μεταγλωττισμένη λίστα αποκλεισμού είναι κατεστραμμένη, το HomeShield διατηρεί άθικτους τους υπάρχοντες κανόνες και ξαναδοκιμάζει ομαλά στον επόμενο κύκλο. |
| **Εκτέλεση Πρώτα στη RAM** | Οι δοκιμές εκτελέσιμων, οι λήψεις και το φιλτράρισμα γίνονται αποκλειστικά στην πτητική μνήμη (`/var/tmp`). Η Flash ROM (`/userconfig/`) αγγίζεται μόνο μετά από επαληθευμένη ακεραιότητα. |
| **Προστασία Αποσυγχρονισμού NTP** | Εάν ο δρομολογητής επανεκκινήσει πριν από τον συγχρονισμό ώρας NTP (το ρολόι μηδενίζεται στο 1970), οι ενημερώσεις καθυστερούν μέχρι τον συγχρονισμό του ρολογιού για να αποφευχθεί άσκοπη επαναλαμβανόμενη καταγραφή χρονικών σημάνσεων. |
| **Ασπίδα Τηλεόρασης Χωρίς Παρέμβαση** | Οι αποκωδικοποιητές παρόχων (STB) και οι συσκευές ροής πολυμέσων εντοπίζονται και διατηρούνται αυτόματα για να αποτραπεί η διακοπή ζωντανών τηλεοπτικών ροών ή δικαιωμάτων OTT. |

### 🔄 Στρατηγική Επαναφοράς Πολλαπλών Επιπέδων Fail-Safe
Κάθε εγκατάσταση και αλλαγή διαμόρφωσης υποστηρίζεται από μια αυτοματοποιημένη ιεραρχία ανάκτησης 4 επιπέδων:

| Επίπεδο Επαναφοράς | Έναυσμα Ανάκτησης | Εντολή / Ενέργεια | Χρόνος Ανάκτησης |
| :---: | :--- | :--- | :---: |
| **Επίπεδο 1** | Ψευδώς θετικός αποκλεισμός ή προβολή ροής με διαφημίσεις | `python3 homeshield.py toggle` | **< 100 ms** |
| **Επίπεδο 2** | Πανικός αρχιτεκτονικής / εκτελέσιμου | `python3 homeshield.py deploy --engine shell` | **< 5 s** |
| **Επίπεδο 3** | Συντήρηση πύλης / πλήρης απεγκατάσταση | `python3 homeshield.py uninstall` | **< 30 s** |
| **Επίπεδο 4** | Επαναφορά καθαρισμού Smart TV | `python3 homeshield.py tv --tv-action restore --tv-ip <tv_ip>` | **< 10 s** |

📖 *Για αναλυτικά εγχειρίδια αντιμετώπισης συμβάντων και χειροκίνητες διαδικασίες έκτακτης ανάγκης, διαβάστε το πλήρες [Εγχειρίδιο Λειτουργιών & Σχέδιο Επαναφοράς](docs/PLAYBOOK.md).*

---

## 📡 Υποστηριζόμενο Υλικό & Δικτυακή Υποδομή

Το HomeShield υποστηρίζει ενσωματωμένες δικτυακές συσκευές σε τέσσερις κύριες κατηγορίες υλικού: **Οπτικά Τερματικά Δικτύου (ONT / ONU)**, **Πύλες OpenWrt & Κοινότητας**, **Οικιακούς & Επαγγελματικούς Δρομολογητές Wi-Fi**, και **Διαχειριζόμενους Μεταγωγούς Layer 3 / Πρόσβασης**.

### 1. Οπτικά Τερματικά Δικτύου & Μόντεμ (GPON / EPON / XGS-PON)
| Κατασκευαστής & Σειρά | Chipset & Αρχιτεκτονική | Περιβάλλον Εκτέλεσης | Συμβατότητα | Σημειώσεις Εγκατάστασης |
| :--- | :--- | :--- | :---: | :--- |
| **ZTE ZXHN F6107A** | ARMv7 Cortex-A9 Dual-Core (ZXIC) | Embedded Linux / BusyBox / dnsmasq | 🟢 **Βαθμός S (10/10)** | Πεδίο δοκιμών αναφοράς (`PON_2.0` άμεσα με ένα κλικ· `PON_6.0` μέσω `unlock-config`· ανίχνευση `PON_7.0+` `re_rand=` Protocol V3 & σκελετός Payload Type 4/5 επαληθευμένα μέσω προσομοιωτή εκτός σύνδεσης — εκκρεμεί ζωντανό δείγμα `PON_7.0` `config.bin`, ή χρησιμοποιήστε `--factory-user`/`--factory-pass` / Bridge Mode) |
| **ZTE ZXHN F680 / F670L** | ARMv7 Cortex-A9 Dual-Core | Embedded Linux / BusyBox / dnsmasq | 🟢 **Βαθμός S (10/10)** | Η χειραψία Telnet σε Factory Mode υποστηρίζεται εξ αρχής |
| **ZTE ZXHN F6600 / F6600P** | ARMv7 / ARMv8 (λειτουργία συμβατότητας 32-bit) | Wi-Fi 6 AX3000 Embedded Linux | 🟢 **Βαθμός A (9/10)** | Πύλη υψηλής απόδοσης· εγγενές daemon & εφεδρική λειτουργία shell |
| **Huawei EchoLife HG8145V5 / EG8145V5** | HiSilicon SD5115 ARMv7-A | Huawei V5 Embedded Linux | 🟡 **Βαθμός B+ (8/10)** | Απαιτεί ξεκλείδωμα Telnet μέσω του βοηθητικού προγράμματος συντήρησης ONT |
| **FiberHome HG6821M / HG6245D** | ARMv7 / MIPS32 | BusyBox / dnsmasq | 🟢 **Βαθμός A- (8.5/10)** | Υποστηρίζεται μέσω της καθολικής εφεδρικής μηχανής POSIX shell |
| **Nokia / Alcatel-Lucent G-240W-C / G-2425G-A** | Broadcom ARMv7-A / MIPS | Broadcom Linux Gateway | 🟡 **Βαθμός B (7.5/10)** | Broadcom ONT shell· υποστηρίζεται μέσω μηχανής POSIX |

### 2. Ενσωματωμένες Πύλες OpenWrt & Κοινότητας
| Πλατφόρμα Υλικού | Chipset & Αρχιτεκτονική | Firmware / OS | Συμβατότητα | Σημειώσεις Εγκατάστασης |
| :--- | :--- | :--- | :---: | :--- |
| **GL.iNet GL-MT3000 (Beryl AX) / GL-AXT1800** | MediaTek MT7981 / Qualcomm IPQ6000 | OpenWrt 21.02 / 23.05 | 🟢 **Βαθμός S+ (10/10)** | Εγγενές εκτελέσιμο musl Rust, διαχειριστής πακέτων opkg, πλήρης πρόσβαση root SSH |
| **FriendlyElec NanoPi R2S / R4S / R5S / R6S** | Rockchip RK3328 / RK3399 / RK3568 | OpenWrt / FriendlyWrt / DietPi | 🟢 **Βαθμός S+ (10/10)** | Πύλη Multi-Gigabit διπλής/τριπλής θύρας· εξαιρετικά γρήγορο DNS sinkholing |
| **Πλακέτες Δρομολογητή Raspberry Pi 3B / 4B / CM4** | Broadcom BCM2837 / BCM2711 | OpenWrt / Debian ARM | 🟢 **Βαθμός S+ (10/10)** | Πλήρης εγγενής υποστήριξη· διαχειρίζεται εκατομμύρια ερωτήματα με μηδενικό φόρτο |

### 3. Καταναλωτικοί & Προηγμένοι Δρομολογητές Wi-Fi
| Κατασκευαστής & Σειρά Μοντέλων | Αρχιτεκτονική | Firmware / OS | Συμβατότητα | Σημειώσεις Εγκατάστασης |
| :--- | :--- | :--- | :---: | :--- |
| **ASUS RT-AX88U / RT-AX86U / RT-AC86U** | Broadcom BCM4906 / BCM4908 (ARMv8/v7) | Asuswrt-Merlin | 🟢 **Βαθμός S+ (10/10)** | Εγγενής ενσωμάτωση `dnsmasq.postconf`, διατήρηση στο διαμέρισμα JFFS |
| **Ubiquiti EdgeRouter X (ER-X) / ER-4** | MediaTek MT7621 / Cavium Octeon | EdgeOS (βασισμένο σε Debian) | 🟢 **Βαθμός A (9/10)** | Καθολική μηχανή POSIX shell· ανακατεύθυνση iptables NAT |
| **MikroTik hEX / hAP ac² / hAP ax² / RB5009** | ARM32 / ARM64 / MMIPS | RouterOS v7.x / Container | 🟢 **Βαθμός A- (8.5/10)** | Εκτελείται μέσω του πακέτου RouterOS Container ή ανακατεύθυνσης DNS Layer 3 |
| **Linksys WRT3200ACM / Netgear R7000 / R7800** | Marvell Armada 385 / Broadcom / Qualcomm | OpenWrt / DD-WRT | 🟢 **Βαθμός S (10/10)** | Πυρήνες Broadcom/Marvell ARMv7· εγγενής εκτέλεση |

### 4. Διαχειριζόμενοι Μεταγωγείς Layer 3 & Πρόσβασης (Επιχειρήσεις / Multi-VLAN)
Το HomeShield ενσωματώνεται απρόσκοπτα σε περιβάλλοντα διαχειριζόμενων μεταγωγέων (switches) μέσω τριών τυπικών τοπολογιών ανάπτυξης δικτύου:

| Σειρά Μεταγωγέων | Υποστηριζόμενες Δυνατότητες | Μέθοδος Ενσωμάτωσης | Τοπολογία Ανάπτυξης |
| :--- | :--- | :--- | :--- |
| **Cisco Catalyst 3560 / 3750 / 3850 / 9200** | Δρομολόγηση L3, Port ACLs, PBR | **Policy-Based Routing (PBR)** | Ανακατευθύνει όλη την κίνηση UDP/TCP `port 53` μεταξύ VLANs απευθείας στην IP της πύλης HomeShield |
| **Aruba CX 6100 / 6200 / 2930F** | DHCP Snooping, Option 6, ACLs | **DHCP Option 6 & L3 Route** | Ο μεταγωγέας διανέμει την IP του HomeShield ως κύριο διακομιστή DNS σε όλα τα VLANs πρόσβασης |
| **MikroTik CRS3xx / Cloud Router Switch** | RouterOS L3 HW Offloading | **Ανακατεύθυνση L3 HW / Bridge NAT** | Ανακατεύθυνση DNS με επιτάχυνση υλικού σε ταχύτητα καλωδίου στις θύρες μεταγωγέα 10G/1G |
| **Edgecore / Μεταγωγείς Ubiquiti UniFi Pro** | 802.1Q VLANs, DHCP Relay | **DHCP Relay / Option 6** | Απομονώνει τα VLANs IoT, Επισκεπτών και Γραφείου με κεντρικό αποκλεισμό διαφημίσεων/τηλεμετρίας DNS |

---

## 💻 Προγραμματιστές & Συνεισφορά

Καλωσορίζουμε τις συνεισφορές της κοινότητας, επιπλέον φίλτρα OEM για τηλεοράσεις και προσαρμογές σε νέο υλικό!

### Τοπική Ανάπτυξη & Επαλήθευση
```bash
# 1. Εκτέλεση πλήρων σουιτών δοκιμών Python & Rust + έλεγχοι σύνταξης/lint POSIX shell
python3 -m pytest tests/ -v
cargo test --manifest-path rust/Cargo.toml --workspace
sh -n scripts/adblock.sh && sh -n scripts/watchdog.sh && shellcheck -s sh scripts/adblock.sh scripts/watchdog.sh

# 2. Αυστηρή μορφοποίηση Rust & στατική ανάλυση (0 προειδοποιήσεις clippy)
cd rust && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings

# 3. Προαιρετική διασταυρούμενη μεταγλώττιση ARMv7 (απαιτεί Docker, ή Zig + cargo-zigbuild)
bash rust/build-armv7.sh
```

Για τις εντολές δοκιμών που ταιριάζουν με το CI και τις λεπτομέρειες της ροής εργασίας ARMv7, συμβουλευτείτε τις [Οδηγίες Συνεισφοράς](CONTRIBUTING.md) και την [Πολιτική Ασφαλείας](SECURITY.md) πριν υποβάλετε pull requests.

---

## 📜 Ιδιωτικότητα & Ασφάλεια

- **100% Ιδιωτικό:** Το HomeShield λειτουργεί αυστηρά στο τοπικό σας δίκτυο (LAN). Κανένα ερώτημα DNS, τηλεμετρία συσκευής ή ιστορικό περιήγησης δεν καταγράφεται ή μεταδίδεται ποτέ εκτός του δρομολογητή.
- **Μηδενικά Υποσυστήματα Cloud (Backends):** Η μεταγλώττιση στο cloud εκτελείται δημόσια και με διαφάνεια μέσω του GitHub Actions.
- Για πλήρεις λεπτομέρειες, ανατρέξτε στα [PRIVACY.md](PRIVACY.md) και [SECURITY.md](SECURITY.md).

---

## ⚖️ Μνεία & Άδεια Χρήσης

- Οι ροές απειλών και οι λίστες αποκλεισμού διαφημίσεων τροφοδοτούνται από τα [HaGeZi Multi Blocklists](https://github.com/hagezi/dns-blocklists) και [StevenBlack Hosts](https://github.com/StevenBlack/hosts).
- Η ανάλυση πακέτων Smart TV είναι εμπνευσμένη από το [CleanYourTV](https://github.com/udhaykumarbala/cleanyourtv-app) του Udhay Kumar Bala.
- Αδειοδοτείται υπό την [Άδεια MIT](LICENSE).

## 🧪 Κατάσταση Ιστοτόπου Adblock TurtleCute

- Το **Apex domain** `https://adblock.turtlecute.org/` επιλύεται σωστά (HTTP 200) μέσω GitHub Pages.
- Ο **υποτομέας WWW** `https://www.adblock.turtlecute.org/` δεν διαθέτει εγγραφή DNS, με αποτέλεσμα το σφάλμα `ERR_NAME_NOT_RESOLVED`.
- Τα ευρήματα τεκμηριώνονται στις παραπάνω σημειώσεις διερεύνησης.

Αυτή η ενότητα τεκμηριώνει την τρέχουσα προσβασιμότητα της σουίτας δοκιμών TurtleCute που χρησιμοποιήθηκε στα βήματα επαλήθευσης.
