<div align="center">

<img src="docs/images/banner-3-steps.png" alt="באנר HomeShield" width="100%" />

# 🛡️ HomeShield
### מגן סייבר אוטונומי בקצה הרשת ושער נגד הונאות לרשתות ביתיות

[![גרסה](https://img.shields.io/badge/version-v1.6.0-blue.svg?style=flat-square)](CHANGELOG.md)
[![Rust](https://img.shields.io/badge/rust-embedded_armv7-orange.svg?style=flat-square&logo=rust)](rust/)
[![איומים שנחסמו](https://img.shields.io/badge/threats_blocked-552%2C000+-brightgreen.svg?style=flat-square)](https://pphothidaen.github.io/homeshield/hosts.txt)
[![זיכרון](https://img.shields.io/badge/RAM_RSS-408_kB-success.svg?style=flat-square)](rust/crates/daemon/)
[![בלאי Flash](https://img.shields.io/badge/Flash_Wear-Zero--Wear_Delta-purple.svg?style=flat-square)](rust/crates/daemon/src/engine.rs)
[![שחזור](https://img.shields.io/badge/Rollback-4--Tier_Fail--Safe-red.svg?style=flat-square)](docs/PLAYBOOK.md)
[![רישיון](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](LICENSE)
[![קושחת יצרן](https://img.shields.io/badge/Stock_Firmware-No_Flash_ROM-teal.svg?style=flat-square)](docs/FAQ.md)
[![רשימות חסימה](https://img.shields.io/badge/blocklists-29_live_feeds-brightgreen.svg?style=flat-square)](config/adblock.conf)

<p align="center">
  <b>הגנה כלל-רשתית מפני נוכלים פיננסיים, קובצי APK מזויפים של הלוואות, פרסומות זדוניות (Malvertising), מלכודות הימורים ותוכנות ריגול בטלוויזיות חכמות — הפועלת ישירות בתוך נתבי פס רחב סטנדרטיים ללא חומרה נוספת.</b>
</p>

[למה HomeShield?](#-מגפת-פשיעת-הסייבר-המודרנית-מדוע-חוסמי-פרסומות-בדפדפן-נכשלים) • [4 עמודי התווך](#-4-עמודי-התווך-המרכזיים-לאבטחה) • [השוואה](#-ההשוואה-האולטימטיבית-homeshield-מול-חלופות) • [לפני ואחרי (97%)](#-אימות-בעולם-האמיתי-לפני-ואחרי) • [ארכיטקטורה](#-ארכיטקטורה) • [התחלה מהירה](#-התחלה-מהירה) • [מקורות ועדכונים](#-מקורות-מודיעין-איומים-ומחזור-חיי-העדכונים) • [מדריך תפעול ושחזור](docs/PLAYBOOK.md) • [שאלות נפוצות](docs/FAQ.md) • [נספח](docs/APPENDIX.md)

<p align="center">
  🌐 <b>שפות / Languages / 语言 / ภาษา:</b> <a href="README.md">English</a> | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.ko.md">한국어 (Korean)</a> | <a href="README.id.md">Bahasa Indonesia</a> | <a href="README.ms.md">Bahasa Melayu</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.hi.md">हिन्दी (Hindi)</a> | <a href="README.ar.md">العربية (Arabic)</a> | <a href="README.ru.md">Русский (Russian)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | עברית (Hebrew) | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a>
</p>

</div>

---

> [!TIP]
> ### ✨ דגשים עיקריים — גרסה אחרונה `v1.6.0` ([CHANGELOG](CHANGELOG.md))
> * **קופסה שחורה Before+After עמידה להפסקת חשמל (`v1.6.0`):** שומרת טלמטריה גולמית לפני תיקון עצמי (`/userconfig/hs-blackbox`, 3 רשומות מלאות + 5 היסטוריה `<= 16 KB` Flash) וחותמת `AFTER` + `DIFF` לאחר אתחול ידני או התאוששות מקומית, עם גיבוי מיידי ל-Axiom Cloud (`OPEN`+`COMPLETE`), `ROUTER_HEARTBEAT`, קורא `homeshield blackbox` ו-`homeshield monitor`.
> * **ללא צריבת ROM — בטוח לקושחת היצרן (Stock Firmware):** פועל ישירות על קושחת היצרן של ספק האינטרנט בזיכרון ה-RAM (`/var/tmp`) עם קבצים מבודדים בתיקיית `/userconfig/` (לעולם אינו נוגע במחיצות מערכת ההפעלה); הסרה מלאה וחזרה למצב יצרן תוך **פחות מ-30 שניות** (`PON_6.0` משתמש בשחזור `config.bin` תקני דרך ממשק ה-Web — ראו [שאלות נפוצות](docs/FAQ.md)).
> * **חבילת ביצועים לנתב עצמאי (`v1.5.x` — אומת בשטח על ZTE F6107A):** קובץ Hosts דחוס דו-ערוצי (`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, אפס דליפות IPv6 AAAA) + `hosts-balanced.txt` (פרופיל מאוזן של 175 אלף רשומות מתוך 552,000+ מקורות מלאים) + שחרור זיכרון אוטומטי של `dnsmasq` (`48 MB`) + כוונון Kernel VM (`min_free_kbytes=4096`, `vfs_cache_pressure=150`) הפחיתו את צריכת ה-RSS של `dnsmasq` מ-**77.7 ל-22.9 MB (-71%)**, את השימוש ב-`/var` tmpfs מ-**59% ל-13% (-79%)**, את ניצולת ה-Flash ב-`/userconfig` מ-**77% ל-33% (-57%)**, והגדילו את `MemAvailable` מ-**24.7 ל-97.1 MB (+3.9×)**.
> * **מכסת איומים ממוקדת-תוצאה 60/25/5/5/5 ו-DNS אבטחה בשכבה 2:** מבטיח הגנה לפי סדר חומרה — P0 הונאות והימורים בתאילנד/דרום-מזרח אסיה (60%), P1 נוזקות ופישינג (25%), P2 טלמטריה של טלוויזיות חכמות ו-IoT (5%), P3 מניעת עקיפת DoH/VPN (5%), P4 פרסומות בקונצנזוס גבוה (5%) + דחיסת תת-דומיינים + DNS אבטחה אופציונלי בשכבה 2 (`1.1.1.2` + `9.9.9.9` עם גיבוי ספק אינטרנט, אומת עם AIS Playbox).
> * **ניטור עצמאי 100% של הנתב והתאוששות עצמאית של העברת LAN:** שליחת אירועים ישירה מהנתב אל Axiom Cloud ללא תקורת ROM (שירות Rust בצריכת `560 KB` RSS לעומת בסיס ליבה של `408 kB`, `0 B` בלאי Flash, `TLS_VERIFY=auto`, אומת E2E עם HTTP 200) + ניטור LAN מקומי 24/7 ב-Rust (`8.6 MB` RSS) + ריפוי עצמי שנבדק בבדיקות כאוס עבור `ip_forward=0 -> 1` תוך **53.36 שניות** (ללא תלות ב-WAN) והתאוששות חיה של ZTE Deceive DNAT ללא אתחול מחדש.
> * **מהדורות ARMv7 ופריסות נתבים בטוחות יותר / אבטחת מהדורות וממשל:** כל קובץ הרצה של ARMv7 (`statically linked musl`) חתום באמצעות **חתימה ללא מפתח של Cosign** (Sigstore) ו-**SLSA Level 3 build provenance**, תוך הסרת ברירת המחדל הקשיחה של `admin` בנתב, תהליכי עבודה בהרשאות מינימליות (least-privilege), ושערי אישור Canary מחייבים (פריסה אוטומטית לנתב ללא השגחה מ-CI אינה מומלצת).
> * **תאימות PON 7.0 ותרגום דגשי הגרסה:** נוספו Factory Mode Protocol V3 (`re_rand=`), סימולטור HTTP לא מקוון, התאמת שורת פקודה של BusyBox, ואבחון הצפנה ברור יותר (**אימות חומרה פיזי על PON 7.0 עדיין ממתין לביצוע**). כל 16 קובצי ה-README מסונכרנים עם `CHANGELOG.md`.

| מדד (ZTE F6107A) | v1.2.0 | v1.5.5 | שיפור |
| :--- | :---: | :---: | :---: |
| **זיכרון `dnsmasq` (RSS)** | 77.7 MB | **22.9 MB** | **-71%** |
| **ניצולת `/var` tmpfs** | 59% | **13%** | **-79%** |
| **שטח Flash ב-`/userconfig`** | 77% | **33%** | **-57%** |
| **`MemAvailable` (RAM פנוי)** | 24.7 MB | **97.1 MB** | **+3.9×** |

<p align="center">
  <img src="docs/images/poster_en_v155.jpg" alt="כרזת שדרוג הביצועים של HomeShield v1.5.5" width="520" />
</p>

---

## 🛑 מגפת פשיעת הסייבר המודרנית: מדוע חוסמי פרסומות בדפדפן נכשלים

בעבר, חוסמי פרסומות היו מותרות לנוחות חזותית בלבד. כיום, פרסומות זדוניות ודומיינים עוינים התפתחו ל**כלי נשק מתוחכמים לפשיעת סייבר פיננסית**:

> ### ⚠️ האיום המכוון למשפחות ולאוכלוסייה המבוגרת
> * **קובצי APK מזויפים של גופים ממשלתיים ובנקים:** נוכלים רוכשים שטחי פרסום זולים ברשתות פרסום מרכזיות וברשתות חברתיות, תוך התחזות ללשכות מקרקעין ממשלתיות, חברות חשמל או בנקים המציעים הלוואות בריבית נמוכה. לחיצה מקרית אחת מובילה את הקורבנות להורדת קובצי APK לגניבת פרטי הזדהות או להשתלטות מרחוק.
> * **הנקודה העיוורת של Webview בתוך אפליקציות:** מיליוני משתמשים פותחים קישורים זדוניים ישירות בתוך **דפדפנים פנימיים (Webviews) של LINE, Facebook, Messenger ו-TikTok**. תוספי דפדפן כמו uBlock Origin **אינם יכולים לפעול** בתוך אפליקציות אלו.
> * **טלוויזיות חכמות ומכשירי IoT כמרגלים ללא פיקוח:** טלוויזיות חכמות, דונגלים זולים להזרמת מדיה ומצלמות אבטחה מסוג IoT משדרים באופן רציף נתוני אנליטיקה התנהגותית או חשופים להשתלטות לבוטנטים. לא ניתן להתקין תוכנת אנטי-וירוס על טלוויזיה חכמה.
> * **ילדים ומלכודות הימורים:** אתרי צפייה בסרטים מצוירים, אנימה ומשחקים מלאים בחלונות קופצים מטעים המפנים ילדים לאתרי הימורים מקוונים, מכונות מזל ותוכן למבוגרים.

### 🛡️ HomeShield: קו ההגנה הראשון שלך
**HomeShield** פותר את המגפה הזו מהשורש על ידי הפיכת שערי גישה ביתיים ונתבי פס רחב רגילים ל**מגן סייבר DNS בשכבה 7 (Layer 7)** שלא ניתן לעקוף. המערכת מיירטת ובולמת תעבורה מסוכנת עבור כל סמארטפון, טאבלט, מחשב וטלוויזיה חכמה בבית, לפני שמנות המידע הזדוניות מגיעות למסכי המשפחה.

---

## 🏛️ 4 עמודי התווך המרכזיים לאבטחה

<p align="center">
  <img src="docs/images/security-pillars.png" alt="4 עמודי התווך המרכזיים לאבטחה של HomeShield" width="100%" />
</p>

<table width="100%">
  <tr>
    <td width="50%" valign="top">
      <h3>1. 🛑 הגנה נגד הונאות ופשיעת סייבר פיננסית</h3>
      <ul>
        <li><b>אתרי בנקים וממשלה מזויפים:</b> מפנה לבור שחור (Sinkhole) דומיינים המתחזים לאתרי פישינג וכתובות Typosquatting המחקות מוסדות רשמיים.</li>
        <li><b>מגן מפני פרסומות זדוניות (Malvertising):</b> מנטרל רשתות פרסום מטעות המפיצות קובצי APK זדוניים ל-Android וגונבות פרטי גישה.</li>
        <li><b>ניתוק Zero-Hop מיידי:</b> מפענח דומיינים זדוניים אל <code>0.0.0.0</code> ו-<code>::</code> באופן מיידי, ומסיים חיבורים בפחות מ-0.1 אלפיות השנייה ללא השהיית Timeout.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>2. 🔞 הגנה על המשפחה והילדים</h3>
      <ul>
        <li><b>חסימת מלכודות הימורים ומכונות מזל:</b> חוסם פרסומות Pop-under אגרסיביות, באנרים של בתי קזינו ורשתות הימורים נצלניות.</li>
        <li><b>גלישה בטוחה בכל המכשירים:</b> פועל אוטומטית על כל המכשירים האישיים, רשת האורחים (Wi-Fi) וקונסולות המשחקים ללא צורך בהגדרת כל מכשיר בנפרד.</li>
        <li><b>הגנה מובטחת למבוגרים:</b> סבים, סבתות והורים הגולשים ב-LINE או ב-Facebook מוגנים באופן חלק וללא שום צורך בהגדרה מצדם.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>3. 📱 מגן פרטיות אוניברסלי למכשירי IoT וקצה</h3>
      <ul>
        <li><b>אינטגרציית CleanYourTV ומכשירי Android:</b> משבית טלמטריה פולשנית של יצרנים (OEM) ופרסומות ממומנות ב-Android/Google TV, סמארטפונים (Xiaomi, Huawei, OPPO, Samsung) ומכשירי סטרימינג דרך ה-Wi-Fi, ללא התקנת אפליקציות על המכשיר.</li>
        <li><b>חסימת טלמטריה של מצלמות IP ורמקולים חכמים:</b> עוצר דליפת נתוני התנהגות לשרתי ענן ממכשירי Reolink, Dahua, Hikvision, Amazon Echo, Google Nest ו-Tuya.</li>
        <li><b>מגן טלמטריה למחשבי Windows/macOS:</b> חוסם נקודות קצה של טלמטריית מערכת ההפעלה של Microsoft ו-Apple בשכבת ה-DNS, ומכסה את כל מחשבי ה-PC וה-Mac ברשת המקומית ללא תוכנת לקוח.</li>
        <li><b>שיבוש C2 ובוטנטים:</b> מונע ממכשירי IoT ומצלמות שנפרצו לתקשר עם שרתי שליטה ובקרה (Command &amp; Control).</li>
        <li><b>שמירה על ממירי ספקיות (Operator Set-Top Safe):</b> מזהה אוטומטית ממירי IPTV של ספקיות תקשורת ושומר עליהם כדי להבטיח שידורים תקינים ללא הפרעה.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>4. ⚡ יתרון אפס-חומרה ואפס-עלות</h3>
      <ul>
        <li><b>ללא צורך ב-Raspberry Pi:</b> פועל ישירות על נתב הפס הרחב הקיים שלך (חוסך $80+ בחומרה וצריכת חשמל שוטפת).</li>
        <li><b>Rust קל משקל במיוחד:</b> צורך רק <code>408 kB RAM (VmRSS)</code> בנתבי ARMv7 דו-ליבתיים — אפס קפיצות מעבד או השהיות רשת.</li>
        <li><b>אפס בלאי Flash (NAND):</b> משתמש בבדיקות זרימה FNV-1a 64-bit כדי לדלג על כתיבות מיותרות לזיכרון ה-Flash של הנתב.</li>
      </ul>
    </td>
  </tr>
</table>

---

## 📊 ההשוואה האולטימטיבית: HomeShield מול חלופות

| תכונה / יכולת | HomeShield (שער הרשת) | Pi-hole / AdGuard Home | תוספי דפדפן (uBlock) | שירות "רשת בטוחה" בתשלום של הספק |
| :--- | :---: | :---: | :---: | :---: |
| **עלות חומרה נוספת** | **$0 (נתב קיים)** | ❌ $60–$100 (Raspberry Pi) | $0 | $0 |
| **מנוי חודשי קבוע** | **$0 (חינמי וקוד פתוח)** | $0 | $0 | ❌ $2–$5 / לחודש |
| **מגן על טלוויזיות חכמות ו-IoT** | **כן — כל מכשירי Android** | כן | ❌ בלתי אפשרי | מוגבל |
| **מגן על Webviews ב-LINE/Facebook** | **כן (כלל-רשתי)** | כן | ❌ נכשל בתוך אפליקציות | חלקי |
| **מניעת עקיפה ברמת החומרה** | **כן (iptables/ip6tables)** | ❌ דורש כללי נתב | ❌ אינו שולט במכשיר | ❌ קל לעקיפה |
| **פרטיות ואפס תיעוד DNS** | **100% פרטי ברשת המקומית** | 100% פרטי | 100% פרטי | ❌ מוכר מטא-נתוני DNS |
| **טביעת זיכרון** | **408 kB (Rust Daemon)** | 50–150 MB | 100–300 MB / ללשונית | מנוהל בענן |
| **נקודת כשל יחידה** | **שחזור אוטומטי ל-Shell** | ❌ השחתת כרטיס SD = אין רשת | קריסת אפליקציה בלבד | תקלת ספק אינטרנט |

---

## ⚡ איך זה עובד

HomeShield פועל בשלושה שלבים אוטונומיים ברמת ספקיות תקשורת (Carrier-Grade):

<table align="center" width="100%">
  <tr>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-1-deploy.png" alt="שלב 1: פריסה בפקודה אחת" width="100%" /><br/>
      <b>1. פריסה בפקודה אחת</b><br/>
      <sub>פורס שירות Rust סטטי בתצורת soft-float ARMv7 (<code>445 KB</code>) לזיכרון ה-RAM של הנתב, מאמת תקינות ABI בבדיקות Canary, ושומר בבטחה ל-Flash.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-2-autonomous.png" alt="שלב 2: סנכרון איומים אוטונומי" width="100%" /><br/>
      <b>2. סנכרון איומים אוטונומי</b><br/>
      <sub>מסתנכרן מדי יום מול Tier 0 CDN באמצעות בדיקות דלתא FNV-1a 64-bit ללא בלאי. מבצע ריפוי עצמי תוך פחות מ-5 שניות אם קושחת השער משכתבת את <code>/var/tmp/hosts</code>.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-3-toggle.png" alt="שלב 3: מתג הפעלה מיידי" width="100%" /><br/>
      <b>3. מתג החלפה מיידי</b><br/>
      <sub>עבור בין מצב <code>ACTIVE</code> ל-<code>PAUSED</code> בפקודה אחת לצורך בדיקות אבחון או צפייה בשידור נתמך-פרסומות, ללא אתחול הנתב.</sub>
    </td>
  </tr>
</table>

---

## 📊 אימות בעולם האמיתי: לפני ואחרי

בדיקות חיות בוצעו מול [מערכת הבדיקה העצמאית לחוסמי פרסומות TurtleCute](https://adblock.turtlecute.org/) (130 שרתי פרסומות, עוקבי אנליטיקה, נקודות טלמטריה וחלונות קופצים) באמצעות תכונת ה-**Toggle** תחת אוטומציית דפדפן Chrome דרך Kapture MCP (צולם מחדש ב-2026-11-26 על גבי ZTE F6107A):

<p align="center">
  <img src="docs/images/verification-score.png" alt="ציון האימות של HomeShield ב-TurtleCute" width="100%" />
</p>

<table align="center" width="100%">
  <tr>
    <th align="center" width="50%">❌ לפני (PAUSED / ללא הגנה)</th>
    <th align="center" width="50%">✅ אחרי (ACTIVE / HomeShield פעיל)</th>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/before-pause.png" alt="לפני HomeShield: 8 נחסמו, ציון 6%" width="100%" /><br/>
      <b>ציון: 6% (8 / 130 נחסמו)</b><br/>
      <sub>מעל 122 עוקבי פרסום, קריאות טלמטריה של יצרנים ומשדרי אנליטיקה דלפו ישירות ברחבי הרשת.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/after-active.png" alt="אחרי HomeShield: 126 נחסמו, ציון 97%" width="100%" /><br/>
      <b>ציון: 97% (126 / 130 נחסמו)</b><br/>
      <sub><b>126 דומיינים של פרסומות ועוקבים הופנו לחסימה בנתב (רק 4 לא נחסמו)</b>. 4 הבדיקות הנותרות הן בדיקות דפדפן בלבד (2 מיקומי פרסומת קוסמטיים + 2 סקריפטים מצד ראשון <code>ads.js</code>/<code>pagead.js</code>) שסינון DNS אינו יכול לראות.</sub>
    </td>
  </tr>
</table>

> [!NOTE]
> **מדוע 97% הם המקסימום הניתן להשגה בשכבת ה-DNS הרשתית:** חסימות DNS פועלות בשכבה 7 בעת פענוח דומיינים. רכיבים שנכשלים בחבילת הבדיקה הם כללי הסתרה קוסמטיים של אלמנטי CSS והזרקת סקריפטים של JavaScript בתוך הדף, שניתן להסתירם רק באמצעות תוספי דפדפן כמו uBlock Origin. כל בקשת פרסומת ברמת הרשת נחסמה בכתובת `0.0.0.0` עם **אפס השהיה**.

> [!TIP]
> **סנכרון איומים אוטומטי כל 24 שעות עם TurtleCute:** [רשימות החסימה הרשמיות של TurtleCute](https://github.com/Turtlecute33/adblocktest) (`d3host.txt` ו-`d3host.adblock`) משולבות ישירות במחזור הבנייה היומי של Tier 0 CDN ב-HomeShield (`.github/workflows/compile-blocklist.yml`) ובהגדרות הגיבוי של הנתב (`config/adblock.conf`), מה שמבטיח סנכרון רציף ואפס נסיגה מול נקודות הקצה של הבדיקה.

---

## 🏛️ ארכיטקטורה

HomeShield משתמש ב**ארכיטקטורת קצה מבוזרת ללא דילוגים (Decoupled, Zero-Hop Edge Architecture)**. הנתב מטפל ביירוט DNS כלל-רשתי ללא דילוגים נוספים, בעוד הסרת תוכנות זבל (Debloating) בטלוויזיות חכמות פועלת ככלי עזר עצמאי דרך LAN ADB.

```mermaid
graph TD
    subgraph Tier0["☁️ קצה ענן Tier 0 — GitHub Actions יומי"]
        T0A["📥 משיכת 29 מקורות חיים
פרסומות / הונאות / תאילנד-דרום-מזרח אסיה / IoT / PC"]
        T0B["🔄 הסרת כפילויות 552,000+ ← 175k מאוזן
מכסת 60/25/5/5/5 + אריזת תת-דומיינים"]
        T0C["🚀 פרסום CDN (hosts-balanced.txt)
🔐 ARMv7 musl: Cosign + SLSA L3"]
        T0A --> T0B --> T0C
    end
    Tier0 -.->|"⬇️ משיכת HTTP יומית (86400s)"| Router
    subgraph Router["🌐 נתב יצרן מקורי — ללא צריבת ROM (ZTE · Huawei · ASUS · OpenWrt / ARMv7)"]
        subgraph Daemon["⚙️ homeshield-daemon (/var/tmp + /userconfig/)"]
            D1["🦀 408–560 kB VmRSS Rust
0 B בלאי Flash (FNV-1a Delta)"]
            D2["🩹 ריפוי עצמי: ip_forward=0→1 (53.36s)
ו-ZTE Deceive DNAT (ללא אתחול)"]
            D3["⚡ שחרור Heap אוטומטי (48 MB)
וכוונון Kernel VM"]
        end
        subgraph IPTables["🔒 מניעת עקיפה iptables & ip6tables"]
            IP4["IPv4: NAT REDIRECT
UDP/TCP 53 → dnsmasq"]
            IP6["IPv6: FORWARD REJECT
port 53 / 853 (נגד DoT)"]
        end
        subgraph Dnsmasq["🛡️ dnsmasq דחוס דו-ערוצי (9/שורה, 22.9 MB RSS)"]
            DS1["🚫 חסום → 0.0.0.0 & ::
אפס דליפות IPv6 AAAA"]
            DS2["✅ מותר → DNS אבטחה שכבה 2 אופציונלי
1.1.1.2 + 9.9.9.9 (גיבוי ISP)"]
        end
    end
    subgraph Obs["📡 ניטור עצמאי ו-DVR"]
        AX["☁️ שליחה ישירה ל-Axiom Cloud
(TLS_VERIFY=auto, 0 B Flash)"]
        MON["🖥️ ניטור LAN מקומי 24/7 ב-Rust
(8.6 MB RSS, אופציונלי)"]
    end
    subgraph Clients["📱 מכשירי LAN מוגנים"]
        Mobile["💻 ניידים ומחשבים
iOS · Android · Mac · Windows"]
        SmartTV["📺 Smart TV / IoT / IPTV
טלמטריה חסומה · AIS Playbox בטוח"]
    end
    Daemon -->|"🔐 מניעת עקיפה"| IPTables
    IPTables -->|"↩️ הפניית DNS"| Dnsmasq
    Dnsmasq -->|"Sinkhole / העברה"| Mobile
    Dnsmasq -->|"Sinkhole / העברה"| SmartTV
    Daemon -.->|"📤 אירועי DVR"| AX
    MON -.->|"🔍 בדיקות LAN"| Router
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
    %% סקירת היררכיית השחזור
    subgraph Rollback["🔄 היררכיית שחזור בת 4 שכבות של HomeShield"]
        L1["🟢 רמה 1: שחזור רך (Toggle)\nהשהיה מיידית — < 100 ms"]
        L2["🟡 רמה 2: החלפת מנוע (Rust ← Shell)\nגיבוי ללא השבתה — < 5 s"]
        L3["🔴 רמה 3: שחזור שער מלא\nהסרה נקייה ומצב יצרן — < 30 s"]
        L4["🔵 רמה 4: שחזור טלוויזיה חכמה\nשחזור ADB בלחיצה אחת — < 10 s"]
    end

    %% פרטי רמה 1
    subgraph L1_Detail["🟢 רמה 1: שחזור רך מיידי"]
        L1_When["⚡ מתי: המשתמש מדווח על בעיה באתר;\nנדרש ביטול חסימה מיידי"]
        L1_Action["💻 פעולה: python3 homeshield.py toggle\n--ip 192.168.1.1"]
        L1_Time["⏱️ זמן: < 1 שנייה"]
        L1_Impact["✅ השפעה: מחזיר DNS למעבר חופשי\nללא חסימה; השירות נותר חי"]
    end

    %% פרטי רמה 2
    subgraph L2_Detail["🟡 רמה 2: שחזור גיבוי מנוע"]
        L2_When["⚡ מתי: קריסת ליבה של השירות או\nאזהרת ארכיטקטורה"]
        L2_Action["💻 פעולה: python3 homeshield.py deploy\n--ip 192.168.1.1 --engine shell"]
        L2_Time["⏱️ זמן: < 5 שניות"]
        L2_Impact["✅ השפעה: עוצר את בינארי Rust, מפעיל\nלולאת adblock.sh + watchdog.sh"]
    end

    %% פרטי רמה 3
    subgraph L3_Detail["🔴 רמה 3: שחזור שער מלא"]
        L3_When["⚡ מתי: עדכון קושחת שער,\nתחזוקת ספק אינטרנט, או הסרה לצמיתות"]
        L3_Action["💻 פעולה: python3 homeshield.py uninstall\n--ip 192.168.1.1"]
        L3_Time["⏱️ זמן: < 30 שניות"]
        L3_Impact["✅ השפעה: מצב יצרן משוחזר ב-100%;\nאפס קבצים נותרים על ה-Flash ROM"]
    end

    %% חירום ידני רמה 3
    subgraph L3_Manual["🚨 רמה 3: חירום ידני (Telnet)"]
        M1["1. killall homeshield-daemon\n    watchdog.sh adblock.sh"]
        M2["2. iptables/ip6tables -D\n    ניקוי כל כללי הפניית ה-DNS"]
        M3["3. שחזור /var/tmp/hosts.base\n    (גיבוי: 127.0.0.1 localhost)\n    killall -HUP dnsmasq"]
        M4["4. rm -rf /userconfig/homeshield-*\n    /userconfig/adblock.*\n    /userconfig/watchdog.sh\n    /userconfig/whitelist.txt"]
    end

    %% פרטי רמה 4
    subgraph L4_Detail["🔵 רמה 4: שחזור מכשיר וטלוויזיה חכמה"]
        L4_When["⚡ מתי: חבילה שהוסרה מהטלוויזיה/מכשיר\nגורמת לתופעת לוואי בממשק"]
        L4_Action1["🤖 אוטומטי: sh backups/restore_ip_ts.sh"]
        L4_Action2["💻 CLI: cargo run --release --manifest-path rust/Cargo.toml\n-p homeshield-cli -- device restore --target device_ip"]
        L4_Impact["✅ השפעה: מפעיל מחדש את כל חבילות\nה-Android המושבתות למצבן המקורי"]
    end

    %% חיבורים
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

    %% עיצוב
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

**תרשים הארכיטקטורה זמין גם כקובץ נפרד:** [`docs/architecture.mermaid`](docs/architecture.mermaid)

---

## 🛠️ התחלה מהירה

### 1. דרישות מקדימות
- **Rust CLI (מומלץ):** ערכת כלים של Rust (`cargo`) בתחנת הניהול שלך (macOS / Linux / Windows)
- **Python CLI (תאימות לאחור):** Python 3.9+ (`python3 homeshield.py ...`)
- נתב יעד זמין ברשת המקומית (ברירת מחדל: `192.168.1.1`) עם גישת Telnet או Factory Mode

### 2. פריסה בפקודה אחת
פרוס את שירות ה-Rust המוטמע אל הנתב שלך:
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- deploy --ip 192.168.1.1 --engine auto
# או באמצעות מעטפת התאימות של Python:
python3 homeshield.py deploy --ip 192.168.1.1 --engine rust

# ZTE F6107A מוקשח (PON_6.0 / PON_7.0+) או פרטי Telnet מותאמים אישית:
# (unlock-config מוגדר כברירת מחדל ל-RemoteAccess=0 ברשת המקומית בלבד עם רשימה לבנה RFC1918 והרשאות 0600; הוסף --allow-remote-admin רק אם נדרשת גישה מ-WAN)
python3 homeshield.py unlock-config --config config.bin --inspect
python3 homeshield.py unlock-config --config config.bin --serial <GPON_SN> --mac <MAC>
# אם Payload Type 5 משתמש במפתח ספק מותאם אישית, העבר מפתחות hex מפורשים (או HOMESHIELD_CONFIG_KEY / HOMESHIELD_CONFIG_IV):
python3 homeshield.py unlock-config --config config.bin --key hex:<64-hex> --iv hex:<32-hex>
# לאחר שחזור config_unlocked.bin דרך ממשק ה-Web (חיבורי LAN 2-4):
python3 homeshield.py deploy --ip 192.168.1.1 --no-factory --telnet-user root --telnet-pass admin
# או העבר פרטי Factory Mode מותאמים אישית (כאשר PON_7.0 re_rand= Protocol V3 / webFac מוקשח פעיל):
python3 homeshield.py deploy --ip 192.168.1.1 --factory-user <user> --factory-pass <pass>
```
*(HomeShield מריץ אוטומטית בדיקת Canary בזיכרון ה-RAM הנדיף. אם הקובץ הבינארי נכשל באימות, המערכת חוזרת בצורה חלקה למנוע ה-POSIX shell.)*

### 2a. סטטוס פריסת CI/CD
המאגר כולל תהליכי עבודה של GitHub Actions עבור בדיקות, תוצרי בנייה של ARMv7, פרסום רשימות חסימה ונתיב מוצע לפריסה לנתב. **תהליך הפריסה לנתב טרם אומת לשימוש ייצור ללא השגחה.** בדיקת ה-QEMU שלו אינה מכשילה כיום את המשימה באופן אמין, הקלט `skip_canary` שלו אינו בשימוש, והרצה ידנית (manual dispatch) נכנסת גם היא למשימת ה-release.

משימת הפריסה לנתב דורשת בנוסף self-hosted runner ייעודי בתוך הרשת המקומית (תגיות `self-hosted`, `linux`, `arm`), סביבות GitHub מוגנות, ואת הסודות `ROUTER_IP`, `ROUTER_FACTORY_USER` ו-`ROUTER_FACTORY_PASS`. אסור שה-runner יריץ קוד לא מהימן של pull requests. מעצם קיום קובצי ה-workflow לבדם לא משתמע שסופק runner או שהמערכת מוכנה לייצור.

לבדיקות מקומיות מדויקות, גבולות ה-workflow ואמצעי ההגנה הנותרים של CI/CD, ראו [CONTRIBUTING.md](CONTRIBUTING.md) ואת [מסמך ההעברה ההנדסי](docs/HANDOFF.md). השתמשו ב-[`rust-daemon.yml`](.github/workflows/rust-daemon.yml) עבור תוצרי בנייה/בדיקה בלבד; הוא אינו מבצע פריסה לנתב.

### 3. בדיקת סטטוס חי
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- status --ip 192.168.1.1
```
*פלט לדוגמה:*
```text
Executing 'status' on router 192.168.1.1...
STATUS: ACTIVE
BLOCKED_DOMAINS: 285865
LAST_UPDATE: 2026-11-25 03:06:17
NEXT_UPDATE: IN 0d 23h (autonomous)
ROUTER_AUTONOMY: FULLY_AUTONOMOUS (Rust Daemon PID 10789)
```

### 4. החלפת מצב הגנה (Active ⇄ Paused)
השהה או חדש את ההגנה באופן זמני ללא השבתת רשת, ללא אתחול הנתב וללא ניתוק חיבורים פעילים:

<p align="center">
  <img src="docs/images/toggle-feature.png" alt="תכונת Toggle של HomeShield" width="100%" />
</p>

```bash
# החלפת מצב בפקודה אחת
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- toggle --ip 192.168.1.1
```

**איך זה עובד:**
- **החלפת זיכרון אטומית:** מחליף את טבלת ה-hosts הפעילה בזיכרון ה-RAM הנדיף (`/var/tmp`) ושולח אות `SIGHUP` אל `dnsmasq`. המעבר אורך `< 100 ms` מבלי להפיל מנות מידע שבתעבורה.
- **השירות נותר חי:** המפקח האוטונומי ברקע וטיימר העדכון כל 24 שעות ממשיכים לפעול ללא הפרעה.
- **אימות אבחון מיידי:** במצב `PAUSED`, שאילתות חסומות מפענחות לכתובת ה-IP האמיתית שלהן (`142.250.66.110`). במצב `ACTIVE`, כל 175k+ הדומיינים המאוזנים (מתוך 552k+ מקורות מלאים) נופלים מיידית אל `0.0.0.0` ו-`::`.

### 5. ניהול רשימה לבנה ובקרות מחזור חיים
ניתן להוסיף דומיינים מותאמים אישית לרשימה הלבנה ולהפעיל, להשהות או לאמת הגנה בכל עת באמצעות Rust CLI או Python CLI:
```bash
# הצגת רשימה לבנה פעילה
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist list --ip 192.168.1.1
# או דרך Python: python3 homeshield.py whitelist --whitelist-action list

# הוספת דומיין
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist add custom-domain.com --ip 192.168.1.1
# או דרך Python: python3 homeshield.py whitelist --whitelist-action add --domain custom-domain.com

# הסרת דומיין
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist remove custom-domain.com --ip 192.168.1.1
# או דרך Python: python3 homeshield.py whitelist --whitelist-action remove --domain custom-domain.com

# בקרות מחזור חיים מפורשות (הפעלה/חידוש, עצירה/השהיה, בדיקה)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- stop --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- start --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- check --ip 192.168.1.1
```

### 6. מגן טלמטריה אוניברסלי למכשירים ולטלוויזיות חכמות (`device` / `tv`)
פועל על גבי **Android TVs, סמארטפונים/טאבלטים (Xiaomi, Samsung, Huawei, OPPO, Vivo), מצלמות IP ורכזות חכמות** — ללא צורך בהתקנת אפליקציה:
```bash
# 1. איתור טלוויזיות, טלפונים, מצלמות ומכשירי IoT מתוך DHCP/ARP של הנתב (סריקה מקבילית)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device discover --ip 192.168.1.1
# או כינוי ישן: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- tv discover --ip 192.168.1.1

# 2. ניתוח תוכנות זבל (bloatware) וחבילות טלמטריה של היצרן המותקנות במכשיר היעד
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device analyze --target 192.168.1.50

# 3. הדמיית ניקוי ללא ביצוע שינוי בפועל (Dry Run)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50 --dry-run

# 4. ביצוע ניקוי בטוח (יוצר תמונת מצב JSON וסקריפט שחזור עצמאי)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50

# 5. שחזור המצב המקורי בכל עת
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
# או דרך Python: python3 homeshield.py device --tv-action restore --tv-ip 192.168.1.50
```

---

## 🌐 מקורות מודיעין איומים ומחזור חיי העדכונים

HomeShield אוצר ומסנכרן **29 מקורות מודיעין איומים פעילים ומאומתים**, המכסים פרסומות כלליות, הונאות בתאילנד/דרום-מזרח אסיה, מלכודות הימורים וטלמטריית יצרנים מובנית בטלוויזיות חכמות, סמארטפונים, מצלמות IoT, רמקולים חכמים ומחשבי Windows/macOS. כל הרשימות עוברות קומפילציה מדי יום ב-GitHub Actions לטבלת חסימת DNS דו-ערוצית אחידה (`hosts.txt`) ומפורסמות ב-GitHub Pages CDN.

### 🛡️ טקסונומיית מקורות מאומתים (29 מקורות חיים)

| קטגוריה / שכבה | מקור וספק | איומים שנחסמים | תדירות עדכון מקור |
| :--- | :--- | :--- | :---: |
| **חסימת פרסומות ועוקבים גלובלית** | • [HaGeZi Multi NORMAL](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Ultimate](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Popup Ads](https://github.com/hagezi/dns-blocklists) | רשתות פרסום חוצות-אתרים, חלונות Pop-under, משדרי טלמטריה, עוקבים אגרסיביים | יומי |
| **הונאות פיננסיות ופישינג** | • [HaGeZi Fake Domains](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Threat Intelligence Feeds (TIF Mini)](https://github.com/hagezi/dns-blocklists)<br/>• [StevenBlack Fake News & Gambling](https://github.com/StevenBlack/hosts) | אתרי פישינג בנקאיים, קובצי APK מזויפים של הלוואות ממשלתיות, דומיינים של Typosquatting, איסוף פרטי הזדהות | יומי |
| **אזורי תאילנד ודרום-מזרח אסיה** | • [hostsVN (SEA Ads & Gambling)](https://github.com/bigdargon/hostsVN)<br/>• [Thai Adblock List (PhyschicWinter9)](https://github.com/PhyschicWinter9/thai-adblock-list)<br/>• [AdBlock Thai Filters (Ads & NextDNS/ABP)](https://github.com/Faelayis/AdBlock-Thai-Filters) | חלונות קופצים מטעים בתאילנד ובדרום-מזרח אסיה, אתרי הימורים מקומיים בלתי חוקיים, עוקבי הונאות אזוריים | יומי |
| **הימורים ותוכן למבוגרים** | • [HaGeZi Gambling Medium](https://github.com/hagezi/dns-blocklists)<br/>• StevenBlack Gambling Alternates | בתי קזינו מקוונים בלתי חוקיים, הפניות למכונות מזל והימורים, פרסומות משחקים נצלניות ומטעות | יומי |
| **יצרני IoT, טלוויזיות חכמות ומובייל אוניברסלי** | • HaGeZi Native Samsung, LG webOS & Roku<br/>• HaGeZi Native Xiaomi, Huawei, OPPO/Realme & Vivo<br/>• HaGeZi Native Amazon (Echo/FireTV) & Apple<br/>• HaGeZi Native TikTok Telemetry | אנליטיקת קול/צפייה בטלוויזיות חכמות, טלמטריית יצרני סמארטפונים, משדרי Alexa/HomePod ו-IoT | שבועי / יומי |
| **טלמטריית Windows ושולחן עבודה** | • [HaGeZi Native Windows & Office](https://github.com/hagezi/dns-blocklists)<br/>• [WindowsSpyBlocker (crazy-max)](https://github.com/crazy-max/WindowsSpyBlocker) | העלאות אבחון של Windows 10/11, משדרי טלמטריה של Microsoft Office ו-Edge | שבועי / יומי |
| **תאימות לחבילת בדיקות Adblock** | • [TurtleCute d3host.txt](https://github.com/Turtlecute33/adblocktest)<br/>• TurtleCute d3host.adblock | סנכרון רציף מול חבילת המבחנים העצמאית של TurtleCute הכוללת 130 נקודות קצה | שבועי |
| **Shadowrocket וסטרימינג** | • [Johnshall Shadowrocket Ad Rules](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever)<br/>• [h2y Shadowrocket Top 500 Banlist](https://github.com/h2y/Shadowrocket-ADBlock-Rules)<br/>• [Froggeric NoYouTubeAdsDNS](https://github.com/froggeric/DNS-blocklists) | שרתי פרסומות בסטרימינג, רשתות פרסום באסיה, טלמטריית מעברונים במובייל | שבועי |
| **מניעת עקיפה והגנה מדליפות DoH** | • HaGeZi DoH / VPN / Proxy Bypass<br/>• הזרקות Canary של HomeShield (`use-application-dns.net`, `mask.icloud.com`) | עקיפות DNS מוצפנות לא מורשות, טריגרים של Firefox DoH, דליפות Apple Private Relay | יומי |

### 🔄 כיצד פועלים העדכונים ודפוסי תכן לביצועים

HomeShield מספק עדכונים יומיים ללא השבתה, עם צריכת RAM מינימלית (`408 kB`) וללא בלאי מיותר של זיכרון ה-Flash, באמצעות דפוסי תכן מערכתיים נקיים:

```mermaid
graph TD
    %% אוטומציית ענן Tier 0
    subgraph Tier0["☁️ אוטומציית ענן Tier 0 — מדי יום ב-23:00 UTC / 06:00 ICT בנגקוק"]
        GH["🤖 GitHub Actions"]
        Pull["📥 משיכת 29 מקורות\nJoinSet במקביל"]
        Dedup["🔄 הסרת כפילויות 552k+\n← 175k מאוזן (60/25/5/5/5)"]
        CDN["🚀 פרסום CDN\nhosts.txt ב-GitHub Pages"]
        GH --> Pull --> Dedup --> CDN
    end

    %% משיכת HTTP יומית
    CDN -.->|"⬇️ משיכת HTTP יומית (86400s)"| Supervisor

    %% מפקח שער הפס הרחב
    subgraph Supervisor["⚙️ מפקח שער הפס הרחב — Rust Daemon (ממוטב תבניות עיצוב)"]
        Step1["🏗️ שלב 1: Builder + Flyweight\nהקצאה מראש של HashSet 300k+ ו-Arc-Whitelist — אפס שכפולים"]
        Step2["🔐 שלב 2: שלמות ו-FNV-1a\nבדיקת דלתא בחוצץ זרימה של 128 KB ← אפס כתיבה ל-Flash"]
        Step3["📊 שלב 3: Cache-Aside & Pool\nקובץ צד O(1) domain_count + שימוש חוזר בחוצצי String"]
        Step4["⚡ שלב 4: החלפת זיכרון אטומית\nSIGHUP אל dnsmasq — < 100 ms, אפס מנות שאבדו"]
        Step1 --> Step2 --> Step3 --> Step4
    end

    %% עיצוב
    classDef tier0 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef supervisor fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef step fill:#f5f5f5,stroke:#616161,stroke-width:1px,stroke-dasharray: 5 5,color:#212121

    class Tier0 tier0
    class Supervisor supervisor
    class Step1,Step2,Step3,Step4 step
```

**תרשים מחזור חיי העדכונים זמין גם כקובץ נפרד:** [`docs/update-lifecycle.mermaid`](docs/update-lifecycle.mermaid)

---

### תרשים רצף של שחזור (Rollback)

```mermaid
sequenceDiagram
    participant User as מנהל המערכת
    participant CLI as homeshield.py / CLI
    participant Router as נתב השער
    participant TV as טלוויזיה חכמה / מכשיר

    %% רמה 1
    User->>CLI: python3 homeshield.py toggle --ip 192.168.1.1
    CLI->>Router: החלפה אטומטית /var/tmp/hosts ← /var/tmp/hosts.base
    CLI->>Router: SIGHUP dnsmasq
    Router-->>User: PAUSED (< 100 ms)

    %% רמה 2
    User->>CLI: python3 homeshield.py deploy --engine shell
    CLI->>Router: kill homeshield-daemon
    CLI->>Router: הפעלת לולאת adblock.sh + watchdog.sh
    Router-->>User: מנוע Shell פעיל (< 5 s)

    %% רמה 3 (CLI)
    User->>CLI: python3 homeshield.py uninstall
    CLI->>Router: עצירת תהליכים, ניקוי iptables, שחזור hosts
    CLI->>Router: rm -rf /userconfig/homeshield-*
    Router-->>User: מצב יצרן (< 30 s)

    %% רמה 3 (Telnet ידני)
    User->>Router: telnet 192.168.1.1
    User->>Router: killall + iptables -D + שחזור hosts + rm -rf
    Router-->>User: מצב יצרן

    %% רמה 4
    User->>CLI: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
    CLI->>TV: ADB: pm enable packages...
    TV-->>User: כל החבילות שוחזרו (< 10 s)
```

### תרשים רצף של עדכון

```mermaid
sequenceDiagram
    participant GH as GitHub Actions
    participant CDN as Tier 0 CDN (GitHub Pages)
    participant Daemon as Rust Daemon (נתב)
    participant DNS as dnsmasq

    GH->>GH: משיכת 29 מקורות במקביל (JoinSet)
    GH->>GH: הסרת כפילויות 552k+ ← 175k מאוזן (60/25/5/5/5)
    GH->>GH: החלת רשימה לבנה
    GH->>CDN: פרסום hosts.txt אל GitHub Pages

    Daemon->>CDN: HTTP GET יומי (מרווח 86400s)
    CDN-->>Daemon: hosts.txt + ETag/Last-Modified

    alt התוכן לא השתנה (התאמת FNV-1a)
        Daemon->>Daemon: דילוג על כתיבה ל-Flash ודילוג על טעינת dnsmasq
    else התוכן השתנה
        Daemon->>Daemon: Builder + Flyweight (הקצאת HashSet מראש)
        Daemon->>Daemon: בדיקת שלמות + דלתת זרימה FNV-1a
        Daemon->>Daemon: Cache-Aside + Pool (קובץ צד O(1))
        Daemon->>Daemon: החלפת זיכרון אטומית אל /var/tmp/hosts
        Daemon->>DNS: SIGHUP (טעינה < 100 ms, אפס מנות שאבדו)
    end
```

#### כיצד להפעיל עדכון באופן ידני:
```bash
# באמצעות Rust CLI:
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- update --ip 192.168.1.1

# באמצעות Python CLI:
python3 homeshield.py update --ip 192.168.1.1
```

---

## 🔒 בטוח מתוקף תכנון

HomeShield פועל לפי עקרונות בטיחות מוטמעים מחמירים כדי להבטיח אפס הפרעה לחיבור האינטרנט המהיר שלך:

| מנגנון בטיחות | פרטי מימוש |
| :--- | :--- |
| **גיבוי Fail-Closed** | אם רשימת החסימה המקומפלת פגומה, HomeShield שומר על הכללים הקיימים ומנסה שוב בצורה מבוקרת במחזור הבא. |
| **הרצה מבוססת RAM תחילה** | בדיקות בינארי, הורדות וסינון מתבצעים אך ורק בזיכרון נדיף (`/var/tmp`). זיכרון ה-Flash (`/userconfig/`) ננגע רק לאחר אימות שלמות. |
| **הגנה מחוסר סנכרון NTP** | אם הנתב מאתחל לפני סנכרון הזמן ב-NTP (השעון מתאפס ל-1970), העדכונים מושהים עד לסנכרון השעון כדי למנוע החלפות מיותרות עקב חותמת זמן. |
| **מגן טלוויזיה ללא מגע** | ממירים של ספקיות תקשורת והתקני הזרמת מדיה מזוהים ונשמרים אוטומטית כדי למנוע פגיעה בשידורי טלוויזיה חיים או בהרשאות OTT. |

### 🔄 אסטרטגיית שחזור רב-שכבתית חסינת-כשל
כל פריסה ושינוי תצורה מגובים בהיררכיית התאוששות אוטומטית בת 4 שכבות:

| שכבת שחזור | טריגר להתאוששות | פקודה / פעולה | זמן התאוששות |
| :---: | :--- | :--- | :---: |
| **רמה 1** | חסימת שווא חיובית או צפייה בשידור עם פרסומות | `python3 homeshield.py toggle` | **< 100 ms** |
| **רמה 2** | קריסת ארכיטקטורה / קובץ בינארי | `python3 homeshield.py deploy --engine shell` | **< 5 s** |
| **רמה 3** | תחזוקת שער / הסרה מלאה | `python3 homeshield.py uninstall` | **< 30 s** |
| **רמה 4** | שחזור ניקוי טלוויזיה חכמה | `python3 homeshield.py tv --tv-action restore --tv-ip <tv_ip>` | **< 10 s** |

📖 *לספרי הפעלה מקיפים לתגובה לאירועים ונהלי חירום ידניים, קראו את [מדריך התפעול ותוכנית השחזור](docs/PLAYBOOK.md) המלאים.*

---

## 📡 חומרה ותשתיות רשת נתמכות

HomeShield תומך בהתקני רשת משובצים בארבע קטגוריות חומרה מרכזיות: **מסופי רשת אופטיים (ONT / ONU)**, **שערי OpenWrt וקהילה**, **נתבי Wi-Fi ביתיים ומקצועיים**, ו-**מתגי שכבה 3 / גישה מנוהלים**.

### 1. מסופי רשת אופטיים ומודמים (GPON / EPON / XGS-PON)
| יצרן וסדרה | ערכת שבבים וארכיטקטורה | סביבת ריצה | תאימות | הערות פריסה |
| :--- | :--- | :--- | :---: | :--- |
| **ZTE ZXHN F6107A** | ARMv7 Cortex-A9 Dual-Core (ZXIC) | Embedded Linux / BusyBox / dnsmasq | 🟢 **דרגה S (10/10)** | סביבת ייחוס (`PON_2.0` בלחיצה אחת ישירה; `PON_6.0` דרך `unlock-config`; זיהוי `PON_7.0+` `re_rand=` Protocol V3 ותשתית Payload Type 4/5 אומתו בסימולטור לא מקוון — דגימת `config.bin` חיה של `PON_7.0` עדיין בהמתנה, או השתמשו ב-`--factory-user`/`--factory-pass` / Bridge Mode) |
| **ZTE ZXHN F680 / F670L** | ARMv7 Cortex-A9 Dual-Core | Embedded Linux / BusyBox / dnsmasq | 🟢 **דרגה S (10/10)** | לחיצת יד של Factory Mode Telnet נתמכת מהקופסה |
| **ZTE ZXHN F6600 / F6600P** | ARMv7 / ARMv8 (מצב תאימות 32-bit) | Wi-Fi 6 AX3000 Embedded Linux | 🟢 **דרגה A (9/10)** | שער בתפוקה גבוהה; שירות מקורי וגיבוי Shell |
| **Huawei EchoLife HG8145V5 / EG8145V5** | HiSilicon SD5115 ARMv7-A | Huawei V5 Embedded Linux | 🟡 **דרגה B+ (8/10)** | דורש פתיחת Telnet דרך כלי התחזוקה של ה-ONT |
| **FiberHome HG6821M / HG6245D** | ARMv7 / MIPS32 | BusyBox / dnsmasq | 🟢 **דרגה A- (8.5/10)** | נתמך דרך מנוע הגיבוי האוניברסלי ב-POSIX shell |
| **Nokia / Alcatel-Lucent G-240W-C / G-2425G-A** | Broadcom ARMv7-A / MIPS | Broadcom Linux Gateway | 🟡 **דרגה B (7.5/10)** | מעטפת Broadcom ONT; נתמך דרך מנוע POSIX |

### 2. שערי OpenWrt וקהילה משובצים
| פלטפורמת חומרה | ערכת שבבים וארכיטקטורה | קושחה / מערכת הפעלה | תאימות | הערות פריסה |
| :--- | :--- | :--- | :---: | :--- |
| **GL.iNet GL-MT3000 (Beryl AX) / GL-AXT1800** | MediaTek MT7981 / Qualcomm IPQ6000 | OpenWrt 21.02 / 23.05 | 🟢 **דרגה S+ (10/10)** | בינארי Rust musl מקורי, מנהל חבילות opkg, גישת SSH root מלאה |
| **FriendlyElec NanoPi R2S / R4S / R5S / R6S** | Rockchip RK3328 / RK3399 / RK3568 | OpenWrt / FriendlyWrt / DietPi | 🟢 **דרגה S+ (10/10)** | שער רב-גיגביט עם שני/שלושה פורטים; חסימת DNS מהירה במיוחד |
| **לוחות נתב Raspberry Pi 3B / 4B / CM4** | Broadcom BCM2837 / BCM2711 | OpenWrt / Debian ARM | 🟢 **דרגה S+ (10/10)** | תמיכה מקורית מלאה; מטפל במיליוני שאילתות באפס עומס |

### 3. נתבי Wi-Fi ביתיים ומקצועיים (Prosumer)
| יצרן וסדרת דגמים | ארכיטקטורה | קושחה / מערכת הפעלה | תאימות | הערות פריסה |
| :--- | :--- | :--- | :---: | :--- |
| **ASUS RT-AX88U / RT-AX86U / RT-AC86U** | Broadcom BCM4906 / BCM4908 (ARMv8/v7) | Asuswrt-Merlin | 🟢 **דרגה S+ (10/10)** | אינטגרציית `dnsmasq.postconf` מקורית, התמדה במחיצת JFFS |
| **Ubiquiti EdgeRouter X (ER-X) / ER-4** | MediaTek MT7621 / Cavium Octeon | EdgeOS (מבוסס Debian) | 🟢 **דרגה A (9/10)** | מנוע POSIX shell אוניברסלי; הפניית iptables NAT |
| **MikroTik hEX / hAP ac² / hAP ax² / RB5009** | ARM32 / ARM64 / MMIPS | RouterOS v7.x / Container | 🟢 **דרגה A- (8.5/10)** | פועל דרך חבילת RouterOS Container או הפניית DNS בשכבה 3 |
| **Linksys WRT3200ACM / Netgear R7000 / R7800** | Marvell Armada 385 / Broadcom / Qualcomm | OpenWrt / DD-WRT | 🟢 **דרגה S (10/10)** | ליבות Broadcom/Marvell ARMv7; הרצה מקורית |

### 4. מתגי שכבה 3 וגישה מנוהלים (ארגוני / מרובה VLAN)
HomeShield משתלב בצורה חלקה בסביבות מתגים מנוהלים דרך שלוש טופולוגיות פריסה תקניות:

| סדרת מתגים | תכונות נתמכות | שיטת אינטגרציה | טופולוגיית פריסה |
| :--- | :--- | :--- | :--- |
| **Cisco Catalyst 3560 / 3750 / 3850 / 9200** | ניתוב L3, Port ACLs, PBR | **Policy-Based Routing (PBR)** | מפנה את כל תעבורת UDP/TCP `port 53` בין רשתות VLAN ישירות אל כתובת השער של HomeShield |
| **Aruba CX 6100 / 6200 / 2930F** | DHCP Snooping, Option 6, ACLs | **DHCP Option 6 וניתוב L3** | המתג מפיץ את כתובת ה-IP של HomeShield כשרת ה-DNS הראשי בכל רשתות ה-VLAN של הגישה |
| **MikroTik CRS3xx / Cloud Router Switch** | RouterOS L3 HW Offloading | **הפניית חומרה L3 / Bridge NAT** | הפניית DNS מואצת-חומרה במהירות קו מלאה על פני פורטים של 10G/1G במתג |
| **Edgecore / Ubiquiti UniFi Pro Switches** | 802.1Q VLANs, DHCP Relay | **DHCP Relay / Option 6** | מבודד רשתות VLAN של IoT, אורחים ומשרד עם חסימת פרסומות וטלמטריה מרכזית ב-DNS |

---

## 💻 מפתחים ותרומה לפרויקט

אנו מקדמים בברכה תרומות מהקהילה, מסננים נוספים לטלוויזיות של יצרנים שונים והתאמות חומרה!

### פיתוח ואימות מקומיים
```bash
# 1. הרצת חבילות הבדיקה המלאות של Python ו-Rust + בדיקות תחביר ו-lint של POSIX shell
python3 -m pytest tests/ -v
cargo test --manifest-path rust/Cargo.toml --workspace
sh -n scripts/adblock.sh && sh -n scripts/watchdog.sh && shellcheck -s sh scripts/adblock.sh scripts/watchdog.sh

# 2. עיצוב Rust מחמיר וניתוח סטטי (0 אזהרות clippy)
cd rust && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings

# 3. בנייה צולבת אופציונלית ל-ARMv7 (דורש Docker, או Zig + cargo-zigbuild)
bash rust/build-armv7.sh
```

לפקודות הבדיקה התואמות ל-CI ולפרטי תהליך העבודה של ARMv7, עיינו ב-[הנחיות התרומה](CONTRIBUTING.md) וב-[מדיניות האבטחה](SECURITY.md) לפני הגשת pull requests.

---

## 📜 פרטיות ואבטחה

- **100% פרטי:** HomeShield פועל אך ורק ברשת המקומית שלך. אף שאילתת DNS, טלמטרית מכשיר או היסטוריית גלישה אינם מתועדים או משודרים אל מחוץ לנתב.
- **אפס שרתי ענן:** הקומפילציה בענן פועלת באופן פומבי ושקוף דרך GitHub Actions.
- לפרטים מלאים, ראו [PRIVACY.md](PRIVACY.md) ו-[SECURITY.md](SECURITY.md).

---

## ⚖️ קרדיטים ורישיון

- מקורות איומים ורשימות חסימת פרסומות מופעלים על ידי [HaGeZi Multi Blocklists](https://github.com/hagezi/dns-blocklists) ו-[StevenBlack Hosts](https://github.com/StevenBlack/hosts).
- ניתוח חבילות של טלוויזיות חכמות בהשראת [CleanYourTV](https://github.com/udhaykumarbala/cleanyourtv-app) מאת Udhay Kumar Bala.
- מופץ תחת [רישיון MIT](LICENSE).

## 🧪 סטטוס אתר הבדיקה Adblock TurtleCute

- **דומיין הבסיס (Apex)** `https://adblock.turtlecute.org/` מפוענח כראוי (HTTP 200) דרך GitHub Pages.
- **תת-הדומיין WWW** `https://www.adblock.turtlecute.org/` חסר רשומת DNS, וגורם לשגיאת `ERR_NAME_NOT_RESOLVED`.
- הממצאים מתועדים בהערות התחקיר שלעיל.

סעיף זה מתעד את הזמינות הנוכחית של מערכת הבדיקות TurtleCute המשמשת בשלבי האימות.
