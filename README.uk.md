<div align="center">

<img src="docs/images/banner-3-steps.png" alt="Банер HomeShield" width="100%" />

# 🛡️ HomeShield
### Автономний периферійний кіберщит і антишахрайський шлюз для домашніх мереж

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
  <b>Загальномережевий захист від фінансових шахраїв, підроблених кредитних APK, шкідливої реклами, азартних пасток і шпигунського ПЗ Smart TV — працює безпосередньо всередині стандартних широкосмугових маршрутизаторів без додаткового обладнання.</b>
</p>

[Чому HomeShield?](#-сучасна-епідемія-кіберзлочинності-чому-браузерні-блокувальники-реклами-не-працюють) • [4 стовпи безпеки](#-4-ключові-стовпи-безпеки) • [Порівняння](#-вичерпне-порівняння-homeshield-проти-альтернатив) • [До і після (97%)](#-реальна-перевірка-до-і-після) • [Архітектура](#-архітектура) • [Швидкий старт](#-швидкий-старт) • [Джерела списків блокування й оновлення](#-джерела-аналітики-загроз-і-життєвий-цикл-оновлень) • [Посібник і відкат](docs/PLAYBOOK.md) • [FAQ](docs/FAQ.md) • [Додаток](docs/APPENDIX.md)

<p align="center">
  🌐 <b>Languages / 语言 / ภาษา:</b> <a href="README.md">English</a> | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.ko.md">한국어 (Korean)</a> | <a href="README.id.md">Bahasa Indonesia</a> | <a href="README.ms.md">Bahasa Melayu</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.hi.md">हिन्दी (Hindi)</a> | <a href="README.ar.md">العربية (Arabic)</a> | <a href="README.ru.md">Русский (Russian)</a> | Українська (Ukrainian) | <a href="README.es.md">Español (Spanish)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a> | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a>
</p>

</div>

---

> [!TIP]
> ### ✨ Головні новації — останній реліз `v1.6.1` ([CHANGELOG](CHANGELOG.md))
> * **Енергонезалежний чорний ящик роутера Before+After (`v1.6.0`):** Зберігає сиру телеметрію до самовідновлення (`/userconfig/hs-blackbox`, 3 повні слоти + 5 записів історії `<= 16 KB` Flash) і фіксує `AFTER` + `DIFF` після ручного перезавантаження чи відновлення, з миттєвим бекапом в Axiom Cloud (`OPEN`+`COMPLETE`), `ROUTER_HEARTBEAT`, `homeshield blackbox` та `homeshield monitor`.
> * **Без перепрошивки ROM — безпечно для заводської прошивки:** Працює безпосередньо на штатній прошивці провайдера в оперативній пам'яті (`/var/tmp`) з ізольованими файлами в `/userconfig/` (ніколи не зачіпає розділи ОС); видаляється до заводського стану за **< 30 секунд** (`PON_6.0` використовує стандартне відновлення `config.bin` через веб-інтерфейс — див. [FAQ](docs/FAQ.md)).
> * **Пакет продуктивності автономного маршрутизатора (`v1.5.x` — перевірено на практиці на ZTE F6107A):** Двостекові упаковані hosts (`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, нульовий витік IPv6 AAAA) + `hosts-balanced.txt` (збалансований профіль на 175 тис. доменів із понад 552 000 повних стрічок) + автоматичне повернення купи `dnsmasq` (`48 MB`) + налаштування VM ядра (`min_free_kbytes=4096`, `vfs_cache_pressure=150`) скоротили RSS `dnsmasq` з **77.7 -> 22.9 MB (-71%)**, використання `/var` tmpfs з **59% -> 13% (-79%)**, `/userconfig` Flash з **77% -> 33% (-57%)** та збільшили `MemAvailable` з **24.7 -> 97.1 MB (+3.9×)**.
> * **Орієнтована на результат квота загроз 60/25/5/5/5 і захисний DNS рівня 2:** Гарантує захист насамперед за критичністю — P0 Шахрайство та азартні ігри Таїланду / Південно-Східної Азії (60%), P1 Шкідливе ПЗ / фішинг (25%), P2 Телеметрія Smart TV / IoT (5%), P3 Протидія обходу DoH / VPN (5%), P4 Реклама з високим консенсусом (5%) + стиснення субдоменів + опційний захисний DNS рівня 2 (`1.1.1.2` + `9.9.9.9` з резервуванням провайдера, перевірено на AIS Playbox).
> * **100% автономна спостережуваність маршрутизатора та незалежне відновлення пересилання LAN:** Пряме надсилання інцидентів із маршрутизатора до Axiom Cloud без навантаження на ROM (`560 KB` RSS Rust-демона проти базових `408 kB`, `0 B` зносу Flash, `TLS_VERIFY=auto`, підтверджено E2E HTTP 200) + нативний Rust-монітор LAN 24/7 (`8.6 MB` RSS) + перевірене хаос-тестуванням самовідновлення `ip_forward=0 -> 1` за **53.36 с** (незалежно від WAN) і живе відновлення ZTE Deceive DNAT без перезавантаження.
> * **Безпечніші релізи ARMv7 і розгортання на маршрутизаторах / безпека та управління релізами:** Кожен релізний бінарний файл ARMv7 (`statically linked musl`) підписаний **безключовим підписом Cosign** (Sigstore) і має **походження збірки SLSA Level 3**, жорстко закодований резервний пароль `admin` маршрутизатора видалено, робочі процеси мають мінімальні привілеї та обов'язкові ворота схвалення Canary (некероване автоматичне розгортання на маршрутизатор із CI не рекомендується).
> * **Сумісність із PON 7.0 і локалізовані огляди релізів:** Додано Factory Mode Protocol V3 (`re_rand=`), офлайновий HTTP-симулятор, зіставлення запрошення BusyBox і зрозумілішу криптографічну діагностику (**перевірка на фізичному обладнанні PON 7.0 ще триває**). Усі 16 файлів README синхронізовано з `CHANGELOG.md`.

| Показник (ZTE F6107A) | v1.2.0 | v1.5.5 | Покращення |
| :--- | :---: | :---: | :---: |
| **`dnsmasq` RAM (RSS)** | 77.7 MB | **22.9 MB** | **-71%** |
| **Використання `/var` tmpfs** | 59% | **13%** | **-79%** |
| **`/userconfig` Flash** | 77% | **33%** | **-57%** |
| **`MemAvailable` (вільна RAM)** | 24.7 MB | **97.1 MB** | **+3.9×** |

<p align="center">
  <img src="docs/images/poster_en_v155.jpg" alt="Постер оновлення продуктивності HomeShield v1.5.5" width="520" />
</p>

---

## 🛑 Сучасна епідемія кіберзлочинності: чому браузерні блокувальники реклами не працюють

У минулому блокувальники реклами були лише зручністю для приємнішого вигляду сторінок. Сьогодні недобросовісна реклама та шкідливі домени перетворилися на **витончену фінансову кіберзброю**:

> ### ⚠️ Загроза, спрямована на родини та літніх людей
> * **Підроблені державні та банківські APK:** Шахраї скуповують дешеві рекламні місця в провідних рекламних мережах і соціальних мережах, імітуючи офіційні державні земельні відомства, електропостачальні компанії або банківські кредити під низький відсоток. Один випадковий клік змушує жертв завантажити APK для крадіжки облікових даних або віддаленого доступу.
> * **Сліпа зона вбудованих веб-переглядачів (webview):** Мільйони користувачів відкривають шкідливі посилання безпосередньо у **вбудованих веб-переглядачах LINE, Facebook, Messenger і TikTok**. Розширення для браузера, як-от uBlock Origin, **не можуть працювати** всередині цих застосунків.
> * **Smart TV та IoT як неконтрольовані шпигуни:** Телевізори Smart TV, дешеві стрімінгові приставки та камери спостереження IoT безперервно передають поведінкову аналітику або ризикують бути захопленими в ботнети. На Smart TV неможливо встановити антивірус.
> * **Діти та пастки азартних ігор:** Портали з мультфільмами, аніме та іграми переповнені оманливими спливними вікнами, які перенаправляють дітей на онлайн-казино, слоти та контент для дорослих.

### 🛡️ HomeShield: ваша перша лінія захисту
**HomeShield** усуває цю епідемію в самому корені, перетворюючи стандартні домашні шлюзи та широкосмугові маршрутизатори на **DNS-кіберщит рівня 7 (Layer 7)**, який неможливо обійти. Він перехоплює та відкидає небезпечний трафік для кожного смартфона, планшета, ПК і Smart TV у вашому домі ще до того, як шкідливі пакети досягнуть екранів вашої родини.

---

## 🏛️ 4 ключові стовпи безпеки

<p align="center">
  <img src="docs/images/security-pillars.png" alt="4 ключові стовпи безпеки HomeShield" width="100%" />
</p>

<table width="100%">
  <tr>
    <td width="50%" valign="top">
      <h3>1. 🛑 Захист від шахрайства та фінансової кіберзлочинності</h3>
      <ul>
        <li><b>Підроблені банківські й державні портали:</b> Перенаправляє в «чорну діру» (sinkhole) домени, схожі на фішингові, та тайпсквотингові URL, які імітують офіційні установи.</li>
        <li><b>Щит від шкідливої реклами (Malvertising):</b> Нейтралізує оманливі рекламні мережі, що поширюють шкідливі Android APK і збирачі облікових даних.</li>
        <li><b>Миттєве роз'єднання без переходів (Zero-Hop):</b> Миттєво розпізнає шкідливі домени як <code>0.0.0.0</code> і <code>::</code>, перериваючи з'єднання за &lt; 0.1 мс без затримок очікування таймауту.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>2. 🔞 Захист родини та дітей</h3>
      <ul>
        <li><b>Блокувальник азартних ігор і слот-пасток:</b> Відкидає агресивну pop-under рекламу, банери слот-казино та хижацькі гральні мережі.</li>
        <li><b>Безпечний перегляд на всіх пристроях:</b> Працює автоматично на всіх особистих пристроях, гостьовому Wi-Fi та ігрових консолях без налаштування кожного клієнта окремо.</li>
        <li><b>Гарантія захисту літніх людей:</b> Бабусі, дідусі й батьки, які користуються LINE чи Facebook, захищені безперервно та без будь-якого налаштування.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>3. 📱 Універсальний щит приватності для IoT і пристроїв</h3>
      <ul>
        <li><b>Інтеграція CleanYourTV і пристроїв Android:</b> Вимикає нав'язливу телеметрію OEM-виробників і спонсоровану рекламу на Android/Google TV, смартфонах (Xiaomi, Huawei, OPPO, Samsung) і стрімінгових приставках через Wi-Fi без встановлення застосунків на пристрій.</li>
        <li><b>Блокування телеметрії IP-камер і розумних колонок:</b> Зупиняє витік поведінкових даних на хмарні сервери з пристроїв Reolink, Dahua, Hikvision, Amazon Echo, Google Nest і Tuya.</li>
        <li><b>Щит телеметрії ПК Windows/macOS:</b> Блокує кінцеві точки телеметрії ОС Microsoft та Apple на рівні DNS, охоплюючи всі ПК і Mac у локальній мережі без жодного клієнтського ПЗ.</li>
        <li><b>Припинення зв'язку з C2 і ботнетами:</b> Забороняє скомпрометованим IoT-пристроям і камерам надсилати маяки на сервери керування та контролю (C2).</li>
        <li><b>Безпека операторських приставок:</b> Автоматично розпізнає та зберігає працездатність IPTV-приставок провайдера, гарантуючи нульові перебої легітимних трансляцій.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>4. ⚡ Перевага нульових витрат на обладнання</h3>
      <ul>
        <li><b>Raspberry Pi не потрібен:</b> Працює безпосередньо на вашому наявному широкосмуговому маршрутизаторі (заощаджуючи $80+ на обладнанні та постійних витратах на електроенергію).</li>
        <li><b>Надлегкий Rust:</b> Споживає лише <code>408 kB RAM (VmRSS)</code> на двоядерних маршрутизаторах ARMv7 — жодних сплесків CPU чи затримок мережі.</li>
        <li><b>Нульовий знос Flash (NAND):</b> Використовує потокові 64-бітні контрольні суми FNV-1a, щоб пропускати зайві записи у Flash-пам'ять маршрутизатора.</li>
      </ul>
    </td>
  </tr>
</table>

---

## 📊 Вичерпне порівняння: HomeShield проти альтернатив

| Функція / Можливість | HomeShield (Шлюз) | Pi-hole / AdGuard Home | Браузерні розширення (uBlock) | Платна послуга провайдера «Safe Net» |
| :--- | :---: | :---: | :---: | :---: |
| **Вартість додаткового обладнання** | **$0 (наявний маршрутизатор)** | ❌ $60–$100 (Raspberry Pi) | $0 | $0 |
| **Щомісячна підписка** | **$0 (безкоштовно й відкритий код)** | $0 | $0 | ❌ $2–$5 / місяць |
| **Захист Smart TV та IoT** | **Так — усі пристрої Android** | Так | ❌ Неможливо | Обмежено |
| **Захист веб-переглядачів LINE/Facebook** | **Так (на всю мережу)** | Так | ❌ Не працює в застосунках | Частково |
| **Апаратний захист від обходу** | **Так (iptables/ip6tables)** | ❌ Потребує правил маршрутизатора | ❌ Не контролює пристрій | ❌ Легко обійти |
| **Приватність і відсутність логування DNS** | **100% приватно в LAN** | 100% приватно | 100% приватно | ❌ Продає DNS-метадані |
| **Споживання пам'яті** | **408 kB (Rust-демон)** | 50–150 MB | 100–300 MB / вкладка | Хмарне керування |
| **Єдина точка відмови** | **Автоматичний відкат на Shell** | ❌ Пошкодження SD-картки = офлайн | Лише збій застосунку | Збій у провайдера |

---

## ⚡ Як це працює

HomeShield функціонує у три автономні фази операторського класу:

<table align="center" width="100%">
  <tr>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-1-deploy.png" alt="Крок 1: Розгортання однією командою" width="100%" /><br/>
      <b>1. Розгортання однією командою</b><br/>
      <sub>Розгортає статичний soft-float ARMv7 Rust-демон (<code>445 KB</code>) в RAM маршрутизатора, перевіряє справність ABI за допомогою canary-перевірок і надійно зберігає у Flash.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-2-autonomous.png" alt="Крок 2: Автономна синхронізація загроз" width="100%" /><br/>
      <b>2. Автономна синхронізація загроз</b><br/>
      <sub>Щоденно синхронізується з CDN рівня Tier 0 за допомогою дельта-перевірок FNV-1a 64-bit без зносу пам'яті. Самовідновлюється за &lt;5 с, якщо прошивка шлюзу перезаписує <code>/var/tmp/hosts</code>.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-3-toggle.png" alt="Крок 3: Миттєвий перемикач" width="100%" /><br/>
      <b>3. Миттєвий перемикач</b><br/>
      <sub>Перемикайте між <code>ACTIVE</code> і <code>PAUSED</code> однією командою для діагностичного тестування або перегляду трансляцій із рекламою без перезавантаження.</sub>
    </td>
  </tr>
</table>

---

## 📊 Реальна перевірка: до і після

Живе тестування проведено на незалежному наборі [TurtleCute Ad Blocker Test suite](https://adblock.turtlecute.org/) (130 рекламних серверів, трекерів аналітики, точок телеметрії та спливних вікон) із використанням функції **Toggle** під автоматизацією браузера Chrome через Kapture MCP (повторно зафіксовано 2026-11-26 на ZTE F6107A):

<p align="center">
  <img src="docs/images/verification-score.png" alt="Результат перевірки HomeShield у TurtleCute" width="100%" />
</p>

<table align="center" width="100%">
  <tr>
    <th align="center" width="50%">❌ ДО (PAUSED / Без захисту)</th>
    <th align="center" width="50%">✅ ПІСЛЯ (ACTIVE / HomeShield увімкнено)</th>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/before-pause.png" alt="До HomeShield: 8 заблоковано, рейтинг 6%" width="100%" /><br/>
      <b>Рейтинг: 6% (8 / 130 заблоковано)</b><br/>
      <sub>Понад 122 рекламних трекерів, викликів телеметрії OEM і маяків аналітики безперешкодно просочувалися через мережу.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/after-active.png" alt="Після HomeShield: 126 заблоковано, рейтинг 97%" width="100%" /><br/>
      <b>Рейтинг: 97% (126 / 130 заблоковано)</b><br/>
      <sub><b>126 доменів реклами та трекерів заблоковано на рівні маршрутизатора (лише 4 не заблоковано)</b>. Інші 4 — це суто браузерні тести (2 косметичні рекламні заглушки + 2 власні скрипти <code>ads.js</code>/<code>pagead.js</code>), які DNS-фільтрація не бачить.</sub>
    </td>
  </tr>
</table>

> [!NOTE]
> **Чому 97% — це максимум, досяжний на мережевому рівні DNS:** DNS-фільтрація (sinkhole) працює на рівні розпізнавання доменів Layer 7. Елементи, що проходять у наборі тестів, — це косметичні правила приховування CSS-елементів та вбудоване в сторінку впровадження скриптів JavaScript, які можуть приховати лише браузерні розширення на кшталт uBlock Origin. Кожен мережевий рекламний запит було заблоковано на `0.0.0.0` із **нульовою затримкою**.

> [!TIP]
> **Автоматична 24-годинна синхронізація загроз із TurtleCute:** Офіційні [списки блокування TurtleCute](https://github.com/Turtlecute33/adblocktest) (`d3host.txt` і `d3host.adblock`) інтегровані безпосередньо в щоденний цикл збірки CDN рівня Tier 0 HomeShield (`.github/workflows/compile-blocklist.yml`) і резервні конфігурації маршрутизатора (`config/adblock.conf`), що забезпечує безперервну синхронізацію та відсутність регресій щодо тестових кінцевих точок.

---

## 🏛️ Архітектура

HomeShield використовує **розділену периферійну архітектуру без проміжних переходів (Decoupled, Zero-Hop Edge Architecture)**. Маршрутизатор виконує загальномережеве перехоплення DNS без жодних додаткових переходів, тоді як очищення Smart TV працює як незалежна допоміжна утиліта через LAN ADB.

```mermaid
graph TD
    subgraph Tier0["☁️ Хмарна периферія Tier 0 — щоденно в GitHub Actions"]
        T0A["📥 Завантаження 29 живих стрічок
Реклама / Шахрайство / Thai-SEA / IoT / ПК"]
        T0B["🔄 Дедуплікація 552 000+ → 175k збалансованих
Квота 60/25/5/5/5 + пакування субдоменів"]
        T0C["🚀 Публікація в CDN (hosts-balanced.txt)
🔐 ARMv7 musl: Cosign + SLSA L3"]
        T0A --> T0B --> T0C
    end
    Tier0 -.->|"⬇️ Щоденне HTTP-завантаження (86400 с)"| Router
    subgraph Router["🌐 Штатний маршрутизатор провайдера — без перепрошивки ROM (ZTE · Huawei · ASUS · OpenWrt / ARMv7)"]
        subgraph Daemon["⚙️ homeshield-daemon (/var/tmp + /userconfig/)"]
            D1["🦀 408–560 kB VmRSS Rust
0 B зносу Flash (дельта FNV-1a)"]
            D2["🩹 Самовідновлення: ip_forward=0→1 (53.36 с)
і ZTE Deceive DNAT (без перезавантаження)"]
            D3["⚡ Автоповернення купи (48 MB)
і налаштування VM ядра"]
        end
        subgraph IPTables["🔒 Антиобхід iptables та ip6tables"]
            IP4["IPv4: NAT REDIRECT
UDP/TCP 53 → dnsmasq"]
            IP6["IPv6: FORWARD REJECT
port 53 / 853 (Анти-DoT)"]
        end
        subgraph Dnsmasq["🛡️ dnsmasq Dual-Stack Packed (9/рядок, 22.9 MB RSS)"]
            DS1["🚫 Заблоковано → 0.0.0.0 та ::
Нульовий витік IPv6 AAAA"]
            DS2["✅ Дозволено → опційний Layer 2 DNS
1.1.1.2 + 9.9.9.9 (резерв провайдера)"]
        end
    end
    subgraph Obs["📡 Автономна спостережуваність і DVR"]
        AX["☁️ Прямий відправник Axiom Cloud
(TLS_VERIFY=auto, 0 B Flash)"]
        MON["🖥️ Нативний Rust 24/7 LAN-монітор
(8.6 MB RSS, опційно)"]
    end
    subgraph Clients["📱 Захищені пристрої LAN"]
        Mobile["💻 Мобільні та ПК
iOS · Android · Mac · Windows"]
        SmartTV["📺 Smart TV / IoT / IPTV
Телеметрію заблоковано · AIS Playbox безпечно"]
    end
    Daemon -->|"🔐 Захист від обходу"| IPTables
    IPTables -->|"↩️ Перенаправлення DNS"| Dnsmasq
    Dnsmasq -->|"Sinkhole / Пересилання"| Mobile
    Dnsmasq -->|"Sinkhole / Пересилання"| SmartTV
    Daemon -.->|"📤 Інциденти DVR"| AX
    MON -.->|"🔍 Зондування LAN"| Router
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
    %% Огляд ієрархії відкоту
    subgraph Rollback["🔄 4-рівнева ієрархія відкоту HomeShield"]
        L1["🟢 Рівень 1: М'який відкат (Toggle)\nМиттєва пауза — < 100 мс"]
        L2["🟡 Рівень 2: Перемикання рушія (Rust → Shell)\nРезерв без простою — < 5 с"]
        L3["🔴 Рівень 3: Повне повернення шлюзу\nЧисте видалення й заводський стан — < 30 с"]
        L4["🔵 Рівень 4: Відкат Smart TV\nВідновлення через ADB в 1 клік — < 10 с"]
    end

    %% Деталі рівня 1
    subgraph L1_Detail["🟢 Рівень 1: Миттєвий м'який відкат"]
        L1_When["⚡ Коли: користувач повідомляє про проблему із сайтом;\nпотрібне негайне розблокування"]
        L1_Action["💻 Дія: python3 homeshield.py toggle\n--ip 192.168.1.1"]
        L1_Time["⏱️ Час: < 1 секунди"]
        L1_Impact["✅ Вплив: повертає DNS у прозорий режим\nбез блокування; демон залишається активним"]
    end

    %% Деталі рівня 2
    subgraph L2_Detail["🟡 Рівень 2: Відкат на резервний рушій"]
        L2_When["⚡ Коли: паніка ядра демона або\nпопередження архітектури"]
        L2_Action["💻 Дія: python3 homeshield.py deploy\n--ip 192.168.1.1 --engine shell"]
        L2_Time["⏱️ Час: < 5 секунд"]
        L2_Impact["✅ Вплив: зупиняє бінарний файл Rust, активує\nцикл adblock.sh + watchdog.sh"]
    end

    %% Деталі рівня 3
    subgraph L3_Detail["🔴 Рівень 3: Повний відкат шлюзу"]
        L3_When["⚡ Коли: оновлення прошивки шлюзу,\nобслуговування провайдером або остаточне видалення"]
        L3_Action["💻 Дія: python3 homeshield.py uninstall\n--ip 192.168.1.1"]
        L3_Time["⏱️ Час: < 30 секунд"]
        L3_Impact["✅ Вплив: 100% відновлення заводського стану;\nжодних зайвих файлів на Flash ROM"]
    end

    %% Ручний аварійний рівень 3
    subgraph L3_Manual["🚨 Рівень 3: Ручний аварійний режим (Telnet)"]
        M1["1. killall homeshield-daemon\n    watchdog.sh adblock.sh"]
        M2["2. iptables/ip6tables -D\n    очистити всі правила перенаправлення DNS"]
        M3["3. Відновити /var/tmp/hosts.base\n    (резерв: 127.0.0.1 localhost)\n    killall -HUP dnsmasq"]
        M4["4. rm -rf /userconfig/homeshield-*\n    /userconfig/adblock.*\n    /userconfig/watchdog.sh\n    /userconfig/whitelist.txt"]
    end

    %% Деталі рівня 4
    subgraph L4_Detail["🔵 Рівень 4: Відкат пристрою та Smart TV"]
        L4_When["⚡ Коли: очищений пакет TV/пристрою\nспричиняє небажаний побічний ефект в інтерфейсі"]
        L4_Action1["🤖 Авто: sh backups/restore_ip_ts.sh"]
        L4_Action2["💻 CLI: cargo run --release --manifest-path rust/Cargo.toml\n-p homeshield-cli -- device restore --target device_ip"]
        L4_Impact["✅ Вплив: повторно вмикає всі вимкнені\nпакети Android до початкового стану"]
    end

    %% Зв'язки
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

    %% Стилі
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

**Діаграма архітектури також доступна як окремий файл:** [`docs/architecture.mermaid`](docs/architecture.mermaid)

---

## 🛠️ Швидкий старт

### 1. Передумови
- **Rust CLI (рекомендовано):** інструментарій Rust (`cargo`) на вашій робочій станції керування (macOS / Linux / Windows)
- **Python CLI (сумісність із попередніми версіями):** Python 3.9+ (`python3 homeshield.py ...`)
- Цільовий маршрутизатор доступний у локальній мережі LAN (типово `192.168.1.1`) через Telnet або Factory Mode

### 2. Розгортання однією командою
Розгорніть вбудований Rust-демон на свій маршрутизатор:
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- deploy --ip 192.168.1.1 --engine auto
# Або через обгортку сумісності Python:
python3 homeshield.py deploy --ip 192.168.1.1 --engine rust

# Захищений ZTE F6107A (PON_6.0 / PON_7.0+) або власні облікові дані Telnet:
# (unlock-config типово вмикає лише локальний доступ RemoteAccess=0 із білим списком RFC1918 та правами 0600; додавайте --allow-remote-admin лише якщо потрібен доступ із WAN)
python3 homeshield.py unlock-config --config config.bin --inspect
python3 homeshield.py unlock-config --config config.bin --serial <GPON_SN> --mac <MAC>
# Якщо Payload Type 5 використовує власний ключ провайдера, передайте явні hex-ключі (або HOMESHIELD_CONFIG_KEY / HOMESHIELD_CONFIG_IV):
python3 homeshield.py unlock-config --config config.bin --key hex:<64-hex> --iv hex:<32-hex>
# Після відновлення config_unlocked.bin через веб-інтерфейс (порти LAN 2-4):
python3 homeshield.py deploy --ip 192.168.1.1 --no-factory --telnet-user root --telnet-pass admin
# Або передайте власні облікові дані Factory Mode (коли активний PON_7.0 re_rand= Protocol V3 / захищений webFac):
python3 homeshield.py deploy --ip 192.168.1.1 --factory-user <user> --factory-pass <pass>
```
*(HomeShield автоматично запускає Canary-тест у тимчасовій RAM. Якщо бінарний файл не проходить перевірку, система плавно відкочується на рушій POSIX shell.)*

### 2a. Статус розгортання CI/CD
Репозиторій містить робочі процеси GitHub Actions для тестів, артефактів збірки ARMv7, публікації списків блокування та запропонованого шляху розгортання на маршрутизатор. **Робочий процес розгортання на маршрутизатор ще не перевірений для некерованого виробничого використання.** Його тест QEMU наразі не завершує завдання надійно з помилкою, вхідний параметр `skip_canary` не використовується, а ручний запуск також активує завдання релізу.

Завдання розгортання на маршрутизатор додатково потребує виділеного self-hosted runner усередині LAN (мітки `self-hosted`, `linux`, `arm`), захищених середовищ GitHub і секретів `ROUTER_IP`, `ROUTER_FACTORY_USER` та `ROUTER_FACTORY_PASS`. Runner не повинен виконувати недовірений код pull request. Сама наявність файлів робочих процесів не означає налаштованості runner чи готовності до промислової експлуатації.

Точні локальні перевірки, межі робочих процесів і відкриті запобіжники CI/CD наведено в [CONTRIBUTING.md](CONTRIBUTING.md) та [інженерній передачі справ](docs/HANDOFF.md). Використовуйте [`rust-daemon.yml`](.github/workflows/rust-daemon.yml) лише для артефактів збірки/тестування; він не виконує розгортання на маршрутизатор.

### 3. Перевірка поточного стану
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- status --ip 192.168.1.1
```
*Приклад виводу:*
```text
Executing 'status' on router 192.168.1.1...
STATUS: ACTIVE
BLOCKED_DOMAINS: 285865
LAST_UPDATE: 2026-11-25 03:06:17
NEXT_UPDATE: IN 0d 23h (autonomous)
ROUTER_AUTONOMY: FULLY_AUTONOMOUS (Rust Daemon PID 10789)
```

### 4. Перемикання захисту (Active ⇄ Paused)
Тимчасово призупиняйте або відновлюйте захист без жодного простою мережі, без перезавантажень маршрутизатора й без розриву з'єднань:

<p align="center">
  <img src="docs/images/toggle-feature.png" alt="Функція перемикання HomeShield" width="100%" />
</p>

```bash
# Перемикання стану однією командою
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- toggle --ip 192.168.1.1
```

**Як це працює:**
- **Атомарна заміна в пам'яті:** Замінює активну таблицю hosts у тимчасовій RAM (`/var/tmp`) і надсилає `dnsmasq` сигнал `SIGHUP`. Перемикання триває `< 100 мс` без втрати пакетів у польоті.
- **Демон залишається живим:** Фоновий автономний наглядач і 24-годинний таймер оновлення продовжують працювати без перешкод.
- **Миттєва діагностична перевірка:** У стані `PAUSED` заблоковані запити розпізнаються на свою справжню вищестоящу IP-адресу (`142.250.66.110`). У стані `ACTIVE` усі 175 тис.+ збалансованих доменів (із понад 552 тис. повних стрічок) негайно скидаються на `0.0.0.0` і `::`.

### 5. Керування білим списком і життєвим циклом
Власні домени можна додавати до білого списку, а захист запускати, ставити на паузу або перевіряти будь-коли через Rust CLI або Python CLI:
```bash
# Переглянути активний білий список
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist list --ip 192.168.1.1
# Або через Python: python3 homeshield.py whitelist --whitelist-action list

# Додати домен
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist add custom-domain.com --ip 192.168.1.1
# Або через Python: python3 homeshield.py whitelist --whitelist-action add --domain custom-domain.com

# Видалити домен
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist remove custom-domain.com --ip 192.168.1.1
# Або через Python: python3 homeshield.py whitelist --whitelist-action remove --domain custom-domain.com

# Явне керування життєвим циклом (запуск/відновлення, зупинка/пауза, перевірка)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- stop --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- start --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- check --ip 192.168.1.1
```

### 6. Універсальний щит телеметрії пристроїв і Smart TV (`device` / `tv`)
Працює на **Android TV, смартфонах/планшетах (Xiaomi, Samsung, Huawei, OPPO, Vivo), IP-камерах і розумних хабах** — встановлення застосунків не потрібне:
```bash
# 1. Виявити телевізори, телефони, камери та пристрої IoT за DHCP/ARP маршрутизатора (паралельне зондування)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device discover --ip 192.168.1.1
# Або застарілий псевдонім: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- tv discover --ip 192.168.1.1

# 2. Проаналізувати встановлений bloatware і пакети телеметрії OEM на цільовому пристрої
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device analyze --target 192.168.1.50

# 3. Змоделювати очищення без внесення змін (пробний запуск)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50 --dry-run

# 4. Виконати безпечне очищення (створює JSON-знімок і автономний скрипт відкоту)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50

# 5. Відновити початковий стан у будь-який момент
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
# Або через Python: python3 homeshield.py device --tv-action restore --tv-ip 192.168.1.50
```

---

## 🌐 Джерела аналітики загроз і життєвий цикл оновлень

HomeShield курує та синхронізує **29 активних, перевірених вищестоящих стрічок аналітики загроз**, які охоплюють звичайну рекламу, шахрайство в Таїланді й Південно-Східній Азії, гральні пастки та нативну телеметрію OEM на Smart TV, смартфонах, IoT-камерах, розумних колонках і ПК Windows/macOS. Усі списки щоденно компілюються в GitHub Actions у єдину двостекову таблицю DNS sinkhole (`hosts.txt`) і публікуються на GitHub Pages CDN.

### 🛡️ Таксономія перевірених вищестоящих стрічок (29 живих стрічок)

| Категорія / Рівень | Вищестояще джерело й постачальник | Цільові загрози, що блокуються | Частота оновлення джерела |
| :--- | :--- | :--- | :---: |
| **Глобальний антирекламний захист і трекери** | • [HaGeZi Multi NORMAL](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Ultimate](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Popup Ads](https://github.com/hagezi/dns-blocklists) | Міжсайтові рекламні мережі, pop-under реклама, маяки телеметрії, агресивні трекери | Щоденно |
| **Фінансове шахрайство та фішинг** | • [HaGeZi Fake Domains](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Threat Intelligence Feeds (TIF Mini)](https://github.com/hagezi/dns-blocklists)<br/>• [StevenBlack Fake News & Gambling](https://github.com/StevenBlack/hosts) | Фішингові банківські портали, підроблені державні кредитні APK, тайпсквотингові домени, збір облікових даних | Щоденно |
| **Регіональні загрози Таїланду й ПСА** | • [hostsVN (SEA Ads & Gambling)](https://github.com/bigdargon/hostsVN)<br/>• [Thai Adblock List (PhyschicWinter9)](https://github.com/PhyschicWinter9/thai-adblock-list)<br/>• [AdBlock Thai Filters (Ads & NextDNS/ABP)](https://github.com/Faelayis/AdBlock-Thai-Filters) | Оманливі спливні вікна Таїланду й ПСА, локальні нелегальні гральні портали, регіональні шахрайські трекери | Щоденно |
| **Азартні ігри та контент для дорослих** | • [HaGeZi Gambling Medium](https://github.com/hagezi/dns-blocklists)<br/>• StevenBlack Gambling Alternates | Нелегальні онлайн-казино, перенаправлення на слот-казино, оманлива хижацька ігрова реклама | Щоденно |
| **Універсальний IoT, Smart TV і мобільні OEM** | • HaGeZi Native Samsung, LG webOS & Roku<br/>• HaGeZi Native Xiaomi, Huawei, OPPO/Realme & Vivo<br/>• HaGeZi Native Amazon (Echo/FireTV) & Apple<br/>• HaGeZi Native TikTok Telemetry | Голосова/переглядова аналітика Smart TV, телеметрія OEM смартфонів, маяки Alexa/HomePod та IoT | Щотижня / Щоденно |
| **Телеметрія Windows і настільних систем** | • [HaGeZi Native Windows & Office](https://github.com/hagezi/dns-blocklists)<br/>• [WindowsSpyBlocker (crazy-max)](https://github.com/crazy-max/WindowsSpyBlocker) | Діагностичні вивантаження Windows 10/11, маяки телеметрії Microsoft Office та Edge | Щотижня / Щоденно |
| **Паритет із набором тестів Adblock** | • [TurtleCute d3host.txt](https://github.com/Turtlecute33/adblocktest)<br/>• TurtleCute d3host.adblock | Безперервна синхронізація з незалежним контрольним набором TurtleCute зі 130 кінцевих точок | Щотижня |
| **Shadowrocket і стрімінг** | • [Johnshall Shadowrocket Ad Rules](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever)<br/>• [h2y Shadowrocket Top 500 Banlist](https://github.com/h2y/Shadowrocket-ADBlock-Rules)<br/>• [Froggeric NoYouTubeAdsDNS](https://github.com/froggeric/DNS-blocklists) | Стрімінгові рекламні сервери, азійські рекламні мережі, мобільна міжсторінкова телеметрія | Щотижня |
| **Захист від обходу та витоків DoH** | • HaGeZi DoH / VPN / Proxy Bypass<br/>• HomeShield Canary Injections (`use-application-dns.net`, `mask.icloud.com`) | Неконтрольовані обходи через шифрований DNS, тригери Firefox DoH, витоки Apple Private Relay | Щоденно |

### 🔄 Як працюють оновлення та патерни проєктування продуктивності

HomeShield доставляє щоденні оновлення з нульовим простоєм, мінімальним споживанням RAM (`408 kB`) та без зайвого зносу Flash завдяки чистим системним патернам проєктування:

```mermaid
graph TD
    %% Хмарна автоматизація Tier 0
    subgraph Tier0["☁️ Хмарна автоматизація Tier 0 — щоденно о 23:00 UTC / 06:00 ICT Бангкок"]
        GH["🤖 GitHub Actions"]
        Pull["📥 Завантаження 29 стрічок\nJoinSet паралельно"]
        Dedup["🔄 Дедуплікація 552k+\n→ 175k збалансованих (60/25/5/5/5)"]
        CDN["🚀 Публікація в CDN\nhosts.txt на GitHub Pages"]
        GH --> Pull --> Dedup --> CDN
    end

    %% Щоденне HTTP-завантаження
    CDN -.->|"⬇️ Щоденний HTTP-запит (86400 с)"| Supervisor

    %% Наглядач широкосмугового шлюзу
    subgraph Supervisor["⚙️ Наглядач широкосмугового шлюзу — Rust-демон (оптимізований патернами проєктування)"]
        Step1["🏗️ Крок 1: Builder + Flyweight\nПопереднє виділення HashSet 300k+ і Arc-Whitelist — 0 клонів"]
        Step2["🔐 Крок 2: Цілісність і FNV-1a\nДельта-перевірка потокового буфера 128 KB → 0 записів на Flash"]
        Step3["📊 Крок 3: Cache-Aside і Pool\nПобічний файл O(1) domain_count + повторне використання буферів String"]
        Step4["⚡ Крок 4: Атомарна заміна в пам'яті\nSIGHUP до dnsmasq — < 100 мс, нуль втрачених пакетів"]
        Step1 --> Step2 --> Step3 --> Step4
    end

    %% Стилі
    classDef tier0 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef supervisor fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef step fill:#f5f5f5,stroke:#616161,stroke-width:1px,stroke-dasharray: 5 5,color:#212121

    class Tier0 tier0
    class Supervisor supervisor
    class Step1,Step2,Step3,Step4 step
```

**Діаграма життєвого циклу оновлень також доступна як окремий файл:** [`docs/update-lifecycle.mermaid`](docs/update-lifecycle.mermaid)

---

### Діаграма послідовності відкоту

```mermaid
sequenceDiagram
    participant User as Адміністратор
    participant CLI as homeshield.py / CLI
    participant Router as Маршрутизатор-шлюз
    participant TV as Smart TV / Пристрій

    %% Рівень 1
    User->>CLI: python3 homeshield.py toggle --ip 192.168.1.1
    CLI->>Router: Атомарна заміна /var/tmp/hosts ← /var/tmp/hosts.base
    CLI->>Router: SIGHUP dnsmasq
    Router-->>User: PAUSED (< 100 мс)

    %% Рівень 2
    User->>CLI: python3 homeshield.py deploy --engine shell
    CLI->>Router: kill homeshield-daemon
    CLI->>Router: Запуск циклу adblock.sh + watchdog.sh
    Router-->>User: Shell-рушій активний (< 5 с)

    %% Рівень 3 (CLI)
    User->>CLI: python3 homeshield.py uninstall
    CLI->>Router: Зупинити процеси, очистити iptables, відновити hosts
    CLI->>Router: rm -rf /userconfig/homeshield-*
    Router-->>User: Заводський стан (< 30 с)

    %% Рівень 3 (Ручний Telnet)
    User->>Router: telnet 192.168.1.1
    User->>Router: killall + iptables -D + відновлення hosts + rm -rf
    Router-->>User: Заводський стан

    %% Рівень 4
    User->>CLI: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
    CLI->>TV: ADB: pm enable packages...
    TV-->>User: Усі пакети відновлено (< 10 с)
```

### Діаграма послідовності оновлення

```mermaid
sequenceDiagram
    participant GH as GitHub Actions
    participant CDN as CDN рівня Tier 0 (GitHub Pages)
    participant Daemon as Rust-демон (Маршрутизатор)
    participant DNS as dnsmasq

    GH->>GH: Завантаження 29 стрічок паралельно (JoinSet)
    GH->>GH: Дедуплікація 552k+ → 175k збалансованих (60/25/5/5/5)
    GH->>GH: Застосування білого списку
    GH->>CDN: Публікація hosts.txt на GitHub Pages

    Daemon->>CDN: Щоденний HTTP GET (інтервал 86400 с)
    CDN-->>Daemon: hosts.txt + ETag/Last-Modified

    alt Вміст не змінився (збіг FNV-1a)
        Daemon->>Daemon: Пропустити запис у Flash і перезавантаження dnsmasq
    else Вміст змінився
        Daemon->>Daemon: Builder + Flyweight (попереднє виділення HashSet)
        Daemon->>Daemon: Перевірка цілісності + потокова дельта FNV-1a
        Daemon->>Daemon: Cache-Aside + Pool (побічний файл O(1))
        Daemon->>Daemon: Атомарна заміна в пам'яті у /var/tmp/hosts
        Daemon->>DNS: SIGHUP (перезавантаження < 100 мс, нуль втрачених пакетів)
    end
```

#### Як запустити оновлення вручну:
```bash
# Через Rust CLI:
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- update --ip 192.168.1.1

# Через Python CLI:
python3 homeshield.py update --ip 192.168.1.1
```

---

## 🔒 Безпека за проєктом

HomeShield дотримується суворих принципів безпеки вбудованих систем, щоб гарантувати нульові перебої вашого широкосмугового інтернет-з'єднання:

| Механізм безпеки | Деталі реалізації |
| :--- | :--- |
| **Безпечний відкат при збої (Fail-Closed)** | Якщо скомпільований список блокування пошкоджений, HomeShield зберігає наявні правила без змін і коректно повторює спробу в наступному циклі. |
| **Виконання насамперед у RAM** | Тестування бінарників, завантаження та фільтрація відбуваються виключно в оперативній пам'яті (`/var/tmp`). До Flash ROM (`/userconfig/`) система звертається лише після підтвердження цілісності. |
| **Захист від розсинхронізації NTP** | Якщо маршрутизатор перезавантажився до синхронізації часу NTP (годинник скинувся на 1970 рік), оновлення відкладаються до синхронізації часу, щоб уникнути зайвих циклів оновлення міток. |
| **Недоторканний щит ТБ** | Операторські приставки та медіаплеєри автоматично розпізнаються і виключаються з втручання, щоб не порушити прямі трансляції або OTT-підписки. |

### 🔄 Багаторівнева відмовостійка стратегія відкоту
Кожне розгортання та зміна конфігурації підкріплені автоматизованою 4-рівневою ієрархією відновлення:

| Рівень відкоту | Тригер відновлення | Команда / Дія | Час відновлення |
| :---: | :--- | :--- | :---: |
| **Рівень 1** | Хибнопозитивне блокування або перегляд трансляції з рекламою | `python3 homeshield.py toggle` | **< 100 мс** |
| **Рівень 2** | Паніка архітектури / бінарного файлу | `python3 homeshield.py deploy --engine shell` | **< 5 с** |
| **Рівень 3** | Обслуговування шлюзу / повне видалення | `python3 homeshield.py uninstall` | **< 30 с** |
| **Рівень 4** | Відновлення після очищення Smart TV | `python3 homeshield.py tv --tv-action restore --tv-ip <tv_ip>` | **< 10 с** |

📖 *Вичерпні інструкції реагування на інциденти та ручні аварійні процедури читайте в повному [Посібнику з експлуатації та плані відкоту](docs/PLAYBOOK.md).*

---

## 📡 Підтримуване обладнання та мережева інфраструктура

HomeShield підтримує вбудовані мережеві пристрої в чотирьох основних категоріях обладнання: **оптичні мережеві термінали (ONT / ONU)**, **шлюзи OpenWrt та спільноти**, **споживчі й напівпрофесійні Wi-Fi маршрутизатори**, а також **керовані комутатори рівня 3 / доступу**.

### 1. Оптичні мережеві термінали та модеми (GPON / EPON / XGS-PON)
| Виробник і серія | Чипсет і архітектура | Середовище виконання | Сумісність | Примітки до розгортання |
| :--- | :--- | :--- | :---: | :--- |
| **ZTE ZXHN F6107A** | ARMv7 Cortex-A9 Dual-Core (ZXIC) | Embedded Linux / BusyBox / dnsmasq | 🟢 **Клас S (10/10)** | Еталонний стенд (`PON_2.0` напряму в один клік; `PON_6.0` через `unlock-config`; виявлення `PON_7.0+` `re_rand=` Protocol V3 і заготовка Payload Type 4/5 перевірені в офлайновому симуляторі — живий зразок `PON_7.0` `config.bin` очікується, або використовуйте `--factory-user`/`--factory-pass` чи режим мосту) |
| **ZTE ZXHN F680 / F670L** | ARMv7 Cortex-A9 Dual-Core | Embedded Linux / BusyBox / dnsmasq | 🟢 **Клас S (10/10)** | Рукопотискання Telnet у Factory Mode підтримується «з коробки» |
| **ZTE ZXHN F6600 / F6600P** | ARMv7 / ARMv8 (32-бітний режим сумісності) | Wi-Fi 6 AX3000 Embedded Linux | 🟢 **Клас A (9/10)** | Високопродуктивний шлюз; нативний демон і резерв на shell |
| **Huawei EchoLife HG8145V5 / EG8145V5** | HiSilicon SD5115 ARMv7-A | Huawei V5 Embedded Linux | 🟡 **Клас B+ (8/10)** | Потребує розблокування Telnet через утиліту обслуговування ONT |
| **FiberHome HG6821M / HG6245D** | ARMv7 / MIPS32 | BusyBox / dnsmasq | 🟢 **Клас A- (8.5/10)** | Підтримується через універсальний резервний рушій POSIX shell |
| **Nokia / Alcatel-Lucent G-240W-C / G-2425G-A** | Broadcom ARMv7-A / MIPS | Broadcom Linux Gateway | 🟡 **Клас B (7.5/10)** | Оболонка Broadcom ONT; підтримується через рушій POSIX |

### 2. Вбудовані шлюзи OpenWrt і спільноти
| Апаратна платформа | Чипсет і архітектура | Прошивка / ОС | Сумісність | Примітки до розгортання |
| :--- | :--- | :--- | :---: | :--- |
| **GL.iNet GL-MT3000 (Beryl AX) / GL-AXT1800** | MediaTek MT7981 / Qualcomm IPQ6000 | OpenWrt 21.02 / 23.05 | 🟢 **Клас S+ (10/10)** | Нативний musl Rust-бінарник, менеджер пакетів opkg, повний SSH root |
| **FriendlyElec NanoPi R2S / R4S / R5S / R6S** | Rockchip RK3328 / RK3399 / RK3568 | OpenWrt / FriendlyWrt / DietPi | 🟢 **Клас S+ (10/10)** | Мультигігабітний дво-/трипортовий шлюз; надшвидкий DNS sinkholing |
| **Маршрутизатори Raspberry Pi 3B / 4B / CM4** | Broadcom BCM2837 / BCM2711 | OpenWrt / Debian ARM | 🟢 **Клас S+ (10/10)** | Повна нативна підтримка; обробляє мільйони запитів із нульовим навантаженням |

### 3. Споживчі та напівпрофесійні Wi-Fi маршрутизатори
| Виробник і серія моделей | Архітектура | Прошивка / ОС | Сумісність | Примітки до розгортання |
| :--- | :--- | :--- | :---: | :--- |
| **ASUS RT-AX88U / RT-AX86U / RT-AC86U** | Broadcom BCM4906 / BCM4908 (ARMv8/v7) | Asuswrt-Merlin | 🟢 **Клас S+ (10/10)** | Нативна інтеграція `dnsmasq.postconf`, збереження на розділі JFFS |
| **Ubiquiti EdgeRouter X (ER-X) / ER-4** | MediaTek MT7621 / Cavium Octeon | EdgeOS (на базі Debian) | 🟢 **Клас A (9/10)** | Універсальний рушій POSIX shell; NAT-перенаправлення iptables |
| **MikroTik hEX / hAP ac² / hAP ax² / RB5009** | ARM32 / ARM64 / MMIPS | RouterOS v7.x / Container | 🟢 **Клас A- (8.5/10)** | Працює через пакет RouterOS Container або перенаправлення DNS на рівні 3 |
| **Linksys WRT3200ACM / Netgear R7000 / R7800** | Marvell Armada 385 / Broadcom / Qualcomm | OpenWrt / DD-WRT | 🟢 **Клас S (10/10)** | Ядра Broadcom/Marvell ARMv7; нативне виконання |

### 4. Керовані комутатори рівня 3 і доступу (корпоративні / Multi-VLAN)
HomeShield безперешкодно інтегрується в середовища керованих комутаторів за допомогою трьох стандартних топологій розгортання мережі:

| Серія комутаторів | Підтримувані функції | Спосіб інтеграції | Топологія розгортання |
| :--- | :--- | :--- | :--- |
| **Cisco Catalyst 3560 / 3750 / 3850 / 9200** | Маршрутизація L3, Port ACL, PBR | **Policy-Based Routing (PBR)** | Перенаправляє весь між-VLAN трафік UDP/TCP `port 53` безпосередньо на IP шлюзу HomeShield |
| **Aruba CX 6100 / 6200 / 2930F** | DHCP Snooping, Option 6, ACL | **DHCP Option 6 і маршрут L3** | Комутатор роздає IP HomeShield як основний DNS-сервер у всіх VLAN доступу |
| **MikroTik CRS3xx / Cloud Router Switch** | Апаратне розвантаження RouterOS L3 | **Апаратне перенаправлення L3 / Bridge NAT** | Апаратно розвантажене перенаправлення DNS на швидкості каналу через порти 10G/1G |
| **Edgecore / Ubiquiti UniFi Pro Switches** | VLAN 802.1Q, DHCP Relay | **DHCP Relay / Option 6** | Ізолює VLAN для IoT, гостей та офісу із централізованим блокуванням реклами й телеметрії на рівні DNS |

---

## 💻 Розробникам і участь у проєкті

Ми вітаємо внесок спільноти, додаткові фільтри для OEM-телевізорів і портування на нове обладнання!

### Локальна розробка та перевірка
```bash
# 1. Запустити повні набори тестів Python і Rust + перевірку синтаксису/лінтинг POSIX shell
python3 -m pytest tests/ -v
cargo test --manifest-path rust/Cargo.toml --workspace
sh -n scripts/adblock.sh && sh -n scripts/watchdog.sh && shellcheck -s sh scripts/adblock.sh scripts/watchdog.sh

# 2. Суворе форматування Rust і статичний аналіз (0 попереджень clippy)
cd rust && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings

# 3. Опційна крос-збірка ARMv7 (потрібен Docker або Zig + cargo-zigbuild)
bash rust/build-armv7.sh
```

Щоб дізнатися про команди тестування, що збігаються з CI, і деталі робочого процесу ARMv7, перегляньте наші [Правила участі (Contributing Guidelines)](CONTRIBUTING.md) і [Політику безпеки (Security Policy)](SECURITY.md), перш ніж надсилати pull request.

---

## 📜 Конфіденційність і безпека

- **100% приватно:** HomeShield працює виключно у вашій локальній мережі LAN. Жодні DNS-запити, телеметрія пристроїв або історія переглядів ніколи не записуються в журнали й не передаються за межі маршрутизатора.
- **Жодних хмарних бекендів:** Хмарна компіляція виконується публічно та прозоро через GitHub Actions.
- Повну інформацію див. у [PRIVACY.md](PRIVACY.md) та [SECURITY.md](SECURITY.md).

---

## ⚖️ Подяки та ліцензія

- Стрічки загроз і списки блокування реклами працюють на базі [HaGeZi Multi Blocklists](https://github.com/hagezi/dns-blocklists) і [StevenBlack Hosts](https://github.com/StevenBlack/hosts).
- Аналіз пакетів Smart TV натхненний проєктом [CleanYourTV](https://github.com/udhaykumarbala/cleanyourtv-app) від Udhay Kumar Bala.
- Ліцензовано за умовами [ліцензії MIT](LICENSE).

## 🧪 Стан сайту Adblock TurtleCute

- **Кореневий домен (Apex)** `https://adblock.turtlecute.org/` розпізнається коректно (HTTP 200) через GitHub Pages.
- **Субдомен WWW** `https://www.adblock.turtlecute.org/` не має DNS-запису, що призводить до помилки `ERR_NAME_NOT_RESOLVED`.
- Висновки задокументовано в примітках дослідження вище.

Цей розділ документує поточну доступність тестового набору TurtleCute, що використовується на етапах перевірки.
