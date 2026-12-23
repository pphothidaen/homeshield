<div align="center">

<img src="docs/images/banner-3-steps.png" alt="Баннер HomeShield" width="100%" />

# 🛡️ HomeShield
### Автономный пограничный киберщит и антискам-шлюз для домашних сетей

[![Релиз](https://img.shields.io/badge/version-v1.6.0-blue.svg?style=flat-square)](CHANGELOG.md)
[![Rust](https://img.shields.io/badge/rust-embedded_armv7-orange.svg?style=flat-square&logo=rust)](rust/)
[![Заблокировано угроз](https://img.shields.io/badge/threats_blocked-552%2C000+-brightgreen.svg?style=flat-square)](https://pphothidaen.github.io/homeshield/hosts.txt)
[![Память](https://img.shields.io/badge/RAM_RSS-408_kB-success.svg?style=flat-square)](rust/crates/daemon/)
[![Износ Flash](https://img.shields.io/badge/Flash_Wear-Zero--Wear_Delta-purple.svg?style=flat-square)](rust/crates/daemon/src/engine.rs)
[![Откат](https://img.shields.io/badge/Rollback-4--Tier_Fail--Safe-red.svg?style=flat-square)](docs/PLAYBOOK.md)
[![Лицензия](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](LICENSE)
[![Стоковая прошивка](https://img.shields.io/badge/Stock_Firmware-No_Flash_ROM-teal.svg?style=flat-square)](docs/FAQ.md)
[![Списки блокировки](https://img.shields.io/badge/blocklists-29_live_feeds-brightgreen.svg?style=flat-square)](config/adblock.conf)

<p align="center">
  <b>Сетевая защита от финансовых мошенников, поддельных кредитных APK, вредоносной рекламы, ловушек онлайн-казино и шпионского ПО на Smart TV — работает прямо на стандартных широкополосных роутерах без дополнительного оборудования.</b>
</p>

[Зачем нужен HomeShield?](#-современная-эпидемия-киберпреступности-почему-браузерные-блокировщики-не-справляются) • [4 столпа безопасности](#-4-ключевых-столпа-безопасности) • [Сравнение](#-итоговое-сравнение-homeshield-против-альтернатив) • [До и после (97%)](#-проверка-в-реальных-условиях-до-и-после) • [Архитектура](#-архитектура) • [Быстрый старт](#-быстрый-старт) • [Источники списков и обновления](#-источники-данных-об-угрозах-и-жизненный-цикл-обновлений) • [Руководство и откат](docs/PLAYBOOK.md) • [FAQ](docs/FAQ.md) • [Приложение](docs/APPENDIX.md)

<p align="center">
  🌐 <b>Языки / Languages / 语言 / ภาษา:</b> <a href="README.md">English</a> | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.ko.md">한국어 (Korean)</a> | <a href="README.id.md">Bahasa Indonesia</a> | <a href="README.ms.md">Bahasa Melayu</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.hi.md">हिन्दी (Hindi)</a> | <a href="README.ar.md">العربية (Arabic)</a> | Русский (Russian) | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a> | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a>
</p>

</div>

---

> [!TIP]
> ### ✨ Главные нововведения — последний релиз `v1.6.0` ([CHANGELOG](CHANGELOG.md))
> * **Энергонезависимый чёрный ящик роутера Before+After (`v1.6.0`):** Сохраняет сырую телеметрию до автолечения (`/userconfig/hs-blackbox`, 3 полных слота + 5 записей истории `<= 16 KB` Flash) и фиксирует `AFTER` + `DIFF` после ручной перезагрузки или восстановления, с мгновенным бэкапом в Axiom Cloud (`OPEN`+`COMPLETE`), `ROUTER_HEARTBEAT`, `homeshield blackbox` и `homeshield monitor`.
> * **Без перепрошивки ROM — безопасно для стоковой прошивки:** работает напрямую поверх штатной прошивки провайдера в ОЗУ (`/var/tmp`) с изолированными файлами в `/userconfig/` (не затрагивает разделы ОС); полное удаление с возвратом к заводскому состоянию занимает **< 30 секунд** (`PON_6.0` использует стандартное восстановление `config.bin` через веб-интерфейс — подробнее в [FAQ](docs/FAQ.md)).
> * **Пакет производительности для автономного роутера (`v1.5.x` — проверено на практике на ZTE F6107A):** упакованные Dual-Stack списки hosts (`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, нулевая утечка IPv6 AAAA) + `hosts-balanced.txt` (сбалансированный профиль на 175 тыс. доменов из 552 000+ полных фидов) + автоматическое освобождение кучи `dnsmasq` (`48 MB`) + настройка виртуальной памяти ядра (`min_free_kbytes=4096`, `vfs_cache_pressure=150`) снизили RSS-память `dnsmasq` с **77.7 -> 22.9 MB (-71%)**, использование tmpfs `/var` с **59% -> 13% (-79%)**, загрузку Flash `/userconfig` с **77% -> 33% (-57%)**, а объём доступной ОЗУ `MemAvailable` вырос с **24.7 -> 97.1 MB (+3.9×)**.
> * **Результато-ориентированная квота угроз 60/25/5/5/5 и Layer 2 Security DNS:** гарантирует защиту с приоритетом по критичности — P0 мошенничество и азартные игры в Таиланде/ЮВА (60%), P1 вредоносное ПО и фишинг (25%), P2 телеметрия Smart TV/IoT (5%), P3 защита от обхода через DoH/VPN (5%), P4 высокодостоверная реклама (5%) + сжатие поддоменов + опциональный Layer 2 Security DNS (`1.1.1.2` + `9.9.9.9` с резервным DNS провайдера, проверено на AIS Playbox).
> * **100% автономная наблюдаемость роутера и независимое восстановление пересылки в LAN:** прямая отправка инцидентов Роутер -> Axiom Cloud без накладных расходов на ROM (`560 KB` RSS Rust-демона против `408 kB` базовой версии, `0 B` износа Flash, `TLS_VERIFY=auto`, сквозная проверка HTTP 200 пройдена) + нативный 24/7 LAN-монитор на Rust (`8.6 MB` RSS) + проверенное хаос-тестированием самовосстановление `ip_forward=0 -> 1` за **53.36 с** (независимо от WAN) и восстановление живого ZTE Deceive DNAT без перезагрузки.
> * **Более безопасные релизы ARMv7 и развёртывания на роутерах / Безопасность релизов и управление:** каждый релизный бинарный файл ARMv7 (`statically linked musl`) подписан **бесключевой подписью Cosign** (Sigstore) и снабжён **подтверждением сборки SLSA Level 3**; жёстко заданный резервный пароль `admin` для роутера удалён, рабочие процессы используют принцип минимальных привилегий, добавлены обязательные шлюзы одобрения Canary (неконтролируемое авторазвёртывание на роутер из CI не рекомендуется).
> * **Совместимость с PON 7.0 и локализованные обзоры релиза:** добавлен Factory Mode Protocol V3 (`re_rand=`), офлайн-симулятор HTTP, сопоставление приглашения командной строки BusyBox и более понятная диагностика криптографии (**проверка на физическом оборудовании PON 7.0 пока ожидается**). Все 16 файлов README синхронизированы с `CHANGELOG.md`.

| Показатель (ZTE F6107A) | v1.2.0 | v1.5.5 | Улучшение |
| :--- | :---: | :---: | :---: |
| **ОЗУ `dnsmasq` (RSS)** | 77.7 MB | **22.9 MB** | **-71%** |
| **Использование `/var` tmpfs** | 59% | **13%** | **-79%** |
| **Память Flash `/userconfig`** | 77% | **33%** | **-57%** |
| **`MemAvailable` (свободная ОЗУ)** | 24.7 MB | **97.1 MB** | **+3.9×** |

<p align="center">
  <img src="docs/images/poster_en_v155.jpg" alt="Постер обновления производительности HomeShield v1.5.5" width="520" />
</p>

---

## 🛑 Современная эпидемия киберпреступности: почему браузерные блокировщики не справляются

Раньше блокировщики рекламы были лишь инструментом визуального комфорта. Сегодня недобросовестная реклама и вредоносные домены превратились в **изощрённое оружие финансовой киберпреступности**:

> ### ⚠️ Угроза, нацеленная на семьи и пожилых людей
> * **Поддельные государственные и банковские APK:** мошенники покупают недорогие рекламные места в популярных рекламных сетях и соцсетях, маскируясь под официальные земельные ведомства, коммунальные службы или банки с выгодными кредитами. Одно случайное нажатие — и жертва скачивает APK-файл для кражи учётных данных или удалённого доступа.
> * **Слепая зона встроенных Webview в приложениях:** миллионы пользователей открывают вредоносные ссылки прямо во встроенных браузерах **LINE, Facebook, Messenger и TikTok**. Браузерные расширения вроде uBlock Origin **не могут работать** внутри этих приложений.
> * **Smart TV и IoT как бесконтрольные шпионы:** умные телевизоры, недорогие ТВ-приставки и IP-камеры непрерывно передают поведенческую аналитику или рискуют быть захваченными в ботнеты. На Smart TV невозможно установить антивирус.
> * **Дети и ловушки онлайн-казино:** сайты с мультфильмами, аниме и играми переполнены обманными всплывающими окнами, которые перенаправляют детей в онлайн-казино, слоты и на сайты для взрослых.

### 🛡️ HomeShield: ваша первая линия обороны
**HomeShield** решает эту проблему в корне, превращая стандартные домашние шлюзы и широкополосные роутеры в **киберщит уровня DNS (Layer 7)**, который невозможно обойти. Он перехватывает и отбрасывает опасный трафик для каждого смартфона, планшета, ПК и Smart TV в вашем доме ещё до того, как вредоносные пакеты достигнут экранов вашей семьи.

---

## 🏛️ 4 ключевых столпа безопасности

<p align="center">
  <img src="docs/images/security-pillars.png" alt="4 ключевых столпа безопасности HomeShield" width="100%" />
</p>

<table width="100%">
  <tr>
    <td width="50%" valign="top">
      <h3>1. 🛑 Защита от мошенников и финансовых киберпреступлений</h3>
      <ul>
        <li><b>Поддельные сайты банков и госорганов:</b> перенаправляет в sinkhole фишинговые домены-двойники и тайпсквоттинг-URL, имитирующие официальные организации.</li>
        <li><b>Щит от вредоносной рекламы (Malvertising):</b> нейтрализует обманные рекламные сети, распространяющие вредоносные Android APK и сборщики паролей.</li>
        <li><b>Мгновенный разрыв соединения (Zero-Hop):</b> резолвит вредоносные домены в <code>0.0.0.0</code> и <code>::</code> мгновенно, обрывая соединения за &lt; 0.1 мс без задержек по таймауту.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>2. 🔞 Защита семьи и детей</h3>
      <ul>
        <li><b>Блокировщик азартных игр и слотов:</b> отсекает агрессивную pop-under рекламу, баннеры казино и мошеннические гемблинг-сети.</li>
        <li><b>Безопасный интернет на всех устройствах:</b> автоматически защищает все личные гаджеты, гостевой Wi-Fi и игровые консоли без настройки каждого клиента.</li>
        <li><b>Гарантия защиты для пожилых людей:</b> бабушки, дедушки и родители, пользующиеся LINE или Facebook, надёжно защищены без какой-либо настройки с их стороны.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>3. 📱 Универсальный щит приватности для IoT и устройств</h3>
      <ul>
        <li><b>Интеграция CleanYourTV и Android-устройств:</b> отключает навязчивую OEM-телеметрию и встроенную рекламу на Android/Google TV, смартфонах (Xiaomi, Huawei, OPPO, Samsung) и ТВ-донглах по Wi-Fi без установки приложений на само устройство.</li>
        <li><b>Блокировка телеметрии IP-камер и умных колонок:</b> не позволяет устройствам Reolink, Dahua, Hikvision, Amazon Echo, Google Nest и Tuya передавать поведенческие данные на облачные серверы.</li>
        <li><b>Щит от телеметрии ПК на Windows/macOS:</b> блокирует адреса телеметрии Microsoft и Apple на уровне DNS для всех ПК и Mac в локальной сети без установки клиентского ПО.</li>
        <li><b>Пресечение C2 и ботнетов:</b> блокирует обращения скомпрометированных IoT-устройств и камер к серверам управления (Command &amp; Control).</li>
        <li><b>Безопасно для операторских ТВ-приставок:</b> автоматически распознаёт и не затрагивает операторские приставки IPTV, гарантируя бесперебойную работу легального вещания.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>4. ⚡ Преимущество нулевых затрат и без лишнего железа</h3>
      <ul>
        <li><b>Raspberry Pi не нужен:</b> работает прямо на вашем существующем роутере (экономия от $80 на оборудовании и постоянных расходах на электроэнергию).</li>
        <li><b>Сверхлёгкий код на Rust:</b> потребляет всего <code>408 kB ОЗУ (VmRSS)</code> на двухъядерных роутерах ARMv7 — никаких скачков нагрузки CPU или задержек сети.</li>
        <li><b>Нулевой износ Flash (NAND):</b> использует потоковые 64-битные контрольные суммы FNV-1a, чтобы пропускать лишние записи во флеш-память роутера.</li>
      </ul>
    </td>
  </tr>
</table>

---

## 📊 Итоговое сравнение: HomeShield против альтернатив

| Функция / Возможность | HomeShield (Шлюз) | Pi-hole / AdGuard Home | Расширения браузера (uBlock) | Платная опция провайдера «Безопасный интернет» |
| :--- | :---: | :---: | :---: | :---: |
| **Затраты на доп. оборудование** | **$0 (существующий роутер)** | ❌ $60–$100 (Raspberry Pi) | $0 | $0 |
| **Ежемесячная подписка** | **$0 (бесплатно и Open Source)** | $0 | $0 | ❌ $2–$5 / месяц |
| **Защита Smart TV и IoT** | **Да — все устройства Android** | Да | ❌ Невозможно | Ограниченная |
| **Защита Webview в LINE/Facebook** | **Да (на всю сеть)** | Да | ❌ Не работает в приложениях | Частичная |
| **Аппаратная защита от обхода** | **Да (iptables/ip6tables)** | ❌ Требует правил на роутере | ❌ Не контролирует устройство | ❌ Легко обойти |
| **Приватность и без логирования DNS** | **100% приватно в LAN** | 100% приватно | 100% приватно | ❌ Продаёт DNS-метаданные |
| **Потребление памяти** | **408 kB (демон на Rust)** | 50–150 MB | 100–300 MB / вкладка | Облачное управление |
| **Единая точка отказа** | **Автооткат на Shell** | ❌ Сбой SD-карты = нет сети | Только сбой приложения | Сбой у провайдера |

---

## ⚡ Как это работает

HomeShield функционирует в три автономных этапа операторского уровня:

<table align="center" width="100%">
  <tr>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-1-deploy.png" alt="Шаг 1: Развёртывание одной командой" width="100%" /><br/>
      <b>1. Развёртывание одной командой</b><br/>
      <sub>Разворачивает статически слинкованный soft-float ARMv7 Rust-демон (<code>445 KB</code>) в ОЗУ роутера, проверяет исправность ABI с помощью canary-тестов и надёжно сохраняет во Flash.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-2-autonomous.png" alt="Шаг 2: Автономная синхронизация угроз" width="100%" /><br/>
      <b>2. Автономная синхронизация угроз</b><br/>
      <sub>Ежедневно синхронизируется с Tier 0 CDN, используя проверку дельт FNV-1a 64-bit без износа Flash. Самовосстанавливается за &lt;5 с, если прошивка шлюза перезапишет <code>/var/tmp/hosts</code>.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-3-toggle.png" alt="Шаг 3: Мгновенный переключатель" width="100%" /><br/>
      <b>3. Мгновенный переключатель</b><br/>
      <sub>Переключайтесь между состояниями <code>ACTIVE</code> и <code>PAUSED</code> одной командой для диагностики или просмотра потоков с поддержкой рекламы без перезагрузки.</sub>
    </td>
  </tr>
</table>

---

## 📊 Проверка в реальных условиях: до и после

Живое тестирование проведено против независимого [набора тестов блокировщиков рекламы TurtleCute](https://adblock.turtlecute.org/) (130 рекламных серверов, трекеров аналитики, конечных точек телеметрии и всплывающих окон) с использованием функции **Toggle** в браузере Chrome через автоматизацию Kapture MCP (повторный снимок от 2026-11-26 на ZTE F6107A):

<p align="center">
  <img src="docs/images/verification-score.png" alt="Оценка проверки HomeShield на TurtleCute" width="100%" />
</p>

<table align="center" width="100%">
  <tr>
    <th align="center" width="50%">❌ ДО (PAUSED / Без защиты)</th>
    <th align="center" width="50%">✅ ПОСЛЕ (ACTIVE / HomeShield включён)</th>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/before-pause.png" alt="До HomeShield: заблокировано 8, результат 6%" width="100%" /><br/>
      <b>Результат: 6% (заблокировано 8 / 130)</b><br/>
      <sub>Более 122 рекламных трекеров, запросов OEM-телеметрии и маяков аналитики беспрепятственно просочились через сеть.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/after-active.png" alt="После HomeShield: заблокировано 126, результат 97%" width="100%" /><br/>
      <b>Результат: 97% (заблокировано 126 / 130)</b><br/>
      <sub><b>126 доменов рекламы и трекеров перехвачены на роутере (не заблокированы только 4)</b>. Оставшиеся 4 — это чисто браузерные тесты (2 косметических рекламных плейсхолдера + 2 собственных скрипта <code>ads.js</code>/<code>pagead.js</code>), которые DNS-фильтрация не может увидеть.</sub>
    </td>
  </tr>
</table>

> [!NOTE]
> **Почему 97% — это максимальный предел, достижимый на сетевом уровне DNS:** DNS-ловушки работают на уровне разрешения доменных имён (Layer 7). Элементы, не прошедшие в тесте, представляют собой косметические правила скрытия CSS-элементов и инъекцию JavaScript-скриптов на странице, которые могут скрывать только браузерные расширения вроде uBlock Origin. При этом абсолютно каждый сетевой рекламный запрос был заблокирован на `0.0.0.0` с **нулевой задержкой**.

> [!TIP]
> **Автоматическая 24-часовая синхронизация угроз с TurtleCute:** официальные [списки блокировки TurtleCute](https://github.com/Turtlecute33/adblocktest) (`d3host.txt` и `d3host.adblock`) интегрированы напрямую в ежедневный цикл сборки Tier 0 CDN HomeShield (`.github/workflows/compile-blocklist.yml`) и резервные конфиги роутера (`config/adblock.conf`), обеспечивая непрерывную синхронизацию и отсутствие регрессий на тестовых доменах.

---

## 🏛️ Архитектура

HomeShield использует **разделённую пограничную архитектуру без лишних переходов (Decoupled, Zero-Hop Edge Architecture)**. Роутер выполняет сетевой перехват DNS с нулевыми переходами, а очистка Smart TV от предустановленного мусора работает как независимая сопутствующая утилита по LAN ADB.

```mermaid
graph TD
    subgraph Tier0["☁️ Tier 0 Облачная граница — Ежедневно в GitHub Actions"]
        T0A["📥 Сбор 29 живых фидов
Реклама / Скам / Тайланд-ЮВА / IoT / ПК"]
        T0B["🔄 Дедупликация 552,000+ → 175k сбалансир.
Квота 60/25/5/5/5 + упаковка поддоменов"]
        T0C["🚀 Публикация CDN (hosts-balanced.txt)
🔐 ARMv7 musl: Cosign + SLSA L3"]
        T0A --> T0B --> T0C
    end
    Tier0 -.->|"⬇️ Ежедневный HTTP-запрос (86400с)"| Router
    subgraph Router["🌐 Стоковый роутер провайдера — Без перепрошивки ROM (ZTE · Huawei · ASUS · OpenWrt / ARMv7)"]
        subgraph Daemon["⚙️ homeshield-daemon (/var/tmp + /userconfig/)"]
            D1["🦀 408–560 kB VmRSS Rust
0 B износа Flash (FNV-1a Delta)"]
            D2["🩹 Самовосстановление: ip_forward=0→1 (53.36с)
и ZTE Deceive DNAT (без перезагрузки)"]
            D3["⚡ Автоочистка кучи (48 MB)
и тюнинг Kernel VM"]
        end
        subgraph IPTables["🔒 Антиобход iptables & ip6tables"]
            IP4["IPv4: NAT REDIRECT
UDP/TCP 53 → dnsmasq"]
            IP6["IPv6: FORWARD REJECT
порт 53 / 853 (Anti-DoT)"]
        end
        subgraph Dnsmasq["🛡️ dnsmasq Dual-Stack Packed (9/строку, 22.9 MB RSS)"]
            DS1["🚫 Блок → 0.0.0.0 & ::
Нулевая утечка IPv6 AAAA"]
            DS2["✅ Разрешено → Опциональный Layer 2 DNS
1.1.1.2 + 9.9.9.9 (резерв провайдера)"]
        end
    end
    subgraph Obs["📡 Автономная наблюдаемость и DVR"]
        AX["☁️ Прямой отправщик Axiom Cloud
(TLS_VERIFY=auto, 0 B Flash)"]
        MON["🖥️ Нативный 24/7 LAN-монитор на Rust
(8.6 MB RSS, опционально)"]
    end
    subgraph Clients["📱 Защищённые устройства в LAN"]
        Mobile["💻 Смартфоны и ПК
iOS · Android · Mac · Windows"]
        SmartTV["📺 Smart TV / IoT / IPTV
Телеметрия заблокирована · AIS Playbox работает"]
    end
    Daemon -->|"🔐 Защита от обхода"| IPTables
    IPTables -->|"↩️ Перенаправление DNS"| Dnsmasq
    Dnsmasq -->|"Sinkhole / Пересылка"| Mobile
    Dnsmasq -->|"Sinkhole / Пересылка"| SmartTV
    Daemon -.->|"📤 Инциденты DVR"| AX
    MON -.->|"🔍 LAN-зонды"| Router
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
    %% Обзор иерархии отката
    subgraph Rollback["🔄 4-уровневая иерархия отката HomeShield"]
        L1["🟢 Уровень 1: Мягкий откат (Toggle)\nМгновенная пауза — < 100 мс"]
        L2["🟡 Уровень 2: Смена движка (Rust → Shell)\nРезерв без простоя — < 5 с"]
        L3["🔴 Уровень 3: Полный откат шлюза\nЧистое удаление и заводское состояние — < 30 с"]
        L4["🔵 Уровень 4: Откат Smart TV\nВосстановление ADB в 1 клик — < 10 с"]
    end

    %% Подробности уровня 1
    subgraph L1_Detail["🟢 Уровень 1: Мгновенный мягкий откат"]
        L1_When["⚡ Когда: пользователь сообщил о проблеме с сайтом;\nнужна немедленная разблокировка"]
        L1_Action["💻 Действие: python3 homeshield.py toggle\n--ip 192.168.1.1"]
        L1_Time["⏱️ Время: < 1 секунды"]
        L1_Impact["✅ Эффект: переводит DNS в режим\nпрямого пропуска; демон остаётся в памяти"]
    end

    %% Подробности уровня 2
    subgraph L2_Detail["🟡 Уровень 2: Резервный откат движка"]
        L2_When["⚡ Когда: сбой ядра в демоне или\nпредупреждение об архитектуре"]
        L2_Action["💻 Действие: python3 homeshield.py deploy\n--ip 192.168.1.1 --engine shell"]
        L2_Time["⏱️ Время: < 5 секунд"]
        L2_Impact["✅ Эффект: останавливает бинарник Rust, запускает\nцикл adblock.sh + watchdog.sh"]
    end

    %% Подробности уровня 3
    subgraph L3_Detail["🔴 Уровень 3: Полный откат шлюза"]
        L3_When["⚡ Когда: обновление прошивки шлюза,\nработы провайдера или полное удаление"]
        L3_Action["💻 Действие: python3 homeshield.py uninstall\n--ip 192.168.1.1"]
        L3_Time["⏱️ Время: < 30 секунд"]
        L3_Impact["✅ Эффект: 100% восстановление заводского состояния;\nни одного лишнего файла на Flash ROM"]
    end

    %% Экстренное ручное восстановление уровня 3
    subgraph L3_Manual["🚨 Уровень 3: Ручное экстренное восстановление (Telnet)"]
        M1["1. killall homeshield-daemon\n    watchdog.sh adblock.sh"]
        M2["2. iptables/ip6tables -D\n    очистить все правила переадресации DNS"]
        M3["3. Восстановить /var/tmp/hosts.base\n    (резерв: 127.0.0.1 localhost)\n    killall -HUP dnsmasq"]
        M4["4. rm -rf /userconfig/homeshield-*\n    /userconfig/adblock.*\n    /userconfig/watchdog.sh\n    /userconfig/whitelist.txt"]
    end

    %% Подробности уровня 4
    subgraph L4_Detail["🔵 Уровень 4: Откат устройств и Smart TV"]
        L4_When["⚡ Когда: отключённый пакет на ТВ/устройстве\nвызвал нежелательный сбой интерфейса"]
        L4_Action1["🤖 Авто: sh backups/restore_ip_ts.sh"]
        L4_Action2["💻 CLI: cargo run --release --manifest-path rust/Cargo.toml\n-p homeshield-cli -- device restore --target device_ip"]
        L4_Impact["✅ Эффект: повторно включает все отключённые\nпакеты Android в исходное состояние"]
    end

    %% Связи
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

    %% Стилизация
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

**Схема архитектуры также доступна в виде отдельного файла:** [`docs/architecture.mermaid`](docs/architecture.mermaid)

---

## 🛠️ Быстрый старт

### 1. Предварительные требования
- **Rust CLI (рекомендуется):** инструментарий Rust (`cargo`) на вашей управляющей рабочей станции (macOS / Linux / Windows)
- **Python CLI (для обратной совместимости):** Python 3.9+ (`python3 homeshield.py ...`)
- Целевой роутер, доступный в локальной сети (по умолчанию: `192.168.1.1`) с доступом по Telnet или Factory Mode

### 2. Развёртывание одной командой
Разверните встроенный Rust-демон на ваш роутер:
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- deploy --ip 192.168.1.1 --engine auto
# Или через обёртку совместимости на Python:
python3 homeshield.py deploy --ip 192.168.1.1 --engine rust

# Защищённый ZTE F6107A (PON_6.0 / PON_7.0+) или нестандартные учётные данные Telnet:
# (unlock-config по умолчанию включает доступ только из LAN: RemoteAccess=0 со списком RFC1918 и правами 0600; добавьте --allow-remote-admin только если нужен доступ из WAN)
python3 homeshield.py unlock-config --config config.bin --inspect
python3 homeshield.py unlock-config --config config.bin --serial <GPON_SN> --mac <MAC>
# Если Payload Type 5 использует собственный ключ провайдера, передайте явные hex-ключи (или HOMESHIELD_CONFIG_KEY / HOMESHIELD_CONFIG_IV):
python3 homeshield.py unlock-config --config config.bin --key hex:<64-hex> --iv hex:<32-hex>
# После восстановления config_unlocked.bin через веб-интерфейс (LAN-порты 2-4):
python3 homeshield.py deploy --ip 192.168.1.1 --no-factory --telnet-user root --telnet-pass admin
# Или укажите собственные учётные данные Factory Mode (когда активен PON_7.0 re_rand= Protocol V3 / защищённый webFac):
python3 homeshield.py deploy --ip 192.168.1.1 --factory-user <user> --factory-pass <pass>
```
*(HomeShield автоматически выполняет Canary-тест в энергозависимой ОЗУ. Если бинарный файл не проходит проверку, система незаметно откатывается на POSIX shell-движок.)*

### 2a. Статус развёртывания CI/CD
Репозиторий включает рабочие процессы GitHub Actions для тестов, артефактов сборки ARMv7, публикации списков блокировки и предложенного пути развёртывания на роутере. **Рабочий процесс развёртывания на роутере пока не прошёл валидацию для неконтролируемого промышленного использования.** Его QEMU-тест сейчас не всегда гарантированно завершает задачу с ошибкой, входной параметр `skip_canary` не используется, а ручной запуск (manual dispatch) также запускает задачу релиза.

Кроме того, задача развёртывания на роутер требует выделенного self-hosted раннера внутри локальной сети (метки `self-hosted`, `linux`, `arm`), защищённых сред GitHub и секретов `ROUTER_IP`, `ROUTER_FACTORY_USER` и `ROUTER_FACTORY_PASS`. Раннер не должен выполнять недоверенный код из pull request. Наличие файлов workflow само по себе не означает готовность раннера или готовность к промышленной эксплуатации.

Точные локальные команды проверки, границы рабочих процессов и нерешённые меры безопасности CI/CD описаны в [CONTRIBUTING.md](CONTRIBUTING.md) и [инженерной передаче дел](docs/HANDOFF.md). Используйте [`rust-daemon.yml`](.github/workflows/rust-daemon.yml) только для сборки и тестовых артефактов; этот процесс не выполняет развёртывание на роутер.

### 3. Проверка текущего статуса
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- status --ip 192.168.1.1
```
*Пример вывода:*
```text
Executing 'status' on router 192.168.1.1...
STATUS: ACTIVE
BLOCKED_DOMAINS: 285865
LAST_UPDATE: 2026-11-25 03:06:17
NEXT_UPDATE: IN 0d 23h (autonomous)
ROUTER_AUTONOMY: FULLY_AUTONOMOUS (Rust Daemon PID 10789)
```

### 4. Переключение защиты (Active ⇄ Paused)
Временно приостанавливайте или возобновляйте защиту с нулевым простоем сети, без перезагрузки роутера и без разрыва соединений:

<p align="center">
  <img src="docs/images/toggle-feature.png" alt="Функция переключения HomeShield" width="100%" />
</p>

```bash
# Переключить состояние одной командой
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- toggle --ip 192.168.1.1
```

**Как это работает:**
- **Атомарная замена в памяти:** меняет активную таблицу hosts в энергозависимой ОЗУ (`/var/tmp`) и отправляет сигнал `SIGHUP` процессу `dnsmasq`. Переключение занимает `< 100 мс` без потери текущих пакетов.
- **Демон продолжает работать:** фоновый автономный супервизор и 24-часовой таймер обновлений продолжают работу без сбоев.
- **Мгновенная диагностическая проверка:** в режиме `PAUSED` заблокированные запросы разрешаются в их настоящий внешний IP (`142.250.66.110`). В режиме `ACTIVE` все 175k+ сбалансированных доменов (из 552k+ полных фидов) мгновенно сбрасываются на `0.0.0.0` и `::`.

### 5. Управление белым списком и жизненным циклом
Пользовательские домены можно добавить в белый список, а также запустить, поставить на паузу или проверить защиту в любой момент через Rust CLI или Python CLI:
```bash
# Просмотр активного белого списка
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist list --ip 192.168.1.1
# Или через Python: python3 homeshield.py whitelist --whitelist-action list

# Добавление домена
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist add custom-domain.com --ip 192.168.1.1
# Или через Python: python3 homeshield.py whitelist --whitelist-action add --domain custom-domain.com

# Удаление домена
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist remove custom-domain.com --ip 192.168.1.1
# Или через Python: python3 homeshield.py whitelist --whitelist-action remove --domain custom-domain.com

# Явное управление жизненным циклом (запуск/возобновление, остановка/пауза, проверка)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- stop --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- start --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- check --ip 192.168.1.1
```

### 6. Универсальный щит телеметрии устройств и Smart TV (`device` / `tv`)
Работает на **Android TV, смартфонах/планшетах (Xiaomi, Samsung, Huawei, OPPO, Vivo), IP-камерах и умных хабах** — установка приложений на устройства не требуется:
```bash
# 1. Обнаружить ТВ, телефоны, камеры и IoT-устройства по DHCP/ARP роутера (параллельное зондирование)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device discover --ip 192.168.1.1
# Или устаревший псевдоним: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- tv discover --ip 192.168.1.1

# 2. Проанализировать установленный предустановленный софт (bloatware) и пакеты OEM-телеметрии на целевом устройстве
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device analyze --target 192.168.1.50

# 3. Симуляция очистки без внесения изменений (Dry Run)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50 --dry-run

# 4. Безопасная очистка (создаёт JSON-снимок и автономный скрипт отката)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50

# 5. Восстановление исходного состояния в любое время
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
# Или через Python: python3 homeshield.py device --tv-action restore --tv-ip 192.168.1.50
```

---

## 🌐 Источники данных об угрозах и жизненный цикл обновлений

HomeShield курирует и синхронизирует **29 активных проверенных фидов разведки угроз**, охватывающих общую рекламу, мошенничество в Таиланде/ЮВА, ловушки азартных игр и нативную OEM-телеметрию на Smart TV, смартфонах, IoT-камерах, умных колонках и ПК с Windows/macOS. Все списки ежедневно компилируются в GitHub Actions в единую таблицу DNS-блокировки dual-stack (`hosts.txt`) и публикуются в GitHub Pages CDN.

### 🛡️ Проверенная таксономия внешних фидов (29 живых источников)

| Категория / Уровень | Источник и поставщик | Блокируемые угрозы | Частота обновления |
| :--- | :--- | :--- | :---: |
| **Глобальный антирекламный фильтр и трекеры** | • [HaGeZi Multi NORMAL](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Ultimate](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Popup Ads](https://github.com/hagezi/dns-blocklists) | Межсайтовые рекламные сети, pop-under, маяки телеметрии, агрессивные трекеры | Ежедневно |
| **Финансовое мошенничество и фишинг** | • [HaGeZi Fake Domains](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Threat Intelligence Feeds (TIF Mini)](https://github.com/hagezi/dns-blocklists)<br/>• [StevenBlack Fake News & Gambling](https://github.com/StevenBlack/hosts) | Фишинговые банковские порталы, поддельные кредитные APK госорганов, тайпсквоттинг-домены, сборщики паролей | Ежедневно |
| **Региональные (Таиланд и Юго-Восточная Азия)** | • [hostsVN (SEA Ads & Gambling)](https://github.com/bigdargon/hostsVN)<br/>• [Thai Adblock List (PhyschicWinter9)](https://github.com/PhyschicWinter9/thai-adblock-list)<br/>• [AdBlock Thai Filters (Ads & NextDNS/ABP)](https://github.com/Faelayis/AdBlock-Thai-Filters) | Обманные всплывающие окна в Таиланде/ЮВА, нелегальные местные сайты казино, региональные скам-трекеры | Ежедневно |
| **Азартные игры и контент 18+** | • [HaGeZi Gambling Medium](https://github.com/hagezi/dns-blocklists)<br/>• StevenBlack Gambling Alternates | Нелегальные онлайн-казино, редиректы на игровые автоматы, навязчивая игровая реклама | Ежедневно |
| **Универсальный IoT, Smart TV и мобильные OEM** | • HaGeZi Native Samsung, LG webOS и Roku<br/>• HaGeZi Native Xiaomi, Huawei, OPPO/Realme и Vivo<br/>• HaGeZi Native Amazon (Echo/FireTV) и Apple<br/>• HaGeZi Native TikTok Telemetry | Голосовая аналитика и статистика просмотров Smart TV, телеметрия OEM-смартфонов, маяки Alexa/HomePod и IoT | Еженедельно / Ежедневно |
| **Телеметрия Windows и настольных ОС** | • [HaGeZi Native Windows & Office](https://github.com/hagezi/dns-blocklists)<br/>• [WindowsSpyBlocker (crazy-max)](https://github.com/crazy-max/WindowsSpyBlocker) | Выгрузка диагностики Windows 10/11, маяки телеметрии Microsoft Office и Edge | Еженедельно / Ежедневно |
| **Совместимость с тестом Adblock** | • [TurtleCute d3host.txt](https://github.com/Turtlecute33/adblocktest)<br/>• TurtleCute d3host.adblock | Непрерывная синхронизация с независимым тестовым набором TurtleCute на 130 эндпоинтов | Еженедельно |
| **Shadowrocket и стриминг** | • [Johnshall Shadowrocket Ad Rules](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever)<br/>• [h2y Shadowrocket Top 500 Banlist](https://github.com/h2y/Shadowrocket-ADBlock-Rules)<br/>• [Froggeric NoYouTubeAdsDNS](https://github.com/froggeric/DNS-blocklists) | Рекламные серверы стриминга, азиатские рекламные сети, мобильная межстраничная телеметрия | Еженедельно |
| **Защита от обхода и утечек DoH** | • HaGeZi DoH / VPN / Proxy Bypass<br/>• Canary-инъекции HomeShield (`use-application-dns.net`, `mask.icloud.com`) | Несанкционированный обход через шифрованный DNS, триггеры Firefox DoH, утечки Apple Private Relay | Ежедневно |

### 🔄 Как работают обновления и шаблоны проектирования для производительности

HomeShield доставляет ежедневные обновления с нулевым простоем, минимальным расходом ОЗУ (`408 kB`) и без лишнего износа Flash благодаря продуманным системным шаблонам проектирования:

```mermaid
graph TD
    %% Облачная автоматизация Tier 0
    subgraph Tier0["☁️ Облачная автоматизация Tier 0 — Ежедневно в 23:00 UTC / 06:00 ICT Бангкок"]
        GH["🤖 GitHub Actions"]
        Pull["📥 Загрузка 29 фидов\nJoinSet Concurrent"]
        Dedup["🔄 Дедупликация 552k+\n→ 175k сбалансир. (60/25/5/5/5)"]
        CDN["🚀 Публикация CDN\nhosts.txt на GitHub Pages"]
        GH --> Pull --> Dedup --> CDN
    end

    %% Ежедневный HTTP-запрос
    CDN -.->|"⬇️ Ежедневный HTTP Pull (86400с)"| Supervisor

    %% Супервизор широкополосного шлюза
    subgraph Supervisor["⚙️ Супервизор шлюза — Rust-демон (оптимизирован паттернами)"]
        Step1["🏗️ Шаг 1: Builder + Flyweight\nПредвыделение HashSet 300k+ и Arc-Whitelist — 0 копий"]
        Step2["🔐 Шаг 2: Целостность и FNV-1a\nПотоковая проверка дельты буфером 128 KB → 0 записей во Flash"]
        Step3["📊 Шаг 3: Cache-Aside и Pool\nСайдкар O(1) domain_count + переиспользуемые буферы String"]
        Step4["⚡ Шаг 4: Атомарная замена в памяти\nSIGHUP для dnsmasq — < 100 мс, 0 потерянных пакетов"]
        Step1 --> Step2 --> Step3 --> Step4
    end

    %% Стилизация
    classDef tier0 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef supervisor fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef step fill:#f5f5f5,stroke:#616161,stroke-width:1px,stroke-dasharray: 5 5,color:#212121

    class Tier0 tier0
    class Supervisor supervisor
    class Step1,Step2,Step3,Step4 step
```

**Схема жизненного цикла обновлений также доступна в виде отдельного файла:** [`docs/update-lifecycle.mermaid`](docs/update-lifecycle.mermaid)

---

### Диаграмма последовательности отката

```mermaid
sequenceDiagram
    participant User as Администратор
    participant CLI as homeshield.py / CLI
    participant Router as Роутер-шлюз
    participant TV as Smart TV / Устройство

    %% Уровень 1
    User->>CLI: python3 homeshield.py toggle --ip 192.168.1.1
    CLI->>Router: Атомарная замена /var/tmp/hosts ← /var/tmp/hosts.base
    CLI->>Router: SIGHUP dnsmasq
    Router-->>User: PAUSED (< 100 мс)

    %% Уровень 2
    User->>CLI: python3 homeshield.py deploy --engine shell
    CLI->>Router: kill homeshield-daemon
    CLI->>Router: Запуск цикла adblock.sh + watchdog.sh
    Router-->>User: Shell-движок активен (< 5 с)

    %% Уровень 3 (CLI)
    User->>CLI: python3 homeshield.py uninstall
    CLI->>Router: Остановка процессов, сброс iptables, восстановление hosts
    CLI->>Router: rm -rf /userconfig/homeshield-*
    Router-->>User: Заводское состояние (< 30 с)

    %% Уровень 3 (Вручную по Telnet)
    User->>Router: telnet 192.168.1.1
    User->>Router: killall + iptables -D + восстановление hosts + rm -rf
    Router-->>User: Заводское состояние

    %% Уровень 4
    User->>CLI: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
    CLI->>TV: ADB: pm enable packages...
    TV-->>User: Все пакеты восстановлены (< 10 с)
```

### Диаграмма последовательности обновления

```mermaid
sequenceDiagram
    participant GH as GitHub Actions
    participant CDN as Tier 0 CDN (GitHub Pages)
    participant Daemon as Rust-демон (Роутер)
    participant DNS as dnsmasq

    GH->>GH: Параллельная загрузка 29 фидов (JoinSet)
    GH->>GH: Дедупликация 552k+ → 175k сбалансир. (60/25/5/5/5)
    GH->>GH: Применение белого списка
    GH->>CDN: Публикация hosts.txt на GitHub Pages

    Daemon->>CDN: Ежедневный HTTP GET (интервал 86400с)
    CDN-->>Daemon: hosts.txt + ETag/Last-Modified

    alt Содержимое не изменилось (совпадение FNV-1a)
        Daemon->>Daemon: Пропуск записи во Flash, пропуск перезагрузки dnsmasq
    else Содержимое изменилось
        Daemon->>Daemon: Builder + Flyweight (предвыделение HashSet)
        Daemon->>Daemon: Проверка целостности + потоковая дельта FNV-1a
        Daemon->>Daemon: Cache-Aside + Pool (сайдкар O(1))
        Daemon->>Daemon: Атомарная замена в памяти для /var/tmp/hosts
        Daemon->>DNS: SIGHUP (перезагрузка < 100 мс, без потери пакетов)
    end
```

#### Как запустить обновление вручную:
```bash
# Через Rust CLI:
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- update --ip 192.168.1.1

# Через Python CLI:
python3 homeshield.py update --ip 192.168.1.1
```

---

## 🔒 Безопасность по проекту (Safe by Design)

HomeShield следует строгим принципам безопасности встраиваемых систем, чтобы гарантировать отсутствие сбоев вашего широкополосного подключения к интернету:

| Механизм безопасности | Детали реализации |
| :--- | :--- |
| **Отказоустойчивость Fail-Closed** | Если скомпилированный список блокировки повреждён, HomeShield сохраняет действующие правила нетронутыми и корректно повторяет попытку на следующем цикле. |
| **Исполнение в первую очередь в ОЗУ** | Тестирование бинарных файлов, загрузка и фильтрация происходят исключительно в энергозависимой памяти (`/var/tmp`). Flash ROM (`/userconfig/`) затрагивается только после проверки целостности. |
| **Защита от рассинхронизации NTP** | Если роутер перезагрузился до синхронизации времени по NTP (часы сбросились на 1970 год), обновления откладываются до синхронизации часов во избежание лишней перезаписи меток времени. |
| **Щит нетронутости ТВ (Zero-Touch)** | Операторские ТВ-приставки и медиаплееры автоматически определяются и сохраняются в неприкосновенности, чтобы не нарушать прямое ТВ-вещание или права OTT-сервисов. |

### 🔄 Многоуровневая отказоустойчивая стратегия отката
Каждое развёртывание и изменение конфигурации подкреплено автоматизированной 4-уровневой иерархией восстановления:

| Уровень отката | Причина восстановления | Команда / Действие | Время восстановления |
| :---: | :--- | :--- | :---: |
| **Уровень 1** | Ложное срабатывание блокировки или просмотр потока с рекламой | `python3 homeshield.py toggle` | **< 100 мс** |
| **Уровень 2** | Сбой архитектуры / бинарного файла | `python3 homeshield.py deploy --engine shell` | **< 5 с** |
| **Уровень 3** | Обслуживание шлюза / полное удаление | `python3 homeshield.py uninstall` | **< 30 с** |
| **Уровень 4** | Восстановление пакетов на Smart TV | `python3 homeshield.py tv --tv-action restore --tv-ip <tv_ip>` | **< 10 с** |

📖 *Подробные сценарии реагирования на инциденты и инструкции ручного экстренного восстановления приведены в полном [Руководстве по эксплуатации и плану отката](docs/PLAYBOOK.md).*

---

## 📡 Поддерживаемое оборудование и сетевая инфраструктура

HomeShield поддерживает встраиваемые сетевые устройства четырёх основных аппаратных категорий: **оптические сетевые терминалы (ONT / ONU)**, **шлюзы OpenWrt и сообщества**, **потребительские и полупрофессиональные Wi-Fi роутеры**, а также **управляемые коммутаторы уровня 3 / доступа**.

### 1. Оптические сетевые терминалы и модемы (GPON / EPON / XGS-PON)
| Производитель и серия | Чипсет и архитектура | Среда выполнения | Совместимость | Примечания по развёртыванию |
| :--- | :--- | :--- | :---: | :--- |
| **ZTE ZXHN F6107A** | ARMv7 Cortex-A9 Dual-Core (ZXIC) | Embedded Linux / BusyBox / dnsmasq | 🟢 **Класс S (10/10)** | Эталонный стенд (`PON_2.0` — прямой запуск в один клик; `PON_6.0` — через `unlock-config`; обнаружение `PON_7.0+` `re_rand=` Protocol V3 и каркас Payload Type 4/5 проверены в офлайн-симуляторе — живой образец `config.bin` для `PON_7.0` ещё ожидается, либо используйте `--factory-user`/`--factory-pass` / режим моста Bridge Mode) |
| **ZTE ZXHN F680 / F670L** | ARMv7 Cortex-A9 Dual-Core | Embedded Linux / BusyBox / dnsmasq | 🟢 **Класс S (10/10)** | Рукопожатие Telnet в Factory Mode поддерживается «из коробки» |
| **ZTE ZXHN F6600 / F6600P** | ARMv7 / ARMv8 (32-битный режим совместимости) | Wi-Fi 6 AX3000 Embedded Linux | 🟢 **Класс A (9/10)** | Высокопроизводительный шлюз; нативный демон и резервный shell |
| **Huawei EchoLife HG8145V5 / EG8145V5** | HiSilicon SD5115 ARMv7-A | Huawei V5 Embedded Linux | 🟡 **Класс B+ (8/10)** | Требуется разблокировка Telnet через утилиту обслуживания ONT |
| **FiberHome HG6821M / HG6245D** | ARMv7 / MIPS32 | BusyBox / dnsmasq | 🟢 **Класс A- (8.5/10)** | Поддерживается через универсальный резервный движок POSIX shell |
| **Nokia / Alcatel-Lucent G-240W-C / G-2425G-A** | Broadcom ARMv7-A / MIPS | Broadcom Linux Gateway | 🟡 **Класс B (7.5/10)** | Оболочка Broadcom ONT; поддерживается через движок POSIX |

### 2. Встраиваемые шлюзы OpenWrt и сообщества
| Аппаратная платформа | Чипсет и архитектура | Прошивка / ОС | Совместимость | Примечания по развёртыванию |
| :--- | :--- | :--- | :---: | :--- |
| **GL.iNet GL-MT3000 (Beryl AX) / GL-AXT1800** | MediaTek MT7981 / Qualcomm IPQ6000 | OpenWrt 21.02 / 23.05 | 🟢 **Класс S+ (10/10)** | Нативный musl Rust-бинарник, менеджер пакетов opkg, полный root-доступ по SSH |
| **FriendlyElec NanoPi R2S / R4S / R5S / R6S** | Rockchip RK3328 / RK3399 / RK3568 | OpenWrt / FriendlyWrt / DietPi | 🟢 **Класс S+ (10/10)** | Мультигигабитный двух-/трёхпортовый шлюз; сверхбыстрая DNS-фильтрация |
| **Платы-роутеры Raspberry Pi 3B / 4B / CM4** | Broadcom BCM2837 / BCM2711 | OpenWrt / Debian ARM | 🟢 **Класс S+ (10/10)** | Полная нативная поддержка; обрабатывает миллионы запросов с нулевой нагрузкой |

### 3. Потребительские и полупрофессиональные Wi-Fi роутеры
| Производитель и серия моделей | Архитектура | Прошивка / ОС | Совместимость | Примечания по развёртыванию |
| :--- | :--- | :--- | :---: | :--- |
| **ASUS RT-AX88U / RT-AX86U / RT-AC86U** | Broadcom BCM4906 / BCM4908 (ARMv8/v7) | Asuswrt-Merlin | 🟢 **Класс S+ (10/10)** | Нативная интеграция `dnsmasq.postconf`, сохранение на разделе JFFS |
| **Ubiquiti EdgeRouter X (ER-X) / ER-4** | MediaTek MT7621 / Cavium Octeon | EdgeOS (на базе Debian) | 🟢 **Класс A (9/10)** | Универсальный движок POSIX shell; NAT-перенаправление через iptables |
| **MikroTik hEX / hAP ac² / hAP ax² / RB5009** | ARM32 / ARM64 / MMIPS | RouterOS v7.x / Container | 🟢 **Класс A- (8.5/10)** | Работает через пакет RouterOS Container или переадресацию DNS на уровне Layer 3 |
| **Linksys WRT3200ACM / Netgear R7000 / R7800** | Marvell Armada 385 / Broadcom / Qualcomm | OpenWrt / DD-WRT | 🟢 **Класс S (10/10)** | Ядра Broadcom/Marvell ARMv7; нативное выполнение |

### 4. Управляемые коммутаторы уровня 3 и доступа (корпоративные / Multi-VLAN)
HomeShield бесшовно интегрируется в среды управляемых коммутаторов с помощью трёх стандартных топологий сетевого развёртывания:

| Серия коммутаторов | Поддерживаемые функции | Метод интеграции | Топология развёртывания |
| :--- | :--- | :--- | :--- |
| **Cisco Catalyst 3560 / 3750 / 3850 / 9200** | Маршрутизация L3, Port ACL, PBR | **Маршрутизация на основе политик (PBR)** | Перенаправляет весь меж-VLAN трафик UDP/TCP `port 53` напрямую на IP шлюза HomeShield |
| **Aruba CX 6100 / 6200 / 2930F** | DHCP Snooping, Option 6, ACL | **DHCP Option 6 и маршрут L3** | Коммутатор раздаёт IP HomeShield в качестве основного DNS-сервера во всех VLAN доступа |
| **MikroTik CRS3xx / Cloud Router Switch** | Аппаратная разгрузка RouterOS L3 HW Offloading | **Аппаратная L3-переадресация / Bridge NAT** | Аппаратно ускоренное перенаправление DNS на скорости линии по портам 10G/1G |
| **Edgecore / Ubiquiti UniFi Pro Switches** | 802.1Q VLAN, DHCP Relay | **DHCP Relay / Option 6** | Изолирует IoT, гостевой и офисный VLAN с централизованной блокировкой рекламы и телеметрии по DNS |

---

## 💻 Разработка и участие в проекте

Мы приветствуем вклад сообщества, дополнительные фильтры OEM для Smart TV и портирование на новое оборудование!

### Локальная разработка и проверка
```bash
# 1. Запустить полные наборы тестов Python и Rust + проверку синтаксиса/линтинга POSIX shell
python3 -m pytest tests/ -v
cargo test --manifest-path rust/Cargo.toml --workspace
sh -n scripts/adblock.sh && sh -n scripts/watchdog.sh && shellcheck -s sh scripts/adblock.sh scripts/watchdog.sh

# 2. Строгое форматирование и статический анализ Rust (0 предупреждений clippy)
cd rust && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings

# 3. Опциональная кросс-компиляция под ARMv7 (требуется Docker или Zig + cargo-zigbuild)
bash rust/build-armv7.sh
```

Подробные команды тестирования, соответствующие CI, и детали рабочего процесса ARMv7 изучите в нашем [Руководстве по участию (CONTRIBUTING.md)](CONTRIBUTING.md) и [Политике безопасности (SECURITY.md)](SECURITY.md) перед отправкой pull request.

---

## 📜 Конфиденциальность и безопасность

- **100% приватность:** HomeShield работает строго внутри вашей локальной сети (LAN). Никакие DNS-запросы, телеметрия устройств или история посещений никогда не логируются и не передаются за пределы роутера.
- **Никаких закрытых облачных бэкендов:** облачная компиляция списков выполняется публично и прозрачно через GitHub Actions.
- Подробности читайте в документах [PRIVACY.md](PRIVACY.md) и [SECURITY.md](SECURITY.md).

---

## ⚖️ Благодарности и лицензия

- Фиды угроз и списки блокировки рекламы предоставлены проектами [HaGeZi Multi Blocklists](https://github.com/hagezi/dns-blocklists) и [StevenBlack Hosts](https://github.com/StevenBlack/hosts).
- Анализ пакетов Smart TV вдохновлён проектом [CleanYourTV](https://github.com/udhaykumarbala/cleanyourtv-app) от Udhay Kumar Bala.
- Распространяется под [лицензией MIT](LICENSE).

## 🧪 Статус сайта Adblock TurtleCute

- **Корневой домен** `https://adblock.turtlecute.org/` корректно разрешается (HTTP 200) через GitHub Pages.
- **Поддомен WWW** `https://www.adblock.turtlecute.org/` не имеет DNS-записи, что приводит к ошибке `ERR_NAME_NOT_RESOLVED`.
- Выводы зафиксированы в исследовательских заметках выше.

Этот раздел документирует текущую доступность тестового набора TurtleCute, используемого на этапах проверки.
