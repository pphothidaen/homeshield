<div align="center">

<img src="docs/images/banner-3-steps.png" alt="لافتة HomeShield" width="100%" />

# 🛡️ HomeShield
### درع سيبراني ذاتي العمل على الحافة وبوابة لمكافحة الاحتيال لشبكات المنازل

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
  <b>حماية شاملة للشبكة بأكملها ضد المحتالين الماليين، وتطبيقات القروض الوهمية (APK)، والإعلانات الخبيثة، ومصائد القمار، وبرمجيات التجسس في أجهزة التلفاز الذكية — يعمل مباشرة داخل أجهزة التوجيه المنزلية القياسية دون الحاجة لأي عتاد إضافي.</b>
</p>

[لماذا HomeShield؟](#-وباء-الجرائم-الإلكترونية-الحديثة-لماذا-تفشل-إضافات-حجب-الإعلانات-في-المتصفح) • [ركائز الأمان الأربع](#%EF%B8%8F-ركائز-الأمان-الأربع) • [المقارنة الشاملة](#-المقارنة-الشاملة-homeshield-مقابل-البدائل) • [قبل وبعد التفعيل (97%)](#-التحقق-الواقعي-قبل-التفعيل-وبعده) • [البنية المعمارية](#%EF%B8%8F-البنية-المعمارية) • [البدء السريع](#%EF%B8%8F-البدء-السريع) • [مصادر قوائم الحجب والتحديثات](#-مصادر-استخبارات-التهديدات-ودورة-حياة-التحديث) • [دليل التشغيل والتراجع](docs/PLAYBOOK.md) • [الأسئلة الشائعة](docs/FAQ.md) • [الملحق](docs/APPENDIX.md)

<p align="center">
  🌐 <b>اللغات / Languages / ภาษา:</b> <a href="README.md">English</a> | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.ko.md">한국어 (Korean)</a> | <a href="README.id.md">Bahasa Indonesia</a> | <a href="README.ms.md">Bahasa Melayu</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.hi.md">हिन्दी (Hindi)</a> | العربية (Arabic) | <a href="README.ru.md">Русский (Russian)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a> | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a>
</p>

</div>

---

> [!TIP]
> ### ✨ أبرز المزايا — أحدث إصدار `v1.6.1` ([CHANGELOG](CHANGELOG.md))
> * **الصندوق الأسود للراوتر Before+After المقاوم لانقطاع الكهرباء (`v1.6.0`):** يحفظ القياسات الخام قبل الإصلاح (`/userconfig/hs-blackbox`، 3 فتحات كاملة + 5 سجل تاريخي `<= 16 KB` Flash) ويختم `AFTER` + `DIFF` بعد إعادة التشغيل اليدوي أو التعافي التلقائي، مع نسخ احتياطي فوري على Axiom Cloud (`OPEN`+`COMPLETE`) و`ROUTER_HEARTBEAT` وقارئ `homeshield blackbox` و`homeshield monitor`.
> * **دون تفليش ROM — آمن تمامًا مع البرنامج الثابت الأصلي (Stock Firmware):** يعمل مباشرة على البرنامج الثابت الأصلي لمزود الخدمة في ذاكرة RAM (`/var/tmp`) مع ملفات معزولة في `/userconfig/` (لا يمس أقسام نظام التشغيل إطلاقًا)؛ ويمكن إزالته والعودة إلى ضبط المصنع في **أقل من 30 ثانية** (يستخدم `PON_6.0` استعادة `config.bin` القياسية عبر واجهة الويب — راجع [الأسئلة الشائعة](docs/FAQ.md)).
> * **حزمة أداء الموجّه المستقل (`v1.5.x` — مُختبرة ميدانيًا على ZTE F6107A):** تجميع المضيفات ثنائي المكدس (`HOSTS_DUAL_STACK=1`، `HOSTS_PACK_SIZE=9`، دون أي تسرب IPv6 AAAA) + `hosts-balanced.txt` (ملف شخصي متوازن بـ 175 ألف نطاق من أصل أكثر من 552,000 تغذية كاملة) + الاسترداد التلقائي لذاكرة الكومة في `dnsmasq` (`48 MB`) + ضبط الذاكرة الظاهرية للنواة (`min_free_kbytes=4096`، `vfs_cache_pressure=150`) مما قلّص استهلاك ذاكرة `dnsmasq` (RSS) من **77.7 -> 22.9 MB (-71%)**، واستهلاك `/var` tmpfs من **59% -> 13% (-79%)**، واستهلاك ذاكرة الفلاش `/userconfig` من **77% -> 33% (-57%)**، ورفع الذاكرة المتاحة `MemAvailable` من **24.7 -> 97.1 MB (+3.9×)**.
> * **حصة التهديدات القائمة على النتائج 60/25/5/5/5 وDNS أمان الطبقة الثانية:** يضمن الحماية حسب الأولوية والخطورة أولًا — P0 الاحتيال والقمار في تايلاند وجنوب شرق آسيا (60%)، P1 البرمجيات الخبيثة والتصيد (25%)، P2 تتبع التلفاز الذكي وإنترنت الأشياء (5%)، P3 مكافحة التجاوز عبر DoH/VPN (5%)، P4 الإعلانات عالية الإجماع (5%) + ضغط النطاقات الفرعية + DNS أمان الطبقة الثانية الاختياري (`1.1.1.2` + `9.9.9.9` مع بديل مزود الخدمة، مُتحقق منه على AIS Playbox).
> * **مراقبة مستقلة 100% للموجّه واسترداد تلقائي لتوجيه الشبكة المحلية (LAN):** إرسال مباشر للحوادث من الموجّه -> Axiom Cloud دون أي عبء إضافي على ذاكرة ROM (خدمة Rust باستهلاك `560 KB` RSS مقارنةً بالأساس `408 kB`، وتآكل فلاش `0 B`، مع `TLS_VERIFY=auto`، ومُتحقق من الطرف إلى الطرف عبر HTTP 200) + مراقب شبكة محلية أصلي بلغة Rust يعمل على مدار الساعة (`8.6 MB` RSS) + تعافٍ ذاتي مُختبر باختبار الفوضى لـ `ip_forward=0 -> 1` خلال **53.36 ثانية** (دون الاعتماد على WAN) واسترداد حي لقاعدة ZTE Deceive DNAT دون إعادة تشغيل.
> * **إصدارات ARMv7 ونشر موجّهات أكثر أمانًا / أمان الإصدارات والحوكمة:** كل ملف ثنائي للإصدار ARMv7 (`statically linked musl`) موقّع باستخدام **توقيع Cosign بدون مفتاح** (Sigstore) و**إثبات مصدر البناء SLSA Level 3**، مع إزالة كلمة مرور `admin` الافتراضية المضمّنة في الشيفرة، وسير عمل بأقل صلاحيات ممكنة، وبوابات موافقة Canary إلزامية (لا يُنصح بالنشر التلقائي غير المراقب على الموجّه عبر CI).
> * **توافق PON 7.0 وإبرازات الإصدارات المترجمة:** تمت إضافة بروتوكول وضع المصنع V3 (`re_rand=`)، ومحاكٍ للـ HTTP دون اتصال بالإنترنت، ومطابقة موجه أوامر BusyBox، وتشخيصات تشفير أوضح (**لا يزال التحقق على عتاد PON 7.0 الفعلي قيد الانتظار**). تمت مزامنة جميع ملفات README الستة عشر مع `CHANGELOG.md`.

| المقياس (ZTE F6107A) | v1.2.0 | v1.5.5 | التحسن |
| :--- | :---: | :---: | :---: |
| **ذاكرة `dnsmasq` (RSS)** | 77.7 MB | **22.9 MB** | **-71%** |
| **استخدام `/var` tmpfs** | 59% | **13%** | **-79%** |
| **ذاكرة الفلاش `/userconfig`** | 77% | **33%** | **-57%** |
| **الذاكرة المتاحة (`MemAvailable`)** | 24.7 MB | **97.1 MB** | **+3.9×** |

<p align="center">
  <img src="docs/images/poster_en_v155.jpg" alt="ملصق ترقية الأداء في HomeShield v1.5.5" width="520" />
</p>

---

## 🛑 وباء الجرائم الإلكترونية الحديثة: لماذا تفشل إضافات حجب الإعلانات في المتصفح

في الماضي، كانت أدوات حجب الإعلانات مجرد وسيلة ترفيهية لراحة العين. أما اليوم، فقد تطورت الإعلانات المارقة والنطاقات الخبيثة إلى **أسلحة متطورة للجرائم الإلكترونية المالية**:

> ### ⚠️ التهديد الذي يستهدف العائلات وكبار السن
> * **تطبيقات APK الحكومية والمصرفية المزيفة:** يشتري المحتالون مساحات إعلانية منخفضة التكلفة عبر شبكات الإعلانات الرئيسية ووسائل التواصل الاجتماعي، منتحلين صفة مكاتب الأراضي الحكومية الرسمية أو شركات الكهرباء أو القروض البنكية منخفضة الفائدة. نقرة واحدة غير مقصودة تخدع الضحايا لتحميل تطبيقات APK تسرق بيانات الاعتماد أو تمنح تحكمًا عن بُعد.
> * **النقطة العمياء لمتصفحات التطبيقات الداخلية (Webview):** يفتح ملايين المستخدمين الروابط الخبيثة مباشرة داخل **عروض الويب في LINE وFacebook وMessenger وTikTok**. ولا يمكن لإضافات المتصفح مثل uBlock Origin **العمل** داخل هذه التطبيقات.
> * **أجهزة التلفاز الذكية وإنترنت الأشياء كجواسيس غير مراقبين:** ترسل أجهزة التلفاز الذكية وأجهزة البث الرخيصة وكاميرات المراقبة المتصلة بالإنترنت بيانات تحليل السلوك باستمرار، أو تواجه خطر اختطافها وضمها إلى شبكات الروبوتات (Botnets). ولا يمكنك تثبيت برنامج مكافحة فيروسات على تلفاز ذكي.
> * **الأطفال ومصائد القمار:** تمتلئ بوابات بث الرسوم المتحركة والأنمي والألعاب بنوافذ منبثقة خادعة تعيد توجيه الأطفال إلى مواقع القمار الإلكتروني وألعاب السلوت والمحتوى للبالغين.

### 🛡️ HomeShield: خط دفاعك الأول
يعالج **HomeShield** هذا الوباء من جذوره عبر تحويل البوابات المنزلية القياسية وأجهزة توجيه النطاق العريض إلى **درع سيبراني لـ DNS على الطبقة السابعة (Layer 7)** لا يمكن تجاوزه. فهو يعترض حركة المرور الخطيرة ويسقطها لكل هاتف ذكي وجهاز لوحي وحاسوب وتلفاز ذكي في منزلك قبل أن تصل الحزم الخبيثة إلى شاشات عائلتك.

---

## 🏛️ ركائز الأمان الأربع

<p align="center">
  <img src="docs/images/security-pillars.png" alt="ركائز الأمان الأربع في HomeShield" width="100%" />
</p>

<table width="100%">
  <tr>
    <td width="50%" valign="top">
      <h3>1. 🛑 مكافحة الاحتيال والدفاع ضد الجرائم المالية الإلكترونية</h3>
      <ul>
        <li><b>البوابات المصرفية والحكومية المزيفة:</b> يحوّل نطاقات التصيد المشابهة ونطاقات الأخطاء الإملائية (Typosquatting) التي تقلد المؤسسات الرسمية إلى ثقب أسود (Sinkhole).</li>
        <li><b>درع الإعلانات الخبيثة:</b> يحيد شبكات الإعلانات المخادعة التي توزع تطبيقات Android APK الخبيثة وسارقي بيانات الدخول.</li>
        <li><b>فصل فوري دون قفزات (Zero-Hop):</b> يحل النطاقات الخبيثة إلى <code>0.0.0.0</code> و<code>::</code> فورًا، مما ينهي الاتصال في أقل من 0.1 مللي ثانية دون أي زمن انتظار.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>2. 🔞 حماية العائلة والأطفال</h3>
      <ul>
        <li><b>حاجب القمار ومصائد السلوت:</b> يسقط الإعلانات المنبثقة العدوانية ولافتات كازينوهات السلوت وشبكات القمار الاستغلالية.</li>
        <li><b>تصفح آمن عبر جميع الأجهزة:</b> يعمل تلقائيًا على جميع الأجهزة الشخصية وشبكة Wi-Fi للضيوف ومنصات الألعاب دون إعداد كل جهاز على حدة.</li>
        <li><b>ضمان حماية كبار السن:</b> يتمتع الأجداد والآباء أثناء تصفح LINE أو Facebook بحماية سلسة دون الحاجة لأي إعدادات.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>3. 📱 درع خصوصية شامل لإنترنت الأشياء والأجهزة</h3>
      <ul>
        <li><b>تكامل CleanYourTV وأجهزة Android:</b> يعطل التتبع التطفلي للشركات المصنعة (OEM) والإعلانات الممولة على أجهزة تلفاز Android/Google والهواتف الذكية (Xiaomi وHuawei وOPPO وSamsung) وأجهزة البث عبر Wi-Fi دون تثبيت أي تطبيق على الجهاز.</li>
        <li><b>حظر تتبع كاميرات IP والسماعات الذكية:</b> يمنع أجهزة Reolink وDahua وHikvision وAmazon Echo وGoogle Nest وTuya من تسريب بيانات السلوك إلى الخوادم السحابية.</li>
        <li><b>درع تتبع حواسيب Windows/macOS:</b> يحجب نقاط نهاية التتبع لأنظمة Microsoft وApple على مستوى DNS، مغطيًا جميع أجهزة PC وMac على الشبكة المحلية دون أي برامج عميلة.</li>
        <li><b>تعطيل C2 وشبكات الروبوتات (Botnet):</b> يمنع أجهزة إنترنت الأشياء والكاميرات المخترقة من إرسال إشارات إلى خوادم القيادة والتحكم (Command &amp; Control).</li>
        <li><b>أمان أجهزة استقبال المشغّل (Set-Top):</b> يتعرف تلقائيًا على أجهزة IPTV الخاصة بشركات الاتصالات ويحافظ عليها لضمان عدم انقطاع البث الشرعي إطلاقًا.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>4. ⚡ ميزة انعدام العتاد الإضافي والتكلفة الصفرية</h3>
      <ul>
        <li><b>لا حاجة لـ Raspberry Pi:</b> يعمل مباشرة على جهاز التوجيه الحالي لديك (ما يوفر أكثر من 80 دولارًا من تكلفة العتاد واستهلاك الكهرباء المستمر).</li>
        <li><b>لغة Rust فائقة الخفة:</b> يستهلك فقط <code>408 kB RAM (VmRSS)</code> على موجّهات ARMv7 ثنائية النواة — دون أي ارتفاع مفاجئ في المعالج أو تباطؤ في الشبكة.</li>
        <li><b>انعدام تآكل الفلاش (NAND):</b> يستخدم مجاميع تدقيق متدفقة FNV-1a 64-bit لتخطي عمليات الكتابة المتكررة على ذاكرة الفلاش في الموجّه.</li>
      </ul>
    </td>
  </tr>
</table>

---

## 📊 المقارنة الشاملة: HomeShield مقابل البدائل

| الميزة / القدرة | HomeShield (البوابة) | Pi-hole / AdGuard Home | إضافات المتصفح (uBlock) | خدمة "Safe Net" المدفوعة من المزود |
| :--- | :---: | :---: | :---: | :---: |
| **تكلفة عتاد إضافي** | **0$ (الموجّه الحالي)** | ❌ 60$–100$ (Raspberry Pi) | 0$ | 0$ |
| **اشتراك شهري متكرر** | **0$ (مجاني ومفتوح المصدر)** | 0$ | 0$ | ❌ 2$–5$ / شهر |
| **حماية أجهزة التلفاز الذكية وإنترنت الأشياء** | **نعم — جميع أجهزة Android** | نعم | ❌ مستحيل | محدود |
| **حماية متصفحات LINE/Facebook الداخلية** | **نعم (على مستوى الشبكة بالكامل)** | نعم | ❌ تفشل داخل التطبيقات | جزئي |
| **منع التجاوز على مستوى العتاد** | **نعم (iptables/ip6tables)** | ❌ يتطلب قواعد على الموجّه | ❌ لا يمكنه التحكم بالجهاز | ❌ سهل التجاوز |
| **الخصوصية وعدم تسجيل DNS** | **خاص 100% على الشبكة المحلية** | خاص 100% | خاص 100% | ❌ يبيع بيانات DNS الوصفية |
| **استهلاك الذاكرة** | **408 kB (خدمة Rust)** | 50–150 MB | 100–300 MB / تبويب | مُدار سحابيًا |
| **نقطة فشل وحيدة** | **تراجع تلقائي إلى Shell** | ❌ تلف بطاقة SD = توقف الخدمة | تعطل التطبيق فقط | انقطاع مزود الخدمة |

---

## ⚡ كيف يعمل

يعمل HomeShield على ثلاث مراحل مستقلة بمستوى شركات الاتصالات:

<table align="center" width="100%">
  <tr>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-1-deploy.png" alt="الخطوة 1: النشر بأمر واحد" width="100%" /><br/>
      <b>1. النشر بأمر واحد</b><br/>
      <sub>ينشر خدمة Rust ثابتة (soft-float ARMv7) بحجم <code>445 KB</code> في ذاكرة RAM للموجّه، ويتحقق من سلامة ABI عبر اختبارات Canary، ثم يحفظها بأمان في ذاكرة الفلاش.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-2-autonomous.png" alt="الخطوة 2: مزامنة التهديدات الذاتية" width="100%" /><br/>
      <b>2. مزامنة التهديدات الذاتية</b><br/>
      <sub>يتزامن يوميًا مع شبكة توصيل المحتوى (Tier 0 CDN) باستخدام فحوصات التغيير FNV-1a 64-bit دون تآكل الفلاش. ويعالج نفسه ذاتيًا خلال أقل من 5 ثوانٍ إذا أعاد البرنامج الثابت كتابة <code>/var/tmp/hosts</code>.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-3-toggle.png" alt="الخطوة 3: التبديل الفوري" width="100%" /><br/>
      <b>3. مفتاح التبديل الفوري</b><br/>
      <sub>بدّل بين <code>ACTIVE</code> و<code>PAUSED</code> بأمر واحد لإجراء الاختبارات التشخيصية أو مشاهدة البث المدعوم بالإعلانات دون إعادة تشغيل.</sub>
    </td>
  </tr>
</table>

---

## 📊 التحقق الواقعي: قبل التفعيل وبعده

أُجري اختبار حي مقابل [مجموعة اختبارات TurtleCute لحجب الإعلانات](https://adblock.turtlecute.org/) المستقلة (130 خادم إعلانات ومتعقبات تحليلات ونقاط نهاية تتبع ونوافذ منبثقة) باستخدام ميزة **التبديل (Toggle)** ضمن أتمتة متصفح Chrome عبر Kapture MCP (أُعيد التقاط النتائج في 2026-11-26 على جهاز ZTE F6107A):

<p align="center">
  <img src="docs/images/verification-score.png" alt="نتيجة تحقق HomeShield على TurtleCute" width="100%" />
</p>

<table align="center" width="100%">
  <tr>
    <th align="center" width="50%">❌ قبل التفعيل (PAUSED / غير محمي)</th>
    <th align="center" width="50%">✅ بعد التفعيل (ACTIVE / HomeShield مُفعّل)</th>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/before-pause.png" alt="قبل HomeShield: 8 محجوبة، النتيجة 6%" width="100%" /><br/>
      <b>النتيجة: 6% (8 / 130 محجوب)</b><br/>
      <sub>تسرّب أكثر من 122 متعقب إعلانات واتصال تتبع OEM ومنارة تحليلات مباشرة عبر الشبكة.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/after-active.png" alt="بعد HomeShield: 126 محجوبة، النتيجة 97%" width="100%" /><br/>
      <b>النتيجة: 97% (126 / 130 محجوب)</b><br/>
      <sub><b>تم إسقاط 126 نطاق إعلانات وتتبع عند الموجّه (4 فقط لم تُحجب)</b>. العناصر الأربعة المتبقية هي اختبارات خاصة بالمتصفح فقط (عنصرا إعلانات شكليان + نصّا <code>ads.js</code>/<code>pagead.js</code> من الطرف الأول) لا يمكن لتصفية DNS رؤيتها.</sub>
    </td>
  </tr>
</table>

> [!NOTE]
> **لماذا تُعد نسبة 97% الذروة الممكنة على مستوى DNS للشبكة:** تعمل ثقوب DNS السوداء على مستوى تحليل النطاقات في الطبقة السابعة. أما العناصر التي تفشل في مجموعة الاختبارات فهي قواعد إخفاء عناصر CSS الشكلية وحقن نصوص JavaScript داخل الصفحة، والتي لا يمكن إخفاؤها إلا عبر إضافات المتصفح مثل uBlock Origin. وقد تم حجب كل طلب إعلاني على مستوى الشبكة عند `0.0.0.0` مع **زمن تأخير صفري**.

> [!TIP]
> **مزامنة تهديدات تلقائية كل 24 ساعة مع TurtleCute:** تم دمج [قوائم حجب TurtleCute الرسمية](https://github.com/Turtlecute33/adblocktest) (`d3host.txt` و`d3host.adblock`) مباشرة في دورة البناء اليومية لـ Tier 0 CDN في HomeShield (`.github/workflows/compile-blocklist.yml`) وفي إعدادات الموجّه الاحتياطية (`config/adblock.conf`)، مما يضمن مزامنة مستمرة وعدم وجود أي تراجع أمام نقاط الاختبار.

---

## 🏛️ البنية المعمارية

يعتمد HomeShield **بنية حافة مفصولة عديمة القفزات (Decoupled, Zero-Hop Edge Architecture)**. يتولى الموجّه اعتراض DNS على مستوى الشبكة بالكامل دون قفزات، بينما يعمل تنظيف تطبيقات التلفاز الذكي كأداة مساعدة مستقلة عبر ADB على الشبكة المحلية.

```mermaid
graph TD
    subgraph Tier0["☁️ حافة السحابة Tier 0 — GitHub Actions يوميًا"]
        T0A["📥 سحب 29 تغذية حية
إعلانات / احتيال / تايلاند-SEA / IoT / PC"]
        T0B["🔄 إزالة التكرار 552,000+ ← 175k متوازن
حصة 60/25/5/5/5 + حزم النطاقات الفرعية"]
        T0C["🚀 نشر CDN (hosts-balanced.txt)
🔐 ARMv7 musl: Cosign + SLSA L3"]
        T0A --> T0B --> T0C
    end
    Tier0 -.->|"⬇️ سحب HTTP يومي (86400s)"| Router
    subgraph Router["🌐 موجّه المزود الأصلي — دون تفليش ROM (ZTE · Huawei · ASUS · OpenWrt / ARMv7)"]
        subgraph Daemon["⚙️ homeshield-daemon (/var/tmp + /userconfig/)"]
            D1["🦀 Rust بحجم 408–560 kB VmRSS
0 B تآكل فلاش (فحص فرق FNV-1a)"]
            D2["🩹 تعافٍ ذاتي: ip_forward=0←1 (53.36s)
وZTE Deceive DNAT (دون إعادة تشغيل)"]
            D3["⚡ استرداد كومة تلقائي (48 MB)
وضبط النواة VM"]
        end
        subgraph IPTables["🔒 منع التجاوز iptables وip6tables"]
            IP4["IPv4: NAT REDIRECT
UDP/TCP 53 ← dnsmasq"]
            IP6["IPv6: FORWARD REJECT
port 53 / 853 (منع DoT)"]
        end
        subgraph Dnsmasq["🛡️ dnsmasq حزم مزدوج المكدس (9/سطر، 22.9 MB RSS)"]
            DS1["🚫 محجوب ← 0.0.0.0 و::
دون تسرب IPv6 AAAA"]
            DS2["✅ مسموح ← DNS طبقة 2 اختياري
1.1.1.2 + 9.9.9.9 (بديل المزود)"]
        end
    end
    subgraph Obs["📡 المراقبة المستقلة وDVR"]
        AX["☁️ مرسل مباشر لـ Axiom Cloud
(TLS_VERIFY=auto، 0 B فلاش)"]
        MON["🖥️ مراقب LAN أصلي بلغة Rust 24/7
(8.6 MB RSS، اختياري)"]
    end
    subgraph Clients["📱 أجهزة الشبكة المحلية المحمية"]
        Mobile["💻 الهواتف والحواسيب
iOS · Android · Mac · Windows"]
        SmartTV["📺 التلفاز الذكي / IoT / IPTV
حجب التتبع · أمان AIS Playbox"]
    end
    Daemon -->|"🔐 منع التجاوز"| IPTables
    IPTables -->|"↩️ إعادة توجيه DNS"| Dnsmasq
    Dnsmasq -->|"ثقب أسود / تمرير"| Mobile
    Dnsmasq -->|"ثقب أسود / تمرير"| SmartTV
    Daemon -.->|"📤 حوادث DVR"| AX
    MON -.->|"🔍 فحوصات LAN"| Router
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
    %% نظرة عامة على التسلسل الهرمي للتراجع
    subgraph Rollback["🔄 التسلسل الهرمي للتراجع ذو 4 مستويات في HomeShield"]
        L1["🟢 المستوى 1: تراجع ناعم (Toggle)\nإيقاف مؤقت فوري — < 100 ms"]
        L2["🟡 المستوى 2: تبديل المحرك (Rust ← Shell)\nبديل دون انقطاع — < 5 s"]
        L3["🔴 المستوى 3: إرجاع البوابة بالكامل\nإزالة نظيفة وحالة المصنع — < 30 s"]
        L4["🔵 المستوى 4: تراجع التلفاز الذكي\nاستعادة ADB بنقرة واحدة — < 10 s"]
    end

    %% تفاصيل المستوى 1
    subgraph L1_Detail["🟢 المستوى 1: تراجع ناعم فوري"]
        L1_When["⚡ متى: يبلّغ المستخدم عن مشكلة في موقع؛\nمطلوب رفع الحجب فورًا"]
        L1_Action["💻 الإجراء: python3 homeshield.py toggle\n--ip 192.168.1.1"]
        L1_Time["⏱️ الزمن: < 1 ثانية"]
        L1_Impact["✅ الأثر: يعيد DNS إلى التمرير\nدون حجب؛ وتبقى الخدمة حية"]
    end

    %% تفاصيل المستوى 2
    subgraph L2_Detail["🟡 المستوى 2: التراجع إلى المحرك البديل"]
        L2_When["⚡ متى: ذعر نواة للخدمة أو\nتحذير معمارية"]
        L2_Action["💻 الإجراء: python3 homeshield.py deploy\n--ip 192.168.1.1 --engine shell"]
        L2_Time["⏱️ الزمن: < 5 ثوانٍ"]
        L2_Impact["✅ الأثر: ينهي ملف Rust التنفيذي، ويفعّل\nحلقة adblock.sh + watchdog.sh"]
    end

    %% تفاصيل المستوى 3
    subgraph L3_Detail["🔴 المستوى 3: التراجع الكامل للبوابة"]
        L3_When["⚡ متى: تحديث البرنامج الثابت للبوابة،\nصيانة المزود، أو إزالة دائمة"]
        L3_Action["💻 الإجراء: python3 homeshield.py uninstall\n--ip 192.168.1.1"]
        L3_Time["⏱️ الزمن: < 30 ثانية"]
        L3_Impact["✅ الأثر: استعادة حالة المصنع 100%؛\nصفر ملفات متبقية على ذاكرة Flash ROM"]
    end

    %% طوارئ المستوى 3 اليدوية
    subgraph L3_Manual["🚨 المستوى 3: الطوارئ اليدوية (Telnet)"]
        M1["1. killall homeshield-daemon\n    watchdog.sh adblock.sh"]
        M2["2. iptables/ip6tables -D\n    مسح جميع قواعد إعادة توجيه DNS"]
        M3["3. استعادة /var/tmp/hosts.base\n    (بديل: 127.0.0.1 localhost)\n    killall -HUP dnsmasq"]
        M4["4. rm -rf /userconfig/homeshield-*\n    /userconfig/adblock.*\n    /userconfig/watchdog.sh\n    /userconfig/whitelist.txt"]
    end

    %% تفاصيل المستوى 4
    subgraph L4_Detail["🔵 المستوى 4: تراجع الأجهزة والتلفاز الذكي"]
        L4_When["⚡ متى: يتسبب تنظيف حزمة في التلفاز/الجهاز\nبأثر جانبي غير مرغوب في الواجهة"]
        L4_Action1["🤖 تلقائي: sh backups/restore_ip_ts.sh"]
        L4_Action2["💻 CLI: cargo run --release --manifest-path rust/Cargo.toml\n-p homeshield-cli -- device restore --target device_ip"]
        L4_Impact["✅ الأثر: يعيد تمكين جميع حزم\nAndroid المعطلة إلى حالتها الأصلية"]
    end

    %% الروابط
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

    %% التنسيق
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

**يتوفر مخطط البنية المعمارية أيضًا كملف مستقل:** [`docs/architecture.mermaid`](docs/architecture.mermaid)

---

## 🛠️ البدء السريع

### 1. المتطلبات المسبقة
- **واجهة Rust CLI (موصى بها):** سلسلة أدوات Rust (`cargo`) على محطة الإدارة لديك (macOS / Linux / Windows)
- **واجهة Python CLI (للتوافق القديم):** Python 3.9+ (`python3 homeshield.py ...`)
- موجّه مستهدف يمكن الوصول إليه عبر الشبكة المحلية LAN (الافتراضي: `192.168.1.1`) مع إمكانية الوصول عبر Telnet أو Factory Mode

### 2. النشر بأمر واحد
انشر خدمة Rust المدمجة على جهاز التوجيه الخاص بك:
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- deploy --ip 192.168.1.1 --engine auto
# أو عبر غلاف التوافق بلغة Python:
python3 homeshield.py deploy --ip 192.168.1.1 --engine rust

# لأجهزة ZTE F6107A المحصّنة (PON_6.0 / PON_7.0+) أو بيانات دخول Telnet مخصصة:
# (يُعيّن unlock-config افتراضيًا RemoteAccess=0 للشبكة المحلية فقط مع قائمة بيضاء RFC1918 وأذونات 0600؛ أضف --allow-remote-admin فقط إذا كان الوصول من WAN مطلوبًا)
python3 homeshield.py unlock-config --config config.bin --inspect
python3 homeshield.py unlock-config --config config.bin --serial <GPON_SN> --mac <MAC>
# إذا كان Payload Type 5 يستخدم مفتاح مزود خدمة مخصصًا، فمرّر مفاتيح hex صريحة (أو HOMESHIELD_CONFIG_KEY / HOMESHIELD_CONFIG_IV):
python3 homeshield.py unlock-config --config config.bin --key hex:<64-hex> --iv hex:<32-hex>
# بعد استعادة config_unlocked.bin عبر واجهة الويب (منافذ LAN 2-4):
python3 homeshield.py deploy --ip 192.168.1.1 --no-factory --telnet-user root --telnet-pass admin
# أو مرّر بيانات دخول Factory Mode مخصصة (عند تفعيل PON_7.0 re_rand= Protocol V3 / webFac المحصّن):
python3 homeshield.py deploy --ip 192.168.1.1 --factory-user <user> --factory-pass <pass>
```
*(يجري HomeShield تلقائيًا اختبار Canary في الذاكرة المتطايرة RAM. وإذا فشل الملف الثنائي في التحقق، يتراجع بسلاسة إلى محرك POSIX shell.)*

### 2a. حالة النشر عبر CI/CD
يتضمن المستودع مسارات عمل GitHub Actions للاختبارات، ومخرجات بناء ARMv7، ونشر قوائم الحجب، ومسارًا مقترحًا للنشر على الموجّه. **لم يتم التحقق من مسار النشر على الموجّه للاستخدام الإنتاجي غير المراقب بعد.** فاختبار QEMU الخاص به لا يفشل المهمة بشكل موثوق حاليًا، ومدخل `skip_canary` غير مستخدم، كما أن التشغيل اليدوي يدخل أيضًا إلى مهمة الإصدار.

تتطلب مهمة النشر على الموجّه إضافةً إلى ذلك مشغّلًا مخصصًا مستضافًا ذاتيًا داخل الشبكة المحلية LAN (وسوم `self-hosted` و`linux` و`arm`)، وبيئات GitHub محمية، والأسرار `ROUTER_IP` و`ROUTER_FACTORY_USER` و`ROUTER_FACTORY_PASS`. يجب ألا ينفّذ المشغّل شيفرة طلبات السحب (pull-request) غير الموثوقة. ولا تُفهم من ملفات سير العمل وحدها أي جاهزية للمشغّل أو للإنتاج.

للاطلاع على الفحوصات المحلية الدقيقة، وحدود سير العمل، وضمانات CI/CD المتبقية، راجع [CONTRIBUTING.md](CONTRIBUTING.md) و[وثيقة التسليم الهندسي](docs/HANDOFF.md). استخدم [`rust-daemon.yml`](.github/workflows/rust-daemon.yml) لمخرجات البناء والاختبار فقط؛ فهو لا ينشر على الموجّه.

### 3. التحقق من الحالة المباشرة
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- status --ip 192.168.1.1
```
*مثال على المخرجات:*
```text
Executing 'status' on router 192.168.1.1...
STATUS: ACTIVE
BLOCKED_DOMAINS: 285865
LAST_UPDATE: 2026-11-25 03:06:17
NEXT_UPDATE: IN 0d 23h (autonomous)
ROUTER_AUTONOMY: FULLY_AUTONOMOUS (Rust Daemon PID 10789)
```

### 4. تبديل الحماية (نشط ⇄ متوقف مؤقتًا)
أوقف الحماية مؤقتًا أو استأنفها دون أي انقطاع في الشبكة، ودون إعادة تشغيل الموجّه، ودون إسقاط أي اتصال:

<p align="center">
  <img src="docs/images/toggle-feature.png" alt="ميزة التبديل في HomeShield" width="100%" />
</p>

```bash
# تبديل الحالة بأمر واحد
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- toggle --ip 192.168.1.1
```

**كيف يعمل:**
- **تبديل ذرّي في الذاكرة:** يبدّل جدول المضيفات النشط في الذاكرة المتطايرة (`/var/tmp`) ويرسل إشارة `SIGHUP` إلى `dnsmasq`. يستغرق التبديل `< 100 ms` دون إسقاط الحزم قيد النقل.
- **بقاء الخدمة نشطة:** يستمر المشرف الذاتي في الخلفية ومؤقت التحديث كل 24 ساعة في العمل دون تأثر.
- **تحقق تشخيصي فوري:** في وضع `PAUSED`، تُحل الاستعلامات المحجوبة إلى عنوان IP الحقيقي للخادم الأصلي (`142.250.66.110`). وفي وضع `ACTIVE`، تسقط جميع النطاقات المتوازنة البالغ عددها +175 ألف نطاق (من +552 ألف تغذية كاملة) فورًا إلى `0.0.0.0` و`::`.

### 5. إدارة القائمة البيضاء وعناصر التحكم في دورة الحياة
يمكن إدراج نطاقات مخصصة في القائمة البيضاء، أو بدء الحماية أو إيقافها مؤقتًا أو التحقق منها في أي وقت عبر Rust CLI أو Python CLI:
```bash
# عرض القائمة البيضاء النشطة
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist list --ip 192.168.1.1
# أو عبر Python: python3 homeshield.py whitelist --whitelist-action list

# إضافة نطاق
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist add custom-domain.com --ip 192.168.1.1
# أو عبر Python: python3 homeshield.py whitelist --whitelist-action add --domain custom-domain.com

# إزالة نطاق
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist remove custom-domain.com --ip 192.168.1.1
# أو عبر Python: python3 homeshield.py whitelist --whitelist-action remove --domain custom-domain.com

# عناصر تحكم صريحة في دورة الحياة (بدء/استئناف، إيقاف/إيقاف مؤقت، فحص)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- stop --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- start --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- check --ip 192.168.1.1
```

### 6. درع التتبع الشامل للأجهزة والتلفاز الذكي (`device` / `tv`)
يعمل على **أجهزة Android TV والهواتف الذكية والأجهزة اللوحية (Xiaomi وSamsung وHuawei وOPPO وVivo) وكاميرات IP والموزعات الذكية** — دون الحاجة لتثبيت أي تطبيق:
```bash
# 1. اكتشاف أجهزة التلفاز والهواتف والكاميرات وأجهزة IoT من جدول DHCP/ARP في الموجّه (فحص متوازٍ)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device discover --ip 192.168.1.1
# أو الاسم المستعار القديم: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- tv discover --ip 192.168.1.1

# 2. تحليل التطبيقات المثبتة الزائدة وحزم تتبع OEM على الجهاز المستهدف
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device analyze --target 192.168.1.50

# 3. محاكاة التنظيف دون تغيير أي شيء (تجربة جافة Dry Run)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50 --dry-run

# 4. تنفيذ تنظيف آمن (ينشئ لقطة JSON ونص تراجع مستقل)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50

# 5. استعادة الحالة الأصلية في أي وقت
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
# أو عبر Python: python3 homeshield.py device --tv-action restore --tv-ip 192.168.1.50
```

---

## 🌐 مصادر استخبارات التهديدات ودورة حياة التحديث

ينسّق HomeShield ويزامن **29 تغذية استخبارات تهديدات نشطة وموثوقة**، تغطي الإعلانات العامة، والاحتيال في تايلاند وجنوب شرق آسيا، ومصائد القمار، والتتبع الأصلي للشركات المصنعة عبر أجهزة التلفاز الذكية والهواتف الذكية وكاميرات IoT والسماعات الذكية وحواسيب Windows/macOS. تُجمَّع جميع القوائم يوميًا على GitHub Actions في جدول ثقب أسود موحد لـ DNS ثنائي المكدس (`hosts.txt`) وتُنشر إلى شبكة توصيل المحتوى GitHub Pages CDN.

### 🛡️ تصنيف التغذيات الموثوقة من المصدر (29 تغذية حية)

| الفئة / الطبقة | المصدر والمزوّد | التهديدات المستهدفة المحجوبة | وتيرة تحديث المصدر |
| :--- | :--- | :--- | :---: |
| **مكافحة الإعلانات والمتعقبات العالمية** | • [HaGeZi Multi NORMAL](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Ultimate](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Popup Ads](https://github.com/hagezi/dns-blocklists) | شبكات الإعلانات عبر المواقع، النوافذ المنبثقة الخلفية، منارات التتبع، المتعقبات العدوانية | يوميًا |
| **الاحتيال المالي والتصيد** | • [HaGeZi Fake Domains](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Threat Intelligence Feeds (TIF Mini)](https://github.com/hagezi/dns-blocklists)<br/>• [StevenBlack Fake News & Gambling](https://github.com/StevenBlack/hosts) | بوابات البنوك المزيفة، تطبيقات القروض الحكومية الوهمية (APK)، نطاقات الأخطاء الإملائية، حصد بيانات الدخول | يوميًا |
| **تايلاند وجنوب شرق آسيا الإقليمية** | • [hostsVN (SEA Ads & Gambling)](https://github.com/bigdargon/hostsVN)<br/>• [Thai Adblock List (PhyschicWinter9)](https://github.com/PhyschicWinter9/thai-adblock-list)<br/>• [AdBlock Thai Filters (Ads & NextDNS/ABP)](https://github.com/Faelayis/AdBlock-Thai-Filters) | النوافذ المنبثقة المخادعة في تايلاند وجنوب شرق آسيا، بوابات القمار المحلية غير القانونية، متعقبات الاحتيال الإقليمية | يوميًا |
| **القمار ومحتوى البالغين** | • [HaGeZi Gambling Medium](https://github.com/hagezi/dns-blocklists)<br/>• StevenBlack Gambling Alternates | الكازينوهات الإلكترونية غير القانونية، إعادة توجيه ألعاب السلوت، إعلانات الألعاب الاستغلالية المخادعة | يوميًا |
| **إنترنت الأشياء الشامل والتلفاز الذكي والهواتف** | • HaGeZi Native Samsung, LG webOS & Roku<br/>• HaGeZi Native Xiaomi, Huawei, OPPO/Realme & Vivo<br/>• HaGeZi Native Amazon (Echo/FireTV) & Apple<br/>• HaGeZi Native TikTok Telemetry | تحليلات الصوت والمشاهدة في التلفاز الذكي، تتبع الشركات المصنعة للهواتف، منارات Alexa/HomePod وIoT | أسبوعيًا / يوميًا |
| **تتبع Windows وسطح المكتب** | • [HaGeZi Native Windows & Office](https://github.com/hagezi/dns-blocklists)<br/>• [WindowsSpyBlocker (crazy-max)](https://github.com/crazy-max/WindowsSpyBlocker) | تحميلات التشخيص في Windows 10/11، منارات تتبع Microsoft Office وEdge | أسبوعيًا / يوميًا |
| **تكافؤ حزمة اختبار حجب الإعلانات** | • [TurtleCute d3host.txt](https://github.com/Turtlecute33/adblocktest)<br/>• TurtleCute d3host.adblock | مزامنة مستمرة مع حزمة الاختبار المرجعية المستقلة TurtleCute ذات الـ 130 نقطة نهاية | أسبوعيًا |
| **Shadowrocket والبث** | • [Johnshall Shadowrocket Ad Rules](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever)<br/>• [h2y Shadowrocket Top 500 Banlist](https://github.com/h2y/Shadowrocket-ADBlock-Rules)<br/>• [Froggeric NoYouTubeAdsDNS](https://github.com/froggeric/DNS-blocklists) | خوادم إعلانات البث، شبكات الإعلانات الآسيوية، تتبع الإعلانات البينية على الجوال | أسبوعيًا |
| **مكافحة التجاوز وتسرب DoH** | • HaGeZi DoH / VPN / Proxy Bypass<br/>• HomeShield Canary Injections (`use-application-dns.net`, `mask.icloud.com`) | تجاوزات DNS المشفّر المارقة، محفزات Firefox DoH، تسريبات Apple Private Relay | يوميًا |

### 🔄 آلية عمل التحديثات وأنماط تصميم الأداء

يقدم HomeShield تحديثات يومية دون أي توقف، وبأقل استهلاك لذاكرة RAM (`408 kB`)، ودون أي تآكل غير ضروري للفلاش عبر أنماط تصميم أنظمة نظيفة:

```mermaid
graph TD
    %% أتمتة السحابة Tier 0
    subgraph Tier0["☁️ أتمتة السحابة Tier 0 — يوميًا عند 23:00 UTC / 06:00 ICT بانكوك"]
        GH["🤖 GitHub Actions"]
        Pull["📥 سحب 29 تغذية\nبشكل متزامن عبر JoinSet"]
        Dedup["🔄 إزالة التكرار 552k+\n← 175k متوازن (60/25/5/5/5)"]
        CDN["🚀 نشر CDN\nhosts.txt على GitHub Pages"]
        GH --> Pull --> Dedup --> CDN
    end

    %% سحب HTTP يومي
    CDN -.->|"⬇️ سحب HTTP يومي (86400s)"| Supervisor

    %% مشرف بوابة النطاق العريض
    subgraph Supervisor["⚙️ مشرف بوابة النطاق العريض — خدمة Rust (محسّنة بأنماط التصميم)"]
        Step1["🏗️ الخطوة 1: Builder + Flyweight\nتحجيم مسبق لـ HashSet 300k+ وArc-Whitelist — 0 نسخ"]
        Step2["🔐 الخطوة 2: السلامة وFNV-1a\nفحص فرق بمخزن متدفق 128 KB ← صفر كتابة على الفلاش"]
        Step3["📊 الخطوة 3: Cache-Aside + Pool\nملف جانبي domain_count بـ O(1) + إعادة استخدام String"]
        Step4["⚡ الخطوة 4: تبديل ذرّي في الذاكرة\nSIGHUP إلى dnsmasq — < 100 ms، صفر حزم مفقودة"]
        Step1 --> Step2 --> Step3 --> Step4
    end

    %% التنسيق
    classDef tier0 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef supervisor fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef step fill:#f5f5f5,stroke:#616161,stroke-width:1px,stroke-dasharray: 5 5,color:#212121

    class Tier0 tier0
    class Supervisor supervisor
    class Step1,Step2,Step3,Step4 step
```

**يتوفر مخطط دورة حياة التحديث أيضًا كملف مستقل:** [`docs/update-lifecycle.mermaid`](docs/update-lifecycle.mermaid)

---

### مخطط تسلسل التراجع

```mermaid
sequenceDiagram
    participant User as المسؤول
    participant CLI as homeshield.py / CLI
    participant Router as موجّه البوابة
    participant TV as التلفاز الذكي / الجهاز

    %% المستوى 1
    User->>CLI: python3 homeshield.py toggle --ip 192.168.1.1
    CLI->>Router: تبديل ذرّي /var/tmp/hosts ← /var/tmp/hosts.base
    CLI->>Router: SIGHUP dnsmasq
    Router-->>User: PAUSED (< 100 ms)

    %% المستوى 2
    User->>CLI: python3 homeshield.py deploy --engine shell
    CLI->>Router: kill homeshield-daemon
    CLI->>Router: تشغيل حلقة adblock.sh + watchdog.sh
    Router-->>User: محرك Shell نشط (< 5 s)

    %% المستوى 3 (CLI)
    User->>CLI: python3 homeshield.py uninstall
    CLI->>Router: إنهاء العمليات، مسح iptables، استعادة hosts
    CLI->>Router: rm -rf /userconfig/homeshield-*
    Router-->>User: حالة المصنع (< 30 s)

    %% المستوى 3 (Telnet يدوي)
    User->>Router: telnet 192.168.1.1
    User->>Router: killall + iptables -D + استعادة hosts + rm -rf
    Router-->>User: حالة المصنع

    %% المستوى 4
    User->>CLI: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
    CLI->>TV: ADB: pm enable للحزم...
    TV-->>User: استعادة جميع الحزم (< 10 s)
```

### مخطط تسلسل التحديث

```mermaid
sequenceDiagram
    participant GH as GitHub Actions
    participant CDN as Tier 0 CDN (GitHub Pages)
    participant Daemon as خدمة Rust (الموجّه)
    participant DNS as dnsmasq

    GH->>GH: سحب 29 تغذية بالتوازي (JoinSet)
    GH->>GH: إزالة التكرار 552k+ ← 175k متوازن (60/25/5/5/5)
    GH->>GH: تطبيق القائمة البيضاء
    GH->>CDN: نشر hosts.txt إلى GitHub Pages

    Daemon->>CDN: طلب HTTP GET يومي (كل 86400s)
    CDN-->>Daemon: hosts.txt + ETag/Last-Modified

    alt المحتوى لم يتغير (تطابق FNV-1a)
        Daemon->>Daemon: تخطي الكتابة على الفلاش، تخطي إعادة تحميل dnsmasq
    else المحتوى تغيّر
        Daemon->>Daemon: Builder + Flyweight (تحجيم مسبق لـ HashSet)
        Daemon->>Daemon: فحص السلامة + فرق متدفق FNV-1a
        Daemon->>Daemon: Cache-Aside + Pool (ملف جانبي O(1))
        Daemon->>Daemon: تبديل ذرّي في الذاكرة إلى /var/tmp/hosts
        Daemon->>DNS: SIGHUP (إعادة تحميل < 100 ms، صفر حزم مفقودة)
    end
```

#### كيفية تشغيل التحديث يدويًا:
```bash
# عبر Rust CLI:
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- update --ip 192.168.1.1

# عبر Python CLI:
python3 homeshield.py update --ip 192.168.1.1
```

---

## 🔒 آمن بالتصميم

يتبع HomeShield مبادئ أمان مدمجة صارمة لضمان عدم حدوث أي انقطاع في اتصال الإنترنت عريض النطاق لديك:

| آلية الأمان | تفاصيل التنفيذ |
| :--- | :--- |
| **التراجع الآمن عند الفشل (Fail-Closed)** | إذا كانت قائمة الحجب المجمّعة تالفة، يحافظ HomeShield على القواعد الحالية سليمة ويعيد المحاولة بسلاسة في الدورة التالية. |
| **التنفيذ في الذاكرة أولًا (RAM-First)** | تجري اختبارات الملف الثنائي والتنزيلات والتصفية حصريًا في الذاكرة المتطايرة (`/var/tmp`). ولا تُمس ذاكرة Flash ROM (`/userconfig/`) إلا بعد التحقق من السلامة. |
| **حماية عدم تزامن NTP** | إذا أُعيد تشغيل الموجّه قبل مزامنة وقت NTP (حيث يُعاد ضبط الساعة إلى 1970)، تُؤجّل التحديثات حتى تتزامن الساعة لمنع تكرار التحديثات بناءً على طوابع زمنية خاطئة. |
| **درع التلفاز دون تدخل** | يتم اكتشاف أجهزة الاستقبال الخاصة بالمشغّل وأجهزة البث الإعلامي تلقائيًا والحفاظ عليها لتجنب تعطيل البث التلفزيوني المباشر أو صلاحيات OTT. |

### 🔄 استراتيجية التراجع الآمن متعددة المستويات
كل عملية نشر وتغيير في الإعدادات مدعومة بتسلسل هرمي آلي للاسترداد من 4 مستويات:

| مستوى التراجع | محفز الاسترداد | الأمر / الإجراء | زمن الاسترداد |
| :---: | :--- | :--- | :---: |
| **المستوى 1** | حجب إيجابي خاطئ أو مشاهدة بث مدعوم بالإعلانات | `python3 homeshield.py toggle` | **< 100 ms** |
| **المستوى 2** | تعارض معمارية / ذعر في الملف الثنائي | `python3 homeshield.py deploy --engine shell` | **< 5 s** |
| **المستوى 3** | صيانة البوابة / إزالة كاملة | `python3 homeshield.py uninstall` | **< 30 s** |
| **المستوى 4** | استعادة تنظيف التلفاز الذكي | `python3 homeshield.py tv --tv-action restore --tv-ip <tv_ip>` | **< 10 s** |

📖 *للاطلاع على أدلة الاستجابة الشاملة للحوادث وإجراءات الطوارئ اليدوية، اقرأ [دليل التشغيل وخطة التراجع](docs/PLAYBOOK.md) الكامل.*

---

## 📡 العتاد المدعوم والبنية التحتية للشبكة

يدعم HomeShield أجهزة الشبكة المدمجة عبر أربع فئات رئيسية من العتاد: **محطات الشبكة الضوئية (ONT / ONU)**، و**بوابات OpenWrt والمجتمع**، و**أجهزة توجيه Wi-Fi الاستهلاكية والاحترافية**، و**مبدلات الطبقة الثالثة والوصول المُدارة**.

### 1. محطات الشبكة الضوئية وأجهزة المودم (GPON / EPON / XGS-PON)
| الشركة المصنعة والسلسلة | الشريحة والمعمارية | بيئة التشغيل | التوافق | ملاحظات النشر |
| :--- | :--- | :--- | :---: | :--- |
| **ZTE ZXHN F6107A** | ARMv7 Cortex-A9 Dual-Core (ZXIC) | Embedded Linux / BusyBox / dnsmasq | 🟢 **الفئة S (10/10)** | منصة الاختبار المرجعية (`PON_2.0` بنقرة واحدة مباشرة؛ `PON_6.0` عبر `unlock-config`؛ تم التحقق من اكتشاف بروتوكول `PON_7.0+` `re_rand=` V3 وهيكلة Payload Type 4/5 عبر المحاكي غير المتصل — عينة `config.bin` الحية لـ `PON_7.0` قيد الانتظار، أو استخدم `--factory-user`/`--factory-pass` / وضع Bridge) |
| **ZTE ZXHN F680 / F670L** | ARMv7 Cortex-A9 Dual-Core | Embedded Linux / BusyBox / dnsmasq | 🟢 **الفئة S (10/10)** | مصافحة Telnet في Factory Mode مدعومة جاهزيًا |
| **ZTE ZXHN F6600 / F6600P** | ARMv7 / ARMv8 (وضع التوافق 32-bit) | Wi-Fi 6 AX3000 Embedded Linux | 🟢 **الفئة A (9/10)** | بوابة عالية الإنتاجية؛ خدمة أصلية وبديل shell |
| **Huawei EchoLife HG8145V5 / EG8145V5** | HiSilicon SD5115 ARMv7-A | Huawei V5 Embedded Linux | 🟡 **الفئة B+ (8/10)** | يتطلب فتح Telnet عبر أداة صيانة ONT |
| **FiberHome HG6821M / HG6245D** | ARMv7 / MIPS32 | BusyBox / dnsmasq | 🟢 **الفئة A- (8.5/10)** | مدعوم عبر محرك POSIX shell البديل الشامل |
| **Nokia / Alcatel-Lucent G-240W-C / G-2425G-A** | Broadcom ARMv7-A / MIPS | Broadcom Linux Gateway | 🟡 **الفئة B (7.5/10)** | صدفة Broadcom ONT؛ مدعوم عبر محرك POSIX |

### 2. بوابات OpenWrt والمجتمع المدمجة
| منصة العتاد | الشريحة والمعمارية | البرنامج الثابت / النظام | التوافق | ملاحظات النشر |
| :--- | :--- | :--- | :---: | :--- |
| **GL.iNet GL-MT3000 (Beryl AX) / GL-AXT1800** | MediaTek MT7981 / Qualcomm IPQ6000 | OpenWrt 21.02 / 23.05 | 🟢 **الفئة S+ (10/10)** | ملف Rust ثنائي أصلي musl، مدير حزم opkg، وصول SSH root كامل |
| **FriendlyElec NanoPi R2S / R4S / R5S / R6S** | Rockchip RK3328 / RK3399 / RK3568 | OpenWrt / FriendlyWrt / DietPi | 🟢 **الفئة S+ (10/10)** | بوابة متعددة الجيجابت بمنفذين أو ثلاثة؛ إسقاط DNS فائق السرعة |
| **Raspberry Pi 3B / 4B / لوحات توجيه CM4** | Broadcom BCM2837 / BCM2711 | OpenWrt / Debian ARM | 🟢 **الفئة S+ (10/10)** | دعم أصلي كامل؛ يعالج ملايين الاستعلامات دون حمل يُذكر |

### 3. أجهزة توجيه Wi-Fi الاستهلاكية والاحترافية
| الشركة المصنعة وسلسلة الطراز | المعمارية | البرنامج الثابت / النظام | التوافق | ملاحظات النشر |
| :--- | :--- | :--- | :---: | :--- |
| **ASUS RT-AX88U / RT-AX86U / RT-AC86U** | Broadcom BCM4906 / BCM4908 (ARMv8/v7) | Asuswrt-Merlin | 🟢 **الفئة S+ (10/10)** | تكامل أصلي مع `dnsmasq.postconf`، وثبات على قسم JFFS |
| **Ubiquiti EdgeRouter X (ER-X) / ER-4** | MediaTek MT7621 / Cavium Octeon | EdgeOS (مبني على Debian) | 🟢 **الفئة A (9/10)** | محرك POSIX shell شامل؛ إعادة توجيه iptables NAT |
| **MikroTik hEX / hAP ac² / hAP ax² / RB5009** | ARM32 / ARM64 / MMIPS | RouterOS v7.x / Container | 🟢 **الفئة A- (8.5/10)** | يعمل عبر حزمة RouterOS Container أو إعادة توجيه DNS على الطبقة الثالثة |
| **Linksys WRT3200ACM / Netgear R7000 / R7800** | Marvell Armada 385 / Broadcom / Qualcomm | OpenWrt / DD-WRT | 🟢 **الفئة S (10/10)** | أنوية Broadcom/Marvell ARMv7؛ تنفيذ أصلي |

### 4. مبدلات الطبقة الثالثة والوصول المُدارة (المؤسسات / شبكات VLAN المتعددة)
يتكامل HomeShield بسلاسة في بيئات المبدلات المُدارة من خلال ثلاث طوبولوجيات نشر قياسية للشبكة:

| سلسلة المبدلات | الميزات المدعومة | طريقة التكامل | طوبولوجيا النشر |
| :--- | :--- | :--- | :--- |
| **Cisco Catalyst 3560 / 3750 / 3850 / 9200** | توجيه L3، قوائم ACL للمنافذ، PBR | **التوجيه القائم على السياسات (PBR)** | يعيد توجيه جميع حركة مرور UDP/TCP `port 53` بين شبكات VLAN مباشرة إلى عنوان IP لبوابة HomeShield |
| **Aruba CX 6100 / 6200 / 2930F** | DHCP Snooping، Option 6، ACLs | **DHCP Option 6 وتوجيه L3** | يوزّع المبدل عنوان IP لـ HomeShield كخادم DNS أساسي عبر جميع شبكات VLAN للوصول |
| **MikroTik CRS3xx / Cloud Router Switch** | تفريغ عتادي L3 في RouterOS | **إعادة توجيه L3 HW / Bridge NAT** | إعادة توجيه DNS مفرّغة عتاديًا بسرعة السلك عبر منافذ 10G/1G |
| **مبدلات Edgecore / Ubiquiti UniFi Pro** | شبكات 802.1Q VLAN، ترحيل DHCP | **DHCP Relay / Option 6** | يعزل شبكات IoT والضيوف والمكتب مع حجب مركزي لإعلانات وتتبّع DNS |

---

## 💻 المطورون والمساهمة

نرحب بمساهمات المجتمع، وفلاتر التلفاز الإضافية للشركات المصنعة (OEM)، ونقل الدعم إلى عتاد جديد!

### التطوير المحلي والتحقق
```bash
# 1. تشغيل مجموعات اختبارات Python وRust الكاملة + فحوصات الصياغة/التدقيق لـ POSIX shell
python3 -m pytest tests/ -v
cargo test --manifest-path rust/Cargo.toml --workspace
sh -n scripts/adblock.sh && sh -n scripts/watchdog.sh && shellcheck -s sh scripts/adblock.sh scripts/watchdog.sh

# 2. التنسيق الصارم والتحليل الساكن لـ Rust (0 تحذيرات clippy)
cd rust && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings

# 3. بناء متقاطع اختياري لـ ARMv7 (يتطلب Docker، أو Zig + cargo-zigbuild)
bash rust/build-armv7.sh
```

للاطلاع على أوامر الاختبار المطابقة لـ CI وتفاصيل سير عمل ARMv7، راجع [إرشادات المساهمة](CONTRIBUTING.md) و[سياسة الأمان](SECURITY.md) قبل إرسال طلبات السحب.

---

## 📜 الخصوصية والأمان

- **خاص 100%:** يعمل HomeShield حصرًا على شبكتك المحلية LAN. لا يتم تسجيل أي استعلامات DNS أو بيانات تتبع للأجهزة أو سجل تصفح أو إرسالها خارج الموجّه إطلاقًا.
- **انعدام الخوادم السحابية الخلفية:** يجري التجميع السحابي بشكل علني وشفاف عبر GitHub Actions.
- للاطلاع على التفاصيل الكاملة، راجع [PRIVACY.md](PRIVACY.md) و[SECURITY.md](SECURITY.md).

---

## ⚖️ الحقوق والترخيص

- تغذيات التهديدات وقوائم حجب الإعلانات مدعومة من [HaGeZi Multi Blocklists](https://github.com/hagezi/dns-blocklists) و[StevenBlack Hosts](https://github.com/StevenBlack/hosts).
- تحليل حزم التلفاز الذكي مستوحى من [CleanYourTV](https://github.com/udhaykumarbala/cleanyourtv-app) للمؤلف Udhay Kumar Bala.
- مرخّص بموجب [رخصة MIT](LICENSE).

## 🧪 حالة موقع Adblock TurtleCute

- **النطاق الجذري (Apex domain)** `https://adblock.turtlecute.org/` يُحل بشكل صحيح (HTTP 200) عبر GitHub Pages.
- **النطاق الفرعي WWW** `https://www.adblock.turtlecute.org/` لا يملك سجل DNS، مما يؤدي إلى `ERR_NAME_NOT_RESOLVED`.
- النتائج موثّقة في ملاحظات التحقيق أعلاه.

يوثّق هذا القسم إمكانية الوصول الحالية إلى حزمة اختبارات TurtleCute المستخدمة في خطوات التحقق.
