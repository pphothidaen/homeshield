<div align="center">

<img src="docs/images/banner-3-steps.png" alt="HomeShield बैनर" width="100%" />

# 🛡️ HomeShield
### होम नेटवर्क के लिए स्वायत्त एज साइबर-शील्ड और एंटी-स्कैम गेटवे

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
  <b>वित्तीय घोटालेबाजों, फर्जी लोन APK, मैल्वर्टाइज़िंग, जुए के जाल और Smart TV स्पाइवेयर से पूरे नेटवर्क पर सुरक्षा — बिना किसी अतिरिक्त हार्डवेयर के सीधे मानक ब्रॉडबैंड राउटर के अंदर चलता है।</b>
</p>

[HomeShield क्यों?](#-आधुनिक-साइबर-अपराध-महामारी-ब्राउज़र-एडब्लॉकर-क्यों-विफल-होते-हैं) • [4 सुरक्षा स्तंभ](#-4-मुख्य-सुरक्षा-स्तंभ) • [तुलना](#-अंतिम-तुलना-homeshield-बनाम-विकल्प) • [पहले और बाद में (97%)](#-वास्तविक-दुनिया-का-सत्यापन-पहले-और-बाद-में) • [आर्किटेक्चर](#-आर्किटेक्चर) • [त्वरित प्रारंभ](#-त्वरित-प्रारंभ) • [ब्लॉकलिस्ट स्रोत और अपडेट](#-थ्रेट-इंटेलिजेंस-स्रोत-और-अपडेट-जीवनचक्र) • [प्लेबुक और रोलबैक](docs/PLAYBOOK.md) • [FAQ](docs/FAQ.md) • [परिशिष्ट](docs/APPENDIX.md)

<p align="center">
  🌐 <b>Languages / भाषाएँ / 语言 / ภาษา:</b> <a href="README.md">English</a> | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.ko.md">한국어 (Korean)</a> | <a href="README.id.md">Bahasa Indonesia</a> | <a href="README.ms.md">Bahasa Melayu</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | हिन्दी (Hindi) | <a href="README.ar.md">العربية (Arabic)</a> | <a href="README.ru.md">Русский (Russian)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a> | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a>
</p>

</div>

---

> [!TIP]
> ### ✨ मुख्य विशेषताएँ — नवीनतम रिलीज़ `v1.6.0` ([CHANGELOG](CHANGELOG.md))
> * **पावर-लॉस सुरक्षित Before+After राउटर ब्लैकबॉक्स (`v1.6.0`):** सेल्फ़-हील से पहले कच्चा डेटा (`/userconfig/hs-blackbox`, 3 पूर्ण स्लॉट + 5 इतिहास `<= 16 KB` Flash) सहेजता है और मैन्युअल रीबूट या इन-प्लेस रिकवरी के बाद `AFTER` + `DIFF` सील करता है; त्वरित Axiom Cloud `OPEN`+`COMPLETE` बैकअप, `ROUTER_HEARTBEAT`, `homeshield blackbox` और स्लीप-अवेयर `homeshield monitor` सहित।
> * **कोई Flash ROM नहीं — स्टॉक फर्मवेयर पर सुरक्षित:** सीधे ISP स्टॉक फर्मवेयर पर RAM (`/var/tmp`) में चलता है और अलग-थलग फ़ाइलें `/userconfig/` में रहती हैं (OS पार्टीशन को कभी नहीं छूता); **< 30 सेकंड** में अनइंस्टॉल होकर फैक्ट्री स्थिति में वापस आ जाता है (`PON_6.0` मानक Web UI `config.bin` रीस्टोर का उपयोग करता है — [FAQ](docs/FAQ.md) देखें)।
> * **स्टैंडअलोन राउटर परफॉर्मेंस पैक (`v1.5.x` — ZTE F6107A पर फील्ड-सत्यापित):** डुअल-स्टैक पैक्ड होस्ट्स (`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, ज़ीरो IPv6 AAAA लीक) + `hosts-balanced.txt` (552,000+ पूर्ण फ़ीड से 175k संतुलित प्रोफ़ाइल) + `dnsmasq` हीप ऑटो-रीक्लेम (`48 MB`) + कर्नेल VM ट्यूनिंग (`min_free_kbytes=4096`, `vfs_cache_pressure=150`) ने `dnsmasq` RSS को **77.7 -> 22.9 MB (-71%)**, `/var` tmpfs को **59% -> 13% (-79%)**, `/userconfig` फ्लैश को **77% -> 33% (-57%)** कम किया, और `MemAvailable` को **24.7 -> 97.1 MB (+3.9×)** तक बढ़ाया।
> * **परिणाम-संचालित 60/25/5/5/5 थ्रेट कोटा और लेयर 2 सुरक्षा DNS:** गंभीरता-प्रथम सुरक्षा की गारंटी देता है — P0 थाई/SEA घोटाले और जुआ (60%), P1 मैलवेयर/फ़िशिंग (25%), P2 Smart TV/IoT टेलीमेट्री (5%), P3 एंटी-बायपास DoH/VPN (5%), P4 उच्च-सहमति विज्ञापन (5%) + सबडोमेन कम्प्रेशन + ऑप्ट-इन लेयर 2 सुरक्षा DNS (`1.1.1.2` + `9.9.9.9` ISP फ़ॉलबैक के साथ, AIS Playbox सत्यापित)।
> * **100% स्टैंडअलोन राउटर ऑब्ज़र्वेबिलिटी और स्वतंत्र LAN फ़ॉरवर्डिंग रिकवरी:** ज़ीरो-ROM-ओवरहेड राउटर -> Axiom Cloud डायरेक्ट इंसिडेंट शिपिंग (`560 KB` RSS Rust डेमन बनाम `408 kB` कोर बेसलाइन, `0 B` फ्लैश वियर, `TLS_VERIFY=auto`, E2E HTTP 200 सत्यापित) + नेटिव Rust 24/7 LAN मॉनिटर (`8.6 MB` RSS) + केऑस-टेस्टेड `ip_forward=0 -> 1` सेल्फ-हील **53.36s** में (WAN-स्वतंत्र) और बिना रीबूट के लाइव ZTE Deceive DNAT रिकवरी।
> * **सुरक्षित ARMv7 रिलीज़ और राउटर डिप्लॉय / रिलीज़ सुरक्षा और गवर्नेंस:** प्रत्येक ARMv7 (`statically linked musl`) रिलीज़ बाइनरी **Cosign कीलेस सिग्नेचर** (Sigstore) और **SLSA Level 3 बिल्ड प्रोवेनेंस** के साथ हस्ताक्षरित है, हार्ड-कोडेड राउटर `admin` फ़ॉलबैक हटा दिया गया है, न्यूनतम-विशेषाधिकार वर्कफ़्लो और अनिवार्य कैनरी अनुमोदन गेट्स हैं (अनअटेंडेड CI राउटर ऑटो-डिप्लॉय अनुशंसित नहीं है)।
> * **PON 7.0 संगतता और स्थानीयकृत रिलीज़ हाइलाइट्स:** फ़ैक्टरी मोड प्रोटोकॉल V3 (`re_rand=`), ऑफ़लाइन HTTP सिम्युलेटर, BusyBox प्रॉम्प्ट मैचिंग और स्पष्ट क्रिप्टो डायग्नोस्टिक्स जोड़े गए (**भौतिक PON 7.0 हार्डवेयर सत्यापन अभी लंबित है**)। सभी 16 README `CHANGELOG.md` के साथ सिंक्रनाइज़ हैं।

| मीट्रिक (ZTE F6107A) | v1.2.0 | v1.5.5 | सुधार |
| :--- | :---: | :---: | :---: |
| **`dnsmasq` RAM (RSS)** | 77.7 MB | **22.9 MB** | **-71%** |
| **`/var` tmpfs उपयोग** | 59% | **13%** | **-79%** |
| **`/userconfig` फ्लैश** | 77% | **33%** | **-57%** |
| **`MemAvailable` (खाली RAM)** | 24.7 MB | **97.1 MB** | **+3.9×** |

<p align="center">
  <img src="docs/images/poster_en_v155.jpg" alt="HomeShield v1.5.5 परफॉर्मेंस अपग्रेड पोस्टर" width="520" />
</p>

---

## 🛑 आधुनिक साइबर अपराध महामारी: ब्राउज़र एडब्लॉकर क्यों विफल होते हैं

पहले, एड-ब्लॉकर केवल दृश्य सुविधा के लिए एक विलासिता थे। आज, दुष्ट विज्ञापन और दुर्भावनापूर्ण डोमेन **परिष्कृत वित्तीय साइबर अपराध हथियारों** में विकसित हो चुके हैं:

> ### ⚠️ परिवारों और बुजुर्गों को निशाना बनाने वाला खतरा
> * **फर्जी सरकारी और बैंकिंग APK:** घोटालेबाज मुख्यधारा के विज्ञापन नेटवर्क और सोशल मीडिया पर कम लागत वाले विज्ञापन स्थान खरीदते हैं, जो आधिकारिक सरकारी भूमि कार्यालयों, बिजली उपयोगिताओं या कम ब्याज वाले बैंक ऋणों का रूप धारण करते हैं। एक आकस्मिक क्लिक पीड़ितों को क्रेडेंशियल चुराने वाले या रिमोट-एक्सेस APK डाउनलोड करने के लिए धोखा देता है।
> * **इन-ऐप वेबव्यू ब्लाइंड स्पॉट:** लाखों उपयोगकर्ता सीधे **LINE, Facebook, Messenger और TikTok वेबव्यू** के अंदर दुर्भावनापूर्ण लिंक खोलते हैं। uBlock Origin जैसे ब्राउज़र एक्सटेंशन इन ऐप्स के अंदर **नहीं चल सकते**।
> * **अनदेखे जासूस के रूप में Smart TV और IoT:** Smart TV, सस्ते स्ट्रीमिंग डोंगल और IoT सुरक्षा कैमरे लगातार व्यवहार संबंधी विश्लेषण भेजते रहते हैं या बॉटनेट में हाइजैक होने का जोखिम उठाते हैं। आप Smart TV पर एंटीवायरस सॉफ़्टवेयर इंस्टॉल नहीं कर सकते।
> * **बच्चे और जुए के जाल:** कार्टून, एनीमे और गेम स्ट्रीमिंग पोर्टल भ्रामक पॉपअप से भरे होते हैं जो बच्चों को ऑनलाइन जुए, स्लॉट और वयस्क सामग्री पर रीडायरेक्ट करते हैं।

### 🛡️ HomeShield: आपकी सुरक्षा की पहली पंक्ति
**HomeShield** मानक होम गेटवे और ब्रॉडबैंड राउटर को एक अभेद्य **लेयर 7 DNS साइबर-शील्ड** में बदलकर इस महामारी को जड़ से खत्म करता है। यह आपके घर के हर स्मार्टफोन, टैबलेट, PC और Smart TV के लिए खतरनाक ट्रैफ़िक को रोकता है और दुर्भावनापूर्ण पैकेट आपके परिवार की स्क्रीन तक पहुँचने से पहले ही उन्हें गिरा देता है।

---

## 🏛️ 4 मुख्य सुरक्षा स्तंभ

<p align="center">
  <img src="docs/images/security-pillars.png" alt="HomeShield 4 मुख्य सुरक्षा स्तंभ" width="100%" />
</p>

<table width="100%">
  <tr>
    <td width="50%" valign="top">
      <h3>1. 🛑 एंटी-स्कैम और वित्तीय साइबर अपराध रक्षा</h3>
      <ul>
        <li><b>फर्जी बैंकिंग और सरकारी पोर्टल:</b> आधिकारिक संस्थानों की नकल करने वाले फ़िशिंग जैसे दिखने वाले डोमेन और टाइपोस्क्वैटिंग URL को सिंकहोल करता है।</li>
        <li><b>मैल्वर्टाइज़िंग शील्ड:</b> दुर्भावनापूर्ण Android APK और क्रेडेंशियल हार्वेस्टर वितरित करने वाले भ्रामक विज्ञापन नेटवर्क को निष्क्रिय करता है।</li>
        <li><b>ज़ीरो-हॉप डिस्कनेक्ट:</b> दुर्भावनापूर्ण डोमेन को तुरंत <code>0.0.0.0</code> और <code>::</code> पर रिज़ॉल्व करता है, जिससे शून्य टाइमआउट विलंबता के साथ &lt; 0.1 ms में कनेक्शन समाप्त हो जाता है।</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>2. 🔞 परिवार और बाल सुरक्षा</h3>
      <ul>
        <li><b>जुआ और स्लॉट ट्रैप ब्लॉकर:</b> आक्रामक पॉप-अंडर विज्ञापन, स्लॉट कैसीनो बैनर और शिकारी जुआ नेटवर्क को रोकता है।</li>
        <li><b>सभी डिवाइस पर सुरक्षित ब्राउज़िंग:</b> अलग-अलग क्लाइंट कॉन्फ़िगर किए बिना सभी व्यक्तिगत डिवाइस, गेस्ट Wi-Fi और गेमिंग कंसोल पर स्वचालित रूप से काम करता है।</li>
        <li><b>बुजुर्ग सुरक्षा गारंटी:</b> LINE या Facebook ब्राउज़ करने वाले दादा-दादी और माता-पिता बिना किसी सेटअप के सहज रूप से सुरक्षित रहते हैं।</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>3. 📱 यूनिवर्सल IoT और डिवाइस गोपनीयता शील्ड</h3>
      <ul>
        <li><b>CleanYourTV और Android डिवाइस एकीकरण:</b> डिवाइस पर कोई ऐप इंस्टॉल किए बिना Wi-Fi के माध्यम से Android/Google TV, स्मार्टफोन (Xiaomi, Huawei, OPPO, Samsung) और स्ट्रीमिंग स्टिक पर आक्रामक OEM टेलीमेट्री और प्रायोजित विज्ञापनों को अक्षम करता है।</li>
        <li><b>IP कैमरा और स्मार्ट स्पीकर टेलीमेट्री ब्लॉक:</b> Reolink, Dahua, Hikvision, Amazon Echo, Google Nest और Tuya डिवाइस को क्लाउड सर्वर पर व्यवहार संबंधी डेटा लीक करने से रोकता है।</li>
        <li><b>Windows/macOS PC टेलीमेट्री शील्ड:</b> DNS स्तर पर Microsoft और Apple OS टेलीमेट्री एंडपॉइंट्स को ब्लॉक करता है, जो बिना किसी क्लाइंट सॉफ़्टवेयर के LAN पर सभी PC और Mac को कवर करता है।</li>
        <li><b>C2 और बॉटनेट व्यवधान:</b> समझौता किए गए IoT डिवाइस और कैमरों को कमांड एंड कंट्रोल सर्वर पर बीकन भेजने से रोकता है।</li>
        <li><b>ऑपरेटर सेट-टॉप सुरक्षित:</b> वैध प्रसारण में शून्य व्यवधान सुनिश्चित करने के लिए कैरियर IPTV बॉक्स की स्वचालित रूप से पहचान करता है और उन्हें सुरक्षित रखता है।</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>4. ⚡ ज़ीरो-हार्डवेयर, ज़ीरो-कॉस्ट लाभ</h3>
      <ul>
        <li><b>Raspberry Pi की आवश्यकता नहीं:</b> सीधे आपके मौजूदा ब्रॉडबैंड राउटर पर चलता है (हार्डवेयर में $80+ और लगातार बिजली खर्च की बचत)।</li>
        <li><b>अल्ट्रा-लाइटवेट Rust:</b> डुअल-कोर ARMv7 राउटर पर केवल <code>408 kB RAM (VmRSS)</code> की खपत करता है—शून्य CPU स्पाइक्स या नेटवर्क लैग।</li>
        <li><b>ज़ीरो फ्लैश वियर (NAND):</b> राउटर फ्लैश मेमोरी में अनावश्यक राइट्स को छोड़ने के लिए स्ट्रीमिंग FNV-1a 64-बिट चेकसम का उपयोग करता है।</li>
      </ul>
    </td>
  </tr>
</table>

---

## 📊 अंतिम तुलना: HomeShield बनाम विकल्प

| विशेषता / क्षमता | HomeShield (गेटवे) | Pi-hole / AdGuard Home | ब्राउज़र एक्सटेंशन (uBlock) | पेड ISP "Safe Net" ऐडऑन |
| :--- | :---: | :---: | :---: | :---: |
| **अतिरिक्त हार्डवेयर लागत** | **$0 (मौजूदा राउटर)** | ❌ $60–$100 (Raspberry Pi) | $0 | $0 |
| **आवर्ती मासिक सदस्यता** | **$0 (निःशुल्क और ओपन सोर्स)** | $0 | $0 | ❌ $2–$5 / माह |
| **Smart TV और IoT की सुरक्षा** | **हाँ — सभी Android डिवाइस** | हाँ | ❌ असंभव | सीमित |
| **LINE/Facebook वेबव्यू की सुरक्षा** | **हाँ (पूरे नेटवर्क पर)** | हाँ | ❌ ऐप्स के अंदर विफल | आंशिक |
| **हार्डवेयर-प्रवर्तित एंटी-बायपास** | **हाँ (iptables/ip6tables)** | ❌ राउटर नियमों की आवश्यकता | ❌ डिवाइस को नियंत्रित नहीं कर सकता | ❌ बायपास करना आसान |
| **गोपनीयता और ज़ीरो DNS लॉगिंग** | **LAN पर 100% निजी** | 100% निजी | 100% निजी | ❌ DNS मेटाडेटा बेचता है |
| **मेमोरी फ़ुटप्रिंट** | **408 kB (Rust डेमन)** | 50–150 MB | 100–300 MB / टैब | क्लाउड-प्रबंधित |
| **विफलता का एकल बिंदु** | **Shell पर ऑटो-रोलबैक** | ❌ SD कार्ड खराब = ऑफ़लाइन | केवल ऐप क्रैश | ISP आउटेज |

---

## ⚡ यह कैसे काम करता है

HomeShield तीन स्वायत्त, कैरियर-ग्रेड चरणों में काम करता है:

<table align="center" width="100%">
  <tr>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-1-deploy.png" alt="चरण 1: वन-कमांड डिप्लॉय" width="100%" /><br/>
      <b>1. वन-कमांड डिप्लॉय</b><br/>
      <sub>राउटर RAM में एक स्टैटिक सॉफ्ट-फ्लोट ARMv7 Rust डेमन (<code>445 KB</code>) डिप्लॉय करता है, कैनरी जांच के साथ ABI स्वास्थ्य को सत्यापित करता है, और फ्लैश में सुरक्षित रूप से सहेजता है।</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-2-autonomous.png" alt="चरण 2: स्वायत्त थ्रेट सिंक" width="100%" /><br/>
      <b>2. स्वायत्त थ्रेट सिंक</b><br/>
      <sub>FNV-1a 64-बिट ज़ीरो-वियर डेल्टा जांच का उपयोग करके टियर 0 CDN के साथ दैनिक सिंक करता है। यदि गेटवे फर्मवेयर <code>/var/tmp/hosts</code> को फिर से लिखता है तो &lt;5s में स्वयं ठीक हो जाता है।</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-3-toggle.png" alt="चरण 3: त्वरित टॉगल" width="100%" /><br/>
      <b>3. त्वरित टॉगल स्विच</b><br/>
      <sub>रीबूट किए बिना डायग्नोस्टिक परीक्षण या विज्ञापन-समर्थित स्ट्रीम देखने के लिए एक ही कमांड में <code>ACTIVE</code> और <code>PAUSED</code> के बीच स्विच करें।</sub>
    </td>
  </tr>
</table>

---

## 📊 वास्तविक दुनिया का सत्यापन: पहले और बाद में

स्वतंत्र [TurtleCute एड ब्लॉकर टेस्ट सूट](https://adblock.turtlecute.org/) (130 विज्ञापन सर्वर, एनालिटिक्स ट्रैकर्स, टेलीमेट्री एंडपॉइंट और पॉपअप) के विरुद्ध Kapture MCP के माध्यम से Chrome ब्राउज़र ऑटोमेशन के तहत **टॉगल** सुविधा का उपयोग करके लाइव परीक्षण किया गया (ZTE F6107A पर 2026-11-26 को पुनः कैप्चर किया गया):

<p align="center">
  <img src="docs/images/verification-score.png" alt="HomeShield TurtleCute सत्यापन स्कोर" width="100%" />
</p>

<table align="center" width="100%">
  <tr>
    <th align="center" width="50%">❌ पहले (PAUSED / असुरक्षित)</th>
    <th align="center" width="50%">✅ बाद में (ACTIVE / HomeShield सक्षम)</th>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/before-pause.png" alt="HomeShield से पहले: 8 ब्लॉक, 6% स्कोर" width="100%" /><br/>
      <b>स्कोर: 6% (8 / 130 ब्लॉक किए गए)</b><br/>
      <sub>122 से अधिक विज्ञापन ट्रैकर्स, OEM टेलीमेट्री कॉल और एनालिटिक्स बीकन सीधे पूरे नेटवर्क में लीक हुए।</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/after-active.png" alt="HomeShield के बाद: 126 ब्लॉक, 97% स्कोर" width="100%" /><br/>
      <b>स्कोर: 97% (126 / 130 ब्लॉक किए गए)</b><br/>
      <sub><b>राउटर पर 126 विज्ञापन और ट्रैकर डोमेन सिंकहोल किए गए (केवल 4 ब्लॉक नहीं हुए)</b>। शेष 4 केवल ब्राउज़र-आधारित परीक्षण हैं (2 कॉस्मेटिक विज्ञापन प्लेसहोल्डर + 2 फर्स्ट-पार्टी <code>ads.js</code>/<code>pagead.js</code> स्क्रिप्ट) जिन्हें DNS फ़िल्टरिंग नहीं देख सकती।</sub>
    </td>
  </tr>
</table>

> [!NOTE]
> **नेटवर्क DNS परत पर 97% चरम प्राप्य क्यों है:** DNS सिंकहोल लेयर 7 डोमेन रिज़ॉल्यूशन पर काम करते हैं। परीक्षण सूट में जो तत्व विफल होते हैं वे कॉस्मेटिक CSS एलिमेंट-हाइडिंग नियम और इन-पेज JavaScript स्क्रिप्ट इंजेक्शन हैं, जिन्हें केवल uBlock Origin जैसे ब्राउज़र एक्सटेंशन द्वारा ही छिपाया जा सकता है। प्रत्येक नेटवर्क-स्तरीय विज्ञापन अनुरोध को **शून्य विलंबता** के साथ `0.0.0.0` पर ब्लॉक कर दिया गया था।

> [!TIP]
> **TurtleCute के साथ स्वचालित 24h थ्रेट सिंक:** आधिकारिक [TurtleCute ब्लॉकलिस्ट](https://github.com/Turtlecute33/adblocktest) (`d3host.txt` और `d3host.adblock`) सीधे HomeShield के दैनिक टियर 0 CDN बिल्ड चक्र (`.github/workflows/compile-blocklist.yml`) और राउटर फ़ॉलबैक कॉन्फ़िग (`config/adblock.conf`) में एकीकृत हैं, जो परीक्षण एंडपॉइंट्स के विरुद्ध निरंतर सिंक्रनाइज़ेशन और शून्य रिग्रेशन सुनिश्चित करते हैं।

---

## 🏛️ आर्किटेक्चर

HomeShield एक **डिकपल्ड, ज़ीरो-हॉप एज आर्किटेक्चर** का उपयोग करता है। राउटर शून्य हॉप के साथ पूरे नेटवर्क पर DNS इंटरसेप्शन को संभालता है, जबकि Smart TV डिब्लोटिंग LAN ADB पर एक स्वतंत्र साथी उपयोगिता के रूप में चलता है।

```mermaid
graph TD
    subgraph Tier0["☁️ टियर 0 क्लाउड एज — GitHub Actions दैनिक"]
        T0A["📥 29 लाइव फ़ीड खींचें
विज्ञापन / घोटाला / थाई-SEA / IoT / PC"]
        T0B["🔄 552,000+ को डिडुप्लिकेट करें → 175k संतुलित
60/25/5/5/5 कोटा + सबडोमेन पैक"]
        T0C["🚀 CDN प्रकाशित करें (hosts-balanced.txt)
🔐 ARMv7 musl: Cosign + SLSA L3"]
        T0A --> T0B --> T0C
    end
    Tier0 -.->|"⬇️ दैनिक HTTP पुल (86400s)"| Router
    subgraph Router["🌐 स्टॉक ISP राउटर — कोई Flash ROM नहीं (ZTE · Huawei · ASUS · OpenWrt / ARMv7)"]
        subgraph Daemon["⚙️ homeshield-daemon (/var/tmp + /userconfig/)"]
            D1["🦀 408–560 kB VmRSS Rust
0 B फ्लैश वियर (FNV-1a डेल्टा)"]
            D2["🩹 सेल्फ-हील: ip_forward=0→1 (53.36s)
और ZTE Deceive DNAT (बिना रीबूट)"]
            D3["⚡ हीप ऑटो-रीक्लेम (48 MB)
और कर्नेल VM ट्यूनिंग"]
        end
        subgraph IPTables["🔒 iptables और ip6tables एंटी-बायपास"]
            IP4["IPv4: NAT REDIRECT
UDP/TCP 53 → dnsmasq"]
            IP6["IPv6: FORWARD REJECT
पोर्ट 53 / 853 (एंटी-DoT)"]
        end
        subgraph Dnsmasq["🛡️ dnsmasq डुअल-स्टैक पैक्ड (9/लाइन, 22.9 MB RSS)"]
            DS1["🚫 ब्लॉक → 0.0.0.0 और ::
ज़ीरो IPv6 AAAA लीक"]
            DS2["✅ अनुमत → ऑप्ट-इन लेयर 2 DNS
1.1.1.2 + 9.9.9.9 (ISP फ़ॉलबैक)"]
        end
    end
    subgraph Obs["📡 स्टैंडअलोन ऑब्ज़र्वेबिलिटी और DVR"]
        AX["☁️ Axiom Cloud डायरेक्ट शिपर
(TLS_VERIFY=auto, 0 B फ्लैश)"]
        MON["🖥️ नेटिव Rust 24/7 LAN मॉनिटर
(8.6 MB RSS, वैकल्पिक)"]
    end
    subgraph Clients["📱 सुरक्षित LAN डिवाइस"]
        Mobile["💻 मोबाइल और PC
iOS · Android · Mac · Windows"]
        SmartTV["📺 Smart TV / IoT / IPTV
टेलीमेट्री ब्लॉक · AIS Playbox सुरक्षित"]
    end
    Daemon -->|"🔐 एंटी-बायपास"| IPTables
    IPTables -->|"↩️ DNS रीडायरेक्ट"| Dnsmasq
    Dnsmasq -->|"सिंकहोल / फ़ॉरवर्ड"| Mobile
    Dnsmasq -->|"सिंकहोल / फ़ॉरवर्ड"| SmartTV
    Daemon -.->|"📤 DVR घटनाएँ"| AX
    MON -.->|"🔍 LAN जांच"| Router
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
    %% रोलबैक पदानुक्रम अवलोकन
    subgraph Rollback["🔄 HomeShield 4-टियर रोलबैक पदानुक्रम"]
        L1["🟢 स्तर 1: सॉफ्ट-रोलबैक (टॉगल)\nत्वरित विराम — < 100 ms"]
        L2["🟡 स्तर 2: इंजन स्विच (Rust → Shell)\nशून्य डाउनटाइम फ़ॉलबैक — < 5 s"]
        L3["🔴 स्तर 3: पूर्ण गेटवे रिवर्ट\nसाफ़ अनइंस्टॉल और फैक्ट्री स्थिति — < 30 s"]
        L4["🔵 स्तर 4: Smart TV रोलबैक\n1-क्लिक ADB पुनर्स्थापना — < 10 s"]
    end

    %% स्तर 1 विवरण
    subgraph L1_Detail["🟢 स्तर 1: त्वरित सॉफ्ट-रोलबैक"]
        L1_When["⚡ कब: उपयोगकर्ता वेबसाइट समस्या की रिपोर्ट करता है;\nतुरंत अनब्लॉकिंग आवश्यक है"]
        L1_Action["💻 क्रिया: python3 homeshield.py toggle\n--ip 192.168.1.1"]
        L1_Time["⏱️ समय: < 1 सेकंड"]
        L1_Impact["✅ प्रभाव: DNS को अनब्लॉक पास-थ्रू पर\nवापस लाता है; डेमन जीवित रहता है"]
    end

    %% स्तर 2 विवरण
    subgraph L2_Detail["🟡 स्तर 2: इंजन फ़ॉलबैक रोलबैक"]
        L2_When["⚡ कब: डेमन कर्नेल पैनिक या\nआर्किटेक्चर चेतावनी"]
        L2_Action["💻 क्रिया: python3 homeshield.py deploy\n--ip 192.168.1.1 --engine shell"]
        L2_Time["⏱️ समय: < 5 सेकंड"]
        L2_Impact["✅ प्रभाव: Rust बाइनरी को समाप्त करता है,\nadblock.sh लूप + watchdog.sh सक्रिय करता है"]
    end

    %% स्तर 3 विवरण
    subgraph L3_Detail["🔴 स्तर 3: पूर्ण गेटवे रोलबैक"]
        L3_When["⚡ कब: गेटवे फर्मवेयर अपडेट,\nISP रखरखाव, या स्थायी निष्कासन"]
        L3_Action["💻 क्रिया: python3 homeshield.py uninstall\n--ip 192.168.1.1"]
        L3_Time["⏱️ समय: < 30 सेकंड"]
        L3_Impact["✅ प्रभाव: 100% फैक्ट्री स्थिति पुनर्स्थापित;\nFlash ROM पर कोई बची हुई फ़ाइल नहीं"]
    end

    %% स्तर 3 मैन्युअल आपातकालीन
    subgraph L3_Manual["🚨 स्तर 3: मैन्युअल आपातकालीन (Telnet)"]
        M1["1. killall homeshield-daemon\n    watchdog.sh adblock.sh"]
        M2["2. iptables/ip6tables -D\n    सभी DNS रीडायरेक्ट नियम फ़्लश करें"]
        M3["3. /var/tmp/hosts.base पुनर्स्थापित करें\n    (फ़ॉलबैक: 127.0.0.1 localhost)\n    killall -HUP dnsmasq"]
        M4["4. rm -rf /userconfig/homeshield-*\n    /userconfig/adblock.*\n    /userconfig/watchdog.sh\n    /userconfig/whitelist.txt"]
    end

    %% स्तर 4 विवरण
    subgraph L4_Detail["🔵 स्तर 4: डिवाइस और Smart TV रोलबैक"]
        L4_When["⚡ कब: डिब्लोट किया गया TV/डिवाइस पैकेज\nअवांछित UI साइड-इफ़ेक्ट का कारण बनता है"]
        L4_Action1["🤖 ऑटो: sh backups/restore_ip_ts.sh"]
        L4_Action2["💻 CLI: cargo run --release --manifest-path rust/Cargo.toml\n-p homeshield-cli -- device restore --target device_ip"]
        L4_Impact["✅ प्रभाव: सभी अक्षम किए गए Android\nपैकेजों को मूल स्थिति में पुनः सक्षम करता है"]
    end

    %% कनेक्शन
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

    %% स्टाइलिंग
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

**आर्किटेक्चर आरेख एक स्टैंडअलोन फ़ाइल के रूप में भी उपलब्ध है:** [`docs/architecture.mermaid`](docs/architecture.mermaid)

---

## 🛠️ त्वरित प्रारंभ

### 1. पूर्वापेक्षाएँ
- **Rust CLI (अनुशंसित):** आपके प्रबंधन वर्कस्टेशन (macOS / Linux / Windows) पर Rust टूलचेन (`cargo`)
- **Python CLI (लिगेसी संगतता):** Python 3.9+ (`python3 homeshield.py ...`)
- Telnet या फैक्ट्री मोड एक्सेस के साथ LAN (डिफ़ॉल्ट: `192.168.1.1`) पर पहुँचने योग्य लक्ष्य राउटर

### 2. वन-कमांड डिप्लॉय
अपने राउटर पर एम्बेडेड Rust डेमन डिप्लॉय करें:
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- deploy --ip 192.168.1.1 --engine auto
# या Python संगतता रैपर के माध्यम से:
python3 homeshield.py deploy --ip 192.168.1.1 --engine rust

# हार्डन्ड ZTE F6107A (PON_6.0 / PON_7.0+) या कस्टम Telnet क्रेडेंशियल:
# (unlock-config डिफ़ॉल्ट रूप से RFC1918 व्हाइटलिस्ट और 0600 अनुमतियों के साथ केवल-LAN RemoteAccess=0 पर सेट होता है; केवल WAN एक्सेस आवश्यक होने पर --allow-remote-admin जोड़ें)
python3 homeshield.py unlock-config --config config.bin --inspect
python3 homeshield.py unlock-config --config config.bin --serial <GPON_SN> --mac <MAC>
# यदि पेलोड टाइप 5 एक कस्टम ISP कुंजी का उपयोग करता है, तो स्पष्ट हेक्स कुंजियाँ पास करें (या HOMESHIELD_CONFIG_KEY / HOMESHIELD_CONFIG_IV):
python3 homeshield.py unlock-config --config config.bin --key hex:<64-hex> --iv hex:<32-hex>
# Web UI (LAN पोर्ट 2-4) के माध्यम से config_unlocked.bin को पुनर्स्थापित करने के बाद:
python3 homeshield.py deploy --ip 192.168.1.1 --no-factory --telnet-user root --telnet-pass admin
# या कस्टम फैक्ट्री मोड क्रेडेंशियल पास करें (जब PON_7.0 re_rand= प्रोटोकॉल V3 / हार्डन्ड webFac सक्रिय हो):
python3 homeshield.py deploy --ip 192.168.1.1 --factory-user <user> --factory-pass <pass>
```
*(HomeShield स्वचालित रूप से अस्थिर RAM में एक कैनरी परीक्षण चलाता है। यदि बाइनरी सत्यापन में विफल रहता है, तो यह सहजता से POSIX शेल इंजन पर वापस आ जाता है।)*

### 2a. CI/CD परिनियोजन स्थिति
रिपॉजिटरी में परीक्षण, ARMv7 बिल्ड आर्टिफैक्ट, ब्लॉकलिस्ट प्रकाशन और एक प्रस्तावित राउटर परिनियोजन पथ के लिए GitHub Actions वर्कफ़्लो शामिल हैं। **राउटर परिनियोजन वर्कफ़्लो अभी तक अनअटेंडेड उत्पादन उपयोग के लिए सत्यापित नहीं है।** इसका QEMU परीक्षण वर्तमान में जॉब को विश्वसनीय रूप से विफल नहीं करता है, इसका `skip_canary` इनपुट अप्रयुक्त है, और एक मैन्युअल डिस्पैच रिलीज़ जॉब में भी प्रवेश करता है।

राउटर परिनियोजन जॉब के लिए LAN के अंदर एक समर्पित सेल्फ-होस्टेड रनर (`self-hosted`, `linux`, `arm` लेबल), संरक्षित GitHub वातावरण और `ROUTER_IP`, `ROUTER_FACTORY_USER`, तथा `ROUTER_FACTORY_PASS` सीक्रेट्स की भी आवश्यकता होती है। रनर को अविश्वसनीय पुल-रिक्वेस्ट कोड निष्पादित नहीं करना चाहिए। अकेले वर्कफ़्लो फ़ाइलों से किसी रनर प्रोविज़निंग या उत्पादन तत्परता का अनुमान नहीं लगाया जाना चाहिए।

सटीक स्थानीय जांच, वर्कफ़्लो सीमाओं और शेष CI/CD सुरक्षा उपायों के लिए, [CONTRIBUTING.md](CONTRIBUTING.md) और [इंजीनियरिंग हैंडऑफ़](docs/HANDOFF.md) देखें। केवल बिल्ड/परीक्षण आर्टिफैक्ट्स के लिए [`rust-daemon.yml`](.github/workflows/rust-daemon.yml) का उपयोग करें; यह किसी राउटर पर डिप्लॉय नहीं करता है।

### 3. लाइव स्थिति जांचें
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- status --ip 192.168.1.1
```
*नमूना आउटपुट:*
```text
Executing 'status' on router 192.168.1.1...
STATUS: ACTIVE
BLOCKED_DOMAINS: 285865
LAST_UPDATE: 2026-11-25 03:06:17
NEXT_UPDATE: IN 0d 23h (autonomous)
ROUTER_AUTONOMY: FULLY_AUTONOMOUS (Rust Daemon PID 10789)
```

### 4. सुरक्षा टॉगल करें (सक्रिय ⇄ विराम)
शून्य नेटवर्क डाउनटाइम, शून्य राउटर रीबूट और शून्य ड्रॉप किए गए कनेक्शन के साथ सुरक्षा को अस्थायी रूप से रोकें या फिर से शुरू करें:

<p align="center">
  <img src="docs/images/toggle-feature.png" alt="HomeShield टॉगल सुविधा" width="100%" />
</p>

```bash
# एक ही कमांड में स्थिति टॉगल करें
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- toggle --ip 192.168.1.1
```

**यह कैसे काम करता है:**
- **परमाणु मेमोरी स्वैप:** अस्थिर RAM (`/var/tmp`) में सक्रिय होस्ट्स तालिका को स्वैप करता है और `SIGHUP` के माध्यम से `dnsmasq` को सिग्नल देता है। इन-फ़्लाइट पैकेट गिराए बिना स्विच करने में `< 100 ms` लगता है।
- **डेमन जीवित रहता है:** पृष्ठभूमि स्वायत्त पर्यवेक्षक और 24h अपडेट टाइमर अप्रभावित रूप से चलते रहते हैं।
- **त्वरित डायग्नोस्टिक सत्यापन:** जब `PAUSED` होता है, तो ब्लॉक की गई क्वेरी अपने वास्तविक अपस्ट्रीम IP (`142.250.66.110`) पर रिज़ॉल्व होती हैं। जब `ACTIVE` होता है, तो सभी 175k+ संतुलित डोमेन (552k+ पूर्ण फ़ीड से) तुरंत `0.0.0.0` और `::` पर गिर जाते हैं।

### 5. व्हाइटलिस्ट प्रबंधन और जीवनचक्र नियंत्रण
Rust CLI या Python CLI के माध्यम से किसी भी समय कस्टम डोमेन को व्हाइटलिस्ट किया जा सकता है और सुरक्षा शुरू, विराम या सत्यापित की जा सकती है:
```bash
# सक्रिय व्हाइटलिस्ट देखें
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist list --ip 192.168.1.1
# या Python के माध्यम से: python3 homeshield.py whitelist --whitelist-action list

# एक डोमेन जोड़ें
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist add custom-domain.com --ip 192.168.1.1
# या Python के माध्यम से: python3 homeshield.py whitelist --whitelist-action add --domain custom-domain.com

# एक डोमेन हटाएँ
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist remove custom-domain.com --ip 192.168.1.1
# या Python के माध्यम से: python3 homeshield.py whitelist --whitelist-action remove --domain custom-domain.com

# स्पष्ट जीवनचक्र नियंत्रण (शुरू/पुनरारंभ, रोकें/विराम, जांच)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- stop --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- start --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- check --ip 192.168.1.1
```

### 6. यूनिवर्सल डिवाइस और Smart TV टेलीमेट्री शील्ड (`device` / `tv`)
**Android TV, स्मार्टफोन/टैबलेट (Xiaomi, Samsung, Huawei, OPPO, Vivo), IP कैमरे और स्मार्ट हब** पर काम करता है — किसी ऐप इंस्टॉलेशन की आवश्यकता नहीं है:
```bash
# 1. राउटर DHCP/ARP से TV, फ़ोन, कैमरे और IoT डिवाइस खोजें (समानांतर जांच)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device discover --ip 192.168.1.1
# या लिगेसी उपनाम: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- tv discover --ip 192.168.1.1

# 2. लक्ष्य डिवाइस पर इंस्टॉल किए गए ब्लोटवेयर और OEM टेलीमेट्री पैकेज का विश्लेषण करें
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device analyze --target 192.168.1.50

# 3. कुछ भी बदले बिना डिब्लोट का अनुकरण करें (ड्राई रन)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50 --dry-run

# 4. सुरक्षित डिब्लोट निष्पादित करें (JSON स्नैपशॉट और स्टैंडअलोन रोलबैक स्क्रिप्ट बनाता है)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50

# 5. किसी भी समय मूल स्थिति पुनर्स्थापित करें
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
# या Python के माध्यम से: python3 homeshield.py device --tv-action restore --tv-ip 192.168.1.50
```

---

## 🌐 थ्रेट इंटेलिजेंस स्रोत और अपडेट जीवनचक्र

HomeShield **29 सक्रिय, सत्यापित अपस्ट्रीम थ्रेट इंटेलिजेंस फ़ीड** को क्यूरेट और सिंक्रनाइज़ करता है, जिसमें सामान्य विज्ञापन, थाई/SEA घोटाले, जुए के जाल, और Smart TV, स्मार्टफोन, IoT कैमरे, स्मार्ट स्पीकर तथा Windows/macOS PC पर नेटिव OEM टेलीमेट्री शामिल हैं। सभी सूचियों को GitHub Actions पर प्रतिदिन एक एकीकृत डुअल-स्टैक DNS सिंकहोल तालिका (`hosts.txt`) में संकलित किया जाता है और GitHub Pages CDN पर प्रकाशित किया जाता है।

### 🛡️ सत्यापित अपस्ट्रीम फ़ीड वर्गीकरण (29 लाइव फ़ीड)

| श्रेणी / स्तर | अपस्ट्रीम स्रोत और प्रदाता | ब्लॉक किए गए लक्षित खतरे | अपस्ट्रीम अपडेट ताल |
| :--- | :--- | :--- | :---: |
| **वैश्विक एंटी-विज्ञापन और ट्रैकर्स** | • [HaGeZi Multi NORMAL](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Ultimate](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Popup Ads](https://github.com/hagezi/dns-blocklists) | क्रॉस-साइट विज्ञापन नेटवर्क, पॉप-अंडर, टेलीमेट्री बीकन, आक्रामक ट्रैकर्स | दैनिक |
| **वित्तीय घोटाला और फ़िशिंग** | • [HaGeZi Fake Domains](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Threat Intelligence Feeds (TIF Mini)](https://github.com/hagezi/dns-blocklists)<br/>• [StevenBlack Fake News & Gambling](https://github.com/StevenBlack/hosts) | फ़िशिंग बैंकिंग पोर्टल, फर्जी सरकारी लोन APK, टाइपोस्क्वैटिंग डोमेन, क्रेडेंशियल हार्वेस्ट | दैनिक |
| **थाई और दक्षिण पूर्व एशिया क्षेत्रीय** | • [hostsVN (SEA Ads & Gambling)](https://github.com/bigdargon/hostsVN)<br/>• [Thai Adblock List (PhyschicWinter9)](https://github.com/PhyschicWinter9/thai-adblock-list)<br/>• [AdBlock Thai Filters (Ads & NextDNS/ABP)](https://github.com/Faelayis/AdBlock-Thai-Filters) | थाई और SEA भ्रामक पॉपअप, स्थानीय अवैध जुआ पोर्टल, क्षेत्रीय घोटाला ट्रैकर्स | दैनिक |
| **जुआ और वयस्क सामग्री** | • [HaGeZi Gambling Medium](https://github.com/hagezi/dns-blocklists)<br/>• StevenBlack Gambling Alternates | अवैध ऑनलाइन कैसीनो, जुआ स्लॉट रीडायरेक्ट, भ्रामक शिकारी गेम विज्ञापन | दैनिक |
| **यूनिवर्सल IoT, Smart TV और मोबाइल OEM** | • HaGeZi Native Samsung, LG webOS & Roku<br/>• HaGeZi Native Xiaomi, Huawei, OPPO/Realme & Vivo<br/>• HaGeZi Native Amazon (Echo/FireTV) & Apple<br/>• HaGeZi Native TikTok Telemetry | Smart TV वॉयस/देखने का विश्लेषण, स्मार्टफोन OEM टेलीमेट्री, Alexa/HomePod और IoT बीकन | साप्ताहिक / दैनिक |
| **Windows और डेस्कटॉप टेलीमेट्री** | • [HaGeZi Native Windows & Office](https://github.com/hagezi/dns-blocklists)<br/>• [WindowsSpyBlocker (crazy-max)](https://github.com/crazy-max/WindowsSpyBlocker) | Windows 10/11 डायग्नोस्टिक अपलोड, Microsoft Office और Edge टेलीमेट्री बीकन | साप्ताहिक / दैनिक |
| **एडब्लॉक टेस्ट सूट समता** | • [TurtleCute d3host.txt](https://github.com/Turtlecute33/adblocktest)<br/>• TurtleCute d3host.adblock | स्वतंत्र TurtleCute 130-एंडपॉइंट बेंचमार्क सूट के साथ निरंतर सिंक्रनाइज़ेशन | साप्ताहिक |
| **Shadowrocket और स्ट्रीमिंग** | • [Johnshall Shadowrocket Ad Rules](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever)<br/>• [h2y Shadowrocket Top 500 Banlist](https://github.com/h2y/Shadowrocket-ADBlock-Rules)<br/>• [Froggeric NoYouTubeAdsDNS](https://github.com/froggeric/DNS-blocklists) | स्ट्रीमिंग विज्ञापन सर्वर, एशियाई विज्ञापन नेटवर्क, मोबाइल इंटरस्टीशियल टेलीमेट्री | साप्ताहिक |
| **एंटी-बायपास और DoH लीक रक्षा** | • HaGeZi DoH / VPN / Proxy Bypass<br/>• HomeShield Canary Injections (`use-application-dns.net`, `mask.icloud.com`) | दुष्ट एन्क्रिप्टेड DNS बायपास, Firefox DoH ट्रिगर, Apple Private Relay लीक | दैनिक |

### 🔄 अपडेट कैसे काम करते हैं और परफॉर्मेंस डिज़ाइन पैटर्न

HomeShield स्वच्छ सिस्टम डिज़ाइन पैटर्न के माध्यम से शून्य डाउनटाइम, न्यूनतम RAM (`408 kB`), और शून्य अनावश्यक फ्लैश वियर के साथ दैनिक अपडेट प्रदान करता है:

```mermaid
graph TD
    %% टियर 0 क्लाउड ऑटोमेशन
    subgraph Tier0["☁️ टियर 0 क्लाउड ऑटोमेशन — प्रतिदिन 23:00 UTC / 06:00 ICT बैंकॉक पर"]
        GH["🤖 GitHub Actions"]
        Pull["📥 29 फ़ीड खींचें\nJoinSet समवर्ती"]
        Dedup["🔄 552k+ को डिडुप्लिकेट करें\n→ 175k संतुलित (60/25/5/5/5)"]
        CDN["🚀 CDN प्रकाशन\nGitHub Pages पर hosts.txt"]
        GH --> Pull --> Dedup --> CDN
    end

    %% दैनिक HTTP पुल
    CDN -.->|"⬇️ दैनिक HTTP पुल (86400s)"| Supervisor

    %% ब्रॉडबैंड गेटवे पर्यवेक्षक
    subgraph Supervisor["⚙️ ब्रॉडबैंड गेटवे पर्यवेक्षक — Rust डेमन (डिज़ाइन-पैटर्न अनुकूलित)"]
        Step1["🏗️ चरण 1: Builder + Flyweight\nप्री-साइज़ HashSet 300k+ और Arc-Whitelist — 0 क्लोन"]
        Step2["🔐 चरण 2: अखंडता और FNV-1a\n128 KB स्ट्रीमिंग बफ़र डेल्टा जांच → शून्य फ्लैश राइट"]
        Step3["📊 चरण 3: Cache-Aside और Pool\nO(1) domain_count साइडकार + पुन: उपयोग किए गए String बफ़र"]
        Step4["⚡ चरण 4: परमाणु मेमोरी स्वैप\ndnsmasq को SIGHUP — < 100 ms, शून्य ड्रॉप पैकेट"]
        Step1 --> Step2 --> Step3 --> Step4
    end

    %% स्टाइलिंग
    classDef tier0 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef supervisor fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef step fill:#f5f5f5,stroke:#616161,stroke-width:1px,stroke-dasharray: 5 5,color:#212121

    class Tier0 tier0
    class Supervisor supervisor
    class Step1,Step2,Step3,Step4 step
```

**अपडेट जीवनचक्र आरेख एक स्टैंडअलोन फ़ाइल के रूप में भी उपलब्ध है:** [`docs/update-lifecycle.mermaid`](docs/update-lifecycle.mermaid)

---

### रोलबैक अनुक्रम आरेख

```mermaid
sequenceDiagram
    participant User as व्यवस्थापक
    participant CLI as homeshield.py / CLI
    participant Router as गेटवे राउटर
    participant TV as Smart TV / डिवाइस

    %% स्तर 1
    User->>CLI: python3 homeshield.py toggle --ip 192.168.1.1
    CLI->>Router: परमाणु स्वैप /var/tmp/hosts ← /var/tmp/hosts.base
    CLI->>Router: SIGHUP dnsmasq
    Router-->>User: PAUSED (< 100 ms)

    %% स्तर 2
    User->>CLI: python3 homeshield.py deploy --engine shell
    CLI->>Router: kill homeshield-daemon
    CLI->>Router: adblock.sh लूप + watchdog.sh शुरू करें
    Router-->>User: Shell इंजन सक्रिय (< 5 s)

    %% स्तर 3 (CLI)
    User->>CLI: python3 homeshield.py uninstall
    CLI->>Router: प्रक्रियाएँ समाप्त करें, iptables फ़्लश करें, hosts पुनर्स्थापित करें
    CLI->>Router: rm -rf /userconfig/homeshield-*
    Router-->>User: फैक्ट्री स्थिति (< 30 s)

    %% स्तर 3 (मैन्युअल Telnet)
    User->>Router: telnet 192.168.1.1
    User->>Router: killall + iptables -D + hosts पुनर्स्थापित + rm -rf
    Router-->>User: फैक्ट्री स्थिति

    %% स्तर 4
    User->>CLI: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
    CLI->>TV: ADB: pm enable packages...
    TV-->>User: सभी पैकेज पुनर्स्थापित (< 10 s)
```

### अपडेट अनुक्रम आरेख

```mermaid
sequenceDiagram
    participant GH as GitHub Actions
    participant CDN as टियर 0 CDN (GitHub Pages)
    participant Daemon as Rust डेमन (राउटर)
    participant DNS as dnsmasq

    GH->>GH: समवर्ती रूप से 29 फ़ीड खींचें (JoinSet)
    GH->>GH: 552k+ को डिडुप्लिकेट करें → 175k संतुलित (60/25/5/5/5)
    GH->>GH: व्हाइटलिस्ट लागू करें
    GH->>CDN: GitHub Pages पर hosts.txt प्रकाशित करें

    Daemon->>CDN: दैनिक HTTP GET (86400s अंतराल)
    CDN-->>Daemon: hosts.txt + ETag/Last-Modified

    alt सामग्री अपरिवर्तित (FNV-1a मिलान)
        Daemon->>Daemon: फ्लैश राइट छोड़ें, dnsmasq रीलोड छोड़ें
    else सामग्री बदली गई
        Daemon->>Daemon: Builder + Flyweight (प्री-साइज़ HashSet)
        Daemon->>Daemon: अखंडता जांच + FNV-1a स्ट्रीमिंग डेल्टा
        Daemon->>Daemon: Cache-Aside + Pool (O(1) साइडकार)
        Daemon->>Daemon: /var/tmp/hosts पर परमाणु मेमोरी स्वैप
        Daemon->>DNS: SIGHUP (रीलोड < 100 ms, शून्य ड्रॉप पैकेट)
    end
```

#### मैन्युअल रूप से अपडेट कैसे ट्रिगर करें:
```bash
# Rust CLI के माध्यम से:
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- update --ip 192.168.1.1

# Python CLI के माध्यम से:
python3 homeshield.py update --ip 192.168.1.1
```

---

## 🔒 डिज़ाइन से ही सुरक्षित

HomeShield आपके ब्रॉडबैंड इंटरनेट कनेक्शन में शून्य व्यवधान सुनिश्चित करने के लिए सख्त एम्बेडेड सुरक्षा सिद्धांतों का पालन करता है:

| सुरक्षा तंत्र | कार्यान्वयन विवरण |
| :--- | :--- |
| **फेल-क्लोज्ड फ़ॉलबैक** | यदि संकलित ब्लॉकलिस्ट दूषित हो जाती है, तो HomeShield मौजूदा नियमों को बरकरार रखता है और अगले चक्र में शालीनता से पुनः प्रयास करता है। |
| **RAM-प्रथम निष्पादन** | बाइनरी परीक्षण, डाउनलोड और फ़िल्टरिंग विशेष रूप से अस्थिर मेमोरी (`/var/tmp`) में होते हैं। सत्यापित अखंडता के बाद ही Flash ROM (`/userconfig/`) को छुआ जाता है। |
| **NTP डीसिंक गार्ड** | यदि NTP समय सिंक होने से पहले राउटर रीबूट होता है (घड़ी 1970 पर रीसेट हो जाती है), तो टाइमस्टैम्प थ्रैशिंग को रोकने के लिए घड़ी सिंक्रनाइज़ेशन तक अपडेट विलंबित कर दिए जाते हैं। |
| **ज़ीरो-टच TV शील्ड** | लाइव TV स्ट्रीम या OTT अधिकारों को टूटने से बचाने के लिए ऑपरेटर सेट-टॉप बॉक्स और स्ट्रीमिंग मीडिया डिवाइस का स्वचालित रूप से पता लगाया जाता है और उन्हें सुरक्षित रखा जाता है। |

### 🔄 मल्टी-टियर फेल-सेफ रोलबैक रणनीति
प्रत्येक परिनियोजन और कॉन्फ़िगरेशन परिवर्तन एक स्वचालित 4-टियर रिकवरी पदानुक्रम द्वारा समर्थित है:

| रोलबैक टियर | रिकवरी ट्रिगर | कमांड / क्रिया | रिकवरी समय |
| :---: | :--- | :--- | :---: |
| **स्तर 1** | गलत-सकारात्मक ब्लॉक या विज्ञापन-स्ट्रीम देखना | `python3 homeshield.py toggle` | **< 100 ms** |
| **स्तर 2** | आर्किटेक्चर / बाइनरी पैनिक | `python3 homeshield.py deploy --engine shell` | **< 5 s** |
| **स्तर 3** | गेटवे रखरखाव / पूर्ण अनइंस्टॉल | `python3 homeshield.py uninstall` | **< 30 s** |
| **स्तर 4** | Smart TV डिब्लोट पुनर्स्थापना | `python3 homeshield.py tv --tv-action restore --tv-ip <tv_ip>` | **< 10 s** |

📖 *व्यापक घटना प्रतिक्रिया रनबुक और मैन्युअल आपातकालीन प्रक्रियाओं के लिए, संपूर्ण [संचालन प्लेबुक और रोलबैक योजना](docs/PLAYBOOK.md) पढ़ें।*

---

## 📡 समर्थित हार्डवेयर और नेटवर्क इन्फ्रास्ट्रक्चर

HomeShield चार प्रमुख हार्डवेयर श्रेणियों में एम्बेडेड नेटवर्क डिवाइस का समर्थन करता है: **ऑप्टिकल नेटवर्क टर्मिनल (ONT / ONU)**, **OpenWrt और सामुदायिक गेटवे**, **उपभोक्ता और प्रोज्यूमर Wi-Fi राउटर**, और **प्रबंधित लेयर 3 / एक्सेस स्विच**।

### 1. ऑप्टिकल नेटवर्क टर्मिनल और मॉडेम (GPON / EPON / XGS-PON)
| विक्रेता और श्रृंखला | चिपसेट और आर्किटेक्चर | रनटाइम वातावरण | संगतता | परिनियोजन नोट्स |
| :--- | :--- | :--- | :---: | :--- |
| **ZTE ZXHN F6107A** | ARMv7 Cortex-A9 डुअल-कोर (ZXIC) | Embedded Linux / BusyBox / dnsmasq | 🟢 **ग्रेड S (10/10)** | संदर्भ टेस्टबेड (`PON_2.0` वन-क्लिक डायरेक्ट; `PON_6.0` `unlock-config` के माध्यम से; `PON_7.0+` `re_rand=` प्रोटोकॉल V3 डिटेक्शन और पेलोड टाइप 4/5 स्कैफोल्डिंग ऑफ़लाइन सिम्युलेटर के माध्यम से सत्यापित — लाइव `PON_7.0` `config.bin` नमूना लंबित है, या `--factory-user`/`--factory-pass` / ब्रिज मोड का उपयोग करें) |
| **ZTE ZXHN F680 / F670L** | ARMv7 Cortex-A9 डुअल-कोर | Embedded Linux / BusyBox / dnsmasq | 🟢 **ग्रेड S (10/10)** | फैक्ट्री मोड Telnet हैंडशेक सीधे समर्थित है |
| **ZTE ZXHN F6600 / F6600P** | ARMv7 / ARMv8 (32-बिट संगत मोड) | Wi-Fi 6 AX3000 Embedded Linux | 🟢 **ग्रेड A (9/10)** | उच्च-थ्रूपुट गेटवे; नेटिव डेमन और शेल फ़ॉलबैक |
| **Huawei EchoLife HG8145V5 / EG8145V5** | HiSilicon SD5115 ARMv7-A | Huawei V5 Embedded Linux | 🟡 **ग्रेड B+ (8/10)** | ONT रखरखाव उपयोगिता के माध्यम से Telnet अनलॉक की आवश्यकता है |
| **FiberHome HG6821M / HG6245D** | ARMv7 / MIPS32 | BusyBox / dnsmasq | 🟢 **ग्रेड A- (8.5/10)** | यूनिवर्सल POSIX शेल फ़ॉलबैक इंजन के माध्यम से समर्थित |
| **Nokia / Alcatel-Lucent G-240W-C / G-2425G-A** | Broadcom ARMv7-A / MIPS | Broadcom Linux Gateway | 🟡 **ग्रेड B (7.5/10)** | Broadcom ONT शेल; POSIX इंजन के माध्यम से समर्थित |

### 2. OpenWrt और सामुदायिक एम्बेडेड गेटवे
| हार्डवेयर प्लेटफ़ॉर्म | चिपसेट और आर्किटेक्चर | फर्मवेयर / OS | संगतता | परिनियोजन नोट्स |
| :--- | :--- | :--- | :---: | :--- |
| **GL.iNet GL-MT3000 (Beryl AX) / GL-AXT1800** | MediaTek MT7981 / Qualcomm IPQ6000 | OpenWrt 21.02 / 23.05 | 🟢 **ग्रेड S+ (10/10)** | नेटिव musl Rust बाइनरी, opkg पैकेज प्रबंधक, पूर्ण SSH रूट |
| **FriendlyElec NanoPi R2S / R4S / R5S / R6S** | Rockchip RK3328 / RK3399 / RK3568 | OpenWrt / FriendlyWrt / DietPi | 🟢 **ग्रेड S+ (10/10)** | मल्टी-गीगाबिट डुअल/ट्रिपल पोर्ट गेटवे; अल्ट्रा-फास्ट DNS सिंकहोलिंग |
| **Raspberry Pi 3B / 4B / CM4 Router Boards** | Broadcom BCM2837 / BCM2711 | OpenWrt / Debian ARM | 🟢 **ग्रेड S+ (10/10)** | पूर्ण नेटिव समर्थन; शून्य लोड के साथ लाखों क्वेरी संभालता है |

### 3. उपभोक्ता और प्रोज्यूमर Wi-Fi राउटर
| विक्रेता और मॉडल श्रृंखला | आर्किटेक्चर | फर्मवेयर / OS | संगतता | परिनियोजन नोट्स |
| :--- | :--- | :--- | :---: | :--- |
| **ASUS RT-AX88U / RT-AX86U / RT-AC86U** | Broadcom BCM4906 / BCM4908 (ARMv8/v7) | Asuswrt-Merlin | 🟢 **ग्रेड S+ (10/10)** | नेटिव `dnsmasq.postconf` एकीकरण, JFFS पार्टीशन परसिस्टेंस |
| **Ubiquiti EdgeRouter X (ER-X) / ER-4** | MediaTek MT7621 / Cavium Octeon | EdgeOS (Debian-आधारित) | 🟢 **ग्रेड A (9/10)** | यूनिवर्सल POSIX शेल इंजन; iptables NAT रीडायरेक्ट |
| **MikroTik hEX / hAP ac² / hAP ax² / RB5009** | ARM32 / ARM64 / MMIPS | RouterOS v7.x / Container | 🟢 **ग्रेड A- (8.5/10)** | RouterOS Container पैकेज या लेयर 3 DNS रीडायरेक्शन के माध्यम से चलता है |
| **Linksys WRT3200ACM / Netgear R7000 / R7800** | Marvell Armada 385 / Broadcom / Qualcomm | OpenWrt / DD-WRT | 🟢 **ग्रेड S (10/10)** | Broadcom/Marvell ARMv7 कोर; नेटिव निष्पादन |

### 4. प्रबंधित लेयर 3 और एक्सेस स्विच (एंटरप्राइज़ / मल्टी-VLAN)
HomeShield तीन मानक नेटवर्क परिनियोजन टोपोलॉजी के माध्यम से प्रबंधित स्विच वातावरण में सहजता से एकीकृत होता है:

| स्विच श्रृंखला | समर्थित सुविधाएँ | एकीकरण विधि | परिनियोजन टोपोलॉजी |
| :--- | :--- | :--- | :--- |
| **Cisco Catalyst 3560 / 3750 / 3850 / 9200** | L3 रूटिंग, पोर्ट ACL, PBR | **पॉलिसी-आधारित रूटिंग (PBR)** | सभी इंटर-VLAN UDP/TCP `port 53` ट्रैफ़िक को सीधे HomeShield गेटवे IP पर रीडायरेक्ट करता है |
| **Aruba CX 6100 / 6200 / 2930F** | DHCP स्नूपिंग, विकल्प 6, ACL | **DHCP विकल्प 6 और L3 रूट** | स्विच सभी एक्सेस VLAN में प्राथमिक DNS सर्वर के रूप में HomeShield IP वितरित करता है |
| **MikroTik CRS3xx / Cloud Router Switch** | RouterOS L3 HW ऑफ़लोडिंग | **L3 HW रीडायरेक्शन / ब्रिज NAT** | 10G/1G स्विच पोर्ट पर वायर स्पीड पर हार्डवेयर-ऑफ़लोडेड DNS रीडायरेक्शन |
| **Edgecore / Ubiquiti UniFi Pro Switches** | 802.1Q VLAN, DHCP रिले | **DHCP रिले / विकल्प 6** | केंद्रीकृत DNS विज्ञापन/टेलीमेट्री ब्लॉकिंग के साथ IoT, गेस्ट और ऑफ़िस VLAN को अलग करता है |

---

## 💻 डेवलपर्स और योगदान

हम सामुदायिक योगदान, अतिरिक्त OEM TV फ़िल्टर और हार्डवेयर पोर्टिंग का स्वागत करते हैं!

### स्थानीय विकास और सत्यापन
```bash
# 1. पूर्ण Python और Rust परीक्षण सूट + POSIX शेल सिंटैक्स/लिंट जांच चलाएँ
python3 -m pytest tests/ -v
cargo test --manifest-path rust/Cargo.toml --workspace
sh -n scripts/adblock.sh && sh -n scripts/watchdog.sh && shellcheck -s sh scripts/adblock.sh scripts/watchdog.sh

# 2. सख्त Rust फ़ॉर्मेटिंग और स्टैटिक विश्लेषण (0 clippy चेतावनियाँ)
cd rust && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings

# 3. वैकल्पिक ARMv7 क्रॉस-बिल्ड (Docker, या Zig + cargo-zigbuild की आवश्यकता है)
bash rust/build-armv7.sh
```

CI-मिलान परीक्षण कमांड और ARMv7 वर्कफ़्लो विवरण के लिए, पुल अनुरोध सबमिट करने से पहले हमारे [योगदान दिशानिर्देश](CONTRIBUTING.md) और [सुरक्षा नीति](SECURITY.md) की समीक्षा करें।

---

## 📜 गोपनीयता और सुरक्षा

- **100% निजी:** HomeShield पूरी तरह से आपके LAN पर काम करता है। कोई भी DNS क्वेरी, डिवाइस टेलीमेट्री या ब्राउज़िंग इतिहास कभी भी लॉग नहीं किया जाता या राउटर से बाहर नहीं भेजा जाता है।
- **शून्य क्लाउड बैकएंड:** क्लाउड संकलन GitHub Actions के माध्यम से सार्वजनिक और पारदर्शी रूप से चलता है।
- पूर्ण विवरण के लिए, [PRIVACY.md](PRIVACY.md) और [SECURITY.md](SECURITY.md) देखें।

---

## ⚖️ श्रेय और लाइसेंस

- [HaGeZi Multi Blocklists](https://github.com/hagezi/dns-blocklists) और [StevenBlack Hosts](https://github.com/StevenBlack/hosts) द्वारा संचालित थ्रेट फ़ीड और विज्ञापन अवरोधन सूचियाँ।
- उदय कुमार बाला द्वारा [CleanYourTV](https://github.com/udhaykumarbala/cleanyourtv-app) से प्रेरित Smart TV पैकेज विश्लेषण।
- [MIT लाइसेंस](LICENSE) के तहत लाइसेंस प्राप्त।

## 🧪 Adblock TurtleCute साइट स्थिति

- **एपेक्स डोमेन** `https://adblock.turtlecute.org/` GitHub Pages के माध्यम से सही ढंग से (HTTP 200) रिज़ॉल्व होता है।
- **WWW उप-डोमेन** `https://www.adblock.turtlecute.org/` का कोई DNS रिकॉर्ड नहीं है, जिसके परिणामस्वरूप `ERR_NAME_NOT_RESOLVED` त्रुटि आती है।
- निष्कर्ष ऊपर दिए गए जांच नोट्स में प्रलेखित हैं।

यह अनुभाग सत्यापन चरणों में उपयोग किए गए TurtleCute परीक्षण सूट की वर्तमान पहुंच का दस्तावेजीकरण करता है।
