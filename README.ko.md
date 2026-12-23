<div align="center">

<img src="docs/images/banner-3-steps.png" alt="HomeShield 배너" width="100%" />

# 🛡️ HomeShield
### 홈 네트워크를 위한 자율형 엣지 사이버 방어 및 사기 방지 게이트웨이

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
  <b>금융 사기범, 가짜 대출 APK, 악성 광고(Malvertising), 도박 함정, 스마트 TV 스파이웨어로부터 네트워크 전체를 보호합니다 — 추가 하드웨어 없이 일반 광대역 라우터 내부에서 직접 실행됩니다.</b>
</p>

[왜 HomeShield인가?](#-현대-사이버-범죄의-확산-브라우저-광고-차단기가-실패하는-이유) • [4대 핵심 보안 원칙](#-4대-핵심-보안-원칙) • [비교 분석](#-궁극의-비교-homeshield-vs-대안-솔루션) • [적용 전후 비교 (97%)](#-실제-환경-검증-적용-전후-비교-before--after) • [아키텍처](#-아키텍처) • [빠른 시작](#-빠른-시작) • [차단 목록 소스 및 업데이트](#-위협-인텔리전스-소스-및-업데이트-수명-주기) • [운영 플레이북 및 롤백](docs/PLAYBOOK.md) • [FAQ](docs/FAQ.md) • [부록](docs/APPENDIX.md)

<p align="center">
  🌐 <b>언어 / Languages:</b> <a href="README.md">English</a> | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | <a href="README.ja.md">日本語 (Japanese)</a> | 한국어 (Korean) | <a href="README.id.md">Bahasa Indonesia</a> | <a href="README.ms.md">Bahasa Melayu</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.hi.md">हिन्दी (Hindi)</a> | <a href="README.ar.md">العربية (Arabic)</a> | <a href="README.ru.md">Русский (Russian)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a> | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a>
</p>

</div>

---

> [!TIP]
> ### ✨ 주요 하이라이트 — 최신 릴리스 `v1.6.0` ([CHANGELOG](CHANGELOG.md))
> * **전원 차단에도 유지되는 Before+After 라우터 블랙박스 (`v1.6.0`):** 자가 복구 전 원시 상태(`/userconfig/hs-blackbox`, 3슬롯 전체 + 5슬롯 이력 `<= 16 KB` Flash)를 저장하고 수동 재부팅·자동 복구 후 `AFTER` 및 `DIFF`를 봉인합니다. 즉시 Axiom Cloud `OPEN`+`COMPLETE` 백업, `ROUTER_HEARTBEAT`, `homeshield blackbox` Mac 리더 및 절전 대응 `homeshield monitor`를 지원합니다.
> * **ROM 플래싱 불필요 — 순정 펌웨어(Stock Firmware) 안전 지원:** OS 파티션을 전혀 건드리지 않고 ISP 순정 펌웨어의 RAM(`/var/tmp`)에서 직접 실행되며, 파일은 `/userconfig/`에 격리 저장됩니다. **30초 미만** 만에 공장 초기화 상태로 깔끔하게 제거할 수 있습니다(`PON_6.0`은 표준 웹 UI `config.bin` 복원 사용 — [FAQ](docs/FAQ.md) 참조).
> * **독립형 라우터 성능 팩 (`v1.5.x` — ZTE F6107A 실기기 현장 검증 완료):** 듀얼 스택 패킹 Hosts(`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, IPv6 AAAA 유출 제로) + `hosts-balanced.txt`(552,000개 이상의 전체 피드에서 선별된 175k 균형 프로필) + `dnsmasq` 힙 자동 회수(`48 MB`) + 커널 VM 튜닝(`min_free_kbytes=4096`, `vfs_cache_pressure=150`)을 적용하여 `dnsmasq` RSS 메모리 **77.7 -> 22.9 MB (-71%)**, `/var` tmpfs 사용량 **59% -> 13% (-79%)**, `/userconfig` 플래시 사용량 **77% -> 33% (-57%)**를 절감하고 `MemAvailable`을 **24.7 -> 97.1 MB (+3.9배)**로 향상시켰습니다.
> * **성과 중심 60/25/5/5/5 위협 할당량 및 레이어 2 보안 DNS:** 심각도 우선 보호를 보장합니다 — P0 태국/동남아 사기 및 도박(60%), P1 악성코드/피싱(25%), P2 스마트 TV/IoT 텔레메트리(5%), P3 우회 방지 DoH/VPN(5%), P4 고신뢰 광고(5%) + 서브도메인 압축 + 선택형 레이어 2 보안 DNS(`1.1.1.2` + `9.9.9.9` 및 ISP 폴백, AIS Playbox 검증 완료).
> * **100% 독립형 라우터 관측성 및 독립적 LAN 포워딩 복구:** ROM 오버헤드가 전혀 없는 라우터 -> Axiom Cloud 직접 인시던트 전송(`408 kB` 코어 기준 대비 `560 KB` RSS Rust 데몬, Flash 마모 `0 B`, `TLS_VERIFY=auto`, E2E HTTP 200 검증 완료) + 네이티브 Rust 24/7 LAN 모니터(`8.6 MB` RSS) + 카오스 테스트를 거친 `ip_forward=0 -> 1` 자가 치유 **53.36초**(WAN 비의존) 및 재부팅 없는 실시간 ZTE Deceive DNAT 복구 지원.
> * **더 안전한 ARMv7 릴리스 및 라우터 배포 / 릴리스 보안 및 거버넌스:** 모든 ARMv7(`statically linked musl`) 릴리스 바이너리는 **Cosign 키리스 서명**(Sigstore)과 **SLSA Level 3 빌드 출처 증명**으로 서명되며, 하드코딩된 라우터 `admin` 폴백 제거, 최소 권한 워크플로, 필수 Canary 승인 게이트가 적용되었습니다(무인 CI 라우터 자동 배포는 권장하지 않음).
> * **PON 7.0 호환성 및 다국어 릴리스 하이라이트:** Factory Mode Protocol V3(`re_rand=`), 오프라인 HTTP 시뮬레이터, BusyBox 프롬프트 매칭 및 개선된 암호화 진단을 추가했습니다(**물리적 PON 7.0 하드웨어 검증은 아직 대기 중**). 16개 언어의 모든 README가 `CHANGELOG.md`와 동기화되었습니다.

| 측정 지표 (ZTE F6107A) | v1.2.0 | v1.5.5 | 개선율 |
| :--- | :---: | :---: | :---: |
| **`dnsmasq` RAM (RSS)** | 77.7 MB | **22.9 MB** | **-71%** |
| **`/var` tmpfs 사용량** | 59% | **13%** | **-79%** |
| **`/userconfig` Flash** | 77% | **33%** | **-57%** |
| **`MemAvailable` (여유 RAM)** | 24.7 MB | **97.1 MB** | **+3.9배** |

<p align="center">
  <img src="docs/images/poster_en_v155.jpg" alt="HomeShield v1.5.5 성능 업그레이드 포스터" width="520" />
</p>

---

## 🛑 현대 사이버 범죄의 확산: 브라우저 광고 차단기가 실패하는 이유

과거의 광고 차단기는 단순히 화면을 깔끔하게 보기 위한 부가 기능에 불과했습니다. 하지만 오늘날 악성 광고와 위험 도메인은 **정교한 금융 사이버 범죄 무기**로 진화했습니다:

> ### ⚠️ 가족과 고령층을 노리는 위협
> * **가짜 정부 기관 및 은행 APK:** 사기범들은 주요 광고 네트워크와 소셜 미디어에 저비용 광고를 집행하여 정부 토지청, 전력공사 또는 저금리 은행 대출을 사칭합니다. 단 한 번의 실수 클릭만으로 피해자가 자격 증명 탈취 또는 원격 제어용 APK를 다운로드하도록 속입니다.
> * **인앱 웹뷰(Webview) 사각지대:** 수많은 사용자가 **LINE, Facebook, Messenger, TikTok 내부 웹뷰**에서 직접 악성 링크를 엽니다. uBlock Origin 같은 브라우저 확장 프로그램은 이러한 앱 내부에서 **실행될 수 없습니다**.
> * **감시 사각지대의 스마트 TV 및 IoT:** 스마트 TV, 저가형 스트리밍 동글, IoT 보안 카메라는 지속적으로 행동 분석 데이터를 전송하거나 봇넷에 장악될 위험이 있습니다. 스마트 TV에는 백신 소프트웨어를 설치할 수 없습니다.
> * **어린이와 도박 함정:** 만화, 애니메이션, 게임 스트리밍 포털에는 어린이를 온라인 도박, 슬롯 머신, 성인 콘텐츠로 리디렉션하는 기만적인 팝업이 난무합니다.

### 🛡️ HomeShield: 가장 앞단의 1차 방어선
**HomeShield**는 일반 가정용 게이트웨이와 광대역 라우터를 우회 불가능한 **레이어 7 DNS 사이버 방패**로 전환하여 이 문제를 근본부터 해결합니다. 악성 패킷이 가족의 화면에 도달하기 전에 집 안의 모든 스마트폰, 태블릿, PC, 스마트 TV의 위험한 트래픽을 가로채 차단합니다.

---

## 🏛️ 4대 핵심 보안 원칙

<p align="center">
  <img src="docs/images/security-pillars.png" alt="HomeShield 4대 핵심 보안 원칙" width="100%" />
</p>

<table width="100%">
  <tr>
    <td width="50%" valign="top">
      <h3>1. 🛑 사기 방지 및 금융 사이버 범죄 방어</h3>
      <ul>
        <li><b>가짜 은행 및 정부 포털 차단:</b> 공식 기관을 사칭하는 피싱 유사 도메인 및 타이포스쿼팅(typosquatting) URL을 싱크홀(sinkhole)로 격리합니다.</li>
        <li><b>악성 광고(Malvertising) 방어:</b> 악성 Android APK 및 계정 정보 수집기를 유포하는 기만적인 광고 네트워크를 무력화합니다.</li>
        <li><b>제로 홉(Zero-Hop) 즉시 차단:</b> 악성 도메인을 즉시 <code>0.0.0.0</code> 및 <code>::</code>로 응답하여 타임아웃 지연 없이 &lt; 0.1 ms 만에 연결을 종료합니다.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>2. 🔞 가족 및 어린이 보호</h3>
      <ul>
        <li><b>도박 및 슬롯 함정 차단기:</b> 공격적인 팝언더(pop-under) 광고, 슬롯 카지노 배너 및 약탈적 도박 네트워크를 차단합니다.</li>
        <li><b>모든 기기에서의 안전한 브라우징:</b> 개별 클라이언트를 설정할 필요 없이 모든 개인 기기, 게스트 Wi-Fi, 게임 콘솔에서 자동으로 작동합니다.</li>
        <li><b>고령층 보호 보장:</b> LINE이나 Facebook을 이용하시는 조부모님과 부모님도 별도 설정 없이 자연스럽게 보호받습니다.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>3. 📱 범용 IoT 및 기기 프라이버시 방패</h3>
      <ul>
        <li><b>CleanYourTV 및 Android 기기 통합:</b> 기기에 별도 앱을 설치하지 않고도 Wi-Fi를 통해 Android/Google TV, 스마트폰(Xiaomi, Huawei, OPPO, Samsung) 및 스트리밍 스틱의 과도한 OEM 텔레메트리와 스폰서 광고를 비활성화합니다.</li>
        <li><b>IP 카메라 및 스마트 스피커 텔레메트리 차단:</b> Reolink, Dahua, Hikvision, Amazon Echo, Google Nest, Tuya 기기가 클라우드 서버로 행동 데이터를 유출하는 것을 중단시킵니다.</li>
        <li><b>Windows/macOS PC 텔레메트리 방어:</b> 클라이언트 소프트웨어 없이도 DNS 계층에서 Microsoft 및 Apple OS 텔레메트리 엔드포인트를 차단하여 LAN 상의 모든 PC와 Mac을 보호합니다.</li>
        <li><b>C2 및 봇넷 통신 차단:</b> 침해된 IoT 기기와 카메라가 명령 제어(C2) 서버로 비컨 신호를 보내는 것을 차단합니다.</li>
        <li><b>통신사 셋톱박스 안전 보호:</b> 통신사 IPTV 박스를 자동으로 식별하고 보존하여 정상 방송 시청에 전혀 지장이 없도록 합니다.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>4. ⚡ 추가 하드웨어 제로, 비용 제로</h3>
      <ul>
        <li><b>Raspberry Pi 불필요:</b> 기존 광대역 라우터에서 직접 실행됩니다($80 이상의 하드웨어 비용 및 상시 전기 요금 절감).</li>
        <li><b>초경량 Rust 데몬:</b> 듀얼 코어 ARMv7 라우터에서 단 <code>408 kB RAM (VmRSS)</code>만 소비하므로 CPU 급증이나 네트워크 지연이 없습니다.</li>
        <li><b>플래시 마모 제로(NAND):</b> 스트리밍 FNV-1a 64비트 체크섬을 사용하여 라우터 플래시 메모리에 대한 불필요한 중복 쓰기를 건너뜁니다.</li>
      </ul>
    </td>
  </tr>
</table>

---

## 📊 궁극의 비교: HomeShield vs. 대안 솔루션

| 기능 / 역량 | HomeShield (게이트웨이) | Pi-hole / AdGuard Home | 브라우저 확장 (uBlock) | 유료 ISP "안심 인터넷" 부가서비스 |
| :--- | :---: | :---: | :---: | :---: |
| **추가 하드웨어 비용** | **$0 (기존 라우터)** | ❌ $60–$100 (Raspberry Pi) | $0 | $0 |
| **월간 정기 구독료** | **$0 (무료 & 오픈 소스)** | $0 | $0 | ❌ 월 $2–$5 |
| **스마트 TV 및 IoT 보호** | **예 — 모든 Android 기기** | 예 | ❌ 불가능 | 제한적 |
| **LINE/Facebook 웹뷰 보호** | **예 (네트워크 전체)** | 예 | ❌ 앱 내부 동작 불가 | 부분적 |
| **하드웨어 강제 우회 방지** | **예 (iptables/ip6tables)** | ❌ 별도 라우터 규칙 필요 | ❌ 기기 제어 불가 | ❌ 쉽게 우회 가능 |
| **프라이버시 및 DNS 무로그** | **LAN 내 100% 프라이빗** | 100% 프라이빗 | 100% 프라이빗 | ❌ DNS 메타데이터 판매 |
| **메모리 점유율** | **408 kB (Rust 데몬)** | 50–150 MB | 탭당 100–300 MB | 클라우드 관리형 |
| **단일 장애점(SPOF)** | **Shell로 자동 롤백** | ❌ SD 카드 손상 시 오프라인 | 앱 충돌에 국한 | ISP 장애 영향 |

---

## ⚡ 작동 방식

HomeShield는 통신사 수준의 3가지 자율 단계로 작동합니다:

<table align="center" width="100%">
  <tr>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-1-deploy.png" alt="1단계: 원커맨드 배포" width="100%" /><br/>
      <b>1. 원커맨드 배포</b><br/>
      <sub>정적 소프트 플로트 ARMv7 Rust 데몬(<code>445 KB</code>)을 라우터 RAM에 배포하고, 카나리(Canary) 검사로 ABI 상태를 검증한 뒤 Flash에 안전하게 영구 저장합니다.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-2-autonomous.png" alt="2단계: 자율 위협 동기화" width="100%" /><br/>
      <b>2. 자율 위협 동기화</b><br/>
      <sub>FNV-1a 64비트 제로 마모 델타 검사를 사용해 Tier 0 CDN과 매일 동기화합니다. 게이트웨이 펌웨어가 <code>/var/tmp/hosts</code>를 덮어쓰더라도 5초 이내에 자가 치유됩니다.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-3-toggle.png" alt="3단계: 즉시 토글" width="100%" /><br/>
      <b>3. 즉시 토글 스위치</b><br/>
      <sub>재부팅 없이 단 하나의 명령으로 진단 테스트나 광고 지원 스트리밍 시청을 위해 <code>ACTIVE</code>와 <code>PAUSED</code> 상태를 즉시 전환합니다.</sub>
    </td>
  </tr>
</table>

---

## 📊 실제 환경 검증: 적용 전후 비교 (Before & After)

Kapture MCP를 통한 Chrome 브라우저 자동화 환경에서 **Toggle** 기능을 사용하여 독립 벤치마크인 [TurtleCute Ad Blocker Test suite](https://adblock.turtlecute.org/)(광고 서버, 분석 추적기, 텔레메트리 엔드포인트, 팝업 등 130개 항목)를 대상으로 실시간 테스트를 수행했습니다(ZTE F6107A에서 2026-11-26 재측정):

<p align="center">
  <img src="docs/images/verification-score.png" alt="HomeShield TurtleCute 검증 점수" width="100%" />
</p>

<table align="center" width="100%">
  <tr>
    <th align="center" width="50%">❌ 적용 전 (PAUSED / 미보호 상태)</th>
    <th align="center" width="50%">✅ 적용 후 (ACTIVE / HomeShield 활성화)</th>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/before-pause.png" alt="HomeShield 적용 전: 8개 차단, 6% 점수" width="100%" /><br/>
      <b>점수: 6% (8 / 130 차단)</b><br/>
      <sub>122개 이상의 광고 추적기, OEM 텔레메트리 호출 및 분석 비콘이 네트워크를 통해 그대로 유출되었습니다.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/after-active.png" alt="HomeShield 적용 후: 126개 차단, 97% 점수" width="100%" /><br/>
      <b>점수: 97% (126 / 130 차단)</b><br/>
      <sub><b>126개의 광고 및 추적기 도메인이 라우터에서 싱크홀 처리되었습니다(미차단 단 4개)</b>. 나머지 4개는 DNS 필터링이 볼 수 없는 브라우저 전용 테스트(코스메틱 광고 자리 표시자 2개 + 퍼스트 파티 <code>ads.js</code>/<code>pagead.js</code> 스크립트 2개)입니다.</sub>
    </td>
  </tr>
</table>

> [!NOTE]
> **네트워크 DNS 계층에서 달성 가능한 최고 점수가 97%인 이유:** DNS 싱크홀은 레이어 7 도메인 해석 단계에서 작동합니다. 테스트 모음에서 통과하지 못한 요소는 코스메틱 CSS 요소 숨김 규칙과 페이지 내 JavaScript 스크립트 인젝션으로, 이는 uBlock Origin 같은 브라우저 확장 프로그램에서만 숨길 수 있습니다. 모든 네트워크 레벨 광고 요청은 **지연 시간 제로**로 `0.0.0.0`에서 차단되었습니다.

> [!TIP]
> **TurtleCute와의 24시간 자동 위협 동기화:** 공식 [TurtleCute 차단 목록](https://github.com/Turtlecute33/adblocktest)(`d3host.txt` 및 `d3host.adblock`)은 HomeShield의 일일 Tier 0 CDN 빌드 주기(`.github/workflows/compile-blocklist.yml`) 및 라우터 폴백 설정(`config/adblock.conf`)에 직접 통합되어 테스트 엔드포인트에 대한 지속적인 동기화와 회귀 방지를 보장합니다.

---

## 🏛️ 아키텍처

HomeShield는 **분리된 제로 홉 엣지 아키텍처(Decoupled, Zero-Hop Edge Architecture)**를 채택하고 있습니다. 라우터는 홉 추가 없이 네트워크 전체 DNS 가로채기를 담당하며, 스마트 TV 블로트웨어 제거는 LAN ADB를 통한 독립적인 보조 유틸리티로 실행됩니다.

```mermaid
graph TD
    subgraph Tier0["☁️ Tier 0 클라우드 엣지 — GitHub Actions 매일 실행"]
        T0A["📥 29개 실시간 피드 수집
광고 / 사기 / 태국-동남아 / IoT / PC"]
        T0B["🔄 552,000+ 중복 제거 → 175k 균형 목록
60/25/5/5/5 할당량 + 서브도메인 패킹"]
        T0C["🚀 CDN 배포 (hosts-balanced.txt)
🔐 ARMv7 musl: Cosign + SLSA L3"]
        T0A --> T0B --> T0C
    end
    Tier0 -.->|"⬇️ 일일 HTTP 풀 (86400초)"| Router
    subgraph Router["🌐 ISP 순정 라우터 — ROM 플래싱 불필요 (ZTE · Huawei · ASUS · OpenWrt / ARMv7)"]
        subgraph Daemon["⚙️ homeshield-daemon (/var/tmp + /userconfig/)"]
            D1["🦀 408–560 kB VmRSS Rust
Flash 마모 0 B (FNV-1a 델타)"]
            D2["🩹 자가 치유: ip_forward=0→1 (53.36초)
& ZTE Deceive DNAT (재부팅 불필요)"]
            D3["⚡ 힙 자동 회수 (48 MB)
& 커널 VM 튜닝"]
        end
        subgraph IPTables["🔒 iptables & ip6tables 우회 방지"]
            IP4["IPv4: NAT REDIRECT
UDP/TCP 53 → dnsmasq"]
            IP6["IPv6: FORWARD REJECT
port 53 / 853 (DoT 차단)"]
        end
        subgraph Dnsmasq["🛡️ dnsmasq 듀얼 스택 패킹 (줄당 9개, 22.9 MB RSS)"]
            DS1["🚫 차단 → 0.0.0.0 & ::
IPv6 AAAA 유출 제로"]
            DS2["✅ 허용 → 선택형 레이어 2 DNS
1.1.1.2 + 9.9.9.9 (ISP 폴백)"]
        end
    end
    subgraph Obs["📡 독립형 관측성 및 DVR"]
        AX["☁️ Axiom Cloud 직접 전송기
(TLS_VERIFY=auto, Flash 0 B)"]
        MON["🖥️ 네이티브 Rust 24/7 LAN 모니터
(8.6 MB RSS, 선택 사항)"]
    end
    subgraph Clients["📱 보호되는 LAN 기기"]
        Mobile["💻 모바일 및 PC
iOS · Android · Mac · Windows"]
        SmartTV["📺 스마트 TV / IoT / IPTV
텔레메트리 차단 · AIS Playbox 안전"]
    end
    Daemon -->|"🔐 우회 방지"| IPTables
    IPTables -->|"↩️ DNS 리디렉션"| Dnsmasq
    Dnsmasq -->|"싱크홀 / 전달"| Mobile
    Dnsmasq -->|"싱크홀 / 전달"| SmartTV
    Daemon -.->|"📤 DVR 인시던트"| AX
    MON -.->|"🔍 LAN 프로브"| Router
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
    %% 롤백 계층 개요
    subgraph Rollback["🔄 HomeShield 4단계 롤백 계층 구조"]
        L1["🟢 1단계: 소프트 롤백 (토글)\n즉시 일시 중지 — < 100 ms"]
        L2["🟡 2단계: 엔진 전환 (Rust → Shell)\n무중단 폴백 — < 5 s"]
        L3["🔴 3단계: 게이트웨이 완전 원복\n완전 삭제 및 공장 초기화 상태 — < 30 s"]
        L4["🔵 4단계: 스마트 TV 롤백\n원클릭 ADB 복원 — < 10 s"]
    end

    %% 1단계 상세
    subgraph L1_Detail["🟢 1단계: 즉시 소프트 롤백"]
        L1_When["⚡ 시점: 사용자가 웹사이트 접속 문제를 보고하여\n즉각적인 차단 해제가 필요한 경우"]
        L1_Action["💻 조치: python3 homeshield.py toggle\n--ip 192.168.1.1"]
        L1_Time["⏱️ 소요 시간: < 1초"]
        L1_Impact["✅ 영향: DNS를 차단 없는 패스스루로 전환;\n데몬은 활성 상태 유지"]
    end

    %% 2단계 상세
    subgraph L2_Detail["🟡 2단계: 엔진 폴백 롤백"]
        L2_When["⚡ 시점: 데몬 커널 패닉 또는\n아키텍처 경고 발생 시"]
        L2_Action["💻 조치: python3 homeshield.py deploy\n--ip 192.168.1.1 --engine shell"]
        L2_Time["⏱️ 소요 시간: < 5초"]
        L2_Impact["✅ 영향: Rust 바이너리 종료 후\nadblock.sh 루프 + watchdog.sh 활성화"]
    end

    %% 3단계 상세
    subgraph L3_Detail["🔴 3단계: 완전한 게이트웨이 롤백"]
        L3_When["⚡ 시점: 게이트웨이 펌웨어 업데이트,\nISP 점검 또는 영구 제거 시"]
        L3_Action["💻 조치: python3 homeshield.py uninstall\n--ip 192.168.1.1"]
        L3_Time["⏱️ 소요 시간: < 30초"]
        L3_Impact["✅ 영향: 100% 공장 초기화 상태 복원;\nFlash ROM에 잔여 파일 없음"]
    end

    %% 3단계 수동 비상 조치
    subgraph L3_Manual["🚨 3단계: 수동 비상 복구 (Telnet)"]
        M1["1. killall homeshield-daemon\n    watchdog.sh adblock.sh"]
        M2["2. iptables/ip6tables -D\n    모든 DNS 리디렉션 규칙 플러시"]
        M3["3. /var/tmp/hosts.base 복원\n    (폴백: 127.0.0.1 localhost)\n    killall -HUP dnsmasq"]
        M4["4. rm -rf /userconfig/homeshield-*\n    /userconfig/adblock.*\n    /userconfig/watchdog.sh\n    /userconfig/whitelist.txt"]
    end

    %% 4단계 상세
    subgraph L4_Detail["🔵 4단계: 기기 및 스마트 TV 롤백"]
        L4_When["⚡ 시점: 블로트웨어 제거한 TV/기기 패키지가\n의도치 않은 UI 부작용을 일으킬 때"]
        L4_Action1["🤖 자동: sh backups/restore_ip_ts.sh"]
        L4_Action2["💻 CLI: cargo run --release --manifest-path rust/Cargo.toml\n-p homeshield-cli -- device restore --target device_ip"]
        L4_Impact["✅ 영향: 비활성화된 모든 Android 패키지를\n원래 상태로 다시 활성화"]
    end

    %% 연결 관계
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

    %% 스타일 지정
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

**아키텍처 다이어그램은 독립 파일로도 제공됩니다:** [`docs/architecture.mermaid`](docs/architecture.mermaid)

---

## 🛠️ 빠른 시작

### 1. 사전 요구 사항
- **Rust CLI (권장):** 관리 워크스테이션(macOS / Linux / Windows)에 설치된 Rust 툴체인(`cargo`)
- **Python CLI (레거시 호환):** Python 3.9+ (`python3 homeshield.py ...`)
- LAN에서 접근 가능하며 Telnet 또는 Factory Mode 액세스가 가능한 대상 라우터(기본값: `192.168.1.1`)

### 2. 원커맨드 배포
임베디드 Rust 데몬을 라우터에 배포합니다:
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- deploy --ip 192.168.1.1 --engine auto
# 또는 Python 호환성 래퍼 사용:
python3 homeshield.py deploy --ip 192.168.1.1 --engine rust

# 보안이 강화된 ZTE F6107A (PON_6.0 / PON_7.0+) 또는 사용자 지정 Telnet 자격 증명:
# (unlock-config는 기본적으로 RFC1918 화이트리스트 및 0600 권한의 LAN 전용 RemoteAccess=0을 사용하며, WAN 액세스가 필요한 경우에만 --allow-remote-admin 추가)
python3 homeshield.py unlock-config --config config.bin --inspect
python3 homeshield.py unlock-config --config config.bin --serial <GPON_SN> --mac <MAC>
# Payload Type 5가 사용자 지정 ISP 키를 사용하는 경우 명시적 16진수 키 전달(또는 HOMESHIELD_CONFIG_KEY / HOMESHIELD_CONFIG_IV):
python3 homeshield.py unlock-config --config config.bin --key hex:<64-hex> --iv hex:<32-hex>
# 웹 UI(LAN 포트 2~4)를 통해 config_unlocked.bin을 복원한 후:
python3 homeshield.py deploy --ip 192.168.1.1 --no-factory --telnet-user root --telnet-pass admin
# 또는 사용자 지정 Factory Mode 자격 증명 전달(PON_7.0 re_rand= Protocol V3 / 강화된 webFac 활성화 시):
python3 homeshield.py deploy --ip 192.168.1.1 --factory-user <user> --factory-pass <pass>
```
*(HomeShield는 휘발성 RAM에서 자동으로 카나리(Canary) 테스트를 실행합니다. 바이너리가 검증에 실패하면 POSIX 셸 엔진으로 매끄럽게 롤백합니다.)*

### 2a. CI/CD 배포 상태
이 저장소에는 테스트, ARMv7 빌드 아티팩트, 차단 목록 게시 및 제안된 라우터 배포 경로를 위한 GitHub Actions 워크플로가 포함되어 있습니다. **라우터 배포 워크플로는 아직 무인 프로덕션 사용에 대해 검증되지 않았습니다.** 현재 QEMU 테스트는 실패 시 작업을 안정적으로 실패 처리하지 않으며, `skip_canary` 입력은 사용되지 않고, 수동 디스패치 시 릴리스 작업에도 진입합니다.

또한 라우터 배포 작업에는 LAN 내부에 있는 전용 self-hosted runner(`self-hosted`, `linux`, `arm` 레이블), 보호된 GitHub environment 및 `ROUTER_IP`, `ROUTER_FACTORY_USER`, `ROUTER_FACTORY_PASS` 시크릿이 필요합니다. 해당 runner는 신뢰할 수 없는 풀 리퀘스트 코드를 실행해서는 안 됩니다. 워크플로 파일 자체만으로 runner 프로비저닝이나 프로덕션 준비 상태가 보장되는 것은 아닙니다.

정확한 로컬 검사 명령, 워크플로 경계 및 남은 CI/CD 안전장치에 대해서는 [CONTRIBUTING.md](CONTRIBUTING.md)와 [엔지니어링 핸드오프 문서](docs/HANDOFF.md)를 참조하세요. 빌드/테스트 아티팩트 전용으로는 [`rust-daemon.yml`](.github/workflows/rust-daemon.yml)을 사용하세요. 이 워크플로는 라우터에 배포하지 않습니다.

### 3. 실시간 상태 확인
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- status --ip 192.168.1.1
```
*출력 예시:*
```text
Executing 'status' on router 192.168.1.1...
STATUS: ACTIVE
BLOCKED_DOMAINS: 285865
LAST_UPDATE: 2026-11-25 03:06:17
NEXT_UPDATE: IN 0d 23h (autonomous)
ROUTER_AUTONOMY: FULLY_AUTONOMOUS (Rust Daemon PID 10789)
```

### 4. 보호 상태 토글 (Active ⇄ Paused)
네트워크 다운타임, 라우터 재부팅, 연결 끊김 없이 보호 기능을 일시 중지하거나 재개합니다:

<p align="center">
  <img src="docs/images/toggle-feature.png" alt="HomeShield 토글 기능" width="100%" />
</p>

```bash
# 단일 명령으로 상태 전환
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- toggle --ip 192.168.1.1
```

**작동 원리:**
- **원자적 메모리 스왑:** 휘발성 RAM(`/var/tmp`)의 활성 hosts 테이블을 교체하고 `SIGHUP`을 통해 `dnsmasq`에 시그널을 보냅니다. 전환은 전송 중인 패킷을 손실하지 않고 `< 100 ms` 이내에 완료됩니다.
- **데몬 상시 유지:** 백그라운드 자율 감시자(supervisor)와 24시간 업데이트 타이머는 영향을 받지 않고 계속 실행됩니다.
- **즉각적인 진단 검증:** `PAUSED` 상태에서는 차단되었던 쿼리가 실제 업스트림 IP(`142.250.66.110`)로 해석됩니다. `ACTIVE` 상태에서는 175k+ 균형 도메인(552k+ 전체 피드 기준)이 즉시 `0.0.0.0` 및 `::`로 차단됩니다.

### 5. 화이트리스트 관리 및 수명 주기 제어
Rust CLI 또는 Python CLI를 통해 언제든지 사용자 지정 도메인을 화이트리스트에 추가하고 보호 기능을 시작, 일시 중지 또는 확인할 수 있습니다:
```bash
# 활성 화이트리스트 보기
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist list --ip 192.168.1.1
# 또는 Python 사용: python3 homeshield.py whitelist --whitelist-action list

# 도메인 추가
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist add custom-domain.com --ip 192.168.1.1
# 또는 Python 사용: python3 homeshield.py whitelist --whitelist-action add --domain custom-domain.com

# 도메인 제거
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist remove custom-domain.com --ip 192.168.1.1
# 또는 Python 사용: python3 homeshield.py whitelist --whitelist-action remove --domain custom-domain.com

# 명시적 수명 주기 제어 (시작/재개, 중지/일시 중지, 점검)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- stop --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- start --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- check --ip 192.168.1.1
```

### 6. 범용 기기 및 스마트 TV 텔레메트리 방어 (`device` / `tv`)
**Android TV, 스마트폰/태블릿(Xiaomi, Samsung, Huawei, OPPO, Vivo), IP 카메라, 스마트 허브**에서 앱 설치 없이 작동합니다:
```bash
# 1. 라우터 DHCP/ARP에서 TV, 휴대폰, 카메라 및 IoT 기기 탐색 (병렬 프로빙)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device discover --ip 192.168.1.1
# 또는 레거시 별칭: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- tv discover --ip 192.168.1.1

# 2. 대상 기기에 설치된 블로트웨어 및 OEM 텔레메트리 패키지 분석
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device analyze --target 192.168.1.50

# 3. 아무것도 변경하지 않고 블로트웨어 제거 시뮬레이션 (Dry Run)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50 --dry-run

# 4. 안전한 블로트웨어 제거 수행 (JSON 스냅샷 및 독립형 롤백 스크립트 생성)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50

# 5. 언제든지 원래 상태로 복원
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
# 또는 Python 사용: python3 homeshield.py device --tv-action restore --tv-ip 192.168.1.50
```

---

## 🌐 위협 인텔리전스 소스 및 업데이트 수명 주기

HomeShield는 일반 광고, 태국/동남아 사기, 도박 함정 및 스마트 TV, 스마트폰, IoT 카메라, 스마트 스피커, Windows/macOS PC 전반의 네이티브 OEM 텔레메트리를 포괄하는 **29개의 검증된 활성 업스트림 위협 인텔리전스 피드**를 엄선하여 동기화합니다. 모든 목록은 GitHub Actions에서 매일 통합 듀얼 스택 DNS 싱크홀 테이블(`hosts.txt`)로 컴파일되어 GitHub Pages CDN에 게시됩니다.

### 🛡️ 검증된 업스트림 피드 분류 체계 (29개 실시간 피드)

| 카테고리 / 계층 | 업스트림 소스 및 제공처 | 차단 대상 위협 | 업스트림 업데이트 주기 |
| :--- | :--- | :--- | :---: |
| **글로벌 광고 및 추적기 차단** | • [HaGeZi Multi NORMAL](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Ultimate](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Popup Ads](https://github.com/hagezi/dns-blocklists) | 크로스 사이트 광고 네트워크, 팝언더 광고, 텔레메트리 비콘, 공격적 추적기 | 매일 |
| **금융 사기 및 피싱** | • [HaGeZi Fake Domains](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Threat Intelligence Feeds (TIF Mini)](https://github.com/hagezi/dns-blocklists)<br/>• [StevenBlack Fake News & Gambling](https://github.com/StevenBlack/hosts) | 피싱 은행 포털, 가짜 정부 대출 APK, 타이포스쿼팅 도메인, 계정 정보 탈취 | 매일 |
| **태국 및 동남아시아 지역** | • [hostsVN (SEA Ads & Gambling)](https://github.com/bigdargon/hostsVN)<br/>• [Thai Adblock List (PhyschicWinter9)](https://github.com/PhyschicWinter9/thai-adblock-list)<br/>• [AdBlock Thai Filters (Ads & NextDNS/ABP)](https://github.com/Faelayis/AdBlock-Thai-Filters) | 태국 및 동남아 기만적 팝업, 현지 불법 도박 포털, 지역 사기 추적기 | 매일 |
| **도박 및 성인 콘텐츠** | • [HaGeZi Gambling Medium](https://github.com/hagezi/dns-blocklists)<br/>• StevenBlack Gambling Alternates | 불법 온라인 카지노, 도박 슬롯 리디렉션, 약탈적 사행성 게임 광고 | 매일 |
| **범용 IoT, 스마트 TV 및 모바일 OEM** | • HaGeZi Native Samsung, LG webOS & Roku<br/>• HaGeZi Native Xiaomi, Huawei, OPPO/Realme & Vivo<br/>• HaGeZi Native Amazon (Echo/FireTV) & Apple<br/>• HaGeZi Native TikTok Telemetry | 스마트 TV 음성/시청 분석, 스마트폰 OEM 텔레메트리, Alexa/HomePod 및 IoT 비콘 | 매주 / 매일 |
| **Windows 및 데스크톱 텔레메트리** | • [HaGeZi Native Windows & Office](https://github.com/hagezi/dns-blocklists)<br/>• [WindowsSpyBlocker (crazy-max)](https://github.com/crazy-max/WindowsSpyBlocker) | Windows 10/11 진단 데이터 업로드, Microsoft Office 및 Edge 텔레메트리 비콘 | 매주 / 매일 |
| **광고 차단 테스트 모음 호환성** | • [TurtleCute d3host.txt](https://github.com/Turtlecute33/adblocktest)<br/>• TurtleCute d3host.adblock | 독립적인 TurtleCute 130개 엔드포인트 벤치마크 테스트 모음과의 지속적인 동기화 | 매주 |
| **Shadowrocket 및 스트리밍** | • [Johnshall Shadowrocket Ad Rules](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever)<br/>• [h2y Shadowrocket Top 500 Banlist](https://github.com/h2y/Shadowrocket-ADBlock-Rules)<br/>• [Froggeric NoYouTubeAdsDNS](https://github.com/froggeric/DNS-blocklists) | 스트리밍 광고 서버, 아시아 광고 네트워크, 모바일 전면 광고 텔레메트리 | 매주 |
| **우회 방지 및 DoH 유출 방어** | • HaGeZi DoH / VPN / Proxy Bypass<br/>• HomeShield Canary Injections (`use-application-dns.net`, `mask.icloud.com`) | 비인가 암호화 DNS 우회, Firefox DoH 트리거, Apple Private Relay 유출 | 매일 |

### 🔄 업데이트 작동 방식 및 성능 설계 패턴

HomeShield는 정교한 시스템 설계 패턴을 통해 다운타임 제로, 최소 RAM(`408 kB`), 불필요한 Flash 마모 제로로 일일 업데이트를 제공합니다:

```mermaid
graph TD
    %% Tier 0 클라우드 자동화
    subgraph Tier0["☁️ Tier 0 클라우드 자동화 — 매일 23:00 UTC / 06:00 ICT 방콕"]
        GH["🤖 GitHub Actions"]
        Pull["📥 29개 피드 수집\nJoinSet 동시 처리"]
        Dedup["🔄 552k+ 중복 제거\n→ 175k 균형 목록 (60/25/5/5/5)"]
        CDN["🚀 CDN 배포\nGitHub Pages의 hosts.txt"]
        GH --> Pull --> Dedup --> CDN
    end

    %% 일일 HTTP 풀
    CDN -.->|"⬇️ 일일 HTTP 풀 (86400초)"| Supervisor

    %% 광대역 게이트웨이 감시자
    subgraph Supervisor["⚙️ 광대역 게이트웨이 감시자 — Rust 데몬 (설계 패턴 최적화)"]
        Step1["🏗️ 1단계: Builder + Flyweight\nHashSet 300k+ 사전 할당 & Arc-Whitelist — 복제 0회"]
        Step2["🔐 2단계: 무결성 및 FNV-1a\n128 KB 스트리밍 버퍼 델타 검사 → Flash 쓰기 제로"]
        Step3["📊 3단계: Cache-Aside 및 Pool\nO(1) domain_count 사이드카 + 재사용 String 버퍼"]
        Step4["⚡ 4단계: 원자적 메모리 스왑\ndnsmasq로 SIGHUP 전송 — < 100 ms, 패킷 손실 제로"]
        Step1 --> Step2 --> Step3 --> Step4
    end

    %% 스타일 지정
    classDef tier0 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef supervisor fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef step fill:#f5f5f5,stroke:#616161,stroke-width:1px,stroke-dasharray: 5 5,color:#212121

    class Tier0 tier0
    class Supervisor supervisor
    class Step1,Step2,Step3,Step4 step
```

**업데이트 수명 주기 다이어그램은 독립 파일로도 제공됩니다:** [`docs/update-lifecycle.mermaid`](docs/update-lifecycle.mermaid)

---

### 롤백 시퀀스 다이어그램

```mermaid
sequenceDiagram
    participant User as 관리자
    participant CLI as homeshield.py / CLI
    participant Router as 게이트웨이 라우터
    participant TV as 스마트 TV / 기기

    %% 1단계
    User->>CLI: python3 homeshield.py toggle --ip 192.168.1.1
    CLI->>Router: 원자적 스왑 /var/tmp/hosts ← /var/tmp/hosts.base
    CLI->>Router: SIGHUP dnsmasq
    Router-->>User: PAUSED (< 100 ms)

    %% 2단계
    User->>CLI: python3 homeshield.py deploy --engine shell
    CLI->>Router: kill homeshield-daemon
    CLI->>Router: adblock.sh 루프 + watchdog.sh 시작
    Router-->>User: Shell 엔진 활성화 (< 5 s)

    %% 3단계 (CLI)
    User->>CLI: python3 homeshield.py uninstall
    CLI->>Router: 프로세스 종료, iptables 플러시, hosts 복원
    CLI->>Router: rm -rf /userconfig/homeshield-*
    Router-->>User: 공장 초기화 상태 (< 30 s)

    %% 3단계 (수동 Telnet)
    User->>Router: telnet 192.168.1.1
    User->>Router: killall + iptables -D + hosts 복원 + rm -rf
    Router-->>User: 공장 초기화 상태

    %% 4단계
    User->>CLI: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
    CLI->>TV: ADB: pm enable 패키지 복원...
    TV-->>User: 모든 패키지 복원 완료 (< 10 s)
```

### 업데이트 시퀀스 다이어그램

```mermaid
sequenceDiagram
    participant GH as GitHub Actions
    participant CDN as Tier 0 CDN (GitHub Pages)
    participant Daemon as Rust 데몬 (라우터)
    participant DNS as dnsmasq

    GH->>GH: 29개 피드 동시 수집 (JoinSet)
    GH->>GH: 552k+ 중복 제거 → 175k 균형 목록 (60/25/5/5/5)
    GH->>GH: 화이트리스트 적용
    GH->>CDN: GitHub Pages에 hosts.txt 게시

    Daemon->>CDN: 일일 HTTP GET (86400초 간격)
    CDN-->>Daemon: hosts.txt + ETag/Last-Modified

    alt 콘텐츠 변경 없음 (FNV-1a 일치)
        Daemon->>Daemon: Flash 쓰기 생략, dnsmasq 리로드 생략
    else 콘텐츠 변경됨
        Daemon->>Daemon: Builder + Flyweight (HashSet 사전 크기 할당)
        Daemon->>Daemon: 무결성 검사 + FNV-1a 스트리밍 델타
        Daemon->>Daemon: Cache-Aside + Pool (O(1) 사이드카)
        Daemon->>Daemon: /var/tmp/hosts로 원자적 메모리 스왑
        Daemon->>DNS: SIGHUP (리로드 < 100 ms, 패킷 손실 제로)
    end
```

#### 수동으로 업데이트를 트리거하는 방법:
```bash
# Rust CLI 사용:
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- update --ip 192.168.1.1

# Python CLI 사용:
python3 homeshield.py update --ip 192.168.1.1
```

---

## 🔒 설계부터 안전한 구조 (Safe by Design)

HomeShield는 광대역 인터넷 연결에 전혀 지장을 주지 않도록 엄격한 임베디드 안전 원칙을 따릅니다:

| 안전 메커니즘 | 구현 세부 정보 |
| :--- | :--- |
| **Fail-Closed 폴백** | 컴파일된 차단 목록이 손상된 경우 HomeShield는 기존 규칙을 그대로 유지하고 다음 주기에 안전하게 재시도합니다. |
| **RAM 우선 실행** | 바이너리 테스트, 다운로드 및 필터링은 전적으로 휘발성 메모리(`/var/tmp`)에서만 이루어집니다. Flash ROM(`/userconfig/`)은 무결성이 검증된 후에만 접근합니다. |
| **NTP 비동기 가드** | NTP 시간 동기화 전에 라우터가 재부팅되어 시계가 1970년으로 초기화된 경우, 타임스탬프 스래싱을 방지하기 위해 시계가 동기화될 때까지 업데이트를 지연합니다. |
| **제로 터치 TV 보호** | 통신사 셋톱박스와 스트리밍 미디어 기기를 자동으로 감지하고 보존하여 실시간 TV 스트림이나 OTT 권한이 손상되지 않도록 합니다. |

### 🔄 다단계 페일세이프 롤백 전략
모든 배포 및 구성 변경은 자동화된 4단계 복구 계층 구조로 보호됩니다:

| 롤백 단계 | 복구 트리거 | 명령 / 조치 | 복구 시간 |
| :---: | :--- | :--- | :---: |
| **1단계** | 오탐 차단 또는 광고 포함 스트리밍 시청 | `python3 homeshield.py toggle` | **< 100 ms** |
| **2단계** | 아키텍처 / 바이너리 패닉 | `python3 homeshield.py deploy --engine shell` | **< 5 s** |
| **3단계** | 게이트웨이 유지보수 / 완전 제거 | `python3 homeshield.py uninstall` | **< 30 s** |
| **4단계** | 스마트 TV 블로트웨어 제거 복원 | `python3 homeshield.py tv --tv-action restore --tv-ip <tv_ip>` | **< 10 s** |

📖 *포괄적인 인시던트 대응 런북 및 수동 비상 절차는 전체 [운영 플레이북 및 롤백 계획](docs/PLAYBOOK.md)을 참조하세요.*

---

## 📡 지원 하드웨어 및 네트워크 인프라

HomeShield는 **광 네트워크 단말기(ONT / ONU)**, **OpenWrt 및 커뮤니티 게이트웨이**, **컨슈머 및 프로슈머 Wi-Fi 라우터**, **관리형 레이어 3 / 액세스 스위치**의 네 가지 주요 하드웨어 범주에 걸친 임베디드 네트워크 장치를 지원합니다.

### 1. 광 네트워크 단말기 및 모뎀 (GPON / EPON / XGS-PON)
| 제조사 및 시리즈 | 칩셋 및 아키텍처 | 런타임 환경 | 호환성 | 배포 참고 사항 |
| :--- | :--- | :--- | :---: | :--- |
| **ZTE ZXHN F6107A** | ARMv7 Cortex-A9 Dual-Core (ZXIC) | Embedded Linux / BusyBox / dnsmasq | 🟢 **등급 S (10/10)** | 기준 테스트베드 (`PON_2.0` 원클릭 직접 배포; `PON_6.0`은 `unlock-config` 사용; `PON_7.0+` `re_rand=` Protocol V3 감지 및 Payload Type 4/5 스캐폴딩은 오프라인 시뮬레이터로 검증됨 — 실제 `PON_7.0` `config.bin` 샘플은 대기 중이거나 `--factory-user`/`--factory-pass` / 브리지 모드 사용) |
| **ZTE ZXHN F680 / F670L** | ARMv7 Cortex-A9 Dual-Core | Embedded Linux / BusyBox / dnsmasq | 🟢 **등급 S (10/10)** | Factory Mode Telnet 핸드셰이크 기본 지원 |
| **ZTE ZXHN F6600 / F6600P** | ARMv7 / ARMv8 (32비트 호환 모드) | Wi-Fi 6 AX3000 Embedded Linux | 🟢 **등급 A (9/10)** | 고처리량 게이트웨이; 네이티브 데몬 및 셸 폴백 |
| **Huawei EchoLife HG8145V5 / EG8145V5** | HiSilicon SD5115 ARMv7-A | Huawei V5 Embedded Linux | 🟡 **등급 B+ (8/10)** | ONT 유지보수 유틸리티를 통한 Telnet 잠금 해제 필요 |
| **FiberHome HG6821M / HG6245D** | ARMv7 / MIPS32 | BusyBox / dnsmasq | 🟢 **등급 A- (8.5/10)** | 범용 POSIX 셸 폴백 엔진을 통해 지원 |
| **Nokia / Alcatel-Lucent G-240W-C / G-2425G-A** | Broadcom ARMv7-A / MIPS | Broadcom Linux Gateway | 🟡 **등급 B (7.5/10)** | Broadcom ONT 셸; POSIX 엔진을 통해 지원 |

### 2. OpenWrt 및 커뮤니티 임베디드 게이트웨이
| 하드웨어 플랫폼 | 칩셋 및 아키텍처 | 펌웨어 / OS | 호환성 | 배포 참고 사항 |
| :--- | :--- | :--- | :---: | :--- |
| **GL.iNet GL-MT3000 (Beryl AX) / GL-AXT1800** | MediaTek MT7981 / Qualcomm IPQ6000 | OpenWrt 21.02 / 23.05 | 🟢 **등급 S+ (10/10)** | 네이티브 musl Rust 바이너리, opkg 패키지 관리자, 완전한 SSH root 지원 |
| **FriendlyElec NanoPi R2S / R4S / R5S / R6S** | Rockchip RK3328 / RK3399 / RK3568 | OpenWrt / FriendlyWrt / DietPi | 🟢 **등급 S+ (10/10)** | 멀티 기가비트 듀얼/트리플 포트 게이트웨이; 초고속 DNS 싱크홀 처리 |
| **Raspberry Pi 3B / 4B / CM4 Router Boards** | Broadcom BCM2837 / BCM2711 | OpenWrt / Debian ARM | 🟢 **등급 S+ (10/10)** | 완전한 네이티브 지원; 부하 없이 수백만 건의 쿼리 처리 |

### 3. 컨슈머 및 프로슈머 Wi-Fi 라우터
| 제조사 및 모델 시리즈 | 아키텍처 | 펌웨어 / OS | 호환성 | 배포 참고 사항 |
| :--- | :--- | :--- | :---: | :--- |
| **ASUS RT-AX88U / RT-AX86U / RT-AC86U** | Broadcom BCM4906 / BCM4908 (ARMv8/v7) | Asuswrt-Merlin | 🟢 **등급 S+ (10/10)** | 네이티브 `dnsmasq.postconf` 통합, JFFS 파티션 영구 저장 |
| **Ubiquiti EdgeRouter X (ER-X) / ER-4** | MediaTek MT7621 / Cavium Octeon | EdgeOS (Debian 기반) | 🟢 **등급 A (9/10)** | 범용 POSIX 셸 엔진; iptables NAT 리디렉션 |
| **MikroTik hEX / hAP ac² / hAP ax² / RB5009** | ARM32 / ARM64 / MMIPS | RouterOS v7.x / Container | 🟢 **등급 A- (8.5/10)** | RouterOS Container 패키지 또는 레이어 3 DNS 리디렉션을 통해 실행 |
| **Linksys WRT3200ACM / Netgear R7000 / R7800** | Marvell Armada 385 / Broadcom / Qualcomm | OpenWrt / DD-WRT | 🟢 **등급 S (10/10)** | Broadcom/Marvell ARMv7 코어; 네이티브 실행 |

### 4. 관리형 레이어 3 및 액세스 스위치 (엔터프라이즈 / 멀티 VLAN)
HomeShield는 세 가지 표준 네트워크 배포 토폴로지를 통해 관리형 스위치 환경에 매끄럽게 통합됩니다:

| 스위치 시리즈 | 지원 기능 | 통합 방식 | 배포 토폴로지 |
| :--- | :--- | :--- | :--- |
| **Cisco Catalyst 3560 / 3750 / 3850 / 9200** | L3 Routing, Port ACLs, PBR | **정책 기반 라우팅(PBR)** | 모든 VLAN 간 UDP/TCP `port 53` 트래픽을 HomeShield 게이트웨이 IP로 직접 리디렉션 |
| **Aruba CX 6100 / 6200 / 2930F** | DHCP Snooping, Option 6, ACLs | **DHCP Option 6 및 L3 라우팅** | 스위치가 모든 액세스 VLAN에 기본 DNS 서버로 HomeShield IP를 배포 |
| **MikroTik CRS3xx / Cloud Router Switch** | RouterOS L3 HW 오프로딩 | **L3 HW 리디렉션 / 브리지 NAT** | 10G/1G 스위치 포트 전반에서 와이어 속도로 하드웨어 오프로드된 DNS 리디렉션 수행 |
| **Edgecore / Ubiquiti UniFi Pro Switches** | 802.1Q VLANs, DHCP Relay | **DHCP Relay / Option 6** | 중앙 집중식 DNS 광고/텔레메트리 차단을 적용하여 IoT, 게스트 및 오피스 VLAN을 격리 |

---

## 💻 개발자 및 기여 안내

커뮤니티의 기여, 추가 OEM TV 필터 및 하드웨어 포팅을 환영합니다!

### 로컬 개발 및 검증
```bash
# 1. 전체 Python 및 Rust 테스트 모음 + POSIX 셸 구문/린트 검사 실행
python3 -m pytest tests/ -v
cargo test --manifest-path rust/Cargo.toml --workspace
sh -n scripts/adblock.sh && sh -n scripts/watchdog.sh && shellcheck -s sh scripts/adblock.sh scripts/watchdog.sh

# 2. 엄격한 Rust 포맷팅 및 정적 분석 (clippy 경고 0개)
cd rust && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings

# 3. 선택적 ARMv7 크로스 빌드 (Docker 또는 Zig + cargo-zigbuild 필요)
bash rust/build-armv7.sh
```

풀 리퀘스트를 제출하기 전에 CI와 일치하는 테스트 명령 및 ARMv7 워크플로 세부 정보를 위해 [기여 가이드라인](CONTRIBUTING.md)과 [보안 정책](SECURITY.md)을 검토하세요.

---

## 📜 개인정보 보호 및 보안

- **100% 프라이빗:** HomeShield는 오직 사용자의 LAN 내부에서만 작동합니다. DNS 쿼리, 기기 텔레메트리 또는 브라우징 기록은 절대 로깅되거나 라우터 외부로 전송되지 않습니다.
- **클라우드 백엔드 제로:** 클라우드 컴파일은 GitHub Actions를 통해 공개적이고 투명하게 실행됩니다.
- 자세한 내용은 [PRIVACY.md](PRIVACY.md) 및 [SECURITY.md](SECURITY.md)를 참조하세요.

---

## ⚖️ 크레딧 및 라이선스

- 위협 피드 및 광고 차단 목록은 [HaGeZi Multi Blocklists](https://github.com/hagezi/dns-blocklists)와 [StevenBlack Hosts](https://github.com/StevenBlack/hosts)의 데이터로 구동됩니다.
- 스마트 TV 패키지 분석은 Udhay Kumar Bala의 [CleanYourTV](https://github.com/udhaykumarbala/cleanyourtv-app)에서 영감을 받았습니다.
- [MIT 라이선스](LICENSE)에 따라 배포됩니다.

## 🧪 Adblock TurtleCute 사이트 상태

- **루트 도메인(Apex domain)** `https://adblock.turtlecute.org/`는 GitHub Pages를 통해 정상적으로 해석됩니다(HTTP 200).
- **WWW 서브도메인** `https://www.adblock.turtlecute.org/`는 DNS 레코드가 없어 `ERR_NAME_NOT_RESOLVED` 오류가 발생합니다.
- 조사 결과는 위의 검증 참고 사항에 기록되어 있습니다.

이 섹션에서는 검증 단계에서 사용된 TurtleCute 테스트 모음의 현재 접근 가능 상태를 설명합니다.
