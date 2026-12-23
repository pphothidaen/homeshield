<div align="center">

<img src="docs/images/banner-3-steps.png" alt="Biểu ngữ HomeShield" width="100%" />

# 🛡️ HomeShield
### Lá chắn mạng biên tự động & Cổng chống lừa đảo cho mạng gia đình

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
  <b>Bảo vệ toàn bộ hệ thống mạng trước tội phạm lừa đảo tài chính, file APK cho vay giả mạo, quảng cáo độc hại (malvertising), bẫy cờ bạc và phần mềm gián điệp trên Smart TV — chạy trực tiếp ngay trên router băng thông rộng tiêu chuẩn mà không cần thêm phần cứng.</b>
</p>

[Tại sao chọn HomeShield?](#-đại-dịch-tội-phạm-mạng-hiện-đại-tại-sao-trình-chặn-quảng-cáo-trên-trình-duyệt-thất-bại) • [4 Trụ cột Bảo mật](#-4-trụ-cột-bảo-mật-cốt-lõi) • [So sánh](#-so-sánh-toàn-diện-homeshield-và-các-giải-pháp-khác) • [Trước & Sau (97%)](#-kiểm-chứng-thực-tế-trước--sau) • [Kiến trúc](#-kiến-trúc) • [Bắt đầu nhanh](#-bắt-đầu-nhanh) • [Nguồn danh sách chặn & Cập nhật](#-nguồn-tình-báo-mối-đe-dọa--vòng-đời-cập-nhật) • [Sổ tay vận hành & Khôi phục](docs/PLAYBOOK.md) • [Câu hỏi thường gặp](docs/FAQ.md) • [Phụ lục](docs/APPENDIX.md)

<p align="center">
  🌐 <b>Ngôn ngữ / Languages / 语言 / ภาษา:</b> <a href="README.md">English</a> | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.ko.md">한국어 (Korean)</a> | <a href="README.id.md">Bahasa Indonesia</a> | <a href="README.ms.md">Bahasa Melayu</a> | Tiếng Việt (Vietnamese) | <a href="README.hi.md">हिन्दी (Hindi)</a> | <a href="README.ar.md">العربية (Arabic)</a> | <a href="README.ru.md">Русский (Russian)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.es.md">Español (Spanish)</a> | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a> | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a>
</p>

</div>

---

> [!TIP]
> ### ✨ Điểm nổi bật — Phiên bản mới nhất `v1.6.1` ([CHANGELOG](CHANGELOG.md))
> * **Hộp đen Router Before+After chống mất điện (`v1.6.0`):** Lưu trạng thái thô trước tự sửa lỗi (`/userconfig/hs-blackbox`, 3 bản đầy đủ + 5 lịch sử `<= 16 KB` Flash) và niêm phong `AFTER` + `DIFF` sau khi tắt/bật nguồn thủ công hoặc tự hồi phục, kèm sao lưu Axiom Cloud `OPEN`+`COMPLETE` tức thì, `ROUTER_HEARTBEAT`, `homeshield blackbox` trên Mac và `homeshield monitor`.
> * **Không cần Flash ROM — An toàn tuyệt đối với Firmware gốc:** Chạy trực tiếp trên firmware gốc của nhà mạng trong RAM (`/var/tmp`) với các tệp được cô lập trong `/userconfig/` (không bao giờ can thiệp vào phân vùng hệ điều hành); gỡ cài đặt về trạng thái xuất xưởng chỉ trong **< 30 giây** (`PON_6.0` sử dụng tính năng khôi phục `config.bin` tiêu chuẩn trên giao diện Web UI — xem [FAQ](docs/FAQ.md)).
> * **Gói tối ưu hiệu năng Router độc lập (`v1.5.x` — Đã kiểm chứng thực tế trên ZTE F6107A):** Danh sách Hosts đóng gói Dual-Stack (`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, chống rò rỉ IPv6 AAAA) + `hosts-balanced.txt` (hồ sơ cân bằng 175k tên miền từ hơn 552.000 nguồn đầy đủ) + Tự động thu hồi bộ nhớ Heap cho `dnsmasq` (`48 MB`) + Tinh chỉnh Kernel VM (`min_free_kbytes=4096`, `vfs_cache_pressure=150`) giúp giảm RSS của `dnsmasq` từ **77.7 -> 22.9 MB (-71%)**, mức dùng tmpfs `/var` từ **59% -> 13% (-79%)**, bộ nhớ Flash `/userconfig` từ **77% -> 33% (-57%)**, và tăng `MemAvailable` từ **24.7 -> 97.1 MB (+3.9×)**.
> * **Hạn mức mối đe dọa theo kết quả 60/25/5/5/5 & DNS Bảo mật Lớp 2:** Đảm bảo bảo vệ ưu tiên theo mức độ nghiêm trọng — P0 Lừa đảo & Cờ bạc Thái Lan/Đông Nam Á (60%), P1 Mã độc/Lừa đảo giả mạo (25%), P2 Telemetry trên Smart TV/IoT (5%), P3 Chống vượt rào DoH/VPN (5%), P4 Quảng cáo đồng thuận cao (5%) + nén tên miền phụ + tùy chọn bật DNS Bảo mật Lớp 2 (`1.1.1.2` + `9.9.9.9` kèm dự phòng ISP, đã xác minh trên AIS Playbox).
> * **Khả năng quan sát Router độc lập 100% & Phục hồi chuyển tiếp LAN độc lập:** Gửi sự cố trực tiếp từ Router -> Axiom Cloud không tốn chi phí ROM (daemon Rust RSS `560 KB` so với mức nền lõi `408 kB`, hao mòn Flash `0 B`, `TLS_VERIFY=auto`, đã xác minh E2E HTTP 200) + Trình giám sát LAN 24/7 bằng Rust gốc (`8.6 MB` RSS) + Đã kiểm thử hỗn loạn (Chaos-tested) tự phục hồi `ip_forward=0 -> 1` trong **53.36s** (độc lập với WAN) & khôi phục trực tiếp ZTE Deceive DNAT không cần khởi động lại.
> * **Phát hành ARMv7 và Triển khai Router an toàn hơn / Bảo mật & Quản trị Phát hành:** Mọi tệp nhị phân phát hành ARMv7 (`statically linked musl`) đều được ký bằng **chữ ký không khóa Cosign** (Sigstore) và **nguồn gốc bản dựng SLSA Level 3**, loại bỏ mật khẩu dự phòng `admin` mã hóa cứng của router, áp dụng quy trình quyền tối thiểu và cổng phê duyệt Canary bắt buộc (không khuyến nghị tự động triển khai lên router qua CI mà không có giám sát).
> * **Tương thích PON 7.0 & Bản dịch Điểm nổi bật Phát hành:** Bổ sung Giao thức Chế độ Nhà máy V3 (`re_rand=`), trình mô phỏng HTTP ngoại tuyến, khớp dấu nhắc BusyBox và chẩn đoán mã hóa rõ ràng hơn (**vẫn đang chờ xác thực trên phần cứng PON 7.0 vật lý**). Tất cả 16 tệp README đều được đồng bộ với `CHANGELOG.md`.

| Chỉ số (ZTE F6107A) | v1.2.0 | v1.5.5 | Cải thiện |
| :--- | :---: | :---: | :---: |
| **RAM `dnsmasq` (RSS)** | 77.7 MB | **22.9 MB** | **-71%** |
| **Mức dùng tmpfs `/var`** | 59% | **13%** | **-79%** |
| **Bộ nhớ Flash `/userconfig`** | 77% | **33%** | **-57%** |
| **`MemAvailable` (RAM trống)** | 24.7 MB | **97.1 MB** | **+3.9×** |

<p align="center">
  <img src="docs/images/poster_en_v155.jpg" alt="Áp phích Nâng cấp Hiệu năng HomeShield v1.5.5" width="520" />
</p>

---

## 🛑 Đại dịch tội phạm mạng hiện đại: Tại sao trình chặn quảng cáo trên trình duyệt thất bại

Trước đây, trình chặn quảng cáo chỉ đơn thuần là tiện ích giúp giao diện gọn gàng hơn. Ngày nay, quảng cáo lừa đảo và tên miền độc hại đã biến thành **những vũ khí tội phạm mạng tài chính tinh vi**:

> ### ⚠️ Mối đe dọa nhắm vào gia đình & người cao tuổi
> * **APK Chính phủ & Ngân hàng giả mạo:** Kẻ lừa đảo mua các vị trí quảng cáo giá rẻ trên các mạng quảng cáo phổ thông và mạng xã hội, giả mạo cơ quan đất đai nhà nước, công ty điện lực hoặc các gói vay ngân hàng lãi suất thấp. Chỉ một cú chạm nhầm sẽ lừa nạn nhân tải về các tệp APK đánh cắp thông tin đăng nhập hoặc chiếm quyền điều khiển từ xa.
> * **Điểm mù Webview trong ứng dụng:** Hàng triệu người dùng mở các liên kết độc hại trực tiếp bên trong **webview của LINE, Facebook, Messenger và TikTok**. Các tiện ích mở rộng trình duyệt như uBlock Origin **không thể chạy** bên trong những ứng dụng này.
> * **Smart TV & IoT như những gián điệp không được giám sát:** Smart TV, thiết bị phát trực tuyến giá rẻ và camera an ninh IoT liên tục gửi dữ liệu phân tích hành vi hoặc đối mặt nguy cơ bị chiếm quyền biến thành mạng botnet. Bạn không thể cài phần mềm diệt virus lên Smart TV.
> * **Trẻ em & Bẫy cờ bạc:** Các trang xem hoạt hình, anime và chơi game trực tuyến đầy rẫy các cửa sổ bật lên lừa đảo, chuyển hướng trẻ em đến các trang cờ bạc trực tuyến, slot và nội dung người lớn.

### 🛡️ HomeShield: Tuyến phòng thủ đầu tiên của bạn
**HomeShield** giải quyết tận gốc đại dịch này bằng cách biến các cổng mạng gia đình và router băng thông rộng thông thường thành một **Lá chắn mạng DNS Lớp 7** không thể vượt qua. Nó chặn đứng và loại bỏ lưu lượng nguy hiểm cho mọi điện thoại thông minh, máy tính bảng, máy tính và Smart TV trong nhà bạn trước khi các gói tin độc hại kịp chạm tới màn hình của gia đình.

---

## 🏛️ 4 Trụ cột Bảo mật Cốt lõi

<p align="center">
  <img src="docs/images/security-pillars.png" alt="4 Trụ cột Bảo mật Cốt lõi của HomeShield" width="100%" />
</p>

<table width="100%">
  <tr>
    <td width="50%" valign="top">
      <h3>1. 🛑 Chống lừa đảo & Phòng vệ Tội phạm mạng Tài chính</h3>
      <ul>
        <li><b>Cổng Ngân hàng & Chính phủ giả mạo:</b> Chặn đứng (sinkhole) các tên miền giả dạng trang lừa đảo (phishing) và tên miền đánh tráo ký tự (typosquatting) bắt chước cơ quan chính thức.</li>
        <li><b>Lá chắn Quảng cáo độc hại (Malvertising):</b> Vô hiệu hóa các mạng quảng cáo lừa đảo phát tán tệp APK Android độc hại và công cụ thu thập mật khẩu.</li>
        <li><b>Ngắt kết nối Zero-Hop:</b> Phân giải tên miền độc hại về <code>0.0.0.0</code> & <code>::</code> ngay lập tức, chấm dứt kết nối trong &lt; 0.1 ms mà không gây độ trễ chờ (timeout).</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>2. 🔞 Bảo vệ Gia đình & Trẻ em</h3>
      <ul>
        <li><b>Trình chặn bẫy Cờ bạc & Slot:</b> Loại bỏ các quảng cáo pop-under xâm nhập, biểu ngữ sòng bạc slot và các mạng lưới cờ bạc lừa đảo.</li>
        <li><b>Duyệt web an toàn trên mọi thiết bị:</b> Hoạt động tự động trên toàn bộ thiết bị cá nhân, Wi-Fi khách và máy chơi game mà không cần cấu hình từng máy khách.</li>
        <li><b>Đảm bảo bảo vệ người cao tuổi:</b> Ông bà và cha mẹ khi lướt LINE hoặc Facebook được bảo vệ liền mạch mà không cần cài đặt gì thêm.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>3. 📱 Lá chắn Quyền riêng tư IoT & Thiết bị Phổ quát</h3>
      <ul>
        <li><b>Tích hợp CleanYourTV & Thiết bị Android:</b> Vô hiệu hóa telemetry xâm nhập từ nhà sản xuất (OEM) và quảng cáo tài trợ trên Android/Google TV, điện thoại thông minh (Xiaomi, Huawei, OPPO, Samsung) và thiết bị phát qua Wi-Fi mà không cần cài ứng dụng lên thiết bị.</li>
        <li><b>Chặn Telemetry Camera IP & Loa thông minh:</b> Ngăn các thiết bị Reolink, Dahua, Hikvision, Amazon Echo, Google Nest và Tuya rò rỉ dữ liệu hành vi về máy chủ đám mây.</li>
        <li><b>Lá chắn Telemetry PC Windows/macOS:</b> Chặn các điểm cuối telemetry của hệ điều hành Microsoft và Apple ở tầng DNS, bảo vệ toàn bộ PC và Mac trong mạng LAN mà không cần phần mềm máy khách.</li>
        <li><b>Phá vỡ C2 & Botnet:</b> Ngăn chặn các thiết bị IoT và camera bị xâm nhập gửi tín hiệu kết nối (beaconing) về máy chủ Điều khiển & Ra lệnh (C2).</li>
        <li><b>An toàn cho Đầu thu Nhà mạng (Set-Top Box):</b> Tự động nhận diện và giữ nguyên hoạt động cho các đầu thu IPTV của nhà mạng nhằm đảm bảo không gián đoạn các kênh phát sóng hợp pháp.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>4. ⚡ Lợi thế Không phần cứng, Không chi phí</h3>
      <ul>
        <li><b>Không cần Raspberry Pi:</b> Chạy trực tiếp trên router băng thông rộng sẵn có của bạn (tiết kiệm hơn $80 tiền phần cứng và chi phí điện năng định kỳ).</li>
        <li><b>Rust siêu nhẹ:</b> Chỉ tiêu thụ <code>408 kB RAM (VmRSS)</code> trên router ARMv7 lõi kép — không gây tăng đột biến CPU hay giật lag mạng.</li>
        <li><b>Không hao mòn Flash (NAND):</b> Sử dụng hàm băm kiểm tra luồng FNV-1a 64-bit để bỏ qua các lần ghi thừa vào bộ nhớ Flash của router.</li>
      </ul>
    </td>
  </tr>
</table>

---

## 📊 So sánh Toàn diện: HomeShield và Các Giải pháp Khác

| Tính năng / Khả năng | HomeShield (Cổng mạng) | Pi-hole / AdGuard Home | Tiện ích trình duyệt (uBlock) | Gói "Safe Net" trả phí của ISP |
| :--- | :---: | :---: | :---: | :---: |
| **Chi phí phần cứng bổ sung** | **$0 (Router sẵn có)** | ❌ $60–$100 (Raspberry Pi) | $0 | $0 |
| **Phí thuê bao hàng tháng** | **$0 (Miễn phí & Mã nguồn mở)** | $0 | $0 | ❌ $2–$5 / Tháng |
| **Bảo vệ Smart TV & IoT** | **Có — Mọi thiết bị Android** | Có | ❌ Bất khả thi | Hạn chế |
| **Bảo vệ Webview LINE/Facebook** | **Có (Toàn mạng)** | Có | ❌ Thất bại trong ứng dụng | Một phần |
| **Chống vượt rào ở mức phần cứng** | **Có (iptables/ip6tables)** | ❌ Cần quy tắc trên router | ❌ Không kiểm soát được thiết bị | ❌ Dễ dàng vượt qua |
| **Riêng tư & Không ghi nhật ký DNS** | **Riêng tư 100% trong LAN** | Riêng tư 100% | Riêng tư 100% | ❌ Bán siêu dữ liệu DNS |
| **Dấu chân bộ nhớ (RAM)** | **408 kB (Rust Daemon)** | 50–150 MB | 100–300 MB / Tab | Quản lý trên đám mây |
| **Điểm lỗi đơn (SPOF)** | **Tự khôi phục về Shell** | ❌ Hỏng thẻ SD = Mất mạng | Chỉ lỗi ứng dụng | Mất kết nối từ ISP |

---

## ⚡ Cách thức hoạt động

HomeShield vận hành theo ba giai đoạn tự động đạt chuẩn nhà mạng:

<table align="center" width="100%">
  <tr>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-1-deploy.png" alt="Bước 1: Triển khai bằng một lệnh" width="100%" /><br/>
      <b>1. Triển khai bằng một lệnh</b><br/>
      <sub>Triển khai daemon Rust ARMv7 soft-float tĩnh (<code>445 KB</code>) vào RAM router, xác minh sức khỏe ABI bằng kiểm tra canary và lưu bền vững vào Flash.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-2-autonomous.png" alt="Bước 2: Đồng bộ mối đe dọa tự động" width="100%" /><br/>
      <b>2. Đồng bộ mối đe dọa tự động</b><br/>
      <sub>Đồng bộ hàng ngày với CDN Tier 0 bằng kiểm tra sai khác FNV-1a 64-bit không gây hao mòn Flash. Tự phục hồi trong &lt;5s nếu firmware cổng mạng ghi đè <code>/var/tmp/hosts</code>.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-3-toggle.png" alt="Bước 3: Chuyển đổi tức thì" width="100%" /><br/>
      <b>3. Công tắc chuyển đổi tức thì</b><br/>
      <sub>Chuyển đổi qua lại giữa <code>ACTIVE</code> và <code>PAUSED</code> chỉ bằng một lệnh để kiểm thử chẩn đoán hoặc xem luồng phát có hỗ trợ quảng cáo mà không cần khởi động lại.</sub>
    </td>
  </tr>
</table>

---

## 📊 Kiểm chứng Thực tế: Trước & Sau

Kiểm thử trực tiếp trên bộ công cụ độc lập [TurtleCute Ad Blocker Test suite](https://adblock.turtlecute.org/) (130 máy chủ quảng cáo, trình theo dõi phân tích, điểm cuối telemetry và cửa sổ bật lên) bằng tính năng **Toggle** dưới tự động hóa trình duyệt Chrome qua Kapture MCP (chụp lại ngày 2026-11-26 trên thiết bị ZTE F6107A):

<p align="center">
  <img src="docs/images/verification-score.png" alt="Điểm kiểm chứng HomeShield trên TurtleCute" width="100%" />
</p>

<table align="center" width="100%">
  <tr>
    <th align="center" width="50%">❌ TRƯỚC (PAUSED / Chưa bảo vệ)</th>
    <th align="center" width="50%">✅ SAU (ACTIVE / Đã bật HomeShield)</th>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/before-pause.png" alt="Trước khi bật HomeShield: Chặn 8, Điểm 6%" width="100%" /><br/>
      <b>Điểm: 6% (Chặn 8 / 130)</b><br/>
      <sub>Hơn 122 trình theo dõi quảng cáo, lệnh gọi telemetry OEM và đèn hiệu phân tích bị rò rỉ trực tiếp ra ngoài mạng.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/after-active.png" alt="Sau khi bật HomeShield: Chặn 126, Điểm 97%" width="100%" /><br/>
      <b>Điểm: 97% (Chặn 126 / 130)</b><br/>
      <sub><b>126 tên miền quảng cáo & theo dõi bị chặn đứng tại router (chỉ 4 mục chưa bị chặn)</b>. 4 mục còn lại là các bài kiểm thử chỉ tồn tại ở phía trình duyệt (2 khung giữ chỗ quảng cáo giao diện + 2 tập lệnh bên thứ nhất <code>ads.js</code>/<code>pagead.js</code>) mà bộ lọc DNS không thể nhìn thấy.</sub>
    </td>
  </tr>
</table>

> [!NOTE]
> **Tại sao 97% là mức trần có thể đạt được ở tầng DNS mạng:** Bộ lọc sinkhole DNS hoạt động ở Lớp 7 phân giải tên miền. Các thành phần không bị chặn trong bộ kiểm thử là các quy tắc ẩn phần tử CSS giao diện và mã nhúng JavaScript nội trang, vốn chỉ có thể bị ẩn bởi tiện ích trình duyệt như uBlock Origin. Mọi yêu cầu quảng cáo ở cấp độ mạng đều đã bị chặn tại `0.0.0.0` với **độ trễ bằng không**.

> [!TIP]
> **Đồng bộ mối đe dọa tự động mỗi 24h với TurtleCute:** Các [danh sách chặn TurtleCute](https://github.com/Turtlecute33/adblocktest) chính thức (`d3host.txt` & `d3host.adblock`) được tích hợp trực tiếp vào chu trình dựng CDN Tier 0 hàng ngày của HomeShield (`.github/workflows/compile-blocklist.yml`) và cấu hình dự phòng trên router (`config/adblock.conf`), đảm bảo đồng bộ liên tục và không suy giảm hiệu quả trước các điểm cuối kiểm thử.

---

## 🏛️ Kiến trúc

HomeShield áp dụng **Kiến trúc Biên Tách rời, Không bước nhảy (Decoupled, Zero-Hop Edge Architecture)**. Router đảm nhiệm việc chặn lọc DNS toàn mạng với độ trễ zero-hop, trong khi việc dọn dẹp ứng dụng rác trên Smart TV chạy như một tiện ích đồng hành độc lập qua LAN ADB.

```mermaid
graph TD
    subgraph Tier0["☁️ Biên Đám mây Tier 0 — GitHub Actions Hàng ngày"]
        T0A["📥 Kéo 29 nguồn trực tiếp
Quảng cáo / Lừa đảo / Thái-ĐNA / IoT / PC"]
        T0B["🔄 Khử trùng lặp 552.000+ → 175k cân bằng
Hạn mức 60/25/5/5/5 + Đóng gói Subdomain"]
        T0C["🚀 Xuất bản CDN (hosts-balanced.txt)
🔐 ARMv7 musl: Cosign + SLSA L3"]
        T0A --> T0B --> T0C
    end
    Tier0 -.->|"⬇️ Kéo HTTP hàng ngày (86400s)"| Router
    subgraph Router["🌐 Router ISP gốc — Không Flash ROM (ZTE · Huawei · ASUS · OpenWrt / ARMv7)"]
        subgraph Daemon["⚙️ homeshield-daemon (/var/tmp + /userconfig/)"]
            D1["🦀 408–560 kB VmRSS Rust
0 B Hao mòn Flash (FNV-1a Delta)"]
            D2["🩹 Tự phục hồi: ip_forward=0→1 (53.36s)
& ZTE Deceive DNAT (Không khởi động lại)"]
            D3["⚡ Tự thu hồi Heap (48 MB)
& Tinh chỉnh Kernel VM"]
        end
        subgraph IPTables["🔒 Chống vượt rào iptables & ip6tables"]
            IP4["IPv4: NAT REDIRECT
UDP/TCP 53 → dnsmasq"]
            IP6["IPv6: FORWARD REJECT
cổng 53 / 853 (Chống DoT)"]
        end
        subgraph Dnsmasq["🛡️ dnsmasq Đóng gói Dual-Stack (9/dòng, 22.9 MB RSS)"]
            DS1["🚫 Bị chặn → 0.0.0.0 & ::
Không rò rỉ IPv6 AAAA"]
            DS2["✅ Cho phép → Tùy chọn DNS Lớp 2
1.1.1.2 + 9.9.9.9 (Dự phòng ISP)"]
        end
    end
    subgraph Obs["📡 Quan sát Độc lập & DVR"]
        AX["☁️ Trình gửi trực tiếp Axiom Cloud
(TLS_VERIFY=auto, 0 B Flash)"]
        MON["🖥️ Trình giám sát LAN 24/7 Rust gốc
(8.6 MB RSS, Tùy chọn)"]
    end
    subgraph Clients["📱 Thiết bị LAN được bảo vệ"]
        Mobile["💻 Di động & PC
iOS · Android · Mac · Windows"]
        SmartTV["📺 Smart TV / IoT / IPTV
Chặn Telemetry · An toàn AIS Playbox"]
    end
    Daemon -->|"🔐 Chống vượt rào"| IPTables
    IPTables -->|"↩️ Chuyển hướng DNS"| Dnsmasq
    Dnsmasq -->|"Sinkhole / Chuyển tiếp"| Mobile
    Dnsmasq -->|"Sinkhole / Chuyển tiếp"| SmartTV
    Daemon -.->|"📤 Sự cố DVR"| AX
    MON -.->|"🔍 Thăm dò LAN"| Router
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
    %% Tổng quan phân cấp khôi phục
    subgraph Rollback["🔄 Hệ thống phân cấp khôi phục 4 tầng của HomeShield"]
        L1["🟢 Tầng 1: Khôi phục mềm (Toggle)\nTạm dừng tức thì — < 100 ms"]
        L2["🟡 Tầng 2: Chuyển đổi Engine (Rust → Shell)\nDự phòng không gián đoạn — < 5 s"]
        L3["🔴 Tầng 3: Hoàn nguyên toàn bộ Cổng mạng\nGỡ sạch & về mặc định xuất xưởng — < 30 s"]
        L4["🔵 Tầng 4: Khôi phục Smart TV\nKhôi phục ADB 1 cú nhấp — < 10 s"]
    end

    %% Chi tiết Tầng 1
    subgraph L1_Detail["🟢 Tầng 1: Khôi phục mềm tức thì"]
        L1_When["⚡ Khi nào: Người dùng báo lỗi trang web;\ncần bỏ chặn ngay lập tức"]
        L1_Action["💻 Hành động: python3 homeshield.py toggle\n--ip 192.168.1.1"]
        L1_Time["⏱️ Thời gian: < 1 giây"]
        L1_Impact["✅ Tác động: Đưa DNS về trạng thái thông suốt\nkhông chặn; daemon vẫn sống"]
    end

    %% Chi tiết Tầng 2
    subgraph L2_Detail["🟡 Tầng 2: Khôi phục dự phòng Engine"]
        L2_When["⚡ Khi nào: Daemon gặp lỗi kernel panic hoặc\ncảnh báo kiến trúc"]
        L2_Action["💻 Hành động: python3 homeshield.py deploy\n--ip 192.168.1.1 --engine shell"]
        L2_Time["⏱️ Thời gian: < 5 giây"]
        L2_Impact["✅ Tác động: Dừng tệp nhị phân Rust, kích hoạt\nvòng lặp adblock.sh + watchdog.sh"]
    end

    %% Chi tiết Tầng 3
    subgraph L3_Detail["🔴 Tầng 3: Khôi phục toàn bộ Cổng mạng"]
        L3_When["⚡ Khi nào: Cập nhật firmware cổng mạng,\nbảo trì ISP hoặc gỡ bỏ hoàn toàn"]
        L3_Action["💻 Hành động: python3 homeshield.py uninstall\n--ip 192.168.1.1"]
        L3_Time["⏱️ Thời gian: < 30 giây"]
        L3_Impact["✅ Tác động: Khôi phục 100% trạng thái xuất xưởng;\nkhông còn tệp dư thừa trên Flash ROM"]
    end

    %% Khẩn cấp thủ công Tầng 3
    subgraph L3_Manual["🚨 Tầng 3: Khẩn cấp thủ công (Telnet)"]
        M1["1. killall homeshield-daemon\n    watchdog.sh adblock.sh"]
        M2["2. iptables/ip6tables -D\n    xóa mọi quy tắc chuyển hướng DNS"]
        M3["3. Khôi phục /var/tmp/hosts.base\n    (dự phòng: 127.0.0.1 localhost)\n    killall -HUP dnsmasq"]
        M4["4. rm -rf /userconfig/homeshield-*\n    /userconfig/adblock.*\n    /userconfig/watchdog.sh\n    /userconfig/whitelist.txt"]
    end

    %% Chi tiết Tầng 4
    subgraph L4_Detail["🔵 Tầng 4: Khôi phục Thiết bị & Smart TV"]
        L4_When["⚡ Khi nào: Gói TV/thiết bị đã dọn dẹp\ngây tác dụng phụ giao diện không mong muốn"]
        L4_Action1["🤖 Tự động: sh backups/restore_ip_ts.sh"]
        L4_Action2["💻 CLI: cargo run --release --manifest-path rust/Cargo.toml\n-p homeshield-cli -- device restore --target device_ip"]
        L4_Impact["✅ Tác động: Kích hoạt lại toàn bộ các gói\nAndroid đã tắt về trạng thái ban đầu"]
    end

    %% Kết nối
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

    %% Định dạng kiểu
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

**Sơ đồ kiến trúc cũng có sẵn dưới dạng tệp độc lập:** [`docs/architecture.mermaid`](docs/architecture.mermaid)

---

## 🛠️ Bắt đầu nhanh

### 1. Điều kiện tiên quyết
- **Rust CLI (Khuyến nghị):** Bộ công cụ Rust (`cargo`) trên máy trạm quản lý của bạn (macOS / Linux / Windows)
- **Python CLI (Tương thích cũ):** Python 3.9+ (`python3 homeshield.py ...`)
- Router mục tiêu có thể truy cập qua mạng LAN (mặc định: `192.168.1.1`) với quyền truy cập Telnet hoặc Factory Mode

### 2. Triển khai bằng một lệnh
Triển khai daemon Rust nhúng lên router của bạn:
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- deploy --ip 192.168.1.1 --engine auto
# Hoặc thông qua trình bao bọc tương thích Python:
python3 homeshield.py deploy --ip 192.168.1.1 --engine rust

# ZTE F6107A tăng cường bảo mật (PON_6.0 / PON_7.0+) hoặc thông tin đăng nhập Telnet tùy chỉnh:
# (unlock-config mặc định chỉ cho phép LAN với RemoteAccess=0 kèm danh sách trắng RFC1918 & quyền 0600; chỉ thêm --allow-remote-admin nếu bắt buộc cần truy cập WAN)
python3 homeshield.py unlock-config --config config.bin --inspect
python3 homeshield.py unlock-config --config config.bin --serial <GPON_SN> --mac <MAC>
# Nếu Payload Type 5 dùng khóa ISP tùy chỉnh, hãy truyền khóa hex tường minh (hoặc HOMESHIELD_CONFIG_KEY / HOMESHIELD_CONFIG_IV):
python3 homeshield.py unlock-config --config config.bin --key hex:<64-hex> --iv hex:<32-hex>
# Sau khi khôi phục config_unlocked.bin qua Web UI (các cổng LAN 2-4):
python3 homeshield.py deploy --ip 192.168.1.1 --no-factory --telnet-user root --telnet-pass admin
# Hoặc truyền thông tin đăng nhập Factory Mode tùy chỉnh (khi PON_7.0 re_rand= Protocol V3 / webFac tăng cường bảo mật đang bật):
python3 homeshield.py deploy --ip 192.168.1.1 --factory-user <user> --factory-pass <pass>
```
*(HomeShield tự động chạy bài kiểm thử Canary trong RAM khả biến. Nếu tệp nhị phân xác minh thất bại, hệ thống sẽ tự động quay về engine POSIX shell một cách liền mạch.)*

### 2a. Trạng thái triển khai CI/CD
Kho lưu trữ có sẵn các quy trình GitHub Actions cho kiểm thử, tạo artifact bản dựng ARMv7, xuất bản danh sách chặn và một luồng triển khai router đề xuất. **Quy trình triển khai router hiện chưa được xác thực để chạy tự động hoàn toàn trong môi trường sản xuất.** Bài kiểm thử QEMU hiện tại chưa làm thất bại job một cách đáng tin cậy, tham số đầu vào `skip_canary` chưa được sử dụng, và việc kích hoạt thủ công cũng đi vào job phát hành.

Ngoài ra, job triển khai router đòi hỏi một self-hosted runner chuyên dụng nằm trong mạng LAN (nhãn `self-hosted`, `linux`, `arm`), môi trường GitHub được bảo vệ và các secret `ROUTER_IP`, `ROUTER_FACTORY_USER`, `ROUTER_FACTORY_PASS`. Runner này tuyệt đối không được thực thi mã từ các pull request không đáng tin cậy. Bản thân các tệp quy trình không ngụ ý việc đã cấp sẵn runner hay mức độ sẵn sàng cho sản xuất.

Để xem các lệnh kiểm tra cục bộ chính xác, ranh giới quy trình và các biện pháp bảo vệ CI/CD còn thiếu, hãy xem [CONTRIBUTING.md](CONTRIBUTING.md) và [tài liệu bàn giao kỹ thuật](docs/HANDOFF.md). Chỉ sử dụng [`rust-daemon.yml`](.github/workflows/rust-daemon.yml) cho artifact dựng/kiểm thử; quy trình này không triển khai lên router.

### 3. Kiểm tra trạng thái trực tiếp
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- status --ip 192.168.1.1
```
*Kết quả mẫu:*
```text
Executing 'status' on router 192.168.1.1...
STATUS: ACTIVE
BLOCKED_DOMAINS: 285865
LAST_UPDATE: 2026-11-25 03:06:17
NEXT_UPDATE: IN 0d 23h (autonomous)
ROUTER_AUTONOMY: FULLY_AUTONOMOUS (Rust Daemon PID 10789)
```

### 4. Chuyển đổi bảo vệ (Active ⇄ Paused)
Tạm dừng hoặc tiếp tục bảo vệ tạm thời mà không làm gián đoạn mạng, không khởi động lại router và không làm rớt kết nối đang chạy:

<p align="center">
  <img src="docs/images/toggle-feature.png" alt="Tính năng Chuyển đổi của HomeShield" width="100%" />
</p>

```bash
# Chuyển đổi trạng thái chỉ bằng một lệnh
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- toggle --ip 192.168.1.1
```

**Cơ chế hoạt động:**
- **Hoán đổi bộ nhớ nguyên tử (Atomic Memory Swap):** Hoán đổi bảng hosts đang hoạt động trong RAM khả biến (`/var/tmp`) và gửi tín hiệu `SIGHUP` tới `dnsmasq`. Quá trình chuyển đổi mất `< 100 ms` mà không làm rớt các gói tin đang truyền.
- **Daemon vẫn duy trì hoạt động:** Trình giám sát tự động chạy nền và bộ hẹn giờ cập nhật 24h vẫn tiếp tục vận hành bình thường.
- **Xác minh chẩn đoán tức thì:** Khi ở trạng thái `PAUSED`, các truy vấn từng bị chặn sẽ phân giải ra IP gốc thực sự (`142.250.66.110`). Khi `ACTIVE`, toàn bộ hơn 175k tên miền cân bằng (từ hơn 552k nguồn đầy đủ) lập tức bị rơi về `0.0.0.0` & `::`.

### 5. Quản lý Danh sách trắng (Whitelist) & Điều khiển Vòng đời
Có thể thêm tên miền tùy chỉnh vào danh sách trắng và bật, tạm dừng hoặc kiểm tra bảo vệ bất cứ lúc nào thông qua Rust CLI hoặc Python CLI:
```bash
# Xem danh sách trắng đang hoạt động
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist list --ip 192.168.1.1
# Hoặc qua Python: python3 homeshield.py whitelist --whitelist-action list

# Thêm một tên miền
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist add custom-domain.com --ip 192.168.1.1
# Hoặc qua Python: python3 homeshield.py whitelist --whitelist-action add --domain custom-domain.com

# Xóa một tên miền
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist remove custom-domain.com --ip 192.168.1.1
# Hoặc qua Python: python3 homeshield.py whitelist --whitelist-action remove --domain custom-domain.com

# Điều khiển vòng đời tường minh (start/resume, stop/pause, check)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- stop --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- start --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- check --ip 192.168.1.1
```

### 6. Lá chắn Telemetry Thiết bị & Smart TV Phổ quát (`device` / `tv`)
Hoạt động trên **Android TV, Điện thoại/Máy tính bảng (Xiaomi, Samsung, Huawei, OPPO, Vivo), Camera IP và Smart Hub** — không cần cài đặt ứng dụng:
```bash
# 1. Khám phá TV, Điện thoại, Camera & thiết bị IoT từ bảng DHCP/ARP của router (thăm dò song song)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device discover --ip 192.168.1.1
# Hoặc bí danh cũ: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- tv discover --ip 192.168.1.1

# 2. Phân tích ứng dụng rác (bloatware) & gói telemetry OEM đang cài trên thiết bị mục tiêu
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device analyze --target 192.168.1.50

# 3. Mô phỏng dọn dẹp mà không thay đổi bất cứ gì (Chạy thử - Dry Run)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50 --dry-run

# 4. Thực hiện dọn dẹp an toàn (tạo ảnh chụp JSON & tập lệnh khôi phục độc lập)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50

# 5. Khôi phục trạng thái ban đầu bất cứ lúc nào
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
# Hoặc qua Python: python3 homeshield.py device --tv-action restore --tv-ip 192.168.1.50
```

---

## 🌐 Nguồn Tình báo Mối đe dọa & Vòng đời Cập nhật

HomeShield tuyển chọn và đồng bộ **29 nguồn tình báo mối đe dọa đang hoạt động và đã được xác minh**, bao phủ quảng cáo phổ thông, lừa đảo Thái Lan/Đông Nam Á, bẫy cờ bạc và telemetry OEM gốc trên Smart TV, điện thoại thông minh, camera IoT, loa thông minh và PC Windows/macOS. Toàn bộ danh sách được biên dịch hàng ngày trên GitHub Actions thành một bảng sinkhole DNS dual-stack thống nhất (`hosts.txt`) và xuất bản lên GitHub Pages CDN.

### 🛡️ Phân loại Nguồn cấp Dữ liệu Thượng nguồn đã xác minh (29 Nguồn trực tiếp)

| Danh mục / Lớp | Nguồn thượng nguồn & Nhà cung cấp | Mối đe dọa mục tiêu bị chặn | Tần suất cập nhật |
| :--- | :--- | :--- | :---: |
| **Chống quảng cáo & Trình theo dõi toàn cầu** | • [HaGeZi Multi NORMAL](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Ultimate](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Popup Ads](https://github.com/hagezi/dns-blocklists) | Mạng lưới quảng cáo liên trang, cửa sổ pop-under, đèn hiệu telemetry, trình theo dõi xâm nhập | Hàng ngày |
| **Lừa đảo tài chính & Giả mạo (Phishing)** | • [HaGeZi Fake Domains](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Threat Intelligence Feeds (TIF Mini)](https://github.com/hagezi/dns-blocklists)<br/>• [StevenBlack Fake News & Gambling](https://github.com/StevenBlack/hosts) | Cổng ngân hàng giả mạo, APK cho vay chính phủ giả, tên miền đánh tráo ký tự, thu thập mật khẩu | Hàng ngày |
| **Khu vực Thái Lan & Đông Nam Á** | • [hostsVN (Quảng cáo & Cờ bạc ĐNA)](https://github.com/bigdargon/hostsVN)<br/>• [Thai Adblock List (PhyschicWinter9)](https://github.com/PhyschicWinter9/thai-adblock-list)<br/>• [AdBlock Thai Filters (Ads & NextDNS/ABP)](https://github.com/Faelayis/AdBlock-Thai-Filters) | Cửa sổ bật lên lừa đảo tại Thái Lan & ĐNA, cổng cờ bạc trái phép địa phương, trình theo dõi lừa đảo khu vực | Hàng ngày |
| **Cờ bạc & Nội dung người lớn** | • [HaGeZi Gambling Medium](https://github.com/hagezi/dns-blocklists)<br/>• StevenBlack Gambling Alternates | Sòng bạc trực tuyến trái phép, chuyển hướng máy đánh bạc (slot), quảng cáo trò chơi săn mồi lừa đảo | Hàng ngày |
| **IoT, Smart TV & Điện thoại OEM phổ quát** | • HaGeZi Native Samsung, LG webOS & Roku<br/>• HaGeZi Native Xiaomi, Huawei, OPPO/Realme & Vivo<br/>• HaGeZi Native Amazon (Echo/FireTV) & Apple<br/>• HaGeZi Native TikTok Telemetry | Phân tích giọng nói/lượt xem Smart TV, telemetry OEM trên điện thoại, đèn hiệu Alexa/HomePod & IoT | Hàng tuần / Hàng ngày |
| **Telemetry Windows & Máy tính để bàn** | • [HaGeZi Native Windows & Office](https://github.com/hagezi/dns-blocklists)<br/>• [WindowsSpyBlocker (crazy-max)](https://github.com/crazy-max/WindowsSpyBlocker) | Tải lên chẩn đoán Windows 10/11, đèn hiệu telemetry Microsoft Office & Edge | Hàng tuần / Hàng ngày |
| **Tương thích Bộ kiểm thử Adblock** | • [TurtleCute d3host.txt](https://github.com/Turtlecute33/adblocktest)<br/>• TurtleCute d3host.adblock | Đồng bộ liên tục với bộ đánh giá độc lập 130 điểm cuối của TurtleCute | Hàng tuần |
| **Shadowrocket & Phát trực tuyến** | • [Johnshall Shadowrocket Ad Rules](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever)<br/>• [h2y Shadowrocket Top 500 Banlist](https://github.com/h2y/Shadowrocket-ADBlock-Rules)<br/>• [Froggeric NoYouTubeAdsDNS](https://github.com/froggeric/DNS-blocklists) | Máy chủ quảng cáo phát trực tuyến, mạng quảng cáo châu Á, telemetry quảng cáo xen kẽ di động | Hàng tuần |
| **Chống vượt rào & Phòng vệ rò rỉ DoH** | • HaGeZi DoH / VPN / Proxy Bypass<br/>• Chèn Canary HomeShield (`use-application-dns.net`, `mask.icloud.com`) | Vượt rào DNS mã hóa trái phép, kích hoạt DoH của Firefox, rò rỉ Apple Private Relay | Hàng ngày |

### 🔄 Cơ chế Cập nhật & Mẫu thiết kế Tối ưu Hiệu năng

HomeShield cung cấp các bản cập nhật hàng ngày không gián đoạn, tiêu tốn RAM tối thiểu (`408 kB`) và không gây hao mòn Flash thừa nhờ các mẫu thiết kế hệ thống tinh gọn:

```mermaid
graph TD
    %% Tự động hóa Đám mây Tier 0
    subgraph Tier0["☁️ Tự động hóa Đám mây Tier 0 — Hàng ngày lúc 23:00 UTC / 06:00 ICT Bangkok"]
        GH["🤖 GitHub Actions"]
        Pull["📥 Kéo 29 nguồn\nĐồng thời bằng JoinSet"]
        Dedup["🔄 Khử trùng lặp 552k+\n→ 175k cân bằng (60/25/5/5/5)"]
        CDN["🚀 Xuất bản CDN\nhosts.txt trên GitHub Pages"]
        GH --> Pull --> Dedup --> CDN
    end

    %% Kéo HTTP hàng ngày
    CDN -.->|"⬇️ Kéo HTTP hàng ngày (86400s)"| Supervisor

    %% Trình giám sát Cổng mạng Băng thông rộng
    subgraph Supervisor["⚙️ Trình giám sát Cổng mạng — Rust Daemon (Tối ưu theo Mẫu thiết kế)"]
        Step1["🏗️ Bước 1: Builder + Flyweight\nCấp phát trước HashSet 300k+ & Arc-Whitelist — 0 sao chép"]
        Step2["🔐 Bước 2: Toàn vẹn & FNV-1a\nKiểm tra sai khác đệm luồng 128 KB → Không ghi Flash"]
        Step3["📊 Bước 3: Cache-Aside & Pool\nTệp phụ domain_count O(1) + tái sử dụng đệm String"]
        Step4["⚡ Bước 4: Hoán đổi bộ nhớ nguyên tử\nGửi SIGHUP tới dnsmasq — < 100 ms, không rớt gói"]
        Step1 --> Step2 --> Step3 --> Step4
    end

    %% Định dạng kiểu
    classDef tier0 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef supervisor fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef step fill:#f5f5f5,stroke:#616161,stroke-width:1px,stroke-dasharray: 5 5,color:#212121

    class Tier0 tier0
    class Supervisor supervisor
    class Step1,Step2,Step3,Step4 step
```

**Sơ đồ vòng đời cập nhật cũng có sẵn dưới dạng tệp độc lập:** [`docs/update-lifecycle.mermaid`](docs/update-lifecycle.mermaid)

---

### Biểu đồ trình tự Khôi phục

```mermaid
sequenceDiagram
    participant User as Quản trị viên
    participant CLI as homeshield.py / CLI
    participant Router as Router Cổng mạng
    participant TV as Smart TV / Thiết bị

    %% Tầng 1
    User->>CLI: python3 homeshield.py toggle --ip 192.168.1.1
    CLI->>Router: Hoán đổi nguyên tử /var/tmp/hosts ← /var/tmp/hosts.base
    CLI->>Router: SIGHUP dnsmasq
    Router-->>User: PAUSED (< 100 ms)

    %% Tầng 2
    User->>CLI: python3 homeshield.py deploy --engine shell
    CLI->>Router: Dừng homeshield-daemon
    CLI->>Router: Khởi chạy vòng lặp adblock.sh + watchdog.sh
    Router-->>User: Engine Shell đã kích hoạt (< 5 s)

    %% Tầng 3 (CLI)
    User->>CLI: python3 homeshield.py uninstall
    CLI->>Router: Dừng tiến trình, xóa iptables, khôi phục hosts
    CLI->>Router: rm -rf /userconfig/homeshield-*
    Router-->>User: Trạng thái xuất xưởng (< 30 s)

    %% Tầng 3 (Telnet thủ công)
    User->>Router: telnet 192.168.1.1
    User->>Router: killall + iptables -D + khôi phục hosts + rm -rf
    Router-->>User: Trạng thái xuất xưởng

    %% Tầng 4
    User->>CLI: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
    CLI->>TV: ADB: pm enable các gói...
    TV-->>User: Đã khôi phục toàn bộ gói (< 10 s)
```

### Biểu đồ trình tự Cập nhật

```mermaid
sequenceDiagram
    participant GH as GitHub Actions
    participant CDN as CDN Tier 0 (GitHub Pages)
    participant Daemon as Rust Daemon (Router)
    participant DNS as dnsmasq

    GH->>GH: Kéo đồng thời 29 nguồn (JoinSet)
    GH->>GH: Khử trùng lặp 552k+ → 175k cân bằng (60/25/5/5/5)
    GH->>GH: Áp dụng danh sách trắng
    GH->>CDN: Xuất bản hosts.txt lên GitHub Pages

    Daemon->>CDN: HTTP GET hàng ngày (chu kỳ 86400s)
    CDN-->>Daemon: hosts.txt + ETag/Last-Modified

    alt Nội dung không đổi (khớp FNV-1a)
        Daemon->>Daemon: Bỏ qua ghi Flash, bỏ qua nạp lại dnsmasq
    else Nội dung thay đổi
        Daemon->>Daemon: Builder + Flyweight (cấp phát trước HashSet)
        Daemon->>Daemon: Kiểm tra toàn vẹn + sai khác luồng FNV-1a
        Daemon->>Daemon: Cache-Aside + Pool (tệp phụ O(1))
        Daemon->>Daemon: Hoán đổi bộ nhớ nguyên tử vào /var/tmp/hosts
        Daemon->>DNS: SIGHUP (nạp lại < 100 ms, không rớt gói)
    end
```

#### Cách kích hoạt Cập nhật Thủ công:
```bash
# Thông qua Rust CLI:
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- update --ip 192.168.1.1

# Thông qua Python CLI:
python3 homeshield.py update --ip 192.168.1.1
```

---

## 🔒 An toàn theo Thiết kế

HomeShield tuân thủ các nguyên tắc an toàn nhúng nghiêm ngặt nhằm đảm bảo kết nối internet băng thông rộng của bạn không bao giờ bị gián đoạn:

| Cơ chế An toàn | Chi tiết Triển khai |
| :--- | :--- |
| **Dự phòng Đóng khi lỗi (Fail-Closed)** | Nếu danh sách chặn đã biên dịch bị hỏng, HomeShield giữ nguyên các quy tắc hiện có và thử lại nhẹ nhàng ở chu kỳ kế tiếp. |
| **Thực thi ưu tiên RAM** | Kiểm thử tệp nhị phân, tải xuống và lọc chỉ diễn ra trong bộ nhớ khả biến (`/var/tmp`). Flash ROM (`/userconfig/`) chỉ được chạm tới sau khi đã xác minh tính toàn vẹn. |
| **Bảo vệ lệch đồng hồ NTP** | Nếu router khởi động lại trước khi đồng bộ thời gian NTP (đồng hồ đặt về năm 1970), quá trình cập nhật sẽ tạm hoãn cho đến khi đồng bộ xong để tránh lặp dấu thời gian. |
| **Lá chắn TV Không chạm** | Đầu thu của nhà mạng và thiết bị phát trực tuyến được tự động phát hiện và giữ nguyên để tránh làm gián đoạn luồng TV trực tiếp hoặc quyền xem OTT. |

### 🔄 Chiến lược Khôi phục Dự phòng Đa tầng
Mọi lần triển khai và thay đổi cấu hình đều được bảo vệ bởi hệ thống phân cấp phục hồi 4 tầng tự động:

| Tầng khôi phục | Tác nhân kích hoạt | Lệnh / Hành động | Thời gian khôi phục |
| :---: | :--- | :--- | :---: |
| **Tầng 1** | Chặn nhầm trang hoặc cần xem luồng có quảng cáo | `python3 homeshield.py toggle` | **< 100 ms** |
| **Tầng 2** | Lỗi kiến trúc / panic tệp nhị phân | `python3 homeshield.py deploy --engine shell` | **< 5 s** |
| **Tầng 3** | Bảo trì cổng mạng / gỡ cài đặt hoàn toàn | `python3 homeshield.py uninstall` | **< 30 s** |
| **Tầng 4** | Khôi phục sau dọn dẹp Smart TV | `python3 homeshield.py tv --tv-action restore --tv-ip <tv_ip>` | **< 10 s** |

📖 *Để xem quy trình xử lý sự cố chi tiết và hướng dẫn khẩn cấp thủ công, hãy đọc toàn bộ [Sổ tay Vận hành & Kế hoạch Khôi phục](docs/PLAYBOOK.md).*

---

## 📡 Phần cứng & Hạ tầng Mạng được Hỗ trợ

HomeShield hỗ trợ các thiết bị mạng nhúng thuộc bốn nhóm phần cứng chính: **Thiết bị đầu cuối mạng quang (ONT / ONU)**, **Cổng mạng OpenWrt & Cộng đồng**, **Router Wi-Fi Phổ thông & Chuyên nghiệp**, và **Switch Lớp 3 / Switch Truy cập được quản lý**.

### 1. Thiết bị đầu cuối mạng quang & Modem (GPON / EPON / XGS-PON)
| Hãng & Dòng sản phẩm | Chipset & Kiến trúc | Môi trường vận hành | Mức độ tương thích | Ghi chú triển khai |
| :--- | :--- | :--- | :---: | :--- |
| **ZTE ZXHN F6107A** | ARMv7 Cortex-A9 Lõi kép (ZXIC) | Embedded Linux / BusyBox / dnsmasq | 🟢 **Hạng S (10/10)** | Hệ thống thử nghiệm chuẩn (`PON_2.0` trực tiếp một cú nhấp; `PON_6.0` qua `unlock-config`; nhận diện Protocol V3 `re_rand=` của `PON_7.0+` & khung Payload Type 4/5 đã xác minh qua trình mô phỏng ngoại tuyến — đang chờ mẫu `config.bin` `PON_7.0` thực tế, hoặc dùng `--factory-user`/`--factory-pass` / Chế độ Bridge) |
| **ZTE ZXHN F680 / F670L** | ARMv7 Cortex-A9 Lõi kép | Embedded Linux / BusyBox / dnsmasq | 🟢 **Hạng S (10/10)** | Hỗ trợ bắt tay Telnet Factory Mode ngay lập tức |
| **ZTE ZXHN F6600 / F6600P** | ARMv7 / ARMv8 (chế độ tương thích 32-bit) | Wi-Fi 6 AX3000 Embedded Linux | 🟢 **Hạng A (9/10)** | Cổng mạng thông lượng cao; hỗ trợ daemon gốc & dự phòng shell |
| **Huawei EchoLife HG8145V5 / EG8145V5** | HiSilicon SD5115 ARMv7-A | Huawei V5 Embedded Linux | 🟡 **Hạng B+ (8/10)** | Cần mở khóa Telnet thông qua tiện ích bảo trì ONT |
| **FiberHome HG6821M / HG6245D** | ARMv7 / MIPS32 | BusyBox / dnsmasq | 🟢 **Hạng A- (8.5/10)** | Hỗ trợ qua engine dự phòng POSIX shell phổ quát |
| **Nokia / Alcatel-Lucent G-240W-C / G-2425G-A** | Broadcom ARMv7-A / MIPS | Broadcom Linux Gateway | 🟡 **Hạng B (7.5/10)** | Shell ONT Broadcom; hỗ trợ qua engine POSIX |

### 2. Cổng mạng nhúng OpenWrt & Cộng đồng
| Nền tảng Phần cứng | Chipset & Kiến trúc | Firmware / Hệ điều hành | Mức độ tương thích | Ghi chú triển khai |
| :--- | :--- | :--- | :---: | :--- |
| **GL.iNet GL-MT3000 (Beryl AX) / GL-AXT1800** | MediaTek MT7981 / Qualcomm IPQ6000 | OpenWrt 21.02 / 23.05 | 🟢 **Hạng S+ (10/10)** | Tệp nhị phân Rust musl gốc, trình quản lý gói opkg, quyền SSH root đầy đủ |
| **FriendlyElec NanoPi R2S / R4S / R5S / R6S** | Rockchip RK3328 / RK3399 / RK3568 | OpenWrt / FriendlyWrt / DietPi | 🟢 **Hạng S+ (10/10)** | Cổng mạng Đa Gigabit hai/ba cổng; chặn lọc DNS siêu nhanh |
| **Bo mạch Router Raspberry Pi 3B / 4B / CM4** | Broadcom BCM2837 / BCM2711 | OpenWrt / Debian ARM | 🟢 **Hạng S+ (10/10)** | Hỗ trợ gốc hoàn toàn; xử lý hàng triệu truy vấn với tải bằng không |

### 3. Router Wi-Fi Phổ thông & Chuyên nghiệp
| Hãng & Dòng mẫu | Kiến trúc | Firmware / Hệ điều hành | Mức độ tương thích | Ghi chú triển khai |
| :--- | :--- | :--- | :---: | :--- |
| **ASUS RT-AX88U / RT-AX86U / RT-AC86U** | Broadcom BCM4906 / BCM4908 (ARMv8/v7) | Asuswrt-Merlin | 🟢 **Hạng S+ (10/10)** | Tích hợp `dnsmasq.postconf` gốc, lưu bền vững trên phân vùng JFFS |
| **Ubiquiti EdgeRouter X (ER-X) / ER-4** | MediaTek MT7621 / Cavium Octeon | EdgeOS (dựa trên Debian) | 🟢 **Hạng A (9/10)** | Engine POSIX shell phổ quát; chuyển hướng NAT bằng iptables |
| **MikroTik hEX / hAP ac² / hAP ax² / RB5009** | ARM32 / ARM64 / MMIPS | RouterOS v7.x / Container | 🟢 **Hạng A- (8.5/10)** | Chạy qua gói RouterOS Container hoặc chuyển hướng DNS Lớp 3 |
| **Linksys WRT3200ACM / Netgear R7000 / R7800** | Marvell Armada 385 / Broadcom / Qualcomm | OpenWrt / DD-WRT | 🟢 **Hạng S (10/10)** | Nhân Broadcom/Marvell ARMv7; thực thi trực tiếp |

### 4. Switch Lớp 3 & Switch Truy cập được quản lý (Doanh nghiệp / Đa VLAN)
HomeShield tích hợp liền mạch vào môi trường switch quản lý thông qua ba mô hình triển khai mạng tiêu chuẩn:

| Dòng Switch | Tính năng được hỗ trợ | Phương pháp tích hợp | Mô hình triển khai |
| :--- | :--- | :--- | :--- |
| **Cisco Catalyst 3560 / 3750 / 3850 / 9200** | Định tuyến L3, Port ACLs, PBR | **Định tuyến theo chính sách (PBR)** | Chuyển hướng toàn bộ lưu lượng UDP/TCP `port 53` liên VLAN trực tiếp tới IP cổng HomeShield |
| **Aruba CX 6100 / 6200 / 2930F** | DHCP Snooping, Option 6, ACLs | **DHCP Option 6 & Định tuyến L3** | Switch phân phối IP của HomeShield làm máy chủ DNS chính trên toàn bộ các VLAN truy cập |
| **MikroTik CRS3xx / Cloud Router Switch** | Tăng tốc phần cứng L3 RouterOS | **Chuyển hướng HW L3 / Bridge NAT** | Chuyển hướng DNS tăng tốc bằng phần cứng ở tốc độ dây trên các cổng switch 10G/1G |
| **Edgecore / Ubiquiti UniFi Pro Switches** | VLAN 802.1Q, DHCP Relay | **DHCP Relay / Option 6** | Cô lập các VLAN IoT, Khách và Văn phòng với khả năng chặn quảng cáo/telemetry DNS tập trung |

---

## 💻 Nhà phát triển & Đóng góp

Chúng tôi hoan nghênh mọi đóng góp từ cộng đồng, các bộ lọc OEM TV bổ sung và việc chuyển đổi sang phần cứng mới!

### Phát triển & Xác minh Cục bộ
```bash
# 1. Chạy toàn bộ bộ kiểm thử Python & Rust + kiểm tra cú pháp/lint POSIX shell
python3 -m pytest tests/ -v
cargo test --manifest-path rust/Cargo.toml --workspace
sh -n scripts/adblock.sh && sh -n scripts/watchdog.sh && shellcheck -s sh scripts/adblock.sh scripts/watchdog.sh

# 2. Định dạng Rust nghiêm ngặt & phân tích tĩnh (0 cảnh báo clippy)
cd rust && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings

# 3. Biên dịch chéo ARMv7 tùy chọn (yêu cầu Docker, hoặc Zig + cargo-zigbuild)
bash rust/build-armv7.sh
```

Để xem các lệnh kiểm thử khớp với CI và chi tiết quy trình ARMv7, vui lòng đọc [Hướng dẫn Đóng góp](CONTRIBUTING.md) và [Chính sách Bảo mật](SECURITY.md) trước khi gửi pull request.

---

## 📜 Quyền riêng tư & Bảo mật

- **Riêng tư 100%:** HomeShield hoạt động hoàn toàn trong mạng LAN của bạn. Không có truy vấn DNS, telemetry thiết bị hay lịch sử duyệt web nào được ghi lại hoặc truyền ra khỏi router.
- **Không máy chủ đám mây ẩn:** Quá trình biên dịch trên đám mây chạy công khai và minh bạch thông qua GitHub Actions.
- Để biết đầy đủ chi tiết, hãy xem [PRIVACY.md](PRIVACY.md) và [SECURITY.md](SECURITY.md).

---

## ⚖️ Ghi công & Giấy phép

- Các nguồn dữ liệu mối đe dọa và danh sách chặn quảng cáo được cung cấp bởi [HaGeZi Multi Blocklists](https://github.com/hagezi/dns-blocklists) và [StevenBlack Hosts](https://github.com/StevenBlack/hosts).
- Phần phân tích gói Smart TV được truyền cảm hứng từ [CleanYourTV](https://github.com/udhaykumarbala/cleanyourtv-app) của tác giả Udhay Kumar Bala.
- Phát hành theo [Giấy phép MIT](LICENSE).

## 🧪 Trạng thái Trang kiểm thử Adblock TurtleCute

- **Tên miền gốc (Apex domain)** `https://adblock.turtlecute.org/` phân giải chính xác (HTTP 200) qua GitHub Pages.
- **Tên miền phụ WWW** `https://www.adblock.turtlecute.org/` không có bản ghi DNS, dẫn đến lỗi `ERR_NAME_NOT_RESOLVED`.
- Các phát hiện này đã được ghi nhận trong ghi chú điều tra ở trên.

Mục này ghi lại khả năng truy cập hiện tại của bộ kiểm thử TurtleCute được sử dụng trong các bước xác minh.
