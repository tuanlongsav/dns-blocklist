# Nguồn và giấy phép

`hosts.txt` trong kho này là **bản gộp dẫn xuất** từ 10 danh sách thuộc 7 dự án
dưới đây. Mỗi nguồn giữ nguyên giấy phép gốc; bản gộp phát hành theo **GPL-3.0**
(bắt buộc, vì có các thành phần GPL-3.0 — xem [LICENSE](LICENSE)).

| Nguồn | Tác giả / Dự án | Giấy phép | Bản sao giấy phép |
|---|---|---|---|
| [AdGuard DNS filter](https://github.com/AdguardTeam/AdguardSDNSFilter) (`filter_1`) | AdGuard Software Ltd. | **GPL-3.0** | [AdguardTeam-AdguardSDNSFilter.LICENSE.txt](licenses/AdguardTeam-AdguardSDNSFilter.LICENSE.txt) |
| [StevenBlack/hosts](https://github.com/StevenBlack/hosts) | Steven Black | **MIT** | [StevenBlack-hosts.LICENSE.txt](licenses/StevenBlack-hosts.LICENSE.txt) |
| [hostsVN](https://github.com/bigdargon/hostsVN) (chính, Threat, Gambling VN) | bigdargon | **MIT** | [bigdargon-hostsVN.LICENSE.txt](licenses/bigdargon-hostsVN.LICENSE.txt) |
| [VNM: ABPVN List](https://github.com/abpvn/abpvn) (`filter_16`) | ABPVN | **GPL-3.0** | [abpvn-abpvn.LICENSE.txt](licenses/abpvn-abpvn.LICENSE.txt) |
| [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists) (Multi PRO & TIF Mini) | Gerd Hagezi | **GPL-3.0** | [hagezi-dns-blocklists.LICENSE.txt](licenses/hagezi-dns-blocklists.LICENSE.txt) |
| [uBlock₀ filters – Badware risks](https://github.com/uBlockOrigin/uAssets) (`filter_50`) | uBlock Origin | **GPL-3.0** | [uBlockOrigin-uAssets.LICENSE.txt](licenses/uBlockOrigin-uAssets.LICENSE.txt) |
| [Scam Blocklist](https://github.com/durablenapkin/scamblocklist) (`hosts.txt`) | DurableNapkin | **MIT** | [durablenapkin-scamblocklist.LICENSE.txt](licenses/durablenapkin-scamblocklist.LICENSE.txt) |

## Ghi công bắt buộc

- **AdGuard DNS filter** © AdGuard Software Ltd. — GNU GPL v3. Bản gộp này là tác
  phẩm phái sinh nên cũng phát hành theo GNU GPL v3; mã dựng (`build.py`) và toàn
  bộ kho đi kèm giấy phép đó.
- **StevenBlack/hosts** © Steven Black — giấy phép MIT, giữ nguyên thông báo bản
  quyền của tác giả.
- **hostsVN** (gồm bản chính, `extensions/threat/hosts` và `extensions/gambling/hosts-VN`)
  © bigdargon — giấy phép MIT.
- **VNM: ABPVN List** © ABPVN — GNU GPL v3.
- **HaGeZi DNS Blocklists** (Multi PRO bản hosts `hosts/pro.txt` và Threat
  Intelligence Feeds Mini `wildcard/tif.mini-onlydomains.txt`) © Gerd Hagezi —
  GNU GPL v3. Lấy từ mirror GitLab chính thức (`gitlab.com/hagezi/mirror`).
- **uBlock₀ filters – Badware risks** © uBlock Origin — GNU GPL v3.
- **Scam Blocklist** © DurableNapkin — giấy phép MIT.

## Đã bỏ hoặc cố ý loại trừ

- **AdAway Default Blocklist (`filter_2.txt`)** — Bản trên AdGuard Registry ngừng
  cập nhật từ 21/11/2023 và đã bị AdGuard gỡ khỏi mục lục. Bản sống tại
  `adaway.org/hosts.txt` hiện trùng 100% với StevenBlack + HaGeZi Multi PRO; 16 tên
  còn sót ở bản 2023 là các mục cũ đã bị AdAway gỡ bỏ.
- **Malicious URL Blocklist (URLhaus / abuse.ch)** — abuse.ch yêu cầu Auth-Key và
  chỉ cho dùng *"free of charge under fair use principles"*, không có giấy phép cho
  phép **phát hành lại**. Dùng thẳng trong AdGuard Home thì hợp lệ (không tái phân
  phối); gộp vào kho public thì không.
- **Phishing Army (`filter_18`)** — Dữ liệu tổng hợp phi thương mại, không cấp
  quyền tái phân phối tương thích GPL-3.0; ngoài ra bộ ngoại lệ đã cũ từ 2021–2022.
- **Phishing URL Blocklist (`malware-filter/phishing-filter`, `filter_30`)** — Dựa
  trên nguồn OpenPhish có điều khoản cấm sử dụng thương mại, không tương thích
  GPL-3.0.
- **DandelionSprout's Anti-Malware List (`filter_12`)** — Dùng giấy phép tuỳ biến,
  không tương thích GPL-3.0.
- **ShadowWhisperer Malware / Scam** — Giấy phép Unlicense (Public Domain), nhưng
  kiểm tra thực tế ngày 17/12/2026 phát hiện chặn nhầm `facebook.com.vn` và
  `laban.vn` nên loại để tránh ảnh hưởng người dùng Việt Nam.
- **HaGeZi Threat Intelligence Feeds bản đầy đủ (`hosts/tif.txt`)** — Tới ~930k
  tên miền, đẩy tổng danh sách vượt ~1,5 triệu tên (~115 MB cache) làm tràn
  `cache-size=80 MB` trên MikroTik hEX S; thay bằng bản `tif.mini-onlydomains.txt`.
- **OISD Big (`filter_27`) & 1Hosts Lite (`filter_24`)** — OISD chỉ phát hành dạng
  wildcard không dàn tên con cho RouterOS; 1Hosts Lite cập nhật chậm và sẽ đẩy dung
  lượng sát ngưỡng RAM hEX S. Các danh sách nhỏ như Peter Lowe, Dan Pollock, HaGeZi
  Fake/PopupAds đã bị HaGeZi Multi PRO + StevenBlack bao trùm trên 99%.

## Nếu muốn tránh ràng buộc GPL

Kho này dùng nhiều nguồn **GPL-3.0** (`AdGuard DNS filter`, `HaGeZi Multi PRO &
TIF Mini`, `VNM: ABPVN List`, `uBlock₀ Badware risks`). Nếu muốn bỏ ràng buộc GPL,
phải gỡ toàn bộ 4 nhóm nguồn GPL-3.0 trên khỏi `sources.txt` — khi đó bản gộp chỉ
còn các nguồn **MIT** (`StevenBlack/hosts`, `hostsVN`, `DurableNapkin Scam`).
