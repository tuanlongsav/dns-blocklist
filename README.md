# dns-blocklist

Blocklist DNS cá nhân, gộp từ nhiều nguồn thành **một file `hosts.txt`** dùng
chung cho RouterOS (`/ip dns adlist`) và AdGuard Home.

## Dùng ở đâu

- **MikroTik RB5009 (nhà)** và **hEX S RB760iGS (quê)** — `/ip dns adlist`
- **hEX S RB760iGS (nhà bố mẹ vợ)** — `/ip dns adlist`

```
https://raw.githubusercontent.com/tuanlongsav/dns-blocklist/main/hosts.txt
```

## Sửa danh sách

| File | Việc |
|---|---|
| `sources.txt` | các blocklist nguồn (hosts, AdBlock hoặc domain trần đều được) |
| `custom.txt` | tên miền **tự chặn thêm** |
| `exclude.txt` | tên miền **luôn cho qua**. `example.com` tha cả tên con; `=example.com` chỉ tha đúng tên đó |

Sửa xong đẩy lên là GitHub Actions tự dựng lại `hosts.txt` và commit.
Không sửa tay `hosts.txt` — lần build sau sẽ ghi đè.

⚠️ Cẩn thận với `exclude.txt` dạng không có `=`: viết `shopee.vn` sẽ tha luôn
`log-collector.shopee.vn` và `userstats.shopee.vn` — đúng hai thứ mà danh sách
muốn chặn. Trang chủ thường **không** nằm trong blocklist, chỉ các tên con đo
đạc mới bị; nên trước khi thêm ngoại lệ, hãy tra xem thực sự tên nào bị chặn.

## Lưu ý RouterOS

`/ip dns adlist` chỉ chặn **đúng tên được liệt kê**, không chặn tên con
(`appsflyer.com` bị chặn nhưng `www.appsflyer.com` thì không). Vì vậy nguồn quảng
cáo chung phải dùng bản hosts đã dàn đủ tên con (`HaGeZi Multi PRO`, `StevenBlack`,
`hostsVN`, `ABPVN`), không dùng bản wildcard. Riêng nguồn bảo mật `HaGeZi TIF Mini`
dùng bản `onlydomains` vì đa số tên miền mã độc/phishing là tên miền độc lập và
bản hosts đầy đủ (`tif.txt`, ~930k tên) sẽ làm tràn RAM hEX S.

Danh sách khoảng ~750k tên chiếm **~56 MB** cache DNS (~78 byte/tên): giữ
`/ip dns set cache-size` ≥ **80 MB** trên hEX S (256 MB RAM) và **128 MB** trên
RB5009.

## Tự chạy lại & kiểm thử

Actions chạy **mỗi tuần** (03:00 thứ Hai giờ VN), chạy tay được bằng
*Actions → build blocklist → Run workflow*.

- Kiểm thử đơn vị (không cần mạng): `python3 -m unittest discover -s . -p 'test_*.py' -v`
- Chạy thử không ghi file: `python3 build.py --dry-run`
- Dựng `hosts.txt` ở máy: `python3 build.py`

`build.py` có cơ chế **fail-closed**: thử lại 3 lần khi lỗi mạng; nếu có nguồn nào
vẫn lỗi/rỗng hoặc tổng tên miền sụt quá 25% so với `hosts.txt` cũ (trừ khi truyền
`--force`), script dừng với mã lỗi 1 và giữ nguyên `hosts.txt` cũ để tránh đẩy bản
cụt lên router. Header của `hosts.txt` cố ý **không ghi ngày build**, nên khi các
nguồn không đổi thì file không đổi và không sinh commit rỗng hàng tuần.

## Giấy phép và ghi công

`hosts.txt` là **bản gộp dẫn xuất** từ 10 danh sách thuộc 7 dự án (AdGuard DNS
filter, StevenBlack/hosts, hostsVN + Threat + Gambling VN, ABPVN, HaGeZi Multi PRO
& TIF Mini, uBlock₀ Badware risks, DurableNapkin Scam Blocklist). Nhiều nguồn trong
số đó phát hành theo **GPL-3.0**, nên toàn bộ kho này — kể cả danh sách gộp — cũng
theo **GPL-3.0** (`LICENSE`). Chi tiết tác giả, giấy phép, bản sao trong `licenses/`
và các nguồn đã cố ý loại trừ nằm ở [CREDITS.md](CREDITS.md); phần ghi công cũng
được nhúng ngay trong header của `hosts.txt`.

Kho này chỉ nhận nguồn có giấy phép **cho phép phát hành lại và tương thích
GPL-3.0**. Các nguồn chỉ cho "fair use" hoặc cấm dùng thương mại (URLhaus/abuse.ch,
Phishing Army, OpenPhish/malware-filter) không gộp vào kho public — AdGuard Home
vẫn có thể đăng ký trực tiếp từ nguồn nếu cần.

Muốn tránh ràng buộc GPL: phải bỏ toàn bộ các nguồn GPL-3.0 (`AdGuard DNS filter`,
`HaGeZi Multi PRO & TIF Mini`, `ABPVN`, `uBlock₀ Badware risks`) khỏi `sources.txt`
và chỉ giữ các nguồn MIT (`StevenBlack`, `hostsVN`, `DurableNapkin`).
