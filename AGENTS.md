# dns-blocklist

Chỉ dẫn dự án cho mọi công cụ AI trong kho `tuanlongsav/dns-blocklist` (gộp blocklist DNS thành `hosts.txt` dùng cho MikroTik RouterOS `/ip dns adlist` và AdGuard Home).

## Lệnh build, test

- Kiểm thử đơn vị (không cần mạng): `python3 -m unittest discover -s . -p 'test_*.py' -v`
- Dựng thử không ghi file: `python3 build.py --dry-run`
- Dựng `hosts.txt`: `python3 build.py` (chỉ truyền `--force` khi cố ý đổi tập nguồn làm số tên miền giảm > 25%)

## Quy ước

- **Không sửa tay `hosts.txt`:** sửa `sources.txt`, `custom.txt`, `exclude.txt`, `build.py` rồi để `python3 build.py` hoặc GitHub Actions sinh lại.
- **Giấy phép công khai (GPL-3.0):** chỉ nhận nguồn có giấy phép gốc cho phép tái phân phối và tương thích GPL-3.0 (MIT, GPL-3.0, CC0/Unlicense, CC BY, MPL-2.0). Khi đổi nguồn phải cập nhật đồng bộ `sources.txt`, header ghi công trong `build.py`, `CREDITS.md`, `README.md` và thư mục `licenses/`.
- **Giới hạn RouterOS:** `/ip dns adlist` chỉ khớp chính xác tên được liệt kê (không chặn tên con), tốn ~78 byte cache/tên. Giữ tổng danh sách **≤ ~800k tên** (~60 MB cache) để phù hợp `cache-size=80 MB` trên hEX S (256 MB RAM).
- **Ngoại lệ `exclude.txt`:** dạng `example.com` tha cả tên con; dùng `=example.com` khi chỉ muốn tha đúng tên gốc.
