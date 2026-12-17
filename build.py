#!/usr/bin/env python3
"""Gộp nhiều blocklist thành một file hosts duy nhất cho RouterOS / AdGuard Home.

Hiểu 3 định dạng đầu vào:
  - hosts:       0.0.0.0 doubleclick.net   /   127.0.0.1 doubleclick.net
  - AdBlock:     ||doubleclick.net^        (chỉ luật thuần, bỏ luật có $modifier)
  - domain trần: doubleclick.net

Ghi ra hosts.txt theo kiểu ghi tạm rồi thay thế nguyên tử. Header cố ý KHÔNG chứa
ngày build: nhờ vậy khi các nguồn không đổi thì file không đổi, git không sinh
commit rỗng mỗi tuần.

Cơ chế an toàn (fail-closed): nếu có nguồn tải lỗi (sau khi thử lại), trả về 0 tên
miền, hoặc tổng số tên miền sụt > 25% so với hosts.txt hiện tại (mà không truyền
--force), script thoát mã lỗi 1 và KHÔNG ghi đè hosts.txt.
"""
import argparse
import os
import re
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).parent
TIMEOUT = 90
RETRIES = 3
RETRY_BACKOFF = 3
MAX_DROP_RATIO = 0.25
ROUTEROS_BYTES_PER_ENTRY = 78
UA = "dns-blocklist-builder/1.0 (+https://github.com/tuanlongsav/dns-blocklist)"

RE_HOSTS = re.compile(r"^(?:0\.0\.0\.0|127\.0\.0\.1)\s+(.+)$")
RE_ADBLOCK = re.compile(r"^\|\|([a-z0-9._-]+)\^$")
RE_DOMAIN = re.compile(
    r"^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+"
    r"(?:[a-z]{2,63}|xn--[a-z0-9-]{2,58}[a-z0-9])$"
)
RE_HEADER_COUNT = re.compile(r"^#\s*Số tên miền:\s*(\d+)\s*$", re.MULTILINE)

# Không bao giờ chặn những cái này (hosts file của nguồn hay chứa)
SKIP = {
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "0.0.0.0",
}

ATTRIBUTION_LINES = (
    "#   AdGuard DNS filter (c) AdGuard Software Ltd. — GPL-3.0\n"
    "#   StevenBlack/hosts (c) Steven Black — MIT\n"
    "#   hostsVN, hostsVN Threat & hostsVN Gambling VN (c) bigdargon — MIT\n"
    "#   VNM: ABPVN List (c) ABPVN — GPL-3.0\n"
    "#   HaGeZi DNS Blocklists — Multi PRO & TIF Mini (c) Gerd Hagezi — GPL-3.0\n"
    "#   uBlock0 filters - Badware risks (c) uBlock Origin — GPL-3.0\n"
    "#   Scam Blocklist (c) DurableNapkin — MIT\n"
)


def is_valid_domain(domain):
    """Kiểm tra tên miền hợp lệ (hỗ trợ cả IDN punycode .xn--...) và không thuộc SKIP."""
    return bool(domain) and len(domain) <= 253 and domain not in SKIP and bool(RE_DOMAIN.match(domain))


def read_lines(path, lower=True, base_dir=HERE):
    """Đọc file cấu hình, bỏ comment. lower=False cho sources.txt: đường dẫn
    trên github.io phân biệt hoa thường (HostlistsRegistry), hạ chữ là 404."""
    p = Path(base_dir) / path
    if not p.exists():
        return []
    out = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.append(line.lower() if lower else line)
    return out


def parse(text):
    """Trả về tập domain trích được từ một nguồn."""
    found = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#![":
            continue
        if line.startswith("@@"):          # luật ngoại lệ của AdBlock
            continue
        line = line.lower()

        m = RE_HOSTS.match(line)
        if m:
            # Chỉ cắt inline comment # trong nhánh hosts để tránh cắt nhầm cosmetic rule (domain##.ad)
            rest = m.group(1).split("#", 1)[0]
            for tok in rest.split():
                d = tok.rstrip(".")
                if is_valid_domain(d):
                    found.add(d)
            continue

        m = RE_ADBLOCK.match(line)
        if m:
            d = m.group(1).rstrip(".")
            if is_valid_domain(d):
                found.add(d)
            continue

        d = line.rstrip(".")
        if is_valid_domain(d):
            found.add(d)
    return found


def apply_excludes(blocked, exclude_lines):
    """Áp dụng exclude.txt: 'domain' tha cả tên con, '=domain' chỉ tha đúng tên đó."""
    excl_exact, excl_tree = set(), set()
    for raw in exclude_lines:
        d = raw.lstrip("=").rstrip(".")
        if not d:
            continue
        (excl_exact if raw.startswith("=") else excl_tree).add(d)
    excl = excl_exact | excl_tree
    if not excl:
        return blocked, excl
    suffixes = tuple("." + d for d in excl_tree)
    filtered = {
        d for d in blocked
        if d not in excl and not (suffixes and d.endswith(suffixes))
    }
    return filtered, excl


def fetch(url, retries=RETRIES, backoff=RETRY_BACKOFF, sleep_fn=time.sleep):
    """Tải nội dung nguồn với cơ chế thử lại khi lỗi mạng tạm thời."""
    last_err = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                return r.read().decode("utf-8", errors="replace")
        except Exception as e:
            last_err = e
            if attempt < retries:
                sleep_fn(backoff * attempt)
    raise last_err


def read_existing_count(hosts_path):
    """Đọc số tên miền hiện có trong hosts.txt (trả 0 nếu chưa tồn tại)."""
    if not hosts_path.exists():
        return 0
    text = hosts_path.read_text(encoding="utf-8", errors="replace")
    m = RE_HEADER_COUNT.search(text[:2048])
    if m:
        return int(m.group(1))
    return sum(1 for line in text.splitlines() if line.startswith("0.0.0.0 "))


def atomic_write(path, content):
    """Ghi ra file tạm cùng thư mục rồi đổi tên nguyên tử để tránh file cụt."""
    fd, tmp_name = tempfile.mkstemp(prefix=".hosts.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def build_blocklist(base_dir=HERE, fetch_fn=fetch, dry_run=False, force=False):
    """Thực hiện dựng blocklist; trả về (exit_code, report_text)."""
    base_dir = Path(base_dir)
    sources = read_lines("sources.txt", lower=False, base_dir=base_dir)
    if not sources:
        return 1, "Lỗi: sources.txt trống"

    blocked = set()
    report = []
    errors = []

    for url in sources:
        try:
            text = fetch_fn(url)
        except Exception as e:
            msg = f"  LỖI  {url} -> {e}"
            report.append(msg)
            errors.append(msg)
            continue
        got = parse(text)
        if not got:
            msg = f"  LỖI  {url} -> 0 tên miền hợp lệ"
            report.append(msg)
            errors.append(msg)
            continue
        before = len(blocked)
        blocked |= got
        report.append(f"  {len(got):>7} domain ({len(blocked) - before:>6} mới)  {url}")

    if errors:
        lines = [
            "Nguồn:",
            *report,
            f"\nDỪNG (fail-closed): {len(errors)} nguồn lỗi hoặc rỗng — giữ nguyên hosts.txt cũ.",
        ]
        return 1, "\n".join(lines)

    custom = {
        d.rstrip(".")
        for d in read_lines("custom.txt", base_dir=base_dir)
        if is_valid_domain(d.rstrip("."))
    }
    blocked |= custom

    blocked, excl = apply_excludes(blocked, read_lines("exclude.txt", base_dir=base_dir))
    result = sorted(blocked)

    out = base_dir / "hosts.txt"
    old_count = read_existing_count(out)
    if not force and old_count > 0:
        min_allowed = int(old_count * (1.0 - MAX_DROP_RATIO))
        if len(result) < min_allowed:
            drop_pct = (1.0 - len(result) / old_count) * 100.0
            lines = [
                "Nguồn:",
                *report,
                (
                    f"\nDỪNG (fail-closed): tổng tên miền giảm {drop_pct:.1f}% "
                    f"({old_count} -> {len(result)}, vượt ngưỡng {int(MAX_DROP_RATIO * 100)}%). "
                    "Giữ nguyên hosts.txt cũ; truyền --force nếu cố ý bỏ nguồn lớn."
                ),
            ]
            return 1, "\n".join(lines)

    body = "\n".join(f"0.0.0.0 {d}" for d in result)
    header = (
        "# Blocklist DNS cá nhân — sinh tự động bởi build.py, ĐỪNG sửa tay file này.\n"
        "# Sửa sources.txt / custom.txt / exclude.txt rồi để GitHub Actions dựng lại.\n"
        f"# Số tên miền: {len(result)}\n"
        f"# Nguồn: {len(sources)} danh sách + custom.txt, đã trừ exclude.txt\n"
        "#\n"
        "# Bản gộp dẫn xuất, phát hành theo GPL-3.0 (vì có thành phần GPL-3.0).\n"
        "# Ghi công các nguồn — chi tiết ở CREDITS.md:\n"
        f"{ATTRIBUTION_LINES}"
        "#\n"
    )
    new = header + body + ("\n" if body else "")

    old = out.read_text(encoding="utf-8") if out.exists() else ""
    changed = old != new
    if changed and not dry_run:
        atomic_write(out, new)

    est_cache_mb = len(result) * ROUTEROS_BYTES_PER_ENTRY / (1024 * 1024)
    est_size_mb = len(new.encode("utf-8")) / (1024 * 1024)
    if dry_run:
        status = "dry-run, chưa ghi file"
    else:
        status = "có thay đổi" if changed else "không đổi"

    summary = [
        "Nguồn:",
        *report,
        f"\nTự thêm (custom.txt): {len(custom)}",
        f"Cho qua (exclude.txt): {len(excl)} tên gốc",
        (
            f"TỔNG: {len(result)} tên miền "
            f"(~{est_size_mb:.1f} MB tệp, ~{est_cache_mb:.1f} MB cache RouterOS) "
            f"-> hosts.txt ({status})"
        ),
    ]
    return 0, "\n".join(summary)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Gộp blocklist DNS thành hosts.txt")
    parser.add_argument("--dry-run", action="store_true", help="Chạy thử và báo cáo, không ghi hosts.txt")
    parser.add_argument("--force", action="store_true", help="Cho phép ghi kể cả khi số tên miền giảm > 25%%")
    args = parser.parse_args(argv)

    code, output = build_blocklist(dry_run=args.dry_run, force=args.force)
    print(output)
    if code != 0:
        sys.exit(code)


if __name__ == "__main__":
    main()
