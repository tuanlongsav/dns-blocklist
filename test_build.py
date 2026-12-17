#!/usr/bin/env python3
"""Kiểm thử đơn vị cho build.py (không cần kết nối mạng)."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import build


class TestParseAndValidation(unittest.TestCase):
    def test_parse_formats_and_punycode(self):
        sample = """
        # comment
        ! adblock comment
        [Adblock Plus 2.0]
        0.0.0.0 ads.example.com
        127.0.0.1\ttracker.example.org # inline comment
        0.0.0.0 a.example.net b.example.net#attached-comment
        0.0.0.0 OBS.XN--FIQS8S.
        ||adblock.example.vn^
        ||xn--2ss830adjbqy7h.xn--fiqs8s^
        plain.domain.io
        _metrics.service.example.com
        """
        got = build.parse(sample)
        self.assertEqual(
            got,
            {
                "ads.example.com",
                "tracker.example.org",
                "a.example.net",
                "b.example.net",
                "obs.xn--fiqs8s",
                "adblock.example.vn",
                "xn--2ss830adjbqy7h.xn--fiqs8s",
                "plain.domain.io",
                "_metrics.service.example.com",
            },
        )

    def test_reject_invalid_and_cosmetic_and_modifiers(self):
        sample = """
        @@||allowed.example.com^
        ||modified.example.com^$dnsrewrite=1.2.3.4
        vnexpress.net##.ads-banner
        shopee.vn#@#.promo
        0.0.0.0 localhost
        0.0.0.0 0.0.0.0
        0.0.0.0 192.168.1.1
        0.0.0.0 bad..domain.com
        0.0.0.0 -leading.example.com
        0.0.0.0 trailing-.example.com
        0.0.0.0 singlelabel
        """
        self.assertEqual(build.parse(sample), set())

    def test_reject_overlong_domain(self):
        # Biên nhãn 63 vs 64 (cả thường và punycode TLD)
        self.assertTrue(build.is_valid_domain("a" * 63 + ".com"))
        self.assertFalse(build.is_valid_domain("a" * 64 + ".com"))
        self.assertTrue(build.is_valid_domain("a.xn--" + "b" * 59))   # 4 + 59 = 63
        self.assertFalse(build.is_valid_domain("a.xn--" + "b" * 60))  # 4 + 60 = 64

        # Biên tổng độ dài 253 vs 254
        d253 = ("a" * 62 + ".") * 3 + "b" * 60 + ".com"  # 63*3 + 60 + 4 = 253
        d254 = ("a" * 62 + ".") * 3 + "b" * 61 + ".com"  # 254
        self.assertEqual(len(d253), 253)
        self.assertEqual(len(d254), 254)
        self.assertTrue(build.is_valid_domain(d253))
        self.assertFalse(build.is_valid_domain(d254))


class TestExcludes(unittest.TestCase):
    def test_exact_vs_tree_exclude(self):
        blocked = {
            "shopee.vn",
            "log.shopee.vn",
            "notshopee.vn",
            "example.com",
            "sub.example.com",
            "deep.sub.example.com",
            "myexample.com",
        }
        filtered, excl = build.apply_excludes(blocked, ["=shopee.vn", "example.com"])
        self.assertEqual(excl, {"shopee.vn", "example.com"})
        self.assertEqual(
            filtered,
            {"log.shopee.vn", "notshopee.vn", "myexample.com"},
        )


class TestFetchRetry(unittest.TestCase):
    def test_retry_succeeds_on_second_attempt(self):
        calls = []

        class FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return b"0.0.0.0 ok.example.com\n"

        def fake_urlopen(req, timeout=90):
            calls.append(req.full_url)
            if len(calls) == 1:
                raise OSError("temporary reset")
            return FakeResp()

        sleeps = []
        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            text = build.fetch("https://example.invalid/list.txt", retries=3, backoff=2, sleep_fn=sleeps.append)

        self.assertEqual(text, "0.0.0.0 ok.example.com\n")
        self.assertEqual(len(calls), 2)
        self.assertEqual(sleeps, [2])

    def test_retry_exhausted_raises(self):
        sleeps = []
        with mock.patch("urllib.request.urlopen", side_effect=OSError("down")):
            with self.assertRaises(OSError):
                build.fetch("https://example.invalid/down.txt", retries=3, backoff=2, sleep_fn=sleeps.append)
        self.assertEqual(sleeps, [2, 4])


class TestBuildFailClosed(unittest.TestCase):
    def _make_workspace(self, sources, existing_hosts=None):
        td = tempfile.TemporaryDirectory()
        root = Path(td.name)
        (root / "sources.txt").write_text("\n".join(sources) + "\n", encoding="utf-8")
        if existing_hosts is not None:
            (root / "hosts.txt").write_text(existing_hosts, encoding="utf-8")
        return td, root

    def test_failed_source_does_not_overwrite_hosts(self):
        old_content = "# Số tên miền: 2\n0.0.0.0 old1.example.com\n0.0.0.0 old2.example.com\n"
        td, root = self._make_workspace(["https://a.test/1", "https://b.test/2"], old_content)
        self.addCleanup(td.cleanup)

        def fake_fetch(url):
            if "b.test" in url:
                raise RuntimeError("503 Service Unavailable")
            return "0.0.0.0 new.example.com\n"

        code, out = build.build_blocklist(base_dir=root, fetch_fn=fake_fetch)
        self.assertEqual(code, 1)
        self.assertIn("fail-closed", out)
        self.assertEqual((root / "hosts.txt").read_text(encoding="utf-8"), old_content)

    def test_empty_source_fails_closed(self):
        old_content = "# Số tên miền: 1\n0.0.0.0 keep.example.com\n"
        td, root = self._make_workspace(["https://a.test/1"], old_content)
        self.addCleanup(td.cleanup)

        code, out = build.build_blocklist(base_dir=root, fetch_fn=lambda _: "# only comments\n")
        self.assertEqual(code, 1)
        self.assertIn("0 tên miền", out)
        self.assertEqual((root / "hosts.txt").read_text(encoding="utf-8"), old_content)

    def test_large_drop_blocked_unless_forced(self):
        old_lines = ["# Số tên miền: 100"] + [f"0.0.0.0 d{i}.example.com" for i in range(100)]
        old_content = "\n".join(old_lines) + "\n"
        td, root = self._make_workspace(["https://a.test/1"], old_content)
        self.addCleanup(td.cleanup)

        small_payload = "\n".join(f"0.0.0.0 d{i}.example.com" for i in range(50)) + "\n"

        code, out = build.build_blocklist(base_dir=root, fetch_fn=lambda _: small_payload, force=False)
        self.assertEqual(code, 1)
        self.assertIn("giảm 50.0%", out)
        self.assertEqual((root / "hosts.txt").read_text(encoding="utf-8"), old_content)

        code_f, out_f = build.build_blocklist(base_dir=root, fetch_fn=lambda _: small_payload, force=True)
        self.assertEqual(code_f, 0)
        self.assertIn("TỔNG: 50 tên miền", out_f)
        self.assertIn("# Số tên miền: 50\n", (root / "hosts.txt").read_text(encoding="utf-8"))

    def test_dry_run_does_not_write(self):
        td, root = self._make_workspace(["https://a.test/1"])
        self.addCleanup(td.cleanup)

        code, out = build.build_blocklist(
            base_dir=root,
            fetch_fn=lambda _: "0.0.0.0 test.example.com\n",
            dry_run=True,
        )
        self.assertEqual(code, 0)
        self.assertIn("dry-run", out)
        self.assertFalse((root / "hosts.txt").exists())


if __name__ == "__main__":
    unittest.main()
