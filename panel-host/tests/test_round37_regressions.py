# -*- coding: utf-8 -*-
"""Round 37: live 1.0.91 findings.

1. The Turkey node answered DoT/DoH from outside (direct
   IP+SNI) while the panel host's egress path to it was
   filtered; the buyer saw hostname "—". Configured
   hostname/DoH URL now ride separate *_configured/
   *_unverified fields with the exact panel-to-node
   warning; verified fields and ready still need the
   external verdict (covered in test_round36 guide test).
2. backfill_user_reg_passwords(None, conn) tracebacked per
   user (covered in test_customer_bugs_1057).
3. Update zip download died on EOF/RemoteDisconnected with
   a single 6s attempt. Downloads now retry transient
   drops, read chunked, detect truncation, and fall back
   to the official latest/download mirror pinned by SHA256.
"""

import io
import json
import os
import sys
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402


class FakeResp(io.BytesIO):
    def __init__(self, data, headers=None):
        super().__init__(data)
        self.headers = headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


class DownloadRetryTest(unittest.TestCase):
    def test_zip_retries_eof_then_succeeds(self):
        calls = []

        def opener(url):
            calls.append(url)
            if len(calls) < 3:
                raise EOFError("EOF occurred in violation of "
                               "protocol")
            return FakeResp(b"zip-bytes",
                            {"Content-Length": "9"})

        with mock.patch.object(master.time, "sleep",
                               lambda *_: None):
            payload = master._download_update_zip(
                {"zip_url": "https://github.com/x/y.zip"},
                opener=opener)
        self.assertEqual(payload, b"zip-bytes")
        self.assertEqual(len(calls), 3)

    def test_zip_truncated_body_retries(self):
        calls = []

        def opener(url):
            calls.append(url)
            if len(calls) == 1:
                return FakeResp(b"short",
                                {"Content-Length": "100"})
            return FakeResp(b"full-payload",
                            {"Content-Length": "12"})

        with mock.patch.object(master.time, "sleep",
                               lambda *_: None):
            payload = master._download_update_zip(
                {"zip_url": "https://github.com/x/y.zip"},
                opener=opener)
        self.assertEqual(payload, b"full-payload")

    def test_zip_falls_back_to_latest_mirror(self):
        seen = []

        def opener(url):
            seen.append(url)
            if "releases/latest/download" in url:
                return FakeResp(b"mirror-zip",
                                {"Content-Length": "10"})
            raise urllib.error.HTTPError(
                url, 404, "not found", None, None)

        payload = master._download_update_zip(
            {"zip_url": "https://github.com/x/gone.zip"},
            opener=opener)
        self.assertEqual(payload, b"mirror-zip")
        self.assertTrue(any(
            "releases/latest/download" in u for u in seen))

    def test_zip_resumes_with_range(self):
        payload = b"0123456789abcdef"
        seen_headers = []

        def opener(url, headers=None):
            seen_headers.append(dict(headers or {}))
            if len(seen_headers) == 1:
                return FakeResp(payload[:6],
                                {"Content-Length": "16"})
            self.assertEqual(
                seen_headers[-1].get("Range"), "bytes=6-")
            resp = FakeResp(payload[6:], {
                "Content-Range": "bytes 6-15/16",
                "Content-Length": "10"})
            resp.status = 206
            return resp

        with mock.patch.object(master.time, "sleep",
                               lambda *_: None):
            got = master._download_update_zip(
                {"zip_url": "https://github.com/x/y.zip"},
                opener=opener)
        self.assertEqual(got, payload)
        self.assertEqual(len(seen_headers), 2)

    def test_fetch_fallback_mirror_is_apply_usable(self):
        sha = "a" * 64

        def opener(url):
            if "api.github.com" in url:
                raise urllib.error.URLError("EOF")
            if url.endswith("panel-version.json"):
                return FakeResp(json.dumps(
                    {"version": "9.9.9"}).encode())
            if url.endswith("SHA256SUMS.txt"):
                return FakeResp(("%s  %s\n" % (
                    sha, master.PANEL_ZIP_ASSET)).encode())
            raise AssertionError(url)

        with mock.patch.object(master.time, "sleep",
                               lambda *_: None):
            found = master.fetch_panel_update(opener=opener)
        self.assertEqual(found["version"], "9.9.9")
        self.assertEqual(found["sha256"], sha)
        self.assertTrue(found["zip_url"].endswith(
            "/releases/download/v9.9.9/"
            + master.PANEL_ZIP_ASSET))


if __name__ == "__main__":
    unittest.main()


class ThemeCSSBreakoutTest(unittest.TestCase):
    def test_style_breakout_in_string_and_comment(self):
        for raw in (
                'a{content:"</style><script>alert(1)</script>"}',
                '/* </style><script>alert(1)</script> */'
                'a{color:red}'):
            out = master._clean_theme_css(raw)
            self.assertNotIn("<", out, raw)
