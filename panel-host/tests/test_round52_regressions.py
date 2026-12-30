# -*- coding: utf-8 -*-
"""Round 52 regressions (live 1.2.1 findings).

1. Prepare forced a metadata fetch as a gate before the zip;
   it died on budget (received=0/21) and the zip never started.
   A complete DB-cached status now goes straight to the zip.
2. fetch_panel_update returned success without a checksum for
   a newer version, overwriting a healthy cache.
3. Update transport: IPv4-first bounded resolve, per-IP cap,
   redirect allowlist checked before following.
4. Mini-app trial claim race answered a raw 500.

Run from panel-host/:
  python3 -m unittest tests.test_round52_regressions -v
"""
import hashlib
import io
import json
import os
import sqlite3
import sys
import tempfile
import unittest
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_panel_host import make_client  # noqa: E402
from test_private_dns_1069 import NOW  # noqa: E402

PAYLOAD = b"PK\x03\x04" + b"z" * 100


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def geturl(self):
        return ""


class FetchChecksumTest(unittest.TestCase):
    def test_newer_without_checksum_is_failure(self):
        def opener(url, headers=None):
            if url.endswith("panel-version.json"):
                return _Resp(json.dumps(
                    {"version": "9.9.9"}).encode())
            if url.endswith("SHA256SUMS.txt"):
                return _Resp(b"deadbeef  other.zip\n")
            raise OSError("api down")

        self.assertIsNone(panel.fetch_panel_update(opener=opener))

    def test_sums_leg_retry_from_tagged_url(self):
        sha = hashlib.sha256(PAYLOAD).hexdigest()
        seen = []

        def opener(url, headers=None):
            seen.append(url)
            if url.endswith("panel-version.json"):
                return _Resp(json.dumps(
                    {"version": "9.9.9"}).encode())
            if "/latest/download/SHA256SUMS.txt" in url:
                raise TimeoutError("timed out")
            if "/download/v9.9.9/SHA256SUMS.txt" in url:
                return _Resp(("%s  %s\n" % (
                    sha, panel.PANEL_ZIP_ASSET)).encode())
            raise AssertionError(url)

        status = panel.fetch_panel_update(opener=opener)
        self.assertEqual(status["sha256"], sha)
        self.assertFalse(any("api.github.com" in u for u in seen))


class PrepareDbCacheTest(unittest.TestCase):
    def setUp(self):
        self.clock = [NOW]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0])
        self.panel = self.client.app.panel_app
        self.tmp = tempfile.mkdtemp(prefix="rmd-r52-")
        self.addCleanup(lambda: __import__("shutil").rmtree(
            self.tmp, ignore_errors=True))

    def test_fresh_db_cache_skips_metadata_gate(self):
        sha = hashlib.sha256(PAYLOAD).hexdigest()
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        try:
            panel.set_setting(conn, "panel_update_latest",
                              json.dumps({
                                  "version": "9.9.9",
                                  "sha256": sha,
                                  "zip_url": "https://github.com/"
                                  "RMDxRambod/RMD-Panel/releases/"
                                  "latest/download/" +
                                  panel.PANEL_ZIP_ASSET,
                                  "available": True}))
            panel.set_setting(
                conn, "panel_update_checked_at", NOW)
            conn.commit()

            def opener(url, headers=None):
                if url.endswith(panel.PANEL_ZIP_ASSET):
                    return _Resp(PAYLOAD)
                raise AssertionError(
                    "metadata fetch ran: " + url)

            with mock.patch.object(
                    panel, "panel_update_status",
                    side_effect=AssertionError(
                        "status fetch ran")):
                status, payload, error = \
                    panel._prepare_panel_update(
                        self.panel, conn, opener=opener,
                        install_dir=self.tmp)
            self.assertEqual(error, "")
            self.assertEqual(payload, PAYLOAD)
            self.assertEqual(status["version"], "9.9.9")
        finally:
            conn.close()


class TransportTest(unittest.TestCase):
    def test_redirect_off_allowlist_rejected_before_follow(self):
        handler = panel._UpdateRedirectHandler()
        req = urllib.request.Request(
            "https://github.com/x/releases/latest/download/y")
        with self.assertRaises(panel._UpdateDownloadError):
            handler.redirect_request(
                req, None, 302, "Found", {},
                "https://evil.example.com/y")

    def test_ipv4_first_and_sni_hostname(self):
        tried = []
        wrapped = {}

        class _Sock:
            def settimeout(self, _t):
                pass

            def close(self):
                pass

        def create_connection(addr, timeout=None):
            tried.append(addr)
            return _Sock()

        class _Ctx:
            def wrap_socket(self, sock, server_hostname=None):
                wrapped["sni"] = server_hostname
                return sock

        with mock.patch.object(
                panel, "_webhook_resolve",
                return_value=["2606:50c0::1", "140.82.121.4"]), \
                mock.patch("socket.create_connection",
                           create_connection), \
                mock.patch("ssl.create_default_context",
                           return_value=_Ctx()):
            conn = panel._update_https_connection(
                "github.com", 443, timeout=10)
        self.assertEqual(tried[0][0], "140.82.121.4")
        self.assertEqual(wrapped["sni"], "github.com")
        self.assertIsNotNone(conn.sock)


class MiniAppTrialRaceSourceTest(unittest.TestCase):
    def test_trial_claim_integrity_controlled(self):
        src = open(os.path.join(
            os.path.dirname(os.path.dirname(
                os.path.abspath(__file__))), "miniapp.py"),
            encoding="utf-8").read()
        self.assertIn("sqlite3.IntegrityError", src)
        self.assertIn("تست رایگان قبلاً استفاده شده است", src)


if __name__ == "__main__":
    unittest.main()
