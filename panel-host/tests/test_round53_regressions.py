# -*- coding: utf-8 -*-
"""Round 53 regressions (live 1.2.2 findings).

Metadata gate passed, but the official zip download died
repeatedly at ~15s with received=21/0 while curl on the same
host fetched it fine; only a manual cPanel upload completed
the update. Root causes:

1. The socket timeout left over from the connect+headers
   budget (~15s) stayed on the socket as the BODY inactivity
   limit. The zip now gets a separate 60s body inactivity
   timeout, applied after headers and carried across the
   github.com -> release-assets redirect leg.
2. Throughput was judged over the whole span since the first
   byte, so a stall-then-flood lane aborted at the first
   post-stall chunk, and that abort was terminal for every
   candidate URL. Now: checkpoint windows, two consecutive
   low windows to abort, too-slow retries the next
   attempt/candidate with Range resume.
3. Background prefetch downloaded without the run claim, so
   prefetch + manual click pulled the same zip concurrently
   over slow egress and both fell under the throughput
   floor. The transfer itself is now single-flight.

Run from panel-host/:
  python3 -m unittest tests.test_round53_regressions -v
"""
import hashlib
import http.client
import io
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402

PAYLOAD = b"PK\x03\x04" + b"z" * 200000
SHA = hashlib.sha256(PAYLOAD).hexdigest()
ZIP_URL = ("https://github.com/RMDxRambod/RMD-Panel/"
           "releases/download/v9.9.9/"
           "RMD-PANEL-Host-cPanel.zip")
STATUS = {"version": "9.9.9", "available": True,
          "sha256": SHA, "zip_url": ZIP_URL}


class _ChunkResp:
    """Response serving scripted (delay, chunk) pieces."""

    def __init__(self, pieces, status=200, headers=None):
        self.pieces = list(pieces)
        self.status = status
        self.headers = headers or {}

    def read1(self, size=-1):
        if not self.pieces:
            return b""
        delay, chunk = self.pieces.pop(0)
        if delay:
            time.sleep(delay)
        return chunk

    def read(self, size=-1):
        return self.read1(size)

    def geturl(self):
        return ""

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class BodyTimeoutTest(unittest.TestCase):
    def test_read_timeout_applied_after_headers(self):
        conn = panel._UpdateHTTPSConnection(
            "github.com", 443, timeout=15)
        conn.read_timeout = 60

        class _Sock:
            timeout = None

            def settimeout(self, value):
                self.timeout = value

        conn.sock = _Sock()
        sentinel = object()
        with mock.patch.object(
                http.client.HTTPConnection, "getresponse",
                return_value=sentinel):
            self.assertIs(conn.getresponse(), sentinel)
        self.assertEqual(conn.sock.timeout, 60)

    def test_read_timeout_survives_redirect(self):
        handler = panel._UpdateRedirectHandler()
        req = urllib.request.Request(ZIP_URL)
        req._rmd_read_timeout = 60
        new = handler.redirect_request(
            req, None, 302, "Found", {},
            "https://release-assets.githubusercontent.com/"
            "github-production-release-asset/x.zip")
        self.assertEqual(new._rmd_read_timeout, 60)

    def test_handler_passes_read_timeout(self):
        handler = panel._UpdateHTTPSHandler()
        req = urllib.request.Request(ZIP_URL)
        req.timeout = 20
        req._rmd_read_timeout = 60
        captured = {}

        def fake_connection(host, port, timeout,
                            read_timeout=None,
                            deadline_at=None):
            captured.update(host=host, port=port,
                            timeout=timeout,
                            read_timeout=read_timeout)
            return object()

        handler.do_open = lambda fn, r: fn("github.com")
        with mock.patch.object(
                panel, "_update_https_connection",
                fake_connection):
            handler.https_open(req)
        self.assertEqual(captured["timeout"], 20)
        self.assertEqual(captured["read_timeout"], 60)

    def test_zip_uses_body_timeout_metadata_does_not(self):
        captured = {}

        def fake_download(url, max_bytes, **kw):
            captured.update(kw)
            return b"x"

        with mock.patch.object(
                panel, "_download_update_bytes",
                fake_download):
            panel._download_update_zip(dict(STATUS))
        self.assertEqual(captured["timeout"], 20)
        self.assertEqual(
            captured["read_timeout"],
            panel._UPDATE_DOWNLOAD_READ_TIMEOUT_SECONDS)
        self.assertGreaterEqual(
            panel._UPDATE_DOWNLOAD_READ_TIMEOUT_SECONDS, 60)

        captured.clear()
        with mock.patch.object(
                panel, "_download_update_bytes",
                fake_download):
            panel._fetch_update_bytes(
                "https://github.com/RMDxRambod/RMD-Panel/"
                "releases/latest/download/panel-version.json",
                1024)
        self.assertNotIn("read_timeout", captured)
        self.assertEqual(
            captured["overall_deadline_seconds"],
            panel._UPDATE_FETCH_DEADLINE_SECONDS)


class ThroughputTest(unittest.TestCase):
    def test_stall_then_flood_survives(self):
        # 21 bytes, a stall past the window, one small chunk
        # (old code aborted here), then the flood.
        pieces = [(0, PAYLOAD[:21]), (0.25, PAYLOAD[21:1021]),
                  (0, PAYLOAD[1021:])]
        resp = _ChunkResp(pieces, headers={
            "Content-Length": str(len(PAYLOAD))})
        out = panel._download_update_bytes(
            ZIP_URL, 50 * 1024 * 1024,
            opener=lambda url, headers=None: resp,
            backoff_seconds=0, overall_deadline_seconds=30,
            min_throughput_bps=16384,
            throughput_window_seconds=0.2)
        self.assertEqual(out, PAYLOAD)

    def test_sustained_trickle_aborts_and_retries(self):
        calls = []

        def opener(url, headers=None):
            calls.append(url)
            pieces = [(0.02, b"x" * 10)] * 100
            return _ChunkResp(pieces, headers={
                "Content-Length": "10000000"})

        with self.assertRaises(
                panel._UpdateDownloadError) as caught:
            panel._download_update_bytes(
                ZIP_URL, 50 * 1024 * 1024, opener=opener,
                max_attempts=2, backoff_seconds=0,
                overall_deadline_seconds=30,
                min_throughput_bps=10000,
                throughput_window_seconds=0.1)
        self.assertTrue(caught.exception.too_slow)
        self.assertTrue(caught.exception.download_deadline)
        # Retried on a fresh connection before giving up.
        self.assertEqual(len(calls), 2)

    def test_too_slow_candidate_falls_through(self):
        def opener(url, headers=None):
            offset = 0
            rng = (headers or {}).get("Range") or ""
            if rng.startswith("bytes="):
                offset = int(rng[6:].rstrip("-"))
            if url == ZIP_URL:
                pieces = [
                    (0.02, PAYLOAD[i:i + 10])
                    for i in range(offset, offset + 1000, 10)]
                return _ChunkResp(pieces, headers={
                    "Content-Length": str(len(PAYLOAD))})
            rest = PAYLOAD[offset:]
            return _ChunkResp(
                [(0, rest)],
                status=206 if offset else 200,
                headers=(
                    {"Content-Range": "bytes %d-%d/%d" % (
                        offset, len(PAYLOAD) - 1,
                        len(PAYLOAD))}
                    if offset else
                    {"Content-Length": str(len(PAYLOAD))}))

        with mock.patch.object(
                panel, "_UPDATE_DOWNLOAD_MIN_BPS", 10000), \
                mock.patch.object(
                    panel,
                    "_UPDATE_DOWNLOAD_THROUGHPUT_WINDOW_SECONDS",
                    0.1):
            out = panel._download_update_zip(
                dict(STATUS), opener=opener)
        self.assertEqual(out, PAYLOAD)


class DownloadSingleFlightTest(unittest.TestCase):
    def test_prefetch_and_manual_share_one_transfer(self):
        tmp = tempfile.mkdtemp(prefix="rmd-r53-")
        self.addCleanup(lambda: __import__("shutil").rmtree(
            tmp, ignore_errors=True))

        class _App:
            cfg = {"db_path": os.path.join(
                tmp, "panel-data", "panel.db")}

            def now(self):
                return 1234567890

        os.makedirs(os.path.join(tmp, "panel-data"))
        app = _App()
        calls = []
        release = threading.Event()

        def opener(url, headers=None):
            calls.append(url)
            release.wait(5)
            return _ChunkResp([(0, PAYLOAD)], headers={
                "Content-Length": str(len(PAYLOAD))})

        results = {}

        def run(name):
            try:
                results[name] = \
                    panel._download_update_zip_cached(
                        app, dict(STATUS), opener=opener)
            except Exception as exc:  # noqa: BLE001
                results[name] = exc

        threads = [threading.Thread(target=run, args=(n,))
                   for n in ("prefetch", "manual")]
        for t in threads:
            t.start()
        time.sleep(0.5)
        release.set()
        for t in threads:
            t.join(10)
        self.assertEqual(results.get("prefetch"), PAYLOAD)
        self.assertEqual(results.get("manual"), PAYLOAD)
        self.assertEqual(len(calls), 1, calls)


if __name__ == "__main__":
    unittest.main()
