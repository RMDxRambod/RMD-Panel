# -*- coding: utf-8 -*-
"""Round 62 regressions: in-panel update zero-byte lane + lock
phase budget (panel-host Python).

Live shape: the in-panel update download died at zero bytes
and the lock banner returned; only a manual cPanel upload
completed it. A zero/short 200 body with no Content-Length
(chunked/clean-cut lane) used to die as a terminal sha
mismatch after ONE attempt per candidate (proxy lane never
tried), and an empty metadata body returned b"" as success.
Separately the prepare/download liveness budget (420s from
the run start) was shorter than a legitimate run's worst
case, so a live run was declared dead and taken over.
"""
import hashlib
import io
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import app as panel  # noqa: E402

ZIP_URL = ("https://github.com/RMDxRambod/RMD-Panel/releases/"
           "download/v9.9.9/RMD-PANEL-Host-cPanel.zip")
PAYLOAD = b"PK" + b"x" * 100000
SHA = hashlib.sha256(PAYLOAD).hexdigest()


class _Resp(io.BytesIO):
    """Chunked-style response: no Content-Length header."""

    def __init__(self, data):
        super().__init__(data)
        self.headers = {}
        self.status = 200

    def geturl(self):
        return ZIP_URL


class ZeroByteDownloadTest(unittest.TestCase):
    def test_zero_byte_lane_retries_then_succeeds(self):
        calls = []

        def opener(url, headers=None):
            calls.append(url)
            if len(calls) <= 2:
                return _Resp(b"")
            return _Resp(PAYLOAD)

        out = panel._download_update_zip(
            {"version": "9.9.9", "sha256": SHA,
             "zip_url": ZIP_URL}, opener=opener)
        self.assertEqual(out, PAYLOAD)
        self.assertGreaterEqual(len(calls), 3)

    def test_short_body_lane_retries_then_succeeds(self):
        calls = []

        def opener(url, headers=None):
            calls.append(url)
            if len(calls) == 1:
                return _Resp(b"x" * 21)
            return _Resp(PAYLOAD)

        out = panel._download_update_bytes(
            ZIP_URL, 50 * 1024 * 1024, opener=opener,
            expected_sha256=SHA, backoff_seconds=0)
        self.assertEqual(out, PAYLOAD)
        self.assertEqual(len(calls), 2)

    def test_empty_metadata_body_is_not_success(self):
        calls = []

        def opener(url, headers=None):
            calls.append(url)
            if len(calls) == 1:
                return _Resp(b"")
            return _Resp(b'{"version":"9.9.9"}')

        out = panel._fetch_update_bytes(
            "https://github.com/RMDxRambod/RMD-Panel/releases/"
            "latest/download/panel-version.json",
            65536, opener=opener)
        self.assertEqual(out, b'{"version":"9.9.9"}')
        self.assertEqual(len(calls), 2)

    def test_full_size_sha_mismatch_stays_terminal(self):
        calls = []

        def opener(url, headers=None):
            calls.append(url)
            return _Resp(b"y" * 100000)

        with self.assertRaises(panel._UpdateDownloadError) as cm:
            panel._download_update_bytes(
                ZIP_URL, 50 * 1024 * 1024, opener=opener,
                expected_sha256=SHA, backoff_seconds=0)
        self.assertTrue(cm.exception.sha_mismatch)
        self.assertEqual(len(calls), 1)


class PhaseBudgetTest(unittest.TestCase):
    def test_download_budget_runs_from_phase_start(self):
        now = time.time()
        # Run started 500s ago, download phase 400s ago,
        # progress silent 150s: inside the download phase's
        # real worst case (mutex wait + download deadline),
        # so the run is live, not takeover bait.
        self.assertTrue(panel._update_run_provably_live(
            "download", now - 500, now - 150, 120, now=now,
            phase_started_wall=now - 400))
        # Past the download phase budget it is stale again.
        self.assertFalse(panel._update_run_provably_live(
            "download", now - 900, now - 150, 120, now=now,
            phase_started_wall=now - 800))
        # Mutation phases keep the strict heartbeat rule.
        self.assertFalse(panel._update_run_provably_live(
            "sync", now - 200, now - 150, 120, now=now,
            phase_started_wall=now - 200))


if __name__ == "__main__":
    unittest.main()
