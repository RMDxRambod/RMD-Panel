# -*- coding: utf-8 -*-
"""Round 47 host regressions.

Live: the in-panel update to 1.1.2 wedged behind its lock
for 10+ minutes because GitHub is cut/slow from the shared
host, and only a manual cPanel zip upload + Restart
completed it. A customer must never need cPanel for an
update. Fix: resolve+download runs OUTSIDE the update lock,
the verified zip is cached on disk (prefetched in the
background while GitHub answers), partial bytes persist so
the next attempt resumes with HTTP Range, and a cached zip
applies with no network at all.

Run from panel-host/:
  python3 -m unittest tests.test_round47_regressions -v
"""
import hashlib
import os
import sqlite3
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_panel_host import make_client  # noqa: E402
from test_private_dns_1069 import NOW  # noqa: E402

PAYLOAD = b"PK\x03\x04" + b"z" * 5000
SHA = hashlib.sha256(PAYLOAD).hexdigest()
STATUS = {
    "version": "9.9.9", "available": True, "sha256": SHA,
    "zip_url": ("https://github.com/RMDxRambod/RMD-Panel/"
                "releases/download/v9.9.9/"
                "RMD-PANEL-Host-cPanel.zip"),
}


class _Resp:
    def __init__(self, chunks, status=200, headers=None,
                 fail_after=False):
        self.chunks = list(chunks)
        self.status = status
        self.headers = headers or {}
        self.fail_after = fail_after

    def read(self, size):
        if self.chunks:
            return self.chunks.pop(0)
        if self.fail_after:
            raise ConnectionError("connection reset by peer")
        return b""

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _Base(unittest.TestCase):
    def setUp(self):
        self.clock = [NOW]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0])
        self.panel = self.client.app.panel_app

    def conn(self):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        return conn


class ResumeDownloadTest(_Base):
    def test_initial_bytes_resume_with_range(self):
        seen = {}

        def opener(url, headers=None):
            seen.update(headers or {})
            rest = PAYLOAD[2000:]
            return _Resp(
                [rest], status=206,
                headers={"Content-Range":
                         "bytes 2000-%d/%d"
                         % (len(PAYLOAD) - 1, len(PAYLOAD))})

        got = panel._download_update_bytes(
            STATUS["zip_url"], 50 * 1024 * 1024, opener=opener,
            expected_sha256=SHA, max_attempts=1,
            backoff_seconds=0, initial=PAYLOAD[:2000])
        self.assertEqual(got, PAYLOAD)
        self.assertEqual(seen.get("Range"), "bytes=2000-")

    def test_partial_persists_then_resumes_from_cache(self):
        # GitHub drops mid-zip on every attempt.
        def dropping(url, headers=None):
            offset = 0
            rng = (headers or {}).get("Range") or ""
            if rng.startswith("bytes="):
                offset = int(rng[6:].rstrip("-"))
            return _Resp(
                [PAYLOAD[offset:offset + 1000]],
                status=206 if offset else 200,
                headers=(
                    {"Content-Range":
                     "bytes %d-%d/%d"
                     % (offset, len(PAYLOAD) - 1,
                        len(PAYLOAD))}
                    if offset else
                    {"Content-Length": str(len(PAYLOAD))}),
                fail_after=True)

        with self.assertRaises(panel._UpdateDownloadError):
            panel._download_update_zip_cached(
                self.panel, dict(STATUS), opener=dropping)
        _zip, part, _meta = panel._update_cache_paths(
            self.panel, STATUS)
        self.assertTrue(os.path.exists(part),
                        "partial bytes not persisted")
        with open(part, "rb") as fh:
            kept = fh.read()
        self.assertGreater(len(kept), 0)
        self.assertEqual(PAYLOAD[:len(kept)], kept)

        # Next attempt: GitHub answers again, resume completes
        # and the verified zip lands in cache, part removed.
        def healthy(url, headers=None):
            offset = 0
            rng = (headers or {}).get("Range") or ""
            if rng.startswith("bytes="):
                offset = int(rng[6:].rstrip("-"))
            rest = PAYLOAD[offset:]
            return _Resp(
                [rest], status=206 if offset else 200,
                headers=(
                    {"Content-Range":
                     "bytes %d-%d/%d"
                     % (offset, len(PAYLOAD) - 1,
                        len(PAYLOAD))}
                    if offset else
                    {"Content-Length": str(len(PAYLOAD))}))

        got = panel._download_update_zip_cached(
            self.panel, dict(STATUS), opener=healthy)
        self.assertEqual(got, PAYLOAD)
        self.assertFalse(os.path.exists(part))
        # Cache hit needs no network at all.
        def dead(url, headers=None):
            raise AssertionError("network used on cache hit")
        self.assertEqual(
            panel._download_update_zip_cached(
                self.panel, dict(STATUS), opener=dead),
            PAYLOAD)
        cached = panel._cached_update_status(self.panel)
        self.assertIsNotNone(cached)
        self.assertEqual(cached["version"], "9.9.9")


class PrepareOutsideLockTest(_Base):
    def test_download_runs_without_update_lock(self):
        conn = self.conn()
        try:
            lock_free_during_download = []

            def fake_download(app, status, opener=None):
                # The update lock must be acquirable while the
                # (possibly minutes-long) download runs.
                try:
                    with panel._update_lock(app):
                        lock_free_during_download.append(True)
                except panel._UpdateBusy:
                    lock_free_during_download.append(False)
                return PAYLOAD

            with mock.patch.object(
                    panel, "panel_update_status",
                    return_value=dict(STATUS)), \
                    mock.patch.object(
                        panel, "_download_update_zip_cached",
                        side_effect=fake_download), \
                    mock.patch.object(
                        panel, "_apply_panel_update_locked",
                        return_value=(True, "ok")) as locked:
                ok, _msg = panel.apply_panel_update(
                    self.panel, conn)
            self.assertTrue(ok)
            self.assertEqual(lock_free_during_download, [True])
            # Prepared status+payload are handed to the locked
            # phase; it must not download again under the lock.
            self.assertEqual(
                locked.call_args.kwargs.get("payload"), PAYLOAD)
            self.assertEqual(
                locked.call_args.kwargs["status"]["version"],
                "9.9.9")
        finally:
            conn.close()

    def test_prepare_applies_cache_when_github_cut(self):
        # Seed a verified cache, then GitHub check fails.
        panel._download_update_zip_cached(
            self.panel, dict(STATUS),
            opener=lambda url, headers=None: _Resp(
                [PAYLOAD],
                headers={"Content-Length":
                         str(len(PAYLOAD))}))
        conn = self.conn()
        try:
            with mock.patch.object(
                    panel, "panel_update_status",
                    return_value={
                        "version": panel.PANEL_VERSION,
                        "available": False,
                        "check_failed": True, "sha256": ""}):
                status, payload, error = \
                    panel._prepare_panel_update(
                        self.panel, conn,
                        opener=lambda url, headers=None:
                        (_ for _ in ()).throw(
                            ConnectionError("github cut")))
            self.assertEqual(error, "")
            self.assertEqual(status["version"], "9.9.9")
            self.assertEqual(payload, PAYLOAD)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()


class Round47AuditFixes(unittest.TestCase):
    def test_trickle_read1_returns_early(self):
        # HTTPResponse.read(n) blocks for n bytes; read1 must
        # be used so deadline/throughput checks run.
        class Resp:
            def read(self, n=-1):
                raise AssertionError("read() used")
            def read1(self, n=-1):
                return b"x" * min(n, 7)
        self.assertEqual(panel._read_resp_chunk(Resp(), 65536),
                         b"x" * 7)

    def test_candidate_sha_mismatch_tries_next(self):
        payload = b"PK" + b"z" * 100
        sha = hashlib.sha256(payload).hexdigest()
        status = {"version": "9.9.9", "sha256": sha,
                  "zip_url": "https://github.com/a/z.zip"}
        calls = []
        def opener(url, headers=None):
            calls.append(url)
            body = b"<html>blocked</html>" \
                if "github.com/a" in url else payload
            return _Resp([body])
        with mock.patch.object(
                panel, "_update_zip_candidate_urls",
                return_value=["https://github.com/a/z.zip",
                              "https://objects.githubusercontent.com/b/z.zip"]):
            got = panel._download_update_zip(
                status, opener=opener)
        self.assertEqual(got, payload)
        # Round 62: the short HTML lane is retried on the
        # same candidate first (zero/short-body retry), then
        # the next candidate succeeds.
        self.assertGreaterEqual(len(calls), 2)
        self.assertIn("objects.githubusercontent.com", calls[-1])

    def test_theme_var_image_set_stripped(self):
        css = (':root{--x:"https://evil.example/x.png"} '
               'body{background:image-set(var(--x) 1x)}')
        out = panel._clean_theme_css(css)
        self.assertNotIn("image-set(var", out)

    def test_approved_pending_health_not_degraded(self):
        # Node2 live: approved + fresh heartbeat, health still
        # pending_approval from the credential-collecting
        # heartbeat -> must not read degraded/ناسالم.
        gw = {"enabled": 1, "approval_status": "approved",
              "last_heartbeat_at": NOW,
              "last_health_status": "pending_approval",
              "last_error": ""}
        self.assertTrue(panel.gateway_healthy(gw, NOW))
        self.assertEqual(panel.gateway_status_key(gw, NOW),
                         "online")
        gw["approval_status"] = "pending_approval"
        self.assertFalse(panel.gateway_healthy(gw, NOW))
