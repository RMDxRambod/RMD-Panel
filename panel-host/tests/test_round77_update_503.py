# -*- coding: utf-8 -*-
"""Round 77: update-check deadline enforcement, lane slices,
no API fallback after a network stall, stale-vs-failed
banner, update bookkeeping out of the writer queue, and
register-ip queue fairness.

Live shape: panel/node on 1.2.27, check ran >2min and
failed "deadline 90s received=65536" with latest-known
stale 1.2.26 while manual curl fetched the zip in ~23s;
register-ip 503'd twice before a Restart, then succeeded
at once.
"""
import io
import json
import os
import shutil
import sqlite3
import stat
import sys
import tempfile
import threading
import time
import types
import unittest
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
import app as panel

URL = ("https://github.com/RMDxRambod/RMD-Panel/releases/"
       "latest/download/panel-version.json")
NOW = 1_800_000_000


def _src():
    with open(os.path.join(os.path.dirname(panel.__file__),
                           "app.py"), encoding="utf-8") as fh:
        return fh.read()


class DeadlineEnforcement77Test(unittest.TestCase):
    def test_deadline_capped(self):
        soon = time.monotonic() + 2.0
        self.assertLessEqual(
            panel._deadline_capped(25.0, soon), 2.0)
        self.assertEqual(panel._deadline_capped(5.0, None), 5.0)
        past = time.monotonic() - 5.0
        self.assertEqual(
            panel._deadline_capped(25.0, past), 0.1)

    def test_bounded_open_no_grace_past_budget(self):
        started = time.monotonic()
        with self.assertRaises(TimeoutError):
            panel._bounded_open(lambda: time.sleep(5), 0.3)
        # Was join(timeout + 10): every proxy leg overshot
        # its slice by up to ten seconds.
        self.assertLess(time.monotonic() - started, 2.0)

    def test_redirect_carries_deadline(self):
        handler = panel._UpdateRedirectHandler()
        req = urllib.request.Request(URL)
        req._rmd_read_timeout = 20
        req._rmd_deadline_at = 123456.0
        new = handler.redirect_request(
            req, None, 302, "Found", {},
            "https://release-assets.githubusercontent.com/x")
        self.assertEqual(new._rmd_deadline_at, 123456.0)
        self.assertEqual(new._rmd_read_timeout, 20)

    def test_python_lane_gets_absolute_deadline(self):
        seen = {}

        def fake_curl(url, headers, deadline, max_bytes,
                      noproxy=False, **kw):
            raise TimeoutError("curl down")

        def fake_python(req, timeout=10, read_timeout=None,
                        force_proxy=False, deadline_at=None):
            seen["deadline_at"] = deadline_at
            seen["timeout"] = timeout
            raise OSError("python connection reset")

        started = time.monotonic()
        with mock.patch.object(
                panel, "_ambient_proxy_present",
                lambda: False), \
                mock.patch.object(panel, "_curl_update_open",
                                  fake_curl), \
                mock.patch.object(panel, "_update_urlopen",
                                  fake_python):
            with self.assertRaises(
                    panel._UpdateDownloadError):
                panel._download_update_bytes(
                    URL, 65536, max_attempts=2,
                    backoff_seconds=0,
                    overall_deadline_seconds=30,
                    sleep_fn=lambda s: None)
        self.assertIsNotNone(seen["deadline_at"])
        self.assertLessEqual(seen["deadline_at"],
                             started + 30.5)

    def test_deadline_error_reports_actual_budget(self):
        class SlowResp(io.BytesIO):
            status = 200
            headers = {}

            def geturl(self):
                return URL

            def read1(self, size=-1):
                time.sleep(0.35)
                return b"x" * 10

        with self.assertRaises(
                panel._UpdateDownloadError) as ctx:
            panel._download_update_bytes(
                URL, 65536, opener=lambda url: SlowResp(),
                max_attempts=1, backoff_seconds=0,
                deadline_at=time.monotonic() + 0.2,
                sleep_fn=lambda s: None)
        # The 90s/300s default must not banner for a
        # sub-second slice.
        self.assertNotIn("300s overall", str(ctx.exception))
        self.assertIn("received=10", str(ctx.exception))


class LaneSlice77Test(unittest.TestCase):
    def test_last_lane_not_starved(self):
        # 4 metadata lanes in a 60s version leg: was
        # 25+25+17+~0 (floor ate the tail).
        left, slices = 60.0, []
        for attempts_left in (4, 3, 2, 1):
            slice_s = panel._lane_slice_seconds(
                left, attempts_left, 65536)
            slices.append(slice_s)
            left -= slice_s
        self.assertEqual(slices, [25.0, 19.0, 8.0, 8.0])
        self.assertAlmostEqual(left, 0.0)

    def test_two_lane_version_leg(self):
        self.assertEqual(
            panel._lane_slice_seconds(60.0, 2, 65536), 30.0)
        self.assertEqual(
            panel._lane_slice_seconds(30.0, 1, 65536), 30.0)

    def test_zip_slices_keep_floor_and_reserve(self):
        self.assertEqual(panel._lane_slice_seconds(
            300.0, 4, 50 * 1024 * 1024), 75.0)
        left, slices = 120.0, []
        for attempts_left in (4, 3, 2, 1):
            slice_s = panel._lane_slice_seconds(
                left, attempts_left, 50 * 1024 * 1024)
            slices.append(slice_s)
            left -= slice_s
        self.assertTrue(all(s >= 20.0 for s in slices),
                        slices)


class CheckFlow77Test(unittest.TestCase):
    def test_no_api_fallback_after_network_stall(self):
        calls = []

        def fake_fetch(url, limit, opener=None,
                       deadline_at=None):
            calls.append(url)
            raise panel._UpdateDownloadError(
                "update download deadline exceeded "
                "(60s overall budget, received=65536)",
                received=65536, download_deadline=True)

        errors = []
        with mock.patch.object(panel, "_fetch_update_bytes",
                               fake_fetch):
            found = panel.fetch_panel_update(
                error_out=errors)
        self.assertIsNone(found)
        # Direct leg only: the 2MiB API fallback over the
        # same dead egress is what stretched the check
        # past two minutes.
        self.assertEqual(len(calls), 1)
        self.assertIn("panel-version.json", calls[0])
        self.assertTrue(errors)

    def test_api_fallback_for_unusable_direct_answer(self):
        calls = []

        def fake_fetch(url, limit, opener=None,
                       deadline_at=None):
            calls.append(url)
            if "api.github.com" in url:
                return json.dumps({
                    "tag_name": "v" + panel.PANEL_VERSION,
                    "assets": [{
                        "name": panel.PANEL_ZIP_ASSET,
                        "browser_download_url":
                            "https://github.com/%s/releases/"
                            "download/v%s/%s" % (
                                panel.UPDATE_REPO,
                                panel.PANEL_VERSION,
                                panel.PANEL_ZIP_ASSET)},
                    ],
                    "published_at": "",
                }).encode()
            return b'{"version":"not-a-version"}'

        with mock.patch.object(panel, "_fetch_update_bytes",
                               fake_fetch):
            found = panel.fetch_panel_update()
        self.assertIsNotNone(found)
        self.assertEqual(found["version"],
                         panel.PANEL_VERSION)
        self.assertEqual(len(calls), 2)

    def test_check_budget_contract(self):
        self.assertEqual(
            panel._UPDATE_CHECK_DEADLINE_SECONDS, 120.0)
        self.assertEqual(
            panel._UPDATE_CHECK_VERSION_FRACTION, 0.5)
        self.assertEqual(
            panel._UPDATE_CHECK_LEASE_SECONDS, 180)
        self.assertGreaterEqual(
            panel._UPDATE_CHECK_LEASE_SECONDS,
            panel._UPDATE_CHECK_DEADLINE_SECONDS + 60)


class CurlLane77Test(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.mkdtemp(prefix="rmd-round77-")
        self.addCleanup(shutil.rmtree, self._dir,
                        ignore_errors=True)

    def _fake_curl(self, body_code):
        path = os.path.join(self._dir, "curl")
        script = (
            "#!/usr/bin/env python3\n"
            "import os, sys, time\n"
            "argv = sys.argv[1:]\n"
            "hdr = body = ''\n"
            "for i, a in enumerate(argv):\n"
            "    if a == '-D': hdr = argv[i + 1]\n"
            "    if a == '-o': body = argv[i + 1]\n"
            "with open(body + '.argv', 'w') as fh:\n"
            "    fh.write(repr(argv))\n"
        ) + body_code
        with open(path, "w") as fh:
            fh.write(script)
        os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
        return path

    def _temp_paths(self):
        paths = []
        for suffix in ("body", "hdr", "err"):
            fd, path = tempfile.mkstemp(
                prefix="rmd77-%s-" % suffix, dir=self._dir)
            os.close(fd)
            paths.append(path)
        return tuple(paths)

    def test_user_agent_and_accept_forwarded(self):
        # Round 78: forwarded ONLY to api.github.com; the
        # asset-host curl lane stays identical to shell
        # curl (see test_round78_regressions).
        fake = self._fake_curl(
            "with open(hdr, 'w') as fh:\n"
            "    fh.write('HTTP/1.1 200 OK\\r\\n"
            "content-length: 2\\r\\n\\r\\n')\n"
            "with open(body, 'wb') as fh: fh.write(b'{}')\n")
        body_path = os.path.join(self._dir, "body0")
        paths = (body_path,
                 os.path.join(self._dir, "hdr0"),
                 os.path.join(self._dir, "err0"))
        for path in paths:
            open(path, "wb").close()
        with mock.patch.object(panel.shutil, "which",
                               lambda name: fake), \
                mock.patch.object(panel, "_curl_temp_paths",
                                  lambda: paths):
            resp = panel._curl_update_open(
                "https://api.github.com/repos/RMDxRambod/"
                "RMD-Panel/releases/latest",
                {"User-Agent": "RMD-PANEL",
                 "Accept": "application/octet-stream"},
                time.monotonic() + 25, 65536,
                stall_profile="metadata")
            with resp:
                self.assertEqual(resp.read(), b"{}")
        with open(body_path + ".argv") as fh:
            argv = fh.read()
        self.assertIn("User-Agent: RMD-PANEL", argv)
        self.assertIn("Accept: application/octet-stream",
                      argv)

    def test_header_growth_is_progress_not_stall(self):
        fake = self._fake_curl(
            "with open(hdr, 'w') as fh:\n"
            "    fh.write('HTTP/1.1 200 OK\\r\\n')\n"
            "for i in range(4):\n"
            "    time.sleep(0.3)\n"
            "    with open(hdr, 'a') as fh:\n"
            "        fh.write('x-h%d: 1\\r\\n' % i)\n"
            "with open(hdr, 'a') as fh:\n"
            "    fh.write('content-length: 2\\r\\n\\r\\n')\n"
            "with open(body, 'wb') as fh: fh.write(b'{}')\n")
        with mock.patch.object(panel.shutil, "which",
                               lambda name: fake), \
                mock.patch.object(
                    panel, "_curl_temp_paths",
                    self._temp_paths), \
                mock.patch.object(
                    panel, "_CURL_METADATA_STALL_SECONDS",
                    0.9):
            resp = panel._curl_update_open(
                URL, {}, time.monotonic() + 25, 65536,
                stall_profile="metadata")
            with resp:
                self.assertEqual(resp.read(), b"{}")


class WriterQueue77Test(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.mkdtemp(prefix="rmd-round77-db-")
        self.addCleanup(shutil.rmtree, self._dir,
                        ignore_errors=True)
        self.db_path = os.path.join(self._dir, "panel.db")
        conn = sqlite3.connect(self.db_path)
        conn.execute("CREATE TABLE settings(key TEXT PRIMARY "
                     "KEY, value TEXT)")
        conn.commit()
        conn.close()
        self.clock = [NOW]
        self.app = types.SimpleNamespace(
            now=lambda: self.clock[0], cfg={})

    def _hold_write_lock(self, seconds):
        holder = sqlite3.connect(
            self.db_path, check_same_thread=False)
        holder.execute("BEGIN IMMEDIATE")
        holder.execute(
            "INSERT INTO settings(key,value) "
            "VALUES('holder','1')")

        def release():
            time.sleep(seconds)
            holder.commit()
            holder.close()

        threading.Thread(target=release, daemon=True).start()
        return holder

    def test_store_result_retries_outside_queue(self):
        self._hold_write_lock(0.5)
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute("PRAGMA busy_timeout=10000")
            started = time.monotonic()
            panel._store_update_result(
                self.app, conn, False, "boom")
            elapsed = time.monotonic() - started
            self.assertLess(elapsed, 3.0)
            self.assertEqual(
                conn.execute(
                    "PRAGMA busy_timeout").fetchone()[0],
                10000)
            self.assertEqual(
                panel.get_setting(
                    conn, "panel_update_last_result", ""),
                "failed: boom")
        finally:
            conn.close()

    def test_check_claim_persist_under_writer_contention(self):
        self._hold_write_lock(0.4)
        conn = sqlite3.connect(self.db_path)
        try:
            with mock.patch.object(
                    panel, "fetch_panel_update",
                    lambda opener=None, error_out=None: None):
                status = panel.panel_update_status(
                    self.app, conn, force=True)
            self.assertTrue(status["check_failed"])
            self.assertEqual(
                panel.get_setting(
                    conn, "panel_update_check_lease_at", ""),
                "0")
        finally:
            conn.close()

    def test_stamps_record_finish_time(self):
        def slow_fetch(opener=None, error_out=None):
            self.clock[0] = NOW + 120
            if error_out is not None:
                error_out.append("deadline exceeded")
            return None

        conn = sqlite3.connect(self.db_path)
        try:
            with mock.patch.object(panel,
                                   "fetch_panel_update",
                                   slow_fetch):
                panel.panel_update_status(
                    self.app, conn, force=True)
            self.assertEqual(
                panel.get_setting(
                    conn, "panel_update_last_attempt_at", ""),
                str(NOW + 120))
            self.assertEqual(
                panel.get_setting(
                    conn, "panel_update_check_error_at", ""),
                str(NOW + 120))
        finally:
            conn.close()


class BannerAndRegisterIp77Test(unittest.TestCase):
    def test_failed_outranks_stale_banner(self):
        src = _src()
        page = src[src.index(
            "def handle_panel_update(app, req, conn):"):]
        self.assertLess(
            page.index('elif status.get("check_failed"):'),
            page.index('elif status.get("stale"):'))

    def test_register_ip_queue_and_total_budget(self):
        src = _src()
        dispatch = src[src.index("def _dispatch_inner"):]
        self.assertIn("min(3000, DB_BUSY_TIMEOUT_MS)",
                      dispatch)
        self.assertIn("4 if _register_ip_post else 1", src)
        self.assertIn("_dispatch_started > 14", src)

    def test_install_command_untouched(self):
        self.assertTrue(
            "install-rmd-node.sh | sudo bash -s -- install"
            in _src())


if __name__ == "__main__":
    unittest.main()
