# -*- coding: utf-8 -*-
"""Round 75: curl stall detection, duplicate-lane removal,
check budget/lease, prefetch flag release, stale banner."""
import io, os, shutil, sqlite3, stat, sys, tempfile, threading
import time, types, unittest
from unittest import mock
sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
import app as panel

URL = ("https://github.com/RMDxRambod/RMD-Panel/releases/"
       "latest/download/panel-version.json")
NOW = 1_800_000_000


def _fake_curl(directory, body_code):
    path = os.path.join(directory, "curl")
    script = (
        "#!/usr/bin/env python3\n"
        "import os, sys, time\n"
        "argv = sys.argv[1:]\n"
        "hdr = body = ''\n"
        "for i, a in enumerate(argv):\n"
        "    if a == '-D': hdr = argv[i + 1]\n"
        "    if a == '-o': body = argv[i + 1]\n"
        "def write(headers, data=b''):\n"
        "    with open(hdr, 'w') as fh: fh.write(headers)\n"
        "    with open(body, 'wb') as fh: fh.write(data)\n"
    ) + body_code
    with open(path, "w") as fh:
        fh.write(script)
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
    return path


class FakeResp(io.BytesIO):
    status = 200
    headers = {}
    def geturl(self): return URL


class CurlStall75Test(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.mkdtemp(prefix="rmd-round75-")
        self.addCleanup(shutil.rmtree, self._dir,
                        ignore_errors=True)

    def test_metadata_no_growth_killed_fast(self):
        fake = _fake_curl(self._dir, "time.sleep(30)\n")
        started = time.monotonic()
        with mock.patch.object(panel.shutil, "which",
                               lambda name: fake), \
                mock.patch.object(
                    panel, "_CURL_METADATA_STALL_SECONDS", 0.6):
            with self.assertRaises(TimeoutError) as ctx:
                panel._curl_update_open(
                    URL, {}, time.monotonic() + 25, 65536,
                    stall_profile="metadata")
        self.assertLess(time.monotonic() - started, 8)
        self.assertIn("metadata stall", str(ctx.exception))

    def test_zip_below_floor_killed_partial_salvaged(self):
        fake = _fake_curl(
            self._dir,
            "write('HTTP/1.1 200 OK\\r\\n"
            "content-length: 100000\\r\\n\\r\\n', b'x' * 100)\n"
            "time.sleep(30)\n")
        started = time.monotonic()
        with mock.patch.object(panel.shutil, "which",
                               lambda name: fake), \
                mock.patch.object(
                    panel, "_CURL_ZIP_STALL_WINDOW_SECONDS", 0.6):
            resp = panel._curl_update_open(
                URL, {}, time.monotonic() + 25, 50 * 1024 * 1024,
                stall_profile="zip", stall_floor_bps=16384)
            with resp:
                self.assertEqual(len(resp.read()), 100)
        self.assertLess(time.monotonic() - started, 8)

    def test_metadata_growing_body_not_killed(self):
        fake = _fake_curl(
            self._dir,
            "write('HTTP/1.1 200 OK\\r\\n"
            "content-length: 5\\r\\n\\r\\n', b'a')\n"
            "for ch in b'bcde':\n"
            "    time.sleep(0.3)\n"
            "    with open(body, 'ab') as fh: fh.write(bytes([ch]))\n")
        with mock.patch.object(panel.shutil, "which",
                               lambda name: fake), \
                mock.patch.object(
                    panel, "_CURL_METADATA_STALL_SECONDS", 0.9):
            resp = panel._curl_update_open(
                URL, {}, time.monotonic() + 25, 65536,
                stall_profile="metadata")
            with resp:
                self.assertEqual(resp.read(), b"abcde")

    def test_no_speed_flags_in_argv(self):
        src = open(os.path.join(
            os.path.dirname(panel.__file__), "app.py"),
            encoding="utf-8").read()
        lane = src[src.index("def _curl_update_open"):]
        lane = lane[:lane.index("def _update_opener")]
        self.assertNotIn('"--speed-', lane)


class LaneDedup75Test(unittest.TestCase):
    def _run(self, proxy_present):
        curl_calls, py_forces = [], []

        def fake_curl(url, headers, deadline, max_bytes,
                      noproxy=False, **kw):
            curl_calls.append(noproxy)
            raise TimeoutError("curl down")

        def fake_python(req, timeout=10, read_timeout=None,
                        force_proxy=False, deadline_at=None):
            py_forces.append(force_proxy)
            raise OSError("python connection reset")

        with mock.patch.object(panel, "_ambient_proxy_present",
                               lambda: proxy_present), \
                mock.patch.object(panel, "_curl_update_open",
                                  fake_curl), \
                mock.patch.object(panel, "_update_urlopen",
                                  fake_python):
            with self.assertRaises(
                    panel._UpdateDownloadError) as ctx:
                panel._download_update_bytes(
                    URL, 65536, max_attempts=2, backoff_seconds=0,
                    overall_deadline_seconds=30,
                    sleep_fn=lambda s: None)
        return curl_calls, py_forces, ctx.exception.attempts

    def test_no_proxy_drops_duplicate_lanes(self):
        curl_calls, py_forces, attempts = self._run(False)
        # curl once (no identical curl-direct), Python direct
        # once (no impossible python-proxy).
        self.assertEqual(curl_calls, [False])
        self.assertEqual(py_forces, [False])
        self.assertEqual(attempts, 2)

    def test_proxy_keeps_all_four_lanes(self):
        curl_calls, py_forces, attempts = self._run(True)
        self.assertEqual(curl_calls, [False, True])
        self.assertEqual(py_forces, [False, True])
        self.assertEqual(attempts, 4)


class CheckBudgetLease75Test(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.mkdtemp(prefix="rmd-round75-db-")
        self.addCleanup(shutil.rmtree, self._dir,
                        ignore_errors=True)
        self.db_path = os.path.join(self._dir, "panel.db")
        conn = sqlite3.connect(self.db_path)
        conn.execute("CREATE TABLE settings(key TEXT PRIMARY "
                     "KEY, value TEXT)")
        conn.commit()
        conn.close()
        self.app = types.SimpleNamespace(now=lambda: NOW, cfg={})

    def conn(self):
        return sqlite3.connect(self.db_path)

    def seed(self, **settings):
        conn = self.conn()
        try:
            for k, v in settings.items():
                panel.set_setting(conn, k, v)
            conn.commit()
        finally:
            conn.close()

    def stored(self, key):
        conn = self.conn()
        try:
            return panel.get_setting(conn, key, "")
        finally:
            conn.close()

    def test_version_capped_sums_reserved_total_60(self):
        deadlines = {}

        def fake_fetch(url, limit, opener=None, deadline_at=None):
            deadlines[url.rsplit("/", 1)[-1]] = deadline_at
            if url.endswith("panel-version.json"):
                return b'{"version":"99.0.0"}'
            return (b"a" * 64 + b"  " +
                    panel.PANEL_ZIP_ASSET.encode() + b"\n")

        started = time.monotonic()
        with mock.patch.object(panel, "_fetch_update_bytes",
                               fake_fetch), \
                mock.patch.object(panel, "_touch_update_lock",
                                  lambda: None):
            found = panel.fetch_panel_update()
        self.assertIsNotNone(found)
        version_dl = deadlines["panel-version.json"] - started
        sums_dl = deadlines["SHA256SUMS.txt"] - started
        self.assertLessEqual(version_dl, 61.0)   # round77: 50% of 120s
        self.assertGreater(sums_dl, version_dl)  # reserved
        self.assertLessEqual(sums_dl, 120.5)     # round77 total
        self.assertEqual(panel._UPDATE_CHECK_LEASE_SECONDS, 180)

    def test_lease_cleared_in_finally_on_fetch_exception(self):
        def boom(opener=None, error_out=None):
            raise RuntimeError("fetch exploded")

        conn = self.conn()
        try:
            with mock.patch.object(panel, "fetch_panel_update",
                                   boom):
                with self.assertRaises(RuntimeError):
                    panel.panel_update_status(
                        self.app, conn, force=True)
        finally:
            conn.close()
        self.assertEqual(
            self.stored("panel_update_check_lease_at"), "0")

    def test_finally_never_clears_another_workers_lease(self):
        def takeover(opener=None, error_out=None):
            other = sqlite3.connect(self.db_path)
            try:
                panel.set_setting(
                    other, "panel_update_check_lease_at",
                    "%d:other" % NOW)
                other.commit()
            finally:
                other.close()
            return None

        conn = self.conn()
        try:
            with mock.patch.object(panel, "fetch_panel_update",
                                   takeover):
                panel.panel_update_status(
                    self.app, conn, force=True)
        finally:
            conn.close()
        self.assertEqual(
            self.stored("panel_update_check_lease_at"),
            "%d:other" % NOW)

    def test_lease_window_is_180(self):
        # 100s-old lease: a check really is in progress.
        self.seed(panel_update_check_lease_at="%d:x" % (NOW - 100),
                  panel_update_latest='{"version":"0.0.1"}')
        conn = self.conn()
        try:
            with mock.patch.object(
                    panel, "fetch_panel_update",
                    side_effect=AssertionError("must not fetch")):
                status = panel.panel_update_status(
                    self.app, conn, force=True)
        finally:
            conn.close()
        self.assertTrue(status["check_in_progress"])
        self.assertTrue(status["stale"])
        # 260s-old lease: stale (round77 lease 180), fetch runs.
        self.seed(panel_update_check_lease_at="%d:x" % (NOW - 260))
        conn = self.conn()
        try:
            with mock.patch.object(
                    panel, "fetch_panel_update",
                    lambda opener=None, error_out=None: None):
                status = panel.panel_update_status(
                    self.app, conn, force=True)
        finally:
            conn.close()
        self.assertFalse(status["check_in_progress"])


class PrefetchFlag75Test(unittest.TestCase):
    def test_prefetch_does_not_hold_check_flag(self):
        seen = {}
        done = threading.Event()

        class FakeConn:
            def close(self): pass
            def rollback(self): pass

        app = types.SimpleNamespace(
            db=lambda **kw: FakeConn(), cfg={})

        def fake_status(app_, conn, force=False):
            return {"available": True, "sha256": "a" * 64,
                    "blacklisted": False, "version": "99.0.0"}

        def fake_prefetch(app_, status):
            seen["running_during_prefetch"] = getattr(
                app_, "_update_check_running", None)
            done.set()

        with mock.patch.object(panel, "panel_update_status",
                               fake_status), \
                mock.patch.object(
                    panel, "_live_update_run_record",
                    lambda app_: None), \
                mock.patch.object(
                    panel, "_download_update_zip_cached",
                    fake_prefetch):
            self.assertTrue(panel._kick_update_check(app,
                                                     force=True))
            self.assertTrue(done.wait(5))
        self.assertIs(seen["running_during_prefetch"], False)


class Banner75Test(unittest.TestCase):
    def test_stale_separate_from_in_progress(self):
        src = open(os.path.join(
            os.path.dirname(panel.__file__), "app.py"),
            encoding="utf-8").read()
        self.assertNotIn(
            'status.get("check_in_progress") or '
            'status.get("stale")', src)
        self.assertIn(
            'elif status.get("check_in_progress"):', src)
        self.assertIn('elif status.get("stale"):', src)


if __name__ == "__main__":
    unittest.main()
