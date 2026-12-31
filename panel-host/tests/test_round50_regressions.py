# -*- coding: utf-8 -*-
"""Round 50 regressions.

1. Update discovery tries direct latest/download assets
   first; a trickling api.github.com leg must not delay it.
2. Pre-update backup skips nested manual archives and
   screenshots left in the install tree.
3. Fetch/download budgets fail a trickle fast.

Run from panel-host/:
  python3 -m unittest tests.test_round50_regressions -v
"""
import hashlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import app as panel  # noqa: E402


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def geturl(self):
        return ""


class DirectFetchFirstTest(unittest.TestCase):
    def test_direct_assets_before_api(self):
        sha = hashlib.sha256(b"zip").hexdigest()
        seen = []

        def opener(url, headers=None):
            seen.append(url)
            if url.endswith("panel-version.json"):
                return _Resp(json.dumps(
                    {"version": "9.9.9"}).encode())
            if url.endswith("SHA256SUMS.txt"):
                return _Resp(("%s  %s\n" % (
                    sha, panel.PANEL_ZIP_ASSET)).encode())
            raise AssertionError("API must not be called: " + url)

        status = panel.fetch_panel_update(opener=opener)
        self.assertEqual(status["version"], "9.9.9")
        self.assertEqual(status["sha256"], sha)
        self.assertTrue(all(
            "api.github.com" not in u for u in seen))

    def test_budgets_fail_trickle_fast(self):
        # Round 52: prepare runs outside the lock, so the
        # metadata budget is realistic for shared-host egress
        # (15s killed live updates before the zip started);
        # it must still be bounded. Round 73: four lanes share
        # the budget, so 45s starved each lane to ~11s and the
        # live check died on deadline; floor is now 90s.
        self.assertLessEqual(
            panel._UPDATE_FETCH_DEADLINE_SECONDS, 90)
        self.assertGreaterEqual(
            panel._UPDATE_FETCH_DEADLINE_SECONDS, 90)
        self.assertGreaterEqual(
            panel._UPDATE_DOWNLOAD_MIN_BPS, 16384)


class BackupSkipsArchivesTest(unittest.TestCase):
    def test_backup_skips_nested_archives(self):
        tmp = tempfile.mkdtemp(prefix="rmd-r50-")
        self.addCleanup(lambda: __import__("shutil").rmtree(
            tmp, ignore_errors=True))
        install = os.path.join(tmp, "panel-host")
        os.makedirs(os.path.join(install, "screenshots"))
        for name, data in (
                ("app.py", b"PANEL_VERSION='1'\n"),
                ("dns_sales.py", b"# x\n"),
                ("miniapp.py", b"# x\n"),
                ("before-manual.tgz", b"z" * 1000),
                ("old.zip", b"z" * 1000),
                (os.path.join("screenshots", "a.png"),
                 b"z" * 1000)):
            with open(os.path.join(install, name), "wb") as fh:
                fh.write(data)

        class _App:
            cfg = {"db_path": os.path.join(
                tmp, "panel-data", "panel.db")}

            def now(self):
                return 1234567890

        os.makedirs(os.path.join(tmp, "panel-data"))
        path = panel._create_update_backup(_App(), install)
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
        self.assertIn("app.py", names)
        self.assertNotIn("before-manual.tgz", names)
        self.assertNotIn("old.zip", names)
        self.assertFalse(any(
            n.startswith("screenshots/") for n in names))


class SlowConnectDownloadTest(unittest.TestCase):
    """Round 51 live 1.2.0: a slow/blackholed connect ate
    the throughput window, so the retry was aborted as
    "too slow, received=0" before it ever opened and the
    candidate URLs were never tried (curl worked)."""

    URL = ("https://github.com/RMDxRambod/RMD-Panel/"
           "releases/download/v9.9.9/RMD-PANEL-Host-cPanel.zip")

    def test_retry_after_slow_connect_timeout(self):
        calls = []

        def opener(url, headers=None):
            calls.append(url)
            if len(calls) == 1:
                time.sleep(0.3)
                raise TimeoutError("timed out")
            return _Resp(b"x" * 100000)

        out = panel._download_update_bytes(
            self.URL, 10 ** 7, opener=opener, max_attempts=4,
            backoff_seconds=0.01, overall_deadline_seconds=30,
            min_throughput_bps=16384,
            throughput_window_seconds=0.2)
        self.assertEqual(len(out), 100000)
        self.assertEqual(len(calls), 2)

    def test_fast_transfer_after_slow_connect(self):
        class Resp(io.BytesIO):
            def read1(self, n=-1):
                if self.tell() == 0:
                    return self.read(100)
                return self.read(n)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def geturl(self):
                return ""

        def opener(url, headers=None):
            time.sleep(0.3)
            return Resp(b"x" * 100000)

        out = panel._download_update_bytes(
            self.URL, 10 ** 7, opener=opener,
            backoff_seconds=0.01, overall_deadline_seconds=30,
            min_throughput_bps=16384,
            throughput_window_seconds=0.2)
        self.assertEqual(len(out), 100000)


    def test_refused_and_dns_blip_are_transient(self):
        import urllib.error
        for reason in (
                ConnectionRefusedError(
                    111, "Connection refused"),
                OSError("Temporary failure in name resolution")):
            self.assertTrue(panel._is_transient_download_error(
                urllib.error.URLError(reason)), reason)


class CrossWorkerRunClaimTest(unittest.TestCase):
    """Round 51: two app objects over one data dir stand in
    for two Passenger workers. The second must join the
    first's run, not start its own; a dead holder's record
    (Restart) must neither banner nor block."""

    def _app(self, tmp):
        class _App:
            cfg = {"db_path": os.path.join(
                tmp, "panel-data", "panel.db")}

            def now(self):
                return int(time.time())

        return _App()

    def test_second_worker_joins_and_dead_record_clears(self):
        tmp = tempfile.mkdtemp(prefix="rmd-r51-")
        self.addCleanup(lambda: __import__("shutil").rmtree(
            tmp, ignore_errors=True))
        os.makedirs(os.path.join(tmp, "panel-data"))
        worker_a = self._app(tmp)
        worker_b = self._app(tmp)
        run, busy = panel._claim_update_run(worker_a, "update")
        self.assertIsNotNone(run, busy)
        try:
            joined, busy2 = panel._claim_update_run(
                worker_b, "update")
            self.assertEqual(busy2, "")
            self.assertTrue(joined.get("joined"))
            self.assertEqual(joined["token"], run["token"])
            other, busy3 = panel._claim_update_run(
                worker_b, "rollback")
            self.assertIsNone(other)
            self.assertTrue(busy3)
            info = panel._update_operation_info(worker_b)
            self.assertEqual(info["source"], "run")
            self.assertEqual(info["started_wall"],
                             run["started_wall"])
        finally:
            panel._finish_update_run(worker_a, run)
        # Dead holder (Restart): fresh heartbeat, dead pid.
        path = panel._update_run_path(worker_b)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({
                "token": "dead", "action": "update",
                "phase": "download", "version": "9.9.9",
                "started_wall": int(time.time()),
                "progress_wall": int(time.time()),
                "pid": 2 ** 30, "app_id": 0}, fh)
        self.assertIsNone(
            panel._live_update_run_record(worker_b))
        run2, busy4 = panel._claim_update_run(
            worker_b, "update")
        self.assertIsNotNone(run2, busy4)
        self.assertFalse(run2.get("joined"))
        panel._finish_update_run(worker_b, run2)


if __name__ == "__main__":
    unittest.main()


class ThemeRawTextTest(unittest.TestCase):
    def test_raw_text_tags_cannot_swallow_form(self):
        for tag in ("plaintext", "xmp", "textarea",
                    "noembed", "noframes"):
            clean, _removed = panel.sanitize_theme_html(
                "<body><%s>junk" % tag)
            self.assertNotIn("<%s" % tag, clean, tag)


class CachedZipNoMetaTest(unittest.TestCase):
    def test_zip_without_meta_is_found(self):
        tmp = tempfile.mkdtemp(prefix="rmd-r50-cache-")
        self.addCleanup(lambda: __import__("shutil").rmtree(
            tmp, ignore_errors=True))
        payload = b"verified-zip-bytes"
        sha = hashlib.sha256(payload).hexdigest()

        class _App:
            cfg = {"db_path": os.path.join(
                tmp, "panel-data", "panel.db")}

            def now(self):
                return 1234567890

        app = _App()
        cache = panel._update_cache_dir(app)
        os.makedirs(cache)
        with open(os.path.join(
                cache, "9.9.9-%s.zip" % sha[:16]), "wb") as fh:
            fh.write(payload)
        found = panel._cached_update_status(app)
        self.assertIsNotNone(found)
        self.assertEqual(found["version"], "9.9.9")
        self.assertEqual(found["sha256"], sha)
