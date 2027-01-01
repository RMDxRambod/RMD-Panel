# -*- coding: utf-8 -*-
"""Round 84 host regressions (panel update path).

1. One 420s prepare budget from click/attempt to the end
   of the download: check + download-mutex wait + download
   share it, the mutex wait heartbeats with real detail,
   and a late download only gets the remaining budget.
2. Background cache-prepare retry with 2/5/15-minute
   backoff after download/prefetch/check failure,
   independent of the auto-install toggle; it only fills
   the cache, never installs.
3. Auto-update kicks its own thread from periodic instead
   of blocking the later periodic steps inline.
4. Durable update intent written before the run starts;
   a dead run's leftover intent reconciles into a stored
   failed result instead of the banner vanishing.
"""
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None


def newer_version():
    parts = [int(p) for p in panel.PANEL_VERSION.split(".")]
    parts[1] += 1
    return ".".join(str(p) for p in parts)


class FakeApp:
    def __init__(self, tmp, cfg_extra=None):
        self.data = os.path.join(tmp, "panel-data")
        os.makedirs(self.data, exist_ok=True)
        self.db_path = os.path.join(self.data, "panel.db")
        self.cfg = {"db_path": self.db_path}
        if cfg_extra:
            self.cfg.update(cfg_extra)
        conn = self.db()
        try:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS settings("
                "key TEXT PRIMARY KEY, value TEXT)")
            conn.commit()
        finally:
            conn.close()

    def now(self):
        return int(time.time())

    def db(self, busy_timeout_ms=None):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn


class Round84Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="rmd-r84-")
        self.addCleanup(shutil.rmtree, self.tmp,
                        ignore_errors=True)
        self.app = FakeApp(self.tmp)

    def setting(self, key):
        conn = self.app.db()
        try:
            return panel.get_setting(conn, key, "")
        finally:
            conn.close()

    def set_setting(self, key, value):
        conn = self.app.db()
        try:
            panel.set_setting(conn, key, value)
            conn.commit()
        finally:
            conn.close()

    def status(self, **overrides):
        status = {
            "version": newer_version(),
            "sha256": "a" * 64,
            "zip_url": (
                "https://github.com/%s/releases/download/"
                "v%s/%s" % (panel.UPDATE_REPO,
                            newer_version(),
                            panel.PANEL_ZIP_ASSET)),
            "available": True,
            "blacklisted": False,
        }
        status.update(overrides)
        return status


class PrepareBudgetTest(Round84Base):
    def test_check_leg_draws_from_prepare_budget(self):
        seen = {}

        def fake_fetch(url, limit, opener=None, attempts=2,
                       deadline_at=None):
            seen["deadline_at"] = deadline_at
            return json.dumps(
                {"version": panel.PANEL_VERSION}
            ).encode("utf-8")

        started = time.monotonic()
        token = panel._begin_prepare_budget(seconds=30)
        try:
            with mock.patch.object(
                    panel, "_fetch_update_bytes", fake_fetch):
                found = panel.fetch_panel_update()
        finally:
            panel._end_prepare_budget(token)
        self.assertIsNotNone(found)
        # Capped by the 30s prepare budget, not the 120s
        # standalone check cap.
        self.assertLessEqual(seen["deadline_at"],
                             started + 31)
        self.assertGreater(seen["deadline_at"], started)

    def test_exhausted_budget_fails_check_and_download(self):
        token = panel._begin_prepare_budget(seconds=-1)
        try:
            errors = []
            self.assertIsNone(panel.fetch_panel_update(
                error_out=errors))
            self.assertTrue(any(
                "prepare budget" in e for e in errors))
        finally:
            panel._end_prepare_budget(token)
        calls = []
        with self.assertRaises(
                panel._UpdateDownloadError) as ctx:
            panel._download_update_zip(
                self.status(),
                opener=lambda *a, **k: calls.append(a),
                deadline_at=time.monotonic() - 1)
        self.assertTrue(ctx.exception.download_deadline)
        self.assertEqual(calls, [])
        message = panel._update_download_error_message(
            ctx.exception)
        self.assertIn("بودجهٔ آماده‌سازی", message)
        self.assertIn("دانلود", message)

    def test_download_gets_only_remaining_budget(self):
        seen = {}

        def fake_download(status, opener=None, initial=b"",
                          deadline_at=None):
            seen["deadline_at"] = deadline_at
            return b"zip-bytes"

        deadline = time.monotonic() + 42
        with mock.patch.object(
                panel, "_download_update_zip", fake_download):
            payload = panel._download_update_zip_cached(
                self.app, self.status(),
                deadline_at=deadline)
        self.assertEqual(payload, b"zip-bytes")
        self.assertEqual(seen["deadline_at"], deadline)

    @unittest.skipIf(fcntl is None, "flock unavailable")
    def test_mutex_wait_heartbeats_with_detail(self):
        mutex = panel._update_download_mutex(self.app)
        os.makedirs(os.path.dirname(mutex.path),
                    exist_ok=True)
        holder = open(mutex.path, "a+")
        fcntl.flock(holder.fileno(), fcntl.LOCK_EX)
        run = {
            "token": "tok84", "action": "update",
            "phase": "download", "version": newer_version(),
            "started_wall": int(time.time()) - 10,
            "phase_started_wall": int(time.time()) - 10,
            "progress_wall": int(time.time()) - 10,
            "prepare_deadline_wall": int(time.time()) + 60,
            "_path": panel._update_run_path(self.app),
            "_app_id": id(self.app),
            "_file_touch_mono": 0,
        }
        ctx = panel._UPDATE_RUN_CTX.set(run)
        try:
            started = time.monotonic()
            with self.assertRaises(
                    panel._UpdateDownloadError) as ctx_exc:
                panel._download_update_zip_cached(
                    self.app, self.status(),
                    deadline_at=started + 0.7)
            elapsed = time.monotonic() - started
        finally:
            panel._UPDATE_RUN_CTX.reset(ctx)
            fcntl.flock(holder.fileno(), fcntl.LOCK_UN)
            holder.close()
        # Waited inside the budget, then failed retryable
        # instead of stacking a fresh 330s wait.
        self.assertGreaterEqual(elapsed, 0.6)
        self.assertLess(elapsed, 5)
        self.assertTrue(ctx_exc.exception.download_deadline)
        # Heartbeat + real detail while waiting.
        self.assertEqual(run.get("detail_code"),
                         "download_mutex_wait")
        self.assertIsNotNone(run.get("detail_remaining"))
        self.assertLessEqual(run["detail_remaining"], 1)
        self.assertGreaterEqual(
            run["progress_wall"], int(time.time()) - 2)
        info = {"action": "update", "phase": "download",
                "version": newer_version(),
                "started_wall": run["started_wall"],
                "progress_wall": run["progress_wall"],
                "detail_code": run["detail_code"],
                "detail_remaining": 65}
        fa = panel._update_busy_message(
            self.app, info, lang="fa")
        self.assertIn("در انتظار پایان دانلود پس‌زمینه", fa)
        self.assertIn("بودجهٔ آماده‌سازی", fa)
        en = panel._update_busy_message(
            self.app, info, lang="en")
        self.assertIn("waiting for the background "
                      "download", en)

    def test_liveness_capped_by_prepare_deadline(self):
        now = time.time()
        # Fresh heartbeat but past deadline + margin: dead.
        self.assertFalse(panel._update_run_provably_live(
            "download", now - 500, now - 5, 120, now=now,
            phase_started_wall=now - 500,
            prepare_deadline_wall=now - 120))
        # Inside the deadline: live.
        self.assertTrue(panel._update_run_provably_live(
            "download", now - 100, now - 5, 120, now=now,
            phase_started_wall=now - 100,
            prepare_deadline_wall=now + 300))

    def test_claim_arms_deadline_and_intent(self):
        before = int(time.time())
        run, busy = panel._claim_update_run(
            self.app, "update")
        self.assertEqual(busy, "")
        self.assertFalse(run.get("joined"))
        self.assertGreaterEqual(
            run["prepare_deadline_wall"],
            before + int(
                panel._UPDATE_PREPARE_DEADLINE_SECONDS) - 2)
        self.assertLessEqual(
            run["prepare_deadline_wall"],
            int(time.time()) + int(
                panel._UPDATE_PREPARE_DEADLINE_SECONDS) + 2)
        intent = panel._read_update_intent_file(
            panel._update_intent_path(self.app))
        self.assertIsNotNone(intent)
        self.assertEqual(intent["token"], run["token"])
        # A second click joins the live run.
        joined, _busy = panel._claim_update_run(
            self.app, "update")
        self.assertTrue(joined.get("joined"))
        panel._finish_update_run(self.app, run)
        self.assertIsNone(panel._read_update_intent_file(
            panel._update_intent_path(self.app)))
        self.assertIsNone(
            panel._read_update_run_record(self.app))


class CacheRetryTest(Round84Base):
    def test_backoff_series_single_flight(self):
        self.assertEqual(panel._UPDATE_CACHE_RETRY_DELAYS,
                         (120, 300, 900))
        attempts = []

        def fake_once(app, status=None):
            attempts.append(status)
            return len(attempts) >= 2

        with mock.patch.object(
                panel, "_UPDATE_CACHE_RETRY_DELAYS",
                (0.05, 0.05, 0.05)), \
                mock.patch.object(
                    panel, "_retry_update_cache_once",
                    fake_once):
            self.assertTrue(
                panel._schedule_update_cache_retry(
                    self.app, self.status()))
            # Second failure joins the pending series.
            self.assertFalse(
                panel._schedule_update_cache_retry(
                    self.app, self.status()))
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and \
                    getattr(self.app,
                            "_update_cache_retry_token",
                            None) is not None:
                time.sleep(0.02)
        self.assertEqual(len(attempts), 2)
        self.assertIsNone(getattr(
            self.app, "_update_cache_retry_token", None))

    def test_retry_fills_cache_never_installs(self):
        # Auto-install toggle is OFF (no setting): the
        # cache retry still prepares the zip, and apply is
        # never called.
        with mock.patch.object(
                panel, "_download_update_zip_cached",
                return_value=b"zip") as download, \
                mock.patch.object(
                    panel, "apply_panel_update") as apply_:
            self.assertTrue(panel._retry_update_cache_once(
                self.app, self.status()))
        download.assert_called_once()
        apply_.assert_not_called()

    def test_retry_check_failure_keeps_series(self):
        with mock.patch.object(
                panel, "panel_update_status",
                return_value={"available": False,
                              "check_failed": True,
                              "check_failed_raw": True}):
            self.assertFalse(panel._retry_update_cache_once(
                self.app, None))
        with mock.patch.object(
                panel, "panel_update_status",
                return_value={"available": False,
                              "check_failed": False,
                              "check_failed_raw": False}):
            self.assertTrue(panel._retry_update_cache_once(
                self.app, None))

    def test_prepare_download_failure_schedules_retry(self):
        status = self.status()
        self.set_setting("panel_update_latest",
                         json.dumps(status))
        self.set_setting("panel_update_checked_at",
                         self.app.now())
        conn = self.app.db()
        try:
            with mock.patch.object(
                    panel, "_cached_update_status",
                    return_value=None), \
                    mock.patch.object(
                        panel, "_download_update_zip_cached",
                        side_effect=panel.
                        _UpdateDownloadError(
                            "boom", attempts=2)), \
                    mock.patch.object(
                        panel, "_schedule_update_cache_retry",
                        return_value=True) as schedule:
                _status, payload, error = \
                    panel._prepare_panel_update(
                        self.app, conn,
                        install_dir=self.tmp)
        finally:
            conn.close()
        self.assertIsNone(payload)
        self.assertIn("دانلود", error)
        schedule.assert_called_once()
        self.assertEqual(
            schedule.call_args[0][1]["version"],
            status["version"])

    def test_prefetch_failure_schedules_retry(self):
        status = self.status()
        with mock.patch.object(
                panel, "panel_update_status",
                return_value=dict(status)), \
                mock.patch.object(
                    panel, "_download_update_zip_cached",
                    side_effect=RuntimeError("cut")), \
                mock.patch.object(
                    panel, "_schedule_update_cache_retry",
                    return_value=True) as schedule:
            self.assertTrue(panel._kick_update_check(
                self.app, force=True))
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and \
                    not schedule.called:
                time.sleep(0.02)
        schedule.assert_called_once()
        self.assertEqual(
            schedule.call_args[0][1]["version"],
            status["version"])


class AutoUpdateThreadTest(Round84Base):
    def test_kick_runs_on_separate_thread(self):
        release = threading.Event()
        started = threading.Event()

        def slow_auto(app, conn, opener=None):
            started.set()
            release.wait(5)
            return True

        with mock.patch.object(
                panel, "process_auto_update", slow_auto):
            t0 = time.monotonic()
            self.assertTrue(panel._kick_auto_update(
                self.app))
            # Returned at once while auto-update blocks.
            self.assertLess(time.monotonic() - t0, 2)
            self.assertTrue(started.wait(2))
            # Single-flight while it runs.
            self.assertFalse(panel._kick_auto_update(
                self.app))
            release.set()
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and \
                    getattr(self.app,
                            "_auto_update_running", False):
                time.sleep(0.02)
        self.assertFalse(getattr(
            self.app, "_auto_update_running", False))

    def test_periodic_kicks_and_continues(self):
        from test_panel_host import make_client
        client = make_client(
            self, disable_periodic_auto_update=False)
        app = client.app.panel_app
        conn = app.db()
        try:
            with mock.patch.object(
                    panel, "_kick_auto_update",
                    return_value=True) as kick, \
                    mock.patch.object(
                        panel, "process_auto_update") as auto:
                result = panel.process_periodic(app, conn)
        finally:
            conn.close()
        kick.assert_called_once()
        auto.assert_not_called()
        self.assertTrue(result["auto_update_started"])
        # Later periodic steps still ran in the same pass.
        self.assertIn("sales_reminders", result)
        self.assertIn("retention", result)
        self.assertNotIn("auto_update", result["errors"])

    def test_auto_result_stored_before_intent_clears(self):
        self.set_setting("auto_update_enabled", "1")
        with mock.patch.object(
                panel, "_cached_update_status",
                return_value=self.status()), \
                mock.patch.object(
                    panel, "apply_panel_update",
                    return_value=(False,
                                  "دانلود زیپ ناموفق بود")):
            conn = self.app.db()
            try:
                self.assertFalse(panel.process_auto_update(
                    self.app, conn))
            finally:
                conn.close()
        self.assertTrue(self.setting(
            "panel_update_last_result").startswith(
                "failed: "))
        self.assertTrue(self.setting(
            "auto_update_last_result").startswith(
                "failed: "))
        self.assertIsNone(panel._read_update_intent_file(
            panel._update_intent_path(self.app)))


class DurableIntentTest(Round84Base):
    def write_intent(self, path, **overrides):
        intent = {
            "token": "deadbeef",
            "action": "update",
            "started_wall": int(time.time()) - 600,
            "pid": 4194304 + 12345,
            "panel_version": panel.PANEL_VERSION,
        }
        intent.update(overrides)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(intent, fh)
        return intent

    def test_dead_intent_records_failure(self):
        path = panel._update_intent_path(self.app)
        self.write_intent(path)
        conn = self.app.db()
        try:
            with mock.patch.object(
                    panel, "_pid_alive", return_value=False):
                self.assertTrue(
                    panel._reconcile_dead_update_intent(
                        self.app, conn))
                # Idempotent: nothing left to reconcile.
                self.assertFalse(
                    panel._reconcile_dead_update_intent(
                        self.app, conn))
        finally:
            conn.close()
        result = self.setting("panel_update_last_result")
        self.assertTrue(result.startswith("failed: "))
        self.assertIn("ناتمام", result)
        self.assertFalse(os.path.exists(path))

    def test_fresh_live_intent_left_alone(self):
        path = panel._update_intent_path(self.app)
        self.write_intent(
            path, started_wall=int(time.time()),
            pid=os.getpid())
        conn = self.app.db()
        try:
            self.assertFalse(
                panel._reconcile_dead_update_intent(
                    self.app, conn))
        finally:
            conn.close()
        self.assertEqual(
            self.setting("panel_update_last_result"), "")
        self.assertTrue(os.path.exists(path))

    def test_recorded_outcome_clears_without_overwrite(self):
        path = panel._update_intent_path(self.app)
        self.write_intent(path)
        self.set_setting("panel_update_last_result",
                         "ok: done")
        self.set_setting("panel_update_last_result_at",
                         int(time.time()))
        conn = self.app.db()
        try:
            with mock.patch.object(
                    panel, "_pid_alive", return_value=False):
                self.assertFalse(
                    panel._reconcile_dead_update_intent(
                        self.app, conn))
        finally:
            conn.close()
        self.assertEqual(
            self.setting("panel_update_last_result"),
            "ok: done")
        self.assertFalse(os.path.exists(path))

    def test_claim_preserves_dead_intent(self):
        path = panel._update_intent_path(self.app)
        self.write_intent(path, token="oldtoken")
        run, _busy = panel._claim_update_run(
            self.app, "update")
        dead = panel._read_update_intent_file(
            panel._update_dead_intent_path(self.app))
        self.assertIsNotNone(dead)
        self.assertEqual(dead["token"], "oldtoken")
        intent = panel._read_update_intent_file(path)
        self.assertEqual(intent["token"], run["token"])
        # Finish without a stored result keeps our intent.
        panel._finish_update_run(
            self.app, run, clear_intent=False)
        self.assertIsNotNone(panel._read_update_intent_file(
            path))
        # Reconcile records the preserved dead failure.
        conn = self.app.db()
        try:
            with mock.patch.object(
                    panel, "_pid_alive", return_value=False):
                self.assertTrue(
                    panel._reconcile_dead_update_intent(
                        self.app, conn))
        finally:
            conn.close()
        self.assertTrue(self.setting(
            "panel_update_last_result").startswith(
                "failed: "))


if __name__ == "__main__":
    unittest.main()
