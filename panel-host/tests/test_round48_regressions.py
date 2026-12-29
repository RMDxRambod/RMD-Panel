# -*- coding: utf-8 -*-
"""Round 48 host update regressions.

Findings on 1.1.3:
1. A pending journal dragged prepare/download back UNDER the
   update lock (journal present -> status=None -> download in
   the locked phase), re-wedging the panel behind cut GitHub.
2. Single-flight takeover was dead in the prepare phase:
   takeover required a stale LOCK lease, but prepare holds no
   lock, so a wedged prepare refused every click forever.
3. The busy message said nothing about what was running.

Fix: journal recovery is its own short locked pass, prepare
always runs outside the lock, the locked phase never
downloads, the single-flight run records phase/version/
progress (touched at every boundary) and takeover is
progress-based, and busy messages name action/version/phase/
ages.

Run from panel-host/:
  python3 -m unittest tests.test_round48_regressions -v
"""
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_panel_host import make_client  # noqa: E402
from test_private_dns_1069 import NOW  # noqa: E402

STATUS = {"version": "9.9.9", "available": True,
          "sha256": "0" * 64, "zip_url": "https://example.invalid/z"}
PAYLOAD = b"PK\x03\x04" + b"z" * 100


class _Base(unittest.TestCase):
    def setUp(self):
        self.clock = [NOW]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0])
        self.panel = self.client.app.panel_app
        self.tmp = tempfile.mkdtemp(prefix="rmd-r48-")
        self.addCleanup(lambda: __import__("shutil").rmtree(
            self.tmp, ignore_errors=True))

    def conn(self):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def journal(self, payload):
        path = panel._update_journal_path(self.panel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
        return path


class JournalPrepareOutsideLockTest(_Base):
    def test_pending_journal_blocks_without_prepare(self):
        # Pending health within deadline: recovery message,
        # prepare/download must not run at all (and certainly
        # not under the lock).
        self.journal({
            "state": "pending_health", "version": "9.9.9",
            "backup_path": "/nonexistent.zip",
            "install_dir": self.tmp,
            "started_at": NOW, "deadline": NOW + 600})
        conn = self.conn()
        try:
            with mock.patch.object(
                    panel, "_prepare_panel_update",
                    side_effect=AssertionError(
                        "prepare ran behind pending journal")):
                ok, message = panel.apply_panel_update(
                    self.panel, conn, install_dir=self.tmp)
            self.assertFalse(ok)
            self.assertIn("9.9.9", message)
            self.assertIn("خودکار", message)
        finally:
            conn.close()

    def test_journal_recovery_then_prepare_outside_lock(self):
        # Journal present, recovery clears it: prepare runs
        # AFTER recovery and OUTSIDE the lock (lock must be
        # acquirable during prepare), locked phase receives
        # the prepared payload.
        self.journal({
            "state": "syncing", "version": "9.9.8",
            "backup_path": "/nonexistent.zip",
            "install_dir": self.tmp, "started_at": NOW})
        order = []
        lock_free = []

        def fake_recover(app, install_dir, conn=None,
                         startup=False):
            order.append("recover")
            os.remove(panel._update_journal_path(app))
            return ""

        def fake_prepare(app, conn, opener=None,
                         install_dir=None):
            order.append("prepare")
            try:
                with panel._update_lock(app):
                    lock_free.append(True)
            except panel._UpdateBusy:
                lock_free.append(False)
            return dict(STATUS), PAYLOAD, ""

        conn = self.conn()
        try:
            with mock.patch.object(
                    panel, "_recover_update_journal_locked",
                    side_effect=fake_recover), \
                    mock.patch.object(
                        panel, "_prepare_panel_update",
                        side_effect=fake_prepare), \
                    mock.patch.object(
                        panel, "_apply_panel_update_locked",
                        return_value=(True, "ok")) as locked:
                ok, _msg = panel.apply_panel_update(
                    self.panel, conn, install_dir=self.tmp)
            self.assertTrue(ok)
            # Recovery first (its own locked pass), then
            # prepare, then the locked apply's recovery again.
            self.assertEqual(order, ["recover", "prepare"])
            self.assertEqual(lock_free, [True])
            self.assertEqual(
                locked.call_args.kwargs.get("payload"), PAYLOAD)
        finally:
            conn.close()

    def test_locked_phase_never_downloads(self):
        conn = self.conn()
        try:
            with panel._update_lock(self.panel), \
                    mock.patch.object(
                        panel, "_prepare_panel_update",
                        side_effect=AssertionError(
                            "download under lock")):
                ok, message = panel._apply_panel_update_locked(
                    self.panel, conn, install_dir=self.tmp)
            self.assertFalse(ok)
            self.assertIn("آماده نشده", message)
        finally:
            conn.close()


class SingleFlightPrepareTakeoverTest(_Base):
    def _set_run(self, phase="download", progress_age=0,
                 version="9.9.9"):
        now_mono = time.monotonic()
        run = {
            "token": "oldtoken", "action": "update",
            "phase": phase, "version": version,
            "started_mono": now_mono - progress_age - 60,
            "started_wall": int(time.time()) - progress_age - 60,
            "progress_mono": now_mono - progress_age,
            "progress_wall": int(time.time()) - progress_age,
        }
        self.panel._panel_update_kick_lock = \
            panel.threading.Lock()
        self.panel._panel_update_running = True
        self.panel._panel_update_run_token = "oldtoken"
        self.panel._panel_update_started_at = \
            run["started_mono"]
        self.panel._panel_update_run = run
        return run

    def test_wedged_prepare_takeover_without_lock(self):
        # No lock holder at all (prepare phase): the old rule
        # could never take over. Progress stale -> takeover.
        self._set_run(progress_age=100000)
        with mock.patch.object(
                panel, "apply_panel_update",
                return_value=(True, "takeover-ok")):
            started, _msg = panel._kick_panel_update(self.panel)
            self.assertTrue(started)
            body = ""
            for _ in range(100):
                conn = self.conn()
                try:
                    body = panel.get_setting(
                        conn, "panel_update_last_result")
                finally:
                    conn.close()
                if "takeover-ok" in body:
                    break
                time.sleep(0.05)
        self.assertIn("takeover-ok", body)

    def test_fresh_prepare_busy_message_is_informative(self):
        self._set_run(progress_age=5)
        started, message = panel._kick_panel_update(self.panel)
        # Round 49: same-action click joins the live run.
        self.assertTrue(started)
        self.assertIn("وصل شد", message)
        self.assertIn("در حال انجام است", message)
        self.assertIn("9.9.9", message)
        self.assertIn("دانلود", message)
        self.assertIn("آخرین پیشرفت", message)

    def test_touch_bumps_run_progress(self):
        run = self._set_run(progress_age=1000)
        token = panel._UPDATE_RUN_CTX.set(run)
        try:
            panel._touch_update_lock()
        finally:
            panel._UPDATE_RUN_CTX.reset(token)
        self.assertGreater(run["progress_mono"],
                           time.monotonic() - 5)


class BusyMessageInfoTest(_Base):
    def test_lock_busy_names_action_phase_version(self):
        holder = panel._update_lock(self.panel)
        holder.__enter__()
        try:
            holder.describe(action="update", phase="sync",
                            version="9.9.9")
            with open(holder.owner_path,
                      encoding="utf-8") as fh:
                owner = json.load(fh)
            self.assertEqual(owner["phase"], "sync")
            self.assertEqual(owner["version"], "9.9.9")
            self.assertEqual(owner["action"], "update")
            conn = self.conn()
            try:
                ok, message = panel.rollback_panel_update(
                    self.panel, conn, install_dir=self.tmp)
            finally:
                conn.close()
            self.assertFalse(ok)
            self.assertIn("در حال انجام است", message)
            self.assertIn("9.9.9", message)
            self.assertIn("نصب فایل‌ها", message)
        finally:
            holder.__exit__()

    def test_operation_info_from_run_record(self):
        now = int(time.time())
        self.panel._panel_update_run = {
            "token": "t", "action": "update",
            "phase": "download", "version": "9.9.9",
            "started_wall": now - 120,
            "progress_wall": now - 5,
        }
        info = panel._update_operation_info(self.panel)
        self.assertEqual(info["phase"], "download")
        self.assertEqual(info["version"], "9.9.9")
        self.assertEqual(info["source"], "run")
        message = panel._update_busy_message(self.panel, info)
        self.assertIn("2 دقیقه", message)


class ShellGuardContractTest(unittest.TestCase):
    def test_installer_helper_guard_heartbeat_by_id(self):
        here = os.path.dirname(os.path.dirname(
            os.path.dirname(os.path.abspath(__file__))))
        with open(os.path.join(
                here, "scripts", "install-rmd-panel.sh"),
                encoding="utf-8") as fh:
            src = fh.read()
        # Helper + installer heartbeat touches, id identity.
        self.assertIn("operation_heartbeat", src)
        self.assertIn("OPERATION_ID", src)
        self.assertIn("update_operation_guard_phase", src)
        self.assertIn("OPERATION_GUARD_ID", src)
        self.assertIn('"heartbeat":true', src)
        self.assertIn("helper-downloading", src)
        self.assertIn("health-check", src)

    def test_secondary_stays_empty_single_dns(self):
        note = panel.single_dns_note(en=True)
        self.assertIn("leave the second field", note)


if __name__ == "__main__":
    unittest.main()
