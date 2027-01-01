# -*- coding: utf-8 -*-
"""Round 80 regressions (host update sync wedge).

Live shape: the in-panel update to 1.2.29 downloaded and
backed up fine, then wedged ~10 minutes in the sync phase
and was finished by hand in cPanel. Audit findings:

1. The sync delete phase walked the WHOLE install tree
   (skip dirs included) with rmdir+fsync on every directory,
   though only root .py, three shipped root files and
   assets/** are deletable. Now: root + assets allowlist
   only, fsync only where something changed, fence in every
   directory and before each rmdir.
2. Lock takeover with a healthy owner sidecar ignored a
   syncing journal (120s progress alone preempted a live
   sync; the 600s mutation threshold guarded only legacy
   holders), and _claim_update_run claimed a second prepare
   run beside a live sync. Both now respect a fresh syncing
   journal + live holder.
3. Recovery declared a half-synced tree successful from the
   new PANEL_VERSION in app.py alone. Supersede now needs
   hash/existence proof of the whole journaled tree and
   never happens during takeover from a live holder.
4. Zombie run records: heartbeat writes resurrected a
   finished run's record, and a fenced holder's touches kept
   its progress fresh. Writes need the exact token (creation
   only at claim); touches need a healthy fence.
5. After sync + pending_health journal, health/watcher kick
   immediately; settings/prune afterwards, best-effort, so
   a wedged prune cannot fail an installed update.
6. UI: journal-source (syncing/pending_health) banners,
   syncing journal outranks a prepare run, and the update
   page live-refreshes during an active operation.
7. _service_pending_update_health also services an aged
   syncing journal when the lock is free/stale.

Run from panel-host/:
  python3 -m unittest tests.test_round80_regressions -v
"""
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_panel_host import login, make_client  # noqa: E402
from test_private_dns_1069 import NOW  # noqa: E402

CORE = panel._UPDATE_CORE_MODULES
HERE = os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    mode = "wb" if isinstance(data, bytes) else "w"
    with open(path, mode) as fh:
        fh.write(data)


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


class _Base(unittest.TestCase):
    def setUp(self):
        self.clock = [NOW]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0])
        self.panel = self.client.app.panel_app
        self.tmp = tempfile.mkdtemp(prefix="rmd-r80-")
        self.addCleanup(shutil.rmtree, self.tmp,
                        ignore_errors=True)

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


class DeletePhaseAllowlistTest(_Base):
    def test_delete_phase_walks_root_and_assets_only(self):
        staging = os.path.join(self.tmp, "staging")
        install = os.path.join(self.tmp, "install")
        for name in CORE:
            write(os.path.join(staging, name), "# new\n")
            write(os.path.join(install, name), "# old\n")
        write(os.path.join(staging, "assets", "keep.txt"),
              "keep")
        write(os.path.join(staging, "assets", "keepdir",
                           "keep2.txt"), "keep2")
        # Managed stale files: must be deleted.
        write(os.path.join(install, "stale.py"), "# stale\n")
        write(os.path.join(install, "requirements.txt"), "old")
        write(os.path.join(install, "assets", "stale.txt"),
              "stale")
        write(os.path.join(install, "assets", "sub",
                           "stale2.txt"), "stale2")
        os.makedirs(os.path.join(install, "assets", "empty"))
        # Unmanaged junk: never walked, never deleted.
        for rel in ("logs/a.txt", "panel-data/panel.db",
                    "subdir/other.py", "error_log",
                    "assets/junk.log",
                    "assets/untouched/junk.log",
                    "assets/__pycache__/x.pyc", ".htaccess"):
            write(os.path.join(install, rel), "junk")
        journal_path = os.path.join(self.tmp, "journal.json")
        payloads = []
        real_write_journal = panel._write_sync_journal

        def capture_journal(path, payload):
            payloads.append(dict(payload))
            return real_write_journal(path, payload)

        walked = []
        real_walk = os.walk

        def spy_walk(top, *args, **kwargs):
            walked.append(os.path.abspath(top))
            return real_walk(top, *args, **kwargs)

        manager = mock.Mock()
        fence_spy = mock.Mock(
            wraps=panel._assert_update_fence)
        rmdir_spy = mock.Mock(wraps=os.rmdir)
        manager.attach_mock(fence_spy, "fence")
        manager.attach_mock(rmdir_spy, "rmdir")
        with mock.patch.object(
                panel, "_write_sync_journal",
                side_effect=capture_journal), \
                mock.patch.object(
                    panel.os, "walk", side_effect=spy_walk), \
                mock.patch.object(
                    panel, "_assert_update_fence", fence_spy), \
                mock.patch.object(
                    panel.os, "rmdir", rmdir_spy), \
                mock.patch.object(
                    panel, "_fsync_directory") as fsync_dir:
            panel._sync_staged_panel(
                staging, install,
                journal_path=journal_path,
                backup_path="/nonexistent.zip",
                journal_final={
                    "state": "pending_health",
                    "version": "9.9.9",
                    "backup_path": "/nonexistent.zip",
                    "install_dir": install,
                    "started_at": NOW,
                    "deadline": NOW + 900})
        # Managed stale gone, junk untouched.
        self.assertFalse(os.path.exists(
            os.path.join(install, "stale.py")))
        self.assertFalse(os.path.exists(
            os.path.join(install, "requirements.txt")))
        self.assertFalse(os.path.exists(
            os.path.join(install, "assets", "stale.txt")))
        self.assertFalse(os.path.isdir(
            os.path.join(install, "assets", "sub")))
        self.assertFalse(os.path.isdir(
            os.path.join(install, "assets", "empty")))
        for rel in ("logs/a.txt", "panel-data/panel.db",
                    "subdir/other.py", "error_log",
                    "assets/junk.log",
                    "assets/__pycache__/x.pyc", ".htaccess",
                    "assets/keep.txt",
                    "assets/keepdir/keep2.txt"):
            self.assertTrue(
                os.path.exists(os.path.join(install, rel)), rel)
        # The delete phase never descended into junk dirs:
        # only staging (plan) and install/assets were walked.
        for top in walked:
            self.assertNotIn(
                os.path.basename(top),
                ("logs", "panel-data", "subdir",
                 "__pycache__"), top)
        self.assertIn(os.path.join(install, "assets"), walked)
        # fsync only where a deletion/rmdir actually happened:
        # root, assets (stale + emptied subdirs) -- never a
        # directory nothing changed in (assets/untouched holds
        # only an unmanaged log; the copy phase legitimately
        # fsyncs dirs files landed in) or any junk directory.
        fsynced = {os.path.abspath(call.args[0])
                   for call in fsync_dir.call_args_list}
        self.assertIn(os.path.abspath(install), fsynced)
        self.assertIn(os.path.join(install, "assets"), fsynced)
        self.assertNotIn(
            os.path.join(install, "assets", "untouched"),
            fsynced)
        for junk in ("logs", "panel-data", "subdir"):
            self.assertNotIn(os.path.join(install, junk),
                             fsynced)
        # Fence asserted before every rmdir.
        sequence = [name for name, _args, _kwargs
                    in manager.mock_calls]
        self.assertIn("rmdir", sequence)
        for index, name in enumerate(sequence):
            if name == "rmdir":
                self.assertIn("fence", sequence[:index])
                self.assertEqual(sequence[index - 1], "fence")
        # The syncing journal carried file hashes (round 80
        # completeness proof for recovery).
        syncing = [p for p in payloads
                   if p.get("state") == "syncing"]
        self.assertEqual(len(syncing), 1)
        hashes = syncing[0].get("file_hashes") or {}
        self.assertEqual(
            hashes.get("app.py"),
            hashlib.sha256(b"# new\n").hexdigest())
        self.assertEqual(
            set(hashes), set(syncing[0].get("files") or []))


class TakeoverSyncingJournalTest(_Base):
    def _holder_with_stale_progress(self):
        holder = panel._update_lock(self.panel)
        holder.__enter__()
        holder.describe(action="update", phase="sync",
                        version="9.9.9")
        owner = json.loads(read(holder.owner_path))
        owner["progress_at"] = int(time.time()) - 121
        write(holder.owner_path, json.dumps(owner))
        return holder

    def test_fresh_syncing_journal_blocks_takeover(self):
        holder = self._holder_with_stale_progress()
        try:
            self.journal({
                "state": "syncing", "version": "9.9.9",
                "backup_path": "/nonexistent.zip",
                "install_dir": self.tmp,
                "started_at": NOW - 300,
                "deadline": NOW + 900})
            # 121s of heartbeat silence mid-sync (age 300s,
            # inside the 600s mutation window, pid alive):
            # no takeover.
            with self.assertRaises(panel._UpdateBusy):
                with panel._update_lock(self.panel):
                    pass
            self.assertTrue(holder.owned())
            # Past the 600s threshold the wedged holder is
            # takeover-able again.
            self.journal({
                "state": "syncing", "version": "9.9.9",
                "backup_path": "/nonexistent.zip",
                "install_dir": self.tmp,
                "started_at": NOW - 601,
                "deadline": NOW + 599})
            contender = panel._update_lock(self.panel)
            contender.__enter__()
            try:
                self.assertTrue(contender.took_over)
                self.assertEqual(contender.prev_owner_pid,
                                 os.getpid())
            finally:
                contender.__exit__()
        finally:
            holder.__exit__()

    def test_dead_pid_takeover_despite_fresh_journal(self):
        holder = self._holder_with_stale_progress()
        try:
            owner = json.loads(read(holder.owner_path))
            owner["pid"] = 2 ** 30
            write(holder.owner_path, json.dumps(owner))
            self.journal({
                "state": "syncing", "version": "9.9.9",
                "backup_path": "/nonexistent.zip",
                "install_dir": self.tmp,
                "started_at": NOW - 300,
                "deadline": NOW + 900})
            contender = panel._update_lock(self.panel)
            contender.__enter__()
            try:
                self.assertTrue(contender.took_over)
            finally:
                contender.__exit__()
        finally:
            holder.__exit__()

    def test_claim_refuses_second_run_beside_live_sync(self):
        holder = panel._update_lock(self.panel)
        holder.__enter__()
        try:
            holder.describe(action="update", phase="sync",
                            version="9.9.9")
            self.journal({
                "state": "syncing", "version": "9.9.9",
                "backup_path": "/nonexistent.zip",
                "install_dir": self.tmp,
                "started_at": NOW - 10,
                "deadline": NOW + 1190})
            run, busy = panel._claim_update_run(
                self.panel, "update")
            self.assertTrue(run.get("joined"), (run, busy))
            self.assertFalse(getattr(
                self.panel, "_panel_update_running", False))
            self.assertFalse(os.path.exists(
                panel._update_run_path(self.panel)))
            run2, busy2 = panel._claim_update_run(
                self.panel, "rollback")
            self.assertIsNone(run2)
            self.assertIn("در حال انجام", busy2)
        finally:
            holder.__exit__()
        # Holder dead / lock free: claim proceeds again (the
        # new run's recovery settles the journal).
        run3, busy3 = panel._claim_update_run(
            self.panel, "update")
        self.assertIsNotNone(run3, busy3)
        self.assertFalse(run3.get("joined"))
        panel._finish_update_run(self.panel, run3)


class RecoveryCompletenessTest(_Base):
    def _install(self, files):
        install = os.path.join(self.tmp, "install")
        for rel, data in files.items():
            write(os.path.join(install, rel), data)
        return install

    def _backup(self):
        backup = os.path.join(self.tmp, "backup.zip")
        with zipfile.ZipFile(backup, "w") as zf:
            zf.writestr(
                "app.py",
                'PANEL_VERSION = "1.0.0"\n# backup\n')
            for name in CORE[1:]:
                zf.writestr(name, "# backup\n")
        return backup

    def _complete_files(self):
        return {
            "app.py": 'PANEL_VERSION = "9.9.9"\n# new\n',
            "dns_sales.py": "# new sales\n",
            "miniapp.py": "# new mini\n",
            "gateways.py": "# new gw\n",
            "assets/x.txt": "new asset",
        }

    def _journal_for(self, install, files, backup):
        return self.journal({
            "state": "syncing", "version": "9.9.9",
            "backup_path": backup,
            "install_dir": install,
            "started_at": NOW - 10000,
            "deadline": NOW - 8800,
            "files": sorted(files),
            "file_hashes": {
                rel: hashlib.sha256(
                    data.encode()).hexdigest()
                for rel, data in files.items()}})

    def test_half_synced_tree_rolls_back_not_supersede(self):
        files = self._complete_files()
        # app.py already carries the target version (it lands
        # early) but a later module is still old and the
        # asset never landed: half-synced, not success.
        install = self._install({
            "app.py": files["app.py"],
            "dns_sales.py": "# old sales\n",
            "miniapp.py": files["miniapp.py"],
            "gateways.py": files["gateways.py"]})
        backup = self._backup()
        path = self._journal_for(install, files, backup)
        conn = self.conn()
        try:
            error = panel._recover_update_journal(
                self.panel, install, conn=conn, startup=True)
            self.assertEqual(error, "")
            self.assertFalse(os.path.exists(path))
            self.assertIn("backup", read(
                os.path.join(install, "app.py")))
            self.assertIn("9.9.9",
                          panel._blacklisted_versions(conn))
        finally:
            conn.close()

    def test_complete_tree_supersedes(self):
        files = self._complete_files()
        install = self._install(files)
        backup = self._backup()
        path = self._journal_for(install, files, backup)
        conn = self.conn()
        try:
            error = panel._recover_update_journal(
                self.panel, install, conn=conn, startup=True)
            self.assertEqual(error, "")
            self.assertFalse(os.path.exists(path))
            self.assertIn("9.9.9", read(
                os.path.join(install, "app.py")))
            self.assertNotIn(
                "9.9.9", panel._blacklisted_versions(conn))
        finally:
            conn.close()

    def test_no_supersede_during_live_takeover(self):
        files = self._complete_files()
        install = self._install(files)
        backup = self._backup()
        path = self._journal_for(install, files, backup)
        lock = panel._update_lock(self.panel)
        lock.took_over = True
        lock.prev_owner_pid = os.getpid()
        token = panel._UPDATE_LOCK_FENCE.set(lock)
        conn = self.conn()
        try:
            error = panel._recover_update_journal_locked(
                self.panel, install, conn=conn, startup=True)
            self.assertTrue(error)
            self.assertTrue(os.path.exists(path))
            self.assertNotIn(
                "9.9.9", panel._blacklisted_versions(conn))
        finally:
            conn.close()
            panel._UPDATE_LOCK_FENCE.reset(token)


class ZombieRunRecordTest(_Base):
    def test_heartbeat_write_never_resurrects(self):
        path = panel._update_run_path(self.panel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        run = {"token": "newtoken", "action": "update",
               "phase": "sync", "version": "9.9.9",
               "started_wall": NOW, "progress_wall": NOW,
               "_path": path, "_app_id": id(self.panel)}
        # No record: a heartbeat write creates nothing.
        panel._write_update_run_record_locked(run)
        self.assertFalse(os.path.exists(path))
        # Claim (force) creates it.
        panel._write_update_run_record_locked(run, force=True)
        self.assertTrue(os.path.exists(path))
        # Another token's heartbeat cannot clobber or, after
        # cleanup removes the record, resurrect it.
        zombie = dict(run, token="oldtoken")
        panel._write_update_run_record_locked(zombie)
        self.assertEqual(
            json.loads(read(path))["token"], "newtoken")
        os.remove(path)
        panel._write_update_run_record_locked(zombie)
        self.assertFalse(os.path.exists(path))

    def test_fenced_touch_does_not_refresh_run(self):
        run = {"token": "t", "action": "update",
               "phase": "sync", "version": "9.9.9",
               "started_wall": NOW, "progress_wall": NOW,
               "progress_mono": 0.0}

        class _Fenced:
            def owned(self):
                return False

        run_token = panel._UPDATE_RUN_CTX.set(run)
        fence_token = panel._UPDATE_LOCK_FENCE.set(_Fenced())
        try:
            panel._touch_update_lock()
            panel._update_run_touch(phase="health")
        finally:
            panel._UPDATE_LOCK_FENCE.reset(fence_token)
            panel._UPDATE_RUN_CTX.reset(run_token)
        self.assertEqual(run["progress_wall"], NOW)
        self.assertEqual(run["phase"], "sync")
        # No fence (prepare/download): heartbeat still works.
        run_token = panel._UPDATE_RUN_CTX.set(run)
        try:
            panel._touch_update_lock()
        finally:
            panel._UPDATE_RUN_CTX.reset(run_token)
        self.assertNotEqual(run["progress_wall"], NOW)
        self.assertAlmostEqual(
            run["progress_wall"], int(time.time()), delta=5)


class HealthFirstTest(_Base):
    def test_watcher_before_prune_and_prune_failure_ok(self):
        install = os.path.join(self.tmp, "install")
        os.makedirs(install)
        payload = b"PK\x03\x04" + b"z" * 100
        status = {"version": "9.9.9", "available": True,
                  "sha256": hashlib.sha256(
                      payload).hexdigest()}
        order = []

        def record(name, result=None):
            def _fn(*args, **kwargs):
                order.append(name)
                return result
            return _fn

        def prune_boom(*args, **kwargs):
            order.append("prune")
            raise RuntimeError("prune wedged")

        conn = self.conn()
        try:
            with panel._update_lock(self.panel), \
                    mock.patch.object(
                        panel, "_recover_update_journal_locked",
                        return_value=""), \
                    mock.patch.object(
                        panel, "_update_disk_shortfall",
                        return_value=""), \
                    mock.patch.object(
                        panel, "_create_update_backup",
                        return_value=os.path.join(
                            self.tmp, "backup.zip")), \
                    mock.patch.object(
                        panel, "_extract_update_zip",
                        record("extract")), \
                    mock.patch.object(
                        panel, "_compile_staged_panel",
                        record("compile")), \
                    mock.patch.object(
                        panel, "_verify_staged_panel",
                        record("verify")), \
                    mock.patch.object(
                        panel, "_sync_staged_panel",
                        record("sync")), \
                    mock.patch.object(
                        panel, "_touch_restart",
                        record("touch_restart")), \
                    mock.patch.object(
                        panel, "_kick_restart_watcher",
                        record("watcher", True)), \
                    mock.patch.object(
                        panel, "_prune_update_backups",
                        prune_boom):
                ok, message = \
                    panel._apply_panel_update_locked(
                        self.panel, conn,
                        install_dir=install,
                        status=status, payload=payload)
            self.assertTrue(ok, message)
            self.assertLess(order.index("sync"),
                            order.index("touch_restart"))
            self.assertLess(order.index("watcher"),
                            order.index("prune"))
        finally:
            conn.close()


class JournalBannerUiTest(_Base):
    def test_syncing_journal_outranks_prepare_run(self):
        self.journal({
            "state": "syncing", "version": "9.9.9",
            "backup_path": "/nonexistent.zip",
            "install_dir": HERE,
            "started_at": NOW - 60,
            "deadline": NOW + 1140})
        now = int(time.time())
        self.panel._panel_update_run = {
            "token": "t", "action": "update",
            "phase": "prepare", "version": "9.9.9",
            "started_wall": now - 30,
            "progress_wall": now - 5,
            "phase_started_wall": now - 30}
        info = panel._update_operation_info(self.panel)
        self.assertEqual(info["source"], "journal")
        self.assertEqual(info["phase"], "sync")
        self.assertEqual(info["journal_state"], "syncing")

    def test_update_page_banners_syncing_and_refreshes(self):
        login(self.client)
        self.journal({
            "state": "syncing", "version": "9.9.9",
            "backup_path": "/nonexistent.zip",
            "install_dir": HERE,
            "started_at": NOW - 60,
            "deadline": NOW + 1140})
        resp = self.client.get("/admin/update")
        self.assertEqual(resp["status"], 200)
        self.assertIn("in progress (phase: sync)",
                      resp["body"])
        self.assertIn("live-refresh-toggle", resp["body"])


class ServiceSyncingJournalTest(_Base):
    def _service(self, conn):
        self.panel._pending_health_serviced_at = 0
        with mock.patch.object(
                panel, "_recover_update_journal",
                return_value="") as recover:
            panel._service_pending_update_health(
                self.panel, conn)
        return recover

    def test_aged_syncing_serviced_when_lock_free(self):
        self.journal({
            "state": "syncing", "version": "9.9.9",
            "backup_path": "/nonexistent.zip",
            "install_dir": HERE,
            "started_at": NOW - 10000,
            "deadline": NOW - 8800})
        conn = self.conn()
        try:
            self.assertTrue(self._service(conn).called)
            # Fresh syncing: never touched.
            self.journal({
                "state": "syncing", "version": "9.9.9",
                "backup_path": "/nonexistent.zip",
                "install_dir": HERE,
                "started_at": NOW - 60,
                "deadline": NOW + 1140})
            self.assertFalse(self._service(conn).called)
        finally:
            conn.close()

    def test_aged_syncing_live_holder_progressing(self):
        self.journal({
            "state": "syncing", "version": "9.9.9",
            "backup_path": "/nonexistent.zip",
            "install_dir": HERE,
            "started_at": NOW - 10000,
            "deadline": NOW - 8800})
        holder = panel._update_lock(self.panel)
        holder.__enter__()
        conn = self.conn()
        try:
            holder.describe(action="update", phase="sync",
                            version="9.9.9")
            # Live holder, fresh progress: no service.
            self.assertFalse(self._service(conn).called)
            # Progress stale past the window and the journal
            # aged: lock provably stale, service recovers.
            owner = json.loads(read(holder.owner_path))
            owner["progress_at"] = int(time.time()) - 121
            write(holder.owner_path, json.dumps(owner))
            self.assertTrue(self._service(conn).called)
        finally:
            conn.close()
            holder.__exit__()


if __name__ == "__main__":
    unittest.main()
