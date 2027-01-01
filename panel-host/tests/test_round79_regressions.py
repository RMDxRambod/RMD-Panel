# -*- coding: utf-8 -*-
"""Round 79 regressions (host update path).

1. Pre-update backup is an ALLOWLIST of managed runtime
   files: error_log/*.log/logs/update-cache, the whole data
   directory (any name), host files and manual junk in the
   install tree are never zipped.
2. Backup size cap + deadline checked inside the chunk loop
   of one big file; compresslevel=1.
3. A backup failure names its cause in the result message
   and logs the traceback (no silent generic message).
4. The whole data directory is a protected path.
5. Disk-shortfall tree size counts managed files only.
6. Rollback restore from an allowlist backup still restores
   managed files, removes update-added root modules and
   leaves host/log files untouched.
7. Bot connection busy_timeout is capped (background budget).
8. Locked-DB replay log is sampled per (method, path).

Run from panel-host/:
  python3 -m unittest tests.test_round79_regressions -v
"""
import hashlib
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
import dns_sales  # noqa: E402
from test_panel_host import make_client  # noqa: E402

CORE = panel._UPDATE_CORE_MODULES


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    mode = "wb" if isinstance(data, bytes) else "w"
    with open(path, mode) as fh:
        fh.write(data)


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


class _FakeApp:
    def __init__(self, db_path):
        self.cfg = {"db_path": db_path}

    def now(self):
        return 1234567890


class BackupAllowlistTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="rmd-r79-")
        self.addCleanup(shutil.rmtree, self.tmp,
                        ignore_errors=True)
        self.install = os.path.join(self.tmp, "panel-host")
        for name in CORE:
            write(os.path.join(self.install, name), "# old\n")
        # Data dir with a NON-panel-data name, inside install.
        self.data = os.path.join(self.install, "mydata")
        self.app = _FakeApp(os.path.join(self.data, "panel.db"))

    def _junk_tree(self):
        for name in ("passenger_wsgi.py", "admin_cli.py",
                     "requirements.txt", "README.fa.md",
                     "BOT-README.fa.md"):
            write(os.path.join(self.install, name), "# m\n")
        write(os.path.join(self.install, "assets", "font.woff2"),
              b"font")
        write(os.path.join(self.install, "assets", "sub",
                           "logo.svg"), "<svg/>")
        # Junk the old denylist walk swallowed whole.
        write(os.path.join(self.install, "error_log"),
              b"x" * 100000)
        write(os.path.join(self.install, "app.log"), b"x" * 1000)
        write(os.path.join(self.install, "logs", "a.txt"), "log")
        write(os.path.join(self.install, "update-cache",
                           "x.part"), b"x" * 1000)
        write(os.path.join(self.data, "panel.db"), "DB")
        write(os.path.join(self.data, "extra-data.txt"), "DATA")
        write(os.path.join(self.data, "update-cache", "y.zip"),
              b"z" * 1000)
        write(os.path.join(self.install, "screenshots", "a.png"),
              b"z" * 1000)
        write(os.path.join(self.install, "manual.tgz"),
              b"z" * 1000)
        write(os.path.join(self.install, ".htaccess"), "host")
        write(os.path.join(self.install, "random.txt"), "junk")
        write(os.path.join(self.install, "subdir", "other.py"),
              "# not managed\n")
        write(os.path.join(self.install, "assets", "junk.log"),
              "log")
        write(os.path.join(self.install, "assets", "error_log"),
              "log")

    def test_backup_is_managed_allowlist_only(self):
        self._junk_tree()
        path = panel._create_update_backup(self.app, self.install)
        with zipfile.ZipFile(path) as zf:
            names = set(zf.namelist())
        self.assertEqual(names, set(CORE) | {
            "passenger_wsgi.py", "admin_cli.py",
            "requirements.txt", "README.fa.md",
            "BOT-README.fa.md",
            "assets/font.woff2", "assets/sub/logo.svg"})
        self.assertTrue(panel._valid_update_backup(path))

    def test_whole_data_dir_is_protected(self):
        protect = panel._update_protected_paths(
            self.app, self.install)
        self.assertIn("mydata", protect)

    def test_tree_size_counts_managed_only(self):
        self._junk_tree()
        size = panel._tree_size_bytes(
            self.install, self.app, self.install)
        managed = sum(
            os.path.getsize(os.path.join(self.install, *rel))
            for rel in [("app.py",), ("dns_sales.py",),
                        ("miniapp.py",), ("gateways.py",),
                        ("passenger_wsgi.py",),
                        ("admin_cli.py",),
                        ("requirements.txt",),
                        ("README.fa.md",),
                        ("BOT-README.fa.md",),
                        ("assets", "font.woff2"),
                        ("assets", "sub", "logo.svg")])
        self.assertEqual(size, managed)

    def test_size_cap_fails_fast_and_leaves_no_zip(self):
        write(os.path.join(self.install, "assets", "big.bin"),
              b"x" * 100000)
        with mock.patch.object(panel, "_UPDATE_BACKUP_MAX_BYTES",
                               10000):
            with self.assertRaises(ValueError) as ctx:
                panel._create_update_backup(
                    self.app, self.install)
        self.assertIn("backup cap", str(ctx.exception))
        backup_dir = panel._update_backup_dir(self.app)
        leftovers = [n for n in os.listdir(backup_dir)
                     if n.startswith("rmd-panel-backup-")]
        self.assertEqual(leftovers, [])

    def test_deadline_checked_inside_big_file_chunks(self):
        # One managed file spanning several 256KB chunks; the
        # clock jumps past the deadline mid-file. The old code
        # only checked before the file started.
        write(os.path.join(self.install, "assets", "big.bin"),
              b"x" * (600 * 1024))
        # monotonic calls before the jump: 1 deadline + 4 core
        # files x (per-file + 1 chunk) + big.bin per-file +
        # its first chunk = 11. The jump therefore lands on
        # big.bin's SECOND chunk: without the in-chunk check
        # the backup would complete and this test would fail.
        ticks = iter([0.0] * 11 + [100000.0])
        with mock.patch.object(
                panel.time, "monotonic",
                side_effect=lambda: next(ticks, 100000.0)):
            with self.assertRaises(TimeoutError):
                panel._create_update_backup(
                    self.app, self.install)
        backup_dir = panel._update_backup_dir(self.app)
        leftovers = [n for n in os.listdir(backup_dir)
                     if n.startswith("rmd-panel-backup-")]
        self.assertEqual(leftovers, [])

    def test_backup_uses_compresslevel_1(self):
        # Round 81 superseded level-1 deflate: the live backup
        # still died on its deadline, so entries are STORED
        # (no compression CPU on a throttled shared host).
        seen = {}
        real_zipfile = zipfile.ZipFile

        def spy(*args, **kwargs):
            if "args" not in seen:  # creation, not validation
                seen["args"] = args
                seen.update(kwargs)
            return real_zipfile(*args, **kwargs)

        with mock.patch.object(zipfile, "ZipFile", spy):
            panel._create_update_backup(self.app, self.install)
        self.assertIn(zipfile.ZIP_STORED, seen.get("args", ()))
        self.assertNotIn("compresslevel", seen)

    def test_restore_from_allowlist_backup(self):
        self._junk_tree()
        backup = panel._create_update_backup(
            self.app, self.install)
        # Simulate the update: managed files changed/added,
        # host + log files must survive the rollback untouched.
        write(os.path.join(self.install, "app.py"), "# new\n")
        write(os.path.join(self.install, "extra_new.py"),
              "# added by update\n")
        write(os.path.join(self.install, "assets", "font.woff2"),
              b"newfont")
        panel._restore_backup_zip(self.app, backup, self.install)
        self.assertEqual(
            read(os.path.join(self.install, "app.py")), "# old\n")
        self.assertFalse(os.path.exists(
            os.path.join(self.install, "extra_new.py")))
        with open(os.path.join(self.install, "assets",
                               "font.woff2"), "rb") as fh:
            self.assertEqual(fh.read(), b"font")
        self.assertEqual(
            read(os.path.join(self.install, ".htaccess")),
            "host")
        self.assertTrue(os.path.exists(
            os.path.join(self.install, "error_log")))
        self.assertEqual(
            read(os.path.join(self.data, "extra-data.txt")),
            "DATA")


class BackupErrorSurfacedTest(unittest.TestCase):
    def test_apply_backup_failure_names_cause_and_logs(self):
        client = make_client(self)
        app = client.app.panel_app
        tmp = tempfile.mkdtemp(prefix="rmd-r79-apply-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        install = os.path.join(tmp, "install")
        for name in CORE:
            write(os.path.join(install, name), "# old\n")
        payload = b"PK-fake"
        status = {
            "version": "9.9.9",
            "sha256": hashlib.sha256(payload).hexdigest(),
        }
        conn = sqlite3.connect(client.db_path)
        conn.row_factory = sqlite3.Row
        try:
            with mock.patch.object(
                    panel, "_create_update_backup",
                    side_effect=OSError("disk full xyz")), \
                    self.assertLogs(panel.logger,
                                    level="ERROR") as logs:
                ok, msg = panel._apply_panel_update_locked(
                    app, conn, install_dir=install,
                    status=status, payload=payload)
        finally:
            conn.close()
        self.assertFalse(ok)
        self.assertIn("disk full xyz", msg)
        self.assertTrue(any(
            "pre-update backup failed" in line
            for line in logs.output), logs.output)


class BotBusyTimeoutCapTest(unittest.TestCase):
    def test_process_update_caps_busy_timeout(self):
        seen = {}

        class _Conn:
            def close(self):
                pass

        class _App:
            cfg = {}

            def db(self, busy_timeout_ms=None):
                seen["busy_timeout_ms"] = busy_timeout_ms
                return _Conn()

            def now(self):
                return 1234567890

        bot = dns_sales.DnsSalesBot(_App(), dns_sales.MAIN)
        with mock.patch.object(dns_sales, "settings_for",
                               return_value={}):
            self.assertFalse(bot.process_update(
                {"update_id": 1, "message": {}}))
        self.assertEqual(
            seen["busy_timeout_ms"],
            panel.BACKGROUND_BUSY_TIMEOUT_MS)


class ReplayLogSamplingTest(unittest.TestCase):
    def setUp(self):
        panel._REPLAY_LOG_SAMPLED.clear()
        self.addCleanup(panel._REPLAY_LOG_SAMPLED.clear)

    def test_sampled_per_method_path_and_window(self):
        self.assertTrue(panel._replay_log_due(
            "GET", "/admin", now=1000))
        self.assertFalse(panel._replay_log_due(
            "GET", "/admin", now=1001))
        self.assertFalse(panel._replay_log_due(
            "GET", "/admin", now=1059))
        self.assertTrue(panel._replay_log_due(
            "GET", "/admin", now=1060))
        self.assertTrue(panel._replay_log_due(
            "POST", "/api/node/heartbeat", now=1001))


if __name__ == "__main__":
    unittest.main()
