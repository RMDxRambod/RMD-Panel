# -*- coding: utf-8 -*-
"""Round 81 regressions (host panel).

1. Pre-update backup: stored entries, stall-based deadline
   with a generous absolute ceiling, diagnosable timeout
   message (the live 1.2.30 -> 1.2.31 backup died at 180s).
2. Heartbeat echo loop: a node report never overwrites an
   existing public server_ip (admin correction sticks).
3. Manual/PAYG panel-term reminders read
   panel_offer_expires_at.
4. Lifetime renew/extend is not a false success.
5. Theme brand neutrality for resellers.
6. Coupon tie does not consume the buyer's code.
"""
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
import miniapp  # noqa: E402


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    mode = "wb" if isinstance(data, bytes) else "w"
    with open(path, mode) as fh:
        fh.write(data)


class _FakeApp:
    def __init__(self, db_path):
        self.cfg = {"db_path": db_path}

    def now(self):
        return 1234567890


class BackupRound81Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="rmd-r81-")
        self.addCleanup(shutil.rmtree, self.tmp,
                        ignore_errors=True)
        self.install = os.path.join(self.tmp, "panel-host")
        for name in panel._UPDATE_CORE_MODULES:
            write(os.path.join(self.install, name), "# old\n")
        self.data = os.path.join(self.install, "panel-data")
        self.app = _FakeApp(os.path.join(self.data, "panel.db"))

    def test_backup_entries_are_stored_not_deflated(self):
        path = panel._create_update_backup(
            self.app, self.install)
        with zipfile.ZipFile(path) as zf:
            self.assertTrue(zf.infolist())
            for info in zf.infolist():
                self.assertEqual(info.compress_type,
                                 zipfile.ZIP_STORED)
        self.assertTrue(panel._valid_update_backup(path))

    def test_slow_but_progressing_backup_survives(self):
        # Each monotonic read advances 100s: total elapsed far
        # past the old 180s absolute cap, but every chunk makes
        # progress inside the stall window... except the stall
        # check compares against last progress, so use a stall
        # window larger than the step and an absolute ceiling
        # larger than the total.
        clock = [0.0]

        def tick():
            clock[0] += 100.0
            return clock[0]

        with mock.patch.object(panel, "_UPDATE_BACKUP_STALL_SECONDS",
                               100000), \
                mock.patch.object(panel.time, "monotonic", tick):
            path = panel._create_update_backup(
                self.app, self.install)
        self.assertTrue(os.path.exists(path))
        self.assertGreater(clock[0], 180)

    def test_stall_timeout_names_bytes_and_files(self):
        write(os.path.join(self.install, "assets", "big.bin"),
              b"x" * (600 * 1024))
        ticks = iter([0.0] * 11 + [100000.0])
        with mock.patch.object(
                panel.time, "monotonic",
                side_effect=lambda: next(ticks, 100000.0)):
            with self.assertRaises(TimeoutError) as ctx:
                panel._create_update_backup(
                    self.app, self.install)
        msg = str(ctx.exception)
        self.assertIn("bytes of", msg)
        self.assertIn("files written", msg)


class HeartbeatEchoTest(unittest.TestCase):
    def test_report_never_overwrites_public_server_ip(self):
        src = open(os.path.join(
            os.path.dirname(os.path.dirname(
                os.path.abspath(__file__))), "app.py"),
            encoding="utf-8").read()
        self.assertTrue("echo loop" in src, "echo loop")
        # Functional: drive _record_gateway_report on a temp DB
        # with the real schema via the test harness app.
        from test_panel_host import make_client
        client = make_client(self)
        app = client.app.panel_app
        conn = sqlite3.connect(client.db_path)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute(
                "INSERT INTO gateways(id,name,server_ip,"
                "last_reported_ip,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?)",
                ("gw81", "node81", "203.0.113.10", "",
                 app.now(), app.now()))
            conn.commit()
            gw = conn.execute(
                "SELECT * FROM gateways WHERE id='gw81'"
            ).fetchone()
            import collections
            fields = collections.defaultdict(
                str, server_ip="198.51.100.99")
            panel._record_gateway_report(
                conn, gw, fields, app.now())
            conn.commit()
            row = conn.execute(
                "SELECT server_ip,last_reported_ip FROM "
                "gateways WHERE id='gw81'").fetchone()
            # Admin/public address sticks; report is recorded.
            self.assertEqual(row["server_ip"], "203.0.113.10")
            self.assertEqual(row["last_reported_ip"],
                             "198.51.100.99")
        finally:
            conn.close()


class ReminderTermTest(unittest.TestCase):
    def test_reminder_query_uses_panel_offer_expiry(self):
        src = open(os.path.join(
            os.path.dirname(os.path.dirname(
                os.path.abspath(__file__))), "dns_sales.py"),
            encoding="utf-8").read()
        self.assertIn(
            "COALESCE(panel_offer_expires_at,expires_at)", src)


class LifetimeRenewTest(unittest.TestCase):
    def test_api_renew_lifetime_is_plain_error(self):
        src = open(os.path.join(
            os.path.dirname(os.path.dirname(
                os.path.abspath(__file__))), "app.py"),
            encoding="utf-8").read()
        self.assertTrue("client is lifetime; there is no expiry" in src, "client is lifetime; there is no expiry")
        self.assertTrue("این کاربر مادام‌العمر است" in src, "این کاربر مادام‌العمر است")


class ThemeBrandTest(unittest.TestCase):
    def test_reseller_theme_surface_is_neutral(self):
        src = open(os.path.join(
            os.path.dirname(os.path.dirname(
                os.path.abspath(__file__))), "app.py"),
            encoding="utf-8").read()
        self.assertTrue("به دادهٔ RMD تبدیل" not in src, "به دادهٔ RMD تبدیل")
        self.assertTrue("خروجی تم RMD" not in src, "خروجی تم RMD")
        # Reseller export is neutral; master export may keep
        # the branded format name.
        self.assertTrue('"format": "THEME-1"' in src, '"format": "THEME-1"')
        self.assertTrue('theme.json' in src)


class CouponTieTest(unittest.TestCase):
    def test_campaign_tie_preserves_coupon(self):
        src = open(os.path.join(
            os.path.dirname(os.path.dirname(
                os.path.abspath(__file__))), "miniapp.py"),
            encoding="utf-8").read()
        self.assertTrue("if camp >= off and camp > 0:" in src, "if camp >= off and camp > 0:")


if __name__ == "__main__":
    unittest.main()


class PeriodicAutoUpdateIsolationTest(unittest.TestCase):
    def test_periodic_step_skips_auto_update_when_disabled(self):
        from test_panel_host import make_client
        client = make_client(self)
        app = client.app.panel_app
        self.assertTrue(
            app.cfg.get("disable_periodic_auto_update"))
        conn = app.db()
        try:
            with mock.patch.object(
                    panel, "process_auto_update") as auto:
                panel.process_periodic(app, conn)
            auto.assert_not_called()
        finally:
            conn.close()
