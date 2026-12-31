# -*- coding: utf-8 -*-
"""Round-11 regressions (11 bugs): confirm submitter dropped
(safe update / rollback dead + validation bypassed), dead
viewer add/edit buttons, empty scheduled broadcast false
success, ticket close stored as answered, long brand overflow
on the subscription page, miniapp receipt lost on error /
empty receipt, bulk extend capping lifetime, heartbeat cache
stale reg-password + expensive fingerprint, host update disk
precheck + rollback before sync, webhook DNS without timeout
/ duplicate after lease expiry, unbounded Telegram/GitHub
response reads."""

import hashlib
import io
import json
import os
import shutil
import socket
import sqlite3
import sys
import tempfile
import time
import types
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
from test_panel_host import Client, login, make_client  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOW = 1_800_000_000


def source(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as fh:
        return fh.read()


class Round11Base(unittest.TestCase):
    def setUp(self):
        self.clock = [NOW]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0])
        login(self.client)
        self.panel = self.client.app.panel_app
        self.tmp = tempfile.mkdtemp(prefix="rmd-round11-")
        self.addCleanup(shutil.rmtree, self.tmp,
                        ignore_errors=True)

    def conn(self):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def execute(self, sql, args=()):
        conn = self.conn()
        try:
            conn.execute(sql, args)
            conn.commit()
        finally:
            conn.close()

    def db(self, sql, args=()):
        conn = self.conn()
        try:
            return [dict(r) for r in
                    conn.execute(sql, args).fetchall()]
        finally:
            conn.close()

    def seed_node_user(self, expires_at=None, reseller_id=""):
        self.execute(
            "INSERT INTO gateways(id,name,enabled,"
            "approval_status,created_at,updated_at) "
            "VALUES('gw1','gw1',1,'approved',?,?)", (NOW, NOW))
        self.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,"
            "enabled,created_at,updated_at) VALUES('node1',"
            "'gw1','tenant1','node1',1,?,?)", (NOW, NOW))
        self.execute(
            "INSERT INTO node_users(id,node_id,username,"
            "customer,expires_at,enabled,reseller_id,"
            "created_at,updated_at) VALUES('u1','node1',"
            "'alice','Alice',?,1,?,?,?)",
            (expires_at, reseller_id, NOW, NOW))


class ConfirmSubmitterTest(Round11Base):
    def test_confirm_submits_with_submitter_and_validation(self):
        src = source("app.py")
        self.assertTrue("pendingConfirmSubmitter=confirmBtn"
                        in src)
        self.assertTrue("form.requestSubmit(submitter" in src)
        # The update/rollback triggers carry the action the
        # server dispatches on.
        self.assertTrue('name="action" value="apply"' in src)
        self.assertTrue('value="rollback"' in src)


class ViewerUsersTest(Round11Base):
    def test_viewer_has_no_dead_add_edit_or_mutating_buttons(self):
        self.seed_node_user()
        self.execute(
            "INSERT INTO panel_admins(id,username,"
            "password_hash,role,enabled,created_at,updated_at) "
            "VALUES('pa-view','looker',?,'viewer',1,?,?)",
            (master.hash_password("SubAdmin-Pass-1",
                                  iterations=1000), NOW, NOW))
        viewer = Client(self.client.app)
        viewer.cookies["wpd_lang"] = "en"
        login(viewer, username="looker",
              password="SubAdmin-Pass-1")
        body = viewer.get("/admin/users")["body"]
        self.assertNotIn('data-open="add-user-modal"', body)
        self.assertNotIn('data-open="edit-user-', body)
        self.assertNotIn("/admin/nodes/users/u1/extend", body)
        self.assertNotIn("/admin/nodes/users/u1/delete", body)
        self.assertNotIn("/admin/nodes/users/u1/disable", body)
        # Admin still gets the working controls + modals.
        admin_body = self.client.get("/admin/users")["body"]
        self.assertIn('data-open="add-user-modal"', admin_body)
        self.assertIn('id="add-user-modal"', admin_body)
        self.assertIn('data-open="edit-user-u1"', admin_body)


class SalesSectionTest(Round11Base):
    def post_section(self, form):
        req = types.SimpleNamespace(
            form=form, lang="fa", new_cookies=[])
        conn = self.conn()
        try:
            _status, headers, _body = \
                dns_sales._handle_sales_section_post(
                    self.panel, req, conn, dns_sales.MAIN,
                    "/admin/sales")
            conn.commit()
        finally:
            conn.close()
        return dict(headers).get("Location", "")

    def test_empty_scheduled_broadcast_is_not_success(self):
        location = self.post_section({
            "section": "bcast", "action": "schedule",
            "audience": "dns", "broadcast_text": "   ",
            "delay_hours": "2"})
        self.assertIn("err=", location)
        self.assertEqual(self.db(
            "SELECT COUNT(*) AS c FROM "
            "sales_scheduled_broadcasts")[0]["c"], 0)
        # A real text still schedules.
        location = self.post_section({
            "section": "bcast", "action": "schedule",
            "audience": "dns", "broadcast_text": "سلام",
            "delay_hours": "2"})
        self.assertNotIn("err=", location)
        self.assertEqual(self.db(
            "SELECT COUNT(*) AS c FROM "
            "sales_scheduled_broadcasts")[0]["c"], 1)

    def test_ticket_close_is_closed_not_answered(self):
        self.execute(
            "INSERT INTO sales_tickets(id,scope,"
            "telegram_user_id,username,text,status,created_at) "
            "VALUES('t1','main','111','buyer','help','open',?)",
            (NOW,))
        self.post_section({
            "section": "tickets", "action": "close",
            "ticket_id": "t1"})
        row = self.db(
            "SELECT status,reply_text FROM sales_tickets "
            "WHERE id='t1'")[0]
        self.assertEqual(row["status"], "closed")
        self.assertEqual(
            dns_sales.ticket_status_text("closed", "fa"),
            "بسته شد")
        self.assertEqual(
            dns_sales.ticket_status_text("answered", "fa"),
            "پاسخ داده شد")
        # Miniapp label follows the same mapping.
        self.assertIn("ticket_status_text", source("miniapp.py"))
        self.assertIn('tk.status==="closed"?t("closed")',
                      source("miniapp.py"))
        self.assertIn('closed:"بسته شد"', source("miniapp.py"))
        self.assertIn('closed:"Closed"', source("miniapp.py"))


class BrandOverflowTest(unittest.TestCase):
    def test_subscription_brand_wraps(self):
        src = source("app.py")
        idx = src.index(".brand h1{")
        block = src[idx:idx + 220]
        self.assertIn("overflow-wrap:anywhere", block)
        self.assertIn("max-width:100%", block)


class MiniappReceiptTest(unittest.TestCase):
    def test_receipt_captured_validated_and_kept_on_error(self):
        src = source("miniapp.py")
        idx = src.index("window.submitResend")
        block = src[idx:idx + 900]
        # Capture + validate before any close; close only on
        # success so an error keeps the typed receipt on screen.
        self.assertLess(block.index("receipt.length<4"),
                        block.index("closeSheet()"))
        self.assertIn("if(ok)closeSheet()", block)
        self.assertIn('t("enterReceipt")', block)
        self.assertIn(
            'enterReceipt:"رسید واریزی را وارد کنید',
            src)
        # simple() reports success/failure to its caller; a
        # refresh failure after success still returns true
        # (round 13), an operation failure returns false.
        self.assertIn("busy=false;return true;}", src)
        self.assertIn("busy=false;return false;}", src)
        # Card payment warns on an empty receipt up front.
        pay = src[src.index("async function submitPay"):]
        self.assertIn("receiptText.length<4", pay[:1200])


class BulkExtendLifetimeTest(Round11Base):
    def test_lifetime_stays_lifetime(self):
        self.seed_node_user(expires_at=None)
        self.execute(
            "INSERT INTO node_users(id,node_id,username,"
            "expires_at,enabled,created_at,updated_at) "
            "VALUES('u2','node1','bob',?,1,?,?)",
            (NOW + 86400, NOW, NOW))
        conn = self.conn()
        try:
            count = dns_sales.bulk_extend_dns(
                conn, "main", 10, now=NOW)
            conn.commit()
        finally:
            conn.close()
        self.assertEqual(count, 1)
        rows = {r["id"]: r["expires_at"] for r in self.db(
            "SELECT id,expires_at FROM node_users")}
        self.assertIsNone(rows["u1"])
        self.assertEqual(rows["u2"], NOW + 11 * 86400)


class HeartbeatCacheTest(Round11Base):
    def fingerprint(self):
        conn = self.conn()
        try:
            gw = conn.execute(
                "SELECT * FROM gateways WHERE id='gw1'"
            ).fetchone()
            return master._gateway_config_fingerprint(conn, gw)
        finally:
            conn.close()

    def test_fingerprint_scoped_and_covers_reg_password(self):
        self.seed_node_user()
        self.execute(
            "INSERT INTO resellers(id,username,password_hash,"
            "enabled,created_at,updated_at) VALUES('r-other',"
            "'other','x',1,?,?)", (NOW, NOW))
        before = self.fingerprint()
        self.assertTrue(before)
        # Unrelated reseller + a huge logo setting must not
        # churn (or be hashed by) this gateway's fingerprint.
        self.execute(
            "UPDATE resellers SET enabled=0 WHERE id='r-other'")
        conn = self.conn()
        master.set_setting(conn, "panel_logo_data",
                           "data:image/png;base64," + "A" * 50000)
        conn.commit()
        conn.close()
        self.assertEqual(self.fingerprint(), before)
        # A regenerated registration password flips it.
        self.execute(
            "UPDATE node_users SET reg_password_enc='enc-new' "
            "WHERE id='u1'")
        self.assertNotEqual(self.fingerprint(), before)

    def test_regenerate_bumps_config_version(self):
        self.seed_node_user()
        conn = self.conn()
        try:
            user = master.get_node_user(conn, "u1")
            master.ensure_user_reg_password(
                self.panel, conn, user)
            version_before = conn.execute(
                "SELECT config_version FROM gateways "
                "WHERE id='gw1'").fetchone()[0]
            master.regenerate_user_reg_password(
                self.panel, conn, user)
            version_after = conn.execute(
                "SELECT config_version FROM gateways "
                "WHERE id='gw1'").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(version_after, version_before + 1)


class UpdateDiskTest(Round11Base):
    def fake_release(self, app_text):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("panel-host/app.py", app_text)
            for name in master._UPDATE_CORE_MODULES[1:]:
                zf.writestr("panel-host/" + name, "# new\n")
        payload = buf.getvalue()
        sha = hashlib.sha256(payload).hexdigest()
        release = {"tag_name": "v9.9.9", "assets": [
            {"name": "panel-version.json",
             "browser_download_url":
             "https://github.com/RMDxRambod/RMD-Panel/releases/download/v9.9.9/panel-version.json"},
            {"name": "RMD-PANEL-Host-cPanel.zip",
             "browser_download_url":
             "https://github.com/RMDxRambod/RMD-Panel/releases/download/v9.9.9/RMD-PANEL-Host-cPanel.zip"},
            {"name": "SHA256SUMS.txt",
             "browser_download_url":
             "https://github.com/RMDxRambod/RMD-Panel/releases/download/v9.9.9/SHA256SUMS.txt"}]}

        class Resp:
            def __init__(self, data):
                self.data = data

            def read(self, n=-1):
                return self.data if n < 0 else self.data[:n]

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def opener(url):
            if "releases/latest" in url:
                return Resp(json.dumps(release).encode())
            if url.endswith("panel-version.json"):
                return Resp(json.dumps(
                    {"version": "9.9.9"}).encode())
            if url.endswith("SHA256SUMS.txt"):
                return Resp(("%s  RMD-PANEL-Host-cPanel.zip\n"
                             % sha).encode())
            return Resp(payload)

        return opener, payload

    def install_tree(self):
        install = os.path.join(self.tmp, "install")
        for name in master._UPDATE_CORE_MODULES:
            os.makedirs(install, exist_ok=True)
            with open(os.path.join(install, name), "w") as fh:
                fh.write("# old\n")
        return install

    def test_disk_shortfall_blocks_before_backup(self):
        install = self.install_tree()
        _opener, payload = self.fake_release("# new\n")
        usage = types.SimpleNamespace(
            total=10 ** 9, used=10 ** 9, free=1024)
        with mock.patch.object(master.shutil, "disk_usage",
                               return_value=usage):
            shortfall = master._update_disk_shortfall(
                self.panel, install, payload)
        self.assertIn("فضای دیسک کافی نیست", shortfall)
        # Plenty of space: no shortfall.
        usage.free = 10 ** 12
        with mock.patch.object(master.shutil, "disk_usage",
                               return_value=usage):
            self.assertEqual(master._update_disk_shortfall(
                self.panel, install, payload), "")

    def test_pre_sync_failure_never_restores(self):
        install = self.install_tree()
        opener, _payload = self.fake_release("def broken(:\n")
        restored = []
        orig = master._restore_backup_zip
        master._restore_backup_zip = (
            lambda *a, **kw: restored.append(1))
        try:
            conn = self.conn()
            ok, msg = master.apply_panel_update(
                self.panel, conn, opener=opener,
                install_dir=install)
            conn.close()
        finally:
            master._restore_backup_zip = orig
        self.assertFalse(ok)
        self.assertEqual(restored, [])
        self.assertIn("نصب شروع نشده بود", msg)
        with open(os.path.join(install, "app.py")) as fh:
            self.assertEqual(fh.read(), "# old\n")


class WebhookDnsTest(unittest.TestCase):
    def test_dns_resolution_times_out(self):
        orig = socket.getaddrinfo

        def slow(*a, **kw):
            time.sleep(2)
            return orig(*a, **kw)

        socket.getaddrinfo = slow
        try:
            started = time.monotonic()
            with self.assertRaises(TimeoutError):
                master._webhook_resolve(
                    "example.com", 443, timeout=0.2)
            self.assertLess(time.monotonic() - started, 1.5)
        finally:
            socket.getaddrinfo = orig

    def test_lease_clock_refreshed_per_row(self):
        src = source("app.py")
        idx = src.index("def process_webhook_deliveries")
        block = src[idx:idx + 3000]
        self.assertIn("now = max(now, int(app.now()))", block)
        self.assertIn("lease_until = now + 120", block)


class BoundedReadTest(unittest.TestCase):
    def test_read_limited(self):
        self.assertEqual(
            master._read_limited(io.BytesIO(b"abc"), 5), b"abc")
        with self.assertRaises(ValueError):
            master._read_limited(io.BytesIO(b"x" * 10), 5)

    def test_no_unbounded_network_reads(self):
        src = source("app.py")
        self.assertNotIn("resp.read().decode", src)
        self.assertIn("_read_limited(", src)

    def test_telegram_oversize_response_fails(self):
        class Resp:
            def read(self, n=-1):
                return b"x" * (2 * 1024 * 1024)

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        with mock.patch.object(
                master.urllib.request, "urlopen",
                return_value=Resp()):
            with self.assertRaises(RuntimeError):
                master.telegram_api_call("tok", "getMe", {})


if __name__ == "__main__":
    unittest.main()
