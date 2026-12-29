# -*- coding: utf-8 -*-
"""Round-7 regressions (19 bugs): update health/journal,
transient blacklist, snapshots, inherit categories, offer
pagination, miniapp status/empty-state, sub error page,
drawer breakpoint, join identity, reseller cap lock, read
scope redaction, CubePay tx id, backup crypto, deferred
body, broadcast deadline, notification claim, webhook
sampling, pending_limit awaiting_payment."""

import binascii
import io
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import gateways  # noqa: E402
import miniapp  # noqa: E402
from test_panel_host import login, make_client  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def source(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as fh:
        return fh.read()


class Round7Base(unittest.TestCase):
    def setUp(self):
        self.client = make_client(self)
        self.db_path = self.client.db_path
        self.tmp = os.path.dirname(self.db_path)
        self.clock = [int(time.time())]
        self.panel_app = master.PanelApp({
            "db_path": self.db_path,
            "now_fn": lambda: self.clock[0]})

    def conn(self):
        return self.panel_app.db()


class UpdateJournalTest(Round7Base):
    def _journal(self, payload):
        path = master._update_journal_path(self.panel_app)
        with open(path, "w", encoding="utf-8") as fh:
            if isinstance(payload, str):
                fh.write(payload)
            else:
                json.dump(payload, fh)
        return path

    def test_corrupt_journal_explicit_and_preserved(self):
        path = self._journal("{not json")
        conn = self.conn()
        error = master._recover_update_journal(
            self.panel_app, HERE, conn=conn)
        self.assertIn("خراب", error)
        self.assertFalse(os.path.exists(path))
        kept = [n for n in os.listdir(self.tmp)
                if ".corrupt-" in n]
        self.assertTrue(kept)
        conn.close()

    def test_pending_health_confirmed_on_matching_boot(self):
        self._journal({
            "state": "pending_health",
            "version": master.PANEL_VERSION,
            "backup_path": "/nonexistent.zip",
            "install_dir": HERE,
            "deadline": self.clock[0] + 600})
        conn = self.conn()
        error = master._recover_update_journal(
            self.panel_app, HERE, conn=conn, startup=True)
        self.assertEqual(error, "")
        self.assertFalse(os.path.exists(
            master._update_journal_path(self.panel_app)))
        self.assertEqual(master.get_setting(
            conn, "panel_update_applied_version"),
            master.PANEL_VERSION)
        conn.close()

    def test_pending_health_past_deadline_rolls_back(self):
        install = tempfile.mkdtemp(dir=self.tmp)
        with open(os.path.join(install, "app.py"), "w") as fh:
            fh.write("PANEL_VERSION='9.9.9'\n")
        backup = os.path.join(self.tmp, "backup.zip")
        with zipfile.ZipFile(backup, "w") as zf:
            zf.writestr("app.py", "PANEL_VERSION='1.0.0'\n")
            for name in ("dns_sales.py", "miniapp.py",
                         "gateways.py"):
                zf.writestr(name, "# stub\n")
        self._journal({
            "state": "pending_health", "version": "9.9.9",
            "backup_path": backup, "install_dir": install,
            "deadline": self.clock[0] - 1})
        conn = self.conn()
        error = master._recover_update_journal(
            self.panel_app, install, conn=conn, startup=True)
        self.assertIn("اثبات نشد", error)
        with open(os.path.join(install, "app.py")) as fh:
            self.assertIn("1.0.0", fh.read())
        self.assertIn("9.9.9", master._blacklisted_versions(conn))
        conn.close()

    def test_transient_error_does_not_blacklist(self):
        conn = self.conn()
        orig_status = master.panel_update_status
        orig_backup = master._create_update_backup
        orig_extract = master._extract_update_zip
        orig_restore = master._restore_backup_zip
        master.panel_update_status = lambda *a, **k: {
            "available": True, "version": "9.9.9",
            "sha256": "x", "zip_url": "https://example.invalid/z"}
        # sha check happens on downloaded payload; patch opener
        # path by making sha match empty payload hash instead.
        import hashlib
        master.panel_update_status = lambda *a, **k: {
            "available": True, "version": "9.9.9",
            "sha256": hashlib.sha256(b"zip").hexdigest(),
            "zip_url": "https://example.invalid/z"}
        master._create_update_backup = lambda app, d: "/tmp/b.zip"

        def boom(*a, **k):
            raise OSError("No space left on device")
        master._extract_update_zip = boom
        master._restore_backup_zip = lambda *a, **k: None

        class Resp:
            def read(self, n=-1):
                return b"zip"
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
        try:
            # Round 48: the locked phase never downloads; the
            # prepared status/payload come from outside the lock.
            ok, message = master._apply_panel_update_locked(
                self.panel_app, conn,
                install_dir=self.tmp,
                status={"available": True, "version": "9.9.9",
                        "sha256": hashlib.sha256(
                            b"zip").hexdigest(),
                        "zip_url": "https://example.invalid/z"},
                payload=b"zip")
        finally:
            master.panel_update_status = orig_status
            master._create_update_backup = orig_backup
            master._extract_update_zip = orig_extract
            master._restore_backup_zip = orig_restore
        self.assertFalse(ok)
        self.assertIn("قابل تلاش دوباره", message)
        self.assertNotIn("9.9.9",
                         master._blacklisted_versions(conn))
        conn.close()


class SnapshotTest(Round7Base):
    def test_unconfirmed_snapshot_survives_pruning(self):
        conn = self.conn()
        first = master._snapshot_before_restore(
            self.panel_app, conn)
        for _ in range(5):
            self.clock[0] += 1
            master._snapshot_before_restore(self.panel_app, conn)
        snaps = master._list_pre_restore_snapshots(self.panel_app)
        self.assertTrue(os.path.exists(first))
        self.assertGreaterEqual(len(snaps), 6)
        self.assertTrue(all(not s["confirmed"] for s in snaps))
        self.assertTrue(all(s["id"] and s["created_at"]
                            for s in snaps))
        conn.close()


class SourceContractTest(unittest.TestCase):
    def test_categories_inherit_not_silent(self):
        src = source("app.py")
        self.assertIn("custom", src)
        self.assertRegex(src, r"inherit.*custom|custom.*inherit")

    def test_offers_pagination(self):
        src = source("dns_sales.py")
        self.assertIn("ds:offers:", src)
        self.assertIn("plans_over_20", src)
        self.assertIn("صفحه", src)

    def test_miniapp_status_and_empty_renew(self):
        src = source("miniapp.py")
        self.assertIn("lastServerOnline", src)
        self.assertIn("فعلاً پلنی برای تمدید فعال نیست", src)
        self.assertIn("سرورها: آفلاین", src)

    def test_drawer_breakpoint_unified(self):
        src = source("app.py")
        self.assertIn("max-width:860px", src)
        self.assertNotIn("max-width:900px", src)

    def test_pending_limit_counts_awaiting_payment(self):
        for name in ("dns_sales.py", "miniapp.py"):
            self.assertIn(
                "status IN ('pending','awaiting_payment')",
                source(name), name)

    def test_webhook_sampling(self):
        master._WEBHOOK_ERROR_SAMPLED.clear()
        self.assertTrue(master._webhook_error_write_due(
            "scope-a", now=1000))
        self.assertFalse(master._webhook_error_write_due(
            "scope-a", now=1030))
        self.assertTrue(master._webhook_error_write_due(
            "scope-a", now=1061))


class RedactionTest(unittest.TestCase):
    def test_read_scope_masks_discount_and_ticket(self):
        order = {
            "id": "o1", "owner": "main", "kind": "dns",
            "offer_id": "", "offer_title": "",
            "telegram_user_id": "1", "telegram_username": "",
            "price": 100, "status": "paid",
            "discount_code": "SECRET10", "discount_amount": 0,
            "renew_user_id": "", "renew_reseller_id": "",
            "provisioned_user_id": "",
            "provisioned_reseller_id": "", "reject_reason": "",
            "decided_by": "", "decided_at": None,
            "delivered_at": None, "created_at": 1,
            "updated_at": 1}
        masked = master._rest_order_json(
            order, {"scopes": ["read"]})
        self.assertNotIn("SECRET10", json.dumps(masked))
        full = master._rest_order_json(
            order, {"scopes": ["orders:read"]})
        self.assertIn("SECRET10", json.dumps(full))
        ticket = {
            "id": "t1", "scope": "main", "telegram_user_id": "1",
            "username": "", "text": "private text",
            "reply_text": "private reply", "has_photo": 0,
            "status": "open", "department": "",
            "answered_at": None, "answered_by": "",
            "created_at": 1}
        redacted = master._rest_ticket_json(
            ticket, {"scopes": ["read"]})
        self.assertNotIn("private", json.dumps(redacted))
        full_t = master._rest_ticket_json(
            ticket, {"scopes": ["tickets:read"]})
        self.assertIn("private text", json.dumps(full_t))


class CubePayTest(unittest.TestCase):
    def test_tx_id_deterministic_internal(self):
        src = source("gateways.py")
        self.assertIn('"cubepay:" + authority', src)


class CryptoTest(Round7Base):
    def test_xor_roundtrip_large(self):
        data = os.urandom(300000)
        encrypted = master.encrypt_backup(self.panel_app, data)
        self.assertEqual(
            master.decrypt_backup(self.panel_app, encrypted),
            data)


class SubErrorPageTest(Round7Base):
    def test_browser_gets_persian_html_not_json(self):
        resp = self.client.request(
            "GET", "/sub/invalid-token-xyz",
            headers={"Accept": "text/html"})
        self.assertIn(resp["status"], (404, 429))
        self.assertIn("لینک اشتراک", resp["body"])
        self.assertNotIn("RMD", resp["body"])

    def test_api_client_keeps_json(self):
        resp = self.client.request(
            "GET", "/sub/invalid-token-xyz",
            headers={"Accept": "application/json"})
        self.assertIn("not_found", resp["body"])


class DeferredBodyTest(Round7Base):
    def test_large_body_unauthenticated_413(self):
        big = "x" * (5 * 1024 * 1024)
        resp = self.client.post_form(
            "/admin/backup/restore",
            {"backup_restore_data": big, "confirm_restore": "1"},
            csrf=False)
        self.assertEqual(resp["status"], 413)

    def test_large_body_authenticated_not_413(self):
        login(self.client)
        big = "x" * (5 * 1024 * 1024)
        resp = self.client.post_form(
            "/admin/backup/restore",
            {"backup_restore_data": big})
        self.assertNotEqual(resp["status"], 413)


class JoinIdentityTest(Round7Base):
    def test_ed25519_rfc8032_vector(self):
        pk = binascii.unhexlify(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325a"
            "f021a68f707511a")
        sig = binascii.unhexlify(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d"
            "873e065224901555fb8821590a33bacc61e39701cf9b46bd2"
            "5bf5f0595bbe24655141438e7a100b")
        self.assertTrue(master._ed25519_verify(pk, sig, b""))
        self.assertFalse(master._ed25519_verify(pk, sig, b"x"))


class BroadcastChunkTest(Round7Base):
    def test_deadline_cursor(self):
        conn = self.conn()
        sent, cursor, done = dns_sales._broadcast_chunk(
            self.panel_app, conn, "main", "all", "hello",
            deadline=time.time() - 1)
        self.assertTrue(done or cursor == "")
        conn.close()


class NotificationClaimTest(Round7Base):
    def test_retry_no_rows(self):
        conn = self.conn()
        self.assertEqual(master.retry_admin_notifications(
            self.panel_app, conn), 0)
        conn.close()


if __name__ == "__main__":
    unittest.main()
