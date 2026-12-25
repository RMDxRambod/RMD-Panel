# -*- coding: utf-8 -*-
"""Round-17 audit regressions (host panel only).

Delivery-text inner commit, bot-settings import billing_mode,
gateway callback stale order, reinstall status regression +
revoke clearing, receipt dedupe/resubmit race, concurrent secret
mint + IP registration, live tables in central backup, huge
numeric inputs, mini-app forced join on panel charge,
idempotency checkpoint takeover, and the host front-end fixes
(reinstall confirm name/anchor, confirm-modal validation,
reseller/offer form re-render).
"""

import io
import json
import os
import sqlite3
import sys
import threading
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import gateways as gw  # noqa: E402
import miniapp  # noqa: E402
import test_dns_sales as _ds  # noqa: E402
import test_miniapp as _ma  # noqa: E402
import test_panel_manual_models as _mm  # noqa: E402
from test_bot_admin_stage2 import JoinTransport  # noqa: E402

GB = 1024 ** 3


class Round17Test(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name,
                    getattr(_ds.DnsSalesTest, name).__get__(self))
        for name in ("req", "create_panel", "manual_offer"):
            setattr(self, name,
                    getattr(_mm.ManualModelsTest, name).__get__(self))
        for name in ("auth", "session", "api", "accept"):
            setattr(self, name,
                    getattr(_ma.MiniAppTest, name).__get__(self))
        _ds.DnsSalesTest.setUp(self)
        self.transport = JoinTransport()
        self.panel_app.cfg["telegram_transport"] = self.transport
        self.client.telegram_transport = self.transport
        self.client.app.panel_app.cfg["telegram_transport"] = \
            self.transport

    def sql(self, statement, params=()):
        conn = self.conn()
        conn.execute(statement, params)
        conn.commit()
        conn.close()

    def add_user(self, uid="u1", max_clients=1, registered="",
                 node_id="node1"):
        now = self.clock[0]
        self.sql(
            "INSERT INTO node_users(id,node_id,username,"
            "plan,enabled,max_clients,registered_ip,created_at,"
            "updated_at) VALUES(?,?,?,'gaming',1,?,?,?,?)",
            (uid, node_id, uid, max_clients, registered, now, now))
        return uid

    # 1: delivery text must not commit the caller's transaction --
    def test_delivery_text_no_inner_commit(self):
        conn = self.conn()
        conn.execute("BEGIN IMMEDIATE")
        reseller, username, password = dns_sales.provision_reseller(
            self.panel_app, conn, self.manual_offer(), 4242,
            "buyer", order_id="ord-r17")
        text = dns_sales.reseller_delivery_text(
            self.panel_app, conn, reseller, username, password)
        self.assertIn(username, text)
        conn.rollback()
        conn.close()
        # Nothing landed: a rollback after delivery undoes the
        # panel, so a replay cannot find a passwordless panel.
        self.assertEqual(self.db("SELECT * FROM resellers"), [])
        # Commit path still delivers and persists.
        conn = self.conn()
        reseller, username, password = dns_sales.provision_reseller(
            self.panel_app, conn, self.manual_offer(), 4242,
            "buyer", order_id="ord-r17")
        dns_sales.reseller_delivery_text(
            self.panel_app, conn, reseller, username, password)
        conn.commit()
        conn.close()
        self.assertEqual(len(self.db("SELECT * FROM resellers")), 1)

    # 2: bot-settings import keeps manual billing_mode ------------
    def test_import_bot_settings_manual_offer(self):
        conn = self.conn()
        values, error = dns_sales.parse_offer_form({
            "title_fa": "دستی", "price": "300000",
            "duration_months": "1", "duration_days": "0",
            "enabled": "1", "allowed_plans": "gaming",
            "billing_mode": "manual", "billing_mode_ui": "1",
            "max_users": "10", "traffic_cap_gb": "100",
            "max_clients": "2"}, "main", "reseller")
        self.assertIsNone(error)
        dns_sales.save_offer(conn, values, now=self.clock[0])
        conn.commit()
        payload = dns_sales.export_bot_settings(
            self.panel_app, conn, "main")
        conn.execute("DELETE FROM sales_offers")
        conn.commit()
        dns_sales.import_bot_settings(
            self.panel_app, conn, "main", payload)
        conn.commit()
        offers = dns_sales.list_offers(conn, "main", "reseller")
        conn.close()
        self.assertEqual(len(offers), 1)
        self.assertEqual(offers[0]["billing_mode"], "manual")
        self.assertEqual(offers[0]["traffic_cap_bytes"], 100 * GB)
        # Legacy backup without billing_mode: kept, as PAYG.
        legacy = json.loads(json.dumps(payload))
        for offer in legacy["offers"]:
            offer.pop("billing_mode", None)
        conn = self.conn()
        dns_sales.import_bot_settings(
            self.panel_app, conn, "main", legacy)
        conn.commit()
        offers = dns_sales.list_offers(conn, "main", "reseller")
        conn.close()
        self.assertEqual(len(offers), 1)
        self.assertEqual(offers[0]["billing_mode"], "payg")

    # 3: gateway callback re-reads order after verify -------------
    def _gateway_order(self, buyer):
        self.enable_main_sales()
        offer_id = self.add_offer("main", price=100000)
        conn = self.conn()
        dns_sales.DnsSalesBot(
            self.panel_app, "main",
            transport=self.transport).get_user(conn, buyer)
        offer = dns_sales.get_offer(conn, offer_id)
        order = dns_sales.create_order(
            conn, "main", offer, buyer, "buyer",
            now=self.clock[0], payment_method="gateway:zarinpal")
        conn.commit()
        conn.close()
        return order["id"]

    def _callback(self, order_id, flip):
        orig_ready, orig_verify = gw.gateway_ready, gw.verify_payment
        gw.gateway_ready = lambda gid, cfg: True

        def verify(gid, cfg, amount, order, params, http=None):
            if flip:
                conn = self.conn()
                conn.execute(
                    "UPDATE sales_orders SET status=?,decided_by=? "
                    "WHERE id=?", flip + (order_id,))
                conn.commit()
                conn.close()
            return True, "txn-r17-" + order_id[:8]

        gw.verify_payment = verify
        try:
            environ = {
                "REQUEST_METHOD": "GET",
                "PATH_INFO": "/pay/callback/zarinpal/x",
                "QUERY_STRING": "Authority=A1&Status=OK",
                "CONTENT_LENGTH": "0", "CONTENT_TYPE": "",
                "wsgi.input": io.BytesIO(b""),
                "REMOTE_ADDR": "203.0.113.9",
                "HTTP_HOST": "panel.example",
            }
            req = master.Request(self.panel_app, environ)
            conn = self.conn()
            try:
                return dns_sales.handle_gateway_callback(
                    self.panel_app, req, conn, "zarinpal", order_id)
            finally:
                conn.close()
        finally:
            gw.gateway_ready, gw.verify_payment = \
                orig_ready, orig_verify

    def test_gateway_callback_fresh_status(self):
        # Rejected by admin during verify: no auto-delivery.
        oid = self._gateway_order(111)
        resp = self._callback(oid, ("rejected", "admin"))
        self.assertTrue(resp[0].startswith("200"))
        row = self.db("SELECT * FROM sales_orders WHERE id=?",
                      (oid,))[0]
        self.assertEqual(row["status"], "rejected")
        self.assertIsNone(row["delivered_at"])
        self.assertEqual(
            self.db("SELECT * FROM sales_wallet_tx "
                    "WHERE kind='late_payment'"), [])
        # Expired during verify: late payment credits wallet once.
        oid = self._gateway_order(222)
        self._callback(oid, ("rejected", "expired"))
        row = self.db("SELECT * FROM sales_orders WHERE id=?",
                      (oid,))[0]
        self.assertEqual(row["status"], "rejected")
        credits = self.db(
            "SELECT * FROM sales_wallet_tx "
            "WHERE kind='late_payment' AND order_id=?", (oid,))
        self.assertEqual(len(credits), 1)
        self.assertEqual(credits[0]["amount"], 100000)
        # Approved during verify: success page, no second delivery.
        oid = self._gateway_order(333)
        before = len(self.transport.calls)
        resp = self._callback(oid, ("approved", "gateway:zarinpal"))
        self.assertTrue(resp[0].startswith("200"))
        body = resp[2]
        if isinstance(body, bytes):
            body = body.decode("utf-8")
        self.assertIn("پرداخت موفق", body)
        row = self.db("SELECT * FROM sales_orders WHERE id=?",
                      (oid,))[0]
        self.assertEqual(row["status"], "approved")
        self.assertIsNone(row["delivered_at"])
        self.assertEqual(len(self.transport.calls), before)

    # 4: reinstall status never regresses from terminal -----------
    def test_reinstall_status_no_regression(self):
        now = self.clock[0]
        self.sql(
            "UPDATE gateways SET reinstall_id='req-1',"
            "reinstall_state='pending',reinstall_requested_at=?,"
            "reinstall_expires_at=? WHERE id='gw1'",
            (now - 60, now + 1800))
        conn = self.conn()
        stale = master.get_gateway(conn, "gw1")
        # Terminal report lands first (fresh snapshot).
        master._record_reinstall_status(
            conn, master.get_gateway(conn, "gw1"),
            {"reinstall_status": {"id": "req-1",
                                  "state": "succeeded",
                                  "message": "done",
                                  "updated_at": now}}, now)
        conn.commit()
        # Concurrent heartbeat with the pre-terminal snapshot
        # reports running: must not regress.
        master._record_reinstall_status(
            conn, stale,
            {"reinstall_status": {"id": "req-1", "state": "running",
                                  "message": "working",
                                  "updated_at": now}}, now)
        conn.commit()
        gw_row = master.get_gateway(conn, "gw1")
        self.assertEqual(gw_row["reinstall_state"], "succeeded")
        # Older report time never overwrites a newer one.
        conn.execute(
            "UPDATE gateways SET reinstall_state='running',"
            "reinstall_status_updated_at=? WHERE id='gw1'", (now,))
        conn.commit()
        master._record_reinstall_status(
            conn, master.get_gateway(conn, "gw1"),
            {"reinstall_status": {"id": "req-1", "state": "running",
                                  "message": "old",
                                  "updated_at": now - 30}}, now)
        conn.commit()
        gw_row = master.get_gateway(conn, "gw1")
        self.assertEqual(gw_row["reinstall_message"], "done")
        self.assertEqual(gw_row["reinstall_status_updated_at"], now)
        conn.close()

    # 5: revoke clears pending reinstall --------------------------
    def test_revoke_clears_reinstall(self):
        now = self.clock[0]
        self.sql(
            "UPDATE gateways SET reinstall_id='req-9',"
            "reinstall_new_token=1,reinstall_state='pending',"
            "reinstall_requested_at=?,reinstall_expires_at=?,"
            "reinstall_message='x',"
            "reinstall_status_updated_at=? WHERE id='gw1'",
            (now, now + 1800, now))
        self.client.get("/lang/fa")
        resp = self.client.post_form(
            "/admin/nodes/gateways/gw1/revoke-credential", {})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        row = self.db("SELECT * FROM gateways WHERE id='gw1'")[0]
        self.assertEqual(row["reinstall_id"], "")
        self.assertEqual(row["reinstall_state"], "")
        self.assertIsNone(row["reinstall_requested_at"])
        self.assertIsNone(row["reinstall_expires_at"])

    # 6: text receipt dedupe + resubmit race ----------------------
    def test_text_receipt_dedupe(self):
        self.enable_main_sales()
        offer_id = self.add_offer("main")
        conn = self.conn()
        offer = dns_sales.get_offer(conn, offer_id)
        dns_sales.create_order(
            conn, "main", offer, 111, "buyer",
            receipt_kind="text", receipt_text="REF ۱۲۳۴۵",
            now=self.clock[0])
        conn.commit()
        # Same reference, ASCII digits / different spacing.
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.create_order(
                conn, "main", offer, 222, "buyer",
                receipt_kind="text", receipt_text="ref   12345",
                now=self.clock[0])
        conn.rollback()
        conn.close()

    def test_resubmit_same_photo_race(self):
        self.enable_main_sales()
        offer_id = self.add_offer("main")
        conn = self.conn()
        offer = dns_sales.get_offer(conn, offer_id)
        ids = []
        for buyer in (111, 222):
            order = dns_sales.create_order(
                conn, "main", offer, buyer, "buyer",
                receipt_kind="text",
                receipt_text="old-%d" % buyer, now=self.clock[0])
            dns_sales.reject_order(conn, order["id"], "panel",
                                   now=self.clock[0])
            ids.append((order["id"], buyer))
        conn.commit()
        conn.close()
        barrier = threading.Barrier(2)
        results, errors = [], []

        def worker(order_id, buyer):
            try:
                c = self.conn()
                barrier.wait(timeout=10)
                ok = dns_sales.resubmit_receipt(
                    c, order_id, buyer,
                    receipt_file_id="same-photo",
                    receipt_kind="photo", now=self.clock[0])
                c.commit()
                c.close()
                results.append(ok)
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=item)
                   for item in ids]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        self.assertFalse(errors)
        self.assertEqual(sorted(results), [False, True])
        pending = self.db(
            "SELECT * FROM sales_orders WHERE status='pending' "
            "AND receipt_file_id='same-photo'")
        self.assertEqual(len(pending), 1)

    # 7: concurrent secret mint ------------------------------------
    def test_concurrent_secret_mint(self):
        self.add_user("u-secret")
        barrier = threading.Barrier(4)
        results, errors = [], []

        def worker():
            try:
                conn = self.conn()
                user = conn.execute(
                    "SELECT * FROM node_users WHERE id='u-secret'"
                ).fetchone()
                barrier.wait(timeout=10)
                results.append(master.ensure_user_reg_password(
                    self.panel_app, conn, user))
                conn.close()
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker)
                   for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        self.assertFalse(errors)
        self.assertEqual(len(set(results)), 1)
        row = self.db(
            "SELECT * FROM node_users WHERE id='u-secret'")[0]
        self.assertEqual(
            master.node_secret_hash(results[0]),
            row["reg_password_hash"])

    # 8: concurrent IP registration --------------------------------
    def test_concurrent_ip_registration(self):
        self.add_user("u-ip", max_clients=3)
        barrier = threading.Barrier(2)
        outcomes, errors = [], []

        def worker(ip):
            try:
                conn = self.conn()
                barrier.wait(timeout=10)
                outcome, _ips, _u = \
                    master.apply_registered_ip_change(
                        conn, "u-ip", ip, "register",
                        self.clock[0])
                conn.commit()
                conn.close()
                outcomes.append(outcome)
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(ip,))
                   for ip in ("203.0.113.1", "203.0.113.2")]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        self.assertFalse(errors)
        self.assertEqual(outcomes, ["registered", "registered"])
        row = self.db(
            "SELECT registered_ip FROM node_users WHERE id='u-ip'"
        )[0]
        self.assertEqual(
            sorted(master.parse_registered_ips(
                row["registered_ip"])),
            ["203.0.113.1", "203.0.113.2"])
        # Two accounts, one IP: exactly one wins.
        self.add_user("u-a", max_clients=1)
        self.add_user("u-b", max_clients=1)
        outcomes.clear()
        barrier = threading.Barrier(2)

        def claim(uid):
            try:
                conn = self.conn()
                barrier.wait(timeout=10)
                outcome, _i, _u = \
                    master.apply_registered_ip_change(
                        conn, uid, "203.0.113.9", "register",
                        self.clock[0])
                conn.commit()
                conn.close()
                outcomes.append(outcome)
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=claim, args=(uid,))
                   for uid in ("u-a", "u-b")]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        self.assertFalse(errors)
        self.assertEqual(sorted(outcomes),
                         ["conflict", "registered"])

    # 9: live tables in central backup ----------------------------
    def _seed_live_tables(self, conn):
        master._ensure_live_tables(conn)
        conn.execute(
            "INSERT INTO miniapp_payment_link_claims(order_id,"
            "scope,telegram_user_id,claim_token,state,"
            "payment_url_enc,response_json,created_at,expires_at) "
            "VALUES('ord-1','main','111','tok-secret','pending',"
            "'enc-url','{}',?,?)",
            (self.clock[0], self.clock[0] + 600))
        conn.execute(
            "INSERT INTO sales_auto_receipt_attempts(order_id,"
            "scope,attempts,last_attempt_at,next_retry_at,"
            "last_error) VALUES('ord-1','main',2,?,?,?)",
            (self.clock[0], self.clock[0] + 60, "boom"))
        conn.execute(
            "INSERT INTO sales_broadcast_claims(id,claimed_at,"
            "attempts,last_error,lease_until,cursor_id,"
            "partial_sent) VALUES('bc-1',?,1,'',?,'cur',3)",
            (self.clock[0], self.clock[0] + 60))
        conn.commit()

    def _fresh_db(self):
        path = os.path.join(
            os.path.dirname(self.client.db_path), "fresh-r17.db")
        if os.path.exists(path):
            os.remove(path)
        conn = sqlite3.connect(path)
        conn.row_factory = sqlite3.Row
        conn.executescript(master.SCHEMA)
        master.migrate_db(conn)
        conn.commit()
        return conn

    def test_live_tables_backup_restore_fresh(self):
        conn = self.conn()
        self._seed_live_tables(conn)
        backup = master.build_central_backup(
            self.panel_app, conn, include_secrets=True)
        conn.close()
        for table in ("miniapp_payment_link_claims",
                      "sales_auto_receipt_attempts",
                      "sales_broadcast_claims"):
            self.assertIn(table, backup)
            self.assertEqual(len(backup[table]), 1)
        self.assertNotIn(
            "miniapp_payment_link_claims",
            backup.get("extra_tables") or {})
        fresh = self._fresh_db()
        # Fresh target: lazy tables not created yet.
        master.restore_central_backup(
            self.panel_app, fresh, backup, trusted_secrets=True)
        fresh.commit()
        for table in ("miniapp_payment_link_claims",
                      "sales_auto_receipt_attempts",
                      "sales_broadcast_claims"):
            rows = fresh.execute(
                "SELECT * FROM %s" % table).fetchall()
            self.assertEqual(len(rows), 1, table)
        claim = fresh.execute(
            "SELECT * FROM miniapp_payment_link_claims").fetchone()
        self.assertEqual(claim["claim_token"], "tok-secret")
        fresh.close()
        # Old backup shape: tables only in extra_tables.
        old = json.loads(json.dumps(backup))
        old["extra_tables"] = {}
        for table in ("miniapp_payment_link_claims",
                      "sales_auto_receipt_attempts",
                      "sales_broadcast_claims"):
            old["extra_tables"][table] = old.pop(table)
        fresh = self._fresh_db()
        master.restore_central_backup(
            self.panel_app, fresh, old, trusted_secrets=True)
        fresh.commit()
        for table in ("miniapp_payment_link_claims",
                      "sales_auto_receipt_attempts",
                      "sales_broadcast_claims"):
            self.assertEqual(
                len(fresh.execute(
                    "SELECT * FROM %s" % table).fetchall()), 1,
                table)
        fresh.close()
        # Plain backup: claim secrets never leak, restore works.
        conn = self.conn()
        plain = master.build_central_backup(
            self.panel_app, conn, include_secrets=False)
        conn.close()
        blob = json.dumps(plain)
        self.assertNotIn("tok-secret", blob)
        self.assertNotIn("enc-url", blob)
        fresh = self._fresh_db()
        master.restore_central_backup(
            self.panel_app, fresh, plain, trusted_secrets=False)
        fresh.commit()
        claim = fresh.execute(
            "SELECT * FROM miniapp_payment_link_claims").fetchone()
        self.assertEqual(claim["claim_token"], "")
        fresh.close()

    # 10: huge numeric inputs are user errors ----------------------
    def test_huge_numeric_inputs(self):
        huge = "9" * 5000
        self.assertIsNone(dns_sales.parse_amount_text(huge))
        self.assertIsNone(dns_sales.parse_amount_text(
            huge + " تومان"))
        self.assertEqual(miniapp._amount(huge), 0)
        base = {"title_fa": "x", "price": "100000",
                "duration_months": "1", "duration_days": "0",
                "enabled": "1", "allowed_plans": "gaming",
                "max_users": "0", "traffic_cap_gb": "10",
                "max_clients": "1"}
        for field in ("price", "duration_months", "duration_days",
                      "max_users", "max_clients", "sort",
                      "stock_limit"):
            values, error = dns_sales.parse_offer_form(
                dict(base, **{field: huge}), "main", "dns")
            self.assertIsNotNone(error, field)
        values, error = dns_sales.parse_offer_form(
            dict(base, price="9" * 400 + ".0"), "main", "dns")
        self.assertIsNotNone(error)
        values, error = dns_sales.parse_offer_form(
            dict(base, stock_limit="2000000"), "main", "dns")
        self.assertEqual(error, "stock_limit")
        values, error = dns_sales.parse_offer_form(
            dict(base, sort="-5"), "main", "dns")
        self.assertEqual(error, "sort")
        # Sane values still parse.
        values, error = dns_sales.parse_offer_form(
            base, "main", "dns")
        self.assertIsNone(error)

    # 11: forced join on mini-app panel charge ---------------------
    def test_panel_charge_forced_join(self):
        self.enable_main_sales()
        headers = self.session(555)
        self.accept(headers)
        conn = self.conn()
        dns_sales.wallet_move(conn, "main", 555, 10000, "charge",
                              "seed-r17")
        dns_sales.update_bot_config(
            conn, "main",
            {"join_channels": [{"chat": "@mychannel",
                                "title": "کانال ما",
                                "link": "https://t.me/mychannel"}]},
            now=self.clock[0])
        conn.commit()
        conn.close()
        # Panel creation itself is gated; join, create, then leave.
        self.transport.members.add("555")
        resp = self.api(headers, "panel/create", {
            "idempotency_key": "r17-panel",
            "confirm_amount": 10000})
        self.assertEqual(resp["status"], 200, resp["body"])
        self.transport.members.discard("555")
        resp = self.api(headers, "panel/charge", {
            "amount": 50000, "method": "card",
            "receipt_image":
                "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAA"
                "EAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1s"
                "AAAAASUVORK5CYII=",
            "idempotency_key": "r17-charge-1"})
        self.assertEqual(resp["status"], 403, resp["body"])
        self.assertEqual(
            self.db("SELECT * FROM sales_orders "
                    "WHERE kind='panel_wallet'"), [])
        self.transport.members.add("555")
        resp = self.api(headers, "panel/charge", {
            "amount": 50000, "method": "card",
            "receipt_image":
                "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAA"
                "EAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1s"
                "AAAAASUVORK5CYII=",
            "idempotency_key": "r17-charge-2"})
        self.assertEqual(resp["status"], 200, resp["body"])

    # 12: idempotency checkpoint after takeover --------------------
    def test_idem_checkpoint_takeover(self):
        self.enable_main_sales()
        conn = self.conn()
        miniapp.ensure_tables(conn)
        conn.execute(
            "INSERT INTO miniapp_idempotency(scope,"
            "telegram_user_id,idem_key,response_json,created_at,"
            "state,claim_token) VALUES('main','111','k1','',?,"
            "'pending','winner-token')", (self.clock[0],))
        dns_sales.DnsSalesBot(
            self.panel_app, "main",
            transport=self.transport).get_user(conn, 111)
        conn.commit()
        engine = miniapp.MiniApp.__new__(miniapp.MiniApp)
        engine.scope = "main"
        engine._idem_ctx = ("111", "k1", "loser-token")
        # Money write + checkpoint in one transaction: takeover
        # must fail the checkpoint so the caller rolls back.
        conn.execute("BEGIN IMMEDIATE")
        dns_sales.wallet_move(conn, "main", 111, 5000, "charge",
                              "r17-idem")
        with self.assertRaises(miniapp.MiniAppError) as ctx:
            engine._idem_checkpoint(conn, {"ok": True})
        self.assertEqual(ctx.exception.status, 409)
        conn.rollback()
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 111), 0)
        row = conn.execute(
            "SELECT * FROM miniapp_idempotency WHERE idem_key='k1'"
        ).fetchone()
        self.assertEqual(row["claim_token"], "winner-token")
        self.assertEqual(row["state"], "pending")
        # The rightful owner checkpoints fine.
        engine._idem_ctx = ("111", "k1", "winner-token")
        engine._idem_checkpoint(conn, {"ok": True})
        conn.commit()
        row = conn.execute(
            "SELECT * FROM miniapp_idempotency WHERE idem_key='k1'"
        ).fetchone()
        self.assertEqual(row["state"], "done")
        conn.close()

    # 13: front-end fixes ------------------------------------------
    def test_reinstall_confirm_name_and_anchor(self):
        self.client.get("/lang/fa")
        now = self.clock[0]
        self.sql(
            "UPDATE gateways SET name='نود تهران' WHERE id='gw1'")
        resp = self.client.get("/admin/nodes")
        body = resp["body"]
        self.assertEqual(resp["status"], 200)
        self.assertIn('id="gateway-gw1"', body)
        self.assertIn("نود «نود تهران» الان نصب مجدد شود؟", body)
        self.assertIn(
            "تأیید می‌کنم نصب مجدد نود «نود تهران»", body)
        # Request -> redirect back to the same card + named msg.
        resp = self.client.post_form(
            "/admin/nodes/gateways/gw1/reinstall",
            {"reinstall_token_mode": "same",
             "reinstall_confirm": "1"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        location = dict(resp["headers"]).get("Location", "")
        self.assertIn("gateway=gw1#gateway-gw1", location)
        resp = self.client.get(
            "/admin/nodes?msg=node_reinstall_requested&gateway=gw1")
        self.assertIn(
            "درخواست نصب مجدد نود «نود تهران» ثبت شد",
            resp["body"])
        # Forged gateway param never reflects into the message.
        resp = self.client.get(
            "/admin/nodes?msg=node_reinstall_requested"
            "&gateway=%3Cscript%3E")
        self.assertNotIn("<script>alert", resp["body"])
        self.assertIn("درخواست نصب مجدد نود ثبت شد", resp["body"])

    def test_confirm_modal_validates_first(self):
        js = master.PAGE_JS
        self.assertIn("checkValidity", js)
        self.assertIn("reportValidity", js)
        # Validation runs before the modal is shown.
        self.assertLess(js.index("reportValidity"),
                        js.index('openModal(cm)'))

    def test_reseller_form_error_rerenders(self):
        self.client.get("/lang/fa")
        resp = self.client.post_form("/admin/resellers/new", {
            "username": "typeduser", "password": "short",
            "billing_mode": "manual", "billing_mode_ui": "1",
            "name": "نام تایپ‌شده", "brand_name": "برند من",
            "manual_price": "300000", "manual_duration_days": "30",
            "max_users": "10", "traffic_cap_gb": "100",
            "allowed_plans": ["gaming"], "node_mode": "master",
            "node_ids": ["node1"], "bot_username": "@MyBot"})
        self.assertEqual(resp["status"], 400, resp["body"][:300])
        body = resp["body"]
        self.assertIn('value="typeduser"', body)
        self.assertIn("نام تایپ‌شده", body)
        self.assertIn("برند من", body)
        self.assertIn('value="300000"', body)
        self.assertIn('class="modal open" id="add-reseller-modal"',
                      body)
        # Password never echoes; fields carry required/minlength.
        self.assertNotIn('value="short"', body)
        self.assertIn('minlength="8"', body)
        self.assertIn("data-password-required", body)
        self.assertEqual(self.db("SELECT * FROM resellers"), [])

    def test_offer_form_error_rerenders(self):
        self.enable_main_sales()
        self.client.get("/lang/fa")
        resp = self.client.post_form("/admin/sales/offers/new", {
            "kind": "dns", "title_fa": "پلن تایپ‌شده",
            "title_en": "Typed", "plan": "gaming",
            "price": "not-a-price", "duration_months": "2",
            "duration_days": "5", "traffic_cap_gb": "50",
            "max_users": "7", "max_clients": "2", "sort": "3",
            "category": "گیمینگ"})
        self.assertEqual(resp["status"], 400, resp["body"][:300])
        body = resp["body"]
        self.assertIn("پلن تایپ‌شده", body)
        self.assertIn('value="not-a-price"', body)
        self.assertIn('class="modal open" id="add-offer-dns"', body)
        self.assertEqual(self.db("SELECT * FROM sales_offers"), [])


if __name__ == "__main__":
    unittest.main()
