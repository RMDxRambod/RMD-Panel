# -*- coding: utf-8 -*-
"""Split payment: buyer wallet share + card/gateway external share.

The wallet share is min(balance, price), deducted at order
creation and held until approve (consumed) or reject/expiry
(refunded exactly once). Card/gateway collect and verify only
the external share. Wallet/panel-wallet charges never split.
No real payment is made: gateway HTTP is a fake.
"""

import io
import os
import sqlite3
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import miniapp  # noqa: E402
from test_dns_sales import DnsSalesTest, cb, msg, photo_msg  # noqa: E402
from test_gateways import FakeHttp  # noqa: E402

PRICE = 100000
WALLET_SHARE = 40000
EXTERNAL = PRICE - WALLET_SHARE


class SplitPaymentTest(DnsSalesTest):
    def main_bot(self):
        self.enable_main_sales()
        return dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)

    def set_balance(self, user_id, amount, referrer_id=""):
        conn = self.conn()
        bot = dns_sales.DnsSalesBot(self.panel_app, "main")
        bot.get_user(conn, user_id, "buyer")
        conn.execute(
            "UPDATE sales_bot_users SET balance=?,referrer_id=? "
            "WHERE scope='main' AND telegram_user_id=?",
            (amount, referrer_id, str(user_id)))
        conn.commit()
        conn.close()

    def balance(self, user_id):
        conn = self.conn()
        try:
            return dns_sales.wallet_balance(conn, "main", user_id)
        finally:
            conn.close()

    def enable_zarinpal(self, http=None):
        conn = self.conn()
        config = {"zarinpal": {"enabled": True,
                               "merchant_id": "m1"}}
        master.set_setting(
            conn, "dns_sales_gateways_enc",
            dns_sales.dump_gateway_config(self.panel_app, config))
        conn.commit()
        conn.close()
        self.http = http or FakeHttp([
            ("request.json", (200, {"data": {
                "authority": "A999", "code": 100}})),
            ("verify.json", (200, {"data": {
                "message": "Verified", "ref_id": 777}})),
        ])
        self.panel_app.cfg["gateway_http"] = self.http
        return self.http

    def callback_req(self, query):
        environ = {
            "REQUEST_METHOD": "GET",
            "PATH_INFO": "/pay/callback/zarinpal/x",
            "QUERY_STRING": query,
            "CONTENT_LENGTH": "0",
            "CONTENT_TYPE": "",
            "wsgi.input": io.BytesIO(b""),
            "REMOTE_ADDR": "203.0.113.9",
            "HTTP_HOST": "panel.example",
        }
        return master.Request(self.panel_app, environ)

    def buttons(self):
        out = []
        for _method, payload in self.transport.calls:
            markup = payload.get("reply_markup") or {}
            for row in markup.get("inline_keyboard", []):
                out.extend(row)
        return out

    def callback_datas(self):
        return [b.get("callback_data", "") for b in self.buttons()]

    # -- bot gateway split ------------------------------------------
    def test_split_gateway_bot_create_verify_external_only(self):
        bot = self.main_bot()
        self.enable_zarinpal()
        offer_id = self.add_offer("main", price=PRICE)
        self.set_balance(111, WALLET_SHARE)
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        # Split button names both shares; plain gateway stays.
        self.assertIn("ds:pay:splitgw:zarinpal",
                      self.callback_datas())
        self.assertIn("ds:pay:gw:zarinpal", self.callback_datas())
        self.assertNotIn("ds:pay:wallet", self.callback_datas())
        labels = [b.get("text", "") for b in self.buttons()]
        self.assertTrue(any(
            "کیف پول + آنلاین" in t and
            dns_sales.fmt_price(WALLET_SHARE) in t and
            dns_sales.fmt_price(EXTERNAL) in t for t in labels),
            labels)
        bot.process_update(cb(111, "ds:pay:splitgw:zarinpal"))
        order = self.db("SELECT * FROM sales_orders")[0]
        self.assertEqual(order["payment_method"],
                         "split:gateway:zarinpal")
        self.assertEqual(order["price"], PRICE)
        self.assertEqual(order["wallet_amount"], WALLET_SHARE)
        self.assertEqual(order["external_amount"], EXTERNAL)
        self.assertEqual(order["wallet_reserved"], 1)
        # Wallet share deducted at creation, not at approval.
        self.assertEqual(self.balance(111), 0)
        # Gateway link created for the external share only.
        create_calls = [c for c in self.http.calls
                        if "request.json" in c[1]]
        self.assertEqual(create_calls[0][2]["amount"], EXTERNAL)
        # Callback verifies only the external share, then delivers.
        conn = self.conn()
        dns_sales.handle_gateway_callback(
            self.panel_app,
            self.callback_req("Authority=A999&Status=OK"),
            conn, "zarinpal", order["id"])
        conn.close()
        verify_calls = [c for c in self.http.calls
                        if "verify.json" in c[1]]
        self.assertEqual(verify_calls[0][2]["amount"], EXTERNAL)
        order = self.db("SELECT * FROM sales_orders")[0]
        self.assertEqual(order["status"], "approved")
        self.assertEqual(order["wallet_reserved"], 0)
        self.assertEqual(len(self.db("SELECT * FROM node_users")), 1)
        self.assertEqual(self.balance(111), 0)
        # Duplicate callback: no second delivery, no refund.
        conn = self.conn()
        dns_sales.handle_gateway_callback(
            self.panel_app,
            self.callback_req("Authority=A999&Status=OK"),
            conn, "zarinpal", order["id"])
        conn.close()
        self.assertEqual(len(self.db("SELECT * FROM node_users")), 1)
        self.assertEqual(self.balance(111), 0)

    def test_split_gateway_create_failure_refunds_once(self):
        bot = self.main_bot()
        self.enable_zarinpal(FakeHttp([
            ("request.json", (500, {"errors": {"code": -1}})),
        ]))
        offer_id = self.add_offer("main", price=PRICE)
        self.set_balance(111, WALLET_SHARE)
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        bot.process_update(cb(111, "ds:pay:splitgw:zarinpal"))
        order = self.db("SELECT * FROM sales_orders")[0]
        self.assertEqual(order["status"], "rejected")
        self.assertEqual(order["wallet_reserved"], 0)
        self.assertEqual(self.balance(111), WALLET_SHARE)
        # A second reject refunds nothing more.
        conn = self.conn()
        self.assertFalse(dns_sales.reject_order(
            conn, order["id"], "panel", now=self.clock[0]))
        conn.commit()
        conn.close()
        self.assertEqual(self.balance(111), WALLET_SHARE)
        refunds = self.db(
            "SELECT * FROM sales_wallet_tx "
            "WHERE kind='wallet_refund'")
        self.assertEqual(len(refunds), 1)
        self.assertEqual(refunds[0]["amount"], WALLET_SHARE)

    def test_split_gateway_expiry_refunds_once(self):
        self.main_bot()
        offer_id = self.add_offer("main", price=PRICE)
        self.set_balance(111, WALLET_SHARE)
        conn = self.conn()
        offer = dns_sales.get_offer(conn, offer_id)
        order = dns_sales.create_order(
            conn, "main", offer, 111, "buyer", now=self.clock[0],
            price=PRICE, payment_method="split:gateway:zarinpal")
        conn.commit()
        self.assertEqual(self.balance(111), 0)
        later = self.clock[0] + \
            dns_sales.DISCOUNT_RESERVATION_TTL + 1
        self.assertEqual(
            dns_sales.release_expired_discount_reservations(
                conn, now=later), 1)
        conn.commit()
        expired = dns_sales.get_order(conn, order["id"])
        self.assertEqual(expired["status"], "rejected")
        self.assertEqual(expired["decided_by"], "expired")
        self.assertEqual(self.balance(111), WALLET_SHARE)
        # Expiring again refunds nothing more.
        self.assertEqual(
            dns_sales.release_expired_discount_reservations(
                conn, now=later + 86400), 0)
        conn.commit()
        conn.close()
        self.assertEqual(self.balance(111), WALLET_SHARE)

    # -- bot card split ---------------------------------------------
    def test_split_card_bot_reject_refund_resubmit_approve(self):
        bot = self.main_bot()
        offer_id = self.add_offer("main", price=PRICE)
        self.set_balance(111, WALLET_SHARE)
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        self.assertIn("ds:pay:splitcard", self.callback_datas())
        self.assertIn("ds:pay:card", self.callback_datas())
        bot.process_update(cb(111, "ds:pay:splitcard"))
        # Receipt text asks only for the external share.
        texts = self.sent_texts()
        self.assertTrue(any(
            dns_sales.fmt_price(EXTERNAL) in t and
            dns_sales.fmt_price(WALLET_SHARE) in t
            for t in texts), texts)
        # Nothing deducted until the receipt creates the order.
        self.assertEqual(self.balance(111), WALLET_SHARE)
        bot.process_update(photo_msg(111))
        order = self.db("SELECT * FROM sales_orders")[0]
        self.assertEqual(order["payment_method"], "split:card")
        self.assertEqual(order["wallet_amount"], WALLET_SHARE)
        self.assertEqual(order["external_amount"], EXTERNAL)
        self.assertEqual(order["wallet_reserved"], 1)
        self.assertEqual(self.balance(111), 0)
        # Admin reject refunds the wallet share exactly once.
        conn = self.conn()
        self.assertTrue(dns_sales.reject_order(
            conn, order["id"], "panel", now=self.clock[0]))
        conn.commit()
        self.assertFalse(dns_sales.reject_order(
            conn, order["id"], "panel", now=self.clock[0]))
        conn.commit()
        conn.close()
        self.assertEqual(self.balance(111), WALLET_SHARE)
        # Resubmitting the receipt re-deducts the same share.
        bot.process_update(cb(111, "ds:resend:" + order["id"]))
        bot.process_update(photo_msg(111))
        order = self.db("SELECT * FROM sales_orders")[0]
        self.assertEqual(order["status"], "pending")
        self.assertEqual(order["wallet_reserved"], 1)
        self.assertEqual(self.balance(111), 0)
        # Approve delivers like a plain order; share is consumed.
        conn = self.conn()
        approved, _delivery = dns_sales.approve_order(
            self.panel_app, conn, order["id"], "panel")
        conn.commit()
        conn.close()
        self.assertEqual(approved["status"], "approved")
        self.assertEqual(approved["wallet_reserved"], 0)
        self.assertEqual(len(self.db("SELECT * FROM node_users")), 1)
        self.assertEqual(self.balance(111), 0)

    def test_split_card_cashback_external_referral_external(self):
        self.main_bot()
        offer_id = self.add_offer("main", price=PRICE)
        self.set_balance(222, 0)
        self.set_balance(111, WALLET_SHARE, referrer_id="222")
        conn = self.conn()
        master.set_setting(
            conn, "dns_sales_referral_percent", "10")
        dns_sales.update_bot_config(
            conn, "main", {"card_cashback_percent": 10},
            now=self.clock[0])
        conn.commit()
        offer = dns_sales.get_offer(conn, offer_id)
        order = dns_sales.create_order(
            conn, "main", offer, 111, "buyer",
            receipt_kind="photo", receipt_file_id="r1",
            now=self.clock[0], price=PRICE,
            payment_method="split:card")
        conn.commit()
        self.assertEqual(self.balance(111), 0)
        dns_sales.approve_order(
            self.panel_app, conn, order["id"], "panel")
        conn.commit()
        conn.close()
        # Cashback: 10% of the card share only (60000 -> 6000).
        self.assertEqual(self.balance(111), EXTERNAL // 10)
        # Referral commission: 10% of the external share only;
        # the wallet share already earned its value once and
        # must not create commission again.
        self.assertEqual(self.balance(222), EXTERNAL // 10)

    def test_split_card_auto_receipt_approval(self):
        self.main_bot()
        offer_id = self.add_offer("main", price=PRICE)
        self.set_balance(111, WALLET_SHARE)
        conn = self.conn()
        dns_sales.update_bot_config(
            conn, "main", {"card_review_mode": "none"},
            now=self.clock[0])
        conn.commit()
        offer = dns_sales.get_offer(conn, offer_id)
        order = dns_sales.create_order(
            conn, "main", offer, 111, "buyer",
            receipt_kind="photo", receipt_file_id="r1",
            now=self.clock[0], price=PRICE,
            payment_method="split:card")
        conn.commit()
        self.assertEqual(
            dns_sales.process_auto_receipts(
                self.panel_app, conn,
                transport=self.transport), 1)
        conn.commit()
        approved = dns_sales.get_order(conn, order["id"])
        self.assertEqual(approved["status"], "approved")
        self.assertEqual(approved["wallet_reserved"], 0)
        conn.close()
        self.assertEqual(self.balance(111), 0)

    # -- zero / full balance: previous behaviour --------------------
    def test_zero_and_full_balance_no_split(self):
        bot = self.main_bot()
        self.enable_zarinpal()
        offer_id = self.add_offer("main", price=PRICE)
        # Zero balance: plain methods only, split order refused.
        self.set_balance(111, 0)
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        self.assertNotIn("ds:pay:splitcard", self.callback_datas())
        self.assertNotIn("ds:pay:splitgw:zarinpal",
                         self.callback_datas())
        self.assertNotIn("ds:pay:wallet", self.callback_datas())
        self.assertIn("ds:pay:card", self.callback_datas())
        conn = self.conn()
        offer = dns_sales.get_offer(conn, offer_id)
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.create_order(
                conn, "main", offer, 111, "buyer",
                now=self.clock[0], price=PRICE,
                payment_method="split:card")
        conn.rollback()
        # Full balance: wallet button, no split; wallet pay works
        # and records the whole price as the wallet share.
        # Round 18: cancel the zero-balance buy session first;
        # a stale offer tap mid-purchase keeps that session.
        bot.process_update(cb(111, "ds:cancel"))
        self.set_balance(111, PRICE)
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        self.assertIn("ds:pay:wallet", self.callback_datas())
        self.assertNotIn("ds:pay:splitcard", self.callback_datas())
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.create_order(
                conn, "main", offer, 111, "buyer",
                now=self.clock[0], price=PRICE,
                payment_method="split:gateway:zarinpal")
        conn.rollback()
        conn.close()
        bot.process_update(cb(111, "ds:pay:wallet"))
        order = self.db("SELECT * FROM sales_orders")[0]
        self.assertEqual(order["payment_method"], "wallet")
        self.assertEqual(order["wallet_amount"], PRICE)
        self.assertEqual(order["external_amount"], 0)
        self.assertEqual(order["status"], "approved")
        self.assertEqual(self.balance(111), 0)
        self.assertEqual(len(self.db("SELECT * FROM node_users")), 1)

    # -- charges never split ----------------------------------------
    def test_wallet_charge_never_split(self):
        bot = self.main_bot()
        self.set_balance(111, WALLET_SHARE)
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:wallet"))
        bot.process_update(cb(111, "ds:charge:100000"))
        self.assertNotIn("ds:pay:splitcard", self.callback_datas())
        self.assertNotIn("ds:pay:wallet", self.callback_datas())
        # A forged/stale split button creates nothing.
        bot.process_update(cb(111, "ds:pay:splitcard"))
        self.assertEqual(self.db("SELECT * FROM sales_orders"), [])
        self.assertEqual(self.balance(111), WALLET_SHARE)
        # create_order itself refuses a wallet share on charges.
        conn = self.conn()
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.create_wallet_order(
                conn, "main", PRICE, 111, "buyer",
                payment_method="split:card", now=self.clock[0])
        conn.rollback()
        conn.close()

    # -- mini app ----------------------------------------------------
    def miniapp_buy(self, method, receipt="receipt-text"):
        app = miniapp.MiniApp(self.panel_app, "main",
                              transport=self.transport)
        conn = self.conn()
        settings = dns_sales.settings_for(
            self.panel_app, conn, "main")
        user = {"id": "111", "username": "buyer"}
        try:
            return app._action(
                conn, settings, None, user, "buy",
                {"offer_id": self.offer_id, "method": method,
                 "receipt_text": receipt})
        finally:
            conn.close()

    def test_miniapp_split_gateway_and_card(self):
        self.main_bot()
        self.enable_zarinpal()
        self.offer_id = self.add_offer("main", price=PRICE)
        self.set_balance(111, WALLET_SHARE)
        result = self.miniapp_buy("split:gateway:zarinpal")
        self.assertEqual(result["wallet_amount"], WALLET_SHARE)
        self.assertEqual(result["external_amount"], EXTERNAL)
        order = self.db("SELECT * FROM sales_orders")[0]
        self.assertEqual(order["payment_method"],
                         "split:gateway:zarinpal")
        self.assertEqual(self.balance(111), 0)
        create_calls = [c for c in self.http.calls
                        if "request.json" in c[1]]
        self.assertEqual(create_calls[0][2]["amount"], EXTERNAL)
        # Rejecting refunds the share; then split card works too.
        conn = self.conn()
        self.assertTrue(dns_sales.reject_order(
            conn, order["id"], "panel", now=self.clock[0]))
        conn.commit()
        conn.close()
        self.assertEqual(self.balance(111), WALLET_SHARE)
        result = self.miniapp_buy("split:card")
        self.assertEqual(result["status"], "pending")
        self.assertEqual(result["wallet_amount"], WALLET_SHARE)
        self.assertEqual(result["external_amount"], EXTERNAL)
        orders = self.db(
            "SELECT * FROM sales_orders ORDER BY created_at")
        self.assertEqual(orders[-1]["payment_method"], "split:card")
        self.assertEqual(self.balance(111), 0)

    def test_miniapp_charge_and_balance_guards(self):
        self.main_bot()
        self.offer_id = self.add_offer("main", price=PRICE)
        app = miniapp.MiniApp(self.panel_app, "main",
                              transport=self.transport)
        conn = self.conn()
        settings = dns_sales.settings_for(
            self.panel_app, conn, "main")
        user = {"id": "111", "username": "buyer"}
        # Wallet/panel charges reject split before creating.
        for kind in ("wallet", "panel_wallet"):
            with self.assertRaises(miniapp.MiniAppError):
                app._pay(conn, settings, user, kind, PRICE,
                         "split:card",
                         lambda m, w=0: self.fail("created"))
        conn.close()
        # Zero and full balance reject split buys in the mini app.
        self.set_balance(111, 0)
        with self.assertRaises(miniapp.MiniAppError):
            self.miniapp_buy("split:card")
        self.set_balance(111, PRICE)
        with self.assertRaises(miniapp.MiniAppError):
            self.miniapp_buy("split:card")
        self.assertEqual(self.db("SELECT * FROM sales_orders"), [])
        # The JS sheet offers split only for buys.
        html = miniapp.page_html("main")
        self.assertIn('"split:"+m.id', html)
        self.assertIn("کیف پول + ", html)
        self.assertIn("allowSplit", html)

    # -- claim / admin display / migration ---------------------------
    def test_gateway_txn_claim_split_vs_plain(self):
        self.main_bot()
        offer_id = self.add_offer("main", price=PRICE)
        self.set_balance(111, WALLET_SHARE)
        self.set_balance(222, 0)
        conn = self.conn()
        offer = dns_sales.get_offer(conn, offer_id)
        plain = dns_sales.create_order(
            conn, "main", offer, 222, "buyer2", now=self.clock[0],
            price=PRICE, payment_method="gateway:zarinpal")
        split = dns_sales.create_order(
            conn, "main", offer, 111, "buyer", now=self.clock[0],
            price=PRICE, payment_method="split:gateway:zarinpal")
        conn.commit()
        self.assertTrue(dns_sales.claim_gateway_txn(
            conn, plain, "txn-1"))
        conn.commit()
        # The same gateway payment cannot also claim the split
        # order (same gateway, different method spelling).
        self.assertFalse(dns_sales.claim_gateway_txn(
            conn, split, "txn-1"))
        conn.rollback()
        conn.close()

    def test_admin_orders_show_shares(self):
        self.main_bot()
        offer_id = self.add_offer("main", price=PRICE)
        self.set_balance(111, WALLET_SHARE)
        conn = self.conn()
        offer = dns_sales.get_offer(conn, offer_id)
        dns_sales.create_order(
            conn, "main", offer, 111, "buyer",
            receipt_kind="photo", receipt_file_id="r1",
            now=self.clock[0], price=PRICE,
            payment_method="split:card")
        conn.commit()
        req = types.SimpleNamespace(query={})
        html = dns_sales._orders_html(
            self.panel_app, conn, "fa", "main", "/admin/sales",
            "csrf", req)
        self.assertIn(dns_sales.fmt_price(WALLET_SHARE), html)
        self.assertIn(dns_sales.fmt_price(EXTERNAL), html)
        csv_text = dns_sales.orders_csv(conn, "main").decode(
            "utf-8")
        self.assertIn("wallet_amount", csv_text)
        self.assertIn("split:card", csv_text)
        self.assertIn(str(WALLET_SHARE), csv_text)
        conn.close()

    def test_migration_old_db_backfills_external(self):
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        conn.executescript(master.SCHEMA)
        # Simulate a pre-split database.
        for column in ("wallet_amount", "external_amount",
                       "wallet_reserved"):
            conn.execute(
                "ALTER TABLE sales_orders DROP COLUMN %s" % column)
        conn.execute(
            "INSERT INTO sales_orders(id,owner,kind,price,status,"
            "payment_method,created_at,updated_at) VALUES"
            "('old1','main','dns',50000,'pending',"
            "'gateway:zarinpal',1,1)")
        conn.commit()
        master.migrate_db(conn)
        row = conn.execute(
            "SELECT * FROM sales_orders WHERE id='old1'").fetchone()
        self.assertEqual(row["wallet_amount"], 0)
        self.assertEqual(row["external_amount"], 50000)
        self.assertEqual(row["wallet_reserved"], 0)
        # A full-wallet order keeps external_amount=0 across a
        # re-run; the backfill must not rewrite it.
        conn.execute(
            "INSERT INTO sales_orders(id,owner,kind,price,status,"
            "payment_method,wallet_amount,external_amount,"
            "created_at,updated_at) VALUES"
            "('w1','main','dns',70000,'approved','wallet',"
            "70000,0,2,2)")
        conn.commit()
        master.migrate_db(conn)
        row = conn.execute(
            "SELECT * FROM sales_orders WHERE id='w1'").fetchone()
        self.assertEqual(row["external_amount"], 0)
        self.assertEqual(row["wallet_amount"], 70000)
        conn.close()


if __name__ == "__main__":
    unittest.main()
