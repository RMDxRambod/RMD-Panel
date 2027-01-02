# -*- coding: utf-8 -*-
"""Round-three bot / mini-app / gateway regression tests."""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import dns_sales  # noqa: E402
import gateways as gw  # noqa: E402
import miniapp  # noqa: E402
from test_dns_sales import DnsSalesTest as _DnsSalesTest
from test_dns_sales import cb, msg, photo_msg  # noqa: E402
from test_miniapp import init_data  # noqa: E402


class Round3Test(unittest.TestCase):
    _base = _DnsSalesTest

    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name,
                    getattr(self._base, name).__get__(self))
        self._base.setUp(self)
        self.enable_main_sales()
        self.offer_id = self.add_offer("main", price=100000)
        self.bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)

    def offer(self, conn, offer_id=None):
        return dns_sales.get_offer(conn, offer_id or self.offer_id)

    def mini_session(self, user_id=111):
        resp = self.client.post_json("/miniapp/api/auth", {
            "scope": "main",
            "init_data": init_data(
                "123:main-token", user_id, clock=self.clock[0])})
        self.assertEqual(resp["status"], 200, resp["body"])
        body = json.loads(resp["body"])
        headers = {"Authorization": "Bearer " + body["session"],
                   "X-CSRF-Token": body["csrf"]}
        resp = self.client.post_json(
            "/miniapp/api/rules/accept?scope=main", {},
            headers=headers)
        self.assertEqual(resp["status"], 200, resp["body"])
        return headers

    # 1) receipt dedupe + pending cap ------------------------------
    def test_receipt_dedupe_across_orders_and_pending_cap(self):
        conn = self.conn()
        dns_sales.update_bot_config(
            conn, "main", {"pending_limit": 2}, now=self.clock[0])
        order = dns_sales.create_order(
            conn, "main", self.offer(conn), 111, "buyer",
            receipt_file_id="photo-1", receipt_kind="photo",
            now=self.clock[0])
        conn.commit()
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.create_wallet_order(
                conn, "main", 50000, 111, "buyer",
                receipt_file_id="photo-1", receipt_kind="photo",
                now=self.clock[0])
        conn.rollback()
        # Same data-url image cannot fund wallet + panel wallet.
        img = "data:image/png;base64,iVBORw0KGgo="
        dns_sales.create_wallet_order(
            conn, "main", 50000, 222, "buyer",
            receipt_file_id=img, receipt_kind="photo",
            now=self.clock[0])
        conn.commit()
        rid = self.make_reseller()
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.create_panel_wallet_order(
                conn, 50000, 222, rid, "buyer",
                receipt_file_id=img, receipt_kind="photo",
                now=self.clock[0])
        conn.rollback()
        # Pending cap counts wallet/gateway orders too.
        dns_sales.create_wallet_order(
            conn, "main", 50000, 111, "buyer",
            receipt_file_id="photo-2", receipt_kind="photo",
            now=self.clock[0])
        conn.commit()
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.create_order(
                conn, "main", self.offer(conn), 111, "buyer",
                payment_method="gateway:zarinpal",
                now=self.clock[0])
        conn.rollback()
        # Resubmit with another order's receipt is rejected.
        dns_sales.reject_order(conn, order["id"], "admin",
                               now=self.clock[0])
        conn.commit()
        self.assertFalse(dns_sales.resubmit_receipt(
            conn, order["id"], 111, "photo-2", "photo", "",
            now=self.clock[0]))
        conn.close()

    # 2) first-buy reservation --------------------------------------
    def test_first_buy_reservation_atomic(self):
        conn = self.conn()
        dns_sales.update_bot_config(
            conn, "main", {"first_buy_percent": 50},
            now=self.clock[0])
        settings = dns_sales.settings_for(
            self.panel_app, conn, "main")
        off = dns_sales.first_buy_off(
            conn, settings, 111, 100000)
        self.assertEqual(off, 50000)
        first = dns_sales.create_order(
            conn, "main", self.offer(conn), 111, "buyer",
            receipt_file_id="fb-1", receipt_kind="photo",
            price=50000, discount_code=dns_sales.FIRST_BUY_CODE,
            discount_off=off, now=self.clock[0])
        conn.commit()
        self.assertEqual(dns_sales.first_buy_off(
            conn, settings, 111, 100000), 0)
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.create_order(
                conn, "main", self.offer(conn), 111, "buyer",
                receipt_file_id="fb-2", receipt_kind="photo",
                price=50000,
                discount_code=dns_sales.FIRST_BUY_CODE,
                discount_off=off, now=self.clock[0])
        conn.rollback()
        dns_sales.reject_order(conn, first["id"], "admin",
                               now=self.clock[0])
        conn.commit()
        self.assertEqual(dns_sales.first_buy_off(
            conn, settings, 111, 100000), 50000)
        conn.close()

    # 3) telegram webhook dedupe ------------------------------------
    def test_telegram_update_retry_creates_once(self):
        self.bot.process_update(cb(111, "ds:rules:accept"))
        self.bot.process_update(cb(111, "ds:offer:" + self.offer_id))
        update = photo_msg(111, file_id="retry-photo")
        update["update_id"] = 424242
        self.assertTrue(self.bot.process_update(update))
        self.assertTrue(self.bot.process_update(dict(update)))
        self.assertEqual(
            len(self.db("SELECT * FROM sales_orders")), 1)

    # 4) mini-app idempotency ---------------------------------------
    def test_miniapp_idempotency_bind_and_stable_key(self):
        headers = self.mini_session(111)
        body = {"offer_id": self.offer_id, "method": "card",
                "receipt_text": "receipt-1",
                "idempotency_key": "same-key"}
        resp = self.client.post_json(
            "/miniapp/api/buy?scope=main", body, headers=headers)
        self.assertEqual(resp["status"], 200, resp["body"])
        # Same key + same body replays.
        resp2 = self.client.post_json(
            "/miniapp/api/buy?scope=main", body, headers=headers)
        self.assertEqual(resp2["status"], 200, resp2["body"])
        self.assertEqual(
            len(self.db("SELECT * FROM sales_orders")), 1)
        # Same key + different body is a conflict, no execution.
        other = dict(body, receipt_text="receipt-2")
        resp3 = self.client.post_json(
            "/miniapp/api/buy?scope=main", other, headers=headers)
        self.assertEqual(resp3["status"], 409, resp3["body"])
        self.assertEqual(
            len(self.db("SELECT * FROM sales_orders")), 1)
        # Missing key never executes a money action.
        resp4 = self.client.post_json(
            "/miniapp/api/buy?scope=main",
            {"offer_id": self.offer_id, "method": "card",
             "receipt_text": "receipt-3"}, headers=headers)
        self.assertEqual(resp4["status"], 400, resp4["body"])
        page = self.client.get("/miniapp")["body"]
        self.assertIn("stableIdem", page)
        self.assertNotIn("payCtx.idem=idem()", page)

    # 5) gateway callback fail-closed --------------------------------
    def test_gateway_callback_disabled_and_approved_bogus(self):
        conn = self.conn()
        order = dns_sales.create_order(
            conn, "main", self.offer(conn), 111, "buyer",
            payment_method="gateway:zarinpal", now=self.clock[0])
        conn.commit()

        class Req:
            query = {"Status": "OK", "Authority": "A1"}
            form = {}
            json_body = None
            environ = {}
            raw_body = b""
            ip = ""
            lang = "fa"
            new_cookies = []
            cookies = {}
            headers = {}

        # Round 8: credentials missing after order creation --
        # the payment is recorded for manual settlement instead
        # of being silently lost with a 400.
        resp = dns_sales.handle_gateway_callback(
            self.panel_app, Req(), conn, "zarinpal", order["id"])
        self.assertTrue(str(resp[0]).startswith("200"))
        row = self.db("SELECT * FROM sales_orders")[0]
        self.assertEqual(row["status"], "pending")
        self.assertEqual(row["gateway_txn"], "A1")
        conn.execute(
            "UPDATE sales_orders SET status='approved' WHERE id=?",
            (order["id"],))
        conn.commit()
        resp = dns_sales.handle_gateway_callback(
            self.panel_app, Req(), conn, "zarinpal", order["id"])
        self.assertTrue(str(resp[0]).startswith("400"))
        self.assertFalse(gw.gateway_ready("cubepay", {}))
        self.assertFalse(gw.verify_payment(
            "cubepay", {"api_key": ""}, 1000,
            {"id": "o", "gateway_ref": "r"}, {})[0])
        conn.close()

    # 6) resubmit / confirm / notify ---------------------------------
    def test_resubmit_only_card_and_admin_confirm(self):
        conn = self.conn()
        order = dns_sales.create_order(
            conn, "main", self.offer(conn), 111, "buyer",
            payment_method="gateway:zarinpal", now=self.clock[0])
        conn.commit()
        dns_sales.reject_order(conn, order["id"], "gateway",
                               now=self.clock[0])
        conn.commit()
        self.assertFalse(dns_sales.resubmit_receipt(
            conn, order["id"], 111, "new-photo", "photo", "",
            now=self.clock[0]))
        conn.close()
        # Card order: first approve tap only shows confirmation.
        self.bot.process_update(cb(111, "ds:rules:accept"))
        self.bot.process_update(cb(111, "ds:offer:" + self.offer_id))
        self.bot.process_update(photo_msg(111, file_id="confirm-1"))
        card_order = self.db(
            "SELECT * FROM sales_orders WHERE "
            "payment_method='card'")[0]
        self.transport.calls.clear()
        self.bot.process_update(cb(
            999, "ds:adm:ok:" + card_order["id"],
            username="admin"))
        self.assertEqual(self.db(
            "SELECT status FROM sales_orders WHERE id=?",
            (card_order["id"],))[0]["status"], "pending")
        self.assertTrue(any("روش پرداخت" in t and "رسید" in t
                            for t in self.sent_texts()))
        # Wallet card notify carries approve+reject like every
        # pending card receipt (customer bug: admin could see
        # the receipt but not approve the charge).
        conn = self.conn()
        wallet = dns_sales.create_wallet_order(
            conn, "main", 50000, 333, "buyer",
            receipt_file_id="wallet-1", receipt_kind="photo",
            now=self.clock[0])
        conn.commit()
        settings = dns_sales.settings_for(
            self.panel_app, conn, "main")
        self.transport.calls.clear()
        self.bot.notify_admin_order(
            conn, settings, "123:main-token", wallet)
        markups = [json.dumps(p.get("reply_markup") or {})
                   for _m, p in self.transport.calls]
        self.assertTrue(any("ds:adm:ok" in m for m in markups))
        conn.close()

    # 7) bootstrap blocked/rules + duplicate initData -----------------
    def test_bootstrap_blocked_and_duplicate_initdata(self):
        self.assertIsNone(miniapp.validate_init_data(
            "auth_date=1&auth_date=2&hash=" + "0" * 64,
            "123:main-token", now=self.clock[0]))
        headers = self.mini_session(111)
        conn = self.conn()
        conn.execute(
            "UPDATE sales_bot_users SET blocked=1 WHERE "
            "scope='main' AND telegram_user_id='111'")
        conn.commit()
        conn.close()
        resp = self.client.request(
            "GET", "/miniapp/api/bootstrap?scope=main",
            headers=headers)
        self.assertEqual(resp["status"], 403, resp["body"])

    # 8) tickets -------------------------------------------------------
    def test_ticket_cap_duplicate_and_reply_once(self):
        conn = self.conn()
        for i in range(dns_sales.MAX_OPEN_TICKETS):
            _tid, created = dns_sales.create_support_ticket(
                conn, "main", 111, "buyer", "ticket %d" % i,
                now=self.clock[0])
            self.assertTrue(created)
        conn.commit()
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.create_support_ticket(
                conn, "main", 111, "buyer", "one more",
                now=self.clock[0])
        conn.rollback()
        _tid, created = dns_sales.create_support_ticket(
            conn, "main", 111, "buyer", "ticket 0",
            now=self.clock[0])
        self.assertFalse(created)
        conn.close()

    # 9) auto-renew ------------------------------------------------------
    def test_auto_renew_guards_and_disabled_renewal(self):
        conn = self.conn()
        cheap_id = self.add_offer("main", price=1000, days=1,
                                  months=0)
        order = dns_sales.create_order(
            conn, "main", self.offer(conn), 111, "buyer",
            receipt_file_id="ar-1", receipt_kind="photo",
            now=self.clock[0])
        conn.commit()
        _order, _delivery = dns_sales.approve_order(
            self.panel_app, conn, order["id"], "admin",
            now=self.clock[0])
        conn.commit()
        user = self.db("SELECT * FROM node_users")[0]
        self.bot.get_user(conn, 111, "buyer")
        dns_sales.wallet_move(conn, "main", 111, 500000, "manual",
                              now=self.clock[0])
        conn.execute(
            "UPDATE node_users SET auto_renew=1,"
            "auto_renew_max_amount=100000,expires_at=? "
            "WHERE id=?", (self.clock[0] - 30 * 86400, user["id"]))
        conn.commit()
        # Long-expired: never charged.
        self.assertEqual(dns_sales.process_auto_renew(
            self.panel_app, conn, transport=self.transport), 0)
        conn.execute(
            "UPDATE node_users SET expires_at=? WHERE id=?",
            (self.clock[0] + 3600, user["id"]))
        conn.execute(
            "UPDATE sales_bot_users SET blocked=1 WHERE "
            "scope='main' AND telegram_user_id='111'")
        conn.commit()
        self.assertEqual(dns_sales.process_auto_renew(
            self.panel_app, conn, transport=self.transport), 0)
        conn.execute(
            "UPDATE sales_bot_users SET blocked=0 WHERE "
            "scope='main' AND telegram_user_id='111'")
        conn.commit()
        dns_sales.update_bot_config(
            conn, "main", {"pay_wallet": False},
            now=self.clock[0])
        conn.commit()
        self.assertEqual(dns_sales.process_auto_renew(
            self.panel_app, conn, transport=self.transport), 0)
        dns_sales.update_bot_config(
            conn, "main", {"pay_wallet": True}, now=self.clock[0])
        conn.commit()
        # Same offer (100000), not the cheap 1-day plan.
        self.assertEqual(dns_sales.process_auto_renew(
            self.panel_app, conn, transport=self.transport), 1)
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 111), 400000)
        # Round 87: paid renewal extends time/volume only; an
        # operator-disabled sub stays disabled (the toggle is
        # the operator's, not the payment's).
        conn.execute(
            "UPDATE node_users SET enabled=0 WHERE id=?",
            (user["id"],))
        conn.commit()
        dns_sales.provision_dns(
            self.panel_app, conn, "main", self.offer(conn), 111,
            "buyer", renew_user_id=user["id"], now=self.clock[0])
        conn.commit()
        self.assertEqual(self.db(
            "SELECT enabled FROM node_users WHERE id=?",
            (user["id"],))[0]["enabled"], 0)
        conn.close()

    # 10) secret clear / amount parse / min>max -------------------------
    def test_secret_clear_and_strict_amounts(self):
        current = {"tronado": {"enabled": True,
                               "api_key": "secret-1",
                               "wallet_address": "Txyz"}}
        parsed = dns_sales._parse_gateway_form(
            {"gw_tronado_enabled": "1",
             "gw_tronado_api_key": "",
             "gw_tronado_api_key_clear": "1",
             "gw_tronado_wallet_address": ""}, current)
        self.assertEqual(parsed["tronado"]["api_key"], "")
        self.assertEqual(parsed["tronado"]["wallet_address"], "")
        self.assertEqual(dns_sales.parse_amount_text("۵۰٬۰۰۰"),
                         50000)
        for bad in ("50.5", "-5000", "abc", "1e6", ""):
            self.assertIsNone(
                dns_sales.parse_amount_text(bad), bad)
        cfg = dns_sales.normalize_bot_config(
            {"min_charge": 5000, "max_charge": 1000})
        self.assertGreater(cfg["min_charge"], cfg["max_charge"])

    # 11) code rate limit + discount recalculation ----------------------
    def test_code_rate_limit_and_recalc(self):
        conn = self.conn()
        for _ in range(dns_sales.CODE_ATTEMPT_LIMIT):
            dns_sales.record_code_failure(
                conn, "main", 111, "discount", now=self.clock[0])
        self.assertFalse(dns_sales.code_attempt_allowed(
            conn, "main", 111, "discount", now=self.clock[0]))
        conn.execute(
            "INSERT INTO sales_discounts(id,owner,code,percent,"
            "amount,max_uses,used_count,enabled,created_at) "
            "VALUES('d1','main','OFF50',50,0,0,0,1,?)",
            (self.clock[0],))
        conn.commit()
        settings = dns_sales.settings_for(
            self.panel_app, conn, "main")
        data = {"offer_id": self.offer_id,
                "discount_code": "OFF50", "discount_off": 50000}
        off, code = self.bot._effective_off(
            conn, data, settings, 222)
        self.assertEqual((off, code), (50000, "OFF50"))
        conn.execute(
            "UPDATE sales_discounts SET enabled=0 WHERE id='d1'")
        conn.commit()
        off, code = self.bot._effective_off(
            conn, data, settings, 222)
        self.assertEqual((off, code), (0, ""))
        conn.close()

    # 12) commission/cashback double value ------------------------------
    def test_commission_cashback_no_double_value(self):
        conn = self.conn()
        dns_sales.update_bot_config(
            conn, "main", {"card_cashback_percent": 10},
            now=self.clock[0])
        conn.commit()
        rid = self.make_reseller()
        # The renewal target must belong to the buyer (111);
        # order creation now checks ownership up front.
        conn.execute(
            "UPDATE resellers SET telegram_user_id='111' "
            "WHERE id=?", (rid,))
        conn.commit()
        panel_offer_id = self.add_offer(
            "main", kind="reseller", price=100000)
        order = dns_sales.create_order(
            conn, "main", self.offer(conn, panel_offer_id), 111,
            "buyer", receipt_file_id="panel-1",
            receipt_kind="photo", renew_reseller_id=rid,
            now=self.clock[0])
        conn.commit()
        self.assertEqual(dns_sales.apply_cashback(
            self.panel_app, conn, order), 0)
        self.assertEqual(dns_sales.apply_referral_commission(
            self.panel_app, conn, order), 0)
        conn.close()

    # 13) brand leakage ---------------------------------------------------
    def test_brand_leakage(self):
        conn = self.conn()
        payload = dns_sales.export_bot_settings(
            self.panel_app, conn, "main")
        self.assertEqual(payload["format"], "BOT-SETTINGS-1")
        rid = self.make_reseller()
        self.enable_reseller_bot(rid)
        settings = dns_sales.settings_for(
            self.panel_app, conn, rid)
        self.assertNotIn("central", settings["public_base"])
        bot = dns_sales.DnsSalesBot(
            self.panel_app, rid, transport=self.transport)
        # Main gateway gw1 is online but not assigned via a
        # reseller-owned gateway; assigned node counts, upstream
        # fleet beyond assignment must not be reported. With the
        # assignment removed the reseller sees offline.
        conn.execute(
            "DELETE FROM reseller_nodes WHERE reseller_id=?",
            (rid,))
        conn.commit()
        self.assertIn("آفلاین", bot.server_status_line(conn, "fa"))
        conn.close()

    # 14) redelivery / double submit --------------------------------------
    def test_wallet_redelivery_and_double_submit(self):
        conn = self.conn()
        order = dns_sales.create_wallet_order(
            conn, "main", 50000, 111, "buyer",
            receipt_file_id="wd-1", receipt_kind="photo",
            now=self.clock[0])
        conn.commit()
        self.bot.get_user(conn, 111, "buyer")
        conn.commit()
        dns_sales.approve_order(
            self.panel_app, conn, order["id"], "admin",
            now=self.clock[0])
        conn.commit()
        text = dns_sales._redelivery_text(
            self.panel_app, conn,
            dns_sales.get_order(conn, order["id"]), "fa")
        self.assertIn("کیف پول", text)
        form = {"wallet_user_id": "222", "wallet_amount": "1000",
                "form_token": "tok-1"}
        self.assertTrue(dns_sales.handle_wallet_adjust(
            self.panel_app, conn, "main", form))
        self.assertFalse(dns_sales.handle_wallet_adjust(
            self.panel_app, conn, "main", form))
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 222), 1000)
        conn.close()

    # 15) extra admin limits ------------------------------------------------
    def test_extra_admin_cannot_touch_money(self):
        conn = self.conn()
        conn.execute(
            "INSERT INTO sales_bot_admins(scope,telegram_user_id,"
            "added_by,created_at) VALUES('main','555','999',?)",
            (self.clock[0],))
        conn.commit()
        conn.close()
        self.bot.process_update(cb(
            555, "ds:adm:set:card_number", username="extra"))
        self.assertTrue(any("فقط ادمین اصلی" in t
                            for t in self.sent_texts()))
        self.transport.calls.clear()
        self.bot.process_update(cb(
            555, "ds:adm:gw:zarinpal:tog", username="extra"))
        self.assertTrue(any("فقط ادمین اصلی" in t
                            for t in self.sent_texts()))
        self.transport.calls.clear()
        self.bot.process_update(cb(
            555, "ds:adm:user:111:wallet", username="extra"))
        self.assertTrue(any("فقط ادمین اصلی" in t
                            for t in self.sent_texts()))


if __name__ == "__main__":
    unittest.main()


del _DnsSalesTest
