# -*- coding: utf-8 -*-
"""Round-four bot / mini-app / gateway regression tests."""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import gateways as gw  # noqa: E402
import miniapp  # noqa: E402
from test_dns_sales import DnsSalesTest as _DnsSalesTest
from test_dns_sales import cb, msg  # noqa: E402
from test_miniapp import init_data  # noqa: E402


class Round4Test(unittest.TestCase):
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

    def mini_post(self, headers, path, body):
        return self.client.post_json(
            "/miniapp/api/" + path + "?scope=main", body,
            headers=headers)

    def fund(self, conn, user_id=111, amount=500000):
        self.bot.get_user(conn, user_id, "buyer")
        dns_sales.wallet_move(conn, "main", user_id, amount,
                              "manual", now=self.clock[0])
        conn.commit()

    # 1) atomic session claim: transfer + wallet buy + bulk ----
    def test_transfer_double_tap_moves_once(self):
        conn = self.conn()
        self.fund(conn, 111, 100000)
        self.bot.get_user(conn, 222, "other")
        conn.commit()
        conn.close()
        self.bot.process_update(msg(111, "/start"))
        self.bot.process_update(cb(111, "ds:rules:accept"))
        self.bot.process_update(cb(111, "ds:transfer"))
        self.bot.process_update(msg(111, "222 30000"))
        self.bot.process_update(cb(111, "ds:transferok"))
        self.bot.process_update(cb(111, "ds:transferok"))
        conn = self.conn()
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 111), 70000)
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 222), 30000)
        conn.close()

    def test_wallet_buy_double_tap_charges_once(self):
        conn = self.conn()
        self.fund(conn, 111, 500000)
        conn.close()
        self.bot.process_update(msg(111, "/start"))
        self.bot.process_update(cb(111, "ds:rules:accept"))
        self.bot.process_update(cb(111, "ds:offer:" + self.offer_id))
        self.bot.process_update(cb(111, "ds:pay:wallet"))
        self.bot.process_update(cb(111, "ds:pay:wallet"))
        conn = self.conn()
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 111), 400000)
        self.assertEqual(len(self.db(
            "SELECT * FROM sales_orders WHERE status='approved'")), 1)
        conn.close()

    def test_bulk_charge_batch_unique(self):
        conn = self.conn()
        self.bot.get_user(conn, 111, "buyer")
        conn.commit()
        rid = self.make_reseller()
        conn.execute(
            "UPDATE resellers SET telegram_user_id='222' "
            "WHERE id=?", (rid,))
        self.bot.get_user(conn, 222, "panel")
        conn.commit()
        first = dns_sales.bulk_charge_wallets(
            conn, "main", 10000, mode="smart",
            now=self.clock[0], batch_id="batch-1")
        conn.commit()
        again = dns_sales.bulk_charge_wallets(
            conn, "main", 10000, mode="smart",
            now=self.clock[0], batch_id="batch-1")
        conn.commit()
        self.assertEqual(first["total_count"], 2)
        self.assertEqual(again["total_count"], 0)
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 111), 10000)
        wallet, _active = master.reseller_wallet_state(
            conn, master.get_reseller(conn, rid), self.clock[0])
        self.assertEqual(
            wallet["balance_micro"], 10000 * master.MICRO)
        # Unique index exists at the database level.
        idx = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index' "
            "AND name='idx_sales_wallet_bulk_once'").fetchone()
        self.assertIsNotNone(idx)
        conn.close()

    # 2) auto-renew claim + re-check ------------------------------
    def test_auto_renew_claim_blocks_second_run(self):
        conn = self.conn()
        order = dns_sales.create_order(
            conn, "main", self.offer(conn), 111, "buyer",
            receipt_file_id="ar4-1", receipt_kind="photo",
            now=self.clock[0])
        conn.commit()
        dns_sales.approve_order(
            self.panel_app, conn, order["id"], "admin",
            now=self.clock[0])
        conn.commit()
        user = self.db("SELECT * FROM node_users")[0]
        self.fund(conn, 111, 500000)
        expires = self.clock[0] + 3600
        conn.execute(
            "UPDATE node_users SET auto_renew=1,"
            "auto_renew_max_amount=100000,expires_at=? "
            "WHERE id=?", (expires, user["id"]))
        conn.commit()
        self.assertEqual(dns_sales.process_auto_renew(
            self.panel_app, conn, transport=self.transport), 1)
        conn.commit()
        # Expiry moved; a replay for the old expiry is claimed.
        conn.execute(
            "UPDATE node_users SET expires_at=? WHERE id=?",
            (expires, user["id"]))
        conn.commit()
        self.assertEqual(dns_sales.process_auto_renew(
            self.panel_app, conn, transport=self.transport), 0)
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 111), 400000)
        conn.close()

    # 3) mini-app idempotency checkpoint in money transaction -----
    def test_miniapp_checkpoint_commits_with_order(self):
        headers = self.mini_session()
        conn = self.conn()
        self.fund(conn, 111, 500000)
        conn.close()
        body = {"offer_id": self.offer_id, "method": "wallet",
                "idempotency_key": "round4-wallet-1"}
        resp = self.mini_post(headers, "buy", body)
        self.assertEqual(resp["status"], 200, resp["body"])
        first = json.loads(resp["body"])
        # Simulate a crash after the money commit but before
        # the final response was stored: the checkpoint alone
        # must replay, never re-charge.
        conn = self.conn()
        row = conn.execute(
            "SELECT state,response_json FROM miniapp_idempotency "
            "WHERE idem_key='round4-wallet-1'").fetchone()
        self.assertEqual(row["state"], "done")
        self.assertEqual(
            json.loads(row["response_json"])["order_code"],
            first["order_code"])
        conn.close()
        resp = self.mini_post(headers, "buy", body)
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertEqual(
            json.loads(resp["body"])["order_code"],
            first["order_code"])
        conn = self.conn()
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 111), 400000)
        conn.close()

    # 4) mini-app discount quote: card / split amounts ------------
    def test_miniapp_quote_discount_amounts(self):
        headers = self.mini_session()
        conn = self.conn()
        self.fund(conn, 111, 30000)
        conn.execute(
            "INSERT INTO sales_discounts(id,owner,code,percent,"
            "amount,max_uses,used_count,enabled,created_at) "
            "VALUES('d1','main','OFF20',20,0,0,0,1,?)",
            (self.clock[0],))
        conn.commit()
        conn.close()
        resp = self.mini_post(headers, "buy/quote", {
            "offer_id": self.offer_id, "discount_code": "OFF20"})
        self.assertEqual(resp["status"], 200, resp["body"])
        quote = json.loads(resp["body"])
        self.assertEqual(quote["amount"], 80000)
        self.assertEqual(quote["off"], 20000)
        self.assertEqual(quote["balance"], 30000)
        # Split card share is amount-balance = 50000.
        resp = self.mini_post(headers, "buy", {
            "offer_id": self.offer_id, "method": "split:card",
            "discount_code": "OFF20",
            "receipt_text": "tracking-1",
            "idempotency_key": "round4-split-1"})
        self.assertEqual(resp["status"], 200, resp["body"])
        result = json.loads(resp["body"])
        self.assertEqual(result["wallet_amount"], 30000)
        self.assertEqual(result["external_amount"], 50000)

    # 5) dead payment / card-after-first deadlock -----------------
    def test_card_after_first_dead_end_message(self):
        conn = self.conn()
        dns_sales.update_bot_config(conn, "main", {
            "card_show_after_first": True, "pay_wallet": False},
            now=self.clock[0])
        conn.commit()
        settings = dns_sales.settings_for(
            self.panel_app, conn, "main")
        self.assertTrue(dns_sales.card_after_first_blocked(
            conn, settings, "main", 111))
        text = dns_sales.card_after_first_text(
            "fa", has_other=False)
        self.assertIn("روش پرداخت دیگری فعال نیست", text)
        self.assertIn("پشتیبانی", text)
        conn.close()
        headers = self.mini_session()
        resp = self.client.request(
            "GET", "/miniapp/api/bootstrap?scope=main",
            headers=headers)
        self.assertEqual(resp["status"], 200, resp["body"])
        data = json.loads(resp["body"])
        self.assertTrue(data["card_blocked_after_first"])
        self.assertIsNone(data["card"])

    # 6) ds:panel button -------------------------------------------
    def test_ds_panel_button_opens_payg_card(self):
        self.bot.process_update(msg(111, "/start"))
        self.bot.process_update(cb(111, "ds:rules:accept"))
        self.transport.calls.clear()
        self.bot.process_update(cb(111, "ds:panel"))
        self.assertTrue(any("Pay as you go" in t or "گیمینگ" in t
                            for t in self.sent_texts()))

    # 7/8/10/14) mini-app page: delivery, copy, forms, mobile -----
    def test_miniapp_page_delivery_copy_mobile(self):
        page = miniapp.page_html("main")
        self.assertIn("showDelivery", page)
        self.assertIn("copyText(window.deliveryText)", page)
        self.assertIn("execCommand", page)  # copy fallback
        self.assertIn("font-size:16px", page)  # no iOS zoom
        self.assertIn("overflow-x:hidden", page)
        self.assertIn("max-height:220px", page)  # banner cap
        self.assertIn("saveDraft", page)  # tab switch keeps form
        self.assertIn("payCtx.receiptText", page)  # method switch
        self.assertIn("quoteDiscount", page)
        # No buyer delete/replace/reset IP controls at all;
        # registering auto-replaces the oldest at the cap.
        self.assertNotIn("confirmDeleteIp", page)
        self.assertNotIn("confirmReplaceIp", page)
        self.assertNotIn("confirmResetIp", page)
        self.assertIn("ipReplaceNote", page)

    # 9) _sales_error keeps tab/sub --------------------------------
    def test_sales_error_keeps_tab_sub(self):
        class Req:
            form = {}
            query = {}
            path = "/admin/sales/offers/new"
            new_cookies = []
        resp = dns_sales._sales_error(
            Req(), "main", "/admin/sales", "خطا")
        self.assertIn("tab=plans", str(resp))
        class Req2:
            form = {"appearance_part": "banners"}
            query = {}
            path = "/admin/sales"
            new_cookies = []
        resp = dns_sales._sales_error(
            Req2(), "main", "/admin/sales", "خطا", tab="appearance")
        self.assertIn("tab=appearance", str(resp))
        self.assertIn("sub=banners", str(resp))

    # 11) disabled panels/wallet not shown --------------------------
    def test_existing_panel_visible_when_sales_paused(self):
        rid = self.make_reseller()
        conn = self.conn()
        conn.execute(
            "UPDATE resellers SET telegram_user_id='111' "
            "WHERE id=?", (rid,))
        master.set_setting(conn, "dns_sales_pause_panel", "1")
        conn.commit()
        mini = miniapp.MiniApp(self.panel_app, "main")
        mini.settings_cache = dns_sales.settings_for(
            self.panel_app, conn, "main")
        panel = mini._panel_json(conn, 111)
        self.assertFalse(panel["sellable"])
        self.assertIsNotNone(panel["panel"])
        # A buyer without a panel gets no panel section.
        panel2 = mini._panel_json(conn, 222)
        self.assertIsNone(panel2["panel"])
        conn.close()

    # 12) registered IP auto-replace, no buyer delete ---------
    def test_registered_ip_auto_replace_no_delete(self):
        headers = self.mini_session()
        conn = self.conn()
        order = dns_sales.create_order(
            conn, "main", self.offer(conn), 111, "buyer",
            receipt_file_id="ip4-1", receipt_kind="photo",
            now=self.clock[0])
        conn.commit()
        dns_sales.approve_order(
            self.panel_app, conn, order["id"], "admin",
            now=self.clock[0])
        conn.commit()
        user = self.db("SELECT * FROM node_users")[0]
        conn.execute(
            "UPDATE node_users SET registered_ip=?,max_clients=2,"
            "reg_password_hash=? WHERE id=?",
            ("10.0.0.1,10.0.0.2",
             master.node_secret_hash("pw123"), user["id"]))
        conn.commit()
        conn.close()
        # Delete is not a buyer path anymore.
        resp = self.mini_post(headers, "sub/register-ip", {
            "sub_id": user["id"], "password": "pw123",
            "ip_action": "delete:10.0.0.1",
            "idempotency_key": "round4-ip-del"})
        self.assertEqual(resp["status"], 400, resp["body"])
        self.assertIn("حذف نمی‌شود", resp["body"])
        # Registering a new IP at the full cap replaces oldest.
        resp = self.mini_post(headers, "sub/register-ip", {
            "sub_id": user["id"], "password": "pw123",
            "manual_ip": "8.8.4.4",
            "idempotency_key": "round4-ip-reg"})
        self.assertEqual(resp["status"], 200, resp["body"])
        body = json.loads(resp["body"])
        self.assertEqual(body["registered_ips"],
                         ["10.0.0.2", "8.8.4.4"])
        self.assertIn("جایگزین قدیمی‌ترین IP شد", body["message"])

    # 13) Persian transactions / ProvisionError ---------------------
    def test_persian_labels_and_errors(self):
        self.assertEqual(
            dns_sales.wallet_tx_label("bulk_charge"), "شارژ همگانی")
        self.assertEqual(
            dns_sales.wallet_tx_label("transfer_out"),
            "انتقال ارسالی")
        self.assertEqual(
            dns_sales.wallet_tx_label("unknown_kind"),
            "تراکنش کیف پول")
        conn = self.conn()
        self.bot.get_user(conn, 111, "buyer")
        conn.commit()
        with self.assertRaises(dns_sales.ProvisionError) as ctx:
            dns_sales.wallet_move(
                conn, "main", 111, -1000, "purchase",
                now=self.clock[0])
        self.assertIn("موجودی کیف پول کافی نیست", str(ctx.exception))
        conn.rollback()
        conn.close()
        with self.assertRaises(gw.GatewayError) as ctx:
            gw.create_payment("nope", {}, 1000, "o1", "https://x")
        self.assertIn("درگاه", str(ctx.exception))

    # 15) backup used_count/category/cap/gift/corrupt ---------------
    def test_backup_roundtrip_and_corrupt(self):
        conn = self.conn()
        values, error = dns_sales.parse_offer_form({
            "title_fa": "پلن دسته", "plan": "gaming",
            "price": "50000", "duration_months": "1",
            "traffic_cap_gb": "1.5", "max_clients": "2",
            "enabled": "1", "category": "ویژه",
            "allowed_plans": "gaming"}, "main", "dns")
        self.assertIsNone(error)
        dns_sales.save_offer(conn, values, now=self.clock[0])
        conn.execute(
            "INSERT INTO sales_discounts(id,owner,code,percent,"
            "amount,max_uses,used_count,enabled,created_at) "
            "VALUES('d9','main','KEEP',10,0,5,5,1,?)",
            (self.clock[0],))
        conn.execute(
            "INSERT INTO sales_gift_codes(id,owner,code,amount,"
            "max_uses,used_count,enabled,created_at) "
            "VALUES('g9','main','GIFT9',7000,2,2,1,?)",
            (self.clock[0],))
        conn.commit()
        payload = dns_sales.export_bot_settings(
            self.panel_app, conn, "main")
        self.assertEqual(payload["discounts"][0]["used_count"], 5)
        self.assertEqual(payload["gift_codes"][0]["used_count"], 2)
        dns_sales.import_bot_settings(
            self.panel_app, conn, "main", payload)
        conn.commit()
        offer = conn.execute(
            "SELECT * FROM sales_offers WHERE title_fa='پلن دسته'"
        ).fetchone()
        self.assertEqual(offer["category"], "ویژه")
        self.assertEqual(
            offer["traffic_cap_bytes"], int(1.5 * dns_sales.GB))
        discount = conn.execute(
            "SELECT * FROM sales_discounts WHERE code='KEEP'"
        ).fetchone()
        self.assertEqual(discount["used_count"], 5)
        gift = conn.execute(
            "SELECT * FROM sales_gift_codes WHERE code='GIFT9'"
        ).fetchone()
        self.assertEqual(gift["used_count"], 2)
        # Corrupt payload: rejected before any write.
        before = conn.execute(
            "SELECT COUNT(*) AS c FROM sales_offers").fetchone()["c"]
        bad = dict(payload)
        bad["offers"] = [{"price": "not-a-number"}]
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.import_bot_settings(
                self.panel_app, conn, "main", bad)
        conn.rollback()
        after = conn.execute(
            "SELECT COUNT(*) AS c FROM sales_offers").fetchone()["c"]
        self.assertEqual(before, after)
        conn.close()


if __name__ == "__main__":
    unittest.main()


del _DnsSalesTest
