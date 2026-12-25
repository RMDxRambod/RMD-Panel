# -*- coding: utf-8 -*-
"""Pay-as-you-go panel wallet + Faoxima-gap features."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
from test_dns_sales import DnsSalesTest, cb, msg, photo_msg  # noqa: E402
from test_panel_host import Client  # noqa: E402


class PaygTest(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name,
                    getattr(DnsSalesTest, name).__get__(self))
        DnsSalesTest.setUp(self)

    # helpers ------------------------------------------------------
    def make_payg(self, balance_toman=100000, username="payg1"):
        rid = self.make_reseller( username=username)
        conn = self.conn()
        master.ensure_reseller_wallet(
            conn, rid, mode="payg", now=self.clock[0])
        conn.execute(
            "UPDATE reseller_wallets SET billing_mode='payg',"
            "balance_micro=?,last_billed_at=? WHERE reseller_id=?",
            (balance_toman * master.MICRO, self.clock[0], rid))
        conn.commit()
        conn.close()
        return rid

    def add_user(self, rid, username, max_clients=1, created=None):
        conn = self.conn()
        now = created or self.clock[0]
        uid = "u-" + username
        conn.execute(
            "INSERT INTO node_users(id,node_id,username,plan,"
            "max_clients,enabled,reseller_id,created_at,updated_at)"
            " VALUES(?,'node1',?,'gaming',?,1,?,?,?)",
            (uid, username, max_clients, rid, now, now))
        master.track_reseller_user_billing(conn, uid, rid, now)
        conn.commit()
        conn.close()
        return uid

    def wallet(self, rid):
        return self.db(
            "SELECT * FROM reseller_wallets WHERE reseller_id=?",
            (rid,))[0]

    # billing ------------------------------------------------------
    def test_minute_billing_fixed_plus_users_and_delete(self):
        rid = self.make_payg(100000)
        self.add_user(rid, "a")
        uid_b = self.add_user(rid, "b")
        conn = self.conn()
        # 60 minutes: fixed 70 + 2 users x 70 = 210 Toman.
        master.bill_reseller_wallet(
            conn, rid, self.clock[0] + 3600)
        conn.commit()
        self.assertEqual(self.wallet(rid)["balance_micro"],
                         (100000 - 210) * master.MICRO)
        # Idempotent at the same instant.
        master.bill_reseller_wallet(
            conn, rid, self.clock[0] + 3600)
        conn.commit()
        self.assertEqual(self.wallet(rid)["balance_micro"],
                         (100000 - 210) * master.MICRO)
        # Delete b at +60m; next 30m: fixed 35 + 1 user 35 = 70.
        master.end_reseller_user_billing(
            conn, uid_b, self.clock[0] + 3600)
        conn.execute("DELETE FROM node_users WHERE id=?", (uid_b,))
        master.bill_reseller_wallet(
            conn, rid, self.clock[0] + 5400)
        conn.commit()
        conn.close()
        self.assertEqual(self.wallet(rid)["balance_micro"],
                         (100000 - 280) * master.MICRO)
        tx = self.db("SELECT * FROM reseller_wallet_tx "
                     "WHERE kind='usage'")
        # Daily-aggregated ledger: both runs land in one row
        # whose total is still exact (210 + 70).
        self.assertEqual(len(tx), 1)
        self.assertEqual(tx[0]["amount_micro"],
                         -280 * master.MICRO)

    def test_zero_balance_suspends_and_charge_restores(self):
        rid = self.make_payg(100)
        uid = self.add_user(rid, "a")
        conn = self.conn()
        # 2h at 140/h = 280 > 100 balance: clamp at zero, suspend.
        master.bill_reseller_wallet(
            conn, rid, self.clock[0] + 7200)
        conn.commit()
        wallet = self.wallet(rid)
        self.assertEqual(wallet["balance_micro"], 0)
        self.assertEqual(wallet["suspended"], 1)
        gateway = conn.execute(
            "SELECT * FROM gateways WHERE id='gw1'").fetchone()
        config = master.gateway_config(
            conn, gateway, self.clock[0] + 7200)
        user_cfg = [u for u in config["users"]
                    if u["user_id"] == uid][0]
        self.assertFalse(user_cfg["effective_enabled"])
        # New user creation is blocked while suspended.
        reseller = master.get_reseller(conn, rid)
        err = master._reseller_check_user_values(
            self.panel_app, conn, reseller, "node1",
            {"plan": "gaming", "traffic_cap_bytes": 0,
             "max_clients": 1, "expires_at": None})
        self.assertIn("کیف پول", err)
        # Charge restores; suspended period is not back-billed.
        self.clock[0] += 86400
        wallet, credited = master.credit_reseller_wallet(
            conn, rid, 50000, kind="charge", order_id="ord-1",
            now=self.clock[0])
        conn.commit()
        self.assertTrue(credited)
        self.assertEqual(wallet["balance_micro"],
                         50000 * master.MICRO)
        self.assertEqual(wallet["suspended"], 0)
        # Duplicate callback/order never double-credits.
        wallet, credited = master.credit_reseller_wallet(
            conn, rid, 50000, kind="charge", order_id="ord-1",
            now=self.clock[0])
        conn.commit()
        conn.close()
        self.assertFalse(credited)
        self.assertEqual(self.wallet(rid)["balance_micro"],
                         50000 * master.MICRO)

    def test_trial_free_then_payg_and_legacy_exempt(self):
        rid = self.make_reseller( username="trial1")
        conn = self.conn()
        conn.execute(
            "UPDATE resellers SET max_users=5,expires_at=? "
            "WHERE id=?", (self.clock[0] + 86400, rid))
        master.ensure_reseller_wallet(
            conn, rid, mode="trial", now=self.clock[0],
            trial_ends_at=self.clock[0] + 86400)
        conn.execute(
            "UPDATE reseller_wallets SET billing_mode='trial',"
            "trial_ends_at=? WHERE reseller_id=?",
            (self.clock[0] + 86400, rid))
        conn.commit()
        self.add_user(rid, "t1")
        master.bill_reseller_wallet(
            conn, rid, self.clock[0] + 43200)
        conn.commit()
        self.assertEqual(self.wallet(rid)["balance_micro"], 0)
        self.assertEqual(self.wallet(rid)["suspended"], 0)
        # After trial with no balance: suspended, no debt.
        master.bill_reseller_wallet(
            conn, rid, self.clock[0] + 90000)
        conn.commit()
        self.assertEqual(self.wallet(rid)["billing_mode"], "payg")
        self.assertEqual(self.wallet(rid)["suspended"], 1)
        self.assertEqual(self.wallet(rid)["balance_micro"], 0)
        conn.close()
        # Legacy reseller: never billed/suspended by migration.
        legacy = self.make_reseller( username="old1")
        conn = self.conn()
        master.bill_reseller_wallet(
            conn, legacy, self.clock[0] + 86400 * 30)
        conn.commit()
        conn.close()
        self.assertEqual(self.wallet(legacy)["billing_mode"],
                         "legacy")
        self.assertEqual(self.wallet(legacy)["suspended"], 0)

    def test_device_cap_and_no_user_cap(self):
        rid = self.make_payg(100000)
        conn = self.conn()
        reseller = master.get_reseller(conn, rid)
        for clients, ok in ((1, True), (5, True), (6, False),
                            (0, False)):
            err = master._reseller_check_user_values(
                self.panel_app, conn, reseller, "node1",
                {"plan": "gaming", "traffic_cap_bytes": 0,
                 "max_clients": clients, "expires_at": None})
            self.assertEqual(err is None, ok, (clients, err))
        conn.close()
        # Unlimited cap (max_users=0) on PAYG: many users
        # allowed. A configured cap binds PAYG too; see
        # test_panel_user_cap.
        for i in range(12):
            self.add_user(rid, "u%d" % i)
        conn = self.conn()
        err = master._reseller_check_user_values(
            self.panel_app, conn,
            master.get_reseller(conn, rid), "node1",
            {"plan": "gaming", "traffic_cap_bytes": 0,
             "max_clients": 5, "expires_at": None})
        conn.close()
        self.assertIsNone(err)

    # bot flow -----------------------------------------------------
    def test_bot_payg_card_create_and_charge(self):
        self.enable_main_sales()
        bot = dns_sales.DnsSalesBot(self.panel_app, "main",
                                    transport=self.transport)
        bot.process_update(cb(222, "ds:rules:accept"))
        bot.process_update(cb(222, "ds:offers:reseller"))
        texts = self.sent_texts()
        card = [t for t in texts if "Pay as you go" in t]
        self.assertTrue(card)
        self.assertIn("۵۰,۰۰۰", card[-1].replace("50,000", "۵۰,۰۰۰")
                      if "50,000" in card[-1] else card[-1])
        self.assertIn("50,400", card[-1])
        self.assertIn("تعداد کاربر: نامحدود", card[-1])
        conn = self.conn()
        dns_sales.wallet_move(conn, "main", 222, 10000, "charge",
                              "seed-payg")
        conn.commit(); conn.close()
        bot.process_update(cb(222, "ds:panelcreate"))
        resellers = self.db("SELECT * FROM resellers")
        self.assertEqual(len(resellers), 1)
        rid = resellers[0]["id"]
        self.assertEqual(self.wallet(rid)["billing_mode"], "payg")
        # Minimum balance moved bot wallet -> panel wallet.
        self.assertEqual(self.wallet(rid)["balance_micro"],
                         10000 * master.MICRO)
        # Charge below minimum is rejected in the bot flow.
        bot.process_update(cb(222, "ds:panelcharge"))
        bot.process_update(msg(222, "100"))
        self.assertTrue(any("حداقل شارژ" in t for t in
                            self.sent_texts()))
        bot.process_update(msg(222, "50000"))
        bot.process_update(cb(222, "ds:pay:card"))
        bot.process_update(photo_msg(222))
        order = self.db("SELECT * FROM sales_orders "
                        "WHERE kind='panel_wallet'")[0]
        bot.process_update(cb(999, "ds:adm:okc:" + order["id"],
                              username="admin"))
        self.assertEqual(self.wallet(rid)["balance_micro"],
                         60000 * master.MICRO)
        # Buyer wallet paid the minimum and is back to zero.
        self.assertEqual(dns_sales.wallet_balance(
            self.conn(), "main", 222), 0)
        # Approving again does not double-credit.
        conn = self.conn()
        dns_sales.approve_order(self.panel_app, conn, order["id"],
                                "admin")
        conn.commit()
        conn.close()
        self.assertEqual(self.wallet(rid)["balance_micro"],
                         60000 * master.MICRO)

    def test_language_button_removed_and_old_callback(self):
        self.enable_main_sales()
        bot = dns_sales.DnsSalesBot(self.panel_app, "main",
                                    transport=self.transport)
        bot.process_update(msg(111, "/start"))
        datas = []
        for _m, payload in self.transport.calls:
            markup = payload.get("reply_markup") or {}
            for row in markup.get("inline_keyboard", []):
                datas += [b.get("callback_data", "") for b in row]
        self.assertFalse(any(d.startswith("ds:lang")
                             for d in datas))
        bot.process_update(cb(111, "ds:rules:accept"))
        self.transport.calls.clear()
        bot.process_update(cb(111, "ds:lang:en"))
        texts = self.sent_texts()
        self.assertTrue(any("خوش آمدید" in t or "خرید" in t
                            for t in texts))

    def test_reseller_bot_never_sells_panel(self):
        rid = self.make_reseller( username="rb1")
        self.enable_reseller_bot(rid)
        bot = dns_sales.DnsSalesBot(self.panel_app, rid,
                                    transport=self.transport)
        bot.process_update(cb(444, "ds:rules:accept"))
        bot.process_update(cb(444, "ds:panelcreate"))
        bot.process_update(cb(444, "ds:offers:reseller"))
        self.assertEqual(
            len(self.db("SELECT * FROM resellers")), 1)
        self.assertFalse(dns_sales.kind_allowed(
            self.conn(), rid, "panel_wallet"))

    # web wallet ---------------------------------------------------
    def test_web_wallet_page_and_card_charge(self):
        rid = self.make_payg(20000, username="web1")
        rc = Client(self.client.app)
        rc.get("/reseller/login")
        resp = rc.post_form("/reseller/login", {
            "username": "web1", "password": "password123"})
        self.assertEqual(resp["status"], 302)
        rc.cookies["wpd_lang"] = "fa"
        body = rc.get("/reseller/wallet")["body"]
        self.assertIn("کیف پول پنل", body)
        self.assertIn("20,000", body)
        self.assertIn("شارژ کیف پول پنل", body)
        self.enable_main_sales()
        resp = rc.post_form("/reseller/wallet", {
            "amount": "30000", "method": "card",
            "receipt_image": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII="})
        self.assertEqual(resp["status"], 200)
        orders = self.db("SELECT * FROM sales_orders "
                         "WHERE kind='panel_wallet'")
        self.assertEqual(len(orders), 1)
        conn = self.conn()
        dns_sales.approve_order(self.panel_app, conn,
                                orders[0]["id"], "admin")
        conn.commit()
        conn.close()
        self.assertEqual(self.wallet(rid)["balance_micro"],
                         50000 * master.MICRO)
        body = rc.get("/reseller/wallet")["body"]
        self.assertIn("تراکنش‌ها", body)

    # Faoxima-gap features ----------------------------------------
    def test_gift_code_and_auto_renew_and_sub_details(self):
        self.enable_main_sales()
        offer_id = self.add_offer( "main", price=10000)
        bot = dns_sales.DnsSalesBot(self.panel_app, "main",
                                    transport=self.transport)
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        bot.process_update(photo_msg(111))
        order = self.db("SELECT * FROM sales_orders")[0]
        bot.process_update(cb(999, "ds:adm:okc:" + order["id"],
                              username="admin"))
        user = self.db("SELECT * FROM node_users")[0]
        # Sub details screen.
        self.transport.calls.clear()
        bot.process_update(cb(111, "ds:sub:" + user["id"]))
        self.assertTrue(any("لینک اشتراک" in t for t in
                            self.sent_texts()))
        # Gift code into buyer wallet, once per buyer.
        conn = self.conn()
        conn.execute(
            "INSERT INTO sales_gift_codes(id,owner,code,amount,"
            "max_uses,enabled,created_at) VALUES"
            "('g1','main','GIFT1',20000,5,1,?)",
            (self.clock[0],))
        conn.commit()
        conn.close()
        bot.process_update(cb(111, "ds:gift"))
        bot.process_update(msg(111, "gift1"))
        conn = self.conn()
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 111), 20000)
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.redeem_gift_code(
                conn, "main", "GIFT1", 111, now=self.clock[0])
        conn.rollback()
        conn.close()
        # Auto-renew opt-in + periodic renewal from wallet.
        bot.process_update(cb(111, "ds:autorenew:" + user["id"]))
        conn = self.conn()
        conn.execute(
            "UPDATE node_users SET expires_at=? WHERE id=?",
            (self.clock[0] + 3600, user["id"]))
        conn.commit()
        renewed = dns_sales.process_auto_renew(
            self.panel_app, conn, transport=self.transport)
        conn.commit()
        conn.close()
        self.assertEqual(renewed, 1)
        user2 = self.db("SELECT * FROM node_users")[0]
        self.assertGreater(user2["expires_at"],
                           self.clock[0] + 86400)
        conn = self.conn()
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 111), 10000)
        conn.close()


if __name__ == "__main__":
    unittest.main()
