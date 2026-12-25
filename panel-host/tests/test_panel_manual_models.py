# -*- coding: utf-8 -*-
"""Manual vs Pay-as-you-go panels + unlimited-cap switch bug.

Contract (2026-12-25): creating a reseller panel and adding a
panel product (bot + bot web panel) first offer Pay as you go /
دستی (Manual) with NO default. Manual = fixed duration, user cap,
traffic cap, fixed price (0 = unlimited caps); expiry or volume
exhaustion suspends panel+users without deleting data; usage is
the sum over the panel's users and really enforced; renewal
extends the same panel. PAYG and legacy panels keep behaving as
before; free trial stays 1 day / 5 users.

Cap-switch bug: clearing a volume must not silently become
unlimited or restore the old number; typing turns the switch
off; unlimited hides/disables the field with no stale number;
only the switch stores unlimited.
"""

import json
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
from test_dns_sales import DnsSalesTest, cb, msg  # noqa: E402
from test_miniapp import MiniAppTest  # noqa: E402

GB = 1024 ** 3


class ManualModelsTest(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name,
                    getattr(DnsSalesTest, name).__get__(self))
        DnsSalesTest.setUp(self)

    # helpers ------------------------------------------------------
    def req(self, form):
        return types.SimpleNamespace(
            lang="fa", form=form,
            form_multi={"allowed_plans": ["gaming"]})

    def create_panel(self, username, mode, **extra):
        form = {"username": username, "password": "password123",
                "billing_mode_ui": "1", "billing_mode": mode,
                "max_users": "0", "max_users_unlimited": "1",
                "max_users_cap_ui": "1",
                "traffic_cap_gb": "0",
                "traffic_cap_gb_unlimited": "1",
                "traffic_cap_gb_cap_ui": "1",
                "manual_duration_days": "30",
                "manual_duration_days_cap_ui": "1",
                "manual_price": "300000",
                "initial_balance": "200000"}
        form.update(extra)
        conn = self.conn()
        values, error = master.parse_reseller_form(
            self.panel_app, self.req(form), conn)
        self.assertIsNone(error, form)
        rid = master._save_reseller(self.panel_app, conn, values)
        conn.execute(
            "INSERT OR IGNORE INTO reseller_nodes"
            "(reseller_id,node_id) VALUES(?,'node1')", (rid,))
        conn.execute(
            "UPDATE resellers SET node_mode='master' WHERE id=?",
            (rid,))
        conn.commit()
        conn.close()
        return rid

    def wallet(self, rid):
        return self.db(
            "SELECT * FROM reseller_wallets WHERE reseller_id=?",
            (rid,))[0]

    def add_user(self, rid, username, usage=0):
        conn = self.conn()
        uid = "u-" + username
        conn.execute(
            "INSERT INTO node_users(id,node_id,username,plan,"
            "max_clients,enabled,reseller_id,usage_bytes,"
            "created_at,updated_at) VALUES(?,'node1',?,'gaming',"
            "1,1,?,?,?,?)",
            (uid, username, rid, usage, self.clock[0],
             self.clock[0]))
        master.track_reseller_user_billing(
            conn, uid, rid, self.clock[0])
        conn.commit()
        conn.close()
        return uid

    def set_usage(self, uid, usage):
        conn = self.conn()
        conn.execute(
            "UPDATE node_users SET usage_bytes=? WHERE id=?",
            (usage, uid))
        conn.commit()
        conn.close()

    def active(self, rid):
        conn = self.conn()
        try:
            _w, active = master.reseller_wallet_state(
                conn, master.get_reseller(conn, rid),
                self.clock[0])
            conn.commit()
            return active
        finally:
            conn.close()

    def check_err(self, rid):
        conn = self.conn()
        try:
            return master._reseller_check_user_values(
                self.panel_app, conn,
                master.get_reseller(conn, rid), "node1",
                {"plan": "gaming", "traffic_cap_bytes": 0,
                 "max_clients": 1, "expires_at": None})
        finally:
            conn.rollback()
            conn.close()

    def manual_offer(self, months=1, max_users=10, cap_gb=100,
                     price=300000):
        return {"duration_months": months, "duration_days": 0,
                "allowed_plans": '["gaming"]', "plan": "gaming",
                "max_users": max_users,
                "traffic_cap_bytes": cap_gb * GB,
                "billing_mode": "manual", "price": price}

    # creation: no default, both models ---------------------------
    def test_create_form_no_default_and_missing_type_errors(self):
        conn = self.conn()
        html = master._reseller_form_fields("fa", conn)
        conn.close()
        self.assertIn("Pay as you go", html)
        self.assertIn("دستی", html)
        self.assertIn('value="manual"', html)
        # Neither radio is pre-checked on create.
        for mode in ("payg", "manual"):
            self.assertNotIn(
                'value="%s" data-panel-type checked' % mode, html)
        conn = self.conn()
        values, error = master.parse_reseller_form(
            self.panel_app,
            self.req({"username": "notype1",
                      "password": "password123",
                      "billing_mode_ui": "1"}), conn)
        conn.close()
        self.assertIsNone(values)
        self.assertIn("اول نوع پنل را انتخاب کنید", error)

    def test_create_payg_and_manual_from_panel(self):
        rid = self.create_panel("payg1", "payg", max_users="7",
                                max_users_unlimited="")
        w = self.wallet(rid)
        self.assertEqual(w["billing_mode"], "payg")
        self.assertEqual(w["balance_micro"], 200000 * master.MICRO)
        self.assertTrue(self.active(rid))
        # PAYG user cap is enforced too.
        for i in range(7):
            self.add_user(rid, "p%d" % i)
        self.assertIn("سقف کاربر", self.check_err(rid))

        rid = self.create_panel(
            "manual1", "manual", max_users="2",
            max_users_unlimited="", traffic_cap_gb="10",
            traffic_cap_gb_unlimited="")
        w = self.wallet(rid)
        self.assertEqual(w["billing_mode"], "manual")
        self.assertEqual(w["balance_micro"], 0)
        row = self.db("SELECT * FROM resellers WHERE id=?",
                      (rid,))[0]
        self.assertEqual(row["max_users"], 2)
        self.assertEqual(row["traffic_cap_bytes"], 10 * GB)
        self.assertEqual(row["panel_offer_expires_at"],
                         self.clock[0] + 30 * 86400)
        self.assertTrue(self.active(rid))
        self.add_user(rid, "m0")
        self.add_user(rid, "m1")
        self.assertIn("سقف کاربر", self.check_err(rid))

    def test_manual_unlimited_caps(self):
        rid = self.create_panel("manualu", "manual")
        row = self.db("SELECT * FROM resellers WHERE id=?",
                      (rid,))[0]
        self.assertEqual(row["max_users"], 0)
        self.assertEqual(row["traffic_cap_bytes"], 0)
        uid = self.add_user(rid, "big", usage=500 * GB)
        self.assertTrue(self.active(rid))
        self.assertIsNone(self.check_err(rid))
        self.assertTrue(uid)

    # enforcement: duration + volume ------------------------------
    def test_manual_duration_expiry_suspends_keeps_data(self):
        rid = self.create_panel("manualexp", "manual",
                                manual_duration_days="1")
        self.add_user(rid, "keepme")
        self.assertTrue(self.active(rid))
        self.clock[0] += 2 * 86400
        self.assertFalse(self.active(rid))
        self.assertEqual(len(self.db(
            "SELECT * FROM node_users WHERE reseller_id=?",
            (rid,))), 1)
        self.assertIn("مدت یا حجم پنل دستی تمام شده",
                      self.check_err(rid))

    def test_manual_volume_enforced_from_user_sum(self):
        rid = self.create_panel(
            "manualvol", "manual", traffic_cap_gb="1",
            traffic_cap_gb_unlimited="")
        a = self.add_user(rid, "va")
        b = self.add_user(rid, "vb")
        self.set_usage(a, GB // 2)
        self.assertTrue(self.active(rid))
        self.set_usage(b, GB // 2)
        self.assertFalse(self.active(rid))
        # Resetting a user does not hand the volume back.
        self.set_usage(a, 0)
        self.assertFalse(self.active(rid))
        self.assertEqual(
            self.wallet(rid)["manual_traffic_used_bytes"], GB)
        # Deleting a user does not hand it back either.
        conn = self.conn()
        conn.execute("DELETE FROM node_users WHERE id=?", (b,))
        conn.commit()
        conn.close()
        self.assertFalse(self.active(rid))

    def test_manual_wallet_charge_refused(self):
        rid = self.create_panel("manualchg", "manual")
        conn = self.conn()
        with self.assertRaises(ValueError):
            master.credit_reseller_wallet(
                conn, rid, 100000, kind="charge",
                now=self.clock[0])
        conn.rollback()
        conn.close()
        self.assertEqual(self.wallet(rid)["billing_mode"],
                         "manual")

    # products: bot web panel + in-bot, no default ----------------
    def test_offer_form_no_default_both_models(self):
        html = dns_sales._offer_fields("fa", None, "reseller")
        self.assertIn("Pay as you go", html)
        self.assertIn("دستی", html)
        self.assertNotIn('value="payg" data-offer-type checked',
                         html)
        self.assertNotIn('value="manual" data-offer-type checked',
                         html)
        base = {"title_fa": "محصول", "price": "300000",
                "duration_months": "1", "duration_days": "0",
                "enabled": "1", "allowed_plans": "gaming",
                "billing_mode_ui": "1",
                "max_users": "10", "max_users_cap_ui": "1",
                "traffic_cap_gb": "100",
                "traffic_cap_gb_cap_ui": "1",
                "sales_capacity": "0",
                "sales_capacity_unlimited": "1",
                "sales_capacity_cap_ui": "1"}
        values, error = dns_sales.parse_offer_form(
            dict(base), "main", "reseller")
        self.assertIsNone(values)
        self.assertEqual(error, "billing_mode")
        values, error = dns_sales.parse_offer_form(
            dict(base, billing_mode="manual"), "main", "reseller")
        self.assertIsNone(error)
        self.assertEqual(values["billing_mode"], "manual")
        self.assertEqual(values["traffic_cap_bytes"], 100 * GB)
        values, error = dns_sales.parse_offer_form(
            dict(base, billing_mode="payg"), "main", "reseller")
        self.assertIsNone(error)
        self.assertEqual(values["billing_mode"], "payg")
        self.assertEqual(values["traffic_cap_bytes"], 0)
        # Buyer summary names type + caps before buying.
        offer = dict(values, title_fa="محصول", title_en="",
                     duration_months=1, duration_days=0,
                     allowed_plans='["gaming"]', price=300000,
                     max_users=10, traffic_cap_bytes=0)
        self.assertIn("Pay as you go",
                      dns_sales.offer_summary(offer, "fa"))
        offer.update(billing_mode="manual",
                     traffic_cap_bytes=100 * GB)
        summary = dns_sales.offer_summary(offer, "fa")
        self.assertIn("دستی", summary)
        self.assertIn("۱۰۰", summary)

    def test_inbot_add_manual_product(self):
        self.enable_main_sales()
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        bot.process_update(cb(999, "ds:adm:offernew:reseller",
                              username="admin"))
        bot.process_update(cb(
            999, "ds:adm:offernew:reseller:manual",
            username="admin"))
        for text in ("دستی ویژه", "300000", "1", "10", "100"):
            bot.process_update(msg(999, text, username="admin"))
        offers = self.db(
            "SELECT * FROM sales_offers WHERE kind='reseller'")
        self.assertEqual(len(offers), 1)
        self.assertEqual(offers[0]["billing_mode"], "manual")
        self.assertEqual(offers[0]["max_users"], 10)
        self.assertEqual(offers[0]["traffic_cap_bytes"], 100 * GB)
        self.assertEqual(offers[0]["price"], 300000)

    # purchase / renewal ------------------------------------------
    def test_manual_purchase_renew_same_panel_carryover(self):
        conn = self.conn()
        reseller, _u, _p = dns_sales.provision_reseller(
            self.panel_app, conn, self.manual_offer(), 222,
            "buyer", order_id="ord-1")
        rid = reseller["id"]
        conn.execute(
            "INSERT OR IGNORE INTO reseller_nodes"
            "(reseller_id,node_id) VALUES(?,'node1')", (rid,))
        conn.execute(
            "UPDATE resellers SET node_mode='master' WHERE id=?",
            (rid,))
        conn.commit()
        conn.close()
        self.assertEqual(self.wallet(rid)["billing_mode"],
                         "manual")
        self.assertEqual(self.wallet(rid)["balance_micro"], 0)
        self.assertTrue(self.active(rid))
        first_end = self.db(
            "SELECT panel_offer_expires_at FROM resellers "
            "WHERE id=?", (rid,))[0]["panel_offer_expires_at"]
        uid = self.add_user(rid, "buyer1", usage=40 * GB)
        self.assertTrue(self.active(rid))
        self.assertEqual(
            self.wallet(rid)["manual_traffic_used_bytes"],
            40 * GB)
        # Renew with a different product: same panel, new caps,
        # leftover 60 GB carries over on top of the new 50 GB.
        conn = self.conn()
        again, _u, _p = dns_sales.provision_reseller(
            self.panel_app, conn,
            self.manual_offer(months=2, max_users=5, cap_gb=50),
            222, "buyer", renew_reseller_id=rid,
            order_id="ord-2")
        conn.commit()
        conn.close()
        self.assertEqual(again["id"], rid)
        self.assertEqual(len(self.db("SELECT * FROM resellers")), 1)
        row = self.db("SELECT * FROM resellers WHERE id=?",
                      (rid,))[0]
        self.assertEqual(row["max_users"], 5)
        self.assertEqual(row["traffic_cap_bytes"], 110 * GB)
        self.assertGreater(row["panel_offer_expires_at"],
                           first_end)
        self.assertEqual(
            self.wallet(rid)["manual_traffic_used_bytes"], 0)
        self.assertTrue(self.active(rid))
        # Replaying the same order does not extend twice.
        end = row["panel_offer_expires_at"]
        conn = self.conn()
        dns_sales.provision_reseller(
            self.panel_app, conn,
            self.manual_offer(months=2, max_users=5, cap_gb=50),
            222, "buyer", renew_reseller_id=rid,
            order_id="ord-2")
        conn.commit()
        conn.close()
        self.assertEqual(self.db(
            "SELECT panel_offer_expires_at FROM resellers "
            "WHERE id=?", (rid,))[0]["panel_offer_expires_at"],
            end)
        self.assertTrue(uid)

    def test_delivery_card_both_models(self):
        conn = self.conn()
        reseller, _u, _p = dns_sales.provision_reseller(
            self.panel_app, conn, self.manual_offer(), 222,
            "buyer", order_id="ord-d1")
        text = dns_sales.reseller_delivery_text(
            self.panel_app, conn, reseller, reseller["username"],
            "secret-pass", "fa")
        conn.close()
        self.assertIn("دستی", text)
        self.assertIn("۱۰۰", text)
        self.assertIn("10", text)
        conn = self.conn()
        reseller, _u, _p = dns_sales.provision_reseller(
            self.panel_app, conn,
            {"duration_months": 0, "duration_days": 0,
             "allowed_plans": '["gaming"]', "plan": "gaming",
             "max_users": 0, "traffic_cap_bytes": 0,
             "billing_mode": "payg"}, 333, "buyer2",
            order_id="ord-d2")
        master.credit_reseller_wallet(
            conn, reseller["id"], 200000, kind="charge",
            order_id="ord-d2", now=self.clock[0])
        conn.commit()
        text = dns_sales.reseller_delivery_text(
            self.panel_app, conn, reseller, reseller["username"],
            "secret-pass", "fa")
        conn.close()
        self.assertIn("Pay as you go", text)

    def test_legacy_and_trial_unchanged(self):
        rid = self.make_reseller("legacy1")
        self.assertTrue(self.active(rid))
        conn = self.conn()
        settings = dns_sales.settings_for(
            self.panel_app, conn, "main")
        conn.close()
        self.assertEqual(
            int(settings.get("panel_trial_days") or 1), 1)
        self.assertEqual(
            int(settings.get("panel_trial_max_users") or 5), 5)

    def test_reseller_bot_sells_no_panel(self):
        self.enable_main_sales()
        rid = self.make_reseller("seller1")
        self.enable_reseller_bot(rid)
        bot = dns_sales.DnsSalesBot(
            self.panel_app, rid, transport=self.transport)
        bot.process_update(cb(555, "ds:offers:reseller"))
        texts = "\n".join(self.sent_texts())
        self.assertNotIn("محصول پنل", texts)
        self.assertEqual(self.db(
            "SELECT * FROM sales_orders WHERE kind='reseller'"),
            [])


class MiniAppManualTest(MiniAppTest):
    def test_buyer_sees_and_buys_manual_product(self):
        conn = self.conn()
        values, error = dns_sales.parse_offer_form({
            "title_fa": "دستی مینی", "price": "300000",
            "duration_months": "1", "duration_days": "0",
            "enabled": "1", "allowed_plans": "gaming",
            "billing_mode": "manual", "billing_mode_ui": "1",
            "max_users": "10", "max_users_cap_ui": "1",
            "traffic_cap_gb": "100",
            "traffic_cap_gb_cap_ui": "1",
            "sales_capacity": "0",
            "sales_capacity_unlimited": "1",
            "sales_capacity_cap_ui": "1"}, "main", "reseller")
        self.assertIsNone(error)
        offer_id = dns_sales.save_offer(
            conn, values, now=self.clock[0])
        conn.execute(
            "INSERT OR IGNORE INTO sales_bot_users(scope,"
            "telegram_user_id,first_seen_at,updated_at) "
            "VALUES('main','111',?,?)",
            (self.clock[0], self.clock[0]))
        dns_sales.wallet_move(
            conn, "main", "111", 500000, "admin_adjust",
            now=self.clock[0])
        conn.commit()
        conn.close()
        headers = self.session(111)
        self.accept(headers)
        resp = self.api(headers, "bootstrap")
        data = json.loads(resp["body"])
        products = data["panel"]["products"]
        self.assertEqual(len(products), 1)
        self.assertEqual(products[0]["billing_mode"], "manual")
        self.assertIn("دستی", products[0]["summary"])
        self.assertIn("۱۰۰", products[0]["summary"])
        resp = self.api(headers, "panel/buy", {
            "offer_id": offer_id, "method": "wallet"})
        self.assertEqual(resp["status"], 200, resp["body"])
        rows = self.db("SELECT * FROM resellers")
        self.assertEqual(len(rows), 1)
        wallet = self.db("SELECT * FROM reseller_wallets")[0]
        self.assertEqual(wallet["billing_mode"], "manual")
        self.assertEqual(wallet["balance_micro"], 0)
        # Wallet charge is refused for a manual panel.
        resp = self.api(headers, "panel/charge", {
            "amount": 100000, "method": "wallet"})
        self.assertNotEqual(resp["status"], 200)


class CapSwitchTest(unittest.TestCase):
    """The 100 GB / unlimited-switch bug, server + markup side."""

    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name,
                    getattr(DnsSalesTest, name).__get__(self))
        DnsSalesTest.setUp(self)

    def test_parse_cap_field_rules(self):
        # Switch on -> unlimited, whatever stale number rode along.
        value, err = master.parse_cap_field(
            {"v": "100", "v_unlimited": "1", "v_cap_ui": "1"}, "v")
        self.assertEqual((value, bool(err)), (0, False))
        # Typed number, switch off -> that number.
        value, err = master.parse_cap_field(
            {"v": "100", "v_cap_ui": "1"}, "v")
        self.assertEqual((value, bool(err)), (100, False))
        # Cleared number, switch off -> error, never unlimited.
        value, err = master.parse_cap_field(
            {"v": "", "v_cap_ui": "1"}, "v")
        self.assertTrue(err)
        value, err = master.parse_cap_field(
            {"v": "0", "v_cap_ui": "1"}, "v")
        self.assertTrue(err)
        # Legacy post without the marker keeps old meaning.
        value, err = master.parse_cap_field({"v": ""}, "v")
        self.assertEqual((value, bool(err)), (0, False))

    def test_cap_field_markup_no_stale_number(self):
        html = master.cap_field_html("volume_gb", 0, "fa")
        # Unlimited: switch checked, field hidden+disabled+empty.
        self.assertIn('name="volume_gb_unlimited"', html)
        self.assertIn("checked", html)
        self.assertIn('value=""', html)
        self.assertIn("disabled", html)
        self.assertNotIn('value="100"', html)
        html = master.cap_field_html("volume_gb", 100, "fa")
        self.assertIn('value="100"', html)
        self.assertNotIn("checked", html.split(
            'name="volume_gb_unlimited"')[1].split(">")[0])

    def test_offer_card_volume_title_preview_and_save(self):
        offer = {"title_fa": "بسته", "title_en": "",
                 "duration_months": 1, "duration_days": 0,
                 "volume_gb": 100, "max_clients": 1, "enabled": 1,
                 "id": "card1", "label_fa": "", "label_en": "",
                 "price": 100000, "plan": "gaming",
                 "plans": ["gaming"], "max_users": 0}
        self.assertIn("100 گیگ", master.offer_card_title(offer, "fa"))
        self.assertIn(
            "100 گیگ",
            master.offer_buyer_preview(offer, "fa")["chosen"])
        offer["volume_gb"] = 0
        self.assertIn("نامحدود",
                      master.offer_card_title(offer, "fa"))
        html = master.offer_card_html(0, offer, "fa")
        self.assertIn('name="offer_0_volume_gb_unlimited"', html)
        self.assertNotIn('value="100"', html)
        # Saving a typed volume stores exactly it; clearing it
        # with the switch off is an error, not unlimited.
        values, error = dns_sales.parse_offer_form({
            "title_fa": "بسته", "price": "100000",
            "duration_months": "1", "duration_days": "0",
            "enabled": "1", "plan": "gaming",
            "traffic_cap_gb": "100", "traffic_cap_gb_cap_ui": "1",
            "max_users": "0", "max_users_unlimited": "1",
            "max_users_cap_ui": "1",
            "sales_capacity": "0",
            "sales_capacity_unlimited": "1",
            "sales_capacity_cap_ui": "1"}, "main", "dns")
        self.assertIsNone(error)
        self.assertEqual(values["traffic_cap_bytes"], 100 * GB)
        values, error = dns_sales.parse_offer_form({
            "title_fa": "بسته", "price": "100000",
            "duration_months": "1", "duration_days": "0",
            "enabled": "1", "plan": "gaming",
            "traffic_cap_gb": "", "traffic_cap_gb_cap_ui": "1",
            "max_users": "0", "max_users_unlimited": "1",
            "max_users_cap_ui": "1",
            "sales_capacity": "0",
            "sales_capacity_unlimited": "1",
            "sales_capacity_cap_ui": "1"}, "main", "dns")
        self.assertIsNone(values)
        self.assertTrue(error)


if __name__ == "__main__":
    unittest.main()
