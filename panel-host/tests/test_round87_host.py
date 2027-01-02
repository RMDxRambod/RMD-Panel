# -*- coding: utf-8 -*-
"""Round 87 host regressions:

1. Typed-step admin gate: offer_new_traffic and the payg_*
   price fields are primary-only like the callback gate (a
   session opened before demotion to extra admin must not
   finish creating a manual product or repricing PAYG).
2. Paid renewal preserves the operator enabled toggle.
3. Per-product manual price_per_user_month parity (Go round
   84): form/wizard/REST/miniapp/backup, derived price,
   legacy fixed-price products untouched.
4. No "تومان تومان" in the bot admin panel section.
"""
import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import test_dns_sales  # noqa: E402
from test_dns_sales import cb, msg  # noqa: E402
from test_miniapp import init_data  # noqa: E402

NOW = 1_800_000_000


class Round87Base(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name, getattr(
                test_dns_sales.DnsSalesTest, name).__get__(self))
        test_dns_sales.DnsSalesTest.setUp(self)
        self.enable_main_sales()
        self.bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)

    def add_extra_admin(self, user_id=555):
        conn = self.conn()
        conn.execute(
            "INSERT INTO sales_bot_admins(scope,telegram_user_id,"
            "added_by,created_at) VALUES('main',?,'999',?)",
            (str(user_id), NOW))
        conn.commit()
        conn.close()

    def set_session(self, user_id, field, data):
        conn = self.conn()
        self.bot.set_session(
            conn, user_id, "adm_input",
            dict(data, field=field))
        conn.commit()
        conn.close()

    def session_count(self, user_id=555):
        return len(self.db(
            "SELECT * FROM sales_bot_sessions "
            "WHERE telegram_user_id=?", (str(user_id),)))

    def auth(self):
        body = self.client.get(
            "/admin/settings?tab=advanced")["body"]
        match = re.search(r"rmd_api_[A-Za-z0-9_-]+", body)
        self.assertIsNotNone(match)
        return {"Authorization": "Bearer " + match.group(0)}


class TypedStepGateTest(Round87Base):
    def test_extra_admin_cannot_finish_manual_offer(self):
        self.add_extra_admin()
        # Session opened while primary, finished after demotion
        # to extra admin: the traffic step creates the product.
        self.set_session(555, "offer_new_traffic", {
            "kind": "reseller", "billing_mode": "manual",
            "title": "دستی", "price": 100000, "months": 1,
            "max_users": 10})
        self.bot.process_update(msg(555, "100", username="extra"))
        self.assertEqual(
            self.db("SELECT * FROM sales_offers "
                    "WHERE kind='reseller'"), [])
        self.assertEqual(self.session_count(), 0)
        self.assertTrue(any(
            "فقط ادمین اصلی" in t for t in self.sent_texts()))

    def test_extra_admin_cannot_reprice_payg(self):
        self.add_extra_admin()
        conn = self.conn()
        before = master.payg_prices(conn)
        conn.close()
        for field in ("payg_display", "payg_fixed",
                      "payg_user", "payg_min"):
            self.set_session(555, field, {})
            self.bot.process_update(
                msg(555, "12345", username="extra"))
            self.assertEqual(self.session_count(), 0, field)
        conn = self.conn()
        self.assertEqual(master.payg_prices(conn), before)
        conn.close()

    def test_primary_still_finishes_manual_offer(self):
        self.set_session(999, "offer_new_traffic", {
            "kind": "reseller", "billing_mode": "manual",
            "title": "دستی", "price": 100000, "months": 1,
            "max_users": 10})
        self.bot.process_update(msg(999, "100", username="admin"))
        rows = self.db("SELECT * FROM sales_offers "
                       "WHERE kind='reseller'")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["price"], 100000)


class RenewalEnabledTest(Round87Base):
    def test_paid_renewal_keeps_operator_suspension(self):
        offer = {"plan": "gaming", "duration_months": 1,
                 "duration_days": 0,
                 "traffic_cap_bytes": 10 * 1024 ** 3,
                 "max_clients": 1}
        conn = self.conn()
        user = dns_sales.provision_dns(
            self.panel_app, conn, dns_sales.MAIN, offer, 222,
            now=NOW)
        conn.execute(
            "UPDATE node_users SET enabled=0,usage_bytes=? "
            "WHERE id=?", (5 * 1024 ** 3, user["id"]))
        conn.commit()
        renewed = dns_sales.provision_dns(
            self.panel_app, conn, dns_sales.MAIN, offer, 222,
            renew_user_id=user["id"], now=NOW)
        # Time/volume extended, suspension untouched.
        self.assertEqual(renewed["enabled"], 0)
        self.assertGreater(renewed["expires_at"],
                           user["expires_at"])
        self.assertEqual(renewed["traffic_cap_bytes"],
                         20 * 1024 ** 3)
        # An enabled user stays enabled on renewal too.
        conn.execute(
            "UPDATE node_users SET enabled=1 WHERE id=?",
            (user["id"],))
        conn.commit()
        again = dns_sales.provision_dns(
            self.panel_app, conn, dns_sales.MAIN, offer, 222,
            renew_user_id=user["id"], now=NOW)
        self.assertEqual(again["enabled"], 1)
        conn.commit()
        conn.close()


class PerUserMonthTest(Round87Base):
    FORM = {"title_fa": "ماهانه", "plan": "gaming",
            "billing_mode": "manual", "billing_mode_ui": "1",
            "duration_months": "2", "duration_days": "0",
            "traffic_cap_gb": "100", "max_users": "10",
            "max_clients": "1", "enabled": "1",
            "allowed_plans": "gaming"}

    def test_parse_derives_price_and_validates(self):
        values, error = dns_sales.parse_offer_form(
            dict(self.FORM, price_per_user_month="3000"),
            "main", "reseller")
        self.assertIsNone(error)
        self.assertEqual(values["price"], 60000)
        self.assertEqual(values["price_per_user_month"], 3000)
        # Matching explicit price is fine; differing is not.
        values, error = dns_sales.parse_offer_form(
            dict(self.FORM, price="60000",
                 price_per_user_month="3000"),
            "main", "reseller")
        self.assertIsNone(error)
        for bad in (
                dict(self.FORM, price="999",
                     price_per_user_month="3000"),
                dict(self.FORM, price_per_user_month="3000",
                     max_users="0"),
                dict(self.FORM, price_per_user_month="3000",
                     duration_months="0", duration_days="30"),
                dict(self.FORM, price="1000",
                     price_per_user_month="3000",
                     billing_mode="payg"),
                dict(self.FORM, price_per_user_month="-5"),
                dict(self.FORM,
                     price_per_user_month="1000000000000",
                     max_users="1000000",
                     duration_months="1")):
            values, error = dns_sales.parse_offer_form(
                bad, "main", "reseller")
            self.assertEqual(error, "price_per_user_month", bad)
        # DNS plans cannot carry the rate either.
        values, error = dns_sales.parse_offer_form(
            {"plan": "gaming", "price": "1000",
             "duration_months": "1", "traffic_cap_gb": "0",
             "max_users": "10", "enabled": "1",
             "price_per_user_month": "100"},
            "main", "dns")
        self.assertEqual(error, "price_per_user_month")
        # Legacy fixed-price manual product: untouched.
        values, error = dns_sales.parse_offer_form(
            dict(self.FORM, price="45000"), "main", "reseller")
        self.assertIsNone(error)
        self.assertEqual(values["price"], 45000)
        self.assertEqual(values["price_per_user_month"], 0)

    def test_save_offer_price_and_summary(self):
        conn = self.conn()
        values, error = dns_sales.parse_offer_form(
            dict(self.FORM, price_per_user_month="3000"),
            "main", "reseller", conn=conn)
        self.assertIsNone(error)
        offer_id = dns_sales.save_offer(conn, values, now=NOW)
        conn.commit()
        offer = dns_sales.get_offer(conn, offer_id)
        self.assertEqual(offer["price"], 60000)
        self.assertEqual(offer["price_per_user_month"], 3000)
        self.assertEqual(dns_sales.offer_price(conn, offer),
                         60000)
        summary = dns_sales.offer_summary(
            offer, "fa", price=dns_sales.offer_price(conn, offer))
        self.assertIn("هر کاربر در ماه", summary)
        # Offer form carries the rate field with its value.
        html = dns_sales._offer_fields("fa", offer, "reseller")
        self.assertIn('name="price_per_user_month"', html)
        self.assertIn('value="3000"', html)
        conn.close()

    def test_rest_documented_body_and_patch_rederive(self):
        auth = self.auth()
        # The documented Go body: no price at all.
        resp = self.client.post_json("/api/v1/plans", {
            "kind": "reseller", "billing_mode": "manual",
            "duration_months": 1, "max_users": 50,
            "traffic_cap_gb": 100,
            "price_per_user_month": 2000}, headers=auth)
        self.assertEqual(resp["status"], 201, resp["body"])
        plan = json.loads(resp["body"])["data"]["plan"]
        self.assertEqual(plan["price"], 100000)
        self.assertEqual(plan["price_per_user_month"], 2000)
        # Rate-only PATCH re-derives instead of failing the
        # stored-price match.
        resp = self.client.request(
            "PATCH", "/api/v1/plans/" + plan["id"],
            json_body={"price_per_user_month": 4000},
            headers=auth)
        self.assertEqual(resp["status"], 200, resp["body"])
        plan = json.loads(resp["body"])["data"]["plan"]
        self.assertEqual(plan["price"], 200000)
        self.assertEqual(plan["price_per_user_month"], 4000)
        # Cap-only PATCH re-derives too.
        resp = self.client.request(
            "PATCH", "/api/v1/plans/" + plan["id"],
            json_body={"max_users": 10}, headers=auth)
        self.assertEqual(resp["status"], 200, resp["body"])
        plan = json.loads(resp["body"])["data"]["plan"]
        self.assertEqual(plan["price"], 40000)
        # Explicit differing price with a rate is rejected.
        resp = self.client.request(
            "PATCH", "/api/v1/plans/" + plan["id"],
            json_body={"price": 999}, headers=auth)
        self.assertEqual(resp["status"], 400, resp["body"])
        # GET round-trips the rate.
        resp = self.client.request(
            "GET", "/api/v1/plans/" + plan["id"], headers=auth)
        plan = json.loads(resp["body"])["data"]["plan"]
        self.assertEqual(plan["price_per_user_month"], 4000)
        self.assertEqual(plan["price"], 40000)

    def test_bot_wizard_monthly_product(self):
        self.bot.process_update(cb(
            999, "ds:adm:offernew:reseller:manual_monthly",
            username="admin"))
        for text in ("ماهانه", "3000", "2", "10", "100"):
            self.bot.process_update(
                msg(999, text, username="admin"))
        rows = self.db("SELECT * FROM sales_offers "
                       "WHERE kind='reseller'")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["billing_mode"], "manual")
        self.assertEqual(rows[0]["price_per_user_month"], 3000)
        self.assertEqual(rows[0]["price"], 60000)
        self.assertEqual(rows[0]["max_users"], 10)
        self.assertEqual(rows[0]["duration_months"], 2)

    def test_extra_admin_cannot_finish_rate_step(self):
        self.add_extra_admin()
        self.set_session(555, "offer_new_rate", {
            "kind": "reseller",
            "billing_mode": "manual_monthly", "title": "ماهانه"})
        self.bot.process_update(msg(555, "3000", username="extra"))
        self.assertEqual(self.session_count(), 0)
        self.assertEqual(
            self.db("SELECT * FROM sales_offers"), [])

    def test_web_offer_form_monthly_product(self):
        resp = self.client.post_form("/admin/sales/offers/new", {
            "kind": "reseller", "title_fa": "ماهانه",
            "plan": "gaming", "billing_mode": "manual",
            "billing_mode_ui": "1", "price": "",
            "price_per_user_month": "3000",
            "duration_months": "2", "duration_days": "0",
            "traffic_cap_gb": "100", "max_users": "10",
            "max_clients": "1", "enabled": "1",
            "allowed_plans": "gaming"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        rows = self.db("SELECT * FROM sales_offers "
                       "WHERE kind='reseller'")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["price"], 60000)
        self.assertEqual(rows[0]["price_per_user_month"], 3000)
        # The plans page renders the rate field for editing.
        resp = self.client.get("/admin/sales?tab=plans")
        self.assertEqual(resp["status"], 200)
        self.assertIn('name="price_per_user_month"',
                      resp["body"])

    def test_backup_round_trip_keeps_rate(self):
        conn = self.conn()
        values, error = dns_sales.parse_offer_form(
            dict(self.FORM, price_per_user_month="3000"),
            "main", "reseller", conn=conn)
        self.assertIsNone(error)
        dns_sales.save_offer(conn, values, now=NOW)
        conn.commit()
        payload = dns_sales.export_bot_settings(
            self.panel_app, conn, "main")
        dns_sales.import_bot_settings(
            self.panel_app, conn, "main", payload)
        conn.commit()
        rows = conn.execute(
            "SELECT * FROM sales_offers "
            "WHERE kind='reseller'").fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["price_per_user_month"], 3000)
        self.assertEqual(rows[0]["price"], 60000)
        conn.close()

    def test_miniapp_product_carries_rate(self):
        conn = self.conn()
        values, error = dns_sales.parse_offer_form(
            dict(self.FORM, price_per_user_month="3000"),
            "main", "reseller", conn=conn)
        self.assertIsNone(error)
        dns_sales.save_offer(conn, values, now=NOW)
        conn.commit()
        conn.close()
        resp = self.client.post_json("/miniapp/api/auth", {
            "scope": "main",
            "init_data": init_data(
                "123:main-token", 111, clock=self.clock[0])})
        self.assertEqual(resp["status"], 200, resp["body"])
        body = json.loads(resp["body"])
        headers = {"Authorization": "Bearer " + body["session"],
                   "X-CSRF-Token": body["csrf"]}
        resp = self.client.post_json(
            "/miniapp/api/rules/accept?scope=main", {},
            headers=headers)
        self.assertEqual(resp["status"], 200, resp["body"])
        resp = self.client.request(
            "GET", "/miniapp/api/bootstrap?scope=main",
            headers=headers)
        self.assertEqual(resp["status"], 200, resp["body"])
        data = json.loads(resp["body"])
        products = data["panel"]["products"]
        self.assertEqual(len(products), 1)
        self.assertEqual(products[0]["price"], 60000)
        self.assertEqual(products[0]["price_per_user_month"],
                         3000)


class PanelSectionTomanTest(Round87Base):
    def test_no_double_toman(self):
        conn = self.conn()
        settings = dns_sales.settings_for(self.panel_app, conn,
                                         "main")
        self.bot.show_admin_section(
            conn, settings, "123:main-token", 999, "fa", "panel")
        conn.close()
        text = "\n".join(self.sent_texts())
        self.assertIn("پنل نمایندگی", text)
        self.assertNotIn("تومان تومان", text)


if __name__ == "__main__":
    unittest.main()
