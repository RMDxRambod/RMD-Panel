# -*- coding: utf-8 -*-
"""Round 85 host regressions: PAYG panel discount floor,
continue-payment order lifetime, reseller own-theme activate
under an admin allowlist."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import miniapp  # noqa: E402
import test_dns_sales  # noqa: E402
from test_miniapp import init_data  # noqa: E402
from test_panel_host import Client  # noqa: E402
from test_round80_roles_brand import Round80Base  # noqa: E402

NOW = 1_800_000_000


class Round85Base(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name, getattr(
                test_dns_sales.DnsSalesTest, name).__get__(self))
        test_dns_sales.DnsSalesTest.setUp(self)


class PaygDiscountFloorTest(Round85Base):
    def _setup_offer(self, price=100000, billing_mode="payg"):
        self.enable_main_sales()
        offer_id = self.add_offer(
            "main", kind="reseller", price=price, months=1,
            max_users=10)
        conn = self.conn()
        master.set_setting(
            conn, "dns_sales_panel_min_balance", "50000")
        conn.execute(
            "UPDATE sales_offers SET billing_mode=? WHERE id=?",
            (billing_mode, offer_id))
        conn.execute(
            "INSERT INTO sales_discounts(id,owner,code,percent,"
            "amount,max_uses,used_count,enabled,created_at) "
            "VALUES('d1','main','SAVE100',100,0,0,0,1,?)",
            (NOW,))
        conn.commit()
        return offer_id, conn

    def test_bot_coupon_capped_at_min_balance(self):
        offer_id, conn = self._setup_offer()
        bot = dns_sales.DnsSalesBot(self.panel_app, "main")
        settings = dns_sales.settings_for(
            self.panel_app, conn, "main")
        off, code = bot._effective_off(
            conn, {"offer_id": offer_id,
                   "discount_code": "SAVE100"}, settings, 222)
        self.assertEqual((off, code), (50000, "SAVE100"))
        amount, _offer = bot._pay_amount(
            conn, {"offer_id": offer_id,
                   "discount_code": "SAVE100"}, settings, 222)
        self.assertEqual(amount, 50000)
        conn.close()

    def test_miniapp_coupon_capped_at_min_balance(self):
        offer_id, conn = self._setup_offer()
        app = miniapp.MiniApp(self.panel_app, "main")
        settings = dns_sales.settings_for(
            self.panel_app, conn, "main")
        offer = dns_sales.get_offer(conn, offer_id)
        amount, off, code = app._amount_off(
            conn, settings, {"id": 333}, offer, "SAVE100")
        self.assertEqual((amount, off, code),
                         (50000, 50000, "SAVE100"))
        conn.close()

    def test_at_floor_coupon_not_consumed(self):
        offer_id, conn = self._setup_offer(price=50000)
        bot = dns_sales.DnsSalesBot(self.panel_app, "main")
        settings = dns_sales.settings_for(
            self.panel_app, conn, "main")
        off, code = bot._effective_off(
            conn, {"offer_id": offer_id,
                   "discount_code": "SAVE100"}, settings, 222)
        self.assertEqual((off, code), (0, ""))
        conn.close()

    def test_manual_product_keeps_full_discount(self):
        offer_id, conn = self._setup_offer(
            billing_mode="manual")
        bot = dns_sales.DnsSalesBot(self.panel_app, "main")
        settings = dns_sales.settings_for(
            self.panel_app, conn, "main")
        off, code = bot._effective_off(
            conn, {"offer_id": offer_id,
                   "discount_code": "SAVE100"}, settings, 222)
        self.assertEqual((off, code), (100000, "SAVE100"))
        conn.close()


class ContinuePaymentLifetimeTest(Round85Base):
    def setUp(self):
        super().setUp()
        self.enable_main_sales()
        self.offer_id = self.add_offer("main", price=100000)
        conn = self.conn()
        config = {"zarinpal": {"enabled": True,
                               "merchant_id": "m1"}}
        master.set_setting(
            conn, "dns_sales_gateways_enc",
            dns_sales.dump_gateway_config(self.panel_app, config))
        conn.commit()
        conn.close()
        self.mint_calls = []

        def fake(*args, **kwargs):
            self.mint_calls.append(args)
            return 200, {"data": {"authority": "A1", "code": 100}}
        self.panel_app.cfg["gateway_http"] = fake
        self.client.app.panel_app.cfg["gateway_http"] = fake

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

    def test_stale_gateway_order_cannot_continue(self):
        conn = self.conn()
        offer = dns_sales.get_offer(conn, self.offer_id)
        order = dns_sales.create_order(
            conn, "main", offer, 111, "buyer",
            payment_method="gateway:zarinpal",
            now=NOW - dns_sales.GATEWAY_ORDER_TTL - 60)
        conn.commit()
        conn.close()
        headers = self.mini_session(111)
        resp = self.client.request(
            "GET", "/miniapp/api/bootstrap?scope=main",
            headers=headers)
        data = json.loads(resp["body"])
        mine = [o for o in data["orders"]
                if o["id"] == order["id"]][0]
        self.assertFalse(mine["can_continue_payment"])
        resp = self.client.post_json(
            "/miniapp/api/orders/continue-payment?scope=main",
            {"order_id": order["id"],
             "idempotency_key": "stale-1"}, headers=headers)
        self.assertNotEqual(resp["status"], 200, resp["body"])
        self.assertEqual(self.mint_calls, [])
        row = self.db("SELECT * FROM sales_orders WHERE id=?",
                      (order["id"],))[0]
        self.assertEqual(row["status"], "rejected")
        self.assertEqual(row["decided_by"], "expired")

    def test_stale_awaiting_order_expires_and_refunds(self):
        conn = self.conn()
        offer = dns_sales.get_offer(conn, self.offer_id)
        order = dns_sales.create_order(
            conn, "main", offer, 111, "buyer",
            payment_method="gateway:zarinpal",
            now=NOW - dns_sales.GATEWAY_ORDER_TTL - 60)
        conn.execute(
            "UPDATE sales_orders SET status='awaiting_payment' "
            "WHERE id=?", (order["id"],))
        conn.commit()
        done = dns_sales.release_expired_discount_reservations(
            conn, now=NOW)
        conn.commit()
        conn.close()
        self.assertEqual(done, 1)
        row = self.db("SELECT * FROM sales_orders WHERE id=?",
                      (order["id"],))[0]
        self.assertEqual(row["status"], "rejected")


class OwnThemeActivateTest(Round80Base):
    def test_own_theme_activates_under_allowlist(self):
        rid = self.make_reseller()
        self.execute(
            "INSERT INTO sub_themes(id,owner_type,reseller_id,"
            "name,html,created_at) VALUES('own1','reseller',?,"
            "'Mine','<html><body>{{username}}</body></html>',?)",
            (rid, NOW))
        self.execute(
            "UPDATE resellers SET allowed_theme_ids=? WHERE id=?",
            (json.dumps(["builtin:liquid-glass-dark"]), rid))
        rc = Client(self.client.app)
        rc.get("/reseller/login")
        resp = rc.post_form(
            "/reseller/login",
            {"username": "shop1", "password": "Reseller-Pass-1"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        # A shared builtin outside the allowlist stays blocked.
        resp = rc.post_form(
            "/reseller/themes/builtin/liquid-glass-light/activate",
            {})
        self.assertEqual(resp["status"], 400, resp["body"][:300])
        # The reseller's own imported theme activates and renders.
        resp = rc.post_form("/reseller/themes/own1/activate", {})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        row = self.db(
            "SELECT active_theme_id FROM resellers WHERE id=?",
            (rid,))[0]
        self.assertEqual(row["active_theme_id"], "own1")
        conn = self.conn()
        reseller = master.get_reseller(conn, rid)
        self.assertEqual(
            master.active_theme_id(conn, reseller), "own1")
        conn.close()


if __name__ == "__main__":
    unittest.main()
