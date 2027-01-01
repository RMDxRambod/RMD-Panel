# -*- coding: utf-8 -*-
"""Round 82 host regressions: operator dashboard money,
coupon tie vs campaign/first-buy, extend never shortens,
stock on receipt resubmit."""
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
from test_round80_roles_brand import Round80Base  # noqa: E402

NOW = 1_800_000_000


class Round82Base(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name, getattr(
                test_dns_sales.DnsSalesTest, name).__get__(self))
        test_dns_sales.DnsSalesTest.setUp(self)


class OperatorDashboardTest(Round80Base):
    def test_operator_sees_no_revenue_or_orders(self):
        self.execute(
            "INSERT INTO sales_orders(id,owner,kind,price,status,"
            "telegram_username,created_at,updated_at) VALUES"
            "('o1','main','dns',111111,'approved','buyerx',?,?)",
            (NOW, NOW))
        operator = self.make_admin("runner", "operator")
        body = operator.get("/admin/dashboard")["body"]
        self.assertNotIn("111,111", body)
        self.assertNotIn("buyerx", body)
        admin_body = self.client.get("/admin/dashboard")["body"]
        self.assertIn("111,111", admin_body)


class CouponTieTest(Round82Base):
    def test_bot_tie_campaign_and_first_buy(self):
        self.enable_main_sales()
        offer_id = self.add_offer("main", price=100000)
        conn = self.conn()
        conn.execute(
            "INSERT INTO sales_discounts(id,owner,code,percent,"
            "amount,max_uses,used_count,enabled,created_at) "
            "VALUES('d1','main','SAVE10',10,0,0,0,1,?)", (NOW,))
        conn.commit()
        bot = dns_sales.DnsSalesBot(self.panel_app, "main")
        data = {"offer_id": offer_id, "discount_code": "SAVE10"}
        settings = dns_sales.settings_for(
            self.panel_app, conn, "main")
        settings["config"] = dict(settings.get("config") or {})
        settings["config"]["campaign"] = {
            "enabled": True, "percent": 10}
        off, code = bot._effective_off(conn, data, settings, 222)
        self.assertEqual((off, code), (10000, ""))
        settings["config"]["campaign"] = {}
        settings["config"]["first_buy_percent"] = 10
        off, code = bot._effective_off(conn, data, settings, 222)
        self.assertEqual(off, 10000)
        self.assertEqual(code, dns_sales.FIRST_BUY_CODE)
        conn.close()

    def test_miniapp_first_buy_tie(self):
        self.enable_main_sales()
        offer_id = self.add_offer("main", price=100000)
        conn = self.conn()
        conn.execute(
            "INSERT INTO sales_discounts(id,owner,code,percent,"
            "amount,max_uses,used_count,enabled,created_at) "
            "VALUES('d1','main','SAVE10',10,0,0,0,1,?)", (NOW,))
        conn.commit()
        app = miniapp.MiniApp(self.panel_app, "main")
        settings = dns_sales.settings_for(
            self.panel_app, conn, "main")
        settings["config"] = dict(settings.get("config") or {})
        settings["config"]["first_buy_percent"] = 10
        offer = dns_sales.get_offer(conn, offer_id)
        _amount, off, used = app._amount_off(
            conn, settings, {"id": 333}, offer, "SAVE10")
        self.assertEqual(off, 10000)
        self.assertEqual(used, dns_sales.FIRST_BUY_CODE)
        conn.close()


class ExtendNeverShortensTest(Round82Base):
    def test_bulk_extend_below_cap_is_noop(self):
        rid = self.make_reseller()
        conn = self.conn()
        conn.execute(
            "UPDATE resellers SET panel_offer_expires_at=? "
            "WHERE id=?", (NOW + 86400, rid))
        master.ensure_reseller_wallet(
            conn, rid, mode="manual", now=NOW)
        conn.execute(
            "INSERT INTO node_users(id,node_id,username,"
            "reseller_id,expires_at,enabled,created_at,"
            "updated_at) VALUES('u1','node1','buyer1',?,?,1,"
            "?,?)", (rid, NOW + 100 * 86400, NOW, NOW))
        conn.commit()
        count = dns_sales.bulk_extend_dns(conn, rid, 30, now=NOW)
        conn.commit()
        conn.close()
        self.assertEqual(count, 0)
        self.assertEqual(self.db(
            "SELECT expires_at FROM node_users WHERE id='u1'"
        )[0]["expires_at"], NOW + 100 * 86400)


class StockResubmitTest(Round82Base):
    def test_resubmit_blocked_when_stock_filled(self):
        self.enable_main_sales()
        offer_id = self.add_offer("main", price=100000)
        conn = self.conn()
        conn.execute(
            "UPDATE sales_offers SET stock_limit=1 WHERE id=?",
            (offer_id,))
        conn.commit()
        offer = dns_sales.get_offer(conn, offer_id)
        first = dns_sales.create_order(
            conn, "main", offer, 111, "a",
            receipt_file_id="r1", receipt_kind="photo", now=NOW)
        conn.commit()
        dns_sales.reject_order(conn, first["id"], "admin", now=NOW)
        conn.commit()
        second = dns_sales.create_order(
            conn, "main", offer, 222, "b",
            receipt_file_id="r2", receipt_kind="photo", now=NOW)
        conn.commit()
        self.assertFalse(dns_sales.resubmit_receipt(
            conn, first["id"], 111, receipt_file_id="r3",
            receipt_kind="photo", now=NOW))
        conn.rollback()
        self.assertEqual(self.db(
            "SELECT status FROM sales_orders WHERE id=?",
            (first["id"],))[0]["status"], "rejected")
        conn.close()


if __name__ == "__main__":
    unittest.main()
