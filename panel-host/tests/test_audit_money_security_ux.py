# -*- coding: utf-8 -*-
"""Fresh real-user audit regressions: money / security / UX.

Covers the configured login lockout actually governing sign-in,
gift-code max_uses under concurrency, referral commission
idempotency/cap, CubePay signed-callback amount, mini-app amount
parsing, manual wallet adjustment honesty, and CSV formula
escaping in the sales export.
"""

import hashlib
import hmac
import os
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import gateways as gw  # noqa: E402
import miniapp  # noqa: E402
from test_dns_sales import DnsSalesTest  # noqa: E402
from test_panel_host import ADMIN_PASSWORD  # noqa: E402


class AuditTest(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name,
                    getattr(DnsSalesTest, name).__get__(self))
        DnsSalesTest.setUp(self)

    def add_bot_user(self, scope, uid, balance=0, referrer=""):
        conn = self.conn()
        conn.execute(
            "INSERT OR REPLACE INTO sales_bot_users(scope,"
            "telegram_user_id,username,lang,balance,referrer_id,"
            "first_seen_at,updated_at) VALUES(?,?,'u','fa',?,?,?,?)",
            (scope, str(uid), balance, referrer, self.clock[0],
             self.clock[0]))
        conn.commit()
        conn.close()

    # -- login lockout ---------------------------------------------
    def test_configured_lockout_governs_admin_login(self):
        conn = self.conn()
        master.set_setting(conn, "lockout_max_failures", "2")
        master.set_setting(conn, "lockout_window_minutes", "10")
        master.set_setting(conn, "lockout_minutes", "15")
        conn.commit()
        conn.close()
        self.client.cookies.pop("wpd_session", None)
        self.client.get("/login")
        for _ in range(2):
            resp = self.client.post_form(
                "/login", {"username": "admin",
                           "password": "wrong-password"})
            self.assertEqual(resp["status"], 401)
        # Even the correct password is locked out now (the old
        # hardcoded 10-failure limit would have let it through).
        resp = self.client.post_form(
            "/login", {"username": "admin",
                       "password": ADMIN_PASSWORD})
        self.assertEqual(resp["status"], 429)
        # After the configured lock duration it opens again.
        self.clock[0] += 15 * 60 + 1
        resp = self.client.post_form(
            "/login", {"username": "admin",
                       "password": ADMIN_PASSWORD})
        self.assertEqual(resp["status"], 302)

    def test_successful_login_clears_failure_streak(self):
        conn = self.conn()
        master.set_setting(conn, "lockout_max_failures", "3")
        conn.commit()
        conn.close()
        self.client.cookies.pop("wpd_session", None)
        self.client.get("/login")
        for _ in range(2):
            self.client.post_form(
                "/login", {"username": "admin",
                           "password": "wrong-password"})
        resp = self.client.post_form(
            "/login", {"username": "admin",
                       "password": ADMIN_PASSWORD})
        self.assertEqual(resp["status"], 302)
        self.client.post_form("/logout", {})
        self.client.get("/login")
        # One new mistake must not combine with the cleared
        # streak into a lockout.
        resp = self.client.post_form(
            "/login", {"username": "admin",
                       "password": "wrong-password"})
        self.assertEqual(resp["status"], 401)
        resp = self.client.post_form(
            "/login", {"username": "admin",
                       "password": ADMIN_PASSWORD})
        self.assertEqual(resp["status"], 302)

    def test_lockout_duration_outlasts_counting_window(self):
        conn = self.conn()
        master.set_setting(conn, "lockout_max_failures", "2")
        master.set_setting(conn, "lockout_window_minutes", "10")
        master.set_setting(conn, "lockout_minutes", "60")
        for _ in range(2):
            self.panel_app.record_attempt(
                conn, "login", "203.0.113.9", False)
        conn.commit()
        # 30 minutes later the failures left the 10-minute
        # counting window, but the 60-minute lock still holds.
        self.clock[0] += 30 * 60
        self.assertGreater(self.panel_app.lockout_retry_after(
            conn, [("login", "203.0.113.9", "")]), 0)
        self.clock[0] += 31 * 60
        self.assertEqual(self.panel_app.lockout_retry_after(
            conn, [("login", "203.0.113.9", "")]), 0)
        conn.close()

    # -- gift codes --------------------------------------------------
    def test_gift_code_max_uses_under_concurrency(self):
        self.add_bot_user("main", "111")
        self.add_bot_user("main", "222")
        conn = self.conn()
        conn.execute(
            "INSERT INTO sales_gift_codes(id,owner,code,amount,"
            "max_uses,used_count,enabled,created_at) "
            "VALUES('g1','main','GIFT',50000,1,0,1,?)",
            (self.clock[0],))
        conn.commit()
        conn.close()
        results = []

        def redeem(uid):
            c = self.conn()
            try:
                results.append(dns_sales.redeem_gift_code(
                    c, "main", "GIFT", uid, now=self.clock[0]))
                c.commit()
            except dns_sales.ProvisionError:
                c.rollback()
                results.append(0)
            finally:
                c.close()

        threads = [threading.Thread(target=redeem, args=(uid,))
                   for uid in ("111", "222")]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sorted(results), [0, 50000])
        rows = self.db("SELECT used_count FROM sales_gift_codes")
        self.assertEqual(rows[0]["used_count"], 1)
        total = self.db(
            "SELECT COALESCE(SUM(balance),0) AS s "
            "FROM sales_bot_users")[0]["s"]
        self.assertEqual(total, 50000)

    def test_gift_failed_credit_does_not_burn_code(self):
        conn = self.conn()
        conn.execute(
            "INSERT INTO sales_gift_codes(id,owner,code,amount,"
            "max_uses,used_count,enabled,created_at) "
            "VALUES('g1','main','GIFT',50000,1,0,1,?)",
            (self.clock[0],))
        conn.commit()
        # No wallet row for 999 yet: credit fails, code survives.
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.redeem_gift_code(
                conn, "main", "GIFT", "999", now=self.clock[0])
        conn.commit()
        self.assertEqual(self.db(
            "SELECT used_count FROM sales_gift_codes"
        )[0]["used_count"], 0)
        self.add_bot_user("main", "999")
        amount = dns_sales.redeem_gift_code(
            conn, "main", "GIFT", "999", now=self.clock[0])
        conn.commit()
        conn.close()
        self.assertEqual(amount, 50000)

    # -- referral commission -----------------------------------------
    def test_referral_commission_idempotent_and_capped(self):
        rid = self.make_reseller(username="refcap")
        conn = self.conn()
        conn.execute(
            "UPDATE resellers SET bot_referral_percent=150 "
            "WHERE id=?", (rid,))
        conn.commit()
        self.add_bot_user(rid, "111", referrer="222")
        self.add_bot_user(rid, "222")
        order = {"id": "ord-ref", "kind": "dns", "price": 100000,
                 "owner": rid, "telegram_user_id": "111"}
        first = dns_sales.apply_referral_commission(
            self.panel_app, conn, order)
        conn.commit()
        second = dns_sales.apply_referral_commission(
            self.panel_app, conn, order)
        conn.commit()
        # Capped at the order price, and never credited twice.
        self.assertEqual(first, 100000)
        self.assertEqual(second, 0)
        self.assertEqual(
            dns_sales.wallet_balance(conn, rid, "222"), 100000)
        conn.close()

    # -- gateways / amounts -------------------------------------------
    def test_cubepay_signed_callback_amount_must_cover_order(self):
        cfg = {"api_key": "k"}
        order = {"id": "ord1", "gateway_ref": "au1"}

        def verify(amount):
            sig = hmac.new(
                b"k", ("ord1|paid|%s" % amount).encode(),
                hashlib.sha256).hexdigest()
            return gw.verify_payment(
                "cubepay", cfg, 100000, order,
                {"authority": "crypto", "order_id": "ord1",
                 "status": "paid", "amount": amount, "sig": sig,
                 "payment_id": "pay1"},
                http=lambda *a, **k: (200, {}))

        self.assertFalse(verify(5)[0])
        self.assertTrue(verify(100000)[0])

    def test_miniapp_amount_never_mangles(self):
        self.assertEqual(miniapp._amount(50000), 50000)
        self.assertEqual(miniapp._amount(50000.0), 50000)
        self.assertEqual(miniapp._amount("50,000"), 50000)
        self.assertEqual(miniapp._amount("۵۰٬۰۰۰"), 50000)
        for bad in (50000.5, -5000, "50.5", "-5000", True, None,
                    "abc", ""):
            self.assertEqual(miniapp._amount(bad), 0, bad)
        self.assertEqual(miniapp._amount(1e9), 1000000000)

    # -- manual wallet adjustment --------------------------------------
    def test_wallet_adjust_grouped_persian_and_honest_failure(self):
        self.add_bot_user("main", "111", balance=1000)
        conn = self.conn()
        self.assertTrue(dns_sales.handle_wallet_adjust(
            self.panel_app, conn, "main",
            {"wallet_user_id": "111", "wallet_amount": "50,000"}))
        self.assertTrue(dns_sales.handle_wallet_adjust(
            self.panel_app, conn, "main",
            {"wallet_user_id": "111",
             "wallet_amount": "-۱۰٬۰۰۰"}))
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", "111"), 41000)
        # Decimal text is rejected, not mangled into 505.
        self.assertFalse(dns_sales.handle_wallet_adjust(
            self.panel_app, conn, "main",
            {"wallet_user_id": "111", "wallet_amount": "50.5"}))
        conn.close()
        # Panel POST: a debit beyond the balance reports an error
        # and writes no admin-log entry claiming an adjustment.
        resp = self.client.post_form("/admin/sales", {
            "wallet_form": "1", "wallet_user_id": "111",
            "wallet_amount": "-999999"})
        location = dict(resp["headers"]).get("Location", "")
        self.assertIn("err=", location)
        self.assertEqual(self.db(
            "SELECT COUNT(*) AS c FROM sales_admin_log "
            "WHERE action='wallet_adjust'")[0]["c"], 0)
        self.assertEqual(self.db(
            "SELECT balance FROM sales_bot_users WHERE "
            "telegram_user_id='111'")[0]["balance"], 41000)

    # -- CSV export ------------------------------------------------------
    def test_sales_csv_neutralises_formula_cells(self):
        conn = self.conn()
        conn.execute(
            "INSERT INTO sales_orders(id,owner,kind,offer_title,"
            "telegram_user_id,telegram_username,price,status,"
            "created_at,updated_at) VALUES('o9','main','dns',"
            "'=2+5','111','=cmd',100,'approved',?,?)",
            (self.clock[0], self.clock[0]))
        conn.commit()
        text = dns_sales.orders_csv(conn, "main").decode("utf-8")
        conn.close()
        self.assertIn("'=2+5", text)
        self.assertIn("'=cmd", text)
        self.assertNotIn(",=2+5", text)


if __name__ == "__main__":
    unittest.main()
