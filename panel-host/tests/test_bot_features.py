# -*- coding: utf-8 -*-
"""Wallet, discount, referral and support-ticket bot flows."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
from test_dns_sales import DnsSalesTest, msg, cb, photo_msg  # noqa: E402


class BotFeaturesTest(DnsSalesTest):
    def main_bot(self):
        self.enable_main_sales()
        return dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)

    def test_wallet_charge_then_buy_from_balance(self):
        bot = self.main_bot()
        offer_id = self.add_offer("main", price=100000)
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:wallet"))
        bot.process_update(cb(111, "ds:charge:100000"))
        bot.process_update(cb(111, "ds:pay:card"))
        bot.process_update(photo_msg(111))
        order = self.db("SELECT * FROM sales_orders")[0]
        self.assertEqual(order["kind"], "wallet")
        bot.process_update(cb(999, "ds:adm:ok:" + order["id"],
                              username="admin"))
        conn = self.conn()
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 111), 100000)
        conn.close()
        # Buy with balance: no receipt, instant delivery.
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        bot.process_update(cb(111, "ds:pay:wallet"))
        self.assertEqual(len(self.db("SELECT * FROM node_users")), 1)
        conn = self.conn()
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 111), 0)
        conn.close()
        approved = self.db(
            "SELECT * FROM sales_orders WHERE status='approved'")
        self.assertEqual(len(approved), 2)

    def test_discount_code_applies_and_counts_once(self):
        bot = self.main_bot()
        offer_id = self.add_offer("main", price=100000)
        conn = self.conn()
        conn.execute(
            "INSERT INTO sales_discounts(id,owner,code,percent,"
            "amount,max_uses,enabled,created_at) VALUES"
            "('d1','main','OFF20',20,0,1,1,?)", (self.clock[0],))
        conn.commit()
        conn.close()
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        bot.process_update(cb(111, "ds:discount"))
        bot.process_update(msg(111, "off20"))
        bot.process_update(cb(111, "ds:pay:card"))
        bot.process_update(photo_msg(111))
        order = self.db("SELECT * FROM sales_orders")[0]
        self.assertEqual(order["price"], 80000)
        self.assertEqual(order["discount_code"], "OFF20")
        bot.process_update(cb(999, "ds:adm:ok:" + order["id"],
                              username="admin"))
        self.assertEqual(
            self.db("SELECT used_count FROM sales_discounts")[0]
            ["used_count"], 1)
        # Exhausted code no longer validates.
        conn = self.conn()
        self.assertIsNone(dns_sales.find_discount(
            conn, "main", "OFF20", now=self.clock[0]))
        conn.close()

    def test_referral_commission_credits_referrer(self):
        bot = self.main_bot()
        offer_id = self.add_offer("main", price=100000)
        conn = self.conn()
        master.set_setting(conn, "dns_sales_referral_percent", "10")
        conn.commit()
        conn.close()
        bot.process_update(msg(111, "/start"))
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(msg(222, "/start ref_111"))
        bot.process_update(cb(222, "ds:rules:accept"))
        bot.process_update(cb(222, "ds:offer:" + offer_id))
        bot.process_update(photo_msg(222))
        order = self.db("SELECT * FROM sales_orders")[0]
        bot.process_update(cb(999, "ds:adm:ok:" + order["id"],
                              username="admin"))
        conn = self.conn()
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 111), 10000)
        conn.close()
        bot.process_update(cb(111, "ds:referral"))
        self.assertTrue(any("زیرمجموعه" in t
                            for t in self.sent_texts()))

    def test_support_ticket_and_admin_reply(self):
        bot = self.main_bot()
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:support"))
        bot.process_update(msg(111, "سلام، وصل نمی‌شم"))
        self.assertTrue(any("تیکت پشتیبانی" in t
                            for t in self.sent_texts()))
        bot.process_update(cb(999, "ds:adm:reply:111",
                              username="admin"))
        bot.process_update(msg(999, "سلام، DNS را دوباره ثبت کنید",
                               username="admin"))
        self.assertTrue(any("پاسخ پشتیبانی" in t
                            for t in self.sent_texts()))


if __name__ == "__main__":
    unittest.main()
