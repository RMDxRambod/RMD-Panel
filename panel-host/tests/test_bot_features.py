# -*- coding: utf-8 -*-
"""Wallet, discount, referral and support-ticket bot flows."""

import os
import sys
import threading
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
        bot.process_update(cb(999, "ds:adm:okc:" + order["id"],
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
        bot.process_update(cb(999, "ds:adm:okc:" + order["id"],
                              username="admin"))
        self.assertEqual(
            self.db("SELECT used_count FROM sales_discounts")[0]
            ["used_count"], 1)
        # Exhausted code no longer validates.
        conn = self.conn()
        self.assertIsNone(dns_sales.find_discount(
            conn, "main", "OFF20", now=self.clock[0]))
        conn.close()

    def test_discount_pending_reservation_reject_and_expiry(self):
        self.main_bot()
        offer_id = self.add_offer("main", price=100000)
        conn = self.conn()
        conn.execute(
            "INSERT INTO sales_discounts(id,owner,code,percent,"
            "amount,max_uses,enabled,created_at) VALUES"
            "('d1','main','OFF20',20,0,1,1,?),"
            "('d2','main','EXP10',10,0,1,1,?)",
            (self.clock[0], self.clock[0]))
        conn.commit()
        offer = dns_sales.get_offer(conn, offer_id)

        def used(code):
            return conn.execute(
                "SELECT used_count FROM sales_discounts "
                "WHERE code=?", (code,)).fetchone()[0]

        # A pending order reserves the only use immediately.
        order = dns_sales.create_order(
            conn, "main", offer, 111, "buyer",
            receipt_kind="text", receipt_text="receipt",
            now=self.clock[0], price=80000, payment_method="card",
            discount_code="OFF20", discount_off=20000)
        conn.commit()
        self.assertEqual(order["discount_reserved"], 1)
        self.assertEqual(used("OFF20"), 1)
        self.assertIsNone(dns_sales.find_discount(
            conn, "main", "OFF20", now=self.clock[0]))
        # max_uses cannot be bypassed by a second pending order.
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.create_order(
                conn, "main", offer, 222, "buyer2",
                receipt_kind="text", receipt_text="receipt",
                now=self.clock[0], price=80000,
                payment_method="card", discount_code="OFF20",
                discount_off=20000)
        conn.rollback()
        # Reject releases the reservation; resubmit re-reserves it;
        # approve does not count it a second time.
        self.assertTrue(dns_sales.reject_order(
            conn, order["id"], "panel", now=self.clock[0]))
        conn.commit()
        self.assertEqual(used("OFF20"), 0)
        self.assertIsNotNone(dns_sales.find_discount(
            conn, "main", "OFF20", now=self.clock[0]))
        self.assertTrue(dns_sales.resubmit_receipt(
            conn, order["id"], 111, "", "text", "new receipt",
            now=self.clock[0]))
        conn.commit()
        self.assertEqual(used("OFF20"), 1)
        dns_sales.approve_order(self.panel_app, conn, order["id"],
                                "panel")
        conn.commit()
        self.assertEqual(used("OFF20"), 1)
        # An unpaid gateway checkout expires and frees its use.
        gw_order = dns_sales.create_order(
            conn, "main", offer, 333, "buyer3",
            now=self.clock[0], price=90000,
            payment_method="gateway:custom_api",
            discount_code="EXP10", discount_off=10000)
        conn.commit()
        self.assertEqual(used("EXP10"), 1)
        later = self.clock[0] + \
            dns_sales.DISCOUNT_RESERVATION_TTL + 1
        self.assertEqual(
            dns_sales.release_expired_discount_reservations(
                conn, now=later), 1)
        conn.commit()
        self.assertEqual(used("EXP10"), 0)
        expired = dns_sales.get_order(conn, gw_order["id"])
        self.assertEqual(expired["status"], "rejected")
        self.assertEqual(expired["decided_by"], "expired")
        self.assertIsNotNone(dns_sales.find_discount(
            conn, "main", "EXP10", now=later))
        # Resubmit fails (stays rejected) when the freed slot was
        # taken by someone else in the meantime.
        card_order = dns_sales.create_order(
            conn, "main", offer, 444, "buyer4",
            receipt_kind="text", receipt_text="receipt",
            now=later, price=90000, payment_method="card",
            discount_code="EXP10", discount_off=10000)
        conn.commit()
        dns_sales.reject_order(conn, card_order["id"], "panel",
                               now=later)
        conn.commit()
        self.assertEqual(used("EXP10"), 0)
        dns_sales.create_order(
            conn, "main", offer, 555, "buyer5",
            receipt_kind="text", receipt_text="receipt",
            now=later, price=90000, payment_method="card",
            discount_code="EXP10", discount_off=10000)
        conn.commit()
        self.assertEqual(used("EXP10"), 1)
        self.assertFalse(dns_sales.resubmit_receipt(
            conn, card_order["id"], 444, "", "text",
            "another receipt", now=later))
        conn.commit()
        self.assertEqual(
            dns_sales.get_order(conn, card_order["id"])["status"],
            "rejected")
        self.assertEqual(used("EXP10"), 1)
        conn.close()

    def test_discount_last_use_concurrent_orders(self):
        self.main_bot()
        offer_id = self.add_offer("main", price=100000)
        conn = self.conn()
        conn.execute(
            "INSERT INTO sales_discounts(id,owner,code,percent,"
            "amount,max_uses,enabled,created_at) VALUES"
            "('d1','main','ONE',20,0,1,1,?)", (self.clock[0],))
        conn.commit(); conn.close()
        barrier = threading.Barrier(6)
        outcomes, errors = [], []

        def worker(index):
            local = self.conn()
            try:
                offer = dns_sales.get_offer(local, offer_id)
                barrier.wait(timeout=10)
                dns_sales.create_order(
                    local, "main", offer, 1000 + index, "buyer",
                    receipt_kind="text", receipt_text="receipt",
                    now=self.clock[0], price=80000,
                    payment_method="card", discount_code="ONE",
                    discount_off=20000)
                local.commit()
                outcomes.append("ok")
            except dns_sales.ProvisionError:
                local.rollback()
                outcomes.append("full")
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)
            finally:
                local.close()

        threads = [threading.Thread(target=worker, args=(i,))
                   for i in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        self.assertFalse(errors)
        self.assertEqual(sorted(outcomes),
                         ["full"] * 5 + ["ok"])
        self.assertEqual(
            self.db("SELECT used_count FROM sales_discounts")[0]
            ["used_count"], 1)
        self.assertEqual(len(self.db(
            "SELECT * FROM sales_orders "
            "WHERE discount_code='ONE'")), 1)

    def test_legacy_pending_discount_backfilled_once(self):
        self.main_bot()
        offer_id = self.add_offer("main", price=100000)
        conn = self.conn()
        conn.execute(
            "INSERT INTO sales_discounts(id,owner,code,percent,"
            "amount,max_uses,used_count,enabled,created_at) VALUES"
            "('d1','main','LEGACY',20,0,1,0,1,?)",
            (self.clock[0],))
        offer = dns_sales.get_offer(conn, offer_id)
        order = dns_sales.create_order(
            conn, "main", offer, 111, "buyer",
            receipt_kind="text", receipt_text="receipt",
            now=self.clock[0] - 7200, price=80000,
            payment_method="card", discount_code="LEGACY",
            discount_off=20000)
        # Simulate a pre-reservation pending order.
        conn.execute(
            "UPDATE sales_orders SET discount_reserved=0,"
            "receipt_submitted_at=NULL WHERE id=?", (order["id"],))
        conn.execute(
            "UPDATE sales_discounts SET used_count=0 "
            "WHERE code='LEGACY'")
        conn.commit()
        master.migrate_db(conn)
        master.migrate_db(conn)
        row = dns_sales.get_order(conn, order["id"])
        self.assertEqual(row["discount_reserved"], 1)
        self.assertEqual(row["receipt_submitted_at"],
                         row["updated_at"])
        self.assertEqual(conn.execute(
            "SELECT used_count FROM sales_discounts "
            "WHERE code='LEGACY'").fetchone()[0], 1)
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
        bot.process_update(cb(999, "ds:adm:okc:" + order["id"],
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
