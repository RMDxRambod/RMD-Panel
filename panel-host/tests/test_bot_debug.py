# -*- coding: utf-8 -*-
"""Bot debug regressions: stale sessions, malformed updates,
revoked plans, reminder catch-up, rules gate on every screen."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
from test_dns_sales import DnsSalesTest, msg, cb, photo_msg  # noqa: E402


class BotDebugTest(DnsSalesTest):
    def main_bot(self):
        self.enable_main_sales()
        return dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)

    def buy_and_approve(self, bot, offer_id, user_id=111):
        bot.process_update(cb(user_id, "ds:rules:accept"))
        bot.process_update(cb(user_id, "ds:offer:" + offer_id))
        bot.process_update(photo_msg(user_id))
        order = self.db(
            "SELECT * FROM sales_orders WHERE status='pending'")[0]
        bot.process_update(cb(999, "ds:adm:okc:" + order["id"],
                              username="admin"))
        return order

    def test_stale_renew_session_does_not_hijack_new_buy(self):
        bot = self.main_bot()
        offer_id = self.add_offer("main")
        self.buy_and_approve(bot, offer_id)
        user = self.db("SELECT * FROM node_users")[0]
        # Start a renew, abandon it, press the old buy button.
        bot.process_update(cb(111, "ds:renew:u:" + user["id"]))
        bot.process_update(cb(111, "ds:offers:dns"))
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        bot.process_update(photo_msg(111))
        pending = self.db(
            "SELECT * FROM sales_orders WHERE status='pending'")
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["renew_user_id"], "")

    def test_trial_user_has_one_client_slot(self):
        bot = self.main_bot()
        conn = self.conn()
        master.set_setting(conn, "dns_sales_trial_days", "1")
        conn.commit()
        conn.close()
        bot.process_update(cb(333, "ds:rules:accept"))
        bot.process_update(cb(333, "ds:trial"))
        user = self.db("SELECT * FROM node_users")[0]
        self.assertEqual(user["max_clients"], 1)

    def test_malformed_updates_do_not_crash(self):
        bot = self.main_bot()
        self.add_offer("main")
        bad = [
            {"message": {"chat": {"id": 1, "type": "private"},
                         "from": {"id": 1}, "photo": ["x"]}},
            {"callback_query": {"id": "x", "from": {"id": 1},
                                "data": 123,
                                "message": {"message_id": 1, "chat": {
                                    "id": 1, "type": "private"}}}},
            {"message": {"chat": {"id": 1, "type": "private"},
                         "from": {"id": 1}, "text": 123}},
            {"message": {"chat": "x", "from": {"id": 1},
                         "text": "/start"}},
            {"callback_query": {"id": "x", "from": "y",
                                "data": "ds:menu", "message": {}}},
            {"edited_message": {"chat": {"id": 1},
                                "from": {"id": 1}, "text": "hi"}},
            {},
            {"message": {"chat": {"id": 1, "type": "group"},
                         "from": {"id": 1}, "text": "/start"}},
        ]
        for update in bad:
            bot.process_update(update)  # must not raise

    def test_rules_gate_covers_every_screen(self):
        bot = self.main_bot()
        offer_id = self.add_offer("main")
        for data in ("ds:faq", "ds:support", "ds:offers:dns",
                     "ds:offers:reseller", "ds:trial", "ds:mysubs",
                     "ds:orders", "ds:renew",
                     "ds:offer:" + offer_id):
            self.transport.calls.clear()
            bot.process_update(cb(777, data))
            texts = " ".join(self.sent_texts())
            self.assertIn("قوانین", texts, data)
            self.assertNotIn("6037", texts, data)
        self.assertEqual(len(self.db("SELECT * FROM node_users")), 0)
        self.assertEqual(
            len(self.db("SELECT * FROM sales_orders")), 0)

    def test_receipt_session_expires(self):
        bot = self.main_bot()
        offer_id = self.add_offer("main")
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        self.clock[0] += 2 * 86400
        bot.process_update(photo_msg(111))
        self.assertEqual(
            len(self.db("SELECT * FROM sales_orders")), 0)

    def test_revoked_reseller_plan_old_button_cannot_sell(self):
        rid = self.make_reseller()
        self.enable_reseller_bot(rid)
        offer_id = self.add_offer(rid)
        conn = self.conn()
        conn.execute(
            "UPDATE resellers SET allowed_plans='[]' WHERE id=?",
            (rid,))
        conn.commit()
        conn.close()
        bot = dns_sales.DnsSalesBot(
            self.panel_app, rid, transport=self.transport)
        bot.process_update(cb(444, "ds:rules:accept"))
        bot.process_update(cb(444, "ds:offer:" + offer_id))
        bot.process_update(photo_msg(444))
        self.assertEqual(
            len(self.db("SELECT * FROM sales_orders")), 0)

    def test_expired_reseller_bot_is_silent(self):
        rid = self.make_reseller()
        self.enable_reseller_bot(rid)
        self.add_offer(rid)
        conn = self.conn()
        conn.execute(
            "UPDATE resellers SET expires_at=? WHERE id=?",
            (self.clock[0] - 10, rid))
        conn.commit()
        conn.close()
        bot = dns_sales.DnsSalesBot(
            self.panel_app, rid, transport=self.transport)
        self.assertFalse(bot.process_update(msg(444, "/start")))
        self.assertEqual(len(self.transport.calls), 0)

    def test_reminder_catchup_and_dedupe(self):
        bot = self.main_bot()
        offer_id = self.add_offer("main")
        self.buy_and_approve(bot, offer_id)
        conn = self.conn()
        conn.execute(
            "UPDATE node_users SET expires_at=?",
            (self.clock[0] + 2 * 86400,))
        conn.commit()
        sent = dns_sales.process_sales_reminders(
            self.panel_app, conn, transport=self.transport)
        conn.commit()
        self.assertEqual(sent, 1)
        sent = dns_sales.process_sales_reminders(
            self.panel_app, conn, transport=self.transport)
        conn.commit()
        conn.close()
        self.assertEqual(sent, 0)

    def test_faq_support_orders_admin_and_unknown_flow(self):
        bot = self.main_bot()
        offer_id = self.add_offer("main")
        bot.process_update(cb(111, "ds:rules:accept"))
        for data in ("ds:faq", "ds:support", "ds:orders",
                     "ds:mysubs", "ds:unknown-thing", "ds:menu",
                     "ds:lang:en", "ds:lang:fa"):
            self.assertTrue(bot.process_update(cb(111, data)), data)
        # Non-admin cannot open admin screens.
        bot.process_update(cb(111, "ds:adm"))
        self.assertTrue(any("دسترسی مدیریت ندارید" in t
                            for t in self.sent_texts()))
        # Admin pending list + stats.
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        bot.process_update(photo_msg(111))
        bot.process_update(cb(999, "ds:adm:pending",
                              username="admin"))
        bot.process_update(cb(999, "ds:adm", username="admin"))
        self.assertTrue(any("مدیریت فروش" in t
                            for t in self.sent_texts()))


if __name__ == "__main__":
    unittest.main()
