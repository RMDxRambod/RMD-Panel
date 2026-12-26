# -*- coding: utf-8 -*-
"""Faoxima-inspired, DNS-adapted sales-bot features."""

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
from test_dns_sales import DnsSalesTest, cb, msg, photo_msg  # noqa: E402
from test_miniapp import init_data  # noqa: E402


class FaoximaDnsFeaturesTest(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name,
                    getattr(DnsSalesTest, name).__get__(self))
        DnsSalesTest.setUp(self)

    def buttons(self):
        out = []
        for _method, payload in self.transport.calls:
            markup = payload.get("reply_markup") or {}
            for row in markup.get("inline_keyboard") or []:
                out += [b.get("text", "") for b in row]
        return out

    def main_bot(self):
        self.enable_main_sales()
        return dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)

    def seed_buyer(self, scope, user_id, balance=0, referrer="",
                   username="buyer", first_seen=None):
        conn = self.conn()
        now = self.clock[0]
        conn.execute(
            "INSERT OR REPLACE INTO sales_bot_users(scope,"
            "telegram_user_id,username,lang,balance,referrer_id,"
            "first_seen_at,updated_at) VALUES(?,?,?,'fa',?,?,?,?)",
            (scope, str(user_id), username, balance, str(referrer),
             first_seen or now, now))
        conn.commit()
        conn.close()

    def set_config(self, scope, **changes):
        conn = self.conn()
        cfg = dns_sales.update_bot_config(
            conn, scope, changes, now=self.clock[0])
        conn.commit()
        conn.close()
        return cfg

    def test_buyer_menu_dns_names_and_panel_only_on_main(self):
        bot = self.main_bot()
        # Round 18: the trial button only shows when a trial
        # is configured.
        conn = self.conn()
        master.set_setting(conn, "dns_sales_trial_days", "1")
        conn.commit()
        conn.close()
        self.add_offer("main")
        self.add_offer("main", kind="reseller", max_users=5)
        bot.process_update(msg(111, "/start"))
        bot.process_update(cb(111, "ds:rules:accept"))
        buttons = self.buttons()
        # Default section is the DNS subscription section with
        # the exact two-section rows.
        for label in ("⚡ خرید اشتراک DNS", "اشتراک‌های من",
                      "کیف پول", "پشتیبانی", "سرویس تست",
                      "بخش خرید پنل", "آموزش استفاده",
                      "سوالات متداول", "زیرمجموعه‌گیری"):
            self.assertIn(label, buttons)
        for gone in ("🔁 تمدید", "💎 تعرفه اشتراک‌ها",
                     "سفارش‌ها", "📜 قوانین", "تعرفه",
                     "چه چیزی می‌خرید؟"):
            self.assertFalse(any(gone in b for b in buttons),
                             gone)
        self.assertFalse(any("درخواست نمایندگی" in b or
                             "دریافت نمایندگی" in b for b in buttons))
        bot.process_update(cb(111, "ds:section:panel"))
        self.assertIn("⚡ خرید پنل", self.buttons())
        self.assertIn("پنل‌های من", self.buttons())

        rid = self.make_reseller()
        self.enable_reseller_bot(rid)
        self.add_offer(rid)
        self.transport.calls.clear()
        rbot = dns_sales.DnsSalesBot(
            self.panel_app, rid, transport=self.transport)
        rbot.process_update(msg(222, "/start"))
        rbot.process_update(cb(222, "ds:rules:accept"))
        rbot.process_update(cb(222, "ds:buy"))
        rbot.process_update(cb(222, "ds:section:panel"))
        self.assertNotIn("⚡ خرید پنل", self.buttons())
        self.assertNotIn("بخش خرید پنل", self.buttons())
        self.assertFalse(any("خرید پنل" in b for b in self.buttons()))

    def test_feature_centre_hides_buyer_sections(self):
        bot = self.main_bot()
        self.add_offer("main")
        self.set_config("main", features={
            "rules": False, "trial": False, "referral": False,
            "wallet": False, "tickets": False, "miniapp": False,
            "new_user_notify": False, "support": False})
        bot.process_update(msg(111, "/start"))
        buttons = self.buttons()
        for label in ("👛 کیف پول و شارژ", "👥 زیرمجموعه‌گیری",
                      "💬 پشتیبانی", "📜 قوانین"):
            self.assertNotIn(label, buttons)
        self.assertFalse(any("مینی‌اپ" in b for b in buttons))
        conn = self.conn()
        settings = dns_sales.settings_for(self.panel_app, conn, "main")
        self.assertFalse(dns_sales.feature_on(settings, "wallet"))
        self.assertFalse(miniapp.miniapp_enabled(settings))
        conn.close()

    def test_stats_range_windows_and_indicators(self):
        now = self.clock[0]
        self.seed_buyer("main", 111, balance=5000,
                        first_seen=now - 100)
        self.seed_buyer("main", 222, balance=7000,
                        first_seen=now - 90000)
        conn = self.conn()
        for oid, uid, price, renew, created in (
                ("o1", "111", 100000, "", now - 50),
                ("o2", "111", 200000, "u1", now - 60),
                ("o3", "222", 300000, "", now - 90000)):
            conn.execute(
                "INSERT INTO sales_orders(id,owner,kind,offer_title,"
                "telegram_user_id,price,status,renew_user_id,"
                "created_at,updated_at) VALUES(?,'main','dns','x',"
                "?,?,'approved',?,?,?)",
                (oid, uid, price, renew, created, created))
        conn.execute(
            "INSERT INTO dns_trial_claims(scope,telegram_user_id,"
            "user_id,created_at) VALUES('main','111','u1',?)",
            (now - 40,))
        conn.commit()
        hour = dns_sales.stats_range(conn, "main", now - 3600, now)
        self.assertEqual(hour["users"], 1)
        self.assertEqual(hour["buyers"], 1)
        self.assertEqual(hour["trials"], 1)
        self.assertEqual(hour["sales"], 2)
        self.assertEqual(hour["revenue"], 300000)
        self.assertEqual(hour["renewals"], 1)
        self.assertEqual(hour["renew_percent"], 50.0)
        self.assertEqual(hour["conversion_percent"], 100.0)
        self.assertEqual(hour["avg_purchase"], 150000)
        self.assertGreater(hour["forecast_month"], 0)
        self.assertEqual(hour["wallet_total"], 12000)
        all_stats = dns_sales.stats_range(conn, "main", 0, now)
        self.assertEqual(all_stats["sales"], 3)
        conn.close()

    def test_legacy_wholesale_category_is_gaming(self):
        bot = self.main_bot()
        conn = self.conn()
        values, error = dns_sales.parse_offer_form({
            "title_fa": "پلن قدیمی", "plan": "gaming", "price": "50000",
            "duration_months": "1", "traffic_cap_gb": "0",
            "category": "عمده", "enabled": "1"}, "main", "dns")
        self.assertIsNone(error)
        offer_id = dns_sales.save_offer(
            conn, values, now=self.clock[0])
        conn.commit()
        offer = dns_sales.get_offer(conn, offer_id)
        self.assertEqual(offer["category"], "گیمینگ")
        conn.close()
        self.set_config("main", wholesale_min_amount=100000)
        cfg = dns_sales.bot_config(self.conn(), "main")
        self.assertNotIn("wholesale_min_amount", cfg)
        bot.process_update(msg(111, "/start"))
        bot.process_update(cb(111, "ds:rules:accept"))
        # No tariff page/button: packages list on the buy page
        # under the gaming category, never wholesale.
        bot.process_update(cb(111, "ds:offers:dns"))
        self.assertTrue(any("گیمینگ" in b
                            for b in self.buttons()))
        self.assertFalse(any("عمده" in t or "تعرفه" in t
                             for t in self.sent_texts()))
        self.assertFalse(any("تعرفه" in b
                             for b in self.buttons()))

    def test_card_cashback_only_idempotent(self):
        self.main_bot()
        offer_id = self.add_offer("main", price=100000)
        self.seed_buyer("main", 111)
        self.set_config("main", renew_cashback_percent=10,
                        card_cashback_percent=5)
        cfg = dns_sales.bot_config(self.conn(), "main")
        self.assertNotIn("renew_cashback_percent", cfg)
        conn = self.conn()
        offer = dns_sales.get_offer(conn, offer_id)
        order = dns_sales.create_order(
            conn, "main", offer, 111, "buyer",
            receipt_kind="photo", receipt_file_id="r1",
            renew_user_id="missing-but-renew", now=self.clock[0],
            payment_method="card")
        # Point renewal at a real subscription so approval succeeds.
        conn.execute(
            "INSERT INTO node_users(id,node_id,username,plan,"
            "telegram_user_id,reseller_id,enabled,expires_at,"
            "created_at,updated_at) VALUES('u1','node1','dns1',"
            "'gaming','111','',1,?,?,?)",
            (self.clock[0] + 86400, self.clock[0], self.clock[0]))
        conn.execute(
            "UPDATE sales_orders SET renew_user_id='u1' WHERE id=?",
            (order["id"],))
        conn.commit()
        _order, delivery = dns_sales.approve_order(
            self.panel_app, conn, order["id"], "admin")
        conn.commit()
        self.assertIn("کش‌بک", delivery)
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 111), 5000)
        dns_sales.approve_order(
            self.panel_app, conn, order["id"], "admin")
        conn.commit()
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 111), 5000)
        cashback = conn.execute(
            "SELECT * FROM sales_wallet_tx WHERE kind='cashback'"
        ).fetchall()
        self.assertEqual(len(cashback), 1)
        conn.close()

    def test_card_review_none_auto_and_manual(self):
        self.main_bot()
        offer_id = self.add_offer("main")
        self.seed_buyer("main", 111)
        conn = self.conn()
        offer = dns_sales.get_offer(conn, offer_id)
        orders = []
        for index in range(3):
            # Distinct receipt per order: receipt dedupe
            # (round 17) rejects the same receipt twice.
            order = dns_sales.create_order(
                conn, "main", offer, 111, "buyer",
                receipt_kind="text",
                receipt_text="receipt-%d" % index,
                now=self.clock[0] - 3600, payment_method="card")
            orders.append(order["id"])
        conn.commit()
        self.set_config("main", card_review_mode="manual")
        self.assertEqual(dns_sales.process_auto_receipts(
            self.panel_app, conn, transport=self.transport), 0)
        self.set_config("main", card_review_mode="auto",
                        card_auto_minutes=30)
        self.assertEqual(dns_sales.process_auto_receipts(
            self.panel_app, conn, transport=self.transport), 3)
        self.assertEqual(
            [r["status"] for r in self.db(
                "SELECT status FROM sales_orders ORDER BY created_at")],
            ["approved"] * 3)
        # A fresh receipt is approved immediately in none mode.
        order = dns_sales.create_order(
            conn, "main", offer, 111, "buyer", receipt_kind="text",
            receipt_text="now", now=self.clock[0],
            payment_method="card")
        conn.commit()
        self.set_config("main", card_review_mode="none")
        self.assertEqual(dns_sales.process_auto_receipts(
            self.panel_app, conn, transport=self.transport), 1)
        self.assertEqual(dns_sales.get_order(
            conn, order["id"])["status"], "approved")
        conn.close()

    def test_auto_timer_runs_from_resubmitted_receipt(self):
        self.main_bot()
        offer_id = self.add_offer("main")
        self.seed_buyer("main", 111)
        conn = self.conn()
        offer = dns_sales.get_offer(conn, offer_id)
        # Created long ago and rejected: created_at is far past
        # the auto window, but the new receipt is not.
        order = dns_sales.create_order(
            conn, "main", offer, 111, "buyer",
            receipt_kind="text", receipt_text="old receipt",
            now=self.clock[0] - 7200, payment_method="card")
        dns_sales.reject_order(conn, order["id"], "panel",
                               now=self.clock[0] - 3600)
        conn.commit()
        self.set_config("main", card_review_mode="auto",
                        card_auto_minutes=30)
        self.assertTrue(dns_sales.resubmit_receipt(
            conn, order["id"], 111, "", "text", "new receipt",
            now=self.clock[0]))
        conn.commit()
        fresh = dns_sales.get_order(conn, order["id"])
        self.assertEqual(fresh["receipt_submitted_at"],
                         self.clock[0])
        self.assertEqual(dns_sales.process_auto_receipts(
            self.panel_app, conn, transport=self.transport), 0)
        self.clock[0] += 29 * 60
        self.assertEqual(dns_sales.process_auto_receipts(
            self.panel_app, conn, transport=self.transport), 0)
        self.clock[0] += 2 * 60
        self.assertEqual(dns_sales.process_auto_receipts(
            self.panel_app, conn, transport=self.transport), 1)
        self.assertEqual(dns_sales.get_order(
            conn, order["id"])["status"], "approved")
        conn.close()

    def test_card_hidden_until_first_paid_order(self):
        bot = self.main_bot()
        offer_id = self.add_offer("main")
        self.set_config("main", card_show_after_first=True)
        bot.process_update(msg(111, "/start"))
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        texts = "\n".join(self.sent_texts())
        self.assertNotIn("6037", texts)
        self.assertTrue(any("بعد از اولین پرداخت" in t
                            for t in self.sent_texts()))

    def test_filtered_buyers_bulk_charge_and_extend(self):
        self.seed_buyer("main", 111, balance=1000)
        self.seed_buyer("main", 222, referrer="111")
        self.seed_buyer("other", 333, balance=9000)
        conn = self.conn()
        conn.execute(
            "INSERT INTO resellers(id,username,password_hash,enabled,"
            "telegram_user_id,created_at,updated_at) VALUES("
            "'r1','res1','x',1,'222',?,?)",
            (self.clock[0], self.clock[0]))
        conn.execute(
            "INSERT INTO node_users(id,node_id,username,plan,"
            "telegram_user_id,reseller_id,enabled,expires_at,"
            "created_at,updated_at) VALUES('u1','node1','dns1',"
            "'gaming','111','',1,?,?,?)",
            (self.clock[0] + 86400, self.clock[0], self.clock[0]))
        conn.commit()
        self.assertEqual([r["telegram_user_id"] for r in
                          dns_sales.filtered_buyers(
                              conn, "main", "balance")], ["111"])
        self.assertEqual([r["telegram_user_id"] for r in
                          dns_sales.filtered_buyers(
                              conn, "main", "referral")], ["111"])
        self.assertEqual([r["telegram_user_id"] for r in
                          dns_sales.filtered_buyers(
                              conn, "main", "active_sub")], ["111"])
        self.assertEqual([r["telegram_user_id"] for r in
                          dns_sales.filtered_buyers(
                              conn, "main", "reseller")], ["222"])
        report = dns_sales.bulk_charge_wallets(
            conn, "main", 5000, mode="smart",
            now=self.clock[0], batch_id="bulk-test-1")
        self.assertEqual(report["panel_count"], 1)
        self.assertEqual(report["bot_count"], 1)
        self.assertEqual(report["total_amount"], 10000)
        # 111 has no panel -> bot wallet; 222 has a panel ->
        # panel wallet only, bot wallet untouched.
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 111), 6000)
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 222), 0)
        panel_wallet = conn.execute(
            "SELECT balance_micro FROM reseller_wallets "
            "WHERE reseller_id='r1'").fetchone()
        self.assertEqual(panel_wallet["balance_micro"],
                         5000 * master.MICRO)
        # Same batch replayed: nothing double-charges.
        again = dns_sales.bulk_charge_wallets(
            conn, "main", 5000, mode="smart",
            now=self.clock[0], batch_id="bulk-test-1")
        self.assertEqual(again["total_count"], 0)
        self.assertEqual(
            dns_sales.wallet_balance(conn, "other", 333), 9000)
        before = conn.execute(
            "SELECT expires_at FROM node_users WHERE id='u1'"
        ).fetchone()[0]
        self.assertEqual(dns_sales.bulk_extend_dns(
            conn, "main", 10, now=self.clock[0]), 1)
        after = conn.execute(
            "SELECT expires_at FROM node_users WHERE id='u1'"
        ).fetchone()[0]
        self.assertEqual(after - before, 10 * 86400)
        conn.commit()
        conn.close()

    def test_ticket_department_education_and_report_topic(self):
        bot = self.main_bot()
        self.set_config(
            "main",
            ticket_departments=["فروش", "فنی DNS", "مالی"],
            education=[{"title": "آموزش کنسول",
                        "body": "DNS را دستی وارد کنید."}],
            report_group={"chat": "-100123",
                          "topics": {"ticket": 22}})
        bot.process_update(msg(111, "/start"))
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:education"))
        bot.process_update(cb(111, "ds:edu:0"))
        self.assertTrue(any("DNS را دستی" in t
                            for t in self.sent_texts()))
        bot.process_update(cb(111, "ds:support"))
        bot.process_update(cb(111, "ds:support:1"))
        bot.process_update(msg(111, "وصل نمی‌شم"))
        ticket = self.db("SELECT * FROM sales_tickets")[0]
        self.assertEqual(ticket["department"], "فنی DNS")
        reports = [p for _m, p in self.transport.calls
                   if str(p.get("chat_id")) == "-100123"]
        self.assertTrue(reports)
        self.assertEqual(reports[-1].get("message_thread_id"), 22)

    def test_wallet_transfer_ledger_and_errors(self):
        self.seed_buyer("main", 111, balance=100000)
        self.seed_buyer("main", 222, balance=0)
        self.seed_buyer("other", 333, balance=0)
        conn = self.conn()
        dns_sales.transfer_wallet(
            conn, "main", 111, 222, 30000, now=self.clock[0])
        conn.commit()
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 111), 70000)
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 222), 30000)
        kinds = [r["kind"] for r in conn.execute(
            "SELECT kind FROM sales_wallet_tx ORDER BY amount")]
        self.assertEqual(kinds, ["transfer_out", "transfer_in"])
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.transfer_wallet(conn, "main", 111, 111, 1)
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.transfer_wallet(conn, "main", 111, 333, 1)
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.transfer_wallet(conn, "main", 111, 222, 999999)
        conn.rollback()
        conn.close()

    def test_antispam_and_reaction(self):
        bot = self.main_bot()
        self.set_config("main", antispam={
            "max_messages": 2, "window_seconds": 60,
            "reactions": {"start": "🔥"}})
        bot.process_update(msg(111, "/start"))
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(msg(111, "سلام"))
        bot.process_update(msg(111, "باز هم"))
        bot.process_update(msg(111, "سوم"))
        self.assertTrue(any("پیام‌های زیادی" in t or "کمی صبر" in t
                            for t in self.sent_texts()))
        reactions = [p for method, p in self.transport.calls
                     if method == "setMessageReaction"]
        self.assertTrue(reactions)

    def test_miniapp_features_profile_transfer_ticket_education(self):
        self.enable_main_sales()
        offer_id = self.add_offer("main")
        conn = self.conn()
        conn.execute(
            "UPDATE sales_offers SET category='عمده' WHERE id=?",
            (offer_id,))
        conn.commit()
        conn.close()
        self.set_config(
            "main", wholesale_min_amount=200000,
            education=[{"title": "روتر", "body": "DNS روتر"}],
            ticket_departments=["فروش", "فنی DNS"])
        self.seed_buyer("main", 222, balance=0, username="friend")
        resp = self.client.post_json("/miniapp/api/auth", {
            "scope": "main",
            "init_data": init_data(
                "123:main-token", 111, clock=self.clock[0])})
        self.assertEqual(resp["status"], 200, resp["body"])
        auth = json.loads(resp["body"])
        headers = {"Authorization": "Bearer " + auth["session"],
                   "X-CSRF-Token": auth["csrf"]}
        self.client.post_json(
            "/miniapp/api/rules/accept?scope=main", {},
            headers=headers)
        # Seed balance after auth created the buyer row.
        conn = self.conn()
        conn.execute(
            "UPDATE sales_bot_users SET balance=300000 WHERE "
            "scope='main' AND telegram_user_id='111'")
        conn.commit()
        conn.close()
        resp = self.client.request(
            "GET", "/miniapp/api/bootstrap?scope=main",
            headers=headers)
        data = json.loads(resp["body"])
        self.assertEqual(data["offers"][0]["category"], "گیمینگ")
        self.assertEqual(data["education"][0]["title"], "روتر")
        self.assertEqual(data["profile"]["telegram_user_id"], "111")
        self.assertIn("wallet", data["features"])
        # Legacy wholesale data no longer blocks buying.
        resp = self.client.post_json(
            "/miniapp/api/buy?scope=main",
            {"offer_id": offer_id, "method": "wallet",
             "idempotency_key": "legacy-wholesale-1"},
            headers=headers)
        self.assertEqual(resp["status"], 200, resp["body"])
        # Transfer needs explicit confirmation, then moves once.
        resp = self.client.post_json(
            "/miniapp/api/wallet/transfer?scope=main",
            {"target_id": "222", "amount": 25000,
             "idempotency_key": "transfer-noconfirm"},
            headers=headers)
        self.assertNotEqual(resp["status"], 200)
        resp = self.client.post_json(
            "/miniapp/api/wallet/transfer?scope=main",
            {"target_id": "222", "amount": 25000,
             "confirm": True,
             "idempotency_key": "transfer-1"}, headers=headers)
        self.assertEqual(resp["status"], 200, resp["body"])
        conn = self.conn()
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 222), 25000)
        conn.close()
        resp = self.client.post_json(
            "/miniapp/api/ticket?scope=main",
            {"text": "مشکل DNS", "department": "فنی DNS",
             "idempotency_key": "ticket-1"},
            headers=headers)
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertEqual(
            self.db("SELECT department FROM sales_tickets")[0]
            ["department"], "فنی DNS")
        page = self.client.get("/miniapp")["body"]
        for text in ("انتقال موجودی", "آموزش راه‌اندازی DNS",
                     "دپارتمان", "پروفایل"):
            self.assertIn(text, page)

    def test_web_sales_tabs_render_new_sections(self):
        self.enable_main_sales()
        self.add_offer("main")
        for tab, needles in (
                ("features", ("مرکز قابلیت‌ها", "Feature centre")),
                ("stats", ("پیش‌بینی ماه", "Forecast")),
                ("users", ("عملیات همگانی", "Bulk")),
                ("tickets", ("دپارتمان", "Department")),
                ("plans", ("تغییر گروهی قیمت", "Bulk plan")),
                ("pay", ("تأیید رسید", "receipt")),
                ("join", ("گروه گزارش", "Report group")),
                ("education", ("آموزش", "Buyer guides"))):
            resp = self.client.get("/admin/sales?tab=" + tab)
            self.assertEqual(resp["status"], 200, tab)
            self.assertTrue(any(n in resp["body"] for n in needles),
                            tab)


if __name__ == "__main__":
    unittest.main()
