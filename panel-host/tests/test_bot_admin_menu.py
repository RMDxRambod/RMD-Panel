# -*- coding: utf-8 -*-
"""Faoxima-style admin menu adapted to gaming DNS."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
from test_bot_admin_stage2 import Stage2Test  # noqa: E402
from test_dns_sales import cb, msg  # noqa: E402


class AdminMenuTest(Stage2Test):
    def test_main_menu_structure_and_old_sections(self):
        bot = self.main_bot()
        self.add_offer("main")
        bot.process_update(cb(999, "ds:adm", username="admin"))
        buttons = self.buttons()
        for label in (
                "💖 حمایت مالی (دونیت)",
                "🚦 آمادگی فروش", "📁 مدیریت پنل‌ها و سرورها",
                "🏢 فروشگاه و مالی",
                "👥 مدیریت کاربران", "📚 بخش آموزش",
                "👍 بخش پشتیبانی", "📣 کانال و اطلاع‌رسانی",
                "⚙️ تنظیمات فنی و ربات",
                "🏠 بازگشت به منوی اصلی"):
            self.assertIn(label, buttons)
        self.assertFalse(any("زبان" in b for b in buttons))
        # Deduped: no separate stats/finance/shop entries.
        for gone in ("آمار ربات", "مالی و گزارشات",
                     "تنظیمات فروشگاه"):
            self.assertFalse(any(gone in b for b in buttons))
        for section in ("readiness", "finance", "shop",
                        "support", "channel", "technical",
                        "education", "edu_miniapp", "panels",
                        "stats", "pay", "plans", "tickets",
                        "users", "bcast", "tools"):
            bot.process_update(cb(
                999, "ds:adm:sec:" + section, username="admin"))
        texts = "\n".join(self.sent_texts())
        self.assertIn("آمادگی فروش", texts)
        self.assertIn("BotFather", texts)
        self.assertIn("مدیریت پنل‌ها و سرورها", texts)

    def test_readiness_reflects_real_state(self):
        bot = self.main_bot()
        bot.process_update(cb(
            999, "ds:adm:sec:readiness", username="admin"))
        text = self.sent_texts()[-1]
        self.assertIn("✅ توکن ربات", text)
        self.assertIn("❌ پلن فعال", text)
        self.assertIn("❌ نود آنلاین", text)
        self.add_offer("main")
        conn = self.conn()
        master.set_setting(conn, "bot_webhook_status", "connected")
        conn.execute(
            "UPDATE gateways SET last_heartbeat_at=? "
            "WHERE owner_reseller_id=''", (self.clock[0],))
        conn.commit()
        conn.close()
        bot.process_update(cb(
            999, "ds:adm:sec:readiness", username="admin"))
        text = self.sent_texts()[-1]
        self.assertIn("✅ وبهوک ربات", text)
        self.assertIn("✅ پلن فعال", text)
        self.assertIn("✅ نود آنلاین", text)

    def test_master_panel_detail_mode_and_wallet_charge(self):
        rid = self.make_reseller()
        bot = self.main_bot()
        bot.process_update(cb(
            999, "ds:adm:panelres:" + rid, username="admin"))
        self.assertTrue(any("کیف پول پنل" in t
                            for t in self.sent_texts()))
        before = self.db(
            "SELECT node_mode FROM resellers WHERE id=?",
            (rid,))[0]["node_mode"]
        bot.process_update(cb(
            999, "ds:adm:panelmode:" + rid, username="admin"))
        after = self.db(
            "SELECT node_mode FROM resellers WHERE id=?",
            (rid,))[0]["node_mode"]
        self.assertNotEqual(before, after)
        bot.process_update(cb(
            999, "ds:adm:panelcharge:" + rid, username="admin"))
        bot.process_update(msg(999, "۵۰۰۰۰", username="admin"))
        wallet = self.db(
            "SELECT balance_micro FROM reseller_wallets "
            "WHERE reseller_id=?", (rid,))[0]
        self.assertEqual(wallet["balance_micro"],
                         50000 * master.MICRO)

    def test_reseller_menu_isolated_no_panel_sale(self):
        rid = self.make_reseller()
        self.enable_reseller_bot(rid)
        self.add_offer(rid)
        bot = dns_sales.DnsSalesBot(
            self.panel_app, rid, transport=self.transport)
        bot.process_update(cb(888, "ds:adm", username="resadmin"))
        self.assertIn("📁 مدیریت پنل‌ها و سرورها", self.buttons())
        bot.process_update(cb(
            888, "ds:adm:sec:panels", username="resadmin"))
        text = self.sent_texts()[-1]
        self.assertIn("حالت سرور را مدیر", text)
        self.assertNotIn("قیمت و تنظیمات پنل نمایندگی",
                         self.buttons())
        bot.process_update(cb(
            888, "ds:adm:panelres:" + rid, username="resadmin"))
        self.assertTrue(any("فقط در ربات اصلی" in t
                            for t in self.sent_texts()))
        bot.process_update(cb(
            888, "ds:adm:sec:panel", username="resadmin"))
        self.assertTrue(any("فقط در ربات اصلی" in t
                            for t in self.sent_texts()))

    def test_donate_configurable_and_web_tabs(self):
        bot = self.main_bot()
        bot.process_update(cb(
            999, "ds:adm:set:donate_url", username="admin"))
        bot.process_update(msg(
            999, "https://example.com/donate", username="admin"))
        conn = self.conn()
        cfg = dns_sales.bot_config(conn, "main")
        conn.close()
        self.assertEqual(cfg["donate_url"],
                         "https://example.com/donate")
        resp = self.client.get("/admin/sales?tab=readiness")
        self.assertEqual(resp["status"], 200)
        self.assertIn("Sales readiness", resp["body"])
        resp = self.client.get("/admin/sales?tab=education")
        self.assertIn("BotFather", resp["body"])


if __name__ == "__main__":
    unittest.main()

# Stage2Test is only a fixture here; do not re-run its inherited
# test methods under this class during discovery.
for _name in list(vars(Stage2Test)):
    if _name.startswith("test_") and _name not in vars(AdminMenuTest):
        setattr(AdminMenuTest, _name, None)
