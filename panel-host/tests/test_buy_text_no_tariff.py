# -*- coding: utf-8 -*-
"""Buy page copy is a real guide; the tariff button is gone.

Rambod: the buy screen asked «چه چیزی می‌خرید؟» (too plain) and
the «تعرفه اشتراک‌ها» button had to be removed completely --
menus, keyboards, customizable layout and callbacks -- without
breaking a saved old layout.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import miniapp  # noqa: E402
from test_dns_sales import DnsSalesTest as _Base, cb, msg  # noqa: E402


class BuyTextNoTariffTest(unittest.TestCase):
    _base = _Base

    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name,
                    getattr(self._base, name).__get__(self))
        self._base.setUp(self)
        self.enable_main_sales()
        self.bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)

    def buttons(self):
        out = []
        for _method, payload in self.transport.calls:
            markup = payload.get("reply_markup") or {}
            for row in markup.get("inline_keyboard") or []:
                out += [b.get("text", "") for b in row]
        return out

    def callbacks(self):
        out = []
        for _method, payload in self.transport.calls:
            markup = payload.get("reply_markup") or {}
            for row in markup.get("inline_keyboard") or []:
                out += [b.get("callback_data", "") for b in row]
        return out

    def assert_no_tariff(self):
        for text in self.sent_texts() + self.buttons():
            self.assertNotIn("تعرفه", text)
            self.assertNotIn("Tariff", text)
        self.assertNotIn("ds:tariff", self.callbacks())

    def test_chooser_and_dns_offers_guide_fa(self):
        self.add_offer("main")
        self.add_offer("main", kind="reseller", max_users=5)
        conn = self.conn()
        master.set_setting(conn, "dns_sales_trial_days", "1")
        conn.commit()
        conn.close()
        self.bot.process_update(msg(111, "/start"))
        self.bot.process_update(cb(111, "ds:rules:accept"))
        self.transport.calls.clear()
        # Two sections, no chooser page and no
        # «چه چیزی می‌خرید؟»: buy goes straight to the DNS
        # offers; the panel section explains both models.
        self.bot.process_update(cb(111, "ds:section:panel"))
        text = "\n".join(self.sent_texts())
        self.assertNotIn("چه چیزی می‌خرید؟", text)
        self.assertIn("👑 بخش خرید پنل", text)
        self.assertTrue("سرور: آفلاین" in text or
                        "سرورها: آفلاین" in text, text)
        self.assertIn("پنل نمایندگی", text)
        self.assertIn("Pay as you go", text)
        self.assertIn("دستی", text)
        self.assertNotIn("VPN", text)
        self.assertNotIn("کانفیگ", text)
        self.assertIn("⚡ خرید پنل", self.buttons())
        self.assert_no_tariff()
        self.transport.calls.clear()
        self.bot.process_update(cb(111, "ds:buy"))
        text = "\n".join(self.sent_texts())
        self.assertNotIn("چه چیزی می‌خرید؟", text)
        self.assertIn("🛒 خرید اشتراک", text)
        self.assert_no_tariff()
        # DNS packages page: full buying guide + status.
        self.transport.calls.clear()
        self.bot.process_update(cb(111, "ds:offers:dns"))
        text = "\n".join(self.sent_texts())
        self.assertIn("🛒 خرید اشتراک DNS گیمینگ", text)
        self.assertIn("📌 راهنمای خرید:", text)
        self.assertIn("«ثبت IP من»", text)
        self.assertTrue("سرور: آفلاین" in text or
                        "سرورها: آفلاین" in text, text)
        self.assertTrue(any("پلن تست" in b
                            for b in self.buttons()))
        self.assert_no_tariff()
        # Education keyboard: faq stays, tariff is gone.
        self.transport.calls.clear()
        self.bot.process_update(cb(111, "ds:education"))
        self.assertTrue(any("سوالات متداول" in b
                            for b in self.buttons()))
        self.assert_no_tariff()

    def test_reseller_buy_guide_without_master_brand(self):
        rid = self.make_reseller()
        self.enable_reseller_bot(rid)
        self.add_offer(rid)
        rbot = dns_sales.DnsSalesBot(
            self.panel_app, rid, transport=self.transport)
        rbot.process_update(msg(111, "/start"))
        rbot.process_update(cb(111, "ds:rules:accept"))
        self.transport.calls.clear()
        rbot.process_update(cb(111, "ds:buy"))
        text = "\n".join(self.sent_texts())
        self.assertIn("📌 راهنمای خرید:", text)
        self.assertNotIn("چه چیزی می‌خرید؟", text)
        self.assertNotIn("پنل نمایندگی", text)
        self.assertNotIn("RMD", text)
        self.assert_no_tariff()

    def test_english_buy_guide(self):
        self.add_offer("main")
        conn = self.conn()
        settings = dns_sales.settings_for(
            self.panel_app, conn, "main")
        self.transport.calls.clear()
        self.bot.show_buy(conn, settings, "tok", 111, "en", 111)
        self.bot.show_offers(conn, settings, "tok", 111, "en",
                             "dns", user_id=111)
        text = "\n".join(self.sent_texts())
        self.assertNotIn("What would you like to buy?", text)
        self.assertIn("🛒 Buy a gaming DNS subscription", text)
        self.assertIn("📌 How to buy:", text)
        self.assertIn("Register my IP", text)
        self.assertTrue("Server: offline" in text or
                        "Servers: offline" in text, text)
        self.assert_no_tariff()
        conn.close()

    def test_old_tariff_callback_and_saved_layout(self):
        self.add_offer("main")
        # A saved layout/text/banner from before the removal
        # normalizes cleanly and the tariff bits are dropped.
        cfg = dns_sales.normalize_bot_config({
            "menu_layout": {"order": ["tariff", "buy", "mysubs"],
                            "hidden": ["tariff"], "columns": 2},
            "custom_texts": {"tariff_intro": "متن قدیمی"},
            "section_banners": {
                "tariff": "https://cdn.example.org/t.png"}})
        self.assertNotIn("tariff", cfg["menu_layout"]["order"])
        self.assertNotIn("tariff", cfg["menu_layout"]["hidden"])
        self.assertIn("buy", cfg["menu_layout"]["order"])
        self.assertNotIn("tariff_intro", cfg["custom_texts"])
        self.assertNotIn("tariff", cfg["section_banners"])
        # Old stored buy default follows the new guide text;
        # seller-written text is kept exactly.
        legacy = {"config": {"custom_texts": {
            "buy_intro": "پلن مناسب DNS گیمینگ را انتخاب کنید:"}}}
        self.assertEqual(
            dns_sales.custom_text(legacy, "buy_intro"),
            dns_sales.TEXT_CATALOG["buy_intro"][2])
        custom = {"config": {"custom_texts": {
            "buy_intro": "متن خودم"}}}
        self.assertEqual(
            dns_sales.custom_text(custom, "buy_intro"),
            "متن خودم")
        # An old tariff button still sitting in a chat lands on
        # the menu, never a dead end or the tariff page.
        self.bot.process_update(msg(111, "/start"))
        self.bot.process_update(cb(111, "ds:rules:accept"))
        self.transport.calls.clear()
        self.bot.process_update(cb(111, "ds:tariff"))
        self.assertIn("⚡ خرید اشتراک DNS", self.buttons())
        self.assert_no_tariff()

    def test_catalogs_web_panel_and_miniapp_have_no_tariff(self):
        self.assertNotIn("tariff_intro", dns_sales.TEXT_CATALOG)
        self.assertNotIn("tariff_intro",
                         dns_sales.TEXT_CATALOG_EN)
        self.assertNotIn("tariff", dns_sales.BANNER_SECTIONS)
        self.assertNotIn("tariff", dns_sales.BANNER_LABELS)
        self.assertNotIn("tariff", dns_sales.BANNER_LABELS_EN)
        self.assertNotIn("tariff", dns_sales.T)
        self.assertFalse(hasattr(self.bot, "show_tariff"))
        for tab in ("texts", "appearance",
                    "appearance&sub=banners",
                    "appearance&sub=keyboard"):
            body = self.client.get(
                "/admin/sales?tab=" + tab)["body"]
            self.assertNotIn("تعرفه", body, tab)
            self.assertNotIn("tariff", body.lower(), tab)
        # The test client panel is English; the fa guide shows
        # on the fa panel (round 18 search metadata follows the
        # panel language instead of leaking fa labels).
        texts = self.client.get("/admin/sales?tab=texts")["body"]
        self.assertIn("How to buy", texts)
        self.client.cookies["wpd_lang"] = "fa"
        texts_fa = self.client.get(
            "/admin/sales?tab=texts")["body"]
        self.assertIn("راهنمای خرید", texts_fa)
        self.client.cookies["wpd_lang"] = "en"
        page = miniapp.page_html("main")
        self.assertIn("راهنمای خرید", page)
        self.assertIn("How to buy", page)
        self.assertIn("white-space:pre-line", page)
        self.assertNotIn("تعرفه", page)
        self.assertNotIn("tariff", page.lower())


if __name__ == "__main__":
    unittest.main()
