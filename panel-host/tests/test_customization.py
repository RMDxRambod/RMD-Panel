# -*- coding: utf-8 -*-
"""Faoxima settings-page customization, DNS-adapted."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import dns_sales  # noqa: E402
import miniapp  # noqa: E402
from test_dns_sales import DnsSalesTest, cb, msg  # noqa: E402
from test_miniapp import init_data  # noqa: E402


class CustomizationTest(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name,
                    getattr(DnsSalesTest, name).__get__(self))
        DnsSalesTest.setUp(self)
        self.enable_main_sales()
        self.bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)

    def set_config(self, scope="main", **changes):
        conn = self.conn()
        cfg = dns_sales.update_bot_config(
            conn, scope, changes, now=self.clock[0])
        conn.commit()
        conn.close()
        return cfg

    def settings(self, scope="main"):
        conn = self.conn()
        try:
            return dns_sales.settings_for(self.panel_app, conn, scope)
        finally:
            conn.close()

    def last_markup(self):
        for _method, payload in reversed(self.transport.calls):
            markup = payload.get("reply_markup") or {}
            if markup.get("inline_keyboard"):
                return markup["inline_keyboard"]
        return []

    def test_config_sanitizes_customization(self):
        cfg = self.set_config(
            custom_texts={"buy_intro": "متن خرید سفارشی",
                          "unknown": "x"},
            menu_layout={"order": ["wallet", "buy", "bogus"],
                         "hidden": ["faq", "bogus"], "columns": 9},
            profile_layout={"order": ["balance", "id"],
                            "hidden": ["username"]},
            appearance={"button_style": "primary",
                        "accent_color": "red",
                        "logo_url": "http://bad.example/x.png",
                        "panel_logo_url": "https://cdn.example/l.png"},
            section_banners={"buy": "https://cdn.example/b.png",
                             "wallet": "http://bad.example/b.png"},
            trust_channel={"enabled": True, "chat": "@trustchan",
                           "post_purchases": True,
                           "show_button": True},
            misc={"receipt_to_topic": True,
                  "get_link_button": False, "show_errors": True})
        # Known texts are sanitized; bounded unknown keys survive
        # a round-trip so a newer panel's settings are not wiped
        # by an older one (round 5 forward compatibility).
        self.assertEqual(cfg["custom_texts"]["buy_intro"],
                         "متن خرید سفارشی")
        self.assertEqual(cfg["custom_texts"]["unknown"], "x")
        self.assertEqual(cfg["menu_layout"]["order"][:2],
                         ["wallet", "buy"])
        self.assertEqual(cfg["menu_layout"]["columns"], 3)
        self.assertEqual(cfg["appearance"]["accent_color"],
                         "#00e5ff")
        self.assertEqual(cfg["appearance"]["logo_url"], "")
        self.assertEqual(cfg["section_banners"],
                         {"buy": "https://cdn.example/b.png"})
        self.assertEqual(cfg["trust_channel"]["link"],
                         "https://t.me/trustchan")
        self.assertFalse(cfg["misc"]["get_link_button"])

    def test_menu_layout_style_trust_and_banner(self):
        self.add_offer("main")
        self.set_config(
            menu_layout={"order": ["wallet", "buy", "trust"],
                         "hidden": ["faq"], "columns": 1},
            appearance={"button_style": "success",
                        "accent_color": "#112233",
                        "logo_url": "https://cdn.example/logo.png",
                        "panel_logo_url": ""},
            section_banners={
                "buy": "https://cdn.example/buy.png"},
            trust_channel={"enabled": True, "chat": "@trustchan",
                           "title": "اعتماد ما",
                           "post_purchases": True,
                           "show_button": True})
        self.bot.process_update(msg(111, "/start"))
        self.bot.process_update(cb(111, "ds:rules:accept"))
        rows = self.last_markup()
        texts = [b["text"] for row in rows for b in row]
        # Two-section rows are fixed; the saved order/columns
        # stay stored, hidden buttons stay hidden.
        self.assertEqual(texts[0], "⚡ خرید اشتراک DNS")
        self.assertIn("کیف پول", texts)
        self.assertNotIn("سوالات متداول", texts)
        # Trust channel moved off the short main menu into
        # education; it still shows there.
        self.assertFalse(any("اعتماد ما" in t for t in texts))
        self.bot.process_update(cb(111, "ds:education"))
        edu_rows = self.last_markup()
        edu_texts = [b["text"] for row in edu_rows for b in row]
        self.assertTrue(any("اعتماد ما" in t for t in edu_texts))
        # Support row is single: DNS trial defaults off, so
        # no dead test button beside it.
        self.assertEqual([len(row) for row in rows[:6]],
                         [1, 2, 1, 1, 1, 1])
        self.assertTrue(any(b.get("style") == "success"
                            for row in rows for b in row))
        self.transport.calls.clear()
        self.bot.process_update(cb(111, "ds:buy"))
        photos = [p.get("photo") for m, p in self.transport.calls
                  if m == "sendPhoto"]
        self.assertIn("https://cdn.example/buy.png", photos)

    def test_profile_layout_and_custom_text_reset(self):
        self.set_config(
            custom_texts={"wallet_intro": "حساب من"},
            profile_layout={
                "order": ["balance", "id", "username"],
                "hidden": ["username", "transactions"]})
        self.bot.process_update(msg(111, "/start"))
        self.bot.process_update(cb(111, "ds:rules:accept"))
        self.transport.calls.clear()
        self.bot.process_update(cb(111, "ds:wallet"))
        text = "\n".join(self.sent_texts())
        self.assertIn("حساب من", text)
        self.assertLess(text.index("موجودی کیف پول"),
                        text.index("شناسه:"))
        self.assertNotIn("یوزرنیم:", text)
        settings = self.settings()
        self.assertEqual(dns_sales.custom_text(settings, "buy_intro"),
                         dns_sales.TEXT_CATALOG["buy_intro"][2])

    def test_trust_post_anonymized_and_once(self):
        self.set_config(trust_channel={
            "enabled": True, "chat": "@trustchan",
            "post_purchases": True, "show_button": True})
        conn = self.conn()
        conn.execute(
            "INSERT INTO sales_orders(id,owner,kind,offer_title,"
            "telegram_user_id,telegram_username,price,status,"
            "created_at,updated_at) VALUES('ordtrust','main','dns',"
            "'x','999','secretbuyer',50000,'approved',?,?)",
            (self.clock[0], self.clock[0]))
        conn.commit()
        order = dns_sales.get_order(conn, "ordtrust")
        self.assertTrue(dns_sales.post_trust_purchase(
            self.panel_app, conn, order))
        self.assertFalse(dns_sales.post_trust_purchase(
            self.panel_app, conn, order))
        conn.close()
        posts = [p for m, p in self.transport.calls
                 if m == "sendMessage"
                 and p.get("chat_id") == "@trustchan"]
        self.assertEqual(len(posts), 1)
        self.assertNotIn("999", posts[0]["text"])
        self.assertNotIn("secretbuyer", posts[0]["text"])

    def test_web_appearance_and_texts_render(self):
        conn = self.conn()
        settings = dns_sales.settings_for(
            self.panel_app, conn, "main")
        html = dns_sales._appearance_html(
            settings, settings["config"], "/admin/sales",
            "csrf", False)
        for label in ("چیدمان کیبورد منوی خریدار",
                      "چیدمان حساب/پروفایل", "رنگ دکمه‌های تلگرام",
                      "بنر تصویری هر بخش", "کانال اعتماد خرید",
                      "رسید/سفارش به تاپیک خرید", "menu-preview"):
            self.assertIn(label, html)
        texts = dns_sales._texts_html(
            settings, settings["config"], "/admin/sales",
            "csrf", False)
        for label in ("جستجو در متن‌ها", "پیش‌نمایش",
                      "بازگردانی به پیش‌فرض", "متن بخش خرید"):
            self.assertIn(label, texts)
        conn.close()

    def test_miniapp_bootstrap_customization(self):
        self.set_config(
            appearance={"button_style": "primary",
                        "accent_color": "#123456",
                        "logo_url": "",
                        "panel_logo_url":
                        "https://cdn.example/logo.png"},
            section_banners={
                "buy": "https://cdn.example/buy.png"},
            trust_channel={"enabled": True, "chat": "@trustchan",
                           "post_purchases": True,
                           "show_button": True})
        mini = miniapp.MiniApp(self.panel_app, "main",
                               transport=self.transport)
        conn = self.conn()
        auth = mini.auth(conn, init_data("123:main-token", 111, clock=self.clock[0]))
        self.assertTrue(auth["session"])
        user = {"id": 111, "username": "buyer"}
        # Round 3 rules gate: before acceptance the bootstrap
        # withholds sellable/customization payloads (banners,
        # trust channel, texts); only the rules screen renders.
        gated = mini.bootstrap(conn, user)
        self.assertFalse(gated["rules_accepted"])
        self.assertEqual(gated["section_banners"], {})
        self.assertEqual(gated["trust_channel"], {})
        self.assertEqual(gated["texts"], {})
        mini.action(conn, None, user, "rules/accept", {})
        data = mini.bootstrap(conn, user)
        conn.close()
        self.assertEqual(data["appearance"]["accent_color"],
                         "#123456")
        self.assertEqual(data["section_banners"]["buy"],
                         "https://cdn.example/buy.png")
        self.assertEqual(data["trust_channel"]["link"],
                         "https://t.me/trustchan")
        self.assertIn("buy_intro", data["texts"])

    def test_admin_appearance_callbacks(self):
        conn = self.conn()
        conn.execute(
            "UPDATE settings SET value='111' WHERE key="
            "'bot_manager_chat_id'")
        conn.commit()
        conn.close()
        self.bot.process_update(msg(111, "/start"))
        self.bot.process_update(cb(111, "ds:rules:accept"))
        # Appearance/layout lives in the web panel now; the bot
        # only points there and old layout callbacks change
        # nothing.
        before = list(self.settings()["config"]
                      ["menu_layout"]["order"])
        self.bot.process_update(cb(111, "ds:adm:sec:appearance"))
        text = "\n".join(self.sent_texts())
        self.assertIn("پنل تحت وب", text)
        self.bot.process_update(
            cb(111, "ds:adm:layout:menu:wallet:up"))
        cfg = self.settings()["config"]
        self.assertEqual(cfg["menu_layout"]["order"], before)


if __name__ == "__main__":
    unittest.main()
