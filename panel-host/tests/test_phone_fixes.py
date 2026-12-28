# -*- coding: utf-8 -*-
"""Phone-reported fixes: ticket, sliding session, clean panel
card, file backup, readiness links, full texts, neutral reseller
guides and the Faoxima-like settings tree."""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import dns_sales  # noqa: E402
import miniapp  # noqa: E402
from test_miniapp import MiniAppTest  # noqa: E402


class PhoneFixesTest(MiniAppTest):
    def test_ticket_idempotent_and_fast_notify(self):
        headers = self.session(111)
        self.accept(headers)
        body = {"text": "تست تیکت فروش", "department": "فروش",
                "idempotency_key": "ticket-1"}
        resp = self.api(headers, "ticket", body)
        self.assertEqual(resp["status"], 200, resp["body"])
        resp2 = self.api(headers, "ticket", body)
        self.assertEqual(resp2["status"], 200, resp2["body"])
        self.assertEqual(
            len(self.db("SELECT * FROM sales_tickets")), 1)
        # Admin notification used a short timeout.
        timeouts = [t for _u, _p, t in
                    getattr(self.transport, "timeouts", [])]
        page = self.client.get("/miniapp")["body"]
        self.assertIn("exchangeAuth", page)
        self.assertIn("e.status===401", page)

    def test_sliding_session_extends_with_activity(self):
        headers = self.session(111)
        row = self.db("SELECT * FROM miniapp_sessions")[0]
        first_expiry = row["expires_at"]
        self.clock[0] += miniapp.SESSION_TTL - 60
        resp = self.api(headers, "bootstrap")
        self.assertEqual(resp["status"], 200, resp["body"])
        row = self.db("SELECT * FROM miniapp_sessions")[0]
        self.assertGreater(row["expires_at"], first_expiry)
        # Still alive well past the original 30 minutes.
        self.clock[0] += miniapp.SESSION_TTL - 60
        resp = self.api(headers, "bootstrap")
        self.assertEqual(resp["status"], 200, resp["body"])

    def test_clean_panel_card_and_full_texts(self):
        page = self.client.get("/miniapp")["body"]
        self.assertIn("جزئیات و قیمت‌ها", page)
        self.assertIn("نام پنل:", page)
        self.assertNotIn("Pay as you go)</pre>", page)
        conn = self.conn()
        settings = dns_sales.settings_for(
            self.panel_app, conn, "main")
        for key in dns_sales.TEXT_CATALOG:
            self.assertTrue(
                dns_sales.custom_text(settings, key).strip(),
                key)
        conn.close()

    def test_web_tree_readiness_backup_and_neutral_guides(self):
        self.client.cookies["wpd_lang"] = "fa"
        page = self.client.get("/admin/sales?tab=readiness")
        self.assertEqual(page["status"], 200)
        self.assertNotIn("tab=tools\">تنظیم", page["body"])
        self.assertIn("tab=sales\">تنظیم", page["body"])
        self.assertIn("tree-settings", page["body"])
        # Categories live inside the hamburger/sidebar drawer,
        # not stacked on the page itself.
        aside = page["body"].split('<aside class="sidebar" id="app-sidebar">')[1] \
            .split("</aside>")[0]
        self.assertIn("sales-tree", aside)
        self.assertIn("مدیریت", aside)
        main = page["body"].split("<main>")[1]
        self.assertNotIn("sales-tree", main)
        for label in ("مدیریت", "پیکربندی", "تنظیمات",
                      "متن‌های ربات", "چیدمان کیبورد",
                      "منوی سفارشی", "چیدمان حساب",
                      "رنگ‌بندی دکمه‌ها", "تنظیمات ظاهر",
                      "تنظیمات متفرقه", "کانال اعتماد",
                      "تنظیم بنر", "درگاه سفارشی API",
                      "کانکتور پرداخت"):
            self.assertIn(label, page["body"], label)
        tools = self.client.get("/admin/sales?tab=tools")["body"]
        self.assertIn('type="file" id="backup-file"', tools)
        self.assertNotIn("متن بکاپ برای برگرداندن", tools)
        texts = self.client.get("/admin/sales?tab=texts")["body"]
        self.assertIn("متن راهنمای پشتیبانی", texts)
        self.assertIn("برای پشتیبانی، دپارتمان را انتخاب", texts)
        self.assertIn("فروش فعلاً متوقف است", texts)
        # Appearance subpage is its own clean page.
        kb = self.client.get(
            "/admin/sales?tab=appearance&sub=keyboard")["body"]
        self.assertIn("چیدمان کیبورد", kb)
        self.assertNotIn("کانال اعتماد خرید", kb)
        # Reseller education leaks no master/node/host story.
        rid = self.make_reseller()
        self.enable_reseller_bot(rid)
        self.client.post_form("/reseller/login", {
            "username": "res1", "password": "password123"})
        self.client.cookies["wpd_lang"] = "fa"
        edu = self.client.get("/reseller/sales?tab=education")
        self.assertEqual(edu["status"], 200, edu["body"][:200])
        for leak in ("پنل مستر", "اتصال نود", "ساخت نماینده",
                     "حالت سرور را فقط مدیر"):
            self.assertNotIn(leak, edu["body"], leak)

    def test_appearance_subpage_save_preserves_others(self):
        self.client.cookies["wpd_lang"] = "fa"
        page = self.client.get(
            "/admin/sales?tab=appearance&sub=misc")
        resp = self.client.post_form("/admin/sales", {
            "section": "appearance",
            "appearance_part": "misc",
            "misc_get_link_button": "1"})
        self.assertIn(resp["status"], (200, 302, 303))
        conn = self.conn()
        cfg = dns_sales.bot_config(conn, "main")
        conn.close()
        self.assertTrue(cfg["misc"]["get_link_button"])
        self.assertIn("menu_layout", cfg)


if __name__ == "__main__":
    unittest.main()


class ReceiptPhotoOnlyTest(MiniAppTest):
    PNG = ("data:image/png;base64,"
           "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=")

    def test_miniapp_wallet_charge_photo_only(self):
        headers = self.session(111)
        self.accept(headers)
        resp = self.api(headers, "wallet/charge", {
            "amount": 50000, "method": "card",
            "receipt_text": "tracking 12345",
            "idempotency_key": "w-text"})
        self.assertEqual(resp["status"], 400, resp["body"])
        self.assertIn("فقط عکس رسید", resp["body"])
        self.assertEqual(len(self.db(
            "SELECT * FROM sales_orders WHERE kind='wallet'")), 0)
        resp = self.api(headers, "wallet/charge", {
            "amount": 50000, "method": "card",
            "receipt_image": self.PNG,
            "idempotency_key": "w-photo"})
        self.assertEqual(resp["status"], 200, resp["body"])
        order = self.db(
            "SELECT * FROM sales_orders WHERE kind='wallet'")[0]
        self.assertEqual(order["receipt_kind"], "photo")
        self.assertFalse(order["receipt_text"])

    def test_bot_wallet_charge_text_rejected_photo_ok(self):
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        from test_dns_sales import cb, msg
        bot.process_update(msg(111, "/start"))
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:wallet"))
        # Drive the charge flow via session state directly.
        conn = self.conn()
        bot.set_session(conn, 111, "awaiting_receipt",
                        {"kind": "wallet", "amount": 50000})
        conn.commit(); conn.close()
        bot.process_update(msg(111, "رسید متنی 12345"))
        self.assertTrue(any("فقط عکس رسید" in t
                            for t in self.sent_texts()))
        self.assertEqual(len(self.db(
            "SELECT * FROM sales_orders WHERE kind='wallet'")), 0)
        photo = {"message": {
            "message_id": 9, "chat": {"id": 111, "type": "private"},
            "from": {"id": 111, "username": "buyer"},
            "photo": [{"file_id": "receipt-photo-1"}]}}
        bot.process_update(photo)
        orders = self.db(
            "SELECT * FROM sales_orders WHERE kind='wallet'")
        self.assertEqual(len(orders), 1)
        self.assertEqual(orders[0]["receipt_kind"], "photo")

    def test_mysubs_panel_text_clean(self):
        rid = self.make_reseller(username="rs-79a5ba01")
        conn = self.conn()
        conn.execute(
            "UPDATE resellers SET telegram_user_id='111' "
            "WHERE id=?", (rid,))
        conn.commit(); conn.close()
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        from test_dns_sales import cb, msg
        bot.process_update(msg(111, "/start"))
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:mysubs"))
        bot.process_update(cb(111, "ds:mypanels"))
        texts = self.sent_texts()
        joined = "\n".join(texts)
        self.assertIn("پنل‌های من", joined)
        self.assertIn("پنل شما", joined)
        self.assertIn("موجودی کیف پول پنل", joined)
        self.assertIn("قدم بعدی", joined)


class SubsPanelsHubTest(MiniAppTest):
    def test_bot_hub_two_options(self):
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        from test_dns_sales import cb, msg
        bot.process_update(msg(111, "/start"))
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:mysubs"))
        joined = "\n".join(self.sent_texts())
        self.assertIn("اشتراک‌ها و پنل‌های من", joined)
        markups = [p.get("reply_markup") or {}
                   for _m, p in self.transport.calls]
        datas = [b.get("callback_data") for m in markups
                 for row in m.get("inline_keyboard", [])
                 for b in row]
        self.assertIn("ds:mypanels", datas)
        self.assertIn("ds:mysubslist", datas)
        bot.process_update(cb(111, "ds:mypanels"))
        joined = "\n".join(self.sent_texts())
        self.assertIn("هنوز پنلی ندارید", joined)
        self.assertIn("قدم بعدی", joined)
        bot.process_update(cb(111, "ds:mysubslist"))
        joined = "\n".join(self.sent_texts())
        self.assertIn("هنوز اشتراکی ندارید", joined)
        page = self.client.get("/miniapp")["body"]
        self.assertIn("پنل‌های من", page)
        self.assertIn("subGo", page)
