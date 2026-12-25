# -*- coding: utf-8 -*-
"""Simple master UX + automatic Telegram webhook tests."""

import os
import sqlite3
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
from test_panel_host import login, make_client  # noqa: E402

TOKEN = "123456789:AAEtest-token-value-for-tests-only-1234"
TOKEN2 = "987654321:AAEsecond-test-token-value-for-tests-5678"


class SimpleMasterWebhookTest(unittest.TestCase):
    def setUp(self):
        self.client = make_client(self)
        login(self.client)
        self.client.get("/lang/fa")

    def rows(self, sql, params=()):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        try:
            return conn.execute(sql, params).fetchall()
        finally:
            conn.close()

    def setting(self, key):
        row = self.rows("SELECT value FROM settings WHERE key=?", (key,))
        return row[0]["value"] if row else ""

    def save_bot(self, enabled=True, token=TOKEN):
        form = {
            "bot_token": token,
            "bot_admin_telegram_id": "424242",
            "bot_welcome_text": "سلام",
        }
        if enabled:
            form["bot_enabled"] = "on"
        for plan in master.PLANS:
            form["plan_%s_enabled" % plan] = "on"
            form["plan_%s_price" % plan] = "100000"
            form["plan_%s_months" % plan] = "1"
            form["plan_%s_days" % plan] = "0"
            form["plan_%s_max_clients" % plan] = "10"
            form["plan_%s_allowed_%s" % (plan, plan)] = "on"
        self.client.get("/admin/settings?tab=bot")
        return self.client.post_form("/admin/bot", form)

    def test_simple_navigation_dashboard_settings_no_legacy(self):
        resp = self.client.get("/admin/dashboard")
        self.assertEqual(resp["status"], 200)
        for label in ("داشبورد", "نودها", "کاربران", "نماینده‌ها",
                      "پنل تحت وب ربات", "تنظیمات"):
            self.assertIn(label, resp["body"])
        self.assertNotIn("/admin/retired-model", resp["body"])
        self.assertNotIn("/admin/orders", resp["body"])
        self.assertIn('action="/admin/users"', resp["body"])
        for path in ("/admin/retired-model", "/admin/retired-model/new",
                     "/admin/orders"):
            self.assertEqual(self.client.get(path)["status"], 404)
        for tab, label in (("general", "عمومی"), ("bot", "ربات فروش"),
                           ("backup", "بکاپ"), ("appearance", "ظاهر")):
            resp = self.client.get("/admin/settings?tab=" + tab)
            self.assertEqual(resp["status"], 200)
            self.assertIn(label, resp["body"])
            self.assertNotIn("Cron Jobs", resp["body"])

    def test_save_bot_registers_webhook_and_start_works(self):
        resp = self.save_bot()
        self.assertEqual(resp["status"], 302)
        self.assertIn("tab=bot&msg=bot_connected",
                      dict(resp["headers"]).get("Location", ""))
        methods = [m for m, _ in self.client.telegram_transport.calls]
        self.assertIn("getMe", methods)
        self.assertIn("setWebhook", methods)
        self.assertIn("getWebhookInfo", methods)
        self.assertEqual(self.setting("bot_webhook_status"), "connected")
        self.assertEqual(self.setting("bot_username"), "RambodSalesBot")
        secret = self.client.telegram_transport.webhook["secret_token"]
        self.assertTrue(secret)
        self.assertNotEqual(self.setting("bot_webhook_secret_hash"), secret)
        self.assertNotIn(secret, self.client.get(
            "/admin/settings?tab=bot")["body"])

        update = {"update_id": 1001, "message": {
            "message_id": 1, "chat": {"id": 777001, "type": "private"},
            "from": {"id": 777001, "username": "buyer"},
            "text": "/start"}}
        resp = self.client.post_json(
            "/telegram/webhook", update,
            headers={"X-Telegram-Bot-Api-Secret-Token": "wrong"})
        self.assertEqual(resp["status"], 403)
        resp = self.client.post_json(
            "/telegram/webhook", update,
            headers={"X-Telegram-Bot-Api-Secret-Token": secret})
        self.assertEqual(resp["status"], 200, resp["body"])
        sent = [p for m, p in self.client.telegram_transport.calls
                if m == "sendMessage"]
        self.assertTrue(sent)
        self.assertIn("قوانین خرید", sent[-1]["text"])
        # Telegram retry of the same update is deduplicated.
        resp = self.client.post_json(
            "/telegram/webhook", update,
            headers={"X-Telegram-Bot-Api-Secret-Token": secret})
        self.assertEqual(resp["status"], 200)
        sent_after = [p for m, p in self.client.telegram_transport.calls
                      if m == "sendMessage"]
        self.assertEqual(len(sent_after), len(sent))

    def test_disable_and_token_change_update_webhook(self):
        self.save_bot()
        first_secret = self.client.telegram_transport.webhook[
            "secret_token"]
        resp = self.save_bot(token=TOKEN2)
        self.assertEqual(resp["status"], 302)
        methods = [m for m, _ in self.client.telegram_transport.calls]
        self.assertIn("deleteWebhook", methods)
        self.assertNotEqual(
            self.client.telegram_transport.webhook["secret_token"],
            first_secret)
        resp = self.save_bot(enabled=False, token="")
        self.assertEqual(resp["status"], 302)
        self.assertIn("msg=bot_disconnected",
                      dict(resp["headers"]).get("Location", ""))
        self.assertEqual(self.client.telegram_transport.webhook, {})
        self.assertEqual(self.setting("bot_webhook_status"), "disabled")
        self.assertEqual(self.setting("bot_webhook_secret_hash"), "")

    def test_existing_saved_token_auto_connects_on_panel_open(self):
        app_obj = master.PanelApp(master.load_config(
            {"db_path": self.client.db_path}))
        conn = app_obj.db()
        try:
            master.set_setting(conn, "bot_enabled", "1")
            master.set_setting(conn, "bot_token_enc",
                               master.encrypt_secret(app_obj, TOKEN))
            conn.commit()
        finally:
            conn.close()
        self.client.telegram_transport.calls.clear()
        resp = self.client.get("/admin/dashboard")
        self.assertEqual(resp["status"], 200)
        # Auto-connect runs off the request path (an admin page
        # load must never wait for Telegram -- the 503 fix), so
        # poll briefly for the background sync to land, then a
        # fresh page load shows the connected state.
        deadline = time.time() + 10
        methods = []
        while time.time() < deadline:
            methods = [m for m, _
                       in self.client.telegram_transport.calls]
            if "setWebhook" in methods and \
                    self.setting("bot_webhook_status") == "connected":
                break
            time.sleep(0.05)
        self.assertIn("setWebhook", methods)
        self.assertEqual(self.setting("bot_webhook_status"), "connected")
        resp = self.client.get("/admin/dashboard")
        self.assertEqual(resp["status"], 200)
        self.assertIn("متصل", resp["body"])

    def test_test_connection_repairs_webhook(self):
        self.save_bot()
        self.client.telegram_transport.webhook = {}
        self.client.get("/admin/settings?tab=bot")
        resp = self.client.post_form("/admin/bot/test-connection", {})
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertIn("اتصال تلگرام فعال است", resp["body"])
        self.assertEqual(
            self.client.telegram_transport.webhook["url"],
            "https://panel.example.com/telegram/webhook")


if __name__ == "__main__":
    unittest.main()
