# -*- coding: utf-8 -*-
"""One Telegram manager + prefilled bot texts (master panel)."""
import os
import re
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
from test_license_server import login, make_client  # noqa: E402


class TelegramSimplifyMasterTest(unittest.TestCase):
    def setUp(self):
        self.client = make_client(self)
        login(self.client)
        self.client.get("/lang/fa")

    def setting(self, key):
        conn = sqlite3.connect(self.client.db_path)
        try:
            row = conn.execute(
                "SELECT value FROM settings WHERE key=?",
                (key,)).fetchone()
            return row[0] if row else ""
        finally:
            conn.close()

    def set_setting(self, key, value):
        conn = sqlite3.connect(self.client.db_path)
        try:
            conn.execute(
                "INSERT INTO settings(key,value) VALUES(?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value))
            conn.commit()
        finally:
            conn.close()

    def bot_form(self):
        resp = self.client.get("/admin/settings?tab=bot")
        self.assertEqual(resp["status"], 200)
        return resp["body"]

    def test_one_manager_and_prefilled_texts(self):
        body = self.bot_form()
        # One manager block + one public contact field.
        self.assertIn("مدیر تلگرام", body)
        self.assertEqual(body.count('name="bot_contact_username"'), 1)
        self.assertIn("@YourSupport", body)
        self.assertIn("اتصال / اتصال دوبارهٔ مدیر", body)
        # Numeric destination fields exist only inside advanced.
        advanced = body.split("پیشرفته (مقصدهای جایگزین", 1)[1]
        for field in ("bot_admin_telegram_id", "bot_alert_telegram_id",
                      "bot_renewal_telegram_id", "bot_backup_chat_id"):
            self.assertEqual(body.count('name="%s"' % field), 1, field)
            self.assertIn('name="%s"' % field, advanced)
            self.assertIn('name="%s" dir="ltr" value=""' % field, body)
        # Every template box is prefilled with the effective text,
        # carries its default for reset, and has preview + reset.
        for key in master.BOT_TEXT_KEYS:
            self.assertIn('name="bot_%s"' % key, body)
            default = master.BOT_TEXT_DEFAULTS[key]
            self.assertIn(master.esc(default), body, key)
        self.assertEqual(body.count("data-reset-text"),
                         len(master.BOT_TEXT_KEYS) + 1)  # + JS selector
        self.assertIn("بازگردانی پیش‌فرض", body)
        self.assertIn("پیش‌نمایش", body)
        self.assertIn('data-text-lang-btn="fa"', body)
        self.assertIn('data-text-lang-btn="en"', body)
        # No empty textarea.
        for match in re.finditer(
                r'<textarea name="bot_(\w+)"[^>]*>(.*?)</textarea>',
                body, re.S):
            self.assertTrue(match.group(2).strip(), match.group(1))

    def test_custom_text_shown_and_default_save_stores_nothing(self):
        self.set_setting("bot_welcome_fa", "خوش‌آمد سفارشی من")
        body = self.bot_form()
        self.assertIn("خوش‌آمد سفارشی من", body)
        # Save with every box at its default (reset state): nothing
        # becomes a stored override, behaviour is unchanged.
        form = {"bot_contact_username": "@YourSupport"}
        for key in master.BOT_TEXT_KEYS:
            form["bot_" + key] = master.BOT_TEXT_DEFAULTS[key]
        for plan in master.PLANS:
            form["plan_%s_price" % plan] = "100000"
            form["plan_%s_months" % plan] = "1"
            form["plan_%s_days" % plan] = "0"
            form["plan_%s_max_clients" % plan] = "10"
        self.client.get("/admin/settings?tab=bot")
        resp = self.client.post_form("/admin/bot", form)
        self.assertEqual(resp["status"], 302, resp["body"][:400])
        for key in master.BOT_TEXT_KEYS:
            self.assertEqual(self.setting("bot_" + key), "", key)
        self.assertEqual(master.effective_bot_text(
            "welcome_fa", self.setting("bot_welcome_fa"),
            self.setting("bot_welcome_text")),
            master.BOT_TEXT_DEFAULTS["welcome_fa"])

    def test_destinations_default_to_manager(self):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        try:
            app = self.client.app
            master.register_admin_chat(conn, "555777", "YourSupport")
            conn.commit()
            settings = master.load_bot_settings(app, conn)
            self.assertEqual(settings["manager_chat_id"], "555777")
            self.assertEqual(settings["destinations"], {
                "alert": "555777", "renewal": "555777",
                "backup": "555777", "orders": "555777"})
            self.assertEqual(settings["destination_overrides"], {
                "alert": "", "renewal": "", "backup": "", "orders": ""})
            backup = master.load_backup_settings(app, conn)
            self.assertEqual(backup["recipient_id"], "555777")
            self.assertEqual(backup["recipient_override"], "")
            # An advanced override wins only for its own destination.
            master.set_setting(conn, "bot_alert_telegram_id", "999111")
            conn.commit()
            settings = master.load_bot_settings(app, conn)
            self.assertEqual(settings["destinations"]["alert"], "999111")
            self.assertEqual(settings["destinations"]["renewal"], "555777")
            self.assertEqual(
                settings["destination_overrides"]["alert"], "999111")
        finally:
            conn.close()
        body = self.bot_form()
        self.assertIn("وصل است: @YourSupport", body)


if __name__ == "__main__":
    unittest.main(verbosity=2)
