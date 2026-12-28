# -*- coding: utf-8 -*-
"""Customer bug regressions (1.0.57): raw CSS on the subscription
page, missing IP-registration password, forced-join dead-end,
invisible card receipt, and the /resellers delivery 404."""

import base64
import html as html_mod
import os
import sys
import unittest
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import miniapp  # noqa: E402
from test_dns_sales import DnsSalesTest, cb, msg, photo_msg  # noqa: E402
from test_panel_host import FakeTelegramTransport  # noqa: E402

PNG = (b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
PNG_DATA = "data:image/png;base64," + base64.b64encode(
    PNG).decode()


def assert_portal_css(test, body):
    test.assertNotIn("&lt;style", body)
    test.assertNotIn("&lt;/style", body)
    head = body.split("</head>", 1)[0]
    test.assertIn("<style", head)
    test.assertIn("</style>", head)


class ThemeCssTest(DnsSalesTest):
    def make_user(self):
        conn = self.conn()
        conn.execute(
            "INSERT INTO node_users(id,node_id,customer,username,"
            "plan,created_at,updated_at) VALUES('u1','node1','c',"
            "'buyer1','gaming',?,?)",
            (self.clock[0], self.clock[0]))
        master.mint_user_delivery_secrets(self.panel_app, conn, "u1")
        user = master.get_node_user(conn, "u1")
        token = master.ensure_user_sub_token(
            self.panel_app, conn, user)
        conn.commit()
        conn.close()
        return token

    def test_every_builtin_theme_css_in_head(self):
        token = self.make_user()
        for theme in master.BUILTIN_THEMES:
            conn = self.conn()
            master.set_setting(conn, "active_sub_theme_id",
                               "builtin:" + theme[0])
            conn.commit()
            conn.close()
            resp = self.client.get("/sub/" + token)
            self.assertEqual(resp["status"], 200, theme[0])
            assert_portal_css(self, resp["body"])

    def test_custom_and_escaped_theme_css_in_head(self):
        token = self.make_user()
        doc = ("<!DOCTYPE html><html><head><style>"
               ":root{--bg:#000}body{background:var(--bg)}"
               "</style></head><body><h1>{{username}}</h1>"
               "</body></html>")
        for i, stored in enumerate(
                (doc, html_mod.escape(doc),
                 html_mod.escape(html_mod.escape(doc)))):
            conn = self.conn()
            conn.execute(
                "INSERT OR REPLACE INTO sub_themes(id,reseller_id,"
                "name,html,created_at) VALUES("
                "'custom1','','Custom',?,?)",
                (stored, self.clock[0]))
            master.set_setting(conn, "active_sub_theme_id",
                               "custom1")
            conn.commit()
            conn.close()
            resp = self.client.get("/sub/" + token)
            self.assertEqual(resp["status"], 200)
            assert_portal_css(self, resp["body"])
            # Round 22: the final portal always has a real
            # head (viewport/title); a double-escaped legacy
            # theme's CSS text lands in the body, not the head.
            if i < 2:
                self.assertIn("--bg:#000", resp["body"].split(
                    "</head>", 1)[0])
            else:
                self.assertIn("--bg:#000", resp["body"])
            self.assertEqual(
                resp["body"].count('name="viewport"'), 1)
            self.assertEqual(resp["body"].count("<title>"), 1)

    def test_zip_css_after_html_and_fragment_relocated(self):
        doc = ("<!DOCTYPE html><html><head></head><body>x"
               "</body></html><style>:root{--bg:#111}</style>")
        clean, _ = master.sanitize_theme_html(doc)
        self.assertLess(clean.index("--bg:#111"),
                        clean.index("</head>"))
        converted, _ = master.convert_imported_subscription_theme(
            "<style>:root{--bg:#222}</style><div>{{username}}</div>")
        self.assertLess(converted.index("--bg:#222"),
                        converted.index("</head>"))
        # Unescaping never resurrects a script.
        evil = html_mod.escape(
            "<html><head><style>:root{--bg:#000}</style>"
            "<script>alert(1)</script></head><body>x</body></html>")
        clean, _ = master.sanitize_theme_html(evil)
        self.assertNotIn("<script", clean)
        self.assertIn("<style>", clean)


class RegPasswordTest(DnsSalesTest):
    def test_admin_create_mints_and_delivery_shows(self):
        resp = self.client.post_form("/admin/nodes/users/new", {
            "node_id": "node1", "customer": "c", "username": "adm1",
            "plan": "gaming"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        rows = self.db("SELECT * FROM node_users WHERE "
                       "username='adm1'")
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["reg_password_hash"])
        self.assertTrue(rows[0]["reg_password_enc"])
        self.assertTrue(rows[0]["sub_token_hash"])
        location = dict(resp["headers"]).get("Location", "")
        self.client.cookies["wpd_lang"] = "fa"
        page = self.client.get(location)
        self.assertEqual(page["status"], 200)
        self.assertIn("رمز ثبت IP", page["body"])
        self.assertIn("/sub/", page["body"])

    def test_bot_provision_mints_without_inner_commit(self):
        self.enable_main_sales()
        offer_id = self.add_offer("main")
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        bot.process_update(msg(111, "/start"))
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        bot.process_update(photo_msg(111))
        order = self.db("SELECT * FROM sales_orders")[0]
        bot.process_update(cb(999, "ds:adm:ok:" + order["id"]))
        bot.process_update(cb(999, "ds:adm:okc:" + order["id"]))
        users = self.db("SELECT * FROM node_users")
        self.assertEqual(len(users), 1)
        self.assertTrue(users[0]["reg_password_hash"])
        self.assertTrue(users[0]["reg_password_enc"])
        self.assertTrue(any("رمز ثبت IP" in t
                            for t in self.sent_texts()))

    def test_backfill_legacy_and_portal_register(self):
        conn = self.conn()
        conn.execute(
            "INSERT INTO node_users(id,node_id,customer,username,"
            "plan,created_at,updated_at) VALUES('old1','node1',"
            "'c','oldbuyer','gaming',?,?)",
            (self.clock[0], self.clock[0]))
        conn.commit()
        fixed = master.backfill_user_reg_passwords(
            self.panel_app, conn)
        self.assertEqual(fixed, 1)
        user = master.get_node_user(conn, "old1")
        password = master.ensure_user_reg_password(
            self.panel_app, conn, user)
        token = master.ensure_user_sub_token(
            self.panel_app, conn, user)
        conn.close()
        resp = self.client.post_form(
            "/sub/%s/register-ip" % token,
            {"reg_password": password}, csrf=False)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        rows = self.db("SELECT registered_ip FROM node_users "
                       "WHERE id='old1'")
        self.assertTrue(rows[0]["registered_ip"])

    def test_backfill_without_app_skips_cleanly(self):
        conn = self.conn()
        for uid in ("old-none1", "old-none2"):
            conn.execute(
                "INSERT INTO node_users(id,node_id,customer,"
                "username,plan,created_at,updated_at) "
                "VALUES(?,'node1','c',?,'gaming',?,?)",
                (uid, uid, self.clock[0], self.clock[0]))
        conn.commit()
        with self.assertLogs(
                "rmd.panel_host", level="WARNING") as logs:
            fixed = master.backfill_user_reg_passwords(None, conn)
        self.assertEqual(fixed, 0)
        self.assertEqual(len(logs.output), 1)
        joined = "\n".join(logs.output)
        self.assertIn("skipped", joined)
        self.assertNotIn("Traceback", joined)
        self.assertNotIn("AttributeError", joined)
        for uid in ("old-none1", "old-none2"):
            user = master.get_node_user(conn, uid)
            self.assertEqual(
                (user["sub_token_hash"], user["sub_token_enc"],
                 user["reg_password_hash"],
                 user["reg_password_enc"]),
                ("", "", "", ""))
        with self.assertRaises(master.SecretError):
            master.encrypt_secret(None, "x")
        self.assertEqual(
            master.backfill_user_reg_passwords(
                self.panel_app, conn), 2)
        user = master.get_node_user(conn, "old-none1")
        self.assertTrue(all(user[c] for c in (
            "sub_token_hash", "sub_token_enc",
            "reg_password_hash", "reg_password_enc")))
        conn.close()

    def test_empty_hash_portal_message_not_wrong(self):
        conn = self.conn()
        conn.execute(
            "INSERT INTO node_users(id,node_id,customer,username,"
            "plan,created_at,updated_at) VALUES('old2','node1',"
            "'c','old2','gaming',?,?)",
            (self.clock[0], self.clock[0]))
        master.mint_user_delivery_secrets(
            self.panel_app, conn, "old2")
        user = master.get_node_user(conn, "old2")
        token = master.ensure_user_sub_token(
            self.panel_app, conn, user)
        conn.execute(
            "UPDATE node_users SET reg_password_hash='',"
            "reg_password_enc='' WHERE id='old2'")
        conn.commit()
        conn.close()
        self.client.cookies["wpd_lang"] = "fa"
        resp = self.client.post_form(
            "/sub/%s/register-ip" % token,
            {"reg_password": "whatever"}, csrf=False)
        self.assertIn("از فروشنده بگیرید", resp["body"])
        self.assertNotIn("رمز ثبت IP اشتباه است", resp["body"])

    def test_enc_without_hash_repaired(self):
        conn = self.conn()
        conn.execute(
            "INSERT INTO node_users(id,node_id,customer,username,"
            "plan,created_at,updated_at) VALUES('old3','node1',"
            "'c','old3','gaming',?,?)",
            (self.clock[0], self.clock[0]))
        master.mint_user_delivery_secrets(
            self.panel_app, conn, "old3")
        user = master.get_node_user(conn, "old3")
        password = master.ensure_user_reg_password(
            self.panel_app, conn, user)
        token = master.ensure_user_sub_token(
            self.panel_app, conn, user)
        conn.execute(
            "UPDATE node_users SET reg_password_hash='' "
            "WHERE id='old3'")
        conn.commit()
        shown = master.ensure_user_reg_password(
            self.panel_app, conn, user)
        self.assertEqual(shown, password)
        conn.close()
        resp = self.client.post_form(
            "/sub/%s/register-ip" % token,
            {"reg_password": password}, csrf=False)
        self.assertEqual(resp["status"], 200)


class JoinTransport(FakeTelegramTransport):
    def __init__(self):
        super().__init__()
        self.statuses = {}
        self.errors = {}

    def __call__(self, url, payload, timeout):
        method = url.rsplit("/", 1)[-1]
        if method == "getChatMember":
            self.calls.append((method, dict(payload or {})))
            uid = str(payload.get("user_id"))
            if uid in self.errors:
                return {"ok": False,
                        "description": self.errors[uid]}
            if uid == "1":
                return {"ok": True,
                        "result": {"status": "administrator"}}
            return {"ok": True, "result": self.statuses.get(
                uid, {"status": "left"})}
        if method == "getChat":
            self.calls.append((method, dict(payload or {})))
            if str(payload.get("chat_id")) == "@missing":
                return {"ok": False,
                        "description": "Bad Request: chat not found"}
            return {"ok": True, "result": {"title": "کانال تست"}}
        return super().__call__(url, payload, timeout)


class ForcedJoinTest(DnsSalesTest):
    def setUp(self):
        super().setUp()
        self.transport = JoinTransport()
        self.panel_app.cfg["telegram_transport"] = self.transport
        self.client.telegram_transport = self.transport
        self.client.app.panel_app.cfg["telegram_transport"] = \
            self.transport
        self.enable_main_sales()
        conn = self.conn()
        dns_sales.update_bot_config(conn, "main", {
            "join_channels": [{
                "chat": "@mychannel", "title": "کانال",
                "link": "https://t.me/mychannel"}]},
            now=self.clock[0])
        conn.commit()
        conn.close()
        self.bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        self.bot.process_update(msg(111, "/start"))
        self.bot.process_update(cb(111, "ds:rules:accept"))

    def settings(self):
        conn = self.conn()
        settings = dns_sales.main_settings(self.panel_app, conn)
        conn.close()
        return settings

    def test_statuses(self):
        settings = self.settings()
        for status, joined in (
                ({"status": "member"}, True),
                ({"status": "administrator"}, True),
                ({"status": "creator"}, True),
                ({"status": "restricted", "is_member": True}, True),
                ({"status": "restricted", "is_member": False},
                 False),
                ({"status": "left"}, False),
                ({"status": "kicked"}, False)):
            self.transport.statuses["111"] = status
            missing, unverifiable = self.bot.join_check(
                settings, "tok", 111)
            self.assertEqual(bool(missing), not joined, status)
            self.assertEqual(unverifiable, [])

    def test_joined_check_shows_main_menu(self):
        self.transport.statuses["111"] = {"status": "left"}
        self.bot.process_update(cb(111, "ds:buy"))
        self.assertTrue(any("عضو شوید" in t
                            for t in self.sent_texts()))
        self.transport.statuses["111"] = {"status": "member"}
        self.bot.process_update(cb(111, "ds:joincheck"))
        self.assertTrue(any("عضویت شما تأیید شد" in t
                            for t in self.sent_texts()))

    def test_api_error_does_not_lock_buyer(self):
        self.transport.errors["111"] = (
            "Bad Request: member list is inaccessible")
        self.bot.process_update(cb(111, "ds:buy"))
        texts = self.sent_texts()
        self.assertTrue(any("تقصیر شما نیست" in t for t in texts))
        self.assertTrue(any("ادمین کانال نیست" in t
                            for t in texts))

    def test_channel_parsing(self):
        clean = dns_sales._clean_join_channel
        self.assertEqual(clean({"chat": "https://t.me/name/"})
                         ["chat"], "@name")
        self.assertEqual(
            clean({"chat": "https://t.me/c/1234567890/5"})
            ["chat"], "-1001234567890")
        self.assertEqual(clean({"chat": "1234567890",
                                "link": "https://t.me/+abc"})
                         ["chat"], "-1001234567890")
        self.assertIsNone(clean({"chat": "https://t.me/+abc"}))
        private = clean({"chat": "-1001234567890",
                         "link": "https://t.me/+abc"})
        self.assertEqual(private["link"], "https://t.me/+abc")

    def test_panel_add_validates_bot_admin(self):
        # Bot is admin in this transport: add succeeds.
        resp = self.client.post_form("/admin/sales", {
            "section": "join", "action": "add",
            "join_chat": "@otherchannel", "join_title": "",
            "join_link": ""})
        self.assertEqual(resp["status"], 302)
        conn = self.conn()
        channels = dns_sales.bot_config(conn, "main")[
            "join_channels"]
        conn.close()
        self.assertIn("@otherchannel",
                      [c["chat"] for c in channels])
        # Missing channel: rejected with a clear warning, unsaved.
        resp = self.client.post_form("/admin/sales", {
            "section": "join", "action": "add",
            "join_chat": "@missing", "join_title": "",
            "join_link": ""})
        location = urllib.parse.unquote(
            dict(resp["headers"]).get("Location", ""))
        self.assertIn("err=", location)
        conn = self.conn()
        channels = dns_sales.bot_config(conn, "main")[
            "join_channels"]
        conn.close()
        self.assertNotIn("@missing", [c["chat"] for c in channels])


class ReceiptTest(DnsSalesTest):
    def charge_flow(self, bot, user=111):
        bot.process_update(msg(user, "/start"))
        bot.process_update(cb(user, "ds:rules:accept"))
        bot.process_update(cb(user, "ds:charge:100000"))
        bot.process_update(cb(user, "ds:pay:card"))
        bot.process_update(photo_msg(user))

    def admin_buttons(self):
        out = []
        for _m, payload in self.transport.calls:
            markup = payload.get("reply_markup") or {}
            for row in markup.get("inline_keyboard") or []:
                for button in row:
                    if button.get("callback_data"):
                        out.append(button["callback_data"])
        return out

    def test_wallet_charge_receipt_full_path(self):
        self.enable_main_sales()
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        self.charge_flow(bot)
        orders = self.db("SELECT * FROM sales_orders")
        self.assertEqual(len(orders), 1)
        order = orders[0]
        self.assertEqual(order["kind"], "wallet")
        self.assertEqual(order["status"], "pending")
        # Admin notification carries approve for a wallet charge.
        self.assertIn("ds:adm:ok:" + order["id"],
                      self.admin_buttons())
        # Visible in the web panel with a receipt link.
        page = self.client.get("/admin/sales?tab=stats")
        self.assertEqual(page["status"], 200)
        self.assertIn("/receipt", page["body"])
        # Receipt image route serves the Telegram photo bytes.
        self.panel_app.cfg["telegram_file_downloader"] = \
            lambda url: PNG
        self.client.app.panel_app.cfg[
            "telegram_file_downloader"] = lambda url: PNG
        self.transport.calls.clear()
        orig = self.transport.__call__

        def with_getfile(url, payload, timeout):
            if url.rsplit("/", 1)[-1] == "getFile":
                return {"ok": True,
                        "result": {"file_path": "photos/r.jpg"}}
            return orig(url, payload, timeout)
        self.panel_app.cfg["telegram_transport"] = with_getfile
        self.client.app.panel_app.cfg["telegram_transport"] = \
            with_getfile
        resp = self.client.get(
            "/admin/sales/orders/%s/receipt" % order["id"])
        self.assertEqual(resp["status"], 200, resp["body"][:200])
        # Approve from the notification button credits the wallet.
        bot.process_update(cb(999, "ds:adm:ok:" + order["id"]))
        bot.process_update(cb(999, "ds:adm:okc:" + order["id"]))
        conn = self.conn()
        balance = dns_sales.wallet_balance(conn, "main", 111)
        conn.close()
        self.assertEqual(balance, 100000)

    def test_photo_without_flow_not_silent(self):
        self.enable_main_sales()
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        bot.process_update(msg(111, "/start"))
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(photo_msg(111))
        self.assertEqual(self.db("SELECT * FROM sales_orders"), [])
        self.assertTrue(any("ثبت نشد" in t
                            for t in self.sent_texts()))

    def test_start_preserves_receipt_flow(self):
        self.enable_main_sales()
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        bot.process_update(msg(111, "/start"))
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:charge:100000"))
        bot.process_update(cb(111, "ds:pay:card"))
        bot.process_update(msg(111, "/start"))
        bot.process_update(photo_msg(111))
        orders = self.db("SELECT * FROM sales_orders")
        self.assertEqual(len(orders), 1)
        self.assertEqual(orders[0]["status"], "pending")

    def test_photo_send_failure_falls_back_to_text(self):
        self.enable_main_sales()

        class PhotoFail(FakeTelegramTransport):
            def __call__(self, url, payload, timeout):
                if url.rsplit("/", 1)[-1] == "sendPhoto":
                    self.calls.append(("sendPhoto", dict(payload)))
                    return {"ok": False,
                            "description": "Bad Request: wrong "
                                           "file identifier"}
                return super().__call__(url, payload, timeout)

        transport = PhotoFail()
        self.transport = transport
        self.panel_app.cfg["telegram_transport"] = transport
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=transport)
        self.charge_flow(bot)
        orders = self.db("SELECT * FROM sales_orders")
        self.assertEqual(len(orders), 1)
        self.assertTrue(any("ارسال عکس رسید ناموفق" in t
                            for t in self.sent_texts()))
        self.assertIn("ds:adm:ok:" + orders[0]["id"],
                      self.admin_buttons())

    def test_no_admin_buyer_told_truth(self):
        self.enable_main_sales()
        conn = self.conn()
        master.set_setting(conn, "bot_manager_chat_id", "")
        conn.commit()
        conn.close()
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        self.charge_flow(bot)
        self.assertEqual(
            len(self.db("SELECT * FROM sales_orders")), 1)
        self.assertTrue(any("اعلان تلگرام مدیر ارسال نشد" in t
                            for t in self.sent_texts()))


class DeliveryLinkTest(DnsSalesTest):
    def test_resellers_alias_and_login_url(self):
        conn = self.conn()
        url = master.reseller_login_url(self.panel_app, conn)
        conn.close()
        parsed = urllib.parse.urlparse(url)
        self.assertEqual(parsed.path, "/reseller/login")
        resp = self.client.request(
            "GET", parsed.path,
            headers={"Host": parsed.hostname})
        self.assertEqual(resp["status"], 200)
        for alias in ("/resellers", "/resellers/login"):
            resp = self.client.request(
                "GET", alias,
                headers={"Host": parsed.hostname})
            self.assertIn(resp["status"], (200, 302), alias)
            if resp["status"] == 302:
                self.assertEqual(
                    dict(resp["headers"]).get("Location"),
                    "/reseller/login")

    def test_trial_delivery_link_valid_no_admin_leak(self):
        self.enable_main_sales()
        conn = self.conn()
        master.set_setting(conn, "dns_sales_panel_trial_days", "1")
        conn.commit()
        conn.close()
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        bot.process_update(msg(111, "/start"))
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:paneltrial"))
        texts = "\n".join(self.sent_texts())
        self.assertIn("/reseller/login", texts)
        self.assertNotIn("/admin/resellers", texts)
        self.assertNotIn("/resellers\n", texts)

    def test_buyer_links_have_no_hidden_path(self):
        self.panel_app.cfg["central_url"] = \
            "https://panel.example.com/secret-admin-path"
        self.assertEqual(
            master.public_base_url(self.panel_app),
            "https://panel.example.com")
        conn = self.conn()
        self.assertEqual(
            miniapp.miniapp_url(self.panel_app, conn, "main"),
            "https://panel.example.com/miniapp?v="
            + master.PANEL_VERSION)
        conn.close()


if __name__ == "__main__":
    unittest.main()


def load_tests(loader, tests, pattern):
    """Only this module's own tests, not the inherited harness
    suite from DnsSalesTest."""
    suite = unittest.TestSuite()
    for cls in (ThemeCssTest, RegPasswordTest, ForcedJoinTest,
                ReceiptTest, DeliveryLinkTest):
        for name in loader.getTestCaseNames(cls):
            if name in cls.__dict__:
                suite.addTest(cls(name))
    return suite
