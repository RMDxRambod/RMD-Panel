# -*- coding: utf-8 -*-
"""Regressions from the 2026-12-22 host deploy:

- Passenger loads passenger_wsgi.py as module ``app``; it must not
  import itself (RecursionError) and dns_sales must share the module.
- migrate_db backfills trial identities; register_trial_identities
  must exist and be idempotent.
- Stored exact old license-shop welcome defaults migrate to the DNS
  welcome; custom text is never rewritten.
- Subscription page/guide: no ports/SNI, register-IP button present
  in every builtin theme preview.
"""
import importlib.util
import os
import re
import sqlite3
import sys
import unittest

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_license_server import login, make_client  # noqa: E402


class PassengerLoaderTest(unittest.TestCase):
    def test_loaded_as_app_does_not_recurse(self):
        # Fresh interpreter, like Passenger: startup file loaded
        # under the module name "app" must not import itself, and
        # dns_sales (`import app as master`) shares the instance.
        import subprocess
        code = (
            "import importlib.util, sys;"
            "spec=importlib.util.spec_from_file_location("
            "'app', %r);"
            "m=importlib.util.module_from_spec(spec);"
            "spec.loader.exec_module(m);"
            "assert callable(m.application);"
            "import dns_sales;"
            "assert dns_sales.master is sys.modules['app'];"
            "assert hasattr(dns_sales.master, 'create_app');"
            "print('passenger-ok')"
            % os.path.join(BASE, "passenger_wsgi.py"))
        out = subprocess.run([sys.executable, "-c", code], cwd=BASE,
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        self.assertIn("passenger-ok", out.stdout)


class MigrateRegressionTest(unittest.TestCase):
    def fresh_db(self):
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        return conn

    def test_trial_backfill_and_welcome_migration(self):
        conn = self.fresh_db()
        panel.migrate_db(conn)
        conn.execute(
            "INSERT INTO licenses(id,customer,plan,issued_at,is_trial,"
            "telegram_id,created_at,updated_at,activation_key_hash) "
            "VALUES('t1','c','combined',1,1,'@buyer',100,100,'h1')")
        conn.execute(
            "INSERT INTO settings(key,value) VALUES('bot_welcome_text',?)",
            (panel.LEGACY_WELCOME_FA[0],))
        conn.execute(
            "INSERT INTO settings(key,value) VALUES('bot_welcome_fa',?)",
            ("متن سفارشی من با لایسنس",))
        conn.execute(
            "INSERT INTO settings(key,value) VALUES('bot_welcome_en',?)",
            (panel.LEGACY_WELCOME_EN[0],))
        conn.commit()
        panel.migrate_db(conn)  # must not raise / duplicate
        panel.migrate_db(conn)
        rows = conn.execute(
            "SELECT kind,license_id FROM trial_identities").fetchall()
        self.assertEqual([(r[0], r[1]) for r in rows],
                         [("telegram_id", "t1")])
        settings = dict(conn.execute(
            "SELECT key,value FROM settings WHERE key LIKE "
            "'bot_welcome%'").fetchall())
        self.assertEqual(settings["bot_welcome_text"],
                         panel.BOT_TEXT_DEFAULTS["welcome_fa"])
        self.assertEqual(settings["bot_welcome_en"],
                         panel.BOT_TEXT_DEFAULTS["welcome_en"])
        self.assertEqual(settings["bot_welcome_fa"],
                         "متن سفارشی من با لایسنس")
        conn.close()

    def test_effective_text_custom_untouched(self):
        self.assertEqual(
            panel.effective_bot_text("welcome_fa", "سلام لایسنس من"),
            "سلام لایسنس من")
        self.assertEqual(
            panel.effective_bot_text(
                "welcome_fa", panel.LEGACY_WELCOME_FA[1]),
            panel.BOT_TEXT_DEFAULTS["welcome_fa"])


class SubscriptionGuideTest(unittest.TestCase):
    def setUp(self):
        self.client = make_client(self)
        login(self.client)
        self.client.get("/lang/fa")

    def test_all_theme_previews_have_register_and_clean_guide(self):
        for key, _fa, _en, _style in panel.BUILTIN_THEMES:
            body = self.client.get(
                "/admin/themes/builtin/%s/preview" % key)["body"]
            self.assertIn("ثبت IP من", body, key)
            self.assertIn("راهنمای تنظیم، قدم‌به‌قدم", body, key)
            for bad in ("SNI", "443", "DNS 53", "gateway", "heartbeat"):
                self.assertNotIn(bad, body, (key, bad))

    def test_fa_admin_pages_no_tech_jargon(self):
        for path in ("/admin/dashboard", "/admin/nodes",
                     "/admin/resellers", "/admin/settings",
                     "/admin/sales"):
            body = self.client.get(path)["body"]
            body = re.sub(r"<(style|script)[^>]*>.*?</\1>", "",
                          body, flags=re.S)
            body = re.sub(r"<[^>]+>", " ", body)
            for bad in ("افزودن gateway", "نام gateway", "gatewayها",
                        "heartbeat", "tenant", "نود منطقی",
                        "دامنه‌های SNI", "لایسنس"):
                self.assertNotIn(bad, body, (path, bad))


class AddUserButtonTest(unittest.TestCase):
    def setUp(self):
        self.client = make_client(self)
        login(self.client)
        self.client.get("/lang/fa")

    def db(self, sql, params=()):
        conn = sqlite3.connect(self.client.db_path)
        try:
            return conn.execute(sql, params).fetchall()
        finally:
            conn.close()

    def test_admin_users_add_button_and_create(self):
        body = self.client.get("/admin/users")["body"]
        self.assertIn("+ افزودن کاربر", body)
        self.assertIn('data-open="add-user-modal"', body)
        self.assertNotIn("افزودن از بخش نودها", body)
        self.assertIn("هنوز نودی وصل نشده است", body)
        conn = sqlite3.connect(self.client.db_path)
        now = 1_800_000_000
        conn.execute(
            "INSERT INTO gateways(id,name,enabled,approval_status,"
            "created_at,updated_at) VALUES('gw1','سرور یک',1,"
            "'approved',?,?)", (now, now))
        conn.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,enabled,"
            "plan,created_at,updated_at) VALUES('n1','gw1','t1',"
            "'نود یک',1,'combined',?,?)", (now, now))
        conn.commit(); conn.close()
        body = self.client.get("/admin/users")["body"]
        self.assertIn("نود یک — سرور یک · آفلاین", body)
        self.assertIn("آفلاین است؛ کاربر ساخته می‌شود", body)
        resp = self.client.post_form("/admin/nodes/users/new", {
            "return_to": "users", "node_id": "n1",
            "username": "buyer1", "customer": "خریدار",
            "plan": "combined", "registered_ip": "",
            "traffic_cap_gb": "0", "max_clients": "1",
            "expires_at_input": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        self.assertIn("/admin/users",
                      dict(resp["headers"]).get("Location", ""))
        self.assertEqual(
            self.db("SELECT username FROM node_users"), [("buyer1",)])

    def test_reseller_users_add_button(self):
        resp = self.client.post_form("/admin/resellers/new", {
            "username": "res1", "password": "Reseller-Pass-1",
            "name": "res1", "brand_name": "res1", "max_users": "10",
            "traffic_cap_gb": "100", "expires_at_input": "",
            "allowed_plans": ["gaming", "social", "combined"],
            "node_mode": "own", "node_ids": []})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        from test_license_server import Client
        rc = Client(self.client.app)
        rc.get("/reseller/login")
        resp = rc.post_form("/reseller/login", {
            "username": "res1", "password": "Reseller-Pass-1"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        rc.get("/lang/fa")
        body = rc.get("/reseller/users")["body"]
        self.assertIn("+ افزودن کاربر", body)
        self.assertIn('data-open="add-user-modal"', body)
        self.assertIn("هنوز نودی وصل نشده است", body)


if __name__ == "__main__":
    unittest.main()
