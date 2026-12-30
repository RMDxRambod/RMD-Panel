# -*- coding: utf-8 -*-
"""Round 59 regressions (panel-host Python).

1. Bot panel-password reset did not revoke active reseller
   sessions, unlike every other password-change path.
2. Loopback webhook gap: test checked loopback/admin, but a
   scoped webhooks:write key could PATCH (without a url field,
   e.g. enable) or rotate-secret the admin's loopback webhook.
   Every mutating/triggering operation on an existing loopback
   webhook is now admin-only; admin and non-loopback behaviour
   is unchanged.
"""
import json
import os
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
from test_dns_sales import cb  # noqa: E402
from test_panel_host import (  # noqa: E402
    FakeTelegramTransport, login, make_client)
from test_public_api_webhooks import ApiBase  # noqa: E402


class BotResetRevokesSessionsTest(unittest.TestCase):
    def setUp(self):
        self.clock = [1_800_000_000]
        self.transport = FakeTelegramTransport()
        self.client = make_client(
            self, now_fn=lambda: self.clock[0],
            telegram_transport=self.transport)
        login(self.client)
        self.panel_app = master.PanelApp(
            master.load_config({
                "db_path": self.client.db_path,
                "now_fn": lambda: self.clock[0],
                "telegram_transport": self.transport,
            }))
        conn = self.panel_app.db()
        now = self.clock[0]
        for rid, username, tg in (
                ("res-target", "target", "111"),
                ("res-other", "other", "333")):
            conn.execute(
                "INSERT INTO resellers(id,username,password_hash,"
                "name,brand_name,enabled,allowed_plans,"
                "telegram_user_id,created_at,updated_at) "
                "VALUES(?,?,?,'','Brand',1,'[\"gaming\"]',?,?,?)",
                (rid, username,
                 master.hash_password("password123",
                                      iterations=1000),
                 tg, now, now))
        for token_hash, rid in (
                ("hash-target-1", "res-target"),
                ("hash-target-2", "res-target"),
                ("hash-other-1", "res-other")):
            conn.execute(
                "INSERT INTO reseller_sessions(token_hash,"
                "reseller_id,created_at,expires_at) "
                "VALUES(?,?,?,?)",
                (token_hash, rid, now, now + 86400))
        master.set_setting(conn, "dns_sales_enabled", "1")
        master.set_setting(conn, "dns_sales_card_number",
                           "6037991234567890")
        master.set_setting(conn, "dns_sales_card_holder",
                           "Holder")
        master.set_setting(conn, "bot_enabled", "1")
        master.set_setting(
            conn, "bot_token_enc",
            master.encrypt_secret(self.panel_app,
                                  "123:main-token"))
        master.set_setting(conn, "bot_manager_chat_id", "999")
        conn.commit()
        conn.close()
        self.bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)

    def db(self, sql, params=()):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        try:
            return [dict(r) for r in
                    conn.execute(sql, params).fetchall()]
        finally:
            conn.close()

    def session_count(self, rid):
        return len(self.db(
            "SELECT token_hash FROM reseller_sessions "
            "WHERE reseller_id=?", (rid,)))

    def test_bot_reset_revokes_all_sessions_of_that_reseller(self):
        old_hash = self.db(
            "SELECT password_hash FROM resellers "
            "WHERE id='res-target'")[0]["password_hash"]
        self.assertEqual(self.session_count("res-target"), 2)
        self.bot.process_update(cb(111, "ds:rules:accept"))
        self.bot.process_update(cb(111, "ds:resetpw:res-target"))
        new_hash = self.db(
            "SELECT password_hash FROM resellers "
            "WHERE id='res-target'")[0]["password_hash"]
        self.assertNotEqual(old_hash, new_hash)
        # Every active session of the reset reseller is gone;
        # another reseller's session is untouched.
        self.assertEqual(self.session_count("res-target"), 0)
        self.assertEqual(self.session_count("res-other"), 1)

    def test_foreign_reset_attempt_revokes_nothing(self):
        old_hash = self.db(
            "SELECT password_hash FROM resellers "
            "WHERE id='res-target'")[0]["password_hash"]
        self.bot.process_update(cb(222, "ds:rules:accept"))
        self.bot.process_update(cb(222, "ds:resetpw:res-target"))
        self.assertEqual(
            self.db("SELECT password_hash FROM resellers "
                    "WHERE id='res-target'")[0]["password_hash"],
            old_hash)
        self.assertEqual(self.session_count("res-target"), 2)


class LoopbackWebhookAdminOnlyTest(ApiBase):
    def hook_row(self, hook_id):
        conn = self.db()
        try:
            row = conn.execute(
                "SELECT * FROM webhooks WHERE id=?",
                (hook_id,)).fetchone()
            return dict(row) if row is not None else None
        finally:
            conn.close()

    def test_scoped_key_cannot_operate_loopback_hook(self):
        admin = self.auth()
        resp = self.client.post_json("/api/v1/webhooks", {
            "name": "local", "url": "http://127.0.0.1:9999/hook",
            "events": ["ping"], "enabled": False}, headers=admin)
        self.assertEqual(resp["status"], 201, resp["body"])
        hook_id = json.loads(resp["body"])["data"]["webhook"]["id"]
        before = self.hook_row(hook_id)
        self.assertEqual(before["enabled"], 0)

        raw, _info = self.make_key(["webhooks:write"])
        scoped = self.auth(raw)

        # PATCH without a url field: enable / rename / events /
        # secret -- all forbidden, row untouched.
        for payload in ({"enabled": True},
                        {"name": "pwned"},
                        {"events": ["client.created"]},
                        {"secret": "scoped-secret-123456"},
                        {"url": "https://example.com/hook"}):
            resp = self.client.request(
                "PATCH", "/api/v1/webhooks/" + hook_id,
                json_body=payload, headers=scoped)
            self.assertEqual(resp["status"], 403,
                             (payload, resp["body"]))
        resp = self.client.request(
            "PUT", "/api/v1/webhooks/" + hook_id,
            json_body={"enabled": True}, headers=scoped)
        self.assertEqual(resp["status"], 403, resp["body"])
        # Rotate-secret: forbidden, no secret shown, row intact.
        resp = self.client.request(
            "POST",
            "/api/v1/webhooks/%s/rotate-secret" % hook_id,
            headers=scoped)
        self.assertEqual(resp["status"], 403, resp["body"])
        self.assertNotIn("whsec_", resp["body"])
        # Test (even while disabled) and delete: forbidden.
        resp = self.client.request(
            "POST", "/api/v1/webhooks/%s/test" % hook_id,
            headers=scoped)
        self.assertEqual(resp["status"], 403, resp["body"])
        resp = self.client.request(
            "DELETE", "/api/v1/webhooks/" + hook_id,
            headers=scoped)
        self.assertEqual(resp["status"], 403, resp["body"])
        self.assertEqual(self.hook_row(hook_id), before)

        # Admin behaviour unchanged: enable, rotate, test,
        # disable, delete all still work.
        resp = self.client.request(
            "PATCH", "/api/v1/webhooks/" + hook_id,
            json_body={"enabled": True}, headers=admin)
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertEqual(self.hook_row(hook_id)["enabled"], 1)
        # Scoped test on the now-enabled loopback hook: still
        # forbidden and queues no delivery.
        resp = self.client.request(
            "POST", "/api/v1/webhooks/%s/test" % hook_id,
            headers=scoped)
        self.assertEqual(resp["status"], 403, resp["body"])
        conn = self.db()
        deliveries = conn.execute(
            "SELECT COUNT(*) AS c FROM webhook_deliveries "
            "WHERE webhook_id=?", (hook_id,)).fetchone()["c"]
        conn.close()
        self.assertEqual(deliveries, 0)
        resp = self.client.request(
            "POST",
            "/api/v1/webhooks/%s/rotate-secret" % hook_id,
            headers=admin)
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertTrue(json.loads(resp["body"])["data"]["secret"]
                        .startswith("whsec_"))
        resp = self.client.request(
            "POST", "/api/v1/webhooks/%s/test" % hook_id,
            headers=admin)
        self.assertEqual(resp["status"], 202, resp["body"])
        resp = self.client.request(
            "DELETE", "/api/v1/webhooks/" + hook_id,
            headers=admin)
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertIsNone(self.hook_row(hook_id))

    def test_scoped_key_still_manages_public_hook(self):
        raw, _info = self.make_key(["webhooks:write"])
        scoped = self.auth(raw)
        # Creating a loopback hook stays rejected for scoped.
        resp = self.client.post_json("/api/v1/webhooks", {
            "name": "local", "url": "http://localhost:9999/hook",
            "events": ["ping"]}, headers=scoped)
        self.assertEqual(resp["status"], 400, resp["body"])
        # Non-loopback lifecycle is untouched.
        resp = self.client.post_json("/api/v1/webhooks", {
            "name": "pub", "url": "https://example.com/hook",
            "events": ["ping"]}, headers=scoped)
        self.assertEqual(resp["status"], 201, resp["body"])
        hook_id = json.loads(resp["body"])["data"]["webhook"]["id"]
        resp = self.client.request(
            "PATCH", "/api/v1/webhooks/" + hook_id,
            json_body={"enabled": False}, headers=scoped)
        self.assertEqual(resp["status"], 200, resp["body"])
        resp = self.client.request(
            "PATCH", "/api/v1/webhooks/" + hook_id,
            json_body={"enabled": True,
                       "events": ["client.created"]},
            headers=scoped)
        self.assertEqual(resp["status"], 200, resp["body"])
        resp = self.client.request(
            "POST",
            "/api/v1/webhooks/%s/rotate-secret" % hook_id,
            headers=scoped)
        self.assertEqual(resp["status"], 200, resp["body"])
        resp = self.client.request(
            "POST", "/api/v1/webhooks/%s/test" % hook_id,
            headers=scoped)
        self.assertEqual(resp["status"], 202, resp["body"])
        resp = self.client.request(
            "DELETE", "/api/v1/webhooks/" + hook_id,
            headers=scoped)
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertIsNone(self.hook_row(hook_id))


if __name__ == "__main__":
    unittest.main()
