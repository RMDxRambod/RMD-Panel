# -*- coding: utf-8 -*-
"""Round-14 regressions (host panel, 12 bugs): blank form fields
dropped by parse_qs, custom domain verified on TXT alone,
miniapp session recovery re-exchanging dead initData, operator
seeing reseller financials + dead forms, API reseller theme
error ignored / telegram side effect before validation, trial
expiring while disabled locking login, gateway order with no
payment-link recovery, disabled webhook test + unreadable
secret signing empty, plain backup restore wiping sessions,
reseller password/bot-token change without re-auth, expired
API key shown enabled + rotate minting a dead key, and
unbounded numeric API inputs (inf/huge) 500ing."""

import json
import os
import re
import sqlite3
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
from test_dns_sales import DnsSalesTest as _DnsSalesTest  # noqa: E402

_DNS_BASE = [_DnsSalesTest]
del _DnsSalesTest
from test_miniapp import init_data  # noqa: E402
from test_panel_host import (  # noqa: E402
    ADMIN_PASSWORD, Client, login, make_client)

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOW = 1_800_000_000


def source(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as fh:
        return fh.read()


class Round14Base(unittest.TestCase):
    def setUp(self):
        self.clock = [NOW]
        self.hook_calls = []

        def transport(url, body, headers):
            self.hook_calls.append((url, body, dict(headers)))
            return 200

        self.client = make_client(
            self, now_fn=lambda: self.clock[0],
            webhook_transport=transport)
        login(self.client)
        self.panel = self.client.app.panel_app

    def conn(self):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def execute(self, sql, args=()):
        conn = self.conn()
        try:
            conn.execute(sql, args)
            conn.commit()
        finally:
            conn.close()

    def db(self, sql, args=()):
        conn = self.conn()
        try:
            return [dict(r) for r in
                    conn.execute(sql, args).fetchall()]
        finally:
            conn.close()

    def make_reseller(self, username="shop1"):
        resp = self.client.post_form("/admin/resellers/new", {
            "username": username, "password": "Reseller-Pass-1",
            "name": username, "brand_name": username,
            "max_users": "10", "traffic_cap_gb": "100",
            "expires_at_input": "", "allowed_plans": ["gaming"],
            "node_mode": "own", "node_ids": []})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        return self.db(
            "SELECT id FROM resellers WHERE username=?",
            (username,))[0]["id"]

    def reseller_client(self, username="shop1",
                        password="Reseller-Pass-1"):
        client = Client(self.client.app)
        client.get("/reseller/login")
        resp = client.post_form("/reseller/login", {
            "username": username, "password": password})
        return client, resp

    def master_key(self):
        body = self.client.get(
            "/admin/settings?tab=advanced")["body"]
        match = re.search(r"rmd_api_[A-Za-z0-9_-]+", body)
        self.assertIsNotNone(match)
        return match.group(0)

    def api(self, method, path, body=None):
        return self.client.request(
            method, path, json_body=body,
            headers={"Authorization": "Bearer " + self.master_key()})


class BlankFieldTest(Round14Base):
    def test_cleared_bot_text_and_reseller_domain_persist(self):
        conn = self.conn()
        master.set_setting(conn, "bot_rules_fa", "custom rules")
        master.set_setting(conn, "reseller_domain",
                           "custom.example.org")
        conn.commit()
        conn.close()
        resp = self.client.post_form("/admin/bot", {
            "bot_rules_fa": "", "bot_welcome_fa": ""})
        self.assertIn(resp["status"], (200, 302), resp["body"][:300])
        conn = self.conn()
        self.assertEqual(
            master.get_setting(conn, "bot_rules_fa", "x"), "")
        conn.close()
        resp = self.client.post_form("/admin/settings/general", {
            "master_lang": "en", "session_days": "30",
            "lockout_max_failures": "10",
            "lockout_window_minutes": "10", "lockout_minutes": "15",
            "heartbeat_lost_minutes": "15",
            "node_usage_alert_gb": "500", "reseller_domain": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        conn = self.conn()
        self.assertEqual(
            master.get_setting(conn, "reseller_domain", "x"), "")
        conn.close()


class DomainVerifiedTest(Round14Base):
    def test_verified_only_when_txt_dns_tls_all_pass(self):
        rid = self.make_reseller()
        self.execute(
            "UPDATE resellers SET sub_domain='sub.shop.example',"
            "sub_domain_status='pending',sub_domain_token='tok',"
            "sub_tls_status='manual' WHERE id=?", (rid,))
        conn = self.conn()
        reseller = master.get_reseller(conn, rid)
        with mock.patch.object(master, "check_domain_txt",
                               return_value=True), \
                mock.patch.object(master, "check_domain_dns",
                                  return_value=(False, "")), \
                mock.patch.object(master, "check_domain_tls",
                                  return_value=False):
            detail = master.run_domain_check(
                self.panel, conn, reseller)
        conn.commit()
        self.assertTrue(detail["txt"])
        row = self.db("SELECT * FROM resellers WHERE id=?",
                      (rid,))[0]
        self.assertEqual(row["sub_domain_status"], "pending")
        # Link stays on the main (reseller) domain, not the dead one.
        user = {"reseller_id": rid}
        url = master.subscription_url(
            self.panel, conn, user, "TOKEN", reseller_id=rid)
        self.assertNotIn("sub.shop.example", url)
        self.assertIn("TOKEN", url)
        # All three green -> verified + custom link.
        reseller = master.get_reseller(conn, rid)
        with mock.patch.object(master, "check_domain_txt",
                               return_value=True), \
                mock.patch.object(master, "check_domain_dns",
                                  return_value=(True, "")), \
                mock.patch.object(master, "check_domain_tls",
                                  return_value=True):
            master.run_domain_check(self.panel, conn, reseller)
        conn.commit()
        row = self.db("SELECT * FROM resellers WHERE id=?",
                      (rid,))[0]
        self.assertEqual(row["sub_domain_status"], "verified")
        url = master.subscription_url(
            self.panel, conn, user, "TOKEN", reseller_id=rid)
        self.assertTrue(
            url.startswith("https://sub.shop.example/sub/"), url)
        conn.close()


class MiniappRecoverySourceTest(unittest.TestCase):
    def test_dead_initdata_shows_close_reopen_not_retry_loop(self):
        src = source("miniapp.py")
        self.assertIn("initAlreadyUsed", src)
        self.assertIn("showReopen", src)
        self.assertIn("closeMiniapp", src)
        self.assertIn("rmd_mini_init_used_", src)
        self.assertNotIn("silently re-auth", src)


class OperatorTest(Round14Base):
    def test_operator_masked_and_dead_forms_disabled(self):
        rid = self.make_reseller()
        self.execute(
            "UPDATE resellers SET bot_card_number=? WHERE id=?",
            ("6037991234567890", rid))
        self.execute(
            "INSERT INTO sales_orders(id,owner,kind,offer_title,"
            "telegram_user_id,price,status,created_at,updated_at) "
            "VALUES('o1',?,'dns','Plan','1',777000,'approved',?,?)",
            (rid, NOW, NOW))
        conn = self.conn()
        master.ensure_reseller_wallet(conn, rid, mode="payg",
                                      now=NOW)
        conn.execute(
            "UPDATE reseller_wallets SET balance_micro=? "
            "WHERE reseller_id=?", (555000 * 1000000, rid))
        conn.commit()
        conn.close()
        resp = self.client.post_form("/admin/advanced/admins", {
            "action": "create", "username": "op1",
            "password": "Sub-Admin-Pass-1", "role": "operator",
            "current_password": ADMIN_PASSWORD})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        operator = Client(self.client.app)
        login(operator, username="op1",
              password="Sub-Admin-Pass-1")
        # Round 80 matrix: resellers reads are admin-only for
        # operator now -- 403 and none of the financial data.
        resp = operator.get("/admin/resellers/%s/settings" % rid)
        self.assertEqual(resp["status"], 403, resp["body"][:200])
        body = resp["body"]
        self.assertNotIn("6037991234567890", body)
        self.assertNotIn("777,000", body)
        self.assertNotIn("555,000", body)
        # The dead-form disabling itself still works on pages
        # the operator can open.
        out = master._operator_body(
            '<form method="post" '
            'action="/admin/resellers/new">'
            '<button>Save</button></form>'
            '<form method="post" '
            'action="/admin/settings/totp/setup">'
            '<button>2FA</button></form>', "en")
        self.assertIn("operator-readonly-note", out)
        self.assertEqual(out.count("<fieldset disabled"), 1)


class ApiResellerThemeTest(Round14Base):
    def test_create_bad_theme_rejected_no_reseller(self):
        resp = self.api("POST", "/api/v1/resellers", {
            "username": "badtheme", "password": "Reseller-Pass-1",
            "assigned_theme_id": "no-such-theme"})
        self.assertEqual(resp["status"], 400, resp["body"][:300])
        self.assertEqual(self.db(
            "SELECT * FROM resellers WHERE username='badtheme'"),
            [])

    def test_edit_bad_theme_no_telegram_side_effect(self):
        rid = self.make_reseller()
        transport = self.panel.cfg["telegram_transport"]
        before = len(transport.calls)
        resp = self.api("PUT", "/api/v1/resellers/" + rid, {
            "bot_token": "123456:fake-token-value-123456",
            "assigned_theme_id": "no-such-theme"})
        self.assertEqual(resp["status"], 400, resp["body"][:300])
        self.assertEqual(len(transport.calls), before)
        row = self.db("SELECT * FROM resellers WHERE id=?",
                      (rid,))[0]
        self.assertEqual(row["bot_token_enc"], "")


class TrialDisabledTest(Round14Base):
    def test_trial_expired_while_disabled_converts_on_enable(self):
        rid = self.make_reseller()
        trial_end = NOW - 3600
        self.execute(
            "UPDATE resellers SET enabled=0,expires_at=? WHERE id=?",
            (trial_end, rid))
        conn = self.conn()
        master.ensure_reseller_wallet(
            conn, rid, mode="trial", now=NOW - 86400,
            trial_ends_at=trial_end)
        conn.commit()
        conn.close()
        resp = self.client.post_form(
            "/admin/resellers/%s/enable" % rid, {})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        row = self.db("SELECT * FROM resellers WHERE id=?",
                      (rid,))[0]
        self.assertIsNone(row["expires_at"])
        wallet = self.db(
            "SELECT * FROM reseller_wallets WHERE reseller_id=?",
            (rid,))[0]
        self.assertEqual(wallet["billing_mode"], "payg")
        _client, resp = self.reseller_client()
        self.assertEqual(resp["status"], 302, resp["body"][:300])


class WebhookTest(Round14Base):
    def test_disabled_test_and_unreadable_secret(self):
        resp = self.api("POST", "/api/v1/webhooks", {
            "name": "h", "url": "https://hooks.example.org/x",
            "events": ["ping"], "enabled": False})
        self.assertEqual(resp["status"], 201, resp["body"][:300])
        hook_id = json.loads(resp["body"])["data"]["webhook"]["id"] \
            if "data" in json.loads(resp["body"]) else \
            json.loads(resp["body"])["webhook"]["id"]
        resp = self.api(
            "POST", "/api/v1/webhooks/%s/test" % hook_id, {})
        self.assertEqual(resp["status"], 409, resp["body"][:300])
        self.assertEqual(
            self.db("SELECT * FROM webhook_deliveries"), [])
        # Unreadable secret: delivery fails honestly, never sent
        # with an empty-secret signature.
        self.execute(
            "UPDATE webhooks SET enabled=1,secret_enc='v1.bad.bad.bad'"
            " WHERE id=?", (hook_id,))
        self.execute(
            "INSERT INTO webhook_deliveries(id,webhook_id,event,"
            "payload_json,status,attempts,next_attempt_at,"
            "created_at,updated_at) VALUES('d1',?,'ping','{}',"
            "'pending',0,?,?,?)", (hook_id, NOW, NOW, NOW))
        conn = self.conn()
        result = master.process_webhook_deliveries(
            self.panel, conn, now=NOW)
        conn.close()
        self.assertEqual(result["failed"], 1)
        self.assertEqual(self.hook_calls, [])
        row = self.db("SELECT * FROM webhook_deliveries")[0]
        self.assertEqual(row["status"], "failed")
        self.assertIn("secret", row["last_error"])


class PlainRestoreSessionsTest(Round14Base):
    def test_plain_restore_preserves_live_sessions(self):
        conn = self.conn()
        plain = master.build_central_backup(self.panel, conn)
        conn.execute(
            "INSERT INTO sessions(token_hash,created_at,expires_at,"
            "username,role,last_seen) VALUES('extra-hash',?,?,"
            "'admin','admin',?)", (NOW, NOW + 86400, NOW))
        conn.commit()
        master.restore_central_backup(self.panel, conn, plain)
        conn.commit()
        rows = conn.execute(
            "SELECT token_hash FROM sessions").fetchall()
        conn.close()
        self.assertIn("extra-hash", [r[0] for r in rows])
        self.assertEqual(
            self.client.get("/admin/dashboard")["status"], 200)


class ResellerReauthTest(Round14Base):
    def test_password_and_token_need_current_password(self):
        rid = self.make_reseller()
        rc, resp = self.reseller_client()
        self.assertEqual(resp["status"], 302)
        resp = rc.post_form("/reseller/settings", {
            "section": "security", "password": "New-Pass-12345"})
        self.assertEqual(resp["status"], 401, resp["body"][:300])
        resp = rc.post_form("/reseller/settings", {
            "section": "bot", "bot_username": "@ShopBot",
            "bot_token": "123456:fake-token-value-123456"})
        self.assertEqual(resp["status"], 401, resp["body"][:300])
        row = self.db("SELECT * FROM resellers WHERE id=?",
                      (rid,))[0]
        self.assertEqual(row["bot_token_enc"], "")
        resp = rc.post_form("/reseller/sales", {
            "section": "sales",
            "bot_token": "123456:fake-token-value-123456"})
        self.assertEqual(resp["status"], 401, resp["body"][:300])
        # With the current password both work.
        resp = rc.post_form("/reseller/settings", {
            "section": "bot", "bot_username": "@ShopBot",
            "bot_token": "123456:fake-token-value-123456",
            "current_password": "Reseller-Pass-1"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        resp = rc.post_form("/reseller/settings", {
            "section": "security", "password": "New-Pass-12345",
            "current_password": "Reseller-Pass-1"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        _rc, resp = self.reseller_client(
            password="New-Pass-12345")
        self.assertEqual(resp["status"], 302)


class ApiKeyExpiryTest(Round14Base):
    def test_past_create_rejected_expired_status_rotate_keeps_expiry(self):
        resp = self.api("POST", "/api/v1/api-keys", {
            "name": "past", "scopes": ["read"],
            "expires_at": NOW - 10})
        self.assertEqual(resp["status"], 400, resp["body"][:300])
        resp = self.api("POST", "/api/v1/api-keys", {
            "name": "soon", "scopes": ["read"],
            "expires_at": NOW + 3600})
        self.assertEqual(resp["status"], 201, resp["body"][:300])
        payload = json.loads(resp["body"])
        key_id = (payload.get("data") or payload)["key"]["id"]
        self.clock[0] = NOW + 7200
        resp = self.api("GET", "/api/v1/api-keys")
        payload = json.loads(resp["body"])
        items = (payload.get("data") or payload)["api_keys"]
        item = [i for i in items if i["id"] == key_id][0]
        self.assertTrue(item["expired"])
        self.assertEqual(item["status"], "expired")
        self.assertFalse(item["enabled"])
        resp = self.api(
            "POST", "/api/v1/api-keys/%s/rotate" % key_id, {})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        payload = json.loads(resp["body"])
        record = (payload.get("data") or payload)["key"]
        # Server parity: rotation never resurrects a key. The
        # fresh secret keeps the old expiry and stays expired
        # until an admin explicitly extends it.
        self.assertEqual(record["expires_at"], NOW + 3600)
        self.assertFalse(record["enabled"])
        self.assertTrue(record["expired"])


class NumericApiTest(Round14Base):
    def seed_client(self):
        self.execute(
            "INSERT INTO gateways(id,name,domain,server_ip,enabled,"
            "approval_status,created_at,updated_at) VALUES('gw1',"
            "'gw1','gw.example.com','203.0.113.5',1,'approved',?,?)",
            (NOW, NOW))
        self.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,enabled,"
            "created_at,updated_at) VALUES('node1','gw1','t1',"
            "'node1',1,?,?)", (NOW, NOW))
        self.execute(
            "INSERT INTO node_users(id,node_id,username,customer,"
            "enabled,expires_at,created_at,updated_at) VALUES("
            "'u1','node1','alice','Alice',1,?,?,?)",
            (NOW + 86400, NOW, NOW))

    def test_unbounded_numbers_are_clean_400(self):
        self.seed_client()
        for payload in ({"days_to_add": -1},
                        {"days_to_add": 999999},
                        {"days_to_add": float("inf")},
                        {"traffic_cap_gb": float("inf")},
                        {"traffic_cap_bytes": 10 ** 30},
                        {"expires_days": 999999}):
            resp = self.api("PUT", "/api/v1/clients/u1", payload)
            self.assertEqual(resp["status"], 400,
                             (payload, resp["body"][:200]))
        for payload in (
                {"username": "bob", "traffic_cap_gb": float("inf")},
                {"username": "bob", "expires_days": float("inf")},
                {"username": "bob", "expires_days": 999999},
                {"username": "bob",
                 "traffic_cap_bytes": 10 ** 30}):
            resp = self.api("POST", "/api/v1/clients", payload)
            self.assertEqual(resp["status"], 400,
                             (payload, resp["body"][:200]))
        for payload in (
                {"username": "rinf", "password": "Reseller-Pass-1",
                 "expires_days": float("inf")},
                {"username": "rinf", "password": "Reseller-Pass-1",
                 "traffic_cap_bytes": 10 ** 30}):
            resp = self.api("POST", "/api/v1/resellers", payload)
            self.assertEqual(resp["status"], 400,
                             (payload, resp["body"][:200]))
        # A sane value still works.
        resp = self.api("PUT", "/api/v1/clients/u1",
                        {"days_to_add": 30})
        self.assertEqual(resp["status"], 200, resp["body"][:300])


class ContinuePaymentTest(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name,
                    getattr(_DNS_BASE[0], name).__get__(self))
        _DNS_BASE[0].setUp(self)
        self.enable_main_sales()
        self.offer_id = self.add_offer("main", price=100000)
        conn = self.conn()
        config = {"zarinpal": {"enabled": True,
                               "merchant_id": "m1"}}
        master.set_setting(
            conn, "dns_sales_gateways_enc",
            dns_sales.dump_gateway_config(self.panel_app, config))
        conn.commit()
        conn.close()
        fake = lambda *a, **k: (  # noqa: E731
            200, {"data": {"authority": "A123", "code": 100}})
        self.panel_app.cfg["gateway_http"] = fake
        self.client.app.panel_app.cfg["gateway_http"] = fake

    def mini_session(self, user_id=111):
        resp = self.client.post_json("/miniapp/api/auth", {
            "scope": "main",
            "init_data": init_data(
                "123:main-token", user_id, clock=self.clock[0])})
        self.assertEqual(resp["status"], 200, resp["body"])
        body = json.loads(resp["body"])
        headers = {"Authorization": "Bearer " + body["session"],
                   "X-CSRF-Token": body["csrf"]}
        resp = self.client.post_json(
            "/miniapp/api/rules/accept?scope=main", {},
            headers=headers)
        self.assertEqual(resp["status"], 200, resp["body"])
        return headers

    def test_pending_gateway_order_continue_payment(self):
        conn = self.conn()
        offer = dns_sales.get_offer(conn, self.offer_id)
        order = dns_sales.create_order(
            conn, "main", offer, 111, "buyer",
            payment_method="gateway:zarinpal", now=self.clock[0])
        conn.commit()
        conn.close()
        headers = self.mini_session(111)
        resp = self.client.request(
            "GET", "/miniapp/api/bootstrap?scope=main",
            headers=headers)
        data = json.loads(resp["body"])
        mine = [o for o in data["orders"]
                if o["id"] == order["id"]][0]
        self.assertTrue(mine["can_continue_payment"])
        resp = self.client.post_json(
            "/miniapp/api/orders/continue-payment?scope=main",
            {"order_id": order["id"],
             "idempotency_key": "cont-1"}, headers=headers)
        self.assertEqual(resp["status"], 200, resp["body"])
        body = json.loads(resp["body"])
        self.assertIn("A123", body["payment_url"])
        row = self.db("SELECT * FROM sales_orders WHERE id=?",
                      (order["id"],))[0]
        self.assertEqual(row["status"], "pending")
        self.assertEqual(row["gateway_ref"], "A123")
        # Another buyer cannot continue someone else's order.
        other = self.mini_session(222)
        resp = self.client.post_json(
            "/miniapp/api/orders/continue-payment?scope=main",
            {"order_id": order["id"],
             "idempotency_key": "cont-2"}, headers=other)
        self.assertEqual(resp["status"], 404, resp["body"])


if __name__ == "__main__":
    unittest.main()
