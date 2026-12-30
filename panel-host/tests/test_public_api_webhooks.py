# -*- coding: utf-8 -*-
"""Public API completion: scoped keys, rate limit, resources,
idempotency, event webhooks, docs/OpenAPI, reseller theme
assignment/allowlist without master-brand leak."""
import hashlib
import hmac
import json
import os
import re
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel_app  # noqa: E402
from test_panel_host import ADMIN_PASSWORD, Client, login, make_client  # noqa: E402


class ApiBase(unittest.TestCase):
    def setUp(self):
        self.clock = [1_800_000_000]
        self.hook_calls = []
        self.hook_status = [200]

        def transport(url, body, headers):
            self.hook_calls.append((url, body, dict(headers)))
            return self.hook_status[0]

        self.client = make_client(
            self, now_fn=lambda: self.clock[0],
            webhook_transport=transport, webhook_sync=True)
        login(self.client)
        self.seed()

    def db(self):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def seed(self):
        conn = self.db()
        now = self.clock[0]
        conn.execute(
            "INSERT INTO gateways(id,name,domain,server_ip,version,"
            "approval_status,enabled,config_version,"
            "last_heartbeat_at,created_at,updated_at) VALUES("
            "'gw1','host','dns.example.org','203.0.113.7','1.0.0',"
            "'approved',1,5,?,?,?)", (now, now, now))
        conn.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,plan,"
            "created_at,updated_at) VALUES('node1','gw1','tenant1',"
            "'Main','gaming',?,?)", (now, now))
        conn.execute(
            "INSERT INTO node_users(id,node_id,customer,username,"
            "plan,registered_ip,traffic_cap_bytes,max_clients,"
            "expires_at,usage_bytes,created_at,updated_at) VALUES("
            "'user1','node1','Ali','ali','gaming','198.51.100.5',"
            "0,3,?,100,?,?)", (now + 30 * 86400, now, now))
        conn.execute(
            "INSERT INTO resellers(id,username,password_hash,name,"
            "brand_name,enabled,node_mode,allowed_plans,created_at,"
            "updated_at) "
            "VALUES('res1','resone',?,'Res One','BrandOne',1,"
            "'master','[\"gaming\"]',?,?)",
            (panel_app.hash_password("reseller-pass", iterations=1000),
             now, now))
        conn.execute(
            "INSERT INTO reseller_nodes(reseller_id,node_id) "
            "VALUES('res1','node1')")
        conn.execute(
            "INSERT INTO node_users(id,node_id,customer,username,"
            "plan,registered_ip,max_clients,expires_at,reseller_id,"
            "sub_token_hash,created_at,updated_at) VALUES("
            "'ruser1','node1','Bob','bob','gaming','',1,?,"
            "'res1',?,?,?)",
            (now + 30 * 86400,
             hashlib.sha256(b"restoken123").hexdigest(), now, now))
        conn.execute(
            "INSERT INTO sales_offers(id,owner,kind,title_fa,"
            "title_en,plan,duration_days,price,enabled,created_at,"
            "updated_at) VALUES('offer1','main','dns','پلن','Plan',"
            "'gaming',30,50000,1,?,?)", (now, now))
        conn.execute(
            "INSERT INTO sales_orders(id,owner,kind,offer_id,"
            "offer_title,telegram_user_id,price,status,created_at,"
            "updated_at) VALUES('order1','main','dns','offer1',"
            "'Plan','4242',50000,'pending',?,?)", (now, now))
        conn.execute(
            "INSERT INTO sales_tickets(id,scope,telegram_user_id,"
            "username,text,status,created_at,department) VALUES("
            "'ticket1','main','4242','buyer','help me','open',?,"
            "'فروش')", (now,))
        conn.commit()
        conn.close()

    def master_key(self):
        body = self.client.get(
            "/admin/settings?tab=advanced")["body"]
        match = re.search(r"rmd_api_[A-Za-z0-9_-]+", body)
        self.assertIsNotNone(match)
        return match.group(0)

    def auth(self, key=None):
        return {"Authorization": "Bearer " + (key or self.master_key())}

    def make_key(self, scopes, rate=None):
        payload = {"name": "bot", "scopes": scopes}
        if rate is not None:
            payload["rate_limit_per_minute"] = rate
        resp = self.client.post_json(
            "/api/v1/api-keys", payload, headers=self.auth())
        self.assertEqual(resp["status"], 201, resp["body"])
        data = json.loads(resp["body"])["data"]
        # Server-panel contract: api_key = raw secret shown once,
        # key = the record object (aliases raw_key/api_key_record).
        self.assertEqual(data["raw_key"], data["api_key"])
        self.assertEqual(data["api_key_record"], data["key"])
        return data["api_key"], data["key"]


class ScopedKeysTest(ApiBase):
    def test_key_lifecycle_scopes_and_hash_only(self):
        raw, info = self.make_key(["read", "clients:write"])
        self.assertTrue(raw.startswith("rmd_api_"))
        conn = self.db()
        row = conn.execute("SELECT * FROM api_keys WHERE id=?",
                           (info["id"],)).fetchone()
        conn.close()
        self.assertEqual(
            row["key_hash"],
            hashlib.sha256(raw.encode()).hexdigest())
        self.assertNotIn(raw, json.dumps(dict(row)))
        # read + clients:write work, resellers:write is 403
        resp = self.client.request("GET", "/api/v1/resellers",
                                   headers=self.auth(raw))
        self.assertEqual(resp["status"], 200, resp["body"])
        resp = self.client.post_json(
            "/api/v1/resellers",
            {"username": "nope1", "password": "long-enough"},
            headers=self.auth(raw))
        self.assertEqual(resp["status"], 403, resp["body"])
        self.assertEqual(json.loads(resp["body"])["error"]["code"],
                         "forbidden")
        resp = self.client.post_json(
            "/api/v1/clients", {"username": "scoped1"},
            headers=self.auth(raw))
        self.assertEqual(resp["status"], 201, resp["body"])
        # rotate: old dies, new works; revoke: dead
        resp = self.client.request(
            "POST", "/api/v2/api-keys/%s/rotate" % info["id"],
            headers=self.auth())
        new_raw = json.loads(resp["body"])["data"]["api_key"]
        self.assertEqual(self.client.request(
            "GET", "/api/v1/status",
            headers=self.auth(raw))["status"], 401)
        self.assertEqual(self.client.request(
            "GET", "/api/v1/status",
            headers=self.auth(new_raw))["status"], 200)
        resp = self.client.request(
            "DELETE", "/api/v1/api-keys/" + info["id"],
            headers=self.auth())
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertEqual(self.client.request(
            "GET", "/api/v1/status",
            headers=self.auth(new_raw))["status"], 401)
        # unknown scope rejected; master key still admin
        resp = self.client.post_json(
            "/api/v1/api-keys", {"scopes": ["nope"]},
            headers=self.auth())
        self.assertEqual(resp["status"], 400)
        resp = self.client.request("GET", "/api/v1/api-keys",
                                   headers=self.auth())
        self.assertEqual(resp["status"], 200)

    def test_rate_limit_headers_and_429(self):
        raw, _info = self.make_key(["read"], rate=2)
        for _ in range(2):
            resp = self.client.request(
                "GET", "/api/v1/status", headers=self.auth(raw))
            self.assertEqual(resp["status"], 200)
            headers = dict(resp["headers"])
            self.assertEqual(headers["X-RateLimit-Limit"], "2")
            self.assertIn("X-RateLimit-Remaining", headers)
            self.assertIn("X-RateLimit-Reset", headers)
        resp = self.client.request(
            "GET", "/api/v1/status", headers=self.auth(raw))
        self.assertEqual(resp["status"], 429, resp["body"])
        self.assertEqual(json.loads(resp["body"])["error"]["code"],
                         "rate_limited")
        self.assertIn("Retry-After", dict(resp["headers"]))
        # next minute window resets
        self.clock[0] += 61
        resp = self.client.request(
            "GET", "/api/v1/status", headers=self.auth(raw))
        self.assertEqual(resp["status"], 200)

    def test_ui_create_key_shows_once(self):
        body = self.client.get(
            "/admin/settings?tab=advanced")["body"]
        self.assertIn("/admin/advanced/api-keys", body)
        self.assertIn("/admin/advanced/webhooks", body)
        resp = self.client.post_form("/admin/advanced/api-keys", {
            "current_password": ADMIN_PASSWORD,
            "action": "create", "name": "site",
            "rate_limit_per_minute": "60", "scopes": ["read"]})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        match = re.search(r"rmd_api_[A-Za-z0-9_-]{20,}", resp["body"])
        self.assertIsNotNone(match, resp["body"][:500])
        raw = match.group(0)
        # not shown again on the settings page (only prefix)
        body = self.client.get(
            "/admin/settings?tab=advanced")["body"]
        self.assertNotIn(raw, body)
        self.assertEqual(self.client.request(
            "GET", "/api/v1/status",
            headers=self.auth(raw))["status"], 200)


class ResourcesTest(ApiBase):
    def test_nodes_gateways_plans_orders_tickets(self):
        auth = self.auth()
        data = json.loads(self.client.request(
            "GET", "/api/v1/nodes", headers=auth)["body"])["data"]
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["items"][0]["tenant_id"], "tenant1")
        data = json.loads(self.client.request(
            "GET", "/api/v2/gateways/gw1", headers=auth)["body"]
        )["data"]
        # Round 22: plain DNS Primary is the node's proven IP,
        # not the domain; no distinct second address of the
        # same node means honest single-address (Secondary
        # empty, never the Primary repeated / another node /
        # a public resolver). public_ip stays suppressed
        # behind the domain.
        self.assertEqual(data["gateway"]["dns_primary"],
                         "203.0.113.7")
        self.assertEqual(data["gateway"]["dns_secondary"], "")
        self.assertEqual(data["gateway"]["dns_pair_status"],
                         "single")
        self.assertEqual(data["gateway"]["public_ip"], "")
        self.assertNotIn("credential", json.dumps(data))
        data = json.loads(self.client.request(
            "GET", "/api/v1/plans", headers=auth)["body"])["data"]
        self.assertEqual(data["plans"][0]["price"], 50000)
        self.assertIn("payg_prices", data)
        data = json.loads(self.client.request(
            "GET", "/api/v1/orders?status=pending",
            headers=auth)["body"])["data"]
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["items"][0]["id"], "order1")
        data = json.loads(self.client.request(
            "GET", "/api/v1/tickets", headers=auth)["body"])["data"]
        self.assertEqual(data["items"][0]["id"], "ticket1")
        resp = self.client.request(
            "POST", "/api/v1/tickets/ticket1/close", headers=auth)
        self.assertEqual(resp["status"], 200, resp["body"])
        # Round 11: closed without a reply is "closed",
        # never "answered".
        self.assertEqual(
            json.loads(resp["body"])["data"]["ticket"]["status"],
            "closed")
        # reply without a bot token: honest 503, ticket untouched
        resp = self.client.post_json(
            "/api/v1/tickets/ticket1/reply", {"text": "hi"},
            headers=auth)
        self.assertEqual(resp["status"], 503, resp["body"])

    def test_client_renew_toggle_ips(self):
        auth = self.auth()
        before = json.loads(self.client.request(
            "GET", "/api/v1/clients/user1", headers=auth)["body"]
        )["client"]["expires_at"]
        resp = self.client.post_json(
            "/api/v1/clients/user1/renew", {"days": 10},
            headers=auth)
        self.assertEqual(resp["status"], 200, resp["body"])
        after = json.loads(resp["body"])["data"]["client"]
        self.assertEqual(after["expires_at"], before + 10 * 86400)
        resp = self.client.post_json(
            "/api/v1/clients/user1/toggle", {"enabled": False},
            headers=auth)
        self.assertFalse(
            json.loads(resp["body"])["data"]["client"]["enabled"])
        resp = self.client.post_json(
            "/api/v1/clients/user1/ips/add",
            {"ip": "198.51.100.9"}, headers=auth)
        ips = json.loads(resp["body"])["data"]["client"][
            "registered_ips"]
        self.assertEqual(ips, ["198.51.100.5", "198.51.100.9"])
        resp = self.client.post_json(
            "/api/v1/clients/user1/ips/remove",
            {"ips": ["198.51.100.5"]}, headers=auth)
        ips = json.loads(resp["body"])["data"]["client"][
            "registered_ips"]
        self.assertEqual(ips, ["198.51.100.9"])
        resp = self.client.post_json(
            "/api/v1/clients/user1/ips/add",
            {"ip": "999.0.0.1"}, headers=auth)
        self.assertEqual(resp["status"], 400)

    def test_reseller_crud_and_wallet_idempotency(self):
        auth = self.auth()
        resp = self.client.post_json("/api/v1/resellers", {
            "username": "newres", "password": "long-enough-pass",
            "brand_name": "NewBrand", "node_ids": ["node1"],
            "assigned_theme_id": "builtin:royal-gold",
            "allowed_theme_ids": ["builtin:royal-gold"]},
            headers=auth)
        self.assertEqual(resp["status"], 201, resp["body"])
        reseller = json.loads(resp["body"])["data"]["reseller"]
        self.assertEqual(reseller["assigned_theme_id"],
                         "builtin:royal-gold")
        self.assertEqual(reseller["effective_theme_id"],
                         "builtin:royal-gold")
        rid = reseller["id"]
        # charge twice with same idempotency key: once only
        headers = dict(auth)
        headers["Idempotency-Key"] = "charge-1"
        for _ in range(2):
            resp = self.client.post_json(
                "/api/v1/resellers/%s/wallet/charge" % rid,
                {"amount_toman": 100000}, headers=headers)
            self.assertEqual(resp["status"], 200, resp["body"])
        wallet = json.loads(resp["body"])["data"]["wallet"]
        self.assertEqual(wallet["balance_toman"], 100000)
        # same key, different body -> 409
        resp = self.client.post_json(
            "/api/v1/resellers/%s/wallet/charge" % rid,
            {"amount_toman": 5}, headers=headers)
        self.assertEqual(resp["status"], 409, resp["body"])
        # adjust down, then set exact balance
        resp = self.client.post_json(
            "/api/v1/wallet/%s/adjust" % rid,
            {"amount_toman": -40000}, headers=auth)
        self.assertEqual(
            json.loads(resp["body"])["data"]["wallet"]
            ["balance_toman"], 60000)
        resp = self.client.post_json(
            "/api/v1/wallet/%s/adjust" % rid,
            {"balance_toman": 12345}, headers=auth)
        self.assertEqual(
            json.loads(resp["body"])["data"]["wallet"]
            ["balance_toman"], 12345)
        # over-debit refused, balance unchanged
        resp = self.client.post_json(
            "/api/v1/wallet/%s/adjust" % rid,
            {"amount_toman": -999999}, headers=auth)
        self.assertEqual(resp["status"], 400, resp["body"])
        data = json.loads(self.client.request(
            "GET", "/api/v1/resellers/" + rid, headers=auth)["body"]
        )["data"]["reseller"]
        self.assertEqual(data["wallet"]["balance_toman"], 12345)
        # update + duplicate username conflict
        resp = self.client.request(
            "PUT", "/api/v1/resellers/" + rid,
            json_body={"brand_name": "Renamed", "enabled": False},
            headers=auth)
        updated = json.loads(resp["body"])["data"]["reseller"]
        self.assertEqual(updated["brand_name"], "Renamed")
        self.assertFalse(updated["enabled"])
        resp = self.client.post_json("/api/v1/resellers", {
            "username": "newres", "password": "long-enough-pass"},
            headers=auth)
        self.assertEqual(resp["status"], 409)

    def test_buyer_wallet_and_order_approve(self):
        auth = self.auth()
        headers = dict(auth)
        headers["Idempotency-Key"] = "bw-1"
        for _ in range(2):
            resp = self.client.post_json(
                "/api/v1/wallets/main/4242/adjust",
                {"amount_toman": 7000}, headers=headers)
            self.assertEqual(resp["status"], 200, resp["body"])
        self.assertEqual(
            json.loads(resp["body"])["data"]["wallet"]
            ["balance_toman"], 7000)
        resp = self.client.request(
            "POST", "/api/v1/orders/order1/approve", headers=auth)
        self.assertEqual(resp["status"], 200, resp["body"])
        data = json.loads(resp["body"])["data"]
        self.assertEqual(data["order"]["status"], "approved")
        self.assertTrue(data["order"]["provisioned_user_id"])
        # approving again is idempotent (no second provisioning)
        resp = self.client.request(
            "POST", "/api/v1/orders/order1/approve", headers=auth)
        again = json.loads(resp["body"])["data"]["order"]
        self.assertEqual(again["provisioned_user_id"],
                         data["order"]["provisioned_user_id"])

    def test_plan_crud_and_reseller_client_create(self):
        auth = self.auth()
        resp = self.client.post_json("/api/v1/plans", {
            "owner": "main", "kind": "dns", "title_fa": "پلن تازه",
            "title_en": "New plan", "duration_days": 30,
            "price": 60000, "traffic_cap_gb": 50,
            "max_clients": 2}, headers=auth)
        self.assertEqual(resp["status"], 201, resp["body"])
        plan = json.loads(resp["body"])["data"]["plan"]
        self.assertEqual(plan["traffic_cap_bytes"], 50 * 1024 ** 3)
        resp = self.client.request(
            "PUT", "/api/v1/plans/" + plan["id"],
            json_body={"price": 55000}, headers=auth)
        self.assertEqual(
            json.loads(resp["body"])["data"]["plan"]["price"],
            55000)
        resp = self.client.request(
            "DELETE", "/api/v1/plans/" + plan["id"], headers=auth)
        self.assertEqual(resp["status"], 200)
        # client owned by a reseller, on their allowed node
        resp = self.client.post_json("/api/v1/clients", {
            "username": "resclient", "reseller_id": "res1",
            "max_clients": 1, "expires_days": 30,
            "telegram_user_id": "777"}, headers=auth)
        self.assertEqual(resp["status"], 201, resp["body"])
        client = json.loads(resp["body"])["data"] \
            if "data" in json.loads(resp["body"]) else \
            json.loads(resp["body"])
        created = client.get("client") or client
        self.assertEqual(created["reseller_id"], "res1")
        conn = self.db()
        row = conn.execute(
            "SELECT * FROM node_users WHERE username='resclient'"
        ).fetchone()
        conn.close()
        self.assertEqual(row["telegram_user_id"], "777")
        self.assertEqual(row["source"], "api")


class WebhookTest(ApiBase):
    def make_hook(self, events):
        resp = self.client.post_json("/api/v1/webhooks", {
            "name": "hook", "url": "https://example.com/hook",
            "events": events}, headers=self.auth())
        self.assertEqual(resp["status"], 201, resp["body"])
        return json.loads(resp["body"])["data"]

    def test_signed_delivery_events_and_log(self):
        data = self.make_hook(["client.created", "wallet.charged",
                               "reseller.created"])
        secret = data["secret"]
        hook_id = data["webhook"]["id"]
        # secret not stored in plaintext, not listed again
        conn = self.db()
        row = conn.execute("SELECT * FROM webhooks WHERE id=?",
                           (hook_id,)).fetchone()
        conn.close()
        self.assertNotIn(secret, row["secret_enc"])
        listed = self.client.request(
            "GET", "/api/v1/webhooks", headers=self.auth())["body"]
        self.assertNotIn(secret, listed)
        # events fire from API operations
        self.client.post_json("/api/v1/clients",
                              {"username": "hookuser"},
                              headers=self.auth())
        self.client.post_json(
            "/api/v1/resellers/res1/wallet/charge",
            {"amount_toman": 5000}, headers=self.auth())
        self.client.post_json("/api/v1/resellers", {
            "username": "hookres", "password": "long-enough-pass"},
            headers=self.auth())
        events = []
        for url, body, headers in self.hook_calls:
            payload = json.loads(body.decode())
            events.append(payload["event"])
            self.assertEqual(headers["X-RMD-Event"],
                             payload["event"])
            stamp, sig = headers["X-RMD-Signature"].split(",")
            ts = stamp.split("=", 1)[1]
            expected = hmac.new(
                secret.encode(),
                ("%s." % ts).encode() + body,
                hashlib.sha256).hexdigest()
            self.assertEqual(sig, "v1=" + expected)
        self.assertIn("client.created", events)
        self.assertIn("wallet.charged", events)
        self.assertIn("reseller.created", events)
        # delivery log via API + UI
        data = json.loads(self.client.request(
            "GET", "/api/v1/webhooks/%s/deliveries" % hook_id,
            headers=self.auth())["body"])["data"]
        self.assertGreaterEqual(data["total"], 3)
        self.assertTrue(all(i["status"] == "success"
                            for i in data["items"]))
        body = self.client.get(
            "/admin/settings?tab=advanced")["body"]
        self.assertIn("client.created", body)

    def test_ping_retry_backoff_and_failure(self):
        data = self.make_hook(["ping"])
        hook_id = data["webhook"]["id"]
        self.hook_status[0] = 500
        resp = self.client.request(
            "POST", "/api/v1/webhooks/%s/test" % hook_id,
            headers=self.auth())
        self.assertEqual(resp["status"], 202, resp["body"])
        conn = self.db()
        row = conn.execute(
            "SELECT * FROM webhook_deliveries WHERE webhook_id=?",
            (hook_id,)).fetchone()
        conn.close()
        self.assertEqual(row["status"], "pending")
        self.assertEqual(row["attempts"], 1)
        self.assertEqual(row["next_attempt_at"],
                         self.clock[0] + 60)
        # receiver recovers; periodic drain delivers
        self.hook_status[0] = 200
        self.clock[0] += 61
        app = self.client.app.panel_app
        conn = app.db()
        result = panel_app.process_webhook_deliveries(app, conn)
        conn.close()
        self.assertEqual(result["sent"], 1)
        # permanent failure after max attempts
        self.hook_status[0] = 500
        self.client.request(
            "POST", "/api/v1/webhooks/%s/test" % hook_id,
            headers=self.auth())
        for _ in range(6):
            self.clock[0] += 10000
            conn = app.db()
            panel_app.process_webhook_deliveries(app, conn)
            conn.close()
        conn = self.db()
        failed = conn.execute(
            "SELECT COUNT(*) AS c FROM webhook_deliveries "
            "WHERE status='failed'").fetchone()["c"]
        conn.close()
        self.assertEqual(failed, 1)

    def test_webhook_validation_and_crud(self):
        auth = self.auth()
        for payload in (
                {"url": "http://example.com/hook",
                 "events": ["ping"]},
                {"url": "https://10.0.0.5/hook",
                 "events": ["ping"]},
                {"url": "https://example.com/hook",
                 "events": ["nope"]},
                {"url": "https://example.com/hook", "events": []}):
            resp = self.client.post_json("/api/v1/webhooks", payload,
                                         headers=auth)
            self.assertEqual(resp["status"], 400, payload)
        data = self.make_hook(["order.paid"])
        hook_id = data["webhook"]["id"]
        resp = self.client.request(
            "PUT", "/api/v1/webhooks/" + hook_id,
            json_body={"enabled": False,
                       "events": ["ticket.created"]},
            headers=auth)
        updated = json.loads(resp["body"])["data"]["webhook"]
        self.assertFalse(updated["enabled"])
        self.assertEqual(updated["events"], ["ticket.created"])
        resp = self.client.request(
            "POST", "/api/v1/webhooks/%s/rotate-secret" % hook_id,
            headers=auth)
        self.assertTrue(
            json.loads(resp["body"])["data"]["secret"]
            .startswith("whsec_"))
        resp = self.client.request(
            "DELETE", "/api/v1/webhooks/" + hook_id, headers=auth)
        self.assertEqual(resp["status"], 200)
        resp = self.client.request(
            "GET", "/api/v1/webhooks/" + hook_id, headers=auth)
        self.assertEqual(resp["status"], 404)


class DocsTest(ApiBase):
    def test_docs_and_openapi_complete_no_secrets(self):
        auth = self.auth()
        resp = self.client.request("GET", "/api/v1/docs",
                                   headers=auth)
        self.assertEqual(resp["status"], 200)
        for needle in ("YOUR_API_KEY", "curl", "Python", "Node",
                       "PHP", "Idempotency-Key", "X-RMD-Signature",
                       "clients:write", "webhooks",
                       "کلید Bearer"):
            self.assertIn(needle, resp["body"])
        self.assertNotIn(self.master_key(), resp["body"])
        spec = json.loads(self.client.request(
            "GET", "/api/v2/openapi.json", headers=auth)["body"])
        for path in ("/api/v2/clients/{id}/renew",
                     "/api/v2/resellers/{id}/wallet/charge",
                     "/api/v2/orders/{id}/approve",
                     "/api/v2/tickets/{id}/reply",
                     "/api/v2/api-keys", "/api/v2/webhooks",
                     "/api/v2/webhooks/deliveries",
                     "/api/v2/nodes", "/api/v2/plans"):
            self.assertIn(path, spec["paths"], path)
        self.assertNotIn(self.master_key(), json.dumps(spec))


class ResellerThemeTest(ApiBase):
    def sub_page(self):
        return self.client.get("/sub/restoken123")["body"]

    def test_assigned_allowed_and_no_master_leak(self):
        conn = self.db()
        conn.execute(
            "INSERT INTO settings(key,value) VALUES"
            "('master_slogan','MASTER-SLOGAN') ON CONFLICT(key) "
            "DO UPDATE SET value=excluded.value")
        conn.execute(
            "INSERT INTO settings(key,value) VALUES"
            "('master_logo_data','data:image/png;base64,MASTERLOGO')"
            " ON CONFLICT(key) DO UPDATE SET value=excluded.value")
        conn.commit()
        conn.close()
        page = self.sub_page()
        self.assertIn("BrandOne", page)
        self.assertNotIn("MASTER-SLOGAN", page)
        self.assertNotIn("MASTERLOGO", page)
        self.assertNotIn("RMD PANEL", page)
        # admin assigns royal-gold + allowlist of only that theme
        resp = self.client.post_form("/admin/themes/assign", {
            "reseller_id": "res1",
            "theme_id": "builtin:royal-gold",
            "allowed_theme_ids": ["builtin:royal-gold"],
            "allowed_present": "1"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        self.assertIn("#0a0805", self.sub_page())
        # reseller cannot activate a non-allowed theme
        rc = Client(self.client.app)
        rc.cookies["wpd_lang"] = "en"
        rc.get("/reseller/login")
        resp = rc.post_form("/reseller/login", {
            "username": "resone", "password": "reseller-pass"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        resp = rc.post_form(
            "/reseller/themes/builtin/minimal-white/activate", {})
        self.assertEqual(resp["status"], 400, resp["body"][:300])
        # gallery only offers the allowed theme
        body = rc.get("/reseller/themes?tab=builtin")["body"]
        self.assertIn("royal-gold", body)
        self.assertNotIn("minimal-white", body)
        # clearing assignment + allowlist restores reseller choice
        resp = self.client.post_form("/admin/themes/assign", {
            "reseller_id": "res1", "theme_id": "",
            "allowed_present": "1"})
        self.assertEqual(resp["status"], 302)
        resp = rc.post_form(
            "/reseller/themes/builtin/minimal-white/activate", {})
        self.assertEqual(resp["status"], 302, resp["body"][:300])

    def test_admin_custom_theme_assigned_to_reseller(self):
        conn = self.db()
        conn.execute(
            "INSERT INTO sub_themes(id,owner_type,reseller_id,name,"
            "html,created_at) VALUES('admintheme1','admin','',"
            "'AdminCustom','<p>ADMIN-CUSTOM {{ brand_name }}</p>',?)",
            (self.clock[0],))
        conn.execute(
            "INSERT INTO sub_themes(id,owner_type,reseller_id,name,"
            "html,created_at) VALUES('othertheme','reseller',"
            "'someone-else','Other','<p>OTHER-SECRET</p>',?)",
            (self.clock[0],))
        conn.commit()
        conn.close()
        resp = self.client.post_form("/admin/themes/assign", {
            "reseller_id": "res1", "theme_id": "admintheme1",
            "allowed_present": "1"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        page = self.sub_page()
        self.assertIn("ADMIN-CUSTOM", page)
        self.assertIn("BrandOne", page)
        # another reseller's theme can never be assigned/rendered
        resp = self.client.post_form("/admin/themes/assign", {
            "reseller_id": "res1", "theme_id": "othertheme",
            "allowed_present": "1"})
        self.assertEqual(resp["status"], 400)
        self.assertNotIn("OTHER-SECRET", self.sub_page())


class RestClientDurationCapTest(ApiBase):
    """REST user duration cap matches the server panel
    (service.MaxValidityDays = 36500), not the old 3650."""

    def test_create_at_36500_days_and_reject_36501(self):
        self.assertEqual(panel_app.REST_MAX_DAYS, 36500)
        auth = self.auth()
        resp = self.client.post_json("/api/v1/clients", {
            "username": "longlived", "days": 36500,
            "max_clients": 1}, headers=auth)
        self.assertEqual(resp["status"], 201, resp["body"])
        conn = self.db()
        row = conn.execute(
            "SELECT expires_at FROM node_users "
            "WHERE username='longlived'").fetchone()
        conn.close()
        self.assertEqual(
            row["expires_at"],
            self.clock[0] + 36500 * 86400)
        resp = self.client.post_json("/api/v1/clients", {
            "username": "toolong", "days": 36501,
            "max_clients": 1}, headers=auth)
        self.assertEqual(resp["status"], 400, resp["body"])
        self.assertIn("36500", resp["body"])
        conn = self.db()
        row = conn.execute(
            "SELECT id FROM node_users WHERE username='toolong'"
        ).fetchone()
        conn.close()
        self.assertIsNone(row)

    def test_update_days_to_add_at_cap(self):
        auth = self.auth()
        resp = self.client.request(
            "PUT", "/api/v1/clients/user1",
            json_body={"days_to_add": 36500}, headers=auth)
        self.assertEqual(resp["status"], 200, resp["body"])
        resp = self.client.request(
            "PUT", "/api/v1/clients/user1",
            json_body={"days_to_add": 36501}, headers=auth)
        self.assertEqual(resp["status"], 400, resp["body"])
        self.assertIn("36500", resp["body"])


if __name__ == "__main__":
    unittest.main()
