# -*- coding: utf-8 -*-
"""1.0.37: standard envelope opt-in on every host API endpoint,
full UI edit of API keys/webhooks, node.online/offline events."""
import hashlib
import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel_app  # noqa: E402
from test_panel_host import ADMIN_PASSWORD
from test_public_api_webhooks import ApiBase  # noqa: E402

ENV = {"X-RMD-Envelope": "1"}


class EnvelopeTest(ApiBase):
    def env_auth(self, key=None):
        headers = self.auth(key)
        headers.update(ENV)
        return headers

    def assert_ok_envelope(self, resp):
        body = json.loads(resp["body"])
        self.assertIs(body.get("ok"), True, resp["body"][:400])
        self.assertIn("data", body)
        return body["data"]

    def assert_err_envelope(self, resp):
        body = json.loads(resp["body"])
        self.assertIs(body.get("ok"), False, resp["body"][:400])
        self.assertTrue(body["error"]["code"], resp["body"][:400])
        self.assertTrue(body["error"]["message"], resp["body"][:400])
        return body["error"]["code"]

    def test_legacy_and_new_success_enveloped(self):
        auth = self.env_auth()
        for path in ("/api/v1/status", "/api/v2/status",
                     "/api/v1/version", "/api/v2/version",
                     "/api/v1/stats", "/api/v2/stats",
                     "/api/v1/clients", "/api/v2/clients",
                     "/api/v1/clients/user1",
                     "/api/v1/policies", "/api/v2/policies",
                     "/api/v1/nodes", "/api/v2/gateways",
                     "/api/v1/resellers", "/api/v2/orders",
                     "/api/v1/tickets", "/api/v2/plans",
                     "/api/v1/api-keys", "/api/v2/webhooks",
                     "/api/v1/webhooks/deliveries"):
            resp = self.client.request("GET", path, headers=auth)
            self.assertEqual(resp["status"], 200, (path, resp["body"]))
            self.assert_ok_envelope(resp)
        # query opt-in + true value
        resp = self.client.request(
            "GET", "/api/v1/status?envelope=1", headers=self.auth())
        self.assert_ok_envelope(resp)
        headers = self.auth()
        headers["X-RMD-Envelope"] = "true"
        resp = self.client.request(
            "GET", "/api/v2/clients", headers=headers)
        self.assert_ok_envelope(resp)
        # legacy write enveloped too (cache flush + policy toggle)
        resp = self.client.post_json(
            "/api/v1/cache/flush", {}, headers=auth)
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertTrue(self.assert_ok_envelope(resp)["flushed"])
        # openapi enveloped only on opt-in, spec by default
        resp = self.client.request(
            "GET", "/api/v1/openapi.json", headers=self.auth())
        spec = json.loads(resp["body"])
        self.assertEqual(spec["openapi"], "3.0.3")
        resp = self.client.request(
            "GET", "/api/v2/openapi.json", headers=auth)
        spec = self.assert_ok_envelope(resp)
        self.assertEqual(spec["openapi"], "3.0.3")
        raw = json.dumps(spec)
        for needle in ("X-RMD-Envelope", "EnvelopeOk",
                       "EnvelopeError", "node.online"):
            self.assertIn(needle, raw)

    def test_errors_enveloped_and_default_unchanged(self):
        auth = self.env_auth()
        # legacy 404 / 405 / 400
        resp = self.client.request(
            "GET", "/api/v1/clients/nope", headers=auth)
        self.assertEqual(resp["status"], 404)
        self.assertEqual(self.assert_err_envelope(resp), "not_found")
        resp = self.client.request(
            "DELETE", "/api/v1/status", headers=auth)
        self.assertEqual(resp["status"], 405)
        self.assert_err_envelope(resp)
        resp = self.client.post_json(
            "/api/v1/clients", {"username": "!!"}, headers=auth)
        self.assertEqual(resp["status"], 400)
        self.assert_err_envelope(resp)
        # unknown resource + new-resource 404
        resp = self.client.request(
            "GET", "/api/v1/nope-resource", headers=auth)
        self.assertEqual(resp["status"], 404)
        self.assert_err_envelope(resp)
        resp = self.client.request(
            "GET", "/api/v2/orders/nope", headers=auth)
        self.assertEqual(resp["status"], 404)
        self.assert_err_envelope(resp)
        # auth failure + scope failure
        resp = self.client.request(
            "GET", "/api/v1/status", headers=dict(ENV))
        self.assertEqual(resp["status"], 401)
        self.assertEqual(
            self.assert_err_envelope(resp), "unauthorized")
        raw, _info = self.make_key(["read"])
        resp = self.client.post_json(
            "/api/v1/resellers",
            {"username": "nope1", "password": "long-enough"},
            headers=self.env_auth(raw))
        self.assertEqual(resp["status"], 403)
        self.assert_err_envelope(resp)
        # defaults byte-shape unchanged
        resp = self.client.request(
            "GET", "/api/v1/status", headers=self.auth())
        self.assertNotIn('"ok":', resp["body"])
        self.assertEqual(json.loads(resp["body"])["status"], "ok")
        resp = self.client.request(
            "GET", "/api/v1/clients/nope", headers=self.auth())
        self.assertEqual(json.loads(resp["body"]),
                         {"status": "not_found",
                          "error": "client not found"})
        # docs page (HTML) documents the opt-in, stays HTML
        resp = self.client.request(
            "GET", "/api/v1/docs", headers=auth)
        self.assertEqual(resp["status"], 200)
        self.assertIn("X-RMD-Envelope", resp["body"])
        self.assertIn("envelope=1", resp["body"])


class UiEditTest(ApiBase):
    def test_key_full_edit_ui(self):
        raw, info = self.make_key(["read"], rate=60)
        body = self.client.get(
            "/admin/settings?tab=advanced")["body"]
        self.assertTrue("Edit key" in body or "ویرایش کلید" in body)
        self.assertIn('name="expires_at"', body)
        resp = self.client.post_form("/admin/advanced/api-keys", {
            "current_password": ADMIN_PASSWORD,
            "action": "update", "key_id": info["id"],
            "name": "site-bot",
            "scopes": ["read", "orders:write"],
            "rate_limit_per_minute": "30",
            "expires_at": str(self.clock[0] + 86400),
            "enabled": "1"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        conn = self.db()
        row = conn.execute("SELECT * FROM api_keys WHERE id=?",
                           (info["id"],)).fetchone()
        conn.close()
        self.assertEqual(row["name"], "site-bot")
        self.assertEqual(json.loads(row["scopes"]),
                         ["read", "orders:write"])
        self.assertEqual(row["rate_limit_per_minute"], 30)
        self.assertEqual(row["expires_at"], self.clock[0] + 86400)
        # same raw key keeps working with new scopes
        resp = self.client.request(
            "GET", "/api/v1/orders", headers=self.auth(raw))
        self.assertEqual(resp["status"], 200)
        # disable via edit, then re-enable (clears revoked too)
        resp = self.client.post_form("/admin/advanced/api-keys", {
            "current_password": ADMIN_PASSWORD,
            "action": "update", "key_id": info["id"],
            "name": "site-bot", "scopes": ["read"],
            "rate_limit_per_minute": "30", "expires_at": ""})
        self.assertEqual(resp["status"], 302)
        self.assertEqual(self.client.request(
            "GET", "/api/v1/status",
            headers=self.auth(raw))["status"], 401)
        resp = self.client.post_form("/admin/advanced/api-keys", {
            "current_password": ADMIN_PASSWORD,
            "action": "update", "key_id": info["id"],
            "name": "site-bot", "scopes": ["read"],
            "rate_limit_per_minute": "30", "expires_at": "",
            "enabled": "1"})
        self.assertEqual(resp["status"], 302)
        self.assertEqual(self.client.request(
            "GET", "/api/v1/status",
            headers=self.auth(raw))["status"], 200)
        # invalid scope / rate rejected, row untouched
        resp = self.client.post_form("/admin/advanced/api-keys", {
            "current_password": ADMIN_PASSWORD,
            "action": "update", "key_id": info["id"],
            "name": "x", "scopes": ["nope"],
            "rate_limit_per_minute": "30", "enabled": "1"})
        self.assertEqual(resp["status"], 400)
        resp = self.client.post_form("/admin/advanced/api-keys", {
            "current_password": ADMIN_PASSWORD,
            "action": "update", "key_id": "missing",
            "name": "x", "scopes": ["read"],
            "rate_limit_per_minute": "30", "enabled": "1"})
        self.assertEqual(resp["status"], 404)

    def test_webhook_full_edit_ui(self):
        resp = self.client.post_json("/api/v1/webhooks", {
            "name": "old", "url": "https://example.com/hook",
            "events": ["ping"]}, headers=self.auth())
        hook_id = json.loads(resp["body"])["data"]["webhook"]["id"]
        body = self.client.get(
            "/admin/settings?tab=advanced")["body"]
        self.assertTrue(
            "Edit webhook" in body or "ویرایش وبهوک" in body)
        self.assertIn("node.online", body)
        resp = self.client.post_form("/admin/advanced/webhooks", {
            "current_password": ADMIN_PASSWORD,
            "action": "update", "webhook_id": hook_id,
            "name": "shop", "url": "https://example.org/h2",
            "events": ["order.paid", "node.offline"],
            "secret": "a-long-enough-secret-1",
            "enabled": "1"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        data = json.loads(self.client.request(
            "GET", "/api/v1/webhooks/" + hook_id,
            headers=self.auth())["body"])["data"]["webhook"]
        self.assertEqual(data["name"], "shop")
        self.assertEqual(data["url"], "https://example.org/h2")
        self.assertEqual(data["events"],
                         ["order.paid", "node.offline"])
        self.assertTrue(data["enabled"])
        # new secret signs the ping
        self.client.request(
            "POST", "/api/v1/webhooks/%s/test" % hook_id,
            headers=self.auth())
        _url, payload, headers = self.hook_calls[-1]
        stamp, sig = headers["X-RMD-Signature"].split(",")
        ts = stamp.split("=", 1)[1]
        import hmac as hmac_mod
        expected = hmac_mod.new(
            b"a-long-enough-secret-1",
            ("%s." % ts).encode() + payload,
            hashlib.sha256).hexdigest()
        self.assertEqual(sig, "v1=" + expected)
        # disable + empty secret keeps current; bad url/secret 400
        resp = self.client.post_form("/admin/advanced/webhooks", {
            "current_password": ADMIN_PASSWORD,
            "action": "update", "webhook_id": hook_id,
            "name": "shop", "url": "https://example.org/h2",
            "events": ["order.paid"], "secret": ""})
        self.assertEqual(resp["status"], 302)
        data = json.loads(self.client.request(
            "GET", "/api/v1/webhooks/" + hook_id,
            headers=self.auth())["body"])["data"]["webhook"]
        self.assertFalse(data["enabled"])
        resp = self.client.post_form("/admin/advanced/webhooks", {
            "current_password": ADMIN_PASSWORD,
            "action": "update", "webhook_id": hook_id,
            "name": "shop", "url": "http://example.org/h2",
            "events": ["order.paid"], "enabled": "1"})
        self.assertEqual(resp["status"], 400)
        resp = self.client.post_form("/admin/advanced/webhooks", {
            "current_password": ADMIN_PASSWORD,
            "action": "update", "webhook_id": hook_id,
            "name": "shop", "url": "https://example.org/h2",
            "events": ["order.paid"], "secret": "short",
            "enabled": "1"})
        self.assertEqual(resp["status"], 400)

    def test_create_with_expires_secret_enabled_ui(self):
        resp = self.client.post_form("/admin/advanced/api-keys", {
            "current_password": ADMIN_PASSWORD,
            "action": "create", "name": "exp",
            "rate_limit_per_minute": "10", "scopes": ["read"],
            "expires_at": str(self.clock[0] + 3600)})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        conn = self.db()
        row = conn.execute(
            "SELECT * FROM api_keys WHERE name='exp'").fetchone()
        conn.close()
        self.assertEqual(row["expires_at"], self.clock[0] + 3600)
        resp = self.client.post_form("/admin/advanced/webhooks", {
            "current_password": ADMIN_PASSWORD,
            "action": "create", "name": "off-hook",
            "url": "https://example.com/hook",
            "events": ["node.online"],
            "secret": "a-long-enough-secret-2"})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        conn = self.db()
        row = conn.execute(
            "SELECT * FROM webhooks WHERE name='off-hook'"
        ).fetchone()
        conn.close()
        self.assertEqual(row["enabled"], 0)  # unchecked = disabled
        self.assertEqual(json.loads(row["events"]), ["node.online"])


class NodeEventTest(ApiBase):
    def test_node_online_offline_events(self):
        resp = self.client.post_json("/api/v1/webhooks", {
            "name": "nodes", "url": "https://example.com/hook",
            "events": ["node.online", "node.offline"]},
            headers=self.auth())
        self.assertEqual(resp["status"], 201, resp["body"])
        app = self.client.app.panel_app
        # baseline online, then heartbeat goes stale -> offline once
        conn = app.db()
        panel_app.process_node_monitoring(app, conn)
        conn.commit()
        conn.close()
        conn = self.db()
        conn.execute(
            "UPDATE gateways SET last_heartbeat_at=? WHERE id='gw1'",
            (self.clock[0] - 100000,))
        conn.commit()
        conn.close()
        conn = app.db()
        panel_app.process_node_monitoring(app, conn)
        panel_app.process_webhook_deliveries(app, conn)
        conn.close()
        events = [json.loads(b.decode())["event"]
                  for _u, b, _h in self.hook_calls]
        self.assertEqual(events, ["node.offline"])
        # recovery -> online once
        conn = self.db()
        conn.execute(
            "UPDATE gateways SET last_heartbeat_at=? WHERE id='gw1'",
            (self.clock[0],))
        conn.commit()
        conn.close()
        conn = app.db()
        panel_app.process_node_monitoring(app, conn)
        panel_app.process_webhook_deliveries(app, conn)
        conn.close()
        events = [json.loads(b.decode())["event"]
                  for _u, b, _h in self.hook_calls]
        self.assertEqual(events, ["node.offline", "node.online"])


if __name__ == "__main__":
    unittest.main()
