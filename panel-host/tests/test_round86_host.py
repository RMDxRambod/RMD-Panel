# -*- coding: utf-8 -*-
"""Round 86 host regressions: awaiting_payment continue-payment
delivery, master token blocked on the shared reseller domain at
every entry point, str response bodies encoded as UTF-8 bytes,
theme-lock removal through the assign form, and the PATCH
max_clients cap matching creation (0..16)."""
import hashlib
import json
import os
import re
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import test_dns_sales  # noqa: E402
from test_miniapp import init_data  # noqa: E402

NOW = 1_800_000_000
SHARED = {"Host": "reseller.example.com"}


class Round86Base(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name, getattr(
                test_dns_sales.DnsSalesTest, name).__get__(self))
        test_dns_sales.DnsSalesTest.setUp(self)


class AwaitingPaymentDeliveryTest(Round86Base):
    def setUp(self):
        super().setUp()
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

        def fake_http(method, url, **kwargs):
            if url.endswith("verify.json"):
                return 200, {"data": {"code": 100,
                                      "message": "Verified",
                                      "ref_id": 777}}
            return 200, {"data": {"authority": "A1", "code": 100}}
        self.panel_app.cfg["gateway_http"] = fake_http
        self.client.app.panel_app.cfg["gateway_http"] = fake_http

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

    def make_order(self, status="awaiting_payment", **kw):
        conn = self.conn()
        offer = dns_sales.get_offer(conn, self.offer_id)
        order = dns_sales.create_order(
            conn, "main", offer, 111, "buyer",
            payment_method="gateway:zarinpal", now=NOW, **kw)
        conn.execute(
            "UPDATE sales_orders SET status=? WHERE id=?",
            (status, order["id"]))
        conn.commit()
        conn.close()
        return order["id"]

    def order_row(self, order_id):
        return self.db("SELECT * FROM sales_orders WHERE id=?",
                       (order_id,))[0]

    def test_continue_payment_normalizes_and_callback_delivers(self):
        order_id = self.make_order()
        headers = self.mini_session(111)
        resp = self.client.post_json(
            "/miniapp/api/orders/continue-payment?scope=main",
            {"order_id": order_id, "idempotency_key": "r86-1"},
            headers=headers)
        self.assertEqual(resp["status"], 200, resp["body"])
        data = json.loads(resp["body"])
        self.assertEqual(data["status"], "pending")
        row = self.order_row(order_id)
        self.assertEqual(row["status"], "pending")
        self.assertEqual(row["gateway_ref"], "A1")
        # Successful gateway callback through the real WSGI
        # route delivers the order (and the page body is bytes
        # with a byte-accurate Content-Length).
        resp = self.client.request(
            "GET", "/pay/callback/zarinpal/%s"
            "?Authority=A1&Status=OK" % order_id)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        lengths = [v for k, v in resp["headers"]
                   if k.lower() == "content-length"]
        self.assertEqual(
            lengths, [str(len(resp["body"].encode("utf-8")))])
        row = self.order_row(order_id)
        self.assertEqual(row["status"], "approved")
        self.assertTrue(row["provisioned_user_id"])
        users = self.db(
            "SELECT * FROM node_users WHERE id=?",
            (row["provisioned_user_id"],))
        self.assertEqual(len(users), 1)
        self.assertEqual(users[0]["telegram_user_id"], "111")

    def test_callback_settles_awaiting_payment_directly(self):
        # Defense in depth: no continue-payment first.
        order_id = self.make_order()
        conn = self.conn()
        conn.execute(
            "UPDATE sales_orders SET gateway_ref='A1' WHERE id=?",
            (order_id,))
        conn.commit()
        conn.close()
        resp = self.client.request(
            "GET", "/pay/callback/zarinpal/%s"
            "?Authority=A1&Status=OK" % order_id)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        row = self.order_row(order_id)
        self.assertEqual(row["status"], "approved")
        self.assertTrue(row["provisioned_user_id"])

    def test_approve_and_reject_accept_awaiting_payment(self):
        approve_id = self.make_order()
        conn = self.conn()
        order, _delivery, already = dns_sales.approve_order_ex(
            self.panel_app, conn, approve_id, "panel")
        conn.commit()
        conn.close()
        self.assertFalse(already)
        self.assertEqual(order["status"], "approved")
        self.assertTrue(order["provisioned_user_id"])

        reject_id = self.make_order()
        conn = self.conn()
        self.assertTrue(dns_sales.reject_order(
            conn, reject_id, "panel", "other", now=NOW))
        conn.commit()
        conn.close()
        self.assertEqual(self.order_row(reject_id)["status"],
                         "rejected")
        # A second reject still finds nothing to decide.
        conn = self.conn()
        self.assertFalse(dns_sales.reject_order(
            conn, reject_id, "panel", "other", now=NOW))
        conn.rollback()
        conn.close()


class SharedDomainMasterTokenTest(Round86Base):
    def setUp(self):
        super().setUp()
        rid = self.make_reseller()
        conn = self.conn()
        for uid, username, reseller_id, token in (
                ("muser1", "masteruser", "", "mastertoken86"),
                ("ruser1", "resuser", rid, "resellertoken86")):
            conn.execute(
                "INSERT INTO node_users(id,node_id,customer,"
                "username,plan,registered_ip,max_clients,"
                "expires_at,reseller_id,sub_token_hash,"
                "created_at,updated_at) VALUES(?,?,?,?,"
                "'gaming','',1,?,?,?,?,?)",
                (uid, "node1", username, username,
                 NOW + 30 * 86400, reseller_id,
                 hashlib.sha256(token.encode()).hexdigest(),
                 NOW, NOW))
        conn.commit()
        conn.close()

    def test_master_token_404_on_shared_domain_everywhere(self):
        resp = self.client.request(
            "GET", "/sub/mastertoken86", headers=SHARED)
        self.assertEqual(resp["status"], 404, resp["body"][:200])
        resp = self.client.request(
            "GET", "/api/sub/mastertoken86", headers=SHARED)
        self.assertEqual(resp["status"], 404, resp["body"][:200])
        self.assertEqual(json.loads(resp["body"])["status"],
                         "not_found")
        resp = self.client.request(
            "POST", "/sub/mastertoken86/register-ip",
            form={"manual_ip": "198.51.100.9"}, headers=SHARED)
        self.assertEqual(resp["status"], 404, resp["body"][:200])
        row = self.db(
            "SELECT registered_ip FROM node_users "
            "WHERE id='muser1'")[0]
        self.assertEqual(row["registered_ip"], "")
        resp = self.client.request(
            "POST", "/sub/mastertoken86/dns-test",
            form={}, headers=dict(
                SHARED, Accept="application/json"))
        self.assertEqual(resp["status"], 404, resp["body"][:200])

    def test_reseller_and_master_tokens_still_work_at_home(self):
        resp = self.client.request(
            "GET", "/api/sub/resellertoken86", headers=SHARED)
        self.assertEqual(resp["status"], 200, resp["body"][:200])
        resp = self.client.request(
            "GET", "/api/sub/mastertoken86",
            headers={"Host": "panel.example.com"})
        self.assertEqual(resp["status"], 200, resp["body"][:200])


class RespondStrBodyTest(Round86Base):
    def test_respond_encodes_str_body_utf8(self):
        req = types.SimpleNamespace(
            headers={}, new_cookies=[],
            body_read_timed_out=False)
        text = "✅ پرداخت موفق بود"
        status, headers, body = master.respond(req, 200, text)
        self.assertTrue(status.startswith("200"))
        self.assertIsInstance(body, bytes)
        self.assertEqual(body, text.encode("utf-8"))
        lengths = [v for k, v in headers
                   if k.lower() == "content-length"]
        self.assertEqual(lengths, [str(len(body))])
        self.assertNotEqual(len(body), len(text))


class ThemeLockAssignTest(Round86Base):
    def setUp(self):
        super().setUp()
        self.rid = self.make_reseller()
        conn = self.conn()
        conn.execute(
            "UPDATE resellers SET sub_locked=1 WHERE id=?",
            (self.rid,))
        conn.commit()
        conn.close()

    def locked(self):
        return self.db(
            "SELECT sub_locked FROM resellers WHERE id=?",
            (self.rid,))[0]["sub_locked"]

    def test_unlock_via_assign_form_with_allowlist(self):
        resp = self.client.post_form("/admin/themes/assign", {
            "reseller_id": self.rid,
            "theme_id": "builtin:royal-gold",
            "allowed_theme_ids": ["builtin:royal-gold"],
            "allowed_present": "1",
            "lock_present": "1"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        self.assertEqual(self.locked(), 0)
        # Legacy post without lock_present keeps the lock state.
        conn = self.conn()
        conn.execute(
            "UPDATE resellers SET sub_locked=1 WHERE id=?",
            (self.rid,))
        conn.commit()
        conn.close()
        resp = self.client.post_form("/admin/themes/assign", {
            "reseller_id": self.rid,
            "theme_id": "builtin:royal-gold",
            "allowed_present": "1"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        self.assertEqual(self.locked(), 1)

    def test_gallery_form_shows_current_lock(self):
        body = self.client.get("/admin/themes?tab=builtin")["body"]
        self.assertIn('name="lock_present" value="1"', body)
        self.assertIn('data-locked="1"', body)
        match = re.search(
            r'<input type="checkbox" name="lock"[^>]*>', body)
        self.assertIsNotNone(match)
        self.assertIn("checked", match.group(0))


class PatchMaxClientsCapTest(Round86Base):
    def test_patch_cap_matches_create_cap(self):
        body = self.client.get(
            "/admin/settings?tab=advanced")["body"]
        match = re.search(r"rmd_api_[A-Za-z0-9_-]+", body)
        self.assertIsNotNone(match)
        auth = {"Authorization": "Bearer " + match.group(0)}
        resp = self.client.post_json("/api/v1/clients", {
            "username": "capuser86", "days": 30,
            "max_clients": 16}, headers=auth)
        self.assertEqual(resp["status"], 201, resp["body"])
        client_id = json.loads(resp["body"])["id"]
        for bad in (17, 1000000):
            resp = self.client.request(
                "PATCH", "/api/v1/clients/" + client_id,
                json_body={"max_clients": bad}, headers=auth)
            self.assertEqual(resp["status"], 400, resp["body"])
        resp = self.client.request(
            "PATCH", "/api/v1/clients/" + client_id,
            json_body={"max_clients": 16}, headers=auth)
        self.assertEqual(resp["status"], 200, resp["body"])
        row = self.db(
            "SELECT max_clients FROM node_users WHERE id=?",
            (client_id,))[0]
        self.assertEqual(row["max_clients"], 16)


class NodeMonitorClaimTest(Round86Base):
    def test_stale_state_read_cannot_alert_twice(self):
        # A concurrent periodic runner and a manual run both read
        # state=online while the gateway is already stale: only
        # the runner that atomically claims the transition may
        # emit node.offline.
        conn = self.conn()
        conn.execute(
            "INSERT INTO webhooks(id,name,url,events,enabled,"
            "created_at,updated_at) VALUES('wh1','nodes',"
            "'https://example.com/hook',?,1,?,?)",
            (json.dumps(["node.offline", "node.online"]),
             self.clock[0], self.clock[0]))
        conn.execute(
            "UPDATE gateways SET last_heartbeat_at=? WHERE id='gw1'",
            (self.clock[0] - 100000,))
        master.set_setting(conn, "monitor_state_gw1", "online")
        conn.commit()
        conn.close()
        real_prefix = master.get_settings_prefix
        master.get_settings_prefix = (
            lambda c, p: {"monitor_state_gw1": "online"})
        try:
            for _ in range(2):
                conn = self.panel_app.db()
                master.process_node_monitoring(self.panel_app, conn)
                conn.commit()
                conn.close()
        finally:
            master.get_settings_prefix = real_prefix
        rows = self.db(
            "SELECT event FROM webhook_deliveries ORDER BY rowid")
        self.assertEqual([r["event"] for r in rows], ["node.offline"])
        state = self.db(
            "SELECT value FROM settings "
            "WHERE key='monitor_state_gw1'")[0]
        self.assertEqual(state["value"], "offline")


if __name__ == "__main__":
    unittest.main()
