# -*- coding: utf-8 -*-
"""Round-22 host regressions: heartbeat database_busy health,
update directive clearing, stale downgrade note."""
import os
import sys
import time
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_panel_host import make_client, node_public_key_hex  # noqa: E402
from test_private_dns_1069 import NOW, ready_gateway  # noqa: E402


class Round22Test(unittest.TestCase):
    def setUp(self):
        self.client = make_client(self)
        self.panel = self.client.app.panel_app

    def seed(self, **over):
        now = int(time.time())
        vals = {
            "update_version": "1.0.68",
            "update_url": "https://example.invalid/x",
            "update_sha256": "a" * 64,
            "update_status": "failed: update 1.0.68 is not newer "
                             "than running 1.0.71; downgrade refused",
            "last_health_message": "failed: downgrade refused",
            "last_error": "heartbeat refused by central service "
                          "(HTTP 503, database_busy)",
        }
        vals.update(over)
        conn = self.panel.db()
        conn.execute(
            "INSERT INTO gateways(id,name,server_ip,enabled,"
            "approval_status,credential_hash,identity_public_key,"
            "instance_id,last_heartbeat_at,created_at,updated_at,"
            "update_version,update_url,update_sha256,update_status,"
            "last_health_message,last_error,last_error_at) "
            "VALUES('gw22','N','203.0.113.5',1,'approved',?,?,"
            "'inst-1',?,?,?,?,?,?,?,?,?,?)",
            (panel.node_secret_hash("cred22"), node_public_key_hex(),
             now, now, now, vals["update_version"], vals["update_url"],
             vals["update_sha256"], vals["update_status"],
             vals["last_health_message"], vals["last_error"], now))
        conn.commit()
        gw = conn.execute(
            "SELECT * FROM gateways WHERE id='gw22'").fetchone()
        return conn, gw

    def record(self, conn, gw, body):
        fields = panel.parse_node_fields(
            types.SimpleNamespace(json_body=body))
        panel._record_gateway_report(
            conn, gw, fields, int(time.time()))
        conn.commit()
        return conn.execute(
            "SELECT * FROM gateways WHERE id='gw22'").fetchone()

    def test_directive_cleared_when_node_passed_target(self):
        conn, gw = self.seed()
        row = self.record(conn, gw, {
            "instance_id": "inst-1", "version": "1.0.71",
            "state": "serving",
            "update_status": "failed: update 1.0.68 is not newer "
                             "than running 1.0.71; downgrade refused",
            "health": {"state": "serving", "last_error": ""}})
        self.assertEqual(row["update_version"], "")
        self.assertEqual(row["update_url"], "")
        self.assertEqual(row["update_status"], "")
        self.assertEqual(row["last_health_message"], "")
        self.assertEqual(row["last_error"], "")
        conn.close()

    def test_directive_kept_when_node_behind_target(self):
        conn, gw = self.seed(update_status="")
        row = self.record(conn, gw, {
            "instance_id": "inst-1", "version": "1.0.67",
            "state": "serving", "update_status": "downloading 1.0.68",
            "health": {"state": "serving", "last_error": ""}})
        self.assertEqual(row["update_version"], "1.0.68")
        self.assertEqual(row["update_status"], "downloading 1.0.68")
        conn.close()

    def test_rolled_back_clears_directive_keeps_status(self):
        conn, gw = self.seed(update_status="")
        row = self.record(conn, gw, {
            "instance_id": "inst-1", "version": "1.0.67",
            "state": "serving",
            "update_status": "failed-rolled-back:1.0.68",
            "health": {"state": "serving", "last_error": ""}})
        self.assertEqual(row["update_version"], "")
        self.assertEqual(row["update_status"],
                         "failed-rolled-back:1.0.68")
        conn.close()

    def test_explicit_empty_clears_absent_keeps(self):
        conn, gw = self.seed(update_version="", update_url="",
                             update_sha256="",
                             update_status="old note",
                             last_health_message="old health")
        row = self.record(conn, gw, {
            "instance_id": "inst-1", "version": "1.0.71",
            "state": "serving",
            "health": {"state": "serving"}})
        self.assertEqual(row["update_status"], "old note")
        row = self.record(conn, row, {
            "instance_id": "inst-1", "version": "1.0.71",
            "state": "serving", "update_status": "",
            "health": {"state": "serving", "message": "",
                       "last_error": ""}})
        self.assertEqual(row["update_status"], "")
        self.assertEqual(row["last_health_message"], "")
        conn.close()

    def test_database_busy_not_unhealthy(self):
        gw = ready_gateway(
            last_error="heartbeat refused by central service "
                       "(HTTP 503, database_busy)")
        self.assertTrue(panel._is_heartbeat_transport_error(
            gw["last_error"]))
        self.assertTrue(panel.gateway_healthy(gw, NOW))
        self.assertTrue(panel.gateway_guide(gw, now=NOW)["dot_ready"])


if __name__ == "__main__":
    unittest.main()


class Round22AuditTest(unittest.TestCase):
    def test_strict_amount_and_chunks_and_like(self):
        import dns_sales
        self.assertIsNone(dns_sales.parse_amount_text("100000.5"))
        self.assertIsNone(dns_sales.parse_amount_text("-100000"))
        self.assertEqual(
            dns_sales.parse_amount_text("۱۰۰٬۰۰۰"), 100000)
        chunks = dns_sales._telegram_chunks(
            "w" * 2000 + "\n\n" + "r" * 6000)
        self.assertTrue(all(len(c) <= 4096 for c in chunks))
        self.assertEqual(
            sum(len(c) for c in chunks), 8001)
        self.assertEqual(dns_sales._like_escape("ali_1%"),
                         "ali\\_1\\%")

    def test_theme_sanitizer_unquoted_and_entity(self):
        for raw in ('<a href=javascript:alert(1)>x</a>',
                    '<a href="&#106;avascript:alert(1)">x</a>',
                    '<img src=https://evil.example/x.png>'):
            clean, _ = panel.sanitize_theme_html(raw)
            self.assertNotIn("javascript:", clean)
            self.assertNotIn("evil.example", clean)

    def test_api_version_public_and_options(self):
        client = make_client(self)
        resp = client.get("/api/v1/version")
        self.assertEqual(resp["status"], 200, resp["body"][:200])
        resp = client.request("OPTIONS", "/api/v1/status")
        self.assertEqual(resp["status"], 200, resp["body"][:200])
