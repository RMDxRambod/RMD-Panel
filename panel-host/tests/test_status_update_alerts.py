# -*- coding: utf-8 -*-
"""Public server status, one-button node update, usage alerts."""

import io
import json
import os
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import app as panel
from test_panel_host import FakeTelegramTransport, login, make_client


class StatusUpdateAlertsTest(unittest.TestCase):
    def setUp(self):
        self.clock = [1_800_000_000]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0],
            telegram_transport=FakeTelegramTransport())
        self.app = panel.PanelApp(panel.load_config({
            "db_path": self.client.db_path,
            "now_fn": lambda: self.clock[0],
            "telegram_transport": FakeTelegramTransport(),
        }))
        self.conn = self.app.db()
        now = self.clock[0]
        self.conn.execute(
            "INSERT INTO gateways(id,name,approval_status,enabled,"
            "last_heartbeat_at,usage_bytes,server_ip,arch,"
            "created_at,updated_at) VALUES"
            "('gw1','secret-name','approved',1,?,0,'203.0.113.9',"
            "'arm64',?,?)", (now, now, now))
        # Buyer-facing online also needs an enabled logical node.
        self.conn.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,plan,"
            "enabled,created_at,updated_at) VALUES"
            "('node1','gw1','tenant1','secret-name','gaming',1,?,?)",
            (now, now))
        self.conn.commit()

    def tearDown(self):
        self.conn.close()

    def test_public_status_only_server_online_offline(self):
        self.client.cookies["wpd_lang"] = "fa"
        resp = self.client.get("/status")
        self.assertEqual(resp["status"], 200)
        self.assertIn("سرور", resp["body"])
        self.assertIn("آنلاین", resp["body"])
        self.assertNotIn("نود", resp["body"])
        self.assertNotIn("secret-name", resp["body"])
        self.assertNotIn("203.0.113.9", resp["body"])
        self.conn.execute(
            "UPDATE gateways SET last_heartbeat_at=?",
            (self.clock[0] - 3600,))
        self.conn.commit()
        resp = self.client.get("/status")
        self.assertIn("آفلاین", resp["body"])

    def test_high_usage_alert_once(self):
        panel.set_setting(self.conn, "node_usage_alert_gb", "1")
        self.conn.execute(
            "UPDATE gateways SET usage_bytes=?", (2 * 1024 ** 3,))
        self.conn.commit()
        self.assertEqual(
            panel.process_node_monitoring(self.app, self.conn), 1)
        self.assertEqual(
            panel.process_node_monitoring(self.app, self.conn), 0)
        events = [row[0] for row in self.conn.execute(
            "SELECT event FROM admin_notifications ORDER BY id")]
        self.assertEqual(events, ["node_high_usage"])

    def test_fetch_latest_release_update_picks_arch(self):
        sha = "a" * 64
        release = {"tag_name": "v1.0.0", "assets": [
            {"name": "rmd-panel-linux-amd64",
             "browser_download_url": "https://example.com/amd64"},
            {"name": "rmd-panel-linux-arm64",
             "browser_download_url": "https://example.com/arm64"},
            {"name": "SHA256SUMS.txt",
             "browser_download_url": "https://example.com/sums"}]}
        sums = ("%s  rmd-panel-linux-arm64\n"
                "%s  rmd-panel-linux-amd64\n" % (sha, "b" * 64))

        def opener(url):
            body = sums if url.endswith("sums") else json.dumps(release)
            return io.BytesIO(body.encode())

        self.assertEqual(
            panel.fetch_latest_release_update("arm64", opener=opener),
            ("v1.0.0", "https://example.com/arm64", sha))
        self.assertIsNone(panel.fetch_latest_release_update(
            "arm64", opener=lambda url: (_ for _ in ()).throw(OSError())))

    def test_one_button_update_sets_directive(self):
        login(self.client)
        original = panel.fetch_latest_release_update
        panel.fetch_latest_release_update = lambda arch: (
            "v1.0.0", "https://example.com/arm64", "a" * 64)
        try:
            resp = self.client.post_form(
                "/admin/nodes/gateways/gw1/update-latest", {})
        finally:
            panel.fetch_latest_release_update = original
        self.assertEqual(resp["status"], 302)
        row = self.conn.execute(
            "SELECT update_version,update_url,update_sha256 "
            "FROM gateways WHERE id='gw1'").fetchone()
        self.assertEqual(tuple(row), (
            "v1.0.0", "https://example.com/arm64", "a" * 64))


if __name__ == "__main__":
    unittest.main()
