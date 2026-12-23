# -*- coding: utf-8 -*-
"""Settings -> Advanced carries real server-panel features."""
import os
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_panel_host import login, make_client  # noqa: E402


class AdvancedSectionTest(unittest.TestCase):
    def setUp(self):
        self.clock = [1_800_000_000]
        self.client = make_client(self, now_fn=lambda: self.clock[0])
        login(self.client)

    def test_advanced_shows_nodes_games_api_guide(self):
        conn = sqlite3.connect(self.client.db_path)
        conn.execute(
            "INSERT INTO gateways (id,name,server_ip,version,"
            "approval_status,last_health_status,cpu_percent,"
            "memory_percent,usage_bytes,last_client_count,"
            "last_heartbeat_at,created_at,updated_at) VALUES "
            "('gw1','host','203.0.113.7','1.0.19','approved','ok',"
            "12,34,5368709120,3,?,?,?)",
            (self.clock[0], self.clock[0], self.clock[0]))
        conn.commit()
        conn.close()
        self.client.get("/lang/fa")
        resp = self.client.get("/admin/settings?tab=advanced")
        self.assertEqual(resp["status"], 200, resp["body"][:400])
        for text in ("وضعیت و سلامت نودها", "host", "آنلاین",
                     "CPU 12%", "RAM 34%", "5.0 GB",
                     "بازی‌های فعال", "Riot / Valorant",
                     "POST /api/node/join", "راهنمای اتصال نود",
                     "install-rmd-node.sh",
                     "/admin/nodes/gateways/gw1/update-latest",
                     "/admin/nodes/gateways/gw1/join-code",
                     "/admin/settings/plan-rules", "آپدیت نود"):
            self.assertIn(text, resp["body"])


if __name__ == "__main__":
    unittest.main()
