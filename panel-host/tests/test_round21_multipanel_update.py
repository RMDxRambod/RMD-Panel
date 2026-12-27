# -*- coding: utf-8 -*-
"""Round 21: old shared multi-panel node update bootstraps via
same-token reinstall instead of the ignored update directive."""
import os
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
from test_panel_host import login, make_client  # noqa: E402


class Round21BootstrapTest(unittest.TestCase):
    def test_decision(self):
        cases = [
            ({"version": "v1.0.68", "transports_shared": 1,
              "update_status": ""}, True),
            ({"version": "1.0.71", "transports_shared": 1,
              "update_status": ""}, True),
            ({"version": "1.0.74", "transports_shared": 1,
              "update_status": ""}, False),
            ({"version": "1.0.73", "transports_shared": 0,
              "update_status": ""}, True),
            ({"version": "1.0.68", "transports_shared": 0,
              "update_status": ""}, True),
            ({"version": "1.0.71", "transports_shared": 0,
              "update_status": "ignored: multi-panel gateway "
              "updates are operator-managed"}, True),
        ]
        for gateway, want in cases:
            self.assertEqual(
                master._needs_multipanel_update_bootstrap(gateway),
                want, gateway)

    def test_update_latest_queues_same_token_reinstall(self):
        clock = [1_800_000_000]
        client = make_client(self, now_fn=lambda: clock[0])
        login(client)
        conn = sqlite3.connect(client.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute(
            "INSERT INTO gateways(id,name,enabled,arch,version,"
            "transports_shared,approval_status,credential_hash,"
            "owner_reseller_id,created_at,updated_at) VALUES"
            "('gw21','turkey',1,'amd64','1.0.68',1,'approved',"
            "'hash','',?,?)", (clock[0], clock[0]))
        conn.commit()
        conn.close()
        resp = client.post_form(
            "/admin/nodes/gateways/gw21/update-latest", {})
        self.assertIn(resp["status"], (200, 302, 303))
        conn = sqlite3.connect(client.db_path)
        conn.row_factory = sqlite3.Row
        row = dict(conn.execute(
            "SELECT * FROM gateways WHERE id='gw21'").fetchone())
        conn.close()
        self.assertEqual(row["reinstall_state"], "pending")
        self.assertEqual(row["reinstall_new_token"], 0)
        self.assertTrue(row["reinstall_id"])
        self.assertEqual(row["update_version"], "")
        self.assertIn("same-token reinstall",
                      row["update_status"])


if __name__ == "__main__":
    unittest.main()
