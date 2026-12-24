# -*- coding: utf-8 -*-
"""Overnight 1.0.28: ticket reply closes only its ticket, deleted
logical node stays deleted, rmd CLI reset/port hit the daemon."""
import os
import pathlib
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_panel_host import login, make_client  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[2]


class TicketAndNodeTest(unittest.TestCase):
    def setUp(self):
        self.clock = [1_800_000_000]
        self.client = make_client(self, now_fn=lambda: self.clock[0])
        login(self.client)

    def _conn(self):
        return sqlite3.connect(self.client.db_path)

    def test_deleted_logical_node_not_resurrected(self):
        conn = self._conn()
        conn.execute(
            "INSERT INTO gateways(id,name,approval_status,"
            "default_node_done,created_at,updated_at) VALUES "
            "('gw-del','host','approved',1,?,?)",
            (self.clock[0], self.clock[0]))
        conn.execute(
            "INSERT INTO gateways(id,name,approval_status,"
            "default_node_done,created_at,updated_at) VALUES "
            "('gw-legacy','old','approved',0,?,?)",
            (self.clock[0], self.clock[0]))
        conn.execute(
            "INSERT INTO node_events(gateway_id,event,ts) VALUES "
            "('gw-legacy','logical_node_deleted',?)",
            (self.clock[0],))
        conn.commit()
        conn.close()
        # Re-running app init (migration) must not recreate either.
        import app as panel_app
        panel_app.create_app({"db_path": self.client.db_path})
        conn = self._conn()
        count = conn.execute(
            "SELECT COUNT(*) FROM nodes WHERE gateway_id IN "
            "('gw-del','gw-legacy')").fetchone()[0]
        conn.close()
        self.assertEqual(count, 0)

    def test_ticket_reply_targets_single_ticket(self):
        sales = (ROOT / "panel-host" / "dns_sales.py").read_text()
        mini = (ROOT / "panel-host" / "miniapp.py").read_text()
        self.assertIn('"ds:adm:reply:%s:%s" % (user_id, ticket_id)',
                      sales)
        self.assertIn('"ds:adm:reply:%s:%s" % (uid, ticket_id)',
                      mini)
        self.assertNotIn(
            "telegram_user_id=? AND status='open'\",\n"
            "                    (self.app.now(), str(user.get",
            sales)
        self.assertIn("WHERE id=? AND scope=? AND ", sales)

    def test_rmd_cli_uses_control_socket(self):
        rmd = (ROOT / "scripts" / "rmd.sh").read_text()
        self.assertIn("control_call POST /v1/admin/reset", rmd)
        self.assertIn("control_call PUT /v1/settings/panel-port",
                      rmd)
        self.assertNotIn('edit_config password', rmd)
        self.assertNotIn('edit_config port', rmd)
        # Atomic CLI self-update: mktemp in the bin dir, then rename.
        self.assertIn('mktemp "$BIN_DIR/.rmd.XXXXXX"', rmd)
        self.assertIn('mv -f "$cli_tmp" "$BIN_DIR/rmd"', rmd)


if __name__ == "__main__":
    unittest.main()
