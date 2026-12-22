import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import app as panel
from test_panel_host import FakeTelegramTransport, make_client


class ImprovementsTest(unittest.TestCase):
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

    def tearDown(self):
        self.conn.close()

    def test_persian_is_default(self):
        self.assertEqual(panel.master_lang(self.conn), "fa")

    def test_monitoring_alerts_once_and_recovers(self):
        now = self.clock[0]
        self.conn.execute(
            "INSERT INTO gateways(id,name,approval_status,enabled,"
            "last_heartbeat_at,usage_bytes,created_at,updated_at) "
            "VALUES('gw1','node-1','approved',1,?,?,?,?)",
            (now - 3600, 0, now, now))
        self.assertEqual(
            panel.process_node_monitoring(self.app, self.conn), 1)
        self.assertEqual(
            panel.process_node_monitoring(self.app, self.conn), 0)
        self.conn.execute(
            "UPDATE gateways SET last_heartbeat_at=?", (now,))
        self.assertEqual(
            panel.process_node_monitoring(self.app, self.conn), 1)
        events = [row[0] for row in self.conn.execute(
            "SELECT event FROM admin_notifications ORDER BY id")]
        self.assertEqual(events, ["node_offline", "node_online"])

    def test_backup_restore_verification(self):
        counts = panel.verify_backup_restore(self.app, self.conn)
        self.assertIn("settings", counts)


if __name__ == "__main__":
    unittest.main()
