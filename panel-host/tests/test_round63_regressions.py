# -*- coding: utf-8 -*-
"""Round 63: reinstall directive survives a locked stamp;
Residesh exact-pay below the order amount is refused."""
import os
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import app as panel  # noqa: E402
import gateways as gw  # noqa: E402


class _LockedConn:
    def execute(self, *a, **kw):
        raise sqlite3.OperationalError("database is locked")

    def rollback(self):
        pass


class ReinstallStampTest(unittest.TestCase):
    def test_directive_delivered_despite_locked_stamp(self):
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        conn.execute(
            "CREATE TABLE gateways (id INTEGER, enabled INTEGER,"
            " reinstall_id TEXT, reinstall_new_token INTEGER,"
            " reinstall_requested_at INTEGER,"
            " reinstall_expires_at INTEGER,"
            " reinstall_state TEXT,"
            " reinstall_status_updated_at INTEGER)")
        now = 1_800_000_000
        conn.execute(
            "INSERT INTO gateways VALUES (1,1,'rid1',0,?,?,"
            "'pending',NULL)", (now - 60, now + 3600))
        gateway = conn.execute(
            "SELECT * FROM gateways").fetchone()
        directive = panel._reinstall_directive_for_heartbeat(
            _LockedConn(), gateway, now)
        self.assertIsNotNone(directive)
        self.assertEqual(directive["id"], "rid1")


class ResideshAmountTest(unittest.TestCase):
    def test_pay_below_amount_refused(self):
        def http(method, url, json_body=None, form=None,
                 headers=None):
            return 200, {
                "order_id": 31, "ref": "ord1",
                "card_number": "6037991234567890",
                "card_holder": "Holder", "bank": "Bank",
                "pay_toman": 99999}
        with self.assertRaises(gw.GatewayError):
            gw.create_payment(
                "residesh",
                {"base_url": "https://res.example",
                 "api_key": "k",
                 "_resolver": lambda host: ["93.184.216.34"]},
                100000, "ord1",
                "https://panel.example/pay/callback/x/ord1",
                http=http)


if __name__ == "__main__":
    unittest.main()
