# -*- coding: utf-8 -*-
"""Round 24 host regressions."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import app as master  # noqa: E402


class Round24Test(unittest.TestCase):
    def test_prev_webhook_secret_ttl(self):
        ok, stamp, clear = master._prev_webhook_secret_ok(
            1000, "h", "h", 900, "h")
        self.assertFalse(ok)
        self.assertTrue(clear)
        ok, stamp, clear = master._prev_webhook_secret_ok(
            1000, "h", "h", 2000, "h")
        self.assertTrue(ok)
        self.assertIsNone(stamp)

    def test_bounded_int_rejects_inf_bool_fraction(self):
        self.assertIsNone(master._rest_bounded_int(
            float("inf"), 0, 100000))
        self.assertIsNone(master._rest_bounded_int(True, 0, 100000))
        self.assertIsNone(master._rest_bounded_int(1.9, 0, 100000))
        self.assertIsNone(master._rest_bounded_int(
            10 ** 30, 1, master.REST_MAX_EXPIRES_AT))
        self.assertEqual(
            master._rest_bounded_int("42", 0, 100000), 42)

    def test_sources_carry_round24_fixes(self):
        here = os.path.dirname(os.path.dirname(
            os.path.abspath(__file__)))
        sales = open(os.path.join(here, "dns_sales.py"),
                     encoding="utf-8").read()
        mini = open(os.path.join(here, "miniapp.py"),
                    encoding="utf-8").read()
        app = open(os.path.join(here, "app.py"),
                   encoding="utf-8").read()
        # reseller webhook rotation stamps prev expiry
        self.assertTrue(
            "bot_webhook_secret_hash_prev_expires_at=" in sales
            and "CASE WHEN bot_webhook_secret_hash" in sales)
        # lifetime renewal + traffic stacking
        self.assertTrue(
            'if user["expires_at"] is None:' in sales)
        self.assertTrue(
            "new_cap = _usage" in sales)
        # wallet cap -> ProvisionError
        self.assertTrue(
            "raise ProvisionError(str(exc))" in sales)
        # miniapp wallet charge join gate
        idx = mini.index('if name == "wallet/charge":')
        self.assertTrue(
            "_join_gate" in mini[idx:idx + 200])
        # api-keys bounded ints
        self.assertTrue(
            "_rest_bounded_int(_rate, 0, 100000)" in app)
        # admin bootstrap of reseller-owned node
        self.assertTrue(
            'gateway["owner_reseller_id"] or ""' in app)


if __name__ == "__main__":
    unittest.main()
