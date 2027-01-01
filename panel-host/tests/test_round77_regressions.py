# -*- coding: utf-8 -*-
"""Round 77: product-surface audit (money/API/gateways),
update lane and DNS/relay untouched."""
import json
import math
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import dns_sales  # noqa: E402
import gateways as gw  # noqa: E402
from test_public_api_webhooks import ApiBase  # noqa: E402


class GatewayAmountTest(unittest.TestCase):
    def test_amount_never_coerced(self):
        # int() truncated 999.9 -> 999, True -> 1, and raised a
        # bare ValueError on NaN.
        for bad in (999.9, True, False, math.nan, math.inf,
                    -math.inf, "12.5", "abc", None, [1000]):
            self.assertIsNone(gw._amount_toman(bad), repr(bad))
        for good, want in ((1000, 1000), (1000.0, 1000),
                           ("1000", 1000), (" 1000 ", 1000)):
            self.assertEqual(gw._amount_toman(good), want)

    def test_create_verify_refuse_bad_amount(self):
        cfg = {"merchant_id": "m"}
        for bad in (999.9, True, math.nan):
            with self.assertRaises(gw.GatewayError):
                gw.create_payment(
                    "zarinpal", cfg, bad, "o1",
                    "https://example.com/cb",
                    http=lambda *a, **k: (200, {}))
            ok, _txn = gw.verify_payment(
                "zarinpal", cfg, bad, {"id": "o1"}, {},
                http=lambda *a, **k: (200, {}))
            self.assertFalse(ok)


class Round77ApiTest(ApiBase):
    def test_master_scope_alias_wallets_and_orders(self):
        auth = self.auth()
        # Server-panel name for the central scope.
        resp = self.client.post_json(
            "/api/v1/wallets/master/4242/adjust",
            {"amount_toman": 7000}, headers=auth)
        self.assertEqual(resp["status"], 200, resp["body"])
        # Same wallet through the host name.
        resp = self.client.request(
            "GET", "/api/v1/wallets/main/4242", headers=auth)
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertEqual(
            json.loads(resp["body"])["data"]["wallet"]
            ["balance_toman"], 7000)
        # owner=master filters central orders (stored "main"),
        # never a silent empty list.
        resp = self.client.request(
            "GET", "/api/v1/orders?owner=master", headers=auth)
        self.assertEqual(resp["status"], 200, resp["body"])
        items = json.loads(resp["body"])["data"]["items"]
        self.assertEqual([o["id"] for o in items], ["order1"])

    def test_transfer_to_blocked_recipient_refused(self):
        conn = self.db()
        now = self.clock[0]
        conn.execute(
            "INSERT OR REPLACE INTO sales_bot_users(scope,"
            "telegram_user_id,username,lang,balance,blocked,"
            "first_seen_at,updated_at) VALUES('main','111',"
            "'sender','fa',100000,0,?,?)", (now, now))
        conn.execute(
            "INSERT OR REPLACE INTO sales_bot_users(scope,"
            "telegram_user_id,username,lang,balance,blocked,"
            "first_seen_at,updated_at) VALUES('main','222',"
            "'blocked','fa',0,1,?,?)", (now, now))
        conn.commit()
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.transfer_wallet(
                conn, "main", 111, 222, 30000, now=now)
        conn.rollback()
        # Sender not debited.
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 111), 100000)
        conn.close()


if __name__ == "__main__":
    unittest.main()
