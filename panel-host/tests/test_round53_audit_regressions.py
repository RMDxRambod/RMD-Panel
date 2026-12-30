# -*- coding: utf-8 -*-
"""Round 53 general audit regressions (host panel).

1. Web bulk DNS extend ignored the form batch token that bulk
   charge already honoured: a double-click / refresh-resubmit /
   retry after a 503 extended every subscription twice. It is
   idempotent per batch now, and days are capped in the engine
   (the bot path had no cap).
2. Unicode digit lookalikes ("²", "①") pass str.isdigit() but
   int() rejects them: mini-app amount, gateway exact-amount,
   node heartbeat int field and offer caps raised a raw 500
   instead of "invalid".
3. Bot trial claims (DNS + panel) still answered a
   concurrent-claim race with a raw 500 (mini-app DNS trial
   was fixed in round 52).
4. REST pagination offset was uncapped: offset past int64
   raised OverflowError at the SQLite bind.
5. Pure-Python Ed25519 verify rejected only the identity
   point: an order-2 public key (0,-1) verified forged
   signatures with no private key (pick S, R=[S]B, equation
   holds whenever H(R,A,M) is even). Small-order A/R are
   rejected now.

Run from panel-host/:
  python3 -m unittest tests.test_round53_audit_regressions -v
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import gateways  # noqa: E402
import miniapp  # noqa: E402
import test_dns_sales  # noqa: E402

NOW = 1_800_000_000


class Round53Base(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name,
                    getattr(test_dns_sales.DnsSalesTest, name)
                    .__get__(self))
        test_dns_sales.DnsSalesTest.setUp(self)


class BulkExtendIdempotencyTest(Round53Base):
    def seed_user(self):
        conn = self.conn()
        conn.execute(
            "INSERT INTO node_users(id,node_id,username,"
            "reseller_id,expires_at,enabled,created_at,"
            "updated_at) VALUES('u1','node1','buyer1','',?,1,"
            "?,?)", (NOW + 86400, NOW, NOW))
        conn.commit()
        conn.close()

    def expiry(self):
        return self.db(
            "SELECT expires_at FROM node_users WHERE id='u1'"
        )[0]["expires_at"]

    def test_same_batch_extends_once(self):
        self.seed_user()
        conn = self.conn()
        count = dns_sales.bulk_extend_dns(
            conn, dns_sales.MAIN, 10, now=NOW,
            batch_id="batch-1")
        conn.commit()
        self.assertEqual(count, 1)
        self.assertEqual(self.expiry(), NOW + 11 * 86400)
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.bulk_extend_dns(
                conn, dns_sales.MAIN, 10, now=NOW,
                batch_id="batch-1")
        conn.rollback()
        conn.close()
        self.assertEqual(self.expiry(), NOW + 11 * 86400)

    def test_new_batch_extends_again(self):
        self.seed_user()
        conn = self.conn()
        dns_sales.bulk_extend_dns(
            conn, dns_sales.MAIN, 10, now=NOW,
            batch_id="batch-1")
        conn.commit()
        dns_sales.bulk_extend_dns(
            conn, dns_sales.MAIN, 10, now=NOW,
            batch_id="batch-2")
        conn.commit()
        conn.close()
        self.assertEqual(self.expiry(), NOW + 21 * 86400)

    def test_days_capped_in_engine(self):
        self.seed_user()
        conn = self.conn()
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.bulk_extend_dns(
                conn, dns_sales.MAIN, 3651, now=NOW)
        conn.rollback()
        conn.close()
        self.assertEqual(self.expiry(), NOW + 86400)


class UnicodeDigitTest(unittest.TestCase):
    def test_miniapp_amount(self):
        self.assertEqual(miniapp._amount("²"), 0)
        self.assertEqual(miniapp._amount("①②"), 0)
        self.assertEqual(miniapp._amount("۵۰٬۰۰۰"), 50000)
        self.assertEqual(miniapp._amount("50,000"), 50000)

    def test_gateway_exact_amount(self):
        self.assertFalse(gateways._exact_amount("²", 2))
        self.assertTrue(gateways._exact_amount("50000", 50000))

    def test_node_int_field(self):
        self.assertEqual(
            master._node_int_field({"x": "²"}, "x"), "invalid")
        self.assertEqual(
            master._node_int_field({"x": "9" * 5000}, "x"),
            "invalid")
        self.assertEqual(
            master._node_int_field({"x": "42"}, "x"), 42)

    def test_offer_caps(self):
        values, error = dns_sales.parse_offer_form({
            "title_fa": "t", "title_en": "t", "plan": "gaming",
            "price": "1000", "duration_months": "1",
            "duration_days": "0", "max_clients": "²",
            "max_users": "0"}, "main", "dns")
        self.assertIsNone(values)
        self.assertEqual(error, "max_clients")


class PaginationOffsetTest(unittest.TestCase):
    def test_huge_offset_capped(self):
        class Req:
            query = {"limit": "10", "offset": str(10 ** 30)}
        limit, offset = master._rest_pagination(Req())
        self.assertEqual(limit, 10)
        self.assertLessEqual(offset, 10 ** 9)


class Ed25519SmallOrderTest(unittest.TestCase):
    # Order-2 public key (0,-1) and a signature forged with
    # no private key: S=2, R=[2]B, H(R,A,M) even.
    FORGED_KEY = bytes.fromhex(
        "ecffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffff7f")
    FORGED_SIG = bytes.fromhex(
        "c9a3f86aae465f0e56513864510f3997561fa2c9e85ea21d"
        "c2292309f3cd602202000000000000000000000000000000"
        "000000000000000000000000000000")
    MSG = b"1234567890./api/node/heartbeat.deadbeef"

    def test_forged_small_order_rejected(self):
        self.assertFalse(master._ed25519_verify(
            self.FORGED_KEY, self.FORGED_SIG, self.MSG))

    def test_rfc8032_vector_still_verifies(self):
        pk = bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62"
            "325af021a68f707511a")
        sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d"
            "974d873e065224901555fb8821590a33bacc61e39701c"
            "f9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(master._ed25519_verify(pk, sig, b""))
        self.assertFalse(master._ed25519_verify(pk, sig, b"x"))


class BotTrialRaceTest(Round53Base):
    def bot(self):
        return dns_sales.DnsSalesBot(
            self.panel_app, dns_sales.MAIN,
            transport=self.transport)

    def test_dns_trial_race_controlled(self):
        def winner(app, conn, scope, offer, uid, username,
                   trial_days=0):
            # The concurrent claim commits first.
            conn.execute(
                "INSERT INTO dns_trial_claims(scope,"
                "telegram_user_id,user_id,created_at) "
                "VALUES(?,?,?,?)",
                (scope, str(uid), "winner-sub", NOW))
            return {"id": "loser-sub"}

        conn = self.conn()
        with mock.patch.object(
                dns_sales, "provision_dns", winner):
            self.bot().claim_trial(
                conn, {"trial_days": 3, "config": {}},
                "token", 111, "fa",
                {"id": 111, "username": "buyer"})
        conn.close()
        texts = [str(p.get("text") or "")
                 for _m, p in self.transport.calls]
        self.assertTrue(any("قبلاً" in t for t in texts), texts)

    def test_panel_trial_race_controlled(self):
        def winner(app, conn, offer, uid, username):
            conn.execute(
                "INSERT INTO dns_trial_claims(scope,"
                "telegram_user_id,user_id,created_at) "
                "VALUES('main-panel',?,?,?)",
                (str(uid), "winner-panel", NOW))
            return {"id": "loser-panel"}, "user", "pass"

        conn = self.conn()
        with mock.patch.object(
                dns_sales, "provision_reseller", winner):
            self.bot().claim_panel_trial(
                conn, {"panel_trial_days": 3,
                       "panel_trial_max_users": 5,
                       "config": {}},
                "token", 111, "fa",
                {"id": 111, "username": "buyer"})
        conn.close()
        texts = [str(p.get("text") or "")
                 for _m, p in self.transport.calls]
        self.assertTrue(any("قبلاً" in t for t in texts), texts)


if __name__ == "__main__":
    unittest.main()
