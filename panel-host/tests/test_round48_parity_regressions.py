# -*- coding: utf-8 -*-
"""Round 48 host parity regressions.

1. Reseller deletion deleteWebhooks and never setWebhooks.
2. NOWPayments/Plisio verify judges the creation rate snapshot.
3. Gateway test: Rialit 50,000 minimum; Residesh note is shown
   plainly and never as a created link; empty result fails.
4. plans:write scope parity (host scopes/routes/docs/frontend).
5. Definite DoH/DoT connection refused is never rescued to
   ready by a verified public record; silent timeout still is.
6. Offline reinstall: 24-hour queue, 30-minute execution
   window from first heartbeat delivery, never extended.

Run from panel-host/:
  python3 -m unittest tests.test_round48_parity_regressions -v
"""
import errno
import hashlib
import hmac
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import gateways as gw  # noqa: E402
from test_dns_sales import DnsSalesTest as _Base  # noqa: E402

_BASE = (_Base,)  # keep the class out of the module namespace
del _Base
from test_round42_regressions import NODE_IP, ProbeHarness  # noqa: E402

AMOUNT = 100000
ORDER = "ord48"


def _order(ref, rate):
    return {"id": ORDER, "gateway_ref": ref, "price": AMOUNT,
            "gateway_rate": rate, "telegram_user_id": "111"}


class RateSnapshotTest(unittest.TestCase):
    def _nowpayments(self, cfg_rate, snapshot, paid):
        cfg = {"api_key": "k", "ipn_secret": "ipn",
               "toman_per_usd": str(cfg_rate)}
        body = {"payment_id": 5, "payment_status": "finished",
                "order_id": ORDER, "invoice_id": 99,
                "price_amount": paid, "pay_amount": paid,
                "actually_paid": paid}
        canonical = json.dumps(body, sort_keys=True,
                               separators=(",", ":")).encode()
        sig = hmac.new(b"ipn", canonical,
                       hashlib.sha512).hexdigest()
        ok, _ = gw.verify_payment(
            "nowpayments", cfg, AMOUNT, _order("99", snapshot),
            dict(body, _headers={"x-nowpayments-sig": sig}),
            http=lambda *a, **k: (_ for _ in ()).throw(
                AssertionError("no http expected")))
        return ok

    def test_nowpayments_snapshot_wins_over_config(self):
        # Priced at 50k/USD (2 USD); config later doubled.
        self.assertTrue(self._nowpayments(100000, 50000, 2.0))
        # Priced at 25k/USD (4 USD); paying the new-config
        # amount (2 USD) is underpaid against the snapshot.
        self.assertFalse(self._nowpayments(50000, 25000, 2.0))
        # Legacy order (no snapshot) falls back to config.
        self.assertTrue(self._nowpayments(50000, 0, 2.0))

    def _plisio(self, cfg_rate, snapshot, paid):
        cfg = {"api_key": "k", "toman_per_trx": str(cfg_rate)}
        body = {"status": "completed", "order_number": ORDER,
                "txn_id": "tx1", "amount": "%.6f" % paid,
                "currency": "TRX",
                "source_amount": "%.6f" % paid,
                "source_currency": "TRX"}
        ordered = {k: body[k] for k in sorted(body)}
        sig = hmac.new(b"k", gw._php_serialize(ordered).encode(),
                       hashlib.md5).hexdigest()
        ok, _ = gw.verify_payment(
            "plisio", cfg, AMOUNT, _order("tx1", snapshot),
            dict(body, verify_hash=sig),
            http=lambda *a, **k: (_ for _ in ()).throw(
                AssertionError("no http expected")))
        return ok

    def test_plisio_snapshot_wins_over_config(self):
        self.assertTrue(self._plisio(20000, 10000, 10.0))
        self.assertFalse(self._plisio(10000, 5000, 10.0))
        self.assertTrue(self._plisio(10000, 0, 10.0))

    def test_configured_rate(self):
        self.assertEqual(gw.configured_rate(
            "nowpayments", {"toman_per_usd": "50000"}), 50000.0)
        self.assertEqual(gw.configured_rate(
            "plisio", {"toman_per_trx": "bad"}), 0.0)
        self.assertEqual(gw.configured_rate(
            "zarinpal", {"toman_per_usd": "50000"}), 0.0)


class GatewayTestAmountTest(unittest.TestCase):
    def _test_gateway(self, gateway_id, result):
        captured = {}

        def fake_create(gid, config, amount, order_id, callback,
                        http=None, lang="fa"):
            captured["amount"] = amount
            return result

        app = mock.Mock()
        app.now.return_value = 1800000000
        app.gateway_http.return_value = None
        settings = {"gateways": {gateway_id: {"enabled": True}}}
        with mock.patch.object(dns_sales, "settings_for",
                               return_value=settings), \
                mock.patch.object(
                    dns_sales, "gateway_callback_url",
                    return_value="https://panel.example/cb"), \
                mock.patch.object(gw, "_configured",
                                  return_value=True), \
                mock.patch.object(gw, "create_payment",
                                  side_effect=fake_create):
            ok, message = dns_sales.test_gateway(
                app, None, "main", gateway_id, lang="fa")
        return ok, message, captured.get("amount")

    def test_rialit_minimum_50000(self):
        ok, _msg, amount = self._test_gateway(
            "rialit", ("https://rialit.example/pay", "r1"))
        self.assertTrue(ok)
        self.assertEqual(amount, 50000)
        self.assertEqual(gw.test_amount("rialit"), 50000)
        self.assertEqual(gw.test_amount("zarinpal"), 1000)

    def test_residesh_note_no_false_link_success(self):
        ok, message, amount = self._test_gateway(
            "residesh",
            ("", "r2", "کارت <code>6037-0000</code> مبلغ ۱٬۰۰۰"))
        self.assertTrue(ok)
        self.assertEqual(amount, 1000)
        self.assertIn("6037-0000", message)
        self.assertNotIn("<code>", message)
        self.assertNotIn("لینک تست ساخته شد", message)

    def test_empty_result_is_failure(self):
        ok, _message, _amount = self._test_gateway(
            "residesh", ("", "r3", ""))
        self.assertFalse(ok)


class PlansWriteScopeTest(unittest.TestCase):
    def test_scope_and_routes(self):
        self.assertIn("plans:write", master.API_SCOPES)
        scopes, error = master.normalize_api_scopes(["plans:write"])
        self.assertEqual(error, "")
        self.assertEqual(scopes, ["plans:write"])
        for method, rest in (("POST", "plans"),
                             ("PUT", "plans/1"),
                             ("PATCH", "plans/1"),
                             ("DELETE", "plans/1"),
                             ("POST", "offers"),
                             ("DELETE", "offers/1")):
            self.assertEqual(
                master._rest_required_scope(method, rest),
                "plans:write", (method, rest))
        self.assertEqual(
            master._rest_required_scope("POST", "api-keys"),
            "admin")

    def test_frontend_and_docs_parity(self):
        root = os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))))
        for rel in ("frontend/src/pages/ApiGateway.tsx",
                    "docs/API-EN.md", "docs/API-FA.md"):
            with open(os.path.join(root, rel),
                      encoding="utf-8") as fh:
                self.assertIn("plans:write", fh.read(), rel)


class RefusedProbeTest(unittest.TestCase):
    def test_doh_8443_refused_not_rescued(self):
        refused = ConnectionRefusedError(
            errno.ECONNREFUSED, "connection refused")
        harness = ProbeHarness(failures={(NODE_IP, 8443): refused})
        out = harness.run()
        self.assertFalse(out["doh_ok"], out)
        self.assertFalse(out["doh_inconclusive"], out)
        self.assertTrue(out["doh_network"], out)
        self.assertIn("does not rescue", out["doh_error"])
        # The verified record was not even consulted for DoH:
        # no provider question may upgrade a refusing port.
        self.assertFalse(out["doh_ok"], out)

    def test_dot_refused_healthy_control_not_rescued(self):
        refused = ConnectionRefusedError(
            errno.ECONNREFUSED, "connection refused")
        harness = ProbeHarness(failures={(NODE_IP, 853): refused})
        out = harness.run()
        self.assertFalse(out["dot_ok"], out)
        self.assertFalse(out["dot_inconclusive"], out)
        self.assertTrue(out["dot_network"], out)
        self.assertIn("does not rescue", out["dot_error"])

    def test_dot_refused_failed_control_inconclusive_not_ready(self):
        # Round 52: control also failing proves this panel
        # cannot verify (shared-host egress RSTs the port), so
        # the leg enters the public-record rescue like a
        # timeout: ok + inconclusive with the warning. A
        # refused leg beside a HEALTHY control (above) stays
        # definite.
        refused = ConnectionRefusedError(
            errno.ECONNREFUSED, "connection refused")
        timeout = TimeoutError(errno.ETIMEDOUT, "timed out")
        harness = ProbeHarness(failures={
            (NODE_IP, 853): refused,
            ("8.8.4.4", 853): timeout})
        out = harness.run()
        self.assertTrue(out["dot_ok"], out)
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertIn("public A/AAAA record", out["dot_error"])

    def test_silent_timeout_still_rescued(self):
        timeout = TimeoutError(errno.ETIMEDOUT, "timed out")
        harness = ProbeHarness(failures={
            (NODE_IP, 853): timeout, (NODE_IP, 8443): timeout})
        out = harness.run()
        self.assertTrue(out["dot_ok"], out)
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertTrue(out["doh_ok"], out)
        self.assertTrue(out["doh_inconclusive"], out)


class HostPanelParityTest(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller"):
            setattr(self, name,
                    getattr(_BASE[0], name).__get__(self))
        _BASE[0].setUp(self)
    def test_delete_reseller_delete_webhook_never_set(self):
        rid = self.make_reseller(username="delhook")
        panel_app = self.client.app.panel_app
        conn = self.conn()
        conn.execute(
            "UPDATE resellers SET bot_token_enc=?,bot_enabled=1 "
            "WHERE id=?",
            (master.encrypt_secret(
                panel_app, "123456:fake-token-value-123456"), rid))
        conn.commit()
        conn.close()
        self.transport.calls.clear()
        resp = self.client.post_form(
            "/admin/resellers/%s/delete" % rid, {})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        self.assertEqual(
            self.db("SELECT id FROM resellers WHERE id=?", (rid,)),
            [])
        methods = [m for m, _p in self.transport.calls]
        self.assertEqual(methods.count("deleteWebhook"), 1,
                         self.transport.calls)
        self.assertEqual(methods.count("setWebhook"), 0,
                         self.transport.calls)

    def test_gateway_rate_column_exists(self):
        cols = {r["name"] for r in self.db(
            "PRAGMA table_info(sales_orders)")}
        self.assertIn("gateway_rate", cols)

    def _gateway_row(self):
        conn = self.conn()
        try:
            return master.get_gateway(conn, "gw1")
        finally:
            conn.close()

    def test_offline_reinstall_queue_and_delivery_window(self):
        now = self.clock[0]
        conn = self.conn()
        gw_row = master.get_gateway(conn, "gw1")
        owner = gw_row["owner_reseller_id"] or ""
        error = master._start_node_reinstall(
            conn, gw_row, now, False, owner)
        self.assertIsNone(error)
        conn.commit()
        row = master.get_gateway(conn, "gw1")
        # Stored expiry is the 24-hour queue bound.
        self.assertEqual(row["reinstall_expires_at"], now + 86400)
        self.assertIsNone(row["reinstall_status_updated_at"])
        # Duplicate while queued is refused.
        self.assertEqual(
            master._start_node_reinstall(
                conn, row, now + 3600, False, owner),
            "duplicate")
        conn.rollback()
        # Still pending after 2 hours offline; first delivery
        # stamps the 30-minute execution window.
        deliver = now + 7200
        row = master.get_gateway(conn, "gw1")
        self.assertEqual(
            master._reinstall_effective_state(row, deliver),
            "pending")
        directive = master._reinstall_directive_for_heartbeat(
            conn, row, deliver)
        self.assertIsNotNone(directive)
        self.assertEqual(directive["expires_at"], deliver + 1800)
        row = master.get_gateway(conn, "gw1")
        self.assertEqual(row["reinstall_expires_at"],
                         deliver + 1800)
        self.assertEqual(row["reinstall_status_updated_at"],
                         deliver)
        # Re-delivery never extends the window.
        directive = master._reinstall_directive_for_heartbeat(
            conn, row, deliver + 600)
        self.assertEqual(directive["expires_at"], deliver + 1800)
        conn.close()

    def test_reinstall_queue_expires_undelivered(self):
        now = self.clock[0]
        conn = self.conn()
        gw_row = master.get_gateway(conn, "gw1")
        owner = gw_row["owner_reseller_id"] or ""
        self.assertIsNone(master._start_node_reinstall(
            conn, gw_row, now, False, owner))
        conn.commit()
        late = now + 86401
        row = master.get_gateway(conn, "gw1")
        self.assertEqual(
            master._reinstall_effective_state(row, late),
            "expired")
        self.assertIsNone(
            master._reinstall_directive_for_heartbeat(
                conn, row, late))
        # A fresh request may replace the queue-expired one.
        self.assertIsNone(master._start_node_reinstall(
            conn, row, late, False, owner))
        conn.commit()
        conn.close()

    def test_reinstall_disabled_no_delivery_stamp(self):
        now = self.clock[0]
        conn = self.conn()
        gw_row = master.get_gateway(conn, "gw1")
        owner = gw_row["owner_reseller_id"] or ""
        self.assertIsNone(master._start_node_reinstall(
            conn, gw_row, now, False, owner))
        conn.execute(
            "UPDATE gateways SET enabled=0 WHERE id='gw1'")
        conn.commit()
        row = master.get_gateway(conn, "gw1")
        self.assertIsNone(
            master._reinstall_directive_for_heartbeat(
                conn, row, now + 60))
        row = master.get_gateway(conn, "gw1")
        self.assertIsNone(row["reinstall_status_updated_at"])
        self.assertEqual(row["reinstall_expires_at"], now + 86400)
        conn.close()


if __name__ == "__main__":
    unittest.main()
