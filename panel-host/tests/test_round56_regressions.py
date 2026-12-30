# -*- coding: utf-8 -*-
"""Round 56 regressions.

1. Reflected XSS via miniapp scope on the shared reseller
   domain (scope reflected into inline <script>).
2. Update downloader IP fallback was dead: one stalled IP
   consumed the whole leg, retries repeated it, and several
   network failures were classified non-transient (attempts=1,
   received=0).
3. Plisio callback merged ?json=true into the signed body, so
   verify_hash never matched and paid orders never delivered.
"""
import hashlib
import hmac
import os
import socket
import sys
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
import gateways as gw  # noqa: E402
import miniapp  # noqa: E402


class MiniappScopeXssTest(unittest.TestCase):
    def test_page_html_escapes_scope_for_script(self):
        page = miniapp.page_html(
            "</script><script>alert(1)</script>")
        self.assertNotIn(
            'const SCOPE="</script>', page)
        self.assertIn("\\u003c/script\\u003e", page)

    def test_route_rejects_malformed_scope(self):
        class Req:
            path = "/miniapp/</script><script>alert(1)</script>"
            query = {}
            json_body = None
            host = "reseller.example.com"
            peer_ip = "203.0.113.9"
            lang = "fa"
            headers = {}
            environ = {}

        with mock.patch.object(
                panel, "json_respond",
                side_effect=lambda req, status, obj: (status, obj)):
            status, obj = panel._miniapp_route(
                object(), Req(), None)
        self.assertEqual(status, 404)


class UpdateDownloaderTest(unittest.TestCase):
    def test_second_ip_tried_after_first_fails(self):
        tried = []

        class FakeSock:
            def settimeout(self, value):
                pass

            def close(self):
                pass

        class FakeContext:
            def set_alpn_protocols(self, protos):
                pass

            def wrap_socket(self, sock, server_hostname=None):
                return sock

        def fake_connect(addr, timeout=None):
            tried.append(addr[0])
            if addr[0] == "140.82.121.4":
                raise TimeoutError("timed out")
            return FakeSock()

        with mock.patch.object(
                panel, "_webhook_resolve",
                return_value=["140.82.121.4", "140.82.121.5"]), \
                mock.patch("socket.create_connection",
                           side_effect=fake_connect), \
                mock.patch("ssl.create_default_context",
                           return_value=FakeContext()):
            conn = panel._update_https_connection(
                "github.com", 443, timeout=20, read_timeout=60)
        self.assertIsNotNone(conn)
        self.assertEqual(tried, ["140.82.121.4", "140.82.121.5"])

    def test_transient_classification(self):
        self.assertTrue(panel._is_transient_download_error(
            socket.gaierror(-2, "Name or service not known")))
        self.assertTrue(panel._is_transient_download_error(
            OSError("update host github.com resolves to "
                    "no public address")))
        self.assertTrue(panel._is_transient_download_error(
            OSError("update connect failed")))
        self.assertTrue(panel._is_transient_download_error(
            urllib.error.HTTPError(
                "https://github.com/x", 403, "rate", None, None)))


class PlisioCallbackTest(unittest.TestCase):
    def test_body_only_params_verify(self):
        cfg = {"api_key": "k", "toman_per_trx": "10000"}
        order = {"id": "ord1", "gateway_ref": "tx1"}
        body = {"status": "completed", "order_number": "ord1",
                "txn_id": "tx1", "amount": "10.000000",
                "currency": "TRX", "source_amount": "10.000000",
                "source_currency": "TRX"}
        ordered = {k: body[k] for k in sorted(body)}
        sig = hmac.new(b"k", gw._php_serialize(ordered).encode(),
                       hashlib.md5).hexdigest()
        # Body-only (round 56 callback) verifies...
        ok, _ = gw.verify_payment(
            "plisio", cfg, 100000, order,
            dict(body, verify_hash=sig), http=None)
        self.assertTrue(ok)
        # ...while the old merged query broke it (documents why
        # the callback must not merge ?json=true).
        ok, _ = gw.verify_payment(
            "plisio", cfg, 100000, order,
            dict(body, verify_hash=sig, json="true"), http=None)
        self.assertFalse(ok)
        # And the callback really passes body-only params.
        import dns_sales
        import inspect
        src = inspect.getsource(dns_sales.handle_gateway_callback)
        self.assertIn("body_params", src)
        self.assertIn('"plisio", "nowpayments"', src)


if __name__ == "__main__":
    unittest.main()
