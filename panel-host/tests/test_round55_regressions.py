# -*- coding: utf-8 -*-
"""Round 55 regressions (live 1.2.4 findings).

1. The 3s per-IP connect cap stayed on the socket through
   the TLS handshake; one lost packet killed every update
   download received=0 while curl fetched fine.
2. REST gateway write stored a guide_secondary / unproven
   primary and answered 200 while reads hid it (false
   success, stored single-DNS violation).
3. Download error message names the death phase/host.
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402


class HandshakeBudgetTest(unittest.TestCase):
    def test_handshake_timeout_set_before_wrap(self):
        events = []

        class FakeSock:
            def settimeout(self, value):
                events.append(("settimeout", value))

            def close(self):
                pass

        class FakeContext:
            def set_alpn_protocols(self, protos):
                events.append(("alpn", protos))

            def wrap_socket(self, sock, server_hostname=None):
                events.append(("wrap", server_hostname))
                return sock

        with mock.patch.object(
                panel, "_webhook_resolve",
                return_value=["140.82.121.4"]), \
                mock.patch("socket.create_connection",
                           return_value=FakeSock()) as cc, \
                mock.patch("ssl.create_default_context",
                           return_value=FakeContext()):
            conn = panel._update_https_connection(
                "github.com", 443, timeout=20,
                read_timeout=60)
        self.assertIsNotNone(conn)
        # Connect cap is no longer 3s.
        self.assertGreater(cc.call_args.kwargs["timeout"], 3.0)
        kinds = [e[0] for e in events]
        self.assertIn("alpn", kinds)
        # A >=30s-ish handshake budget is set BEFORE wrap.
        wrap_at = kinds.index("wrap")
        before = [v for k, v in events[:wrap_at]
                  if k == "settimeout"]
        self.assertTrue(before)
        self.assertGreaterEqual(before[-1], 19.0)  # round69: deadline-bounded


class RestGatewayFieldsTest(unittest.TestCase):
    def test_secondary_rejected(self):
        fields, error = panel._rest_gateway_fields(
            {"guide_secondary": "203.0.113.9"})
        self.assertIsNone(fields)
        self.assertIn("Single DNS", error)

    def test_unproven_primary_rejected(self):
        fields, error = panel._rest_gateway_fields(
            {"guide_primary": "198.51.100.7"})
        self.assertIsNone(fields)
        self.assertIn("proven", error)

    def test_unproven_public_ip_rejected(self):
        fields, error = panel._rest_gateway_fields(
            {"guide_public_ip": "198.51.100.7"})
        self.assertIsNone(fields)
        self.assertIn("proven", error)

    def test_empty_secondary_ok(self):
        fields, error = panel._rest_gateway_fields(
            {"guide_secondary": ""})
        self.assertEqual(error, "")
        self.assertEqual(fields["guide_secondary"], "")


class ErrorPhaseTest(unittest.TestCase):
    def test_message_names_phase_and_host(self):
        cause = TimeoutError("slow")
        cause._rmd_phase = "tls"
        cause._rmd_host = "release-assets.githubusercontent.com"
        exc = panel._UpdateDownloadError(
            "x", attempts=3, received=0, cause=cause)
        msg = panel._update_download_error_message(exc)
        self.assertIn("tls", msg)
        self.assertIn("release-assets", msg)


if __name__ == "__main__":
    unittest.main()
