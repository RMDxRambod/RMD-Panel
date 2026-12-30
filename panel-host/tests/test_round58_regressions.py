# -*- coding: utf-8 -*-
"""Round 58 regressions.

1. Update resolve shared the webhook semaphore: eight hung
   webhook getaddrinfo calls poisoned panel update resolve
   (busy, received=0) forever. Dedicated pools now.
2. check_domain_tls used unbounded getaddrinfo (reseller-
   triggered worker pin / 503 class).
3. Gateway default resolver used unbounded getaddrinfo
   (seller-configured host could pin the payment worker).
"""
import os
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
import gateways as gw  # noqa: E402
import miniapp  # noqa: E402


class ResolvePoolSeparationTest(unittest.TestCase):
    def test_pools_are_distinct(self):
        self.assertIsNot(panel._UPDATE_RESOLVE_SLOTS,
                         panel._WEBHOOK_RESOLVE_SLOTS)
        self.assertIsNot(panel._DOMAIN_RESOLVE_SLOTS,
                         panel._WEBHOOK_RESOLVE_SLOTS)
        self.assertIsNot(panel._DOMAIN_RESOLVE_SLOTS,
                         panel._UPDATE_RESOLVE_SLOTS)

    def test_exhausted_webhook_pool_does_not_block_update(self):
        # Drain every webhook slot as hung lookups would.
        drained = 0
        while panel._WEBHOOK_RESOLVE_SLOTS.acquire(
                blocking=False):
            drained += 1
        self.assertGreater(drained, 0)
        try:
            fake_infos = [(2, 1, 6, "", ("140.82.121.4", 443))]
            with mock.patch("socket.getaddrinfo",
                            return_value=fake_infos):
                ips = panel._webhook_resolve(
                    "github.com", 443, timeout=5,
                    slots=panel._UPDATE_RESOLVE_SLOTS,
                    label="update")
            self.assertEqual(ips, ["140.82.121.4"])
            # Webhook pool still reports busy, honestly.
            with self.assertRaises(TimeoutError):
                panel._webhook_resolve(
                    "example.com", 443, timeout=5)
        finally:
            for _ in range(drained):
                panel._WEBHOOK_RESOLVE_SLOTS.release()

    def test_update_connection_uses_update_pool(self):
        seen = {}

        def fake_resolve(host, port, timeout=None, slots=None,
                         label="webhook"):
            seen["slots"] = slots
            seen["label"] = label
            return ["140.82.121.4"]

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

        with mock.patch.object(panel, "_webhook_resolve",
                               side_effect=fake_resolve), \
                mock.patch("socket.create_connection",
                           return_value=FakeSock()), \
                mock.patch("ssl.create_default_context",
                           return_value=FakeContext()):
            conn = panel._update_https_connection(
                "github.com", 443, timeout=20, read_timeout=60)
        self.assertIsNotNone(conn)
        self.assertIs(seen["slots"], panel._UPDATE_RESOLVE_SLOTS)
        self.assertEqual(seen["label"], "update")


class DomainTlsBoundedTest(unittest.TestCase):
    def test_hung_resolver_returns_false_fast(self):
        release = threading.Event()

        def hung(*args, **kwargs):
            release.wait(30)
            return []

        class App:
            cfg = {}

        try:
            with mock.patch("socket.getaddrinfo",
                            side_effect=hung):
                # timeout=5 inside; must return, not hang.
                self.assertFalse(panel.check_domain_tls(
                    App(), "example.com"))
        finally:
            release.set()

    def test_private_answer_never_probed(self):
        class App:
            cfg = {}

        with mock.patch.object(
                panel, "_webhook_resolve",
                return_value=["192.168.1.1", "127.0.0.1"]), \
                mock.patch("socket.create_connection") as conn:
            self.assertFalse(panel.check_domain_tls(
                App(), "example.com"))
            conn.assert_not_called()


class GatewayResolverBoundedTest(unittest.TestCase):
    def test_busy_pool_raises_timeout(self):
        drained = 0
        while gw._GATEWAY_RESOLVE_SLOTS.acquire(blocking=False):
            drained += 1
        self.assertGreater(drained, 0)
        try:
            with self.assertRaises(TimeoutError):
                gw._default_resolver("gateway.example.com")
        finally:
            for _ in range(drained):
                gw._GATEWAY_RESOLVE_SLOTS.release()

    def test_resolver_returns_ips_and_releases_slot(self):
        fake = [(2, 1, 6, "", ("203.0.113.7", 443))]
        with mock.patch("socket.getaddrinfo", return_value=fake):
            self.assertEqual(
                gw._default_resolver("gateway.example.com"),
                ["203.0.113.7"])
        # Slot released: pool fully available again.
        got = 0
        while gw._GATEWAY_RESOLVE_SLOTS.acquire(blocking=False):
            got += 1
        for _ in range(got):
            gw._GATEWAY_RESOLVE_SLOTS.release()
        self.assertEqual(got, 8)


class MiniappBootstrapScrubTest(unittest.TestCase):
    def test_javascript_trust_link_dropped(self):
        out = miniapp._scrub_trust(
            {"title": "x", "link": "javascript:alert(1)"})
        self.assertEqual(out["link"], "")
        out = miniapp._scrub_trust(
            {"title": "x", "link": "https://t.me/chan"})
        self.assertEqual(out["link"], "https://t.me/chan")

    def test_banner_scheme_allowlist(self):
        self.assertEqual(
            miniapp._safe_img("http://tracker.example/x.png"), "")
        self.assertEqual(
            miniapp._safe_img("javascript:alert(1)"), "")
        self.assertEqual(
            miniapp._safe_img("https://cdn.example/x.png"),
            "https://cdn.example/x.png")
        self.assertTrue(miniapp._safe_img(
            "data:image/png;base64,iVBORw0KGgo="))

    def test_device_cap_not_clamped_to_five(self):
        src = open(miniapp.__file__, encoding="utf-8").read()
        self.assertNotIn("min(5, int(", src)
        self.assertIn("min(16, int(", src)


class GatewayNumFiniteTest(unittest.TestCase):
    def test_nan_inf_bool_rejected(self):
        self.assertIsNone(gw._num("NaN"))
        self.assertIsNone(gw._num("inf"))
        self.assertIsNone(gw._num(float("nan")))
        self.assertIsNone(gw._num(True))
        self.assertEqual(gw._num("12.5"), 12.5)
        self.assertIsNone(gw._int("inf"))


if __name__ == "__main__":
    unittest.main()
