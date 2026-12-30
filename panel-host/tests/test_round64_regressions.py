# -*- coding: utf-8 -*-
"""Round 64: complete metadata body survives the deadline,
416 with */len returns the held buffer, metadata fetch is
sequential, bare read cannot read wallets, webhook special
IPv6 ranges are not public."""
import json
import os
import sys
import time
import unittest
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import app as panel  # noqa: E402


class _Resp:
    def __init__(self, body, headers=None, status=200):
        self._body = body
        self.headers = headers or {}
        self.status = status
        self._sent = False

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def geturl(self):
        return ""

    def read(self, n=-1):
        if self._sent:
            return b""
        self._sent = True
        return self._body


class CompleteBodyDeadlineTest(unittest.TestCase):
    def test_complete_22_byte_body_after_deadline(self):
        body = b'{"version": "1.2.14"}\n'
        self.assertEqual(len(body), 22)

        def opener(url, headers=None):
            time.sleep(0.3)
            return _Resp(body, {"Content-Length": "22"})

        got = panel._download_update_bytes(
            "https://github.com/RMDxRambod/RMD-Panel/releases/"
            "latest/download/panel-version.json",
            65536, opener=opener, max_attempts=1,
            overall_deadline_seconds=0.15,
            min_throughput_bps=0)
        self.assertEqual(got, body)

    def test_416_total_equals_held_buffer(self):
        body = b"x" * 22

        def opener(url, headers=None):
            raise urllib.error.HTTPError(
                url, 416, "range", {"Content-Range": "bytes */22"},
                None)

        got = panel._download_update_bytes(
            "https://github.com/RMDxRambod/RMD-Panel/releases/"
            "latest/download/panel-version.json",
            65536, opener=opener, max_attempts=2,
            initial=body, min_throughput_bps=0)
        self.assertEqual(got, body)


class SequentialMetadataTest(unittest.TestCase):
    def test_sums_not_fetched_when_version_current(self):
        seen = []

        def opener(url):
            seen.append(url)
            return _Resp(json.dumps(
                {"version": panel.PANEL_VERSION}).encode())

        info = panel.fetch_panel_update(opener)
        self.assertIsNotNone(info)
        self.assertFalse(info["available"])
        self.assertEqual(len(seen), 1)
        self.assertIn("panel-version.json", seen[0])


class WalletScopeTest(unittest.TestCase):
    def test_bare_read_cannot_read_wallets(self):
        for rest in ("wallet/1", "wallets/reseller/123",
                     "resellers/1/wallet"):
            self.assertEqual(
                panel._rest_required_scope("GET", rest),
                "wallet:write", rest)
        self.assertEqual(
            panel._rest_required_scope("GET", "resellers/1"),
            "read")


class WebhookSpecialRangeTest(unittest.TestCase):
    def test_special_ipv6_not_public(self):
        for host in ("64:ff9b::7f00:1", "fec0::1",
                     "2001:20::1", "5f00::1"):
            ok, _ = panel.valid_webhook_url(
                "https://[%s]/hook" % host)
            self.assertFalse(ok, host)


if __name__ == "__main__":
    unittest.main()
