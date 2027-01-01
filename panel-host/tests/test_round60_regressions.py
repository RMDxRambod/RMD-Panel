# -*- coding: utf-8 -*-
"""Round 60 regressions (panel-host Python)."""
import json
import os
import sys
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_public_api_webhooks import ApiBase  # noqa: E402


class LdapBufferTest(unittest.TestCase):
    def test_entry_and_done_in_one_segment(self):
        def msg(mid, tag):
            return panel._ber(
                0x30, panel._ber_int(mid) + panel._ber(tag, b"\x0a\x01\x00"))
        payload = msg(2, 0x64) + msg(2, 0x65)

        class Sock:
            def __init__(self):
                self.sent = False

            def recv(self, _n):
                if self.sent:
                    raise AssertionError("second recv: done was dropped")
                self.sent = True
                return payload
        sock = Sock()
        self.assertEqual(panel._ldap_recv(sock)[1], 0x64)
        self.assertEqual(panel._ldap_recv(sock)[1], 0x65)


class ProxyReadTimeoutTest(unittest.TestCase):
    def test_proxy_leg_keeps_read_timeout(self):
        timeouts = []

        class FakeOpener:
            def open(self, req, timeout=None):
                timeouts.append(timeout)
                if len(timeouts) == 1:
                    raise urllib.error.URLError("refused")
                return "via-proxy"
        req = urllib.request.Request(
            "https://github.com/RMDxRambod/RMD-Panel/releases/"
            "download/v1.2.10/RMD-PANEL-Host-cPanel.zip")
        with mock.patch.object(
                panel.urllib.request, "build_opener",
                side_effect=lambda *h: FakeOpener()), \
                mock.patch.object(
                    panel.urllib.request, "getproxies",
                    return_value={"https": "http://proxy.example:3128"}):
            self.assertEqual(
                panel._update_urlopen(
                    req, timeout=20, read_timeout=60),
                "via-proxy")
        self.assertEqual(timeouts, [20, 60.0])


class RenewIdempotencyTest(ApiBase):
    def test_renew_same_key_once(self):
        auth = self.auth()
        headers = dict(auth)
        headers["Idempotency-Key"] = "round60-renew"
        before = json.loads(self.client.request(
            "GET", "/api/v1/clients/user1", headers=auth)["body"]
        )["client"]["expires_at"]
        for _ in range(2):
            resp = self.client.post_json(
                "/api/v1/clients/user1/renew", {"days": 10},
                headers=headers)
            self.assertEqual(resp["status"], 200, resp["body"])
        after = json.loads(self.client.request(
            "GET", "/api/v1/clients/user1", headers=auth)["body"]
        )["client"]["expires_at"]
        self.assertEqual(after, before + 10 * 86400)


class SourceGuardsTest(unittest.TestCase):
    def test_ticket_rollback_clears_reply_and_sync_gate(self):
        root = os.path.dirname(os.path.dirname(
            os.path.abspath(__file__)))
        app_src = open(os.path.join(root, "app.py"),
                       encoding="utf-8").read()
        sales_src = open(os.path.join(root, "dns_sales.py"),
                         encoding="utf-8").read()
        self.assertIn("reply_text='' WHERE id=?", app_src)
        # Round 78: sales rollback restores the exact previous ticket
        # state (status/answered_at/answered_by/reply_text) instead of
        # blanking reply_text, so an answered ticket keeps its earlier
        # reply record when a follow-up send fails.
        self.assertIn("reply_text=? WHERE id=?", sales_src)
        self.assertIn("sync_commit_first=not _idem_key", app_src)


if __name__ == "__main__":
    unittest.main()
