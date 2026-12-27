# -*- coding: utf-8 -*-
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_private_dns_1069 import NOW, ready_gateway  # noqa: E402


class Round23HostTest(unittest.TestCase):
    def test_bound_listener_without_public_probe_not_ready(self):
        guide = panel.gateway_guide(ready_gateway(
            doh_probe_ok=0, dot_probe_ok=0,
            probe_error="connection refused"), now=NOW)
        self.assertFalse(guide["dot_ready"])
        self.assertFalse(guide["doh_ready"])
        self.assertEqual(guide["private_dns_hostname"], "")
        self.assertEqual(guide["doh_url"], "")
        self.assertIn("TCP 853", guide["private_dns_status"])
        self.assertIn("TCP 8443", guide["doh_status"])

    def test_empty_txt_token_never_verifies(self):
        self.assertFalse(panel.check_domain_txt(
            None, "example.com", ""))
        self.assertFalse(panel.check_domain_txt(
            None, "example.com", "short"))


if __name__ == "__main__":
    unittest.main()
