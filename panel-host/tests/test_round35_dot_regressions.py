# -*- coding: utf-8 -*-
"""Round 35 (DoT): both listeners down with a valid certificate.

Live 1.0.89: panel + node current, node serving, valid cert,
single DNS and IP registration healthy, yet DoH and DoT both
not-ready, outside probes failed, direct
https://<host>:8443/dns-query connection-refused, Private DNS
hostname blank. The node-side defer reasons are pinned in the
Go tests; here: a fresh/restored panel whose acme_status is
still empty must accept the node's transports_available +
reported hostname as issuance proof (server-panel parity),
the admin guide must show the node's own not-running reason
(buyer stays generic), and an IPv4-mapped REMOTE_ADDR must
canonicalise to the dotted form the node routes on.

Run from panel-host/:
  python3 -m unittest tests.test_round35_dot_regressions -v
"""
import inspect
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_private_dns_1069 import HOSTNAME, NOW, ready_gateway  # noqa: E402


class MappedIPTest(unittest.TestCase):
    def test_normalize_unmaps_v4_mapped(self):
        self.assertEqual(
            panel.normalize_ip("::ffff:1.2.3.4"), "1.2.3.4")
        self.assertEqual(
            panel.normalize_ip("::ffff:102:304"), "1.2.3.4")
        self.assertEqual(panel.normalize_ip("1.2.3.4"), "1.2.3.4")

    def test_parse_registered_unmaps(self):
        self.assertEqual(
            panel.parse_registered_ips("::ffff:1.2.3.4"),
            ["1.2.3.4"])


class GuideCertProofTest(unittest.TestCase):
    def guide(self, **overrides):
        return panel.gateway_guide(
            ready_gateway(**overrides), now=NOW, lang="fa")

    def test_empty_acme_status_available_proves_cert(self):
        guide = self.guide(
            acme_status="", transports_available=1,
            transports_hostname=HOSTNAME)
        self.assertTrue(guide["dot_ready"])
        self.assertTrue(guide["doh_ready"])
        self.assertEqual(guide["private_dns_hostname"], HOSTNAME)
        self.assertEqual(guide["cert_status_key"], "valid")

    def test_empty_acme_status_reported_hostname_is_the_guide_name(self):
        # The node's reported shared hostname is the name the
        # certificate must cover and the guide hands out.
        guide = self.guide(
            acme_status="", transports_available=1,
            transports_hostname="dns.other.example")
        self.assertTrue(guide["dot_ready"])
        self.assertEqual(guide["private_dns_hostname"],
                         "dns.other.example")

    def test_empty_acme_status_unavailable_not_proof(self):
        guide = self.guide(
            acme_status="", transports_available=0,
            transports_hostname=HOSTNAME)
        self.assertFalse(guide["dot_ready"])
        self.assertEqual(guide["private_dns_hostname"], "")

    def test_admin_sees_not_running_reason_buyer_does_not(self):
        reason = ("DoT/DoH روی این نود با "
                  "--disable-extra-ports خاموش است")
        gw = ready_gateway(
            dot_running=0, doh_running=0,
            dot_probe_ok=0, doh_probe_ok=0,
            transports_error=reason)
        admin = panel.gateway_guide(
            gw, now=NOW, lang="fa", admin_detail=True)
        self.assertIn("--disable-extra-ports",
                      admin["private_dns_status"])
        buyer = panel.gateway_guide(gw, now=NOW, lang="fa")
        self.assertNotIn("--disable-extra-ports",
                         buyer["private_dns_status"])


class RegisterMessageTest(unittest.TestCase):
    def test_register_success_names_wait_and_next_step(self):
        src = inspect.getsource(panel.handle_register_ip)
        self.assertIn("تا یک دقیقه صبر کن", src)
        self.assertIn("Wait up to a minute", src)
        self.assertIn("DNS Changer", src)


if __name__ == "__main__":
    unittest.main()
