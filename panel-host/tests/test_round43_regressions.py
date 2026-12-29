# -*- coding: utf-8 -*-
"""Round 43 host regressions.

Live: panel + Turkey node on 1.0.95, node answering DoT/DoH
from outside with a valid cert, yet both transports stayed
"not ready" because this panel's egress to TCP 853/8443 is
filtered -- the node leg and the same-port control both
failed, the verdict stayed inconclusive, and inconclusive
never counted toward ready.

1. An inconclusive leg (panel cannot dial the transport
   port) is decided by the shared public-record check over
   DoH/443: verified record -> ok AND inconclusive (ready
   rests on the node's fresh internal probe plus the
   verified record, explicit warning, no claimed outside
   dial); proven-wrong record -> definite not-ready;
   unverifiable record -> stays inconclusive, not ready.
2. ssl.SSLError errno 1 (== EPERM) must not be misread as a
   local egress block: definite TLS failures stay definite.

Run from panel-host/:
  python3 -m unittest tests.test_round43_regressions -v
"""
import errno
import os
import ssl
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_private_dns_1069 import NOW, ready_gateway  # noqa: E402
from test_round42_regressions import (  # noqa: E402
    HOSTNAME, NODE_IP, WRONG_IP, ProbeHarness)


def egress_failures():
    # Panel egress to 853/8443 filtered (silent SYN-drop):
    # node legs AND the DoT control (dns.google:853 via
    # 8.8.4.4) all time out. Round 48: a definite connection
    # refused is NOT this shape and is never rescued.
    timeout = TimeoutError(errno.ETIMEDOUT, "timed out")
    return {(NODE_IP, 853): timeout,
            (NODE_IP, 8443): timeout,
            ("8.8.4.4", 853): timeout}


class InconclusivePublicRecordTest(unittest.TestCase):
    def guide(self, out):
        gw = ready_gateway(
            acme_domain=HOSTNAME,
            acme_status="issued:" + HOSTNAME,
            server_ip=NODE_IP,
            external_dot_probe_ok=1 if out["dot_ok"] else 0,
            external_doh_probe_ok=1 if out["doh_ok"] else 0,
            external_dot_inconclusive=(
                1 if out["dot_inconclusive"] else 0),
            external_doh_inconclusive=(
                1 if out["doh_inconclusive"] else 0),
            external_probe_error="; ".join(
                e for e in (out["dot_error"], out["doh_error"])
                if e))
        return panel.gateway_guide(gw, now=NOW, lang="en")

    def test_egress_blocked_verified_record_ready_warned(self):
        harness = ProbeHarness(failures=egress_failures())
        out = harness.run()
        self.assertTrue(out["dot_ok"], out)
        self.assertTrue(out["doh_ok"], out)
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertTrue(out["doh_inconclusive"], out)
        self.assertIn("public record verified over DoH/443",
                      out["dot_error"])
        guide = self.guide(out)
        self.assertTrue(guide["dot_ready"], guide)
        self.assertTrue(guide["doh_ready"], guide)
        self.assertEqual(guide["private_dns_hostname"],
                         HOSTNAME)
        self.assertEqual(guide["secondary"], "")
        self.assertIn("cannot be verified from this panel",
                      guide["private_dns_status"])

    def test_egress_blocked_wrong_record_definite(self):
        wrong = {"A": [WRONG_IP], "AAAA": []}
        harness = ProbeHarness(
            providers={"cloudflare-dns.com": dict(wrong),
                       "dns.google": dict(wrong)},
            failures=egress_failures())
        out = harness.run()
        self.assertFalse(out["dot_ok"], out)
        self.assertFalse(out["doh_ok"], out)
        self.assertFalse(out["dot_inconclusive"], out)
        self.assertFalse(out["doh_inconclusive"], out)
        self.assertIn("public record mismatch",
                      out["dot_error"])
        guide = self.guide(out)
        self.assertFalse(guide["dot_ready"], guide)
        self.assertFalse(guide["doh_ready"], guide)

    def test_egress_blocked_unverifiable_record_not_ready(self):
        failures = egress_failures()
        refused = ConnectionRefusedError(errno.ECONNREFUSED,
                                         "refused")
        for ip in ("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4",
                   "9.9.9.9", "149.112.112.112",
                   "94.140.14.140", "94.140.14.141",
                   "146.112.41.2"):
            failures[(ip, 443)] = refused
        harness = ProbeHarness(failures=failures)
        out = harness.run()
        self.assertFalse(out["dot_ok"], out)
        self.assertFalse(out["doh_ok"], out)
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertTrue(out["doh_inconclusive"], out)
        guide = self.guide(out)
        self.assertFalse(guide["dot_ready"], guide)
        self.assertFalse(guide["doh_ready"], guide)


class TlsErrnoClassificationTest(unittest.TestCase):
    def test_ssl_error_not_local_egress_block(self):
        # Node leg answers with a definite TLS failure while
        # the control is healthy: definite not-ready, never
        # inconclusive via the SSLError errno==EPERM trap.
        tls_error = ssl.SSLError(
            "[SSL: WRONG_VERSION_NUMBER] wrong version number")
        tls_error.errno = errno.EPERM
        harness = ProbeHarness(
            failures={(NODE_IP, 853): tls_error,
                      (NODE_IP, 8443): tls_error})
        # create_connection raising SSLError stands in for the
        # handshake failure classification path.
        out = harness.run()
        self.assertFalse(out["dot_ok"], out)
        self.assertFalse(out["dot_inconclusive"], out)
        self.assertNotIn("local egress block",
                         out["dot_error"])


if __name__ == "__main__":
    unittest.main()
