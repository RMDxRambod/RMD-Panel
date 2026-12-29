# -*- coding: utf-8 -*-
"""Round 45: public-record rescue survives resolver-IP filtering.

Live 1.0.97: panel + Turkey node healthy, public record
correct, yet both transports stayed not-ready. The rescue
providers were dialled only at the famous public-resolver
addresses (1.1.1.1 / 8.8.8.8 / 9.9.9.9) that shared hosts
commonly filter by IP, so every rescue lookup could fail
while ordinary HTTPS egress worked. Now five fixed
providers are asked (AdGuard unfiltered + OpenDNS added)
and each provider is also tried at its own hostname's
vetted public addresses, TLS-authenticated.
"""
import errno
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_round42_regressions import ProbeHarness  # noqa: E402
from test_round43_regressions import egress_failures  # noqa: E402

FAMOUS = ("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4",
          "9.9.9.9", "149.112.112.112")


class ResolverIpFilterTest(unittest.TestCase):
    def test_famous_resolver_ips_blocked_still_ready(self):
        failures = egress_failures()
        refused = ConnectionRefusedError(errno.ECONNREFUSED,
                                         "refused")
        for ip in FAMOUS:
            failures[(ip, 443)] = refused
        out = ProbeHarness(failures=failures).run()
        self.assertTrue(out["dot_ok"], out)
        self.assertTrue(out["doh_ok"], out)
        self.assertIn("unfiltered.adguard-dns.com answered",
                      out["dot_error"])
        self.assertIn("doh.opendns.com answered",
                      out["dot_error"])

    def test_provider_hostname_address_tried(self):
        # cloudflare-dns.com resolves to ordinary Cloudflare
        # anycast; that vetted address is dialled (TLS SNI
        # still the provider hostname) even when 1.1.1.1 is
        # filtered.
        failures = egress_failures()
        refused = ConnectionRefusedError(errno.ECONNREFUSED,
                                         "refused")
        for ip in FAMOUS + ("94.140.14.140", "94.140.14.141",
                            "208.67.222.222",
                            "208.67.220.220"):
            failures[(ip, 443)] = refused
        harness = ProbeHarness(
            failures=failures,
            provider_resolve={
                "cloudflare-dns.com": ("162.159.36.1",),
                "dns.google": ("8.8.4.4",),
                "dns.quad9.net": ("9.9.9.9",),
                "unfiltered.adguard-dns.com":
                    ("94.140.14.140",),
                "doh.opendns.com": ("208.67.222.222",)})
        out = harness.run()
        self.assertIn(("162.159.36.1", 443), harness.calls)
        self.assertIn("cloudflare-dns.com", harness.snis)
        # Only Cloudflare answered: one provider alone still
        # never mints a verdict.
        self.assertFalse(out["dot_ok"], out)
        self.assertIn("two-provider quorum", out["dot_error"])


if __name__ == "__main__":
    unittest.main()


class QuorumTieTest(unittest.TestCase):
    def test_tied_quorum_inconclusive_not_definite(self):
        from test_round42_regressions import NODE_IP, WRONG_IP
        correct = {"A": [NODE_IP], "AAAA": []}
        wrong = {"A": [WRONG_IP], "AAAA": []}
        harness = ProbeHarness(
            providers={
                "cloudflare-dns.com": dict(correct),
                "dns.google": dict(correct),
                "dns.quad9.net": dict(wrong),
                "unfiltered.adguard-dns.com": dict(wrong)},
            failures=egress_failures())
        out = harness.run()
        self.assertFalse(out["dot_ok"], out)
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertNotIn("public record mismatch",
                         out["dot_error"])

    def test_inconclusive_message_no_external_claim(self):
        out = ProbeHarness(failures=egress_failures()).run()
        self.assertTrue(out["dot_ok"], out)
        self.assertNotIn("externally verified",
                         out["dot_error"])
        self.assertIn("not on a successful outside dial",
                      out["dot_error"])
