# -*- coding: utf-8 -*-
"""Round 44: public-record 2-of-3 provider quorum.

Live 1.0.96: node answering 853/8443 from outside, public
record correct, yet both transports stayed not-ready. The
round-42/43 rescue required BOTH fixed DoH providers and
asked them sequentially under one shared deadline, so one
filtered/slow provider path on the shared host vetoed the
verdict forever. Now three fixed providers are asked in
parallel and any two agreeing on the exact answer decide;
one provider alone still never mints a verdict.
"""
import errno
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_round42_regressions import (  # noqa: E402
    NODE_IP, WRONG_IP, ProbeHarness)
from test_round43_regressions import egress_failures  # noqa: E402

CORRECT = {"A": [NODE_IP], "AAAA": []}
WRONG = {"A": [WRONG_IP], "AAAA": []}


class PublicRecordQuorumTest(unittest.TestCase):
    def test_one_provider_down_two_agree_ready(self):
        failures = egress_failures()
        refused = ConnectionRefusedError(errno.ECONNREFUSED,
                                         "refused")
        for ip in ("1.1.1.1", "1.0.0.1"):
            failures[(ip, 443)] = refused
        out = ProbeHarness(failures=failures).run()
        self.assertTrue(out["dot_ok"], out)
        self.assertTrue(out["doh_ok"], out)
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertIn("cloudflare-dns.com lookup failed",
                      out["dot_error"])
        self.assertIn("at least two fixed DoH providers",
                      out["dot_error"])

    def test_one_wrong_two_correct_ready(self):
        harness = ProbeHarness(
            providers={"cloudflare-dns.com": dict(WRONG),
                       "dns.google": dict(CORRECT),
                       "dns.quad9.net": dict(CORRECT)},
            failures=egress_failures())
        out = harness.run()
        self.assertTrue(out["dot_ok"], out)
        self.assertTrue(out["doh_ok"], out)

    def test_two_wrong_one_correct_definite(self):
        harness = ProbeHarness(
            providers={"cloudflare-dns.com": dict(WRONG),
                       "dns.google": dict(WRONG),
                       "dns.quad9.net": dict(CORRECT)},
            failures=egress_failures())
        out = harness.run()
        self.assertFalse(out["dot_ok"], out)
        self.assertFalse(out["dot_inconclusive"], out)
        self.assertIn("public record mismatch",
                      out["dot_error"])

    def test_one_correct_alone_never_ready(self):
        failures = egress_failures()
        refused = ConnectionRefusedError(errno.ECONNREFUSED,
                                         "refused")
        for ip in ("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4",
                   "94.140.14.140", "94.140.14.141",
                   "208.67.222.222", "208.67.220.220"):
            failures[(ip, 443)] = refused
        out = ProbeHarness(failures=failures).run()
        self.assertFalse(out["dot_ok"], out)
        self.assertFalse(out["doh_ok"], out)
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertIn("two-provider quorum",
                      out["dot_error"])


if __name__ == "__main__":
    unittest.main()


class ListenerParityTest(unittest.TestCase):
    def test_listeners_parsed_capped(self):
        from test_round31_regressions import panel
        req = __import__("types").SimpleNamespace(json_body={
            "instance_id": "inst-1",
            "transports": {
                "doh_running": True, "dot_running": True,
                "listeners": [
                    {"transport": "dot", "state": "serving",
                     "bind_address": "206.1.98.26:853",
                     "extra_bind_errors": ["x" * 3000]},
                    {"transport": "doh", "state": "deferred",
                     "defer_reason": "waiting cert"},
                    "junk"]}})
        fields = panel.parse_node_fields(req)
        listeners = fields["transports"]["listeners"]
        self.assertEqual(len(listeners), 2)
        self.assertEqual(listeners[0]["bind_address"],
                         "206.1.98.26:853")
        self.assertLessEqual(
            len(listeners[0]["extra_bind_errors"][0]), 1024)
        self.assertEqual(listeners[1]["defer_reason"],
                         "waiting cert")
