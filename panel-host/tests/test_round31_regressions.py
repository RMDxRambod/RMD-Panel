# -*- coding: utf-8 -*-
"""Round 31 host regressions.

Live 1.0.79 Turkey node: the shared-host panel resolver
answered dns.my-dns.cc.cd with the host-internal 10.10.34.35
(split-horizon) while the public A record is the node's
206.1.98.26, so the external probe refused a healthy node;
and one oversized report field in a heartbeat 400'd the whole
heartbeat (bad_request), which the node read as an unknown
status, failed closed and stopped DoH/DoT, then read offline
because the heartbeat was never recorded.

Fixes pinned here: the probe dials only the gateway's
verified public IP (SNI still the hostname) when the node
hostname's answer is non-public, never dials a resolved
private address, never uses the fallback for control/override
legs, and report fields truncate/clamp/skip instead of
rejecting the heartbeat.
"""
import http.client
import os
import socket
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402

HOSTNAME = "dns.my-dns.cc.cd"
NODE_IP = "206.1.98.26"
INTERNAL_IP = "10.10.34.35"
OVERRIDE = "https://doh.manual.example.net:9443/custom/path"


def _addrinfo(*ips):
    return [(socket.AF_INET6 if ":" in ip else socket.AF_INET,
             socket.SOCK_STREAM, socket.IPPROTO_TCP, "",
             (ip, 0)) for ip in ips]


class SplitHorizonProbeTest(unittest.TestCase):
    def _probe(self, failures, ips=None, **kwargs):
        calls = []
        ips = ips or {HOSTNAME: (INTERNAL_IP,),
                      "dns.google": ("8.8.4.4",),
                      "cloudflare-dns.com": ("1.1.1.1",),
                      "doh.manual.example.net": ("9.9.9.9",)}

        def fake_getaddrinfo(name, *args, **kw):
            return _addrinfo(*ips[name])

        def fake_connect(address, timeout=None):
            calls.append(address)
            raise failures[address[0]]

        with mock.patch("socket.getaddrinfo",
                        side_effect=fake_getaddrinfo), \
                mock.patch("socket.create_connection",
                           side_effect=fake_connect):
            out = panel._external_transport_probe(
                HOSTNAME, kwargs.pop("doh_port", 8443),
                kwargs.pop("dot_port", 853), **kwargs)
        return out, calls

    def test_private_answer_dials_only_verified_fallback(self):
        refused = ConnectionRefusedError(111, "refused")
        out, calls = self._probe(
            {NODE_IP: refused, "8.8.4.4": refused,
             "1.1.1.1": refused},
            fallback_ip=NODE_IP)
        # Only the verified IP was dialled for the node legs;
        # the internal address never was.
        self.assertIn((NODE_IP, 853), calls)
        self.assertIn((NODE_IP, 8443), calls)
        self.assertNotIn(INTERNAL_IP, [c[0] for c in calls])
        self.assertNotIn("refusing non-public", out["dot_error"])
        self.assertIn("split-horizon", out["dot_error"])
        self.assertIn("split-horizon", out["doh_error"])
        self.assertIn(NODE_IP, out["dot_error"])

    def test_mixed_answer_dials_none_of_it(self):
        refused = ConnectionRefusedError(111, "refused")
        out, calls = self._probe(
            {NODE_IP: refused, "8.8.4.4": refused},
            ips={HOSTNAME: ("8.8.8.8", INTERNAL_IP),
                 "dns.google": ("8.8.4.4",),
                 "cloudflare-dns.com": ("1.1.1.1",)},
            doh_port=0, fallback_ip=NODE_IP)
        # Node leg dialled only the fallback (control leg to
        # dns.google is the second call).
        self.assertEqual(calls, [(NODE_IP, 853),
                                 ("8.8.4.4", 853)])
        self.assertIn("split-horizon", out["dot_error"])

    def test_no_fallback_stays_definite_refusal(self):
        out, calls = self._probe({}, doh_port=0)
        self.assertIn("refusing non-public", out["dot_error"])
        self.assertFalse(out["dot_network"])
        self.assertEqual(calls, [])

    def test_private_or_garbage_fallback_ignored(self):
        for bad in (INTERNAL_IP, "192.168.1.5", "not-an-ip",
                    "203.0.113.5"):
            out, calls = self._probe(
                {}, doh_port=0, fallback_ip=bad)
            self.assertIn("refusing non-public",
                          out["dot_error"], bad)
            self.assertEqual(calls, [], bad)

    def test_override_never_uses_fallback(self):
        out, calls = self._probe(
            {},
            ips={HOSTNAME: (INTERNAL_IP,),
                 "doh.manual.example.net": ("192.168.1.5",)},
            doh_port=0, dot_port=0, override_url=OVERRIDE,
            fallback_ip=NODE_IP)
        self.assertFalse(out["override_ok"])
        self.assertIn("refusing non-public",
                      out["override_error"])
        self.assertEqual(calls, [])

    def test_fallback_success_is_ok_with_note(self):
        seen = {}

        class FakeTLS:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def settimeout(self, value):
                pass

            def sendall(self, data):
                pass

            def recv(self, size):
                # DoT: 2-byte length + answer with query id.
                if size == 2:
                    return b"\x00\x0c"
                return b"\x12\x34" + b"\x00" * 10

            def close(self):
                pass

        class FakeCtx:
            def set_alpn_protocols(self, protos):
                pass

            def wrap_socket(self, raw, server_hostname=None):
                seen.setdefault("sni", []).append(
                    server_hostname)
                return FakeTLS()

        class FakeResp:
            status = 200

            def read(self, size):
                return b"\x12\x34" + b"\x00" * 10

        class FakeConn:
            def __init__(self, host, port, timeout=None):
                seen["conn"] = (host, port)
                self.sock = None

            def request(self, method, path, headers=None):
                seen["headers"] = headers

            def getresponse(self):
                return FakeResp()

            def close(self):
                pass

        def fake_getaddrinfo(name, *args, **kw):
            return _addrinfo(INTERNAL_IP)

        dials = []

        class FakeRaw:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def shutdown(self, how):
                pass

            def close(self):
                pass

        def fake_connect(address, timeout=None):
            dials.append(address)
            return FakeRaw()

        with mock.patch("socket.getaddrinfo",
                        side_effect=fake_getaddrinfo), \
                mock.patch("socket.create_connection",
                           side_effect=fake_connect), \
                mock.patch("ssl.create_default_context",
                           return_value=FakeCtx()), \
                mock.patch.object(http.client, "HTTPConnection",
                                  FakeConn):
            out = panel._external_transport_probe(
                HOSTNAME, 8443, 853, fallback_ip=NODE_IP)
        self.assertTrue(out["dot_ok"], out)
        self.assertTrue(out["doh_ok"], out)
        self.assertEqual(dials, [(NODE_IP, 853),
                                 (NODE_IP, 8443)])
        # SNI/Host stay the hostname, not the fallback IP.
        self.assertEqual(seen["sni"], [HOSTNAME, HOSTNAME])
        self.assertEqual(seen["headers"]["Host"],
                         "%s:8443" % HOSTNAME)
        self.assertIn("split-horizon", out["dot_error"])
        self.assertIn("split-horizon", out["doh_error"])


class HeartbeatReportTruncationTest(unittest.TestCase):
    def parse(self, body):
        req = types.SimpleNamespace(json_body=body)
        return panel.parse_node_fields(req)

    def test_long_report_text_truncates_not_rejects(self):
        fields = self.parse({
            "instance_id": "inst-1",
            "public_ip": NODE_IP,
            "domain": HOSTNAME,
            "state": "serving" + "x" * 600,
            "health": {"state": "serving",
                       "message": "m" * 900,
                       "last_error": "e" * 3000},
            "usage": {"cpu_percent": 250.0,
                      "mem_percent": -5,
                      "disk_percent": 101,
                      "uptime_sec": 60},
            "transports": {
                "hostname": HOSTNAME,
                "error": "acme " + "a" * 2000,
                "acme_status": "s" * 2000,
                "probe_error": "p" * 3000,
                "firewall_error": "f" * 3000,
                "cert_not_after": 1900000000,
                "probe_checked_at": 1800000000},
            "recent_queries": [
                {"domain": "d" * 400, "account_name": "u" * 300,
                 "latency_ms": 99999999}] * 60,
            "reinstall_status": {"id": "bogus",
                                 "state": "nope",
                                 "message": "x" * 900},
            "benchmark_result": "junk",
            "update_status": "u" * 500,
        })
        self.assertIsNotNone(fields)
        self.assertEqual(len(fields["error"]), 1024)
        self.assertEqual(len(fields["health_message"]), 512)
        self.assertEqual(fields["cpu_percent"], 100.0)
        self.assertEqual(fields["memory_percent"], 0.0)
        self.assertEqual(fields["disk_percent"], 100.0)
        t = fields["transports"]
        self.assertEqual(len(t["error"]), 512)
        self.assertEqual(len(t["acme_status"]), 512)
        self.assertEqual(len(t["probe_error"]), 1024)
        self.assertEqual(len(t["firewall_error"]), 1024)
        self.assertEqual(len(fields["recent_queries"]), 50)
        self.assertEqual(
            len(fields["recent_queries"][0]["domain"]), 253)
        self.assertIsNone(fields["reinstall_status"])
        self.assertIsNone(fields["benchmark_result"])
        self.assertEqual(len(fields["update_status"]), 128)

    def test_identity_fields_stay_strict(self):
        self.assertIsNone(self.parse(
            {"instance_id": "x" * 600}))
        self.assertIsNone(self.parse(
            {"instance_id": 42}))
        self.assertIsNone(self.parse(
            {"config_version": "not-a-number"}))
        self.assertIsNone(self.parse(["not", "a", "dict"]))


if __name__ == "__main__":
    unittest.main()
