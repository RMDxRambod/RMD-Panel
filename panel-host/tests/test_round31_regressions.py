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
import sqlite3
import sys
import threading
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_panel_host import make_client  # noqa: E402
from test_private_dns_1069 import (  # noqa: E402
    CERT_OK, NOW, ready_gateway)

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
        # dns.google is the second call). Round 43: the
        # inconclusive leg then asks the fixed public-record
        # providers on pinned 443 addresses only -- never an
        # address from the tainted answer.
        self.assertEqual(calls[:2], [(NODE_IP, 853),
                                     ("8.8.4.4", 853)])
        self.assertTrue(all(
            port == 443 for _ip, port in calls[2:]), calls)
        self.assertNotIn(INTERNAL_IP, [c[0] for c in calls])
        self.assertIn("split-horizon", out["dot_error"])

    def test_no_fallback_split_horizon_inconclusive(self):
        # Round 34 supersedes the round-31 definite refusal:
        # with no verified fallback the private answer is
        # still never dialled, but it is this panel resolver's
        # split-horizon view -- inconclusive, ready only on
        # the node's fresh internal probe with a warning.
        out, calls = self._probe({}, doh_port=0)
        self.assertIn("refusing non-public", out["dot_error"])
        self.assertIn("split-horizon", out["dot_error"])
        self.assertIn("NOT proven", out["dot_error"])
        self.assertTrue(out["dot_network"], out)
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertFalse(out["dot_ok"])
        self.assertEqual(calls, [])

    def test_private_or_garbage_fallback_ignored(self):
        for bad in (INTERNAL_IP, "192.168.1.5", "not-an-ip",
                    "203.0.113.5"):
            out, calls = self._probe(
                {}, doh_port=0, fallback_ip=bad)
            self.assertIn("refusing non-public",
                          out["dot_error"], bad)
            # No usable fallback: split-horizon inconclusive
            # (round 34), and the bad fallback is never dialled.
            self.assertTrue(out["dot_inconclusive"], bad)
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
                seen.setdefault("headers", []).append(headers)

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
        self.assertFalse(out["dot_ok"], out)
        self.assertFalse(out["doh_ok"], out)
        # Round 42: the direct fallback legs dial only the
        # verified IP, then the shared public-record check
        # dials only the pinned provider addresses on 443 --
        # here their answers fail question matching, so the
        # verdict stays inconclusive, never ok.
        self.assertEqual(dials[:2], [(NODE_IP, 853),
                                     (NODE_IP, 8443)])
        self.assertTrue(all(
            port == 443 and ip in ("1.1.1.1", "1.0.0.1",
                                   "8.8.8.8", "8.8.4.4",
                                   "9.9.9.9", "149.112.112.112",
                                   "94.140.14.140",
                                   "94.140.14.141",
                                   "146.112.41.2")
            for ip, port in dials[2:]), dials)
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertTrue(out["doh_inconclusive"], out)
        # SNI/Host stay the hostname, not the fallback IP.
        self.assertEqual(seen["sni"][:2], [HOSTNAME, HOSTNAME])
        self.assertEqual(seen["headers"][0]["Host"],
                         "%s:8443" % HOSTNAME)
        self.assertIn("split-horizon", out["dot_error"])
        self.assertIn("split-horizon", out["doh_error"])
        self.assertIn("two-provider quorum",
                      out["dot_error"])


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


class BuyerStatusLeakTest(unittest.TestCase):
    """Round 31 audit: raw probe text never reaches a buyer."""

    def test_split_horizon_note_and_self_reports_admin_only(self):
        note = ("external DoT %s:853: panel resolver returned "
                "non-public %s for %s (split-horizon); probed "
                "the node's verified public IP %s with SNI %s "
                "instead; external DoH %s:8443: refused"
                % (HOSTNAME, INTERNAL_IP, HOSTNAME, NODE_IP,
                   HOSTNAME, HOSTNAME))
        gw = ready_gateway(
            acme_domain=HOSTNAME,
            acme_status="issued:" + HOSTNAME,
            external_dot_probe_ok=0, external_doh_probe_ok=0,
            external_probe_error=note,
            probe_error="DoT raw-node-secret-error",
            firewall_error="firewall raw-node-secret-error")
        buyer = panel.gateway_guide(gw, now=NOW, lang="fa")
        for status in (buyer["private_dns_status"],
                       buyer["doh_status"]):
            self.assertNotIn(INTERNAL_IP, status)
            self.assertNotIn(NODE_IP, status)
            self.assertNotIn("split-horizon", status)
            self.assertNotIn("raw-node-secret-error", status)
            self.assertIn("تست اتصال این پنل", status)
        self.assertIn("TCP 853", buyer["private_dns_status"])
        self.assertIn("TCP 8443", buyer["doh_status"])
        admin = panel.gateway_guide(
            gw, now=NOW, lang="fa", admin_detail=True)
        self.assertIn(INTERNAL_IP, admin["private_dns_status"])
        self.assertIn("raw-node-secret-error",
                      admin["private_dns_status"])

    def test_cert_failure_detail_admin_only(self):
        gw = ready_gateway(
            acme_status="failed: raw-acme-secret-detail")
        buyer = panel.gateway_guide(gw, now=NOW, lang="fa")
        self.assertNotIn("raw-acme-secret-detail",
                         buyer["cert_status"])
        admin = panel.gateway_guide(
            gw, now=NOW, lang="fa", admin_detail=True)
        self.assertIn("raw-acme-secret-detail",
                      admin["cert_status"])

    def test_custom_dot_port_never_ready_hostname(self):
        guide = panel.gateway_guide(
            ready_gateway(dot_port=8853), now=NOW, lang="fa")
        self.assertFalse(guide["dot_ready"])
        self.assertEqual(guide["private_dns_hostname"], "")
        self.assertIn("8853", guide["private_dns_status"])
        self.assertTrue(guide["doh_ready"])
        guide = panel.gateway_guide(
            ready_gateway(dot_port=853), now=NOW, lang="fa")
        self.assertTrue(guide["dot_ready"])
        self.assertNotEqual(guide["private_dns_hostname"], "")

    def test_status_names_real_doh_port(self):
        guide = panel.gateway_guide(
            ready_gateway(doh_port=9443,
                          external_doh_probe_ok=0),
            now=NOW, lang="fa")
        self.assertIn("TCP 9443", guide["doh_status"])
        self.assertNotIn("8443", guide["doh_status"])

    def test_healthy_override_withheld_when_doh_not_ready(self):
        base = {"guide_doh_url": OVERRIDE,
                "doh_override_probe_ok": 1,
                "doh_override_checked_at": NOW,
                "doh_override_url": OVERRIDE}
        for overrides in (
                {"last_heartbeat_at": NOW - 100000},
                {"cert_not_after": NOW - 1},
                {"doh_running": 0}):
            guide = panel.gateway_guide(
                ready_gateway(**{**base, **overrides}),
                now=NOW, lang="fa")
            self.assertFalse(guide["doh_ready"], overrides)
            self.assertEqual(guide["doh_url"], "", overrides)

    def test_broken_override_keeps_derived_url(self):
        guide = panel.gateway_guide(
            ready_gateway(
                guide_doh_url=OVERRIDE,
                doh_override_probe_ok=0,
                doh_override_checked_at=NOW,
                doh_override_url=OVERRIDE),
            now=NOW, lang="fa")
        self.assertTrue(guide["doh_ready"])
        self.assertFalse(guide["doh_url_is_override"])
        self.assertTrue(guide["doh_url"].endswith(
            ":8443/dns-query"), guide)


class ProbeClassificationTest(unittest.TestCase):
    def _probe(self, getaddrinfo, connect, **kwargs):
        calls = []

        def fake_connect(address, timeout=None):
            calls.append(address)
            return connect(address)

        with mock.patch("socket.getaddrinfo",
                        side_effect=getaddrinfo), \
                mock.patch("socket.create_connection",
                           side_effect=fake_connect):
            out = panel._external_transport_probe(
                HOSTNAME, kwargs.pop("doh_port", 0),
                kwargs.pop("dot_port", 853), **kwargs)
        return out, calls

    def test_control_gaierror_inconclusive_round33(self):
        def gai(name, *args, **kw):
            if name == "dns.google":
                raise socket.gaierror(-2, "Name or service "
                                           "not known")
            return _addrinfo(NODE_IP)

        def connect(address):
            raise ConnectionRefusedError(111, "refused")

        out, calls = self._probe(gai, connect)
        self.assertFalse(out["dot_ok"])
        self.assertTrue(out["dot_network"], out)
        # Round 33: control resolver failure = panel cannot
        # verify = inconclusive, not a definite node failure.
        self.assertTrue(out["dot_inconclusive"], out)

    def test_node_gaierror_network_not_inconclusive(self):
        def gai(name, *args, **kw):
            raise socket.gaierror(-2, "Name or service "
                                       "not known")

        out, calls = self._probe(gai, lambda a: None,
                                 doh_port=8443)
        self.assertTrue(out["dot_network"], out)
        self.assertTrue(out["doh_network"], out)
        # No fallback: a hostname that does not resolve may
        # genuinely not exist -- network hysteresis, not
        # inconclusive (round 33 keeps this).
        self.assertFalse(out["dot_inconclusive"], out)
        self.assertFalse(out["doh_inconclusive"], out)
        self.assertEqual(calls, [])

    def test_fallback_only_standard_ports(self):
        def gai(name, *args, **kw):
            return _addrinfo(INTERNAL_IP)

        # Custom ports: fallback never dialled (scan-oracle
        # limit), split-horizon inconclusive (round 34).
        out, calls = self._probe(
            gai, lambda a: None, doh_port=9443,
            dot_port=8853, fallback_ip=NODE_IP)
        # Round 43: the fallback is still never dialled on
        # custom ports; only the fixed public-record
        # providers on pinned 443 addresses may be asked.
        self.assertNotIn(NODE_IP, [c[0] for c in calls])
        self.assertTrue(all(
            port == 443 for _ip, port in calls), calls)
        self.assertIn("refusing non-public", out["dot_error"])
        self.assertIn("refusing non-public", out["doh_error"])
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertTrue(out["doh_inconclusive"], out)
        # Round 34: DoH 443 is a standard port (same-port
        # control exists), so the verified fallback IS dialled
        # there, exactly like 8443.
        def refused(address):
            raise ConnectionRefusedError(111, "refused")

        out, calls = self._probe(
            gai, refused, doh_port=443, dot_port=0,
            fallback_ip=NODE_IP)
        self.assertIn((NODE_IP, 443), calls)
        self.assertIn("split-horizon", out["doh_error"])
        self.assertIn("verified public IP", out["doh_error"])


class VerdictDbTest(unittest.TestCase):
    def setUp(self):
        self.client = make_client(
            self, now_fn=lambda: NOW)

    def conn(self):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def execute(self, sql, params=()):
        conn = self.conn()
        try:
            conn.execute(sql, params)
            conn.commit()
        finally:
            conn.close()

    def row(self):
        conn = self.conn()
        try:
            return dict(conn.execute(
                "SELECT * FROM gateways WHERE id='gw1'"
            ).fetchone())
        finally:
            conn.close()

    def seed(self, **overrides):
        values = {
            "name": "gw1", "server_ip": NODE_IP,
            "owner_reseller_id": "",
            "acme_domain": HOSTNAME,
            "acme_status": "issued:" + HOSTNAME,
            "cert_not_after": CERT_OK,
            "doh_enabled": 1, "dot_enabled": 1,
            "doh_running": 1, "dot_running": 1,
            "transports_hostname": HOSTNAME,
            "doh_port": 8443, "dot_port": 853,
            "external_doh_probe_ok": 1,
            "external_dot_probe_ok": 1,
            "external_probe_checked_at": NOW,
            "enabled": 1, "approval_status": "approved",
        }
        values.update(overrides)
        cols = ",".join(values)
        marks = ",".join("?" for _ in values)
        self.execute(
            "INSERT INTO gateways(id,%s,created_at,updated_at) "
            "VALUES(?,%s,?,?)" % (cols, marks),
            ("gw1", *values.values(), NOW, NOW))

    def snapshot(self, **overrides):
        snap = {
            "host": HOSTNAME, "doh_port": 8443, "dot_port": 853,
            "doh_enabled": 1, "dot_enabled": 1,
            "cert_not_after": CERT_OK, "enabled": 1,
            "approval_status": "approved",
            "acme_domain": HOSTNAME, "override_url": "",
            "transports_due": True, "fallback_ip": NODE_IP,
        }
        snap.update(overrides)
        return snap

    def write(self, result, snap=None, started=NOW + 100000):
        conn = self.conn()
        try:
            panel._write_external_probe_verdict(
                conn, "gw1", snap or self.snapshot(), result,
                started)
            conn.commit()
        finally:
            conn.close()

    def network_result(self, **overrides):
        result = {
            "dot_ok": False, "doh_ok": False,
            "dot_error": "external DoT refused",
            "doh_error": "external DoH refused",
            "dot_inconclusive": False,
            "doh_inconclusive": False,
            "dot_network": True, "doh_network": True,
            "dot_skipped": False, "doh_skipped": False,
            "override_skipped": True}
        result.update(overrides)
        return result

    def test_inconclusive_preserves_streak_until_drop(self):
        self.seed()
        self.write(self.network_result())
        self.assertEqual(
            self.row()["external_dot_fail_streak"], 1)
        self.write(self.network_result(dot_inconclusive=True,
                                       doh_inconclusive=True))
        row = self.row()
        self.assertEqual(row["external_dot_inconclusive"], 1)
        self.assertEqual(row["external_dot_fail_streak"], 1, row)
        self.write(self.network_result())
        self.assertEqual(
            self.row()["external_dot_fail_streak"], 2)
        self.write(self.network_result(dot_inconclusive=True,
                                       doh_inconclusive=True))
        self.assertEqual(
            self.row()["external_dot_fail_streak"], 2)
        # Third network failure finally drops the verdict.
        self.write(self.network_result())
        row = self.row()
        self.assertEqual(row["external_dot_probe_ok"], 0, row)
        self.assertEqual(row["external_dot_inconclusive"], 0, row)

    def test_override_hysteresis(self):
        self.seed(guide_doh_url=OVERRIDE,
                  doh_override_probe_ok=1,
                  doh_override_checked_at=NOW,
                  doh_override_url=OVERRIDE)
        snap = self.snapshot(override_url=OVERRIDE,
                             transports_due=False,
                             doh_port=0, dot_port=0)
        result = self.network_result(
            dot_skipped=True, doh_skipped=True,
            override_skipped=False, override_ok=False,
            override_network=True,
            override_error="manual DoH refused")
        for streak in (1, 2):
            self.write(result, snap)
            row = self.row()
            self.assertEqual(row["doh_override_probe_ok"], 1, row)
            self.assertEqual(
                row["doh_override_fail_streak"], streak, row)
        self.write(result, snap)
        row = self.row()
        self.assertEqual(row["doh_override_probe_ok"], 0, row)
        self.assertEqual(row["doh_override_fail_streak"], 0, row)
        # Definite failure drops at once; success resets.
        self.execute(
            "UPDATE gateways SET doh_override_probe_ok=1,"
            "doh_override_fail_streak=2 WHERE id='gw1'")
        self.write(dict(result, override_network=False), snap)
        self.assertEqual(self.row()["doh_override_probe_ok"], 0)
        self.execute(
            "UPDATE gateways SET doh_override_probe_ok=1,"
            "doh_override_fail_streak=2 WHERE id='gw1'")
        self.write(dict(result, override_ok=True,
                        override_network=False), snap)
        row = self.row()
        self.assertEqual(row["doh_override_probe_ok"], 1, row)
        self.assertEqual(row["doh_override_fail_streak"], 0, row)

    def _fields(self, server_ip):
        return {
            "domain": "", "server_ip": server_ip,
            "secondary_public_ip": "", "version": "1.0.81",
            "arch": "amd64", "client_count": 0,
            "usage_bytes": 0, "reported_status": "",
            "health_status": "serving", "health_message": "",
            "cpu_percent": None, "memory_percent": None,
            "disk_percent": None, "disk_free_mb": None,
            "update_status": None, "uptime_seconds": 10,
            "applied_config_version": None, "stats": {},
            "error": "", "recent_queries": None,
            "doh_port": 0, "dot_port": 0,
            "transports": {
                "doh_running": True, "dot_running": True,
                "available": True, "error": "",
                "cert_not_after": CERT_OK,
                "acme_status": "issued:" + HOSTNAME,
                "hostname": HOSTNAME, "shared": False,
                "doh_probe_ok": True, "dot_probe_ok": True,
                "probe_checked_at": NOW, "probe_error": "",
                "firewall_ok": True, "firewall_error": ""}}

    def test_server_ip_change_resets_private_bind_keeps(self):
        self.seed(external_probe_error="old verdict")
        # Private bind_ip: stored public IP and the external
        # verdict both survive.
        conn = self.conn()
        try:
            panel._record_gateway_report(
                conn, self.row(), self._fields(INTERNAL_IP), NOW)
            conn.commit()
        finally:
            conn.close()
        row = self.row()
        self.assertEqual(row["server_ip"], NODE_IP, row)
        self.assertEqual(row["external_dot_probe_ok"], 1, row)
        self.assertEqual(
            row["external_probe_checked_at"], NOW, row)
        # Round 81 echo loop: a heartbeat report never
        # overwrites an existing public server_ip (the node
        # reports back the last panel-confirmed address, so
        # overwriting silently reverted admin corrections).
        # The report is recorded in last_reported_ip; the
        # stored address and its verdict survive. A real move
        # is confirmed through the panel address flow, which
        # updates server_ip itself.
        conn = self.conn()
        try:
            panel._record_gateway_report(
                conn, row, self._fields("206.1.98.27"), NOW)
            conn.commit()
        finally:
            conn.close()
        row = self.row()
        self.assertEqual(row["server_ip"], NODE_IP, row)
        self.assertEqual(row["last_reported_ip"],
                         "206.1.98.27", row)
        self.assertEqual(row["external_dot_probe_ok"], 1, row)
        self.assertEqual(
            row["external_probe_checked_at"], NOW, row)

    def test_future_timestamps_self_heal(self):
        self.seed(external_probe_checked_at=NOW + 100000,
                  external_probe_claim_until=int(time.time())
                  + 100000)
        # The claim is granted despite the future-dated
        # checked_at and the implausible claim lease.
        token = panel._claim_external_probe(
            self.client.db_path, "gw1", self.snapshot(), NOW)
        self.assertIsNotNone(token)
        panel._release_external_probe_claim(
            self.client.db_path, "gw1", token)
        # A live (merely future) lease still blocks a claim.
        self.execute(
            "UPDATE gateways SET external_probe_claim_until=?,"
            "external_probe_checked_at=0 WHERE id='gw1'",
            (int(time.time()) + 600,))
        self.assertIsNone(panel._claim_external_probe(
            self.client.db_path, "gw1", self.snapshot(), NOW))
        # The verdict write lands over a future checked_at.
        self.execute(
            "UPDATE gateways SET external_probe_claim_until=0,"
            "external_probe_checked_at=? WHERE id='gw1'",
            (NOW + 100000,))
        self.write(self.network_result(dot_ok=True, doh_ok=True,
                                       dot_error="",
                                       doh_error="",
                                       dot_network=False,
                                       doh_network=False),
                   started=NOW)
        row = self.row()
        self.assertLess(row["external_probe_checked_at"],
                        NOW + 100000, row)
        self.assertEqual(row["external_dot_probe_ok"], 1, row)

    def test_maybe_probe_private_bind_uses_stored_public(self):
        captured = {}
        done = threading.Event()

        def fake_probe(host, doh_port, dot_port,
                       override_url="", fallback_ip="", proven_ips=None):
            captured["fallback_ip"] = fallback_ip
            captured["ports"] = (doh_port, dot_port)
            done.set()
            return {"dot_ok": True, "doh_ok": True,
                    "dot_error": "", "doh_error": "",
                    "dot_inconclusive": False,
                    "doh_inconclusive": False,
                    "dot_network": False, "doh_network": False,
                    "dot_skipped": False, "doh_skipped": False,
                    "override_ok": False, "override_error": "",
                    "override_network": False,
                    "override_skipped": True}

        gateway = {
            "id": "gw1", "approval_status": "approved",
            "enabled": 1, "dot_enabled": 1, "doh_enabled": 1,
            "guide_doh_url": "", "cert_not_after": CERT_OK,
            "doh_port": 8443, "dot_port": 853,
            "external_probe_checked_at": NOW,
            "transports_hostname": HOSTNAME,
            "server_ip": NODE_IP, "acme_domain": HOSTNAME}
        fields = {"transports": {"hostname": HOSTNAME,
                                 "cert_not_after": CERT_OK},
                  "server_ip": INTERNAL_IP,
                  "doh_port": 0, "dot_port": 0}
        app = types.SimpleNamespace(
            cfg={"db_path": ":memory:"})
        with mock.patch.object(
                panel, "_external_transport_probe", fake_probe):
            # checked_at is fresh, but a server_ip move makes
            # it due at once; here the private bind is no
            # move, so age the verdict past the 60s gate.
            gateway["external_probe_checked_at"] = NOW - 61
            panel._maybe_external_transport_probe(
                app, gateway, fields, NOW)
            self.assertTrue(done.wait(5))
        self.assertEqual(captured["fallback_ip"], NODE_IP)


if __name__ == "__main__":
    unittest.main()
