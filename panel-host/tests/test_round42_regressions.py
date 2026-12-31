# -*- coding: utf-8 -*-
"""Round 42 host regressions.

1. Split-horizon external probe: a successful direct
   proven-IP+SNI leg is followed by one shared public
   A/AAAA record check at two fixed trusted DoH providers
   (cloudflare-dns.com / dns.google on 443, pinned anycast
   addresses, TLS, deadline, body cap, strict question
   matching). Both agreeing on a non-empty subset of this
   gateway's proven IPs (no extra/wrong AAAA) makes the
   transport externally ok; unanimous wrong/empty/NXDOMAIN
   is a definite not-ready naming the current record and
   the expected proven IP; disagreement or either provider
   failing is inconclusive and not ready. No public-record
   address is ever dialled, Secondary stays empty and no
   public resolver is delivered.
2. Registered-IP conflict scope is the gateway, not one
   logical node (registered_ip_conflict,
   apply_registered_ip_change, heartbeat IP sync).
3. Mini-app and REST canonicalise IPv4-mapped addresses
   with normalize_ip; REST rejects private/loopback IPs.

Run from panel-host/:
  python3 -m unittest tests.test_round42_regressions -v
"""
import base64
import http.client
import ipaddress
import json
import os
import socket
import sqlite3
import struct
import sys
import threading
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
import test_dns_sales as _ds  # noqa: E402
from test_miniapp import init_data  # noqa: E402
from test_panel_host import make_client, node_public_key_hex  # noqa: E402
from test_private_dns_1069 import CERT_OK, NOW, ready_gateway  # noqa: E402

HOSTNAME = "dns.my-dns.cc.cd"
NODE_IP = "206.1.98.26"
PROVEN2 = "206.1.98.27"
PROVEN6 = "2a01:4f8:1c1c::1"
INTERNAL_IP = "10.10.34.35"
WRONG_IP = "45.33.32.156"
WRONG6 = "2606:4700:4700::1111"
PINNED = ("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4",
          "9.9.9.9", "149.112.112.112",
          "94.140.14.140", "94.140.14.141",
          # Round 46: doh.opendns.com's real DoH address.
          "146.112.41.2")


def _wire_name(name):
    return b"".join(bytes([len(x)]) + x.encode()
                    for x in name.split(".")) + b"\x00"


def _parse_question(wire):
    labels = []
    offset = 12
    while wire[offset]:
        length = wire[offset]
        labels.append(wire[offset + 1:offset + 1 + length]
                      .decode())
        offset += 1 + length
    qtype, qclass = struct.unpack(
        "!HH", wire[offset + 1:offset + 5])
    return ".".join(labels), qtype, qclass


class ProbeHarness:
    """Split-horizon node legs succeed via the fallback;
    provider answers are driven per provider/qtype.

    providers: {host: {"A": [ips], "AAAA": [ips],
                       "rcode": int, "tamper": str,
                       "cname": target-or-""}}
    failures: {(ip, port): exception} for create_connection.
    """

    def __init__(self, providers=None, failures=None,
                 resolve_host=None, provider_resolve=None):
        correct = {"A": [NODE_IP], "AAAA": []}
        self.providers = providers or {
            "cloudflare-dns.com": dict(correct),
            "dns.google": dict(correct),
            "dns.quad9.net": dict(correct),
            "unfiltered.adguard-dns.com": dict(correct),
            "doh.opendns.com": dict(correct)}
        self.failures = failures or {}
        self.resolve_host = resolve_host or (INTERNAL_IP,)
        self.provider_resolve = provider_resolve or {}
        self.calls = []
        self.connect_timeouts = []  # (address, timeout)
        self.resolve_calls = []
        self.snis = []
        self.requests = []  # (host, path, headers)

    def _provider_body(self, host, wire):
        cfg = self.providers[host]
        query_id = struct.unpack("!H", wire[:2])[0]
        qname, qtype, _qclass = _parse_question(wire)
        tamper = cfg.get("tamper") or ""
        if tamper == "oversize":
            return 200, b"\x00" * (
                panel._EXTERNAL_PROBE_MAX_DOH_BODY + 1)
        if tamper == "http500":
            return 500, b"nope"
        rcode = int(cfg.get("rcode") or 0)
        answers = []
        if rcode == 0:
            ips = cfg.get("A" if qtype == 1 else "AAAA") or []
            cname = cfg.get("cname") or ""
            if cname:
                answers.append(
                    b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 300,
                                             len(_wire_name(cname)))
                    + _wire_name(cname))
            for ip in ips:
                packed = ipaddress.ip_address(ip).packed
                owner = _wire_name(cname) if cname else b"\xc0\x0c"
                answers.append(
                    owner + struct.pack(
                        "!HHIH", qtype, 1, 300, len(packed))
                    + packed)
        question_name = qname
        question_type = qtype
        if tamper == "wrong_qname":
            question_name = "other.example.com"
        if tamper == "wrong_qtype":
            question_type = 28 if qtype == 1 else 1
        if tamper == "wrong_id":
            query_id ^= 0xFFFF
        body = struct.pack(
            "!HHHHHH", query_id, 0x8180 | rcode, 1,
            len(answers), 0, 0)
        body += _wire_name(question_name)
        body += struct.pack("!HH", question_type, 1)
        body += b"".join(answers)
        return 200, body

    def run(self, **kwargs):
        harness = self

        def fake_getaddrinfo(name, *args, **kw):
            harness.resolve_calls.append(name)
            ips = {
                HOSTNAME: harness.resolve_host,
                "dns.google": ("8.8.4.4",),
                "cloudflare-dns.com": ("1.1.1.1",),
                "dns.quad9.net": ("9.9.9.9",),
                "unfiltered.adguard-dns.com":
                    ("94.140.14.140",),
                "doh.opendns.com": ("146.112.41.2",),
                **harness.provider_resolve,
            }[name]
            return [(socket.AF_INET6 if ":" in ip
                     else socket.AF_INET,
                     socket.SOCK_STREAM, socket.IPPROTO_TCP,
                     "", (ip, 0)) for ip in ips]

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
            harness.calls.append(address)
            harness.connect_timeouts.append((address, timeout))
            exc = harness.failures.get(address)
            if exc is not None:
                raise exc
            return FakeRaw()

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
                if size == 2:
                    return b"\x00\x0c"
                return b"\x12\x34" + b"\x00" * 10

            def close(self):
                pass

        class FakeCtx:
            def set_alpn_protocols(self, protos):
                pass

            def wrap_socket(self, raw, server_hostname=None):
                harness.snis.append(server_hostname)
                return FakeTLS()

        class FakeResp:
            def __init__(self, status, body):
                self.status = status
                self._body = body

            def read(self, size):
                return self._body[:size]

        class FakeConn:
            def __init__(self, host, port, timeout=None):
                self.host = host
                self.sock = None
                self._resp = FakeResp(
                    200, b"\x12\x34" + b"\x00" * 10)

            def request(self, method, path, headers=None):
                harness.requests.append(
                    (self.host, path, headers or {}))
                if self.host in harness.providers:
                    wire = base64.urlsafe_b64decode(
                        path.split("dns=", 1)[1] + "==")
                    status, body = harness._provider_body(
                        self.host, wire)
                    self._resp = FakeResp(status, body)

            def getresponse(self):
                return self._resp

            def close(self):
                pass

        kwargs.setdefault("fallback_ip", NODE_IP)
        kwargs.setdefault("proven_ips", [NODE_IP])
        with mock.patch("socket.getaddrinfo",
                        side_effect=fake_getaddrinfo), \
                mock.patch("socket.create_connection",
                           side_effect=fake_connect), \
                mock.patch("ssl.create_default_context",
                           side_effect=lambda: FakeCtx()), \
                mock.patch.object(http.client, "HTTPConnection",
                                  FakeConn):
            return panel._external_transport_probe(
                HOSTNAME, kwargs.pop("doh_port", 8443),
                kwargs.pop("dot_port", 853), **kwargs)

    def provider_questions(self):
        out = []
        for host, path, _headers in self.requests:
            if host in self.providers and "dns=" in path:
                wire = base64.urlsafe_b64decode(
                    path.split("dns=", 1)[1] + "==")
                qname, qtype, _qc = _parse_question(wire)
                if qname == HOSTNAME:
                    out.append((host, qtype))
        return out


class PublicRecordProbeTest(unittest.TestCase):
    def guide(self, out, **overrides):
        values = {
            "acme_domain": HOSTNAME,
            "acme_status": "issued:" + HOSTNAME,
            "server_ip": NODE_IP,
            "external_dot_probe_ok": 1 if out["dot_ok"] else 0,
            "external_doh_probe_ok": 1 if out["doh_ok"] else 0,
            "external_dot_inconclusive":
                1 if out["dot_inconclusive"] else 0,
            "external_doh_inconclusive":
                1 if out["doh_inconclusive"] else 0,
            "external_probe_error": "; ".join(
                e for e in (out["dot_error"], out["doh_error"])
                if e),
        }
        values.update(overrides)
        return ready_gateway(**values)

    def test_both_agree_subset_is_external_ok(self):
        harness = ProbeHarness()
        out = harness.run()
        self.assertTrue(out["dot_ok"], out)
        self.assertTrue(out["doh_ok"], out)
        self.assertFalse(out["dot_inconclusive"], out)
        self.assertFalse(out["doh_inconclusive"], out)
        for error in (out["dot_error"], out["doh_error"]):
            self.assertIn("split-horizon", error)
            self.assertIn("verified via at least two fixed "
                          "DoH providers on 443", error)
            self.assertIn(NODE_IP, error)
            self.assertIn("Secondary DNS stays empty", error)
            self.assertNotIn("; ", error)
        # Direct legs dialled only the proven IP; the record
        # check dialled only pinned provider addresses on 443
        # and asked both providers for A and AAAA of exactly
        # this hostname. The internal split address and any
        # record address on 443 were never dialled.
        self.assertEqual(harness.calls[:2],
                         [(NODE_IP, 853), (NODE_IP, 8443)])
        self.assertTrue(all(
            ip in PINNED and port == 443
            for ip, port in harness.calls[2:]), harness.calls)
        self.assertNotIn(INTERNAL_IP,
                         [c[0] for c in harness.calls])
        self.assertEqual(
            sorted(harness.provider_questions()),
            [("cloudflare-dns.com", 1),
             ("cloudflare-dns.com", 28),
             ("dns.google", 1), ("dns.google", 28),
             ("dns.quad9.net", 1), ("dns.quad9.net", 28),
             ("doh.opendns.com", 1),
             ("doh.opendns.com", 28),
             ("unfiltered.adguard-dns.com", 1),
             ("unfiltered.adguard-dns.com", 28)])
        self.assertIn("cloudflare-dns.com", harness.snis)
        self.assertIn("dns.google", harness.snis)
        for host, _path, headers in harness.requests:
            if host in harness.providers:
                self.assertEqual(headers["Host"], host)
                self.assertEqual(
                    headers["Accept"],
                    "application/dns-message")
        # Ready guide: hostname delivered, Secondary empty,
        # no public resolver, buyer status carries no IPs.
        gw = self.guide(out)
        guide = panel.gateway_guide(gw, now=NOW, lang="en")
        self.assertTrue(guide["dot_ready"], guide)
        self.assertTrue(guide["doh_ready"], guide)
        self.assertEqual(guide["private_dns_hostname"], HOSTNAME)
        self.assertEqual(guide["primary"], NODE_IP)
        self.assertEqual(guide["secondary"], "")
        self.assertNotIn(guide["primary"], panel.PUBLIC_RESOLVERS)
        self.assertNotIn(NODE_IP, guide["private_dns_status"])
        admin = panel.gateway_guide(
            gw, now=NOW, lang="en", admin_detail=True)
        self.assertIn("verified via", admin["private_dns_status"])

    def test_subset_of_several_proven_ips_is_ok(self):
        record = {"A": [NODE_IP, PROVEN2], "AAAA": [PROVEN6]}
        harness = ProbeHarness(providers={
            "cloudflare-dns.com": dict(record),
            "dns.google": dict(record)})
        out = harness.run(
            proven_ips=[NODE_IP, PROVEN2, PROVEN6])
        self.assertTrue(out["dot_ok"], out)
        self.assertTrue(out["doh_ok"], out)

    def test_cname_chain_to_proven_ip_is_ok(self):
        record = {"A": [NODE_IP], "AAAA": [],
                  "cname": "node-target.example.net"}
        harness = ProbeHarness(providers={
            "cloudflare-dns.com": dict(record),
            "dns.google": dict(record)})
        out = harness.run()
        self.assertTrue(out["dot_ok"], out)

    def test_unanimous_wrong_record_definite_not_ready(self):
        record = {"A": [WRONG_IP], "AAAA": []}
        harness = ProbeHarness(providers={
            "cloudflare-dns.com": dict(record),
            "dns.google": dict(record)})
        out = harness.run()
        for prefix in ("dot", "doh"):
            self.assertFalse(out[prefix + "_ok"], out)
            self.assertFalse(out[prefix + "_inconclusive"], out)
            self.assertFalse(out[prefix + "_network"], out)
            error = out[prefix + "_error"]
            self.assertIn("public record mismatch", error)
            self.assertIn(WRONG_IP, error)      # current value
            self.assertIn(NODE_IP, error)       # expected IP
            self.assertIn("not ready", error)
            self.assertIn("Next step:", error)
            self.assertNotIn("; ", error)
        # The wrong record address was never dialled.
        self.assertNotIn(WRONG_IP, [c[0] for c in harness.calls])
        # Admin sees current + expected; buyer sees neither,
        # hostname is not delivered, Secondary stays empty.
        gw = self.guide(out)
        buyer = panel.gateway_guide(gw, now=NOW, lang="en")
        self.assertFalse(buyer["dot_ready"], buyer)
        self.assertEqual(buyer["private_dns_hostname"], "")
        self.assertEqual(buyer["secondary"], "")
        self.assertNotIn(WRONG_IP, buyer["private_dns_status"])
        self.assertNotIn(NODE_IP, buyer["private_dns_status"])
        admin = panel.gateway_guide(
            gw, now=NOW, lang="en", admin_detail=True)
        self.assertIn("is not ready", admin["private_dns_status"])
        self.assertIn(WRONG_IP, admin["private_dns_status"])
        self.assertIn(NODE_IP, admin["private_dns_status"])

    def test_unanimous_extra_aaaa_definite(self):
        record = {"A": [NODE_IP], "AAAA": [WRONG6]}
        harness = ProbeHarness(providers={
            "cloudflare-dns.com": dict(record),
            "dns.google": dict(record)})
        out = harness.run()
        self.assertFalse(out["dot_ok"], out)
        self.assertFalse(out["dot_inconclusive"], out)
        self.assertIn("extra/wrong AAAA " + WRONG6,
                      out["dot_error"])
        self.assertIn(NODE_IP, out["dot_error"])
        self.assertNotIn(WRONG6, [c[0] for c in harness.calls])

    def test_unanimous_nxdomain_and_empty_definite(self):
        for record, needle in (
                ({"A": [], "AAAA": [], "rcode": 3}, "NXDOMAIN"),
                ({"A": [], "AAAA": []}, "no A/AAAA address")):
            harness = ProbeHarness(providers={
                "cloudflare-dns.com": dict(record),
                "dns.google": dict(record)})
            out = harness.run()
            self.assertFalse(out["dot_ok"], out)
            self.assertFalse(out["dot_inconclusive"], out)
            self.assertFalse(out["dot_network"], out)
            self.assertIn("public record mismatch",
                          out["dot_error"])
            self.assertIn(needle, out["dot_error"])
            self.assertIn(NODE_IP, out["dot_error"])

    def test_disagreement_is_inconclusive_not_ready(self):
        cases = [
            # One correct, one wrong.
            ({"A": [NODE_IP], "AAAA": []},
             {"A": [WRONG_IP], "AAAA": []}),
            # Both subsets, but not the exact same set.
            ({"A": [NODE_IP], "AAAA": []},
             {"A": [NODE_IP, PROVEN2], "AAAA": []}),
            # One NXDOMAIN, one correct.
            ({"A": [], "AAAA": [], "rcode": 3},
             {"A": [NODE_IP], "AAAA": []}),
            # Both wrong, different values.
            ({"A": [WRONG_IP], "AAAA": []},
             {"A": ["45.33.32.157"], "AAAA": []}),
        ]
        for cf, google in cases:
            harness = ProbeHarness(providers={
                "cloudflare-dns.com": cf, "dns.google": google})
            out = harness.run(proven_ips=[NODE_IP, PROVEN2])
            self.assertFalse(out["dot_ok"], out)
            self.assertFalse(out["doh_ok"], out)
            self.assertTrue(out["dot_inconclusive"], out)
            self.assertTrue(out["doh_inconclusive"], out)
            self.assertIn("two-provider quorum",
                          out["dot_error"])
            self.assertNotIn("; ", out["dot_error"])

    def test_provider_failure_is_inconclusive(self):
        refused = ConnectionRefusedError(111, "refused")
        # One provider unreachable: the other two form the
        # round-44 quorum and the verdict still lands.
        harness = ProbeHarness(failures={
            ("8.8.8.8", 443): refused,
            ("8.8.4.4", 443): refused})
        out = harness.run()
        self.assertTrue(out["dot_ok"], out)
        self.assertIn("dns.google lookup failed",
                      out["dot_error"])
        # All providers unreachable.
        harness = ProbeHarness(failures={
            (ip, 443): refused for ip in PINNED})
        out = harness.run()
        self.assertFalse(out["dot_ok"], out)
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertIn("cloudflare-dns.com lookup failed",
                      out["dot_error"])

    def test_question_mismatch_cap_and_http_fail(self):
        for tamper in ("wrong_id", "wrong_qname",
                       "wrong_qtype", "oversize", "http500"):
            harness = ProbeHarness(providers={
                "cloudflare-dns.com": {"A": [NODE_IP],
                                       "AAAA": []},
                "dns.google": {"A": [NODE_IP], "AAAA": [],
                               "tamper": tamper}})
            out = harness.run()
            self.assertFalse(out["dot_ok"], (tamper, out))
            self.assertTrue(out["dot_inconclusive"],
                            (tamper, out))

    def test_no_public_check_when_direct_leg_fails(self):
        # Round 46 (was round 43 definite): a silent
        # panel-to-node DoT failure with a healthy control
        # enters the public-record rescue; a quorum-verified
        # record makes it ok AND inconclusive with the
        # explicit warning, never a claimed outside dial.
        # Round 48: a definite refused is not rescued (see
        # round48 parity tests), so this uses a timeout.
        timeout = TimeoutError("timed out")
        harness = ProbeHarness(failures={
            (NODE_IP, 853): timeout, (NODE_IP, 8443): timeout})
        out = harness.run()
        self.assertTrue(out["dot_ok"], out)
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertTrue(out["doh_ok"], out)
        self.assertTrue(out["doh_inconclusive"], out)
        self.assertIn("panel-to-node", out["dot_error"])
        self.assertIn("not on a successful outside dial",
                      out["dot_error"])
        self.assertNotEqual(harness.provider_questions(), [])

    def test_no_public_check_without_split_horizon(self):
        harness = ProbeHarness(resolve_host=(NODE_IP,))
        out = harness.run()
        self.assertTrue(out["dot_ok"], out)
        self.assertTrue(out["doh_ok"], out)
        self.assertEqual(out["dot_error"], "")
        self.assertEqual(harness.provider_questions(), [])

    def test_secondary_empty_and_no_public_resolver(self):
        gw = ready_gateway(server_ip=NODE_IP,
                           last_reported_secondary_ip=PROVEN2,
                           guide_secondary="8.8.8.8")
        primary, secondary = panel.gateway_dns_pair(gw)
        self.assertEqual(primary, NODE_IP)
        self.assertEqual(secondary, "")
        guide = panel.gateway_guide(gw, now=NOW, lang="en")
        self.assertEqual(guide["secondary"], "")
        self.assertNotIn(guide["primary"],
                         panel.PUBLIC_RESOLVERS)


class ProvenPlumbingTest(unittest.TestCase):
    def test_maybe_probe_passes_full_proven_set(self):
        captured = {}
        done = threading.Event()

        def fake_probe(host, doh_port, dot_port,
                       override_url="", fallback_ip="",
                       proven_ips=None):
            captured["fallback_ip"] = fallback_ip
            captured["proven_ips"] = proven_ips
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
            "external_probe_checked_at": NOW - 61,
            "transports_hostname": HOSTNAME,
            "server_ip": INTERNAL_IP,
            "last_reported_ip": NODE_IP,
            "last_reported_secondary_ip": "",
            "guide_primary": WRONG_IP,
            "acme_domain": HOSTNAME}
        fields = {"transports": {"hostname": HOSTNAME,
                                 "cert_not_after": CERT_OK},
                  "server_ip": INTERNAL_IP,
                  "secondary_public_ip": PROVEN2,
                  "doh_port": 0, "dot_port": 0}
        app = types.SimpleNamespace(cfg={"db_path": ":memory:"})
        with mock.patch.object(
                panel, "_external_transport_probe", fake_probe):
            panel._maybe_external_transport_probe(
                app, gateway, fields, NOW)
            self.assertTrue(done.wait(5))
        self.assertEqual(captured["fallback_ip"], NODE_IP)
        # Typed guide value is never proven; the heartbeat
        # secondary is.
        self.assertEqual(captured["proven_ips"],
                         [NODE_IP, PROVEN2])

    def test_verdict_guard_covers_proven_set(self):
        client = make_client(self, now_fn=lambda: NOW)
        conn = sqlite3.connect(client.db_path)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute(
                "INSERT INTO gateways(id,name,server_ip,"
                "last_reported_ip,last_reported_secondary_ip,"
                "owner_reseller_id,acme_domain,acme_status,"
                "cert_not_after,doh_enabled,dot_enabled,"
                "doh_running,dot_running,transports_hostname,"
                "doh_port,dot_port,external_dot_probe_ok,"
                "external_doh_probe_ok,"
                "external_probe_checked_at,enabled,"
                "approval_status,created_at,updated_at) "
                "VALUES('gw1','gw1',?,'','','',?,"
                "'issued:' || ?,?,1,1,1,1,?,8443,853,0,0,?,"
                "1,'approved',?,?)",
                (NODE_IP, HOSTNAME, HOSTNAME, CERT_OK,
                 HOSTNAME, NOW - 100, NOW, NOW))
            conn.commit()
            snapshot = {
                "host": HOSTNAME, "doh_port": 8443,
                "dot_port": 853, "doh_enabled": 1,
                "dot_enabled": 1, "cert_not_after": CERT_OK,
                "enabled": 1, "approval_status": "approved",
                "acme_domain": HOSTNAME, "override_url": "",
                "transports_due": True,
                "fallback_ip": NODE_IP,
                "proven_ips": [NODE_IP, PROVEN2]}
            result = {
                "dot_ok": True, "doh_ok": True,
                "dot_error": "", "doh_error": "",
                "dot_inconclusive": False,
                "doh_inconclusive": False,
                "dot_network": False, "doh_network": False,
                "dot_skipped": False, "doh_skipped": False,
                "override_skipped": True}
            # PROVEN2 is not a proven column yet: the verdict
            # judged against it must not land.
            panel._write_external_probe_verdict(
                conn, "gw1", snapshot, result, NOW)
            conn.commit()
            row = dict(conn.execute(
                "SELECT * FROM gateways WHERE id='gw1'"
            ).fetchone())
            self.assertEqual(row["external_dot_probe_ok"], 0, row)
            self.assertEqual(
                row["external_probe_checked_at"], NOW - 100, row)
            conn.execute(
                "UPDATE gateways SET "
                "last_reported_secondary_ip=? WHERE id='gw1'",
                (PROVEN2,))
            conn.commit()
            panel._write_external_probe_verdict(
                conn, "gw1", snapshot, result, NOW)
            conn.commit()
            row = dict(conn.execute(
                "SELECT * FROM gateways WHERE id='gw1'"
            ).fetchone())
            self.assertEqual(row["external_dot_probe_ok"], 1, row)
            self.assertEqual(row["external_doh_probe_ok"], 1, row)
        finally:
            conn.close()


class GatewayConflictScopeTest(unittest.TestCase):
    def setUp(self):
        self.client = make_client(self, now_fn=lambda: NOW)
        conn = sqlite3.connect(self.client.db_path)
        try:
            for gid in ("gw1", "gw2"):
                conn.execute(
                    "INSERT INTO gateways(id,name,enabled,"
                    "approval_status,created_at,updated_at) "
                    "VALUES(?,?,1,'approved',?,?)",
                    (gid, gid, NOW, NOW))
            for node_id, gid in (("n1", "gw1"), ("n2", "gw1"),
                                 ("n3", "gw2")):
                conn.execute(
                    "INSERT INTO nodes(id,gateway_id,tenant_id,"
                    "name,created_at,updated_at) "
                    "VALUES(?,?,?, ?,?,?)",
                    (node_id, gid, node_id, node_id, NOW, NOW))
            for uid, node_id, ip in (
                    ("u1", "n1", "203.0.113.9"),
                    ("u2", "n2", ""), ("u3", "n3", "")):
                conn.execute(
                    "INSERT INTO node_users(id,node_id,username,"
                    "registered_ip,max_clients,created_at,"
                    "updated_at) VALUES(?,?,?,?,3,?,?)",
                    (uid, node_id, uid, ip, NOW, NOW))
            conn.commit()
        finally:
            conn.close()

    def conn(self):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def test_conflict_scope_is_gateway(self):
        conn = self.conn()
        try:
            # Same gateway, different logical node: conflict.
            self.assertEqual(
                panel.registered_ip_conflict(
                    conn, "gw1", ["203.0.113.9"],
                    exclude_user_id="u2"),
                "203.0.113.9")
            # Mapped spelling conflicts with the dotted form.
            self.assertEqual(
                panel.registered_ip_conflict(
                    conn, "gw1", ["::ffff:203.0.113.9"],
                    exclude_user_id="u2"),
                "203.0.113.9")
            # Different gateway: no conflict. Self: none.
            self.assertIsNone(panel.registered_ip_conflict(
                conn, "gw2", ["203.0.113.9"],
                exclude_user_id="u3"))
            self.assertIsNone(panel.registered_ip_conflict(
                conn, "gw1", ["203.0.113.9"],
                exclude_user_id="u1"))
            # Buyer path: u2 (other logical node, same
            # gateway) is blocked, u3 (other gateway) is not,
            # and the mapped form registers dotted.
            outcome, _ips, _u = panel.apply_registered_ip_change(
                conn, "u2", "::ffff:203.0.113.9", "register", NOW)
            conn.rollback()
            self.assertEqual(outcome, "conflict")
            outcome, ips, _u = panel.apply_registered_ip_change(
                conn, "u3", "::ffff:203.0.113.9", "register", NOW)
            conn.commit()
            self.assertEqual(outcome, "registered")
            self.assertEqual(ips, ["203.0.113.9"])
        finally:
            conn.close()

    def test_heartbeat_ip_sync_gateway_scope(self):
        conn = self.conn()
        try:
            conn.execute(
                "UPDATE gateways SET credential_hash=?,"
                "identity_public_key=?,instance_id='instance-1',"
                "config_version=1 WHERE id='gw1'",
                (panel.node_secret_hash("gw1-cred"),
                 node_public_key_hex()))
            conn.commit()
        finally:
            conn.close()
        # u2 lives on n2, u1 (holding 203.0.113.9) on n1 --
        # same gateway. The heartbeat report trying to move
        # u1's IP onto u2 drops it, keeps u2's own new IP.
        resp = self.client.post_json(
            "/api/node/heartbeat",
            {"gateway_id": "gw1", "instance_id": "instance-1",
             "applied_config_version": 1,
             "tenants": [{
                 "tenant_id": "n2",
                 "client_usage": [{
                     "id": "u2", "traffic_used_bytes": 10,
                     "allowed_ips": ["203.0.113.9",
                                     "203.0.113.10"]}]}]},
            headers={"Authorization": "Bearer gw1-cred"})
        self.assertEqual(resp["status"], 200, resp["body"])
        conn = self.conn()
        try:
            rows = {r["id"]: r["registered_ip"] for r in
                    conn.execute(
                        "SELECT id,registered_ip FROM node_users")}
        finally:
            conn.close()
        self.assertEqual(rows["u1"], "203.0.113.9")
        self.assertEqual(rows["u2"], "203.0.113.10")


class RestAndMiniappIpTest(unittest.TestCase):
    def test_rest_parse_ips_canonical_mapped(self):
        ips, error = panel._rest_parse_ips(
            ["::ffff:45.67.89.30", "::ffff:2d43:591e",
             "45.67.89.30"])
        self.assertEqual(error, "")
        self.assertEqual(ips, ["45.67.89.30"])
        ips, error = panel._rest_parse_ips(
            "::ffff:45.67.89.30/128")
        self.assertEqual((ips, error), (["45.67.89.30"], ""))
        ips, error = panel._rest_parse_ips(
            ["2001:4860:4860::8888", "203.0.113.9"])
        self.assertEqual(error, "")
        self.assertEqual(
            ips, ["2001:4860:4860::8888", "203.0.113.9"])

    def test_rest_parse_ips_rejects_private_loopback(self):
        for bad in ("10.0.0.1", "172.16.0.1", "192.168.1.1",
                    "127.0.0.1", "::1", "100.64.0.1",
                    "169.254.1.1", "fe80::1", "fd00::1",
                    "::ffff:10.0.0.1", "::ffff:127.0.0.1",
                    "::ffff:100.64.0.1", "0.0.0.0"):
            ips, error = panel._rest_parse_ips([bad])
            self.assertIsNone(ips, bad)
            self.assertIn("private or loopback", error, bad)
        ips, error = panel._rest_parse_ips(
            ["2001:4860:4860::8888%eth0"])
        self.assertIsNone(ips)
        self.assertIn("invalid IP", error)

    def test_miniapp_register_mapped_canonical(self):
        # Minimal mini-app setup (DnsSalesTest seed + session).
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name,
                    getattr(_ds.DnsSalesTest, name).__get__(self))
        _ds.DnsSalesTest.setUp(self)
        self.enable_main_sales()
        conn = self.conn()
        conn.execute(
            "INSERT INTO node_users(id,node_id,username,"
            "registered_ip,max_clients,enabled,reseller_id,"
            "telegram_user_id,reg_password_hash,created_at,"
            "updated_at) VALUES('sub42','node1','buyer42','',"
            "3,1,'','111',?,?,?)",
            (panel.node_secret_hash("reg-pass"),
             self.clock[0], self.clock[0]))
        conn.commit()
        conn.close()
        resp = self.client.post_json("/miniapp/api/auth", {
            "scope": "main",
            "init_data": init_data(
                "123:main-token", 111, clock=self.clock[0])})
        self.assertEqual(resp["status"], 200, resp["body"])
        body = json.loads(resp["body"])
        headers = {"Authorization": "Bearer " + body["session"],
                   "X-CSRF-Token": body["csrf"]}
        seq = [0]

        def api(action, payload):
            seq[0] += 1
            payload = dict(payload)
            payload["idempotency_key"] = "r42-%d" % seq[0]
            return self.client.post_json(
                "/miniapp/api/%s?scope=main" % action,
                payload, headers=headers)

        self.assertEqual(
            api("rules/accept", {})["status"], 200)
        resp = api("sub/register-ip", {
            "sub_id": "sub42", "password": "reg-pass",
            "manual_ip": "::ffff:45.67.89.30"})
        self.assertEqual(resp["status"], 200, resp["body"])
        data = json.loads(resp["body"])
        self.assertEqual(data["registered_ips"],
                         ["45.67.89.30"])
        self.assertNotIn("::ffff", data["message"])
        rows = self.db(
            "SELECT registered_ip FROM node_users "
            "WHERE id='sub42'")
        self.assertEqual(rows[0]["registered_ip"],
                         "45.67.89.30")
        # Round 67: manual CGNAT is accepted exactly like
        # detected CGNAT (canonicalised from mapped form).
        resp = api("sub/register-ip", {
            "sub_id": "sub42", "password": "reg-pass",
            "manual_ip": "::ffff:100.64.0.1"})
        self.assertEqual(resp["status"], 200, resp["body"])
        rows = self.db(
            "SELECT registered_ip FROM node_users "
            "WHERE id='sub42'")
        self.assertIn("100.64.0.1", rows[0]["registered_ip"])


if __name__ == "__main__":
    unittest.main()
