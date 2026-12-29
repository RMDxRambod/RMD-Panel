# -*- coding: utf-8 -*-
"""Round 34: panel-to-node external probe path (live 1.0.88).

Live: panel + Turkey node both 1.0.88, node online/serving,
valid cert, single DNS + IP registration healthy, outside
check-host connected to 853/8443 and a real DoH query returned
200, and the panel had shown both transports ready at times --
then both fell not-ready. DoT showed the host split resolver
(10.10.34.35 for dns.my-dns.cc.cd) and the DoH probe on the
node IP (206.1.98.26:8443) failed.

Root causes pinned here:
1. A node-leg transport failure with a fully healthy same-port
   control read inconclusive in round 34; round 36 reversed
   that (live: "DoH ready" over a customer-refused 8443 --
   the node's internal probe hairpins past the provider
   firewall, so it cannot rescue the verdict). It is now a
   definite, network-class not-ready (hysteresis absorbs a
   transient) and the admin diagnosis names the panel-to-node
   path / provider firewall + exact next steps. Inconclusive
   remains only when this panel cannot verify (control also
   fails, split-horizon with no fallback, local egress block,
   custom port); ready then rests on the node's fresh
   internal probe with an explicit fa/en warning, never a
   claimed outside success. Definite answers (TLS/cert,
   deadline, control answering with a definite error) stay
   definite.
2. A split-horizon private answer with no verified fallback
   was a definite refusal, contradicting its own "NOT proven
   broken" text. Now inconclusive, still never dialled.
3. The split-horizon fallback only looked at the server_ip
   column, while the DNS pair treats last_reported_ip /
   secondary as proven -- a healthy single-DNS node could have
   no fallback. The verdict-write guard likewise only accepted
   the fallback in server_ip and silently discarded verdicts
   probed via last_reported_ip.
4. The fallback note was keyed only by hostname, leaking the
   DoT split note into a healthy DoH leg and vice versa.

Run from panel-host/:
  python3 -m unittest tests.test_round34_external_probe_regressions -v
"""
import http.client
import os
import socket
import sqlite3
import ssl
import sys
import threading
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_panel_host import make_client  # noqa: E402
from test_private_dns_1069 import CERT_OK, NOW, ready_gateway  # noqa: E402

HOSTNAME = "dns.my-dns.cc.cd"
NODE_IP = "206.1.98.26"
INTERNAL_IP = "10.10.34.35"
CONTROL_DOT_IP = "8.8.4.4"
CONTROL_DOH_IP = "1.1.1.1"


def _addrinfo(*ips):
    return [(socket.AF_INET, socket.SOCK_STREAM,
             socket.IPPROTO_TCP, "", (ip, 0)) for ip in ips]


class _FakeTLS:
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


class _FakeRaw:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def shutdown(self, how):
        pass

    def close(self):
        pass


class _FakeResp:
    status = 200

    def read(self, size):
        return b"\x12\x34" + b"\x00" * 10


class _FakeConn:
    def __init__(self, host, port, timeout=None):
        self.sock = None

    def request(self, method, path, headers=None):
        pass

    def getresponse(self):
        return _FakeResp()

    def close(self):
        pass


class ProbeHarness:
    """Node/control legs succeed unless a failure is mapped.

    failures: {(ip, port): exception} raised by
    create_connection, or {("tls", ip, port): exception}
    raised by wrap_socket. resolve: {name: (ips...)} or a
    callable(name, call_index_for_name) -> (ips...).
    """

    def __init__(self, failures=None, resolve=None):
        self.failures = failures or {}
        self.resolve = resolve or {
            HOSTNAME: (NODE_IP,),
            "dns.google": (CONTROL_DOT_IP,),
            "cloudflare-dns.com": (CONTROL_DOH_IP,),
        }
        self.calls = []
        self.resolve_counts = {}

    def run(self, doh_port=8443, dot_port=853, **kwargs):
        harness = self

        def fake_getaddrinfo(name, *args, **kw):
            index = harness.resolve_counts.get(name, 0)
            harness.resolve_counts[name] = index + 1
            if callable(harness.resolve):
                return _addrinfo(
                    *harness.resolve(name, index))
            return _addrinfo(*harness.resolve[name])

        def fake_connect(address, timeout=None):
            harness.calls.append(address)
            exc = harness.failures.get(address)
            if exc is not None:
                raise exc
            return _FakeRaw()

        class FakeCtx:
            def __init__(self):
                self._sni = None

            def set_alpn_protocols(self, protos):
                pass

            def wrap_socket(self, raw, server_hostname=None):
                # The dialled address is the last connect call.
                ip, port = harness.calls[-1]
                exc = harness.failures.get(("tls", ip, port))
                if exc is not None:
                    raise exc
                return _FakeTLS()

        with mock.patch("socket.getaddrinfo",
                        side_effect=fake_getaddrinfo), \
                mock.patch("socket.create_connection",
                           side_effect=fake_connect), \
                mock.patch("ssl.create_default_context",
                           side_effect=lambda: FakeCtx()), \
                mock.patch.object(http.client, "HTTPConnection",
                                  _FakeConn):
            return panel._external_transport_probe(
                HOSTNAME, doh_port, dot_port, **kwargs)


def _split_resolve(name, index):
    if name == HOSTNAME:
        return (INTERNAL_IP,)
    return {  # controls resolve publicly
        "dns.google": (CONTROL_DOT_IP,),
        "cloudflare-dns.com": (CONTROL_DOH_IP,),
    }[name]


class PanelToNodePathTest(unittest.TestCase):
    def test_path_failure_control_healthy_is_definite(self):
        # Live shape: split resolver, fallback dialled at the
        # verified node IP, that leg refused/timed out, the
        # same-port controls fully succeed. Round 46: this
        # panel-to-node failure enters the public-record
        # rescue; here the providers answer invalid, so the
        # record is unverifiable and the leg stays not-ready
        # inconclusive (verified/wrong records are pinned in
        # round 46).
        for exc in (ConnectionRefusedError(111, "refused"),
                    TimeoutError("timed out")):
            harness = ProbeHarness(
                failures={(NODE_IP, 853): exc,
                          (NODE_IP, 8443): exc},
                resolve=_split_resolve)
            out = harness.run(fallback_ip=NODE_IP)
            self.assertFalse(out["dot_ok"], out)
            self.assertFalse(out["doh_ok"], out)
            # Round 48: refused beside a healthy control (and
            # on custom 8443) is definite; only the silent
            # timeout shape is rescue-eligible inconclusive.
            refused_case = isinstance(
                exc, ConnectionRefusedError)
            self.assertEqual(out["dot_inconclusive"],
                             not refused_case, out)
            self.assertEqual(out["doh_inconclusive"],
                             not refused_case, out)
            self.assertTrue(out["dot_network"], out)
            self.assertTrue(out["doh_network"], out)
            # Controls really ran on the same ports and passed.
            self.assertIn((CONTROL_DOT_IP, 853), harness.calls)
            self.assertNotIn((CONTROL_DOH_IP, 8443), harness.calls)
            self.assertNotIn(INTERNAL_IP,
                             [c[0] for c in harness.calls])
            for error in (out["dot_error"],):
                self.assertIn("via " + NODE_IP, error)
                self.assertIn("split-horizon", error)
                self.assertIn("panel-to-node", error)
                self.assertIn("provider firewall", error)
                self.assertIn("not proven ready for customers",
                              error)
                self.assertIn("Next steps:", error)
                self.assertIn("outside this host", error)
                if refused_case:
                    self.assertIn("does not rescue", error)
                    self.assertNotIn("two-provider quorum",
                                     error)
                else:
                    self.assertIn("قابل راستی‌آزمایی نیست",
                                  error)
                    self.assertIn("inconclusive", error)
                    self.assertIn("two-provider quorum",
                                  error)
                # No "; " inside a leg: gateway_guide splits
                # the combined error on it per transport.
                self.assertNotIn("; ", error)

    def test_path_failure_without_split_also_definite(self):
        harness = ProbeHarness(failures={
            (NODE_IP, 853): TimeoutError("timed out"),
            (NODE_IP, 8443): TimeoutError("timed out")})
        out = harness.run(fallback_ip=NODE_IP)
        # Round 46: rescue-eligible, record unverifiable
        # here, so not-ready inconclusive.
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertTrue(out["doh_inconclusive"], out)
        self.assertTrue(out["dot_network"], out)
        self.assertTrue(out["doh_network"], out)
        self.assertIn("inconclusive", out["doh_error"])
        self.assertNotIn("split-horizon", out["doh_error"])

    def test_doh_443_fallback_and_path_definite(self):
        harness = ProbeHarness(
            failures={(NODE_IP, 443):
                      ConnectionRefusedError(111, "refused")},
            resolve=_split_resolve)
        out = harness.run(doh_port=443, dot_port=0,
                          fallback_ip=NODE_IP)
        self.assertIn((NODE_IP, 443), harness.calls)
        self.assertIn((CONTROL_DOH_IP, 443), harness.calls)
        # Round 48: a definite refused on DoH 443 beside a
        # healthy control is definite not-ready and is not
        # rescued by the public record.
        self.assertFalse(out["doh_inconclusive"], out)
        self.assertIn("does not rescue", out["doh_error"])
        self.assertFalse(out["doh_ok"], out)
        self.assertTrue(out["doh_network"], out)
        self.assertIn("split-horizon", out["doh_error"])
        self.assertIn("panel-to-node", out["doh_error"])

    def test_definite_answers_stay_definite(self):
        cert = ssl.SSLCertVerificationError(
            "certificate verify failed")
        harness = ProbeHarness(failures={
            ("tls", NODE_IP, 853): cert,
            ("tls", NODE_IP, 8443): cert})
        out = harness.run(fallback_ip=NODE_IP)
        self.assertFalse(out["dot_inconclusive"], out)
        self.assertFalse(out["doh_inconclusive"], out)
        self.assertFalse(out["dot_network"], out)
        self.assertIn("certificate verify failed",
                      out["dot_error"])
        # No control is even needed for a definite answer.
        self.assertNotIn((CONTROL_DOT_IP, 853), harness.calls)

    def test_control_definite_error_keeps_node_definite(self):
        cert = ssl.SSLCertVerificationError(
            "certificate verify failed")
        harness = ProbeHarness(failures={
            (NODE_IP, 853): TimeoutError("timed out"),
            (NODE_IP, 8443): TimeoutError("timed out"),
            ("tls", CONTROL_DOT_IP, 853): cert,
            ("tls", CONTROL_DOH_IP, 8443): cert})
        out = harness.run(fallback_ip=NODE_IP)
        self.assertFalse(out["dot_inconclusive"], out)
        self.assertTrue(out["doh_inconclusive"], out)
        self.assertIn("definite error", out["dot_error"])

    def test_deadline_never_path_inconclusive(self):
        # Round 46: a pure leg deadline from a hung candidate
        # (connect phase, SYN-drop) IS inconclusive and
        # rescue-eligible; the record is unverifiable here,
        # so it stays not-ready. (A trickling peer after
        # connect stays definite -- round 30.)
        deadline = OSError("external probe deadline exceeded")
        harness = ProbeHarness(failures={
            (NODE_IP, 853): deadline,
            (NODE_IP, 8443): deadline})
        out = harness.run(fallback_ip=NODE_IP)
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertTrue(out["doh_inconclusive"], out)
        self.assertFalse(out["dot_ok"], out)
        self.assertTrue(out["dot_network"], out)
        self.assertNotIn((CONTROL_DOT_IP, 853), harness.calls)

    def test_split_without_fallback_inconclusive_no_dial(self):
        harness = ProbeHarness(resolve=_split_resolve)
        out = harness.run()
        self.assertEqual(harness.calls, [])
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertTrue(out["doh_inconclusive"], out)
        self.assertTrue(out["dot_network"], out)
        for error in (out["dot_error"], out["doh_error"]):
            self.assertIn(INTERNAL_IP, error)
            self.assertIn("split-horizon", error)
            self.assertIn("NOT proven", error)
            self.assertIn("Next step:", error)
            self.assertNotIn("; ", error)


class PerLegNoteTest(unittest.TestCase):
    def test_dot_split_note_does_not_leak_into_healthy_doh(self):
        def resolve(name, index):
            if name == HOSTNAME:
                # DoT leg: split. DoH leg: public answer.
                return (INTERNAL_IP,) if index == 0 \
                    else (NODE_IP,)
            return _split_resolve(name, index)

        harness = ProbeHarness(
            failures={(NODE_IP, 853):
                      ConnectionRefusedError(111, "refused")},
            resolve=resolve)
        out = harness.run(fallback_ip=NODE_IP)
        self.assertIn("split-horizon", out["dot_error"])
        # Round 48: refused beside a healthy control is
        # definite not-ready, never rescued.
        self.assertFalse(out["dot_inconclusive"], out)
        self.assertIn("does not rescue", out["dot_error"])
        self.assertTrue(out["dot_network"], out)
        self.assertTrue(out["doh_ok"], out)
        self.assertEqual(out["doh_error"], "", out)

    def test_doh_split_note_does_not_leak_into_healthy_dot(self):
        def resolve(name, index):
            if name == HOSTNAME:
                return (NODE_IP,) if index == 0 \
                    else (INTERNAL_IP,)
            return _split_resolve(name, index)

        harness = ProbeHarness(
            failures={(NODE_IP, 8443):
                      TimeoutError("timed out")},
            resolve=resolve)
        out = harness.run(fallback_ip=NODE_IP)
        self.assertTrue(out["dot_ok"], out)
        self.assertEqual(out["dot_error"], "", out)
        self.assertIn("split-horizon", out["doh_error"])
        self.assertTrue(out["doh_inconclusive"], out)
        self.assertTrue(out["doh_network"], out)


class ReadyOnInternalProbeTest(unittest.TestCase):
    def _path_error(self):
        # Round 36: inconclusive only when this panel cannot
        # verify -- here the same-port controls fail too
        # (panel egress blocked), so ready may rest on the
        # node's fresh internal probe with a warning. A
        # healthy control + refusing node leg is definite
        # not-ready and never reaches this class.
        harness = ProbeHarness(
            failures={(NODE_IP, 853):
                      ConnectionRefusedError(111, "refused"),
                      (NODE_IP, 8443):
                      TimeoutError("timed out"),
                      (CONTROL_DOT_IP, 853):
                      ConnectionRefusedError(111, "refused"),
                      (CONTROL_DOH_IP, 8443):
                      TimeoutError("timed out")},
            resolve=_split_resolve)
        out = harness.run(fallback_ip=NODE_IP)
        assert out["dot_inconclusive"] and out["doh_inconclusive"]
        return "; ".join((out["dot_error"], out["doh_error"]))

    def _gateway(self, **overrides):
        values = {
            "acme_domain": HOSTNAME,
            "acme_status": "issued:" + HOSTNAME,
            "server_ip": NODE_IP,
            "external_dot_probe_ok": 0,
            "external_doh_probe_ok": 0,
            "external_dot_inconclusive": 1,
            "external_doh_inconclusive": 1,
            "external_probe_error": self._path_error(),
        }
        values.update(overrides)
        return ready_gateway(**values)

    def test_ready_with_explicit_warning_fa_and_en(self):
        for lang, warning in (
                ("fa", "هشدار"),
                ("en", "Warning")):
            guide = panel.gateway_guide(
                self._gateway(), now=NOW, lang=lang)
            # Round 40: inconclusive is unverified, not ready.
            self.assertFalse(guide["dot_ready"], guide)
            self.assertFalse(guide["doh_ready"], guide)
            self.assertEqual(guide["private_dns_hostname"], "")
            self.assertEqual(
                guide["private_dns_hostname_configured"], HOSTNAME)
            self.assertTrue(guide["private_dns_hostname_unverified"])
            self.assertEqual(guide["doh_url"], "")
            self.assertTrue(guide["doh_url_configured"].endswith(
                ":8443/dns-query"), guide)
            self.assertTrue(guide["dot_inconclusive"], guide)
            self.assertTrue(guide["doh_inconclusive"], guide)
            for status in (guide["private_dns_status"],
                           guide["doh_status"]):
                # Explicit warning in the panel/sub guide...
                self.assertIn(warning, status)
                # ...but no raw probe text or addresses for
                # a buyer/subscription reader.
                self.assertNotIn(NODE_IP, status)
                self.assertNotIn(INTERNAL_IP, status)
                self.assertNotIn("split-horizon", status)
        # The admin sees the precise diagnosis + next step,
        # each transport only its own leg.
        admin = panel.gateway_guide(
            self._gateway(), now=NOW, lang="fa",
            admin_detail=True)
        self.assertIn("control DoT probe also failed",
                      admin["private_dns_status"])
        self.assertIn(INTERNAL_IP, admin["private_dns_status"])
        self.assertIn("853", admin["private_dns_status"])
        self.assertIn("8443", admin["doh_status"])
        self.assertNotIn("8443: refused",
                         admin["private_dns_status"])

    def test_no_ready_without_fresh_internal_probe(self):
        # Inconclusive external verdict alone never mints
        # ready: the node's own probe must be fresh + ok.
        for overrides in (
                {"probe_checked_at": NOW - 1000},
                {"dot_probe_ok": 0},
                {"doh_probe_ok": 0},
                {"external_probe_checked_at": NOW - 1000}):
            guide = panel.gateway_guide(
                self._gateway(**overrides), now=NOW, lang="fa")
            if "doh_probe_ok" in overrides:
                self.assertFalse(guide["doh_ready"], overrides)
            else:
                self.assertFalse(guide["dot_ready"], overrides)
                self.assertEqual(
                    guide["private_dns_hostname"], "",
                    overrides)
                if "external_probe_checked_at" in overrides:
                    # Round 37: configured hostname is shown
                    # unverified, never as ready.
                    self.assertNotEqual(
                        guide["private_dns_hostname_configured"],
                        "", overrides)
                    self.assertTrue(
                        guide["private_dns_hostname_unverified"],
                        overrides)


class FallbackSourceTest(unittest.TestCase):
    def _capture_fallback(self, gateway, fields):
        captured = {}
        done = threading.Event()

        def fake_probe(host, doh_port, dot_port,
                       override_url="", fallback_ip="", proven_ips=None):
            captured["fallback_ip"] = fallback_ip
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

        app = types.SimpleNamespace(cfg={"db_path": ":memory:"})
        with mock.patch.object(
                panel, "_external_transport_probe", fake_probe):
            panel._maybe_external_transport_probe(
                app, gateway, fields, NOW)
            self.assertTrue(done.wait(5))
        return captured["fallback_ip"]

    def _gateway(self, **overrides):
        gateway = {
            "id": "gw1", "approval_status": "approved",
            "enabled": 1, "dot_enabled": 1, "doh_enabled": 1,
            "guide_doh_url": "", "cert_not_after": CERT_OK,
            "doh_port": 8443, "dot_port": 853,
            "external_probe_checked_at": NOW - 61,
            "transports_hostname": HOSTNAME,
            "server_ip": INTERNAL_IP,
            "last_reported_ip": "",
            "last_reported_secondary_ip": "",
            "acme_domain": HOSTNAME}
        gateway.update(overrides)
        return gateway

    def _fields(self, **overrides):
        fields = {"transports": {"hostname": HOSTNAME,
                                 "cert_not_after": CERT_OK},
                  "server_ip": INTERNAL_IP,
                  "secondary_public_ip": "",
                  "doh_port": 0, "dot_port": 0}
        fields.update(overrides)
        return fields

    def test_fallback_from_last_reported_ip(self):
        # server_ip holds the private bind, the proven public
        # address is in last_reported_ip (the DNS pair already
        # delivers it as the healthy single DNS).
        self.assertEqual(
            self._capture_fallback(
                self._gateway(last_reported_ip=NODE_IP),
                self._fields()),
            NODE_IP)

    def test_fallback_from_secondary_addresses(self):
        self.assertEqual(
            self._capture_fallback(
                self._gateway(
                    last_reported_secondary_ip=NODE_IP),
                self._fields()),
            NODE_IP)
        self.assertEqual(
            self._capture_fallback(
                self._gateway(),
                self._fields(secondary_public_ip=NODE_IP)),
            NODE_IP)

    def test_typed_guide_value_is_not_a_fallback(self):
        gateway = self._gateway(guide_public_ip=NODE_IP,
                                guide_primary=NODE_IP)
        self.assertEqual(
            self._capture_fallback(gateway, self._fields()), "")


class VerdictGuardTest(unittest.TestCase):
    def setUp(self):
        self.client = make_client(self, now_fn=lambda: NOW)

    def test_verdict_lands_via_last_reported_fallback(self):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute(
                "INSERT INTO gateways(id,name,server_ip,"
                "last_reported_ip,owner_reseller_id,"
                "acme_domain,acme_status,cert_not_after,"
                "doh_enabled,dot_enabled,doh_running,"
                "dot_running,transports_hostname,doh_port,"
                "dot_port,external_dot_probe_ok,"
                "external_doh_probe_ok,"
                "external_probe_checked_at,enabled,"
                "approval_status,created_at,updated_at) "
                "VALUES('gw1','gw1',?,?,'',?,"
                "'issued:' || ?,?,1,1,1,1,?,8443,853,1,1,?,"
                "1,'approved',?,?)",
                (INTERNAL_IP, NODE_IP, HOSTNAME, HOSTNAME,
                 CERT_OK, HOSTNAME, NOW - 100, NOW, NOW))
            conn.commit()
            snapshot = {
                "host": HOSTNAME, "doh_port": 8443,
                "dot_port": 853, "doh_enabled": 1,
                "dot_enabled": 1, "cert_not_after": CERT_OK,
                "enabled": 1, "approval_status": "approved",
                "acme_domain": HOSTNAME, "override_url": "",
                "transports_due": True,
                "fallback_ip": NODE_IP}
            result = {
                "dot_ok": False, "doh_ok": False,
                "dot_error": ("external DoT control probe "
                              "also failed " + "x" * 700
                              + " Next step: dot"),
                "doh_error": ("external DoH control probe "
                              "also failed " + "y" * 700
                              + " Next step: doh"),
                "dot_inconclusive": True,
                "doh_inconclusive": True,
                "dot_network": True, "doh_network": True,
                "dot_skipped": False, "doh_skipped": False,
                "override_skipped": True}
            panel._write_external_probe_verdict(
                conn, "gw1", snapshot, result, NOW)
            conn.commit()
            row = dict(conn.execute(
                "SELECT * FROM gateways WHERE id='gw1'"
            ).fetchone())
        finally:
            conn.close()
        # The old server_ip-only guard discarded this verdict
        # forever (stale error + stale checked_at).
        self.assertEqual(row["external_dot_inconclusive"], 1,
                         row)
        self.assertEqual(row["external_doh_inconclusive"], 1,
                         row)
        self.assertEqual(row["external_dot_probe_ok"], 0, row)
        # checked_at is stamped with real wall-clock time by
        # the verdict writer, not the fake NOW: it must have
        # moved off the seeded value.
        self.assertNotEqual(row["external_probe_checked_at"],
                            NOW - 100, row)
        self.assertIn("control probe also failed",
                      row["external_probe_error"], row)
        # Per-leg cap: the DoH diagnosis is not cut off by
        # the combined length (round 34).
        self.assertIn("Next step: dot",
                      row["external_probe_error"], row)
        self.assertIn("Next step: doh",
                      row["external_probe_error"], row)


if __name__ == "__main__":
    unittest.main()
