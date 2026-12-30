# -*- coding: utf-8 -*-
"""Round 29 host regressions.

Hysteresis on the external verdict, 420s probe freshness,
per-leg probe budgets, standard-port-only controls with
explicit inconclusive on custom ports, definite-error-wins
aggregation, enabled-only probing, snapshot guards, a really
probed manual DoH override, honest stale status text,
non-public resolve ranges, registered-IP limits, the frozen
reseller install command, and the inconclusive warning in
the DNS test result.
"""
import http.client
import os
import socket
import sqlite3
import ssl
import sys
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_panel_host import login, make_client  # noqa: E402

NOW = 1_800_000_000
CERT_OK = 1_900_000_000
HOSTNAME = "dns.node.example.com"
OVERRIDE = "https://doh.manual.example.net:9443/custom/path"


def _addrinfo(*ips):
    return [(socket.AF_INET6 if ":" in ip else socket.AF_INET,
             socket.SOCK_STREAM, socket.IPPROTO_TCP, "",
             (ip, 0)) for ip in ips]


def ready_gateway(**overrides):
    gw = {
        "domain": "", "server_ip": "203.0.113.5",
        "last_reported_ip": "", "guide_primary": "",
        "guide_secondary": "", "guide_doh_url": "",
        "guide_public_ip": "", "owner_reseller_id": "",
        "acme_domain": HOSTNAME, "acme_email": "ops@example.com",
        "acme_status": "issued:" + HOSTNAME,
        "cert_not_after": CERT_OK,
        "doh_enabled": 1, "dot_enabled": 1,
        "doh_running": 1, "dot_running": 1,
        "doh_probe_ok": 1, "dot_probe_ok": 1,
        "probe_checked_at": NOW, "probe_error": "",
        "external_doh_probe_ok": 1, "external_dot_probe_ok": 1,
        "external_probe_checked_at": NOW,
        "external_probe_error": "",
        "enabled": 1, "approval_status": "approved",
        "last_heartbeat_at": NOW,
        "last_health_status": "serving", "last_error": "",
    }
    gw.update(overrides)
    return gw


class ProbeUnitTest(unittest.TestCase):
    def _probe(self, failures, doh_port=8443, dot_port=853,
               ips=None, **kwargs):
        """failures: {ip: exception} for create_connection."""
        calls = []
        ips = ips or {HOSTNAME: ("8.8.8.8",),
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
                HOSTNAME, doh_port, dot_port, **kwargs)
        return out, calls

    def test_custom_ports_inconclusive_no_control(self):
        # Silent failure: inconclusive, no control. Round 48:
        # a definite refused here is definite (parity tests).
        timeout = TimeoutError("timed out")
        out, calls = self._probe(
            {"8.8.8.8": timeout}, doh_port=9443, dot_port=8853)
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertTrue(out["doh_inconclusive"], out)
        self.assertTrue(out["dot_network"])
        self.assertTrue(out["doh_network"])
        self.assertIn("از این پنل قابل راستی‌آزمایی نیست",
                      out["dot_error"])
        self.assertIn("از این پنل قابل راستی‌آزمایی نیست",
                      out["doh_error"])
        self.assertNotIn("egress", out["dot_error"])
        self.assertNotIn("outbound", out["dot_error"])
        # No control probe at all for custom ports.
        self.assertEqual(calls, [("8.8.8.8", 8853),
                                 ("8.8.8.8", 9443)])

    def test_control_dot_only_on_853(self):
        refused = ConnectionRefusedError(111, "refused")
        out, calls = self._probe(
            {"8.8.8.8": refused, "8.8.4.4": refused,
             "1.1.1.1": refused})
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertIn(("8.8.4.4", 853), calls)
        self.assertNotIn(("1.1.1.1", 8443), calls)

    def test_deadline_never_inconclusive(self):
        # Round 46: a pure leg/control deadline from a hung
        # candidate (SYN-drop egress filter) is inconclusive
        # and rescue-eligible; without a proven IP the rescue
        # cannot mint ready, so ok stays False.
        deadline = OSError("external probe deadline exceeded")
        out, _calls = self._probe({"8.8.8.8": deadline})
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertTrue(out["doh_inconclusive"], out)
        self.assertFalse(out["dot_ok"], out)
        self.assertFalse(out["doh_ok"], out)
        self.assertTrue(out["dot_network"])
        refused = ConnectionRefusedError(111, "refused")
        out, _calls = self._probe(
            {"8.8.8.8": refused, "8.8.4.4": deadline,
             "1.1.1.1": deadline})
        # Round 52: DoT 853 refused + inconclusive control is
        # rescue-eligible (panel cannot verify), but without a
        # proven IP the rescue cannot mint ready. DoH 8443
        # refused: definite.
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertFalse(out["doh_inconclusive"], out)
        self.assertIn("public A/AAAA record", out["dot_error"])
        self.assertFalse(out["dot_ok"], out)
        self.assertFalse(out["doh_ok"], out)

    def test_definite_error_wins_aggregation_any_order(self):
        refused = ConnectionRefusedError(111, "refused")
        cert = ssl.SSLCertVerificationError("certificate bad")
        for order in (("8.8.8.8", "8.8.4.4"),
                      ("8.8.4.4", "8.8.8.8")):
            ips = {HOSTNAME: order}
            failures = {"8.8.8.8": refused, "8.8.4.4": cert}
            out, _calls = self._probe(
                failures, doh_port=0, ips=ips)
            self.assertIn("certificate bad", out["dot_error"],
                          order)
            self.assertFalse(out["dot_network"], order)
            self.assertFalse(out["dot_inconclusive"], order)

    def test_port_zero_skips_transport(self):
        out, calls = self._probe({}, doh_port=0, dot_port=0)
        self.assertTrue(out["dot_skipped"])
        self.assertTrue(out["doh_skipped"])
        self.assertEqual(out["dot_error"], "")
        self.assertEqual(calls, [])

    def test_resolve_refuses_nonpublic_ranges(self):
        for ip in ("fec0::1", "64:ff9b::808:808",
                   "64:ff9b:1::1", "2001::1", "2002:808:808::1"):
            out, calls = self._probe(
                {}, doh_port=0, ips={HOSTNAME: (ip,)})
            self.assertIn("refusing non-public", out["dot_error"],
                          ip)
            self.assertFalse(out["dot_network"], ip)
            self.assertFalse(out["dot_inconclusive"], ip)
            self.assertEqual(calls, [], ip)
        # Round 34: a private split-horizon answer with no
        # verified fallback is still never dialled, but it is
        # the panel resolver's internal view -- inconclusive
        # (network-class), not a definite node failure.
        out, calls = self._probe(
            {}, doh_port=0, ips={HOSTNAME: ("10.0.0.1",)})
        self.assertIn("refusing non-public", out["dot_error"])
        self.assertIn("split-horizon", out["dot_error"])
        self.assertTrue(out["dot_network"], out)
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertEqual(calls, [])

    def test_override_probed_own_host_port_path(self):
        seen = {}

        class FakeTLS:
            def settimeout(self, value):
                pass

        class FakeCtx:
            def set_alpn_protocols(self, protos):
                pass

            def wrap_socket(self, raw, server_hostname=None):
                seen["sni"] = server_hostname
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
                seen["path"] = path
                seen["headers"] = headers

            def getresponse(self):
                return FakeResp()

            def close(self):
                pass

        def fake_getaddrinfo(name, *args, **kw):
            return _addrinfo("9.9.9.9")

        def fake_connect(address, timeout=None):
            seen["dial"] = address
            return object()

        with mock.patch("socket.getaddrinfo",
                        side_effect=fake_getaddrinfo), \
                mock.patch("socket.create_connection",
                           side_effect=fake_connect), \
                mock.patch("ssl.create_default_context",
                           return_value=FakeCtx()), \
                mock.patch.object(http.client, "HTTPConnection",
                                  FakeConn):
            out = panel._external_transport_probe(
                HOSTNAME, 0, 0, override_url=OVERRIDE)
        self.assertTrue(out["override_ok"], out)
        self.assertEqual(seen["dial"], ("9.9.9.9", 9443))
        self.assertEqual(seen["sni"], "doh.manual.example.net")
        self.assertTrue(
            seen["path"].startswith("/custom/path?dns="),
            seen["path"])

    def test_override_private_resolve_refused(self):
        out, calls = self._probe(
            {}, doh_port=0, dot_port=0,
            ips={"doh.manual.example.net": ("192.168.1.5",)},
            override_url=OVERRIDE)
        self.assertFalse(out["override_ok"])
        self.assertIn("refusing non-public",
                      out["override_error"])
        self.assertEqual(calls, [])


class GuideTest(unittest.TestCase):
    def guide(self, **overrides):
        return panel.gateway_guide(
            ready_gateway(**overrides), now=NOW, lang="fa")

    def test_freshness_420_future_300(self):
        guide = self.guide(probe_checked_at=NOW - 400,
                           external_probe_checked_at=NOW - 400)
        self.assertTrue(guide["dot_ready"], guide)
        self.assertTrue(guide["doh_ready"], guide)
        guide = self.guide(probe_checked_at=NOW - 421,
                           external_probe_checked_at=NOW - 421)
        self.assertFalse(guide["dot_ready"])
        guide = self.guide(
            external_probe_checked_at=NOW + 301)
        self.assertFalse(guide["dot_ready"])
        guide = self.guide(probe_checked_at=NOW + 301)
        self.assertFalse(guide["dot_ready"])

    def test_stale_only_waiting_no_firewall_blame(self):
        guide = self.guide(probe_checked_at=NOW - 1000,
                           external_probe_checked_at=NOW - 1000)
        self.assertIn("در انتظار تست اتصال",
                      guide["private_dns_status"])
        self.assertNotIn("فایروال", guide["private_dns_status"])
        self.assertIn("در انتظار تست اتصال",
                      guide["doh_status"])
        # Serving is reported before any probe complaint.
        guide = self.guide(last_heartbeat_at=NOW - 100000,
                           probe_checked_at=NOW - 1000,
                           external_probe_checked_at=NOW - 1000,
                           external_probe_error=(
                               "external DoT %s:853: refused"
                               % HOSTNAME))
        self.assertIn("آفلاین", guide["private_dns_status"])
        self.assertNotIn("فایروال", guide["private_dns_status"])

    def test_override_only_when_fresh_probe_ok(self):
        derived = "https://%s:8443/dns-query" % HOSTNAME
        # Untested override: withheld, and (round 31) it does
        # not suppress the healthy derived URL; the admin
        # status still says the manual address is untested.
        guide = self.guide(guide_doh_url=OVERRIDE)
        self.assertEqual(guide["doh_url"], derived)
        self.assertFalse(guide["doh_url_is_override"])
        guide = panel.gateway_guide(
            ready_gateway(guide_doh_url=OVERRIDE),
            now=NOW, lang="fa", admin_detail=True)
        self.assertIn("تست نشده", guide["doh_status"])
        # Fresh successful probe of exactly this URL: given.
        guide = self.guide(
            guide_doh_url=OVERRIDE, doh_override_probe_ok=1,
            doh_override_checked_at=NOW - 400,
            doh_override_url=OVERRIDE)
        self.assertEqual(guide["doh_url"], OVERRIDE)
        self.assertTrue(guide["doh_url_is_override"])
        # Stale probe / different URL / failed probe: the
        # override is withheld, the derived URL delivers.
        for overrides in (
                {"doh_override_checked_at": NOW - 421},
                {"doh_override_url": OVERRIDE + "x"},
                {"doh_override_probe_ok": 0}):
            base = {"guide_doh_url": OVERRIDE,
                    "doh_override_probe_ok": 1,
                    "doh_override_checked_at": NOW,
                    "doh_override_url": OVERRIDE}
            base.update(overrides)
            guide = self.guide(**base)
            self.assertEqual(guide["doh_url"], derived, overrides)
            self.assertFalse(guide["doh_url_is_override"],
                             overrides)
        guide = panel.gateway_guide(
            ready_gateway(
                guide_doh_url=OVERRIDE, doh_override_probe_ok=0,
                doh_override_checked_at=NOW,
                doh_override_url=OVERRIDE),
            now=NOW, lang="fa", admin_detail=True)
        self.assertIn("ناموفق", guide["doh_status"])
        # Suppressed: override removed outright.
        guide = panel.gateway_guide(
            ready_gateway(
                guide_doh_url=OVERRIDE, doh_override_probe_ok=1,
                doh_override_checked_at=NOW,
                doh_override_url=OVERRIDE),
            now=NOW, reseller_id="reseller-1", lang="fa")
        self.assertEqual(guide["doh_url"], "")
        self.assertNotIn("doh.manual", guide["doh_status"])

    def test_override_url_validation(self):
        self.assertIsNotNone(panel._valid_doh_override_url(OVERRIDE))
        for bad in ("https://user:pass@doh.example.net/dns-query",
                    "https://doh.example.net:99999/dns-query",
                    "https://doh.example.net:abc/dns-query",
                    "https://dns.google/dns-query",
                    "https://192.168.1.1/dns-query",
                    "http://doh.example.net/dns-query"):
            self.assertIsNone(
                panel._valid_doh_override_url(bad), bad)

    def test_registered_user_ip_limits(self):
        def parse(value):
            req = types.SimpleNamespace(
                lang="fa",
                form={"name": "n", "tenant_id": "t1",
                      "plan": "gaming", "sni_domains": "",
                      "registered_user_ips": value})
            return panel.parse_logical_node_form(req)

        for bad in ("0.0.0.0/0", "8.8.8.0/23", "10.0.0.1",
                    "192.168.0.0/24", "240.0.0.1",
                    "2001:db8::/63", "fe80::1", "fec0::/64"):
            values, error = parse(bad)
            self.assertIsNone(values, bad)
            self.assertTrue(error, bad)
        for good in ("8.8.8.8", "8.8.8.0/24", "203.0.113.10",
                     "198.51.100.0/24", "2606:4700:4700::/64",
                     "2606:4700:4700::1111"):
            values, error = parse(good)
            self.assertIsNone(error, good)
            self.assertEqual(len(values["registered_user_ips"]), 1)


class Round29PanelTest(unittest.TestCase):
    def setUp(self):
        self.clock = [NOW]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0])
        login(self.client)
        self.panel = self.client.app.panel_app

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

    def row(self, gid="gw1"):
        conn = self.conn()
        try:
            return dict(conn.execute(
                "SELECT * FROM gateways WHERE id=?",
                (gid,)).fetchone())
        finally:
            conn.close()

    def seed_gateway(self, gid="gw1", **overrides):
        values = {
            "name": gid, "server_ip": "203.0.113.5",
            "owner_reseller_id": "",
            "acme_domain": HOSTNAME,
            "acme_email": "ops@example.com",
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
            (gid, *values.values(), NOW, NOW))

    def snapshot(self, **overrides):
        snap = {
            "host": HOSTNAME, "doh_port": 8443, "dot_port": 853,
            "doh_enabled": 1, "dot_enabled": 1,
            "cert_not_after": CERT_OK, "enabled": 1,
            "approval_status": "approved",
            "acme_domain": HOSTNAME, "override_url": "",
            "transports_due": True,
        }
        snap.update(overrides)
        return snap

    def write_verdict(self, result, snap=None):
        conn = self.conn()
        try:
            panel._write_external_probe_verdict(
                conn, "gw1", snap or self.snapshot(), result,
                NOW + 100000)
            conn.commit()
        finally:
            conn.close()

    def network_result(self):
        return {"dot_ok": False, "doh_ok": False,
                "dot_error": "external DoT %s:853: refused"
                % HOSTNAME,
                "doh_error": "external DoH %s:8443: refused"
                % HOSTNAME,
                "dot_inconclusive": False,
                "doh_inconclusive": False,
                "dot_network": True, "doh_network": True,
                "dot_skipped": False, "doh_skipped": False,
                "override_skipped": True}

    def test_hysteresis_three_network_failures(self):
        self.seed_gateway(external_probe_checked_at=0)
        for streak in (1, 2):
            self.write_verdict(self.network_result())
            row = self.row()
            self.assertEqual(row["external_dot_probe_ok"], 1, row)
            self.assertEqual(row["external_doh_probe_ok"], 1, row)
            self.assertEqual(
                row["external_dot_fail_streak"], streak, row)
            self.assertIn("refused",
                          row["external_probe_error"], row)
            self.assertGreater(
                row["external_probe_checked_at"], 0, row)
        # Third consecutive network failure drops the verdict.
        self.write_verdict(self.network_result())
        row = self.row()
        self.assertEqual(row["external_dot_probe_ok"], 0, row)
        self.assertEqual(row["external_dot_fail_streak"], 0, row)

    def test_hysteresis_definite_drops_and_inc_preserves(self):
        self.seed_gateway(external_dot_fail_streak=2,
                          external_doh_fail_streak=2,
                          external_probe_checked_at=0)
        result = self.network_result()
        result["dot_network"] = False  # certificate error
        result["doh_ok"] = True
        result["doh_error"] = ""
        result["doh_network"] = False
        self.write_verdict(result)
        row = self.row()
        self.assertEqual(row["external_dot_probe_ok"], 0, row)
        self.assertEqual(row["external_doh_probe_ok"], 1, row)
        self.assertEqual(row["external_doh_fail_streak"], 0, row)
        # Round 31: inconclusive preserves the streak, so
        # alternating failure/inconclusive still drops it.
        self.execute(
            "UPDATE gateways SET external_dot_probe_ok=0,"
            "external_dot_inconclusive=1,"
            "external_dot_fail_streak=2 WHERE id='gw1'")
        result = self.network_result()
        result["dot_inconclusive"] = True
        self.write_verdict(result)
        row = self.row()
        self.assertEqual(row["external_dot_inconclusive"], 1, row)
        self.assertEqual(row["external_dot_fail_streak"], 2, row)
        # A skipped transport keeps its verdict untouched.
        result = self.network_result()
        result["dot_skipped"] = True
        self.write_verdict(result, self.snapshot(dot_port=0))
        row = self.row()
        self.assertEqual(row["external_dot_inconclusive"], 1, row)

    def test_snapshot_guards_enabled_approval_acme(self):
        self.seed_gateway()
        result = self.network_result()
        result.update({"dot_ok": True, "doh_ok": True,
                       "dot_error": "", "doh_error": "new",
                       "dot_network": False,
                       "doh_network": False})
        for snap in (self.snapshot(enabled=0),
                     self.snapshot(approval_status="rejected"),
                     self.snapshot(acme_domain="other.example.com")):
            self.write_verdict(result, snap)
            row = self.row()
            self.assertEqual(
                row["external_probe_checked_at"], NOW, snap)
            self.assertNotEqual(
                row["external_probe_error"], "new", snap)

    def test_heartbeat_without_transports_zeroes_external(self):
        self.seed_gateway(external_dot_inconclusive=1,
                          external_dot_fail_streak=1,
                          external_probe_error="old")
        fields = {
            "domain": "", "server_ip": "203.0.113.5",
            "secondary_public_ip": "", "version": "1.0.78",
            "arch": "amd64", "client_count": 0,
            "usage_bytes": 0, "reported_status": "",
            "health_status": "serving", "health_message": "",
            "cpu_percent": None, "memory_percent": None,
            "disk_percent": None, "disk_free_mb": None,
            "update_status": None, "uptime_seconds": 10,
            "applied_config_version": None, "stats": {},
            "error": "", "recent_queries": None,
            "doh_port": 0, "dot_port": 0, "transports": None,
        }
        conn = self.conn()
        try:
            gateway = conn.execute(
                "SELECT * FROM gateways WHERE id='gw1'"
            ).fetchone()
            panel._record_gateway_report(conn, gateway, fields, NOW)
            conn.commit()
        finally:
            conn.close()
        row = self.row()
        self.assertEqual(row["external_dot_probe_ok"], 0, row)
        self.assertEqual(row["external_doh_probe_ok"], 0, row)
        self.assertEqual(row["external_dot_inconclusive"], 0, row)
        self.assertEqual(row["external_dot_fail_streak"], 0, row)
        self.assertEqual(row["external_probe_checked_at"], 0, row)
        self.assertEqual(row["external_probe_error"], "", row)

    def test_only_enabled_transport_probed_and_cert_fallback(self):
        # DoT disabled: probe gets dot_port=0. The heartbeat
        # omits cert_not_after: the stored value is the
        # fallback, so the probe still runs.
        self.seed_gateway(dot_enabled=0,
                          external_probe_checked_at=0)
        conn = self.conn()
        try:
            gateway = conn.execute(
                "SELECT * FROM gateways WHERE id='gw1'"
            ).fetchone()
        finally:
            conn.close()
        fields = {"transports": {"hostname": HOSTNAME,
                                 "cert_not_after": 0},
                  "doh_port": 8443, "dot_port": 853}
        seen = {}

        def fake_probe(host, doh_port, dot_port, override_url="", fallback_ip="", proven_ips=None):
            seen.update(host=host, doh_port=doh_port,
                        dot_port=dot_port)
            return {"dot_ok": False, "doh_ok": True,
                    "dot_error": "", "doh_error": "",
                    "dot_inconclusive": False,
                    "doh_inconclusive": False,
                    "dot_network": False, "doh_network": False,
                    "dot_skipped": True, "doh_skipped": False,
                    "override_skipped": True}

        with mock.patch.object(panel, "_external_transport_probe",
                               side_effect=fake_probe):
            panel._maybe_external_transport_probe(
                self.panel, gateway, fields, int(time.time()))
            deadline = time.time() + 10
            while "host" not in seen and time.time() < deadline:
                time.sleep(0.05)
            # Wait for the verdict write too.
            while self.row()["external_probe_checked_at"] == 0 \
                    and time.time() < deadline:
                time.sleep(0.05)
        self.assertEqual(seen.get("dot_port"), 0, seen)
        self.assertEqual(seen.get("doh_port"), 8443, seen)
        row = self.row()
        self.assertEqual(row["external_doh_probe_ok"], 1, row)
        # Skipped DoT verdict untouched (still the seeded 1).
        self.assertEqual(row["external_dot_probe_ok"], 1, row)

    def test_override_probe_written_and_guide_save_rules(self):
        self.seed_gateway(guide_doh_url=OVERRIDE,
                          external_probe_checked_at=0)
        conn = self.conn()
        try:
            gateway = conn.execute(
                "SELECT * FROM gateways WHERE id='gw1'"
            ).fetchone()
        finally:
            conn.close()
        fields = {"transports": {"hostname": HOSTNAME,
                                 "cert_not_after": CERT_OK},
                  "doh_port": 8443, "dot_port": 853}

        def fake_probe(host, doh_port, dot_port, override_url="", fallback_ip="", proven_ips=None):
            return {"dot_ok": True, "doh_ok": True,
                    "dot_error": "", "doh_error": "",
                    "dot_inconclusive": False,
                    "doh_inconclusive": False,
                    "dot_network": False, "doh_network": False,
                    "dot_skipped": False, "doh_skipped": False,
                    "override_ok": True, "override_error": "",
                    "override_network": False,
                    "override_skipped": not override_url}

        with mock.patch.object(panel, "_external_transport_probe",
                               side_effect=fake_probe):
            panel._maybe_external_transport_probe(
                self.panel, gateway, fields, int(time.time()))
            deadline = time.time() + 10
            while not self.row()["doh_override_checked_at"] \
                    and time.time() < deadline:
                time.sleep(0.05)
        row = self.row()
        self.assertEqual(row["doh_override_probe_ok"], 1, row)
        self.assertEqual(row["doh_override_url"], OVERRIDE, row)
        self.assertGreater(row["doh_override_checked_at"], 0, row)

    def test_reseller_install_command_exact(self):
        gateway = {"name": "gw1"}
        req = types.SimpleNamespace(lang="fa", host="panel.example.com",
                                    csrf_token=lambda: "csrf")
        captured = {}

        def fake_respond(req_, status, body):
            captured["body"] = body
            return body

        with mock.patch.object(panel, "respond",
                               side_effect=fake_respond), \
                mock.patch.object(panel, "reseller_page",
                                  side_effect=lambda *a, **k: a[3]), \
                mock.patch.object(panel, "_node_reinstall_html",
                                  return_value=""):
            panel._reseller_join_code_page(
                req, {"id": "res1"}, gateway, "CODE123")
        self.assertIn(
            "curl -fsSL https://github.com/RMDxRambod/RMD-Panel"
            "/releases/latest/download/install-rmd-node.sh "
            "| sudo bash -s -- install", captured["body"])

    def test_dns_test_inconclusive_warning(self):
        self.seed_gateway(
            last_heartbeat_at=NOW, last_health_status="serving",
            doh_probe_ok=1, dot_probe_ok=1, probe_checked_at=NOW,
            external_dot_probe_ok=0, external_dot_inconclusive=1,
            external_doh_probe_ok=0, external_doh_inconclusive=1)
        # An enabled logical node so the gateway is serving.
        self.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,plan,"
            "created_at,updated_at) VALUES('n1','gw1','t1','n1',"
            "'gaming',?,?)", (NOW, NOW))
        conn = self.conn()
        try:
            gateway = conn.execute(
                "SELECT * FROM gateways WHERE id='gw1'"
            ).fetchone()
            node = conn.execute(
                "SELECT * FROM nodes WHERE id='n1'").fetchone()
            user = {"username": "u1", "registered_ip": ""}
            req = types.SimpleNamespace(ip="198.51.100.7")
            result = panel._dns_test_result(
                conn, user, None, gateway, node, req, NOW, "fa")
        finally:
            conn.close()
        self.assertTrue(result["dot_inconclusive"], result)
        self.assertTrue(result["doh_inconclusive"], result)
        self.assertTrue(result["warnings"], result)
        joined = "\n".join(result["lines"])
        # Plain buyer language: the warning stays, the raw
        # technical wording does not.
        self.assertIn("هشدار", joined)
        self.assertNotIn("inconclusive", joined)
        self.assertNotIn("DoT", joined)
        self.assertNotIn("DoH", joined)


if __name__ == "__main__":
    unittest.main()
