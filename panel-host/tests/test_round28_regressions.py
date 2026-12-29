# -*- coding: utf-8 -*-
"""Round 28 host regressions: external transport probe.

1. The probe gate uses _transport_enabled, so a fresh gateway
   with NULL doh/dot toggles (panel default: on) is probed.
2. A resolve failure is recorded as dot_error/doh_error and
   checked_at advances; the probe never crashes silently.
3. A hostname/port/toggle change zeroes the previous external
   verdict.
4. Inconclusive is only for network errors, and the DoT
   control probe runs on the real dot_port.
5. Only approved + enabled gateways are probed.
6. The Private DNS guide says plainly that a network/carrier
   blocking port 853 breaks Private DNS, with plain DNS / DoH
   as the alternative (fa + en).
"""
import os
import socket
import sqlite3
import ssl
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_panel_host import Client, login, make_client  # noqa: E402

NOW = 1_800_000_000
CERT_OK = 1_900_000_000
HOSTNAME = "dns.node.example.com"


def _addrinfo(ip):
    return [(socket.AF_INET, socket.SOCK_STREAM,
             socket.IPPROTO_TCP, "", (ip, 0))]


class ExternalProbeUnitTest(unittest.TestCase):
    def test_resolve_error_recorded_not_raised(self):
        # Round 28 (2): gaierror used to escape _probe_dot /
        # _probe_doh (resolve sat outside the try) and crash
        # the probe thread with checked_at never advancing.
        with mock.patch(
                "socket.getaddrinfo",
                side_effect=socket.gaierror(
                    -2, "Name or service not known")):
            out = panel._external_transport_probe(
                HOSTNAME, 8443, 853)
        self.assertFalse(out["dot_ok"])
        self.assertFalse(out["doh_ok"])
        self.assertIn("external DoT %s:853" % HOSTNAME,
                      out["dot_error"])
        self.assertIn("Name or service not known",
                      out["dot_error"])
        self.assertIn("external DoH %s:8443" % HOSTNAME,
                      out["doh_error"])
        # An unresolvable hostname is a definite failure,
        # never inconclusive.
        self.assertFalse(out["dot_inconclusive"])
        self.assertFalse(out["doh_inconclusive"])

    def _probe_with_failures(self, main_exc, control_exc,
                             dot_port=8853):
        calls = []

        def fake_getaddrinfo(name, *args, **kwargs):
            ips = {HOSTNAME: "8.8.8.8", "dns.google": "8.8.4.4",
                   "cloudflare-dns.com": "1.1.1.1"}
            return _addrinfo(ips[name])

        def fake_connect(address, timeout=None):
            calls.append(address)
            if address[0] == "8.8.8.8":
                raise main_exc
            raise control_exc

        with mock.patch("socket.getaddrinfo",
                        side_effect=fake_getaddrinfo), \
                mock.patch("socket.create_connection",
                           side_effect=fake_connect):
            out = panel._external_transport_probe(
                HOSTNAME, 8443, dot_port)
        return out, calls

    def test_inconclusive_only_network_and_control_real_port(self):
        # Round 29: a custom dot_port has no control endpoint
        # (dns.google serves only 853), so a silent network
        # failure is explicitly inconclusive without dialling
        # a control. Round 48: a definite refused on a custom
        # port is definite not-ready (round48 parity tests).
        out, calls = self._probe_with_failures(
            TimeoutError("timed out"),
            TimeoutError("timed out"))
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertTrue(out["doh_inconclusive"], out)
        self.assertNotIn(("8.8.4.4", 8853), calls)
        self.assertNotIn(("8.8.4.4", 853), calls)
        self.assertNotIn("outbound TCP 8853", out["dot_error"])

        # Certificate error is definite: even with the control
        # failing at transport level it is NOT inconclusive.
        out, _calls = self._probe_with_failures(
            ssl.SSLCertVerificationError(
                "certificate verify failed"),
            ConnectionRefusedError(111, "Connection refused"))
        self.assertFalse(out["dot_inconclusive"], out)
        self.assertFalse(out["doh_inconclusive"], out)
        self.assertIn("certificate verify failed",
                      out["dot_error"])

        # Invalid-answer style failure is definite too.
        out, _calls = self._probe_with_failures(
            OSError("invalid DoT answer"),
            ConnectionRefusedError(111, "Connection refused"))
        self.assertFalse(out["dot_inconclusive"], out)

        # Round 29: on a custom port there is no control, so a
        # network failure is explicitly inconclusive; DoH on
        # 8443 still uses its control and stays definite when
        # the control answers with a TLS error.
        out, _calls = self._probe_with_failures(
            TimeoutError("timed out"),
            ssl.SSLCertVerificationError(
                "certificate verify failed"))
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertTrue(out["doh_inconclusive"], out)


class Round28PanelTest(unittest.TestCase):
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
            "external_doh_inconclusive": 1,
            "external_dot_inconclusive": 1,
            "external_probe_checked_at": NOW,
            "external_probe_error": "old verdict",
            "enabled": 1, "approval_status": "approved",
        }
        values.update(overrides)
        cols = ",".join(values)
        marks = ",".join("?" for _ in values)
        self.execute(
            "INSERT INTO gateways(id,%s,created_at,updated_at) "
            "VALUES(?,%s,?,?)" % (cols, marks),
            (gid, *values.values(), NOW, NOW))

    def assert_verdict_zeroed(self, gid="gw1"):
        row = self.row(gid)
        self.assertEqual(row["external_dot_probe_ok"], 0, row)
        self.assertEqual(row["external_doh_probe_ok"], 0, row)
        self.assertEqual(row["external_dot_inconclusive"], 0, row)
        self.assertEqual(row["external_doh_inconclusive"], 0, row)
        self.assertEqual(row["external_probe_checked_at"], 0, row)
        self.assertEqual(row["external_probe_error"], "", row)

    def assert_verdict_kept(self, gid="gw1"):
        row = self.row(gid)
        self.assertEqual(row["external_dot_probe_ok"], 1, row)
        self.assertEqual(row["external_probe_checked_at"], NOW, row)
        self.assertEqual(row["external_probe_error"],
                         "old verdict", row)

    def restore_verdict(self, gid="gw1"):
        self.execute(
            "UPDATE gateways SET external_dot_probe_ok=1,"
            "external_doh_probe_ok=1,"
            "external_dot_inconclusive=1,"
            "external_doh_inconclusive=1,"
            "external_probe_checked_at=?,"
            "external_probe_error='old verdict' WHERE id=?",
            (NOW, gid))

    # -- (1) + (2) + (5): probe gate ---------------------------
    def _fields(self, **overrides):
        fields = {
            "transports": {"hostname": HOSTNAME,
                           "cert_not_after": CERT_OK},
            "doh_port": 8443, "dot_port": 853,
        }
        fields.update(overrides)
        return fields

    def test_fresh_null_toggles_probed_and_resolve_recorded(self):
        # Fresh gateway: NULL toggles = panel default on.
        # checked_at is old; a resolve failure must still be
        # recorded and checked_at must advance (round 28 1+2).
        old_checked = int(time.time()) - 3600
        self.seed_gateway(
            doh_enabled=None, dot_enabled=None,
            external_dot_probe_ok=0, external_doh_probe_ok=0,
            external_dot_inconclusive=0,
            external_doh_inconclusive=0,
            external_probe_checked_at=old_checked,
            external_probe_error="")
        conn = self.conn()
        try:
            gateway = conn.execute(
                "SELECT * FROM gateways WHERE id='gw1'"
            ).fetchone()
        finally:
            conn.close()
        now = int(time.time())
        # cert_not_after matches the seeded row, as after
        # _record_gateway_report in a real heartbeat.
        fields = self._fields()
        with mock.patch(
                "socket.getaddrinfo",
                side_effect=socket.gaierror(
                    -2, "Name or service not known")):
            panel._maybe_external_transport_probe(
                self.panel, gateway, fields, now)
            deadline = time.time() + 10
            row = self.row()
            while row["external_probe_checked_at"] \
                    <= old_checked and time.time() < deadline:
                time.sleep(0.05)
                row = self.row()
        self.assertGreater(row["external_probe_checked_at"],
                           old_checked, row)
        self.assertIn("external DoT", row["external_probe_error"])
        self.assertIn("external DoH", row["external_probe_error"])
        self.assertIn("Name or service not known",
                      row["external_probe_error"])
        self.assertEqual(row["external_dot_probe_ok"], 0)
        self.assertEqual(row["external_doh_probe_ok"], 0)
        self.assertEqual(row["external_dot_inconclusive"], 0)
        self.assertEqual(row["external_doh_inconclusive"], 0)

    def test_only_approved_enabled_gateway_probed(self):
        # Round 28 (5) + explicit-off toggles: no probe thread
        # is even started for these gateways.
        cases = [
            {"approval_status": "pending_approval"},
            {"approval_status": "rejected"},
            {"approval_status": "awaiting_join"},
            {"enabled": 0},
            {"doh_enabled": 0, "dot_enabled": 0},
        ]
        for overrides in cases:
            gateway = {
                "id": "gw-x", "enabled": 1,
                "approval_status": "approved",
                "doh_enabled": None, "dot_enabled": None,
                "transports_hostname": HOSTNAME,
                "doh_port": 8443, "dot_port": 853,
                "external_probe_checked_at": 0,
            }
            gateway.update(overrides)
            with mock.patch.object(
                    panel, "_external_transport_probe") as probe:
                panel._maybe_external_transport_probe(
                    self.panel, gateway, self._fields(), NOW)
                time.sleep(0.1)
            probe.assert_not_called()

    # -- (3): verdict reset on change --------------------------
    def test_admin_toggle_and_hostname_change_zero_verdict(self):
        self.seed_gateway()
        resp = self.client.post_form(
            "/admin/nodes/gateways/gw1/dot-disable", {})
        self.assertEqual(resp["status"], 302, resp["body"][:200])
        self.assertEqual(self.row()["dot_enabled"], 0)
        self.assert_verdict_zeroed()

        # Same hostname re-request is not a change: kept.
        self.restore_verdict()
        resp = self.client.post_form(
            "/admin/nodes/gateways/gw1/acme-set",
            {"acme_domain": HOSTNAME,
             "acme_email": "ops@example.com"})
        self.assertEqual(resp["status"], 302, resp["body"][:200])
        self.assert_verdict_kept()

        # Hostname change zeroes it.
        resp = self.client.post_form(
            "/admin/nodes/gateways/gw1/acme-set",
            {"acme_domain": "dns2.node.example.com",
             "acme_email": "ops@example.com"})
        self.assertEqual(resp["status"], 302, resp["body"][:200])
        self.assert_verdict_zeroed()

        # NULL -> enable is not an effective change: kept.
        self.execute(
            "UPDATE gateways SET doh_enabled=NULL WHERE id='gw1'")
        self.restore_verdict()
        resp = self.client.post_form(
            "/admin/nodes/gateways/gw1/doh-enable", {})
        self.assertEqual(resp["status"], 302, resp["body"][:200])
        self.assert_verdict_kept()

        # NULL -> disable is an effective change: zeroed.
        self.execute(
            "UPDATE gateways SET doh_enabled=NULL WHERE id='gw1'")
        resp = self.client.post_form(
            "/admin/nodes/gateways/gw1/doh-disable", {})
        self.assertEqual(resp["status"], 302, resp["body"][:200])
        self.assert_verdict_zeroed()

    def test_reseller_toggle_and_hostname_change_zero_verdict(self):
        self.execute(
            "INSERT INTO resellers(id,username,password_hash,name,"
            "brand_name,node_mode,created_at,updated_at) "
            "VALUES('res1','ownres',?,'ownres','ownres','own',?,?)",
            (panel.hash_password("Reseller-Pass-1",
                                 iterations=1000), NOW, NOW))
        self.seed_gateway("gw-own", owner_reseller_id="res1")
        rc = Client(self.client.app)
        rc.cookies["wpd_lang"] = "fa"
        rc.get("/reseller/login")
        resp = rc.post_form(
            "/reseller/login",
            {"username": "ownres",
             "password": "Reseller-Pass-1"})
        self.assertEqual(resp["status"], 302, resp["body"][:200])

        resp = rc.post_form(
            "/reseller/nodes/gateways/gw-own/doh-disable", {})
        self.assertEqual(resp["status"], 302, resp["body"][:200])
        self.assert_verdict_zeroed("gw-own")

        self.restore_verdict("gw-own")
        resp = rc.post_form(
            "/reseller/nodes/gateways/gw-own/acme-set",
            {"acme_domain": "dns.own.example.com",
             "acme_email": "ops@own.example.com"})
        self.assertEqual(resp["status"], 302, resp["body"][:200])
        self.assert_verdict_zeroed("gw-own")

    def _report_fields(self, hostname=HOSTNAME, doh_port=8443,
                       dot_port=853):
        return {
            "domain": "", "server_ip": "203.0.113.5",
            "secondary_public_ip": "", "version": "1.0.77",
            "arch": "amd64", "client_count": 0,
            "usage_bytes": 0, "reported_status": "",
            "health_status": "serving", "health_message": "",
            "cpu_percent": None, "memory_percent": None,
            "disk_percent": None, "disk_free_mb": None,
            "update_status": None, "uptime_seconds": 10,
            "applied_config_version": None, "stats": {},
            "error": "", "recent_queries": None,
            "doh_port": doh_port, "dot_port": dot_port,
            "transports": {
                "doh_running": True, "dot_running": True,
                "available": True, "error": "",
                "hostname": hostname, "shared": False,
                "doh_probe_ok": True, "dot_probe_ok": True,
                "probe_checked_at": NOW, "probe_error": "",
                "firewall_ok": True, "firewall_error": "",
                "cert_not_after": CERT_OK,
                "acme_status": "issued:" + hostname,
            },
        }

    def _record(self, fields):
        conn = self.conn()
        try:
            gateway = conn.execute(
                "SELECT * FROM gateways WHERE id='gw1'"
            ).fetchone()
            panel._record_gateway_report(
                conn, gateway, fields, NOW)
            conn.commit()
        finally:
            conn.close()

    def test_heartbeat_hostname_port_change_zeroes_verdict(self):
        self.seed_gateway()
        # Same hostname + ports: verdict kept.
        self._record(self._report_fields())
        self.assert_verdict_kept()
        # DoT port change zeroes it.
        self._record(self._report_fields(dot_port=8853))
        self.assert_verdict_zeroed()
        self.assertEqual(self.row()["dot_port"], 8853)
        # DoH port change zeroes it.
        self.restore_verdict()
        self._record(self._report_fields(doh_port=9443,
                                         dot_port=8853))
        self.assert_verdict_zeroed()
        # Hostname change zeroes it.
        self.restore_verdict()
        self._record(self._report_fields(
            hostname="dns2.node.example.com",
            doh_port=9443, dot_port=8853))
        self.assert_verdict_zeroed()
        self.assertEqual(self.row()["transports_hostname"],
                         "dns2.node.example.com")

    # -- (6): Private DNS 853 guide ----------------------------
    def test_private_dns_guide_853_blocked_fa_en(self):
        guide = {"private_dns_hostname": HOSTNAME}
        fa = panel._sub_device_guide_html(
            False, "203.0.113.5", "", guide)
        self.assertIn("853", fa)
        self.assertIn("اپراتور", fa)
        self.assertIn("Private DNS کار", fa)
        self.assertIn("نمی‌کند", fa)
        self.assertIn("DNS ساده", fa)
        self.assertIn("DoH", fa)
        en = panel._sub_device_guide_html(
            True, "203.0.113.5", "", guide)
        self.assertIn("853", en)
        self.assertIn("carrier", en)
        self.assertIn("Private DNS will not work", en)
        self.assertIn("plain DNS", en)
        self.assertIn("DoH", en)
        # Also present before a hostname is ready.
        fa_no_host = panel._sub_device_guide_html(
            False, "203.0.113.5", "", {})
        self.assertIn("853", fa_no_host)
        self.assertIn("DNS ساده", fa_no_host)


if __name__ == "__main__":
    unittest.main()
