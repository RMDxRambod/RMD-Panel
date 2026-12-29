# -*- coding: utf-8 -*-
"""Plain DNS path (DNS Changer UDP/TCP 53) regression, host panel.

The buyer's main path is plain 53, but ready only proved
DoH/DoT and REFUSED diagnosis was sampled away. The node now
reports listener + last query/refused unsampled, the panel
probes UDP+TCP 53 externally (REFUSED = live listener,
blocked panel egress = inconclusive warning, never definite),
the admin diagnosis shows the exact refused source IP, and
the subscription test names the cause + exact next steps
without leaking another buyer's IP. Secondary stays empty.
"""
import json
import os
import sqlite3
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_panel_host import login, make_client  # noqa: E402

NOW = 1_800_000_000
NODE_IP = "45.33.20.9"
REFUSED_IP = "203.0.113.99"


def plain_report(**overrides):
    rep = {
        "udp_listening": True, "tcp_listening": True, "port": 53,
        "bind_address": NODE_IP + ":53", "bind_error": "",
        "firewall_ok": True, "firewall_error": "",
        "scope": "gateway",
        "last_query_at": NOW - 60, "last_query_ip": "203.0.113.10",
        "last_query_protocol": "UDP",
        "refused_count": 7, "last_refused_at": NOW - 30,
        "last_refused_ip": REFUSED_IP,
        "last_refused_protocol": "UDP",
        "received_at": NOW,
    }
    rep.update(overrides)
    return rep


def plain_probe(**overrides):
    probe = {
        "udp_ok": True, "tcp_ok": True,
        "udp_inconclusive": False, "tcp_inconclusive": False,
        "udp_rcode": "REFUSED", "tcp_rcode": "REFUSED",
        "checked_at": NOW, "error": "", "ip": NODE_IP,
        "fail_streak": 0,
    }
    probe.update(overrides)
    return probe


class PlainDNSPathTest(unittest.TestCase):
    def setUp(self):
        self.clock = [NOW]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0])
        login(self.client)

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

    def seed(self, report=None, probe=None, **overrides):
        values = {
            "name": "gw1", "server_ip": NODE_IP,
            "guide_primary": NODE_IP, "guide_secondary": "",
            "owner_reseller_id": "", "enabled": 1,
            "approval_status": "approved",
            "last_heartbeat_at": NOW,
            "last_health_status": "serving",
            "plain_dns_json": json.dumps(report or plain_report()),
            "plain_probe_json": json.dumps(probe) if probe else "",
        }
        values.update(overrides)
        cols = ",".join(values)
        marks = ",".join("?" for _ in values)
        self.execute(
            "INSERT INTO gateways(id,%s,created_at,updated_at) "
            "VALUES('gw1',%s,?,?)" % (cols, marks),
            (*values.values(), NOW, NOW))
        self.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,plan,"
            "created_at,updated_at) VALUES('n1','gw1','t1','n1',"
            "'gaming',?,?)", (NOW, NOW))

    def gateway(self):
        conn = self.conn()
        try:
            return conn.execute(
                "SELECT * FROM gateways WHERE id='gw1'").fetchone()
        finally:
            conn.close()

    def test_guide_verified_only_on_fresh_external_probe(self):
        self.seed()
        guide = panel.gateway_guide(
            self.gateway(), now=NOW, lang="fa", admin_detail=True)
        self.assertFalse(guide["plain_dns_verified"], guide)
        self.assertFalse(guide["plain_dns_inconclusive"], guide)
        # Admin diagnosis carries the exact refused source.
        self.assertIn(REFUSED_IP, guide["plain_dns_diagnosis"])
        self.assertIn("REFUSED", guide["plain_dns_diagnosis"])
        # Buyer surface: no other buyer's IP, secondary empty.
        buyer = panel.gateway_guide(
            self.gateway(), now=NOW, lang="fa")
        self.assertNotIn(REFUSED_IP, buyer["plain_dns_status"])
        self.assertEqual(buyer["plain_dns_diagnosis"], "")
        self.assertEqual(buyer.get("secondary") or "", "")

    def test_guide_verified_and_inconclusive(self):
        self.seed(probe=plain_probe())
        guide = panel.gateway_guide(
            self.gateway(), now=NOW, lang="fa")
        self.assertTrue(guide["plain_dns_verified"], guide)
        self.execute(
            "UPDATE gateways SET plain_probe_json=? WHERE id='gw1'",
            (json.dumps(plain_probe(
                udp_ok=False, tcp_ok=False,
                udp_inconclusive=True, tcp_inconclusive=True,
                udp_rcode="", tcp_rcode="",
                error="control also failed")),))
        guide = panel.gateway_guide(
            self.gateway(), now=NOW, lang="fa")
        self.assertFalse(guide["plain_dns_verified"], guide)
        self.assertTrue(guide["plain_dns_inconclusive"], guide)
        self.assertIn("هشدار", guide["plain_dns_status"])

    def test_external_probe_verdicts(self):
        # REFUSED on both legs = live listener.
        with mock.patch.object(
                panel, "_plain_dns_exchange",
                return_value="REFUSED"):
            result = panel._external_plain_dns_probe(NODE_IP)
        self.assertTrue(result["udp_ok"] and result["tcp_ok"],
                        result)
        # Node fails, control healthy: definite.
        def definite(proto, ip, port, timeout=3.0):
            if ip == "1.1.1.1":
                return "NOERROR"
            raise OSError("timeout")
        with mock.patch.object(
                panel, "_plain_dns_exchange",
                side_effect=definite):
            result = panel._external_plain_dns_probe(NODE_IP)
        self.assertFalse(result["udp_ok"], result)
        self.assertFalse(result["udp_inconclusive"], result)
        # Node and control fail: inconclusive, never definite.
        with mock.patch.object(
                panel, "_plain_dns_exchange",
                side_effect=OSError("timeout")):
            result = panel._external_plain_dns_probe(NODE_IP)
        self.assertTrue(result["udp_inconclusive"], result)
        self.assertTrue(result["tcp_inconclusive"], result)
        # Non-public target is never dialled.
        with mock.patch.object(
                panel, "_plain_dns_exchange") as exchange:
            result = panel._external_plain_dns_probe("192.168.1.1")
        exchange.assert_not_called()
        self.assertTrue(result["udp_inconclusive"], result)

    def test_probe_hysteresis(self):
        self.seed(probe=plain_probe())
        conn = self.conn()
        try:
            fail = plain_probe(
                udp_ok=False, tcp_ok=False, udp_rcode="",
                tcp_rcode="", checked_at=NOW + 60,
                error="timeout")
            panel._apply_plain_probe_verdict(conn, "gw1", fail)
            conn.commit()
        finally:
            conn.close()
        stored = panel._plain_dns_probe_stored(self.gateway())
        self.assertTrue(stored["udp_ok"], stored)
        self.assertEqual(stored["fail_streak"], 1, stored)

    def test_dns_test_refused_cause_and_no_leak(self):
        self.seed(probe=plain_probe())
        conn = self.conn()
        try:
            gateway = conn.execute(
                "SELECT * FROM gateways WHERE id='gw1'").fetchone()
            node = conn.execute(
                "SELECT * FROM nodes WHERE id='n1'").fetchone()
            user = {"username": "u1",
                    "registered_ip": "192.0.2.55"}
            req = types.SimpleNamespace(ip=REFUSED_IP)
            result = panel._dns_test_result(
                conn, user, None, gateway, node, req, NOW, "fa")
            joined = "\n".join(result["lines"])
            self.assertTrue(result["refused_seen"], result)
            self.assertEqual(result["verdict"], "refused", result)
            self.assertIn("REFUSED", joined)
            self.assertIn("یکی نیست", joined)
            steps = "\n".join(result["next_steps"])
            self.assertIn("همان اینترنت", steps)
            self.assertIn("خالی", steps)
            self.assertIn("سینک", steps)
            # Another buyer never sees the refused IP.
            other = {"username": "u2",
                     "registered_ip": "192.0.2.56"}
            req = types.SimpleNamespace(ip="192.0.2.56")
            result = panel._dns_test_result(
                conn, other, None, gateway, node, req, NOW, "fa")
            self.assertFalse(result["refused_seen"], result)
            self.assertNotIn(
                REFUSED_IP, "\n".join(result["lines"]))
            self.assertNotIn(
                REFUSED_IP, "\n".join(result["next_steps"]))
        finally:
            conn.close()

    def test_transports_html_diagnosis_admin_only(self):
        self.seed()
        gateway = self.gateway()
        admin_html = panel._transports_panel_html(
            "fa", gateway, NOW, "csrf",
            "/admin/nodes/gateways/gw1", admin_detail=True)
        self.assertIn(REFUSED_IP, admin_html)
        reseller_html = panel._transports_panel_html(
            "fa", gateway, NOW, "csrf",
            "/reseller/nodes/gateways/gw1",
            reseller_id="res1")
        self.assertNotIn(REFUSED_IP, reseller_html)
        self.assertIn("DNS ساده", reseller_html)

    def test_record_report_clears_stale_plain(self):
        self.seed()
        conn = self.conn()
        try:
            gateway = conn.execute(
                "SELECT * FROM gateways WHERE id='gw1'").fetchone()
            fields = {
                "domain": "", "server_ip": NODE_IP,
                "secondary_public_ip": "", "version": "1.0.99",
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
            panel._record_gateway_report(
                conn, gateway, fields, NOW + 10)
            conn.commit()
            row = conn.execute(
                "SELECT plain_dns_json FROM gateways "
                "WHERE id='gw1'").fetchone()
            self.assertEqual(row["plain_dns_json"], "")
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
