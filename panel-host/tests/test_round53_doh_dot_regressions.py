# -*- coding: utf-8 -*-
"""Round 53 (DoH/DoT diagnostics + rescue parity).

Live 1.2.2 shape: Turkey node online/serving, valid
certificate, DoT 853 TLS reachable from the panel-host
terminal, DoH 8443 connection-refused from outside, panel
not ready and its test inconclusive. The audit found no
code path that binds 853 while silently skipping a wanted
8443 -- but the panel could not SHOW which of the real
causes it was: heartbeat ingestion dropped the listener
wanted/serving/port/cert fields the node reports, the
not-running status never reached the structured listener
diagnosis, and the root helper's port/rule/backend/time
record never left the node. These tests pin the diagnostics
end to end (parse -> guide, admin only).

Run from panel-host/:
  python3 -m unittest tests.test_round53_doh_dot_regressions -v
"""
import json
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_private_dns_1069 import HOSTNAME, NOW, ready_gateway  # noqa: E402

LISTENERS = [
    {"transport": "DoT", "wanted": True, "serving": True,
     "state": "serving", "port": 853,
     "bind_address": "203.0.113.5:853",
     "bind_addresses": ["203.0.113.5:853"],
     "intended_address": "203.0.113.5:853",
     "cert_hostname": HOSTNAME, "cert_status": "valid"},
    {"transport": "DoH", "wanted": True, "serving": False,
     "state": "bind_failed", "port": 8443,
     "intended_address": "203.0.113.5:8443",
     "cert_hostname": HOSTNAME, "cert_status": "valid",
     "bind_error": "DoH listener could not bind "
                   "203.0.113.5:8443: address already in use"},
]
FIREWALL_DETAIL = {
    "ports": [853], "rules": ["53/udp", "53/tcp", "80/tcp",
                              "443/tcp", "853/tcp"],
    "backends": ["iptables"], "checked_at": NOW - 120}


class HeartbeatDiagnosticsParseTest(unittest.TestCase):
    def test_listener_and_firewall_detail_preserved(self):
        req = types.SimpleNamespace(json_body={
            "instance_id": "inst-1",
            "transports": {
                "doh_running": False, "dot_running": True,
                "listeners": LISTENERS,
                "firewall_ports": [853, "junk", 99999],
                "firewall_rules": FIREWALL_DETAIL["rules"],
                "firewall_backends": ["iptables"],
                "firewall_checked_at": NOW - 120}})
        fields = panel.parse_node_fields(req)
        listeners = fields["transports"]["listeners"]
        self.assertEqual(len(listeners), 2)
        doh = listeners[1]
        self.assertTrue(doh["wanted"])
        self.assertFalse(doh["serving"])
        self.assertEqual(doh["port"], 8443)
        self.assertEqual(doh["cert_status"], "valid")
        self.assertEqual(doh["cert_hostname"], HOSTNAME)
        detail = fields["transports"]["firewall_detail"]
        self.assertEqual(detail["ports"], [853])
        self.assertIn("853/tcp", detail["rules"])
        self.assertNotIn("8443/tcp", detail["rules"])
        self.assertEqual(detail["backends"], ["iptables"])
        self.assertEqual(detail["checked_at"], NOW - 120)

    def test_older_node_detail_absent(self):
        req = types.SimpleNamespace(json_body={
            "instance_id": "inst-1",
            "transports": {"doh_running": True,
                           "dot_running": True}})
        fields = panel.parse_node_fields(req)
        self.assertEqual(
            fields["transports"]["firewall_detail"], {})


class GuideDiagnosticsTest(unittest.TestCase):
    def guide(self, admin, **overrides):
        return panel.gateway_guide(
            ready_gateway(**overrides), now=NOW, lang="en",
            admin_detail=admin)

    def test_not_running_admin_sees_cause_buyer_generic(self):
        overrides = dict(
            doh_running=0, doh_probe_ok=0,
            external_doh_probe_ok=0,
            transport_listeners_json=json.dumps(LISTENERS),
            firewall_detail_json=json.dumps(FIREWALL_DETAIL))
        admin = self.guide(True, **overrides)
        self.assertFalse(admin["doh_ready"])
        status = admin["doh_status"]
        self.assertIn("DoH listener bind_failed", status)
        self.assertIn("wanted=yes", status)
        self.assertIn("serving=no", status)
        self.assertIn("port=8443", status)
        self.assertIn("intended=203.0.113.5:8443", status)
        self.assertIn("cert=valid", status)
        self.assertIn("address already in use", status)
        # The helper record proves 8443 was never opened.
        self.assertIn("node firewall helper", status)
        self.assertIn("853/tcp", status)
        self.assertNotIn("8443/tcp", status)
        self.assertIn("120s ago", status)
        buyer = self.guide(False, **overrides)
        self.assertNotIn("bind_failed", buyer["doh_status"])
        self.assertNotIn("203.0.113.5", buyer["doh_status"])
        self.assertNotIn("firewall helper",
                         buyer["doh_status"])


if __name__ == "__main__":
    unittest.main()
