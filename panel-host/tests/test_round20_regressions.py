# -*- coding: utf-8 -*-
"""Round-20 host regressions: shared multi-panel DoH/DoT,
heartbeat timeout vs unhealthy, stale ACME request, honest
ready/running UI, IP conflict, delivery claim, DNS-test
freshness inputs, no-password/manual-IP mini-app surface."""
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
import dns_sales  # noqa: E402
import test_dns_sales as _ds  # noqa: E402
from test_private_dns_1069 import NOW, HOSTNAME, ready_gateway  # noqa: E402

SHARED = "dns.shared.example.net"
OLD_DEAD_END = ("این نود به چند پنل وصل است؛ DoH/DoT مشترک است "
                "و از یک پنل مدیریت نمی‌شود")


def shared_gateway(**over):
    gw = ready_gateway(
        acme_domain="", acme_status="issued:" + SHARED,
        transports_hostname=SHARED, transports_shared=1)
    gw.update(over)
    return gw


class SharedGatewayGuideTest(unittest.TestCase):
    def test_ready_shared_hostname_in_every_panel(self):
        # Panel that never set a hostname still shows the real
        # shared ready hostname + DoH URL.
        guide = panel.gateway_guide(shared_gateway(), now=NOW)
        self.assertTrue(guide["shared_gateway"])
        self.assertEqual(guide["shared_hostname"], SHARED)
        self.assertEqual(guide["private_dns_hostname"], SHARED)
        self.assertTrue(guide["dot_ready"])
        self.assertEqual(guide["doh_url"],
                         "https://%s:8443/dns-query" % SHARED)
        self.assertIn("درگاه مشترک", guide["cert_status"])

    def test_mismatched_panel_hostname_actionable_not_dead_end(self):
        guide = panel.gateway_guide(
            shared_gateway(acme_domain="dns.mine.example.com"),
            now=NOW)
        self.assertTrue(guide["panel_hostname_mismatch"])
        # Shared truth wins; nothing overwritten, DoT still ready.
        self.assertEqual(guide["private_dns_hostname"], SHARED)
        self.assertIn(SHARED, guide["cert_status"])
        self.assertIn("پنل مالک", guide["cert_status"])
        self.assertIn("چیزی بازنویسی نشد", guide["cert_status"])

    def test_shared_hostname_suppressed_for_non_owner_reseller(self):
        guide = panel.gateway_guide(
            shared_gateway(owner_reseller_id=""),
            now=NOW, reseller_id="reseller-1")
        self.assertEqual(guide["private_dns_hostname"], "")
        self.assertEqual(guide["shared_hostname"], "")
        self.assertNotIn(SHARED, guide["cert_status"])
        self.assertFalse(guide["dot_ready"])

    def test_offline_shared_node_not_ready(self):
        guide = panel.gateway_guide(
            shared_gateway(last_heartbeat_at=NOW - 3600), now=NOW)
        self.assertFalse(guide["dot_ready"])
        self.assertEqual(guide["private_dns_hostname"], "")
        self.assertIn("آفلاین", guide["private_dns_status"])

    def test_stale_acme_request_not_waiting_forever(self):
        guide = panel.gateway_guide(
            ready_gateway(acme_status="requested",
                          cert_not_after=None,
                          acme_requested_at=NOW - 3600,
                          doh_running=1, dot_running=1),
            now=NOW)
        self.assertEqual(guide["cert_status_key"],
                         "requested_stale")
        self.assertIn("هنوز صادر نشده", guide["cert_status"])
        self.assertIn("80", guide["cert_status"])
        self.assertFalse(guide["dot_ready"])
        fresh = panel.gateway_guide(
            ready_gateway(acme_status="requested",
                          cert_not_after=None,
                          acme_requested_at=NOW - 60), now=NOW)
        self.assertEqual(fresh["cert_status_key"], "requested")

    def test_panel_html_shared_path_and_honest_running(self):
        gw = shared_gateway(
            acme_domain="dns.mine.example.com",
            acme_status="requested", cert_not_after=None,
            acme_requested_at=NOW - 3600,
            transports_error=OLD_DEAD_END)
        html = panel._transports_panel_html(
            "fa", gw, NOW, "csrf", "/admin/nodes/gateways/g1")
        self.assertNotIn(OLD_DEAD_END, html)
        self.assertIn("درگاه مشترک چندپنلی", html)
        self.assertIn("خاموش نمی‌کند", html)
        # Prefilled with the shared hostname: one-press path.
        self.assertIn('value="%s"' % SHARED, html)
        # Running listener without cert is not success copy.
        self.assertIn("هنوز آماده نیست", html)
        self.assertNotIn(">در حال اجرا<", html)


class HeartbeatHealthTest(unittest.TestCase):
    def test_heartbeat_timeout_error_not_unhealthy(self):
        gw = ready_gateway(
            last_error="heartbeat timeout: context deadline "
                       "exceeded POST /api/node/heartbeat")
        self.assertTrue(panel._is_heartbeat_transport_error(
            gw["last_error"]))
        self.assertTrue(panel.gateway_healthy(gw, NOW))
        guide = panel.gateway_guide(gw, now=NOW)
        self.assertTrue(guide["node_serving"])
        self.assertTrue(guide["dot_ready"])

    def test_real_error_still_unhealthy(self):
        gw = ready_gateway(last_error="disk full")
        self.assertFalse(panel.gateway_healthy(gw, NOW))

    def test_parse_transports_shared_and_recent_queries(self):
        req = types.SimpleNamespace(json_body={
            "instance_id": "i1",
            "recent_queries": [],
            "transports": {"hostname": SHARED, "shared": True,
                           "dot_running": True,
                           "error": "", "acme_status": ""}})
        fields = panel.parse_node_fields(req)
        self.assertEqual(fields["recent_queries"], [])
        self.assertEqual(fields["transports"]["hostname"], SHARED)
        self.assertTrue(fields["transports"]["shared"])
        req2 = types.SimpleNamespace(json_body={
            "instance_id": "i1"})
        self.assertIsNone(
            panel.parse_node_fields(req2)["recent_queries"])


class DbRound20Test(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name,
                    getattr(_ds.DnsSalesTest, name).__get__(self))
        _ds.DnsSalesTest.setUp(self)

    def test_registered_ip_conflict_same_gateway_only(self):
        # Round 42 supersedes the round-20 same-logical-node
        # scope: node1 belongs to gw1, so gw1 is the scope and
        # another gateway does not conflict.
        conn = self.conn()
        uid, node_id = "u-r20", "node1"
        conn.execute(
            "INSERT INTO node_users(id,node_id,username,"
            "registered_ip,created_at,updated_at) "
            "VALUES(?,?,'r20user','203.0.113.9',?,?)",
            (uid, node_id, self.clock[0], self.clock[0]))
        conn.commit()
        self.assertEqual(
            panel.registered_ip_conflict(
                conn, "gw1", ["203.0.113.9"],
                exclude_user_id="someone-else"),
            "203.0.113.9")
        self.assertIsNone(panel.registered_ip_conflict(
            conn, "gw1", ["203.0.113.9"],
            exclude_user_id=uid))
        self.assertIsNone(panel.registered_ip_conflict(
            conn, "other-gateway", ["203.0.113.9"]))
        conn.close()

    def test_delivery_claim_single_winner_and_release(self):
        self.enable_main_sales()
        offer_id = self.add_offer("main", price=1000)
        conn = self.conn()
        offer = dns_sales.get_offer(conn, offer_id)
        order = dns_sales.create_order(
            conn, "main", offer, 111, "buyer",
            receipt_kind="text", receipt_text="r20",
            now=self.clock[0], payment_method="card")
        conn.commit()
        _o, _t, already = dns_sales.approve_order_ex(
            self.panel_app, conn, order["id"], "panel")
        conn.commit()
        self.assertFalse(already)
        _o2, _t2, already2 = dns_sales.approve_order_ex(
            self.panel_app, conn, order["id"], "panel")
        conn.commit()
        self.assertTrue(already2)
        claim = dns_sales.claim_order_delivery(
            conn, order["id"], self.clock[0])
        conn.commit()
        self.assertIsNotNone(claim)
        self.assertIsNone(dns_sales.claim_order_delivery(
            conn, order["id"], self.clock[0]))
        conn.rollback()
        dns_sales.release_order_delivery(
            conn, order["id"], claim, "send failed")
        conn.commit()
        self.assertIsNotNone(dns_sales.claim_order_delivery(
            conn, order["id"], self.clock[0] + 1))
        conn.commit()
        conn.close()


if __name__ == "__main__":
    unittest.main()
