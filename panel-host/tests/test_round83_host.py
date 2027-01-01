# -*- coding: utf-8 -*-
"""Round 83 host regressions.

1. Nodes pages auto-refresh while a reinstall is
   pending/running; an open <details> defers at most 60s.
2. A terminal reinstall/benchmark report older than the
   stored running stamp lands (time clamped), never
   regresses a terminal state, old ids still refused.
3. Plain DNS verdict: checked_at at probe end, inconclusive
   holds verified until a definite probe, definite-fail
   hysteresis, wide freshness window, stale heartbeat /
   down listener drops verified, age of last success shown.
4. Plain probe dials exactly gateway_dns_pair(...)[0].
5. Manual plan billing_mode round-trips the REST API; a
   price-only PATCH keeps manual + traffic cap.
6. Guide Secondary is readonly always-empty; single-DNS
   wording everywhere, no "only if shown".
7. No /admin/orders page and no matrix special case.
8. Update/rollback start messages are bilingual.
9. Subscription test: seen only on PROXY/DIRECT success,
   plain sign only UDP/TCP, fresh REFUSED wins.
"""
import json
import os
import re
import sqlite3
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_panel_host import Client, login, make_client  # noqa: E402

NOW = 1_800_000_000
NODE_IP = "45.33.20.9"
REPORTED_IP = "45.33.20.10"
CLIENT_IP = "203.0.113.99"
FA_RE = re.compile(r"[؀-ۿ]")


def plain_report(**overrides):
    rep = {
        "udp_listening": True, "tcp_listening": True, "port": 53,
        "bind_address": NODE_IP + ":53", "bind_error": "",
        "firewall_ok": True, "firewall_error": "",
        "scope": "gateway", "last_query_at": 0,
        "last_query_ip": "", "last_query_protocol": "",
        "refused_count": 0, "last_refused_at": 0,
        "last_refused_ip": "", "last_refused_protocol": "",
        "received_at": NOW,
    }
    rep.update(overrides)
    return rep


def plain_probe(**overrides):
    probe = {
        "udp_ok": True, "tcp_ok": True,
        "udp_inconclusive": False, "tcp_inconclusive": False,
        "udp_rcode": "REFUSED", "tcp_rcode": "REFUSED",
        "checked_at": NOW, "verified_at": NOW, "error": "",
        "ip": NODE_IP, "fail_streak": 0,
    }
    probe.update(overrides)
    return probe


class Round83Base(unittest.TestCase):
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

    def seed_gateway(self, probe=None, report=None, **overrides):
        values = {
            "name": "gw1", "server_ip": NODE_IP,
            "last_reported_ip": REPORTED_IP,
            "guide_primary": NODE_IP, "guide_secondary": "",
            "owner_reseller_id": "", "enabled": 1,
            "approval_status": "approved",
            "last_heartbeat_at": NOW,
            "last_health_status": "serving",
            "plain_dns_json": json.dumps(
                report if report is not None else plain_report()),
            "plain_probe_json": json.dumps(probe) if probe else "",
            "recent_queries_json": "[]",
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
            return panel.get_gateway(conn, "gw1")
        finally:
            conn.close()


class NodesRefreshTest(Round83Base):
    def test_admin_nodes_refresh_only_while_reinstall_active(self):
        self.seed_gateway()
        body = self.client.get("/admin/nodes")["body"]
        self.assertNotIn("live-refresh-toggle", body)
        self.execute(
            "UPDATE gateways SET reinstall_id='r1',"
            "reinstall_state='running',"
            "reinstall_requested_at=?,reinstall_expires_at=?,"
            "reinstall_status_updated_at=? WHERE id='gw1'",
            (NOW - 60, NOW + 1800, NOW - 30))
        body = self.client.get("/admin/nodes")["body"]
        self.assertIn("live-refresh-toggle", body)
        self.execute(
            "UPDATE gateways SET reinstall_state='succeeded' "
            "WHERE id='gw1'")
        body = self.client.get("/admin/nodes")["body"]
        self.assertNotIn("live-refresh-toggle", body)
        # ?live=1 still forces it.
        body = self.client.get("/admin/nodes?live=1")["body"]
        self.assertIn("live-refresh-toggle", body)

    def test_reseller_nodes_refresh_while_reinstall_pending(self):
        self.execute(
            "INSERT INTO resellers(id,username,password_hash,"
            "name,brand_name,enabled,node_mode,allowed_plans,"
            "created_at,updated_at) VALUES('res1','resone',?,"
            "'Res','Brand',1,'own','[\"gaming\"]',?,?)",
            (panel.hash_password("reseller-pass",
                                 iterations=1000), NOW, NOW))
        self.seed_gateway(
            owner_reseller_id="res1", reinstall_id="r1",
            reinstall_state="pending",
            reinstall_requested_at=NOW - 60,
            reinstall_expires_at=NOW + 1800)
        rc = Client(self.client.app)
        rc.get("/reseller/login")
        resp = rc.post_form("/reseller/login", {
            "username": "resone", "password": "reseller-pass"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        body = rc.get("/reseller/nodes")["body"]
        self.assertIn("live-refresh-toggle", body)

    def test_details_deferral_capped_others_kept(self):
        html = panel.live_refresh_html(15, "en")
        self.assertIn("detailsSince", html)
        self.assertIn("60000", html)
        for guard in (".modal.open", "document.hidden",
                      "__rmdFormDirty", "activeElement"):
            self.assertIn(guard, html)


class TerminalClampTest(Round83Base):
    def test_reinstall_terminal_older_than_running_lands(self):
        self.seed_gateway(
            reinstall_id="req-1", reinstall_state="running",
            reinstall_requested_at=NOW - 600,
            reinstall_expires_at=NOW + 1800,
            reinstall_status_updated_at=NOW,
            reinstall_message="working")
        conn = self.conn()
        try:
            panel._record_reinstall_status(
                conn, panel.get_gateway(conn, "gw1"),
                {"reinstall_status": {
                    "id": "req-1", "state": "succeeded",
                    "message": "done", "updated_at": NOW - 120}},
                NOW)
            conn.commit()
            row = panel.get_gateway(conn, "gw1")
            self.assertEqual(row["reinstall_state"], "succeeded")
            self.assertEqual(row["reinstall_message"], "done")
            # Stored time clamped forward, never backwards.
            self.assertEqual(
                row["reinstall_status_updated_at"], NOW)
            # Terminal never regresses.
            panel._record_reinstall_status(
                conn, panel.get_gateway(conn, "gw1"),
                {"reinstall_status": {
                    "id": "req-1", "state": "running",
                    "message": "again", "updated_at": NOW + 60}},
                NOW + 60)
            conn.commit()
            self.assertEqual(
                panel.get_gateway(conn, "gw1")["reinstall_state"],
                "succeeded")
            # A superseded id is still refused.
            conn.execute(
                "UPDATE gateways SET reinstall_id='req-2',"
                "reinstall_state='running',"
                "reinstall_status_updated_at=? WHERE id='gw1'",
                (NOW,))
            conn.commit()
            panel._record_reinstall_status(
                conn, panel.get_gateway(conn, "gw1"),
                {"reinstall_status": {
                    "id": "req-1", "state": "failed",
                    "message": "stale", "updated_at": NOW - 120}},
                NOW)
            conn.commit()
            row = panel.get_gateway(conn, "gw1")
            self.assertEqual(row["reinstall_state"], "running")
            self.assertNotEqual(row["reinstall_message"], "stale")
        finally:
            conn.close()

    def test_benchmark_terminal_older_than_running_lands(self):
        self.seed_gateway(
            benchmark_id="b1", benchmark_state="running",
            benchmark_requested_at=NOW - 600,
            benchmark_expires_at=NOW + 1800,
            benchmark_status_updated_at=NOW,
            benchmark_message="working")
        conn = self.conn()
        try:
            panel._record_benchmark_result(
                conn, panel.get_gateway(conn, "gw1"),
                {"benchmark_result": {
                    "id": "b1", "state": "failed",
                    "message": "no upstream",
                    "updated_at": NOW - 120, "upstreams": []}},
                NOW)
            conn.commit()
            row = panel.get_gateway(conn, "gw1")
            self.assertEqual(row["benchmark_state"], "failed")
            self.assertEqual(
                row["benchmark_status_updated_at"], NOW)
            panel._record_benchmark_result(
                conn, panel.get_gateway(conn, "gw1"),
                {"benchmark_result": {
                    "id": "b1", "state": "running",
                    "message": "again", "updated_at": NOW + 60,
                    "upstreams": []}}, NOW + 60)
            conn.commit()
            self.assertEqual(
                panel.get_gateway(conn, "gw1")["benchmark_state"],
                "failed")
        finally:
            conn.close()


class PlainDnsVerdictTest(Round83Base):
    def verdict(self, now=NOW, en=True):
        return panel._plain_dns_verdict(
            self.gateway(), now, en=en, admin_detail=True)

    def test_window_age_heartbeat_listener_and_primary(self):
        # 900s old: past the old 420s window, inside the new
        # one (30 probe cadences); age is shown.
        self.seed_gateway(probe=plain_probe(
            checked_at=NOW - 900, verified_at=NOW - 900))
        verified, _inc, status, _diag = self.verdict()
        self.assertTrue(verified, status)
        self.assertIn("Last successful external check", status)
        self.assertIn("15 min ago", status)
        # Stale heartbeat drops verified.
        self.execute(
            "UPDATE gateways SET last_heartbeat_at=? "
            "WHERE id='gw1'", (NOW - 1000,))
        self.assertFalse(self.verdict()[0])
        self.execute(
            "UPDATE gateways SET last_heartbeat_at=? "
            "WHERE id='gw1'", (NOW,))
        # Down listener drops verified.
        self.execute(
            "UPDATE gateways SET plain_dns_json=? WHERE id='gw1'",
            (json.dumps(plain_report(udp_listening=False)),))
        self.assertFalse(self.verdict()[0])
        self.execute(
            "UPDATE gateways SET plain_dns_json=? WHERE id='gw1'",
            (json.dumps(plain_report()),))
        # A verdict for another address is not the Primary's.
        self.execute(
            "UPDATE gateways SET plain_probe_json=? "
            "WHERE id='gw1'",
            (json.dumps(plain_probe(
                ip=REPORTED_IP, checked_at=NOW - 900,
                verified_at=NOW - 900)),))
        self.assertFalse(self.verdict()[0])

    def test_definite_fail_hysteresis_drops_on_third(self):
        self.seed_gateway(probe=plain_probe())
        conn = self.conn()
        try:
            for i in range(3):
                fail = plain_probe(
                    udp_ok=False, tcp_ok=False, udp_rcode="",
                    tcp_rcode="", checked_at=NOW + 60 * (i + 1),
                    verified_at=0, error="timeout")
                self.assertTrue(panel._apply_plain_probe_verdict(
                    conn, "gw1", fail))
                conn.commit()
                stored = panel._plain_dns_probe_stored(
                    panel.get_gateway(conn, "gw1"))
                if i < 2:
                    self.assertTrue(stored["udp_ok"], stored)
                    self.assertEqual(stored["verified_at"], NOW)
                else:
                    self.assertFalse(stored["udp_ok"], stored)
        finally:
            conn.close()

    def test_checked_at_stamped_at_probe_end(self):
        ticks = [1000]

        def exchange(proto, ip, port, timeout=3.0):
            ticks[0] += 10
            return "REFUSED"

        with mock.patch.object(
                panel, "_plain_dns_exchange",
                side_effect=exchange), \
                mock.patch.object(
                    panel.time, "time",
                    side_effect=lambda: ticks[0]):
            result = panel._external_plain_dns_probe(NODE_IP)
        self.assertTrue(result["udp_ok"] and result["tcp_ok"])
        self.assertGreater(result["checked_at"], 1000)
        self.assertEqual(result["checked_at"], ticks[0])

    def test_probe_dials_delivered_primary_only(self):
        self.seed_gateway()
        gateway = self.gateway()
        self.assertEqual(
            panel.gateway_dns_pair(gateway)[0], NODE_IP)
        seen = []

        class FakeThread:
            def __init__(self, target=None, daemon=None):
                self.target = target

            def start(self):
                self.target()

        app = types.SimpleNamespace(
            cfg={"db_path": self.client.db_path})
        fields = {"server_ip": "45.33.20.99",
                  "secondary_public_ip": "45.33.20.98",
                  "transports": {}}
        with mock.patch.object(
                panel.threading, "Thread", FakeThread), \
                mock.patch.object(
                    panel, "_claim_plain_probe",
                    return_value="tok"), \
                mock.patch.object(
                    panel, "_external_plain_dns_probe",
                    side_effect=lambda ip, port=53:
                    seen.append(ip) or plain_probe(ip=ip)), \
                mock.patch.object(
                    panel, "_probe_write_with_retry",
                    return_value=True):
            panel._maybe_plain_dns_probe(
                app, gateway, fields, NOW)
        self.assertEqual(seen, [NODE_IP])


class ManualPlanApiTest(Round83Base):
    def auth(self):
        body = self.client.get(
            "/admin/settings?tab=advanced")["body"]
        match = re.search(r"rmd_api_[A-Za-z0-9_-]+", body)
        self.assertIsNotNone(match)
        return {"Authorization": "Bearer " + match.group(0)}

    def test_price_only_patch_keeps_manual_and_cap(self):
        cap = 100 * 1024 ** 3
        self.execute(
            "INSERT INTO sales_offers(id,owner,kind,title_fa,"
            "title_en,plan,allowed_plans,duration_months,"
            "duration_days,traffic_cap_bytes,max_users,"
            "max_clients,price,enabled,sort,billing_mode,"
            "created_at,updated_at) VALUES('offer-manual',"
            "'main','reseller','دستی','Manual','gaming',"
            "'[\"gaming\"]',1,0,?,10,1,300000,1,0,'manual',?,?)",
            (cap, NOW, NOW))
        auth = self.auth()
        resp = self.client.request(
            "GET", "/api/v1/plans/offer-manual", headers=auth)
        self.assertEqual(resp["status"], 200, resp["body"])
        plan = json.loads(resp["body"])["data"]["plan"]
        self.assertEqual(plan["billing_mode"], "manual")
        for method in ("PATCH", "PUT"):
            resp = self.client.request(
                method, "/api/v1/plans/offer-manual",
                json_body={"price": 310000}, headers=auth)
            self.assertEqual(resp["status"], 200, resp["body"])
            plan = json.loads(resp["body"])["data"]["plan"]
            self.assertEqual(plan["price"], 310000)
            self.assertEqual(plan["billing_mode"], "manual")
            self.assertEqual(plan["traffic_cap_bytes"], cap)


class GuideSecondaryTest(Round83Base):
    def test_secondary_readonly_always_empty(self):
        self.seed_gateway()
        body = self.client.get(
            "/admin/settings?tab=advanced")["body"]
        self.assertNotIn('name="guide_secondary"', body)
        self.assertIn("readonly", body)
        self.assertNotIn("only if shown", body)
        self.assertNotIn("فقط اگر نمایش", body)
        # A typed Secondary is still rejected and never stored.
        resp = self.client.post_form(
            "/admin/advanced/guide/gw1", {
                "guide_primary": NODE_IP,
                "guide_secondary": REPORTED_IP,
                "guide_doh_url": "", "guide_public_ip": ""})
        self.assertEqual(resp["status"], 400, resp["body"][:300])
        self.assertEqual(self.gateway()["guide_secondary"], "")


class OrdersRouteTest(Round83Base):
    def test_no_admin_orders_anywhere(self):
        self.assertEqual(
            self.client.get("/admin/orders")["status"], 404)
        for role in ("admin", "viewer", "operator"):
            self.assertFalse(panel.admin_role_forbidden(
                role, "/admin/orders", "GET"), role)
        body = self.client.get("/admin/dashboard")["body"]
        self.assertNotIn("/admin/orders", body)


class UpdateLanguageTest(unittest.TestCase):
    def fake_app(self):
        return types.SimpleNamespace(cfg={})

    def test_kick_messages_bilingual(self):
        app = self.fake_app()
        with mock.patch.object(
                panel, "_claim_update_run",
                return_value=({"joined": True}, "")), \
                mock.patch.object(
                    panel, "_update_busy_message",
                    return_value="busy"):
            ok, msg = panel._kick_panel_update(app, lang="en")
            self.assertTrue(ok)
            self.assertIsNone(FA_RE.search(msg), msg)
            ok, msg = panel._kick_panel_update(app, lang="fa")
            self.assertIsNotNone(FA_RE.search(msg), msg)
            ok, msg = panel._kick_panel_rollback(app, lang="en")
            self.assertTrue(ok)
            self.assertIsNone(FA_RE.search(msg), msg)
            ok, msg = panel._kick_panel_rollback(app, lang="fa")
            self.assertIsNotNone(FA_RE.search(msg), msg)
        with mock.patch.object(
                panel, "_claim_update_run",
                return_value=({"token": "t"}, "")), \
                mock.patch.object(
                    panel, "_run_update_thread",
                    return_value=True):
            ok, msg = panel._kick_panel_update(app, lang="en")
            self.assertTrue(ok)
            self.assertIn("started in the background", msg)
            self.assertIsNone(FA_RE.search(msg), msg)
            ok, msg = panel._kick_panel_rollback(app, lang="en")
            self.assertTrue(ok)
            self.assertIn("started in the", msg)
            self.assertIsNone(FA_RE.search(msg), msg)
            ok, msg = panel._kick_panel_update(app, lang="fa")
            self.assertIsNotNone(FA_RE.search(msg), msg)

    def test_busy_message_bilingual(self):
        info = {"action": "update", "version": "1.2.34",
                "phase": "sync", "started_wall": 0,
                "progress_wall": 0}
        en = panel._update_busy_message(
            self.fake_app(), info, lang="en")
        self.assertIn("in progress (phase: sync)", en)
        self.assertIn("already running", en)
        self.assertIsNone(FA_RE.search(en), en)
        fa = panel._update_busy_message(
            self.fake_app(), info, lang="fa")
        self.assertIn("در حال انجام است", fa)


class DnsTestResultTest(Round83Base):
    def result(self, entries, refused_at=0):
        self.execute(
            "UPDATE gateways SET recent_queries_json=?,"
            "plain_dns_json=? WHERE id='gw1'",
            (json.dumps(entries), json.dumps(plain_report(
                last_refused_at=refused_at,
                last_refused_ip=CLIENT_IP if refused_at else "",
                last_refused_protocol="UDP" if refused_at else "",
                refused_count=1 if refused_at else 0))))
        conn = self.conn()
        try:
            gateway = panel.get_gateway(conn, "gw1")
            node = conn.execute(
                "SELECT * FROM nodes WHERE id='n1'").fetchone()
            user = {"username": "u1",
                    "registered_ip": CLIENT_IP}
            req = types.SimpleNamespace(ip=CLIENT_IP)
            return panel._dns_test_result(
                conn, user, None, gateway, node, req, NOW, "en")
        finally:
            conn.close()

    def entry(self, action, protocol, at=NOW - 30):
        return {"timestamp": at, "client_ip": CLIENT_IP,
                "account_name": "u1", "protocol": protocol,
                "domain": "game.example", "action": action,
                "tenant_id": "t1"}

    def test_failed_actions_are_not_seen(self):
        self.seed_gateway(probe=plain_probe())
        for action, protocol in (("REFUSED", "UDP"),
                                 ("BLOCK", "DoH"),
                                 ("PROXY_FAILED", "UDP"),
                                 ("", "UDP")):
            result = self.result([self.entry(action, protocol)])
            self.assertEqual(result["verdict"], "not_seen",
                             (action, result))
            self.assertFalse(result["last_query"]["seen"])
            self.assertFalse(result["plain_query_seen"])

    def test_plain_sign_only_udp_tcp_success(self):
        self.seed_gateway(probe=plain_probe())
        result = self.result([self.entry("PROXY", "DoH")])
        self.assertEqual(result["verdict"], "seen")
        self.assertFalse(result["plain_query_seen"])
        result = self.result([self.entry("DIRECT", "TCP")])
        self.assertEqual(result["verdict"], "seen")
        self.assertTrue(result["plain_query_seen"])
        result = self.result([self.entry("PROXY", "UDP")])
        self.assertTrue(result["plain_query_seen"])

    def test_fresh_refused_wins_over_older_success(self):
        self.seed_gateway(probe=plain_probe())
        result = self.result(
            [self.entry("REFUSED", "UDP", NOW - 20)],
            refused_at=NOW - 20)
        self.assertEqual(result["verdict"], "refused")
        result = self.result(
            [self.entry("PROXY", "UDP", NOW - 120)],
            refused_at=NOW - 20)
        self.assertEqual(result["verdict"], "refused", result)
        self.assertTrue(result["next_steps"])
        # A success after the refusal proves recovery.
        result = self.result(
            [self.entry("PROXY", "UDP", NOW - 10)],
            refused_at=NOW - 120)
        self.assertEqual(result["verdict"], "seen", result)


if __name__ == "__main__":
    unittest.main()
