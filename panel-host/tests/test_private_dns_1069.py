# -*- coding: utf-8 -*-
"""1.0.69 host panel: dedicated node Private DNS (DoT) on the
whole Android phone + an honest DNS connection test.

The hostname/derived DoH URL are only shown when really usable
(valid ACME domain, issuance proven for that same domain,
unexpired cert, transport enabled AND node-reported running);
a manual DoH override is preserved with its readiness stated.
The connection test reports only what the panel can see and
never echoes queried domains or claims all traffic uses DNS.
"""
import json
import os
import sqlite3
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_panel_host import Client, login, make_client  # noqa: E402

NOW = 1_800_000_000
CERT_OK = 1_900_000_000
CLIENT_IP = "198.51.100.7"
HOSTNAME = "dns.node.example.com"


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
        "external_probe_checked_at": NOW, "external_probe_error": "",
        "transports_available": 1, "transports_error": "",
        "enabled": 1, "approval_status": "approved",
        "last_heartbeat_at": NOW,
        "last_health_status": "serving", "last_error": "",
    }
    gw.update(overrides)
    return gw


class GatewayGuideTest(unittest.TestCase):
    def guide(self, **overrides):
        return panel.gateway_guide(
            ready_gateway(**overrides), now=NOW, lang="fa")

    def test_ready_hostname_and_doh_8443(self):
        guide = self.guide()
        self.assertEqual(guide["private_dns_hostname"], HOSTNAME)
        self.assertTrue(guide["dot_ready"])
        self.assertTrue(guide["private_dns_ready"])
        self.assertTrue(guide["doh_ready"])
        self.assertEqual(
            guide["doh_url"],
            "https://%s:8443/dns-query" % HOSTNAME)
        self.assertEqual(guide["cert_not_after"], CERT_OK)
        self.assertEqual(guide["cert_status_key"], "valid")
        self.assertIn("گواهی معتبر است", guide["cert_status"])
        self.assertNotIn("issued:", guide["cert_status"])

    def test_each_gate_hides_hostname(self):
        cases = [
            ({"acme_domain": "not a domain"}, "invalid_domain"),
            ({"acme_domain": ""}, "not_configured"),
            ({"acme_status": "issued:other.example.com"},
             "mismatch"),
            ({"acme_status": "issued"}, "unconfirmed"),
            ({"acme_status": "requested", "transports_available": 0}, "requested"),
            ({"acme_status": "failed: rate limited"}, "failed"),
            ({"acme_status": "weird-raw-status"}, "unknown"),
            ({"cert_not_after": NOW - 1}, "expired"),
            ({"cert_not_after": None}, "unknown_expiry"),
        ]
        for overrides, key in cases:
            guide = self.guide(**overrides)
            self.assertEqual(guide["private_dns_hostname"], "",
                             overrides)
            self.assertFalse(guide["dot_ready"], overrides)
            self.assertFalse(guide["doh_ready"], overrides)
            self.assertEqual(guide["doh_url"], "", overrides)
            self.assertEqual(guide["cert_status_key"], key,
                             overrides)
            # Human status, never the raw node status.
            self.assertNotIn("weird-raw-status",
                             guide["cert_status"])
            self.assertNotIn("issued:", guide["cert_status"])
        # Transport gates: cert valid but not enabled/running.
        for overrides in ({"dot_enabled": 0}, {"dot_running": 0}):
            guide = self.guide(**overrides)
            self.assertEqual(guide["private_dns_hostname"], "")
            self.assertFalse(guide["dot_ready"])
            self.assertTrue(guide["doh_ready"], overrides)
        for overrides in ({"doh_enabled": 0}, {"doh_running": 0}):
            guide = self.guide(**overrides)
            self.assertEqual(guide["doh_url"], "")
            self.assertFalse(guide["doh_ready"])
            self.assertEqual(guide["private_dns_hostname"],
                             HOSTNAME, overrides)
        # Round 25: node self-probe alone is not ready; the
        # panel-side external probe must be fresh and successful.
        guide = self.guide(external_dot_probe_ok=0)
        self.assertFalse(guide["dot_ready"])
        # Round 37: verified hostname stays empty until
        # ready; configured name rides unverified field.
        self.assertEqual(guide["private_dns_hostname"], "")
        self.assertEqual(
            guide["private_dns_hostname_configured"], HOSTNAME)
        self.assertTrue(
            guide["private_dns_hostname_unverified"])
        guide = self.guide(external_probe_checked_at=NOW - 421)
        self.assertFalse(guide["dot_ready"])
        self.assertFalse(guide["doh_ready"])
        # Round 26: panel egress blocked (control probe failed
        # too) is inconclusive, not a false not-ready forever;
        # ready rests on the node's fresh probe with a warning.
        guide = self.guide(external_dot_probe_ok=0,
                           external_dot_inconclusive=1)
        self.assertFalse(guide["dot_ready"])
        self.assertEqual(guide["private_dns_hostname"], "")
        self.assertEqual(guide["private_dns_hostname_configured"], HOSTNAME)
        self.assertIn("تأیید نشده", guide["private_dns_status"])
        # Round 27: same for DoH (panel egress 8443 blocked).
        guide = self.guide(external_doh_probe_ok=0,
                           external_doh_inconclusive=1)
        self.assertFalse(guide["doh_ready"])
        self.assertIn("تأیید نشده", guide["doh_status"])
        # Round 26: each transport status quotes only its own
        # probe error (live bug: DoH status quoted the DoT EOF
        # while DoH answered real queries). Round 31: that raw
        # detail is admin-only; the buyer status is generic.
        guide = panel.gateway_guide(
            ready_gateway(
                external_dot_probe_ok=0, external_doh_probe_ok=0,
                external_probe_error=(
                    "external DoT %s:853: EOF; "
                    "external DoH %s:8443: refused"
                    % (HOSTNAME, HOSTNAME))),
            now=NOW, lang="fa", admin_detail=True)
        self.assertIn("853: EOF", guide["private_dns_status"])
        self.assertNotIn("8443", guide["private_dns_status"])
        self.assertIn("8443: refused", guide["doh_status"])
        self.assertNotIn("853: EOF", guide["doh_status"])
        # Missing transport keys never count as really enabled.
        gw = ready_gateway()
        del gw["dot_enabled"], gw["doh_running"]
        guide = panel.gateway_guide(gw, now=NOW)
        self.assertFalse(guide["dot_ready"])
        self.assertFalse(guide["doh_ready"])
        # Stored NULL desired state is the panel default (on).
        guide = self.guide(dot_enabled=None, doh_enabled=None)
        self.assertTrue(guide["dot_ready"])
        self.assertTrue(guide["doh_ready"])

    def test_manual_doh_override_preserved_with_status(self):
        # Round 29: an unprobed override is never handed to
        # buyers; only a fresh successful probe delivers it.
        guide = self.guide(
            doh_running=0,
            guide_doh_url="https://doh.manual.example.net/query")
        self.assertEqual(guide["doh_url"], "")
        self.assertFalse(guide["doh_ready"])
        # Round 31: a healthy override is still withheld
        # while DoH itself is not ready (node transport down).
        guide = self.guide(
            doh_running=0,
            guide_doh_url="https://doh.manual.example.net/query",
            doh_override_probe_ok=1,
            doh_override_checked_at=NOW,
            doh_override_url="https://doh.manual.example.net/query")
        self.assertEqual(guide["doh_url"], "")
        self.assertFalse(guide["doh_url_is_override"])
        self.assertFalse(guide["doh_ready"])
        # With DoH ready, the fresh-probed override delivers.
        guide = self.guide(
            guide_doh_url="https://doh.manual.example.net/query",
            doh_override_probe_ok=1,
            doh_override_checked_at=NOW,
            doh_override_url="https://doh.manual.example.net/query")
        self.assertEqual(
            guide["doh_url"],
            "https://doh.manual.example.net/query")
        self.assertTrue(guide["doh_url_is_override"])
        self.assertTrue(guide["doh_ready"])
        # Public-resolver / private / non-https overrides drop.
        for bad in ("https://dns.google/dns-query",
                    "https://192.168.1.1/dns-query",
                    "http://doh.example.net/dns-query"):
            self.assertEqual(
                self.guide(doh_running=0,
                           guide_doh_url=bad)["doh_url"], "", bad)

    def test_master_domain_suppressed_for_reseller(self):
        gw = ready_gateway(domain=HOSTNAME)
        guide = panel.gateway_guide(
            gw, now=NOW, reseller_id="reseller-1", lang="fa")
        self.assertEqual(guide["private_dns_hostname"], "")
        self.assertEqual(guide["doh_url"], "")
        self.assertFalse(guide["dot_ready"])
        self.assertIsNone(guide["cert_not_after"])
        self.assertNotIn(HOSTNAME, guide["private_dns_status"])
        self.assertNotIn(HOSTNAME, guide["cert_status"])
        # The owning reseller does see their own hostname.
        own = panel.gateway_guide(
            ready_gateway(owner_reseller_id="reseller-1"),
            now=NOW, reseller_id="reseller-1")
        self.assertEqual(own["private_dns_hostname"], HOSTNAME)

    def test_acme_form_validation(self):
        def parse(domain, email=""):
            req = types.SimpleNamespace(
                form={"acme_domain": domain, "acme_email": email})
            return panel._parse_acme_form(req, False)
        self.assertEqual(parse(HOSTNAME, "Ops@Example.com"),
                         (HOSTNAME, "Ops@example.com", ""))
        self.assertEqual(parse(HOSTNAME), (HOSTNAME, "", ""))
        for bad in ("", "https://" + HOSTNAME, HOSTNAME + ":853",
                    HOSTNAME + "/path", "*." + HOSTNAME,
                    "203.0.113.5", "dns_google.com", "localhost",
                    "dns.google"):
            domain, _email, error = parse(bad)
            self.assertEqual(domain, "", bad)
            self.assertTrue(error, bad)
        for bad_email in ("not-an-email", "a@b", "a b@example.com",
                          "a@@example.com"):
            _d, _e, error = parse(HOSTNAME, bad_email)
            self.assertTrue(error, bad_email)


class PrivateDnsPanelTest(unittest.TestCase):
    def setUp(self):
        self.clock = [NOW]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0])
        login(self.client)
        self.panel = self.client.app.panel_app
        self.client.cookies["wpd_lang"] = "fa"
        self.seed_gateway("gw1", owner="")
        self.seed_node_user("node1", "gw1", "u1", "buyer1",
                            reseller_id="",
                            registered_ip=CLIENT_IP)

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

    def rows(self, sql, params=()):
        conn = self.conn()
        try:
            return [dict(r) for r in
                    conn.execute(sql, params).fetchall()]
        finally:
            conn.close()

    def seed_gateway(self, gid, owner="", **overrides):
        values = {
            "name": gid, "server_ip": "203.0.113.5", "domain": "",
            "guide_primary": "203.0.113.5",
            "owner_reseller_id": owner,
            "acme_domain": HOSTNAME,
            "acme_email": "ops@example.com",
            "acme_status": "issued:" + HOSTNAME,
            "cert_not_after": CERT_OK,
            "doh_enabled": 1, "dot_enabled": 1,
            "doh_running": 1, "dot_running": 1,
        "doh_probe_ok": 1, "dot_probe_ok": 1,
        "probe_checked_at": NOW, "probe_error": "",
        "external_doh_probe_ok": 1, "external_dot_probe_ok": 1,
        "external_probe_checked_at": NOW, "external_probe_error": "",
            "transports_available": 1,
            "last_heartbeat_at": NOW,
            "last_health_status": "serving",
            "recent_queries_json": json.dumps([{
                "timestamp": "2027-01-15T08:00:00Z",
                "client_ip": CLIENT_IP,
                "account_name": "buyer1",
                "protocol": "DoT", "domain": "secret-game.example",
                "action": "PROXY", "latency_ms": 9,
                "tenant_id": "tenant1",
            }]),
            "recent_queries_at": NOW,
        }
        values.update(overrides)
        cols = ",".join(values)
        marks = ",".join("?" for _ in values)
        self.execute(
            "INSERT INTO gateways(id,%s,enabled,approval_status,"
            "created_at,updated_at) VALUES(?,%s,1,'approved',?,?)"
            % (cols, marks),
            (gid, *values.values(), NOW, NOW))

    def seed_node_user(self, node_id, gateway_id, user_id,
                       username, reseller_id="",
                       registered_ip="", token="sub-token-1"):
        self.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,"
            "created_at,updated_at) VALUES(?,?,?,?,?,?)",
            (node_id, gateway_id,
             "tenant1" if node_id == "node1"
             else "tenant-" + node_id, node_id, NOW, NOW))
        self.execute(
            "INSERT INTO node_users(id,node_id,username,plan,"
            "registered_ip,reseller_id,sub_token_hash,"
            "reg_password_hash,created_at,updated_at) "
            "VALUES(?,?,?,'gaming',?,?,?,?,?,?)",
            (user_id, node_id, username, registered_ip,
             reseller_id, panel.node_secret_hash(token),
             panel.node_secret_hash("reg-pass"), NOW, NOW))

    def seed_reseller(self, rid, username, node_mode="own"):
        self.execute(
            "INSERT INTO resellers(id,username,password_hash,name,"
            "brand_name,node_mode,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (rid, username,
             panel.hash_password("Reseller-Pass-1",
                                 iterations=1000),
             username, username, node_mode, NOW, NOW))

    def reseller_client(self, username):
        client = Client(self.client.app)
        client.cookies["wpd_lang"] = "fa"
        client.get("/reseller/login")
        resp = client.post_form(
            "/reseller/login",
            {"username": username,
             "password": "Reseller-Pass-1"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        return client

    # -- subscription surfaces ------------------------------------
    def test_subscription_page_api_values_delivery(self):
        body = self.client.get("/sub/sub-token-1")["body"]
        self.assertIn("نام میزبان Private DNS", body)
        self.assertIn('data-copy="%s"' % HOSTNAME, body)
        self.assertIn("فعال و آمادهٔ استفاده است", body)
        self.assertIn("گواهی معتبر است", body)
        self.assertIn(
            "https://%s:8443/dns-query" % HOSTNAME, body)
        # Android mobile-data vs Wi-Fi, honestly separated.
        self.assertIn('data-device="android-data"', body)
        self.assertIn('data-device="android"', body)
        self.assertIn("Wi-Fi را خاموش کن", body)
        self.assertIn("اول", body)
        self.assertIn("با همان دیتا", body)
        self.assertIn("Automatic", body)
        self.assertIn("IP عددی یا", body)
        self.assertIn("آدرس DoH را اینجا وارد نکن", body)
        self.assertIn("فقط برای همان یک شبکهٔ Wi-Fi", body)
        self.assertIn("DNS Changer", body)
        self.assertIn("نمی‌تواند گوشی", body)
        self.assertIn("IPv6", body)
        self.assertIn("نشت", body)
        self.assertIn('action="/sub/sub-token-1/dns-test"', body)
        self.assertIn("تست اتصال DNS", body)
        self.assertNotIn("secret-game.example", body)

        resp = self.client.get("/api/sub/sub-token-1")
        self.assertEqual(resp["status"], 200, resp["body"][:200])
        dns = json.loads(resp["body"])["dns"]
        self.assertEqual(dns["private_dns_hostname"], HOSTNAME)
        self.assertTrue(dns["dot_ready"])
        self.assertTrue(dns["doh_ready"])
        self.assertEqual(
            dns["doh_url"],
            "https://%s:8443/dns-query" % HOSTNAME)
        self.assertEqual(dns["cert_not_after"], CERT_OK)
        self.assertIn("گواهی معتبر است", dns["cert_status"])

        conn = self.conn()
        try:
            user = conn.execute(
                "SELECT * FROM node_users WHERE id='u1'"
            ).fetchone()
            req = types.SimpleNamespace(lang="fa", ip=CLIENT_IP)
            values = panel.subscription_values(
                conn, user, None, req, now=NOW)
            self.assertEqual(values["private_dns_hostname"],
                             HOSTNAME)
            self.assertTrue(values["dot_ready"])
            self.assertTrue(values["doh_ready"])
            for token in ("private_dns_hostname",
                          "private_dns_status", "doh_url",
                          "doh_status", "cert_status"):
                self.assertIn(token, panel.SUB_THEME_TOKENS)
                self.assertIn(token, values)
            rendered = panel.render_theme_tokens(
                "{{private_dns_hostname}} {{doh_url}}", values)
            self.assertIn(HOSTNAME, rendered)
            self.assertIn(":8443/dns-query", rendered)
            delivery = panel._reg_password_note(
                self.panel, conn, user, "fa")
            self.assertIn("نام میزبان Private DNS", delivery)
            self.assertIn('data-copy="%s"' % HOSTNAME, delivery)
            self.assertIn("گواهی معتبر است", delivery)
            fields = panel._rest_delivery_fields(
                self.panel, conn, user)
            self.assertEqual(fields["private_dns_hostname"],
                             HOSTNAME)
            self.assertTrue(fields["dot_ready"])
        finally:
            conn.close()

    def test_dns_test_seen_not_seen_privacy_and_limits(self):
        resp = self.client.request(
            "POST", "/sub/sub-token-1/dns-test?format=json",
            form={})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        data = json.loads(resp["body"])
        self.assertEqual(data["verdict"], "seen")
        self.assertTrue(data["current_ip_registered"])
        self.assertTrue(data["node_online"])
        self.assertTrue(data["dot_ready"])
        self.assertTrue(data["doh_ready"])
        self.assertTrue(data["last_query"]["seen"])
        self.assertTrue(
            data["last_query"]["seen_from_current_ip"])
        self.assertTrue(data["last_query"]["seen_for_account"])
        self.assertEqual(data["last_query"]["protocol"], "DoT")
        self.assertNotIn("secret-game.example", resp["body"])
        self.assertIn("ثابت نمی‌کند همهٔ ترافیک گوشی",
                      data["note"])

        # HTML form result renders on the subscription page.
        resp = self.client.post_form(
            "/sub/sub-token-1/dns-test", {}, csrf=False)
        self.assertEqual(resp["status"], 200, resp["body"][:200])
        self.assertIn("نشانهٔ اتصال دیده شد", resp["body"])
        self.assertNotIn("secret-game.example", resp["body"])

        # Not seen: unregistered IP + empty query batch gives
        # concrete next steps, still no domain echo.
        self.execute(
            "UPDATE node_users SET registered_ip='203.0.113.99' "
            "WHERE id='u1'")
        self.execute(
            "UPDATE gateways SET recent_queries_json='[]' "
            "WHERE id='gw1'")
        resp = self.client.request(
            "POST", "/sub/sub-token-1/dns-test?format=json",
            form={})
        data = json.loads(resp["body"])
        self.assertEqual(data["verdict"], "not_seen")
        self.assertFalse(data["current_ip_registered"])
        self.assertFalse(data["last_query"]["seen"])
        joined = " ".join(data["lines"] + data["next_steps"])
        self.assertIn("Wi-Fi", joined)
        self.assertIn(HOSTNAME, joined)
        self.assertIn("Automatic", joined)
        self.assertIn("VPN", joined)

        # Cross-site POST and bad token are refused.
        resp = self.client.request(
            "POST", "/sub/sub-token-1/dns-test?format=json",
            form={}, headers={"Origin": "https://evil.example"})
        self.assertEqual(resp["status"], 403)
        resp = self.client.request(
            "POST", "/sub/no-such-token/dns-test?format=json",
            form={})
        self.assertEqual(resp["status"], 404)

        # Rate limit: 10 tests / 10 min per IP+token. Three
        # valid + one bad-token attempt already counted for
        # this IP; fill the window, then expect 429.
        for _ in range(10):
            resp = self.client.request(
                "POST", "/sub/sub-token-1/dns-test?format=json",
                form={})
            if resp["status"] == 429:
                break
        self.assertEqual(resp["status"], 429)

    def test_admin_node_page_human_status_and_copy(self):
        self.execute(
            "UPDATE gateways SET acme_status='requested' "
            "WHERE id='gw1'")
        body = self.client.get("/admin/nodes")["body"]
        self.assertIn("صدور گواهی درخواست شده", body)
        self.assertNotIn(">requested<", body)
        self.assertIn("رکورد A", body)
        self.assertIn("203.0.113.5", body)
        for port in ("80", "853", "8443"):
            self.assertIn(port, body)
        # Ready again: hostname + DoH copy-ready for the admin.
        self.execute(
            "UPDATE gateways SET acme_status=? WHERE id='gw1'",
            ("issued:" + HOSTNAME,))
        body = self.client.get("/admin/nodes")["body"]
        self.assertIn('data-copy="%s"' % HOSTNAME, body)
        self.assertIn(
            'data-copy="https://%s:8443/dns-query"' % HOSTNAME,
            body)
        # ACME form validation on the admin action.
        resp = self.client.post_form(
            "/admin/nodes/gateways/gw1/acme-set",
            {"acme_domain": "https://" + HOSTNAME,
             "acme_email": "bad"})
        self.assertEqual(resp["status"], 400, resp["body"][:200])
        resp = self.client.post_form(
            "/admin/nodes/gateways/gw1/acme-set",
            {"acme_domain": "dns2.node.example.com",
             "acme_email": "ops@example.com"})
        self.assertEqual(resp["status"], 302, resp["body"][:200])
        row = self.rows(
            "SELECT * FROM gateways WHERE id='gw1'")[0]
        self.assertEqual(row["acme_domain"],
                         "dns2.node.example.com")
        self.assertEqual(row["acme_status"], "requested")

    # -- reseller own node + master leak ---------------------------
    def test_reseller_own_node_controls_and_ownership(self):
        self.seed_reseller("res1", "ownres")
        self.seed_reseller("res2", "otherres")
        self.seed_gateway("gw-own", owner="res1")
        self.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,"
            "created_at,updated_at) VALUES('node-own','gw-own',"
            "'tenant-own','Own',?,?)", (NOW, NOW))
        rc = self.reseller_client("ownres")
        body = rc.get("/reseller/nodes")["body"]
        self.assertIn("DoH / DoT", body)
        self.assertIn('data-copy="%s"' % HOSTNAME, body)
        self.assertIn(
            'data-copy="https://%s:8443/dns-query"' % HOSTNAME,
            body)
        self.assertIn(
            "/reseller/nodes/gateways/gw-own/doh-disable", body)
        self.assertIn(
            "/reseller/nodes/gateways/gw-own/dot-disable", body)
        self.assertIn(
            "/reseller/nodes/gateways/gw-own/acme-set", body)
        self.assertIn("رکورد A", body)
        for port in ("853", "8443"):
            self.assertIn(port, body)
        self.assertNotIn("secret-game.example", body)

        resp = rc.post_form(
            "/reseller/nodes/gateways/gw-own/doh-disable", {})
        self.assertEqual(resp["status"], 302, resp["body"][:200])
        row = self.rows(
            "SELECT * FROM gateways WHERE id='gw-own'")[0]
        self.assertEqual(row["doh_enabled"], 0)
        resp = rc.post_form(
            "/reseller/nodes/gateways/gw-own/acme-set",
            {"acme_domain": "bad domain", "acme_email": ""})
        self.assertEqual(resp["status"], 400, resp["body"][:200])
        resp = rc.post_form(
            "/reseller/nodes/gateways/gw-own/acme-set",
            {"acme_domain": "dns.own.example.com",
             "acme_email": "not-an-email"})
        self.assertEqual(resp["status"], 400, resp["body"][:200])
        resp = rc.post_form(
            "/reseller/nodes/gateways/gw-own/acme-set",
            {"acme_domain": "dns.own.example.com",
             "acme_email": "ops@own.example.com"})
        self.assertEqual(resp["status"], 302, resp["body"][:200])
        row = self.rows(
            "SELECT * FROM gateways WHERE id='gw-own'")[0]
        self.assertEqual(row["acme_domain"],
                         "dns.own.example.com")
        self.assertEqual(row["acme_status"], "requested")

        # Another reseller cannot touch this gateway at all.
        other = self.reseller_client("otherres")
        resp = other.post_form(
            "/reseller/nodes/gateways/gw-own/dot-disable", {})
        self.assertEqual(resp["status"], 404, resp["body"][:200])
        resp = other.post_form(
            "/reseller/nodes/gateways/gw-own/acme-set",
            {"acme_domain": "evil.example.com",
             "acme_email": ""})
        self.assertEqual(resp["status"], 404, resp["body"][:200])
        row = self.rows(
            "SELECT * FROM gateways WHERE id='gw-own'")[0]
        self.assertEqual(row["dot_enabled"], 1)
        self.assertEqual(row["acme_domain"],
                         "dns.own.example.com")
        # Master-mode reseller page has no transport controls
        # for master nodes.
        self.seed_reseller("res3", "masterres",
                           node_mode="master")
        mc = self.reseller_client("masterres")
        body = mc.get("/reseller/nodes")["body"]
        self.assertNotIn("acme-set", body)
        self.assertNotIn(HOSTNAME, body)

    def test_master_hostname_not_leaked_to_reseller_buyer(self):
        self.seed_reseller("res1", "ownres")
        self.execute(
            "UPDATE gateways SET domain=? WHERE id='gw1'",
            (HOSTNAME,))
        self.seed_node_user(
            "node2", "gw1", "u2", "resbuyer", reseller_id="res1",
            registered_ip=CLIENT_IP, token="sub-token-2")
        # The tenant differs; account match must not cross it,
        # and the master hostname must not appear anywhere.
        resp = self.client.get("/api/sub/sub-token-2")
        self.assertEqual(resp["status"], 200, resp["body"][:200])
        self.assertNotIn(HOSTNAME, resp["body"])
        dns = json.loads(resp["body"])["dns"]
        self.assertEqual(dns["private_dns_hostname"], "")
        self.assertEqual(dns["doh_url"], "")
        self.assertFalse(dns["dot_ready"])
        body = self.client.get("/sub/sub-token-2")["body"]
        self.assertNotIn(HOSTNAME, body)
        self.assertIn("نام میزبان Private DNS", body)
        self.assertIn("فعال نیست", body)
        conn = self.conn()
        try:
            user = conn.execute(
                "SELECT * FROM node_users WHERE id='u2'"
            ).fetchone()
            reseller = conn.execute(
                "SELECT * FROM resellers WHERE id='res1'"
            ).fetchone()
            req = types.SimpleNamespace(lang="fa", ip=CLIENT_IP)
            values = panel.subscription_values(
                conn, user, reseller, req)
            self.assertEqual(values["private_dns_hostname"], "")
            self.assertEqual(values["doh_url"], "")
            delivery = panel._reg_password_note(
                self.panel, conn, user, "fa")
            self.assertNotIn(HOSTNAME, delivery)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
