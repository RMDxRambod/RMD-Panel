# -*- coding: utf-8 -*-
"""Host split: one role per hostname, unknown hosts get nothing.

- connect.example.com: only the node join/heartbeat API exists;
  everything else answers a neutral, brand-free 404.
- panel.example.com: admin panel + webhook + subscriptions;
  the node API and the reseller panel are closed there.
- reseller.example.com: reseller sign-in/panel only; the admin
  panel is closed there, with a signpost to the correct domain.
- any other Host: neutral 404 (allowlist), unless it is a reseller's
  verified subscription domain.
"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_panel_host import Client, login, make_client  # noqa: E402

CONNECT = {"Host": "connect.example.com"}
MASTER = {"Host": "panel.example.com"}
RESELLER = {"Host": "reseller.example.com"}
UNKNOWN = {"Host": "evil.example.com"}
BRAND_WORDS = ("RAMBOD", "پنل مستر", "Master panel", "panel.example")


class HostRoutingTest(unittest.TestCase):
    def setUp(self):
        self.client = make_client(self)
        login(self.client)

    def assert_neutral_404(self, resp):
        self.assertEqual(resp["status"], 404, resp["body"])
        for word in BRAND_WORDS:
            self.assertNotIn(word, resp["body"])

    def test_connect_host_only_customer_api(self):
        for path in ("/", "/login", "/setup", "/admin/dashboard",
                     "/admin/retired-model", "/admin/settings",
                     "/admin/system", "/healthz",
                     "/assets/rmd-panel.svg",
                     "/assets/vazirmatn-var.woff2", "/lang/fa"):
            resp = self.client.request("GET", path, headers=CONNECT)
            self.assert_neutral_404(resp)
        # Webhook does not exist on the connect host either.
        resp = self.client.request(
            "POST", "/telegram/webhook", json_body={}, headers=CONNECT)
        self.assert_neutral_404(resp)
        # Even with a valid master session cookie, admin stays closed.
        resp = self.client.request(
            "GET", "/admin/dashboard", headers=CONNECT)
        self.assert_neutral_404(resp)

    def test_master_host_customer_api_closed(self):
        for path in ("/api/activate", "/api/heartbeat",
                     "/api/update-check"):
            resp = self.client.request(
                "POST", path, json_body={}, headers=MASTER)
            self.assert_neutral_404(resp)
            resp = self.client.request("GET", path, headers=MASTER)
            self.assert_neutral_404(resp)
        # Unknown hosts get no customer API either.
        resp = self.client.request(
            "POST", "/api/activate", json_body={},
            headers={"Host": "evil.example.com"})
        self.assert_neutral_404(resp)

    def test_master_host_panel_and_webhook_still_work(self):
        resp = self.client.request("GET", "/login", headers=MASTER)
        # Already logged in: the master login route exists (redirect to
        # the dashboard), it is not the neutral connect-host 404.
        self.assertIn(resp["status"], (200, 302))
        resp = self.client.request(
            "GET", "/admin/dashboard", headers=MASTER)
        self.assertEqual(resp["status"], 200, resp["body"][:200])
        # Webhook route exists on master (rejects unauthenticated, not 404
        # from host routing).
        resp = self.client.request(
            "POST", "/telegram/webhook", json_body={}, headers=MASTER)
        self.assertNotEqual(resp["status"], 404, resp["body"])

    def test_legacy_customer_api_closed_on_connect(self):
        for path in ("/api/activate", "/api/heartbeat",
                     "/api/update-check"):
            for method in ("GET", "POST"):
                resp = self.client.request(
                    method, path, json_body={}, headers=CONNECT)
                self.assert_neutral_404(resp)
        # Node API exists only on connect (method/validation errors,
        # not the neutral host-routing 404 for a POST with no code).
        resp = self.client.request(
            "POST", "/api/node/join", json_body={}, headers=CONNECT)
        self.assertNotEqual(resp["status"], 404, resp["body"])
        resp = self.client.request(
            "POST", "/api/node/join", json_body={}, headers=MASTER)
        self.assertNotEqual(resp["status"], 404, resp["body"])


class ResellerDomainTest(unittest.TestCase):
    def setUp(self):
        self.client = make_client(self)
        login(self.client)
        resp = self.client.post_form("/admin/resellers/new", {
            "username": "shop1", "password": "Reseller-Pass-1",
            "name": "shop1", "brand_name": "shop1", "max_users": "10",
            "traffic_cap_gb": "100", "expires_at_input": "",
            "allowed_plans": ["gaming"], "node_mode": "own",
            "node_ids": []})
        self.assertEqual(resp["status"], 302, resp["body"][:300])

    def reseller_client(self):
        client = Client(self.client.app)
        resp = client.request("GET", "/reseller/login",
                              headers=RESELLER)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        resp = client.request(
            "POST", "/reseller/login",
            form={"username": "shop1", "password": "Reseller-Pass-1",
                  "csrf": client.cookies["wpd_csrf"]},
            headers=RESELLER)
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        return client

    def test_reseller_host_only_reseller_panel(self):
        anon = Client(self.client.app)
        resp = anon.request("GET", "/", headers=RESELLER)
        self.assertEqual(resp["status"], 302)
        self.assertIn("/reseller/login",
                      dict(resp["headers"]).get("Location", ""))
        resp = anon.request("GET", "/reseller/login", headers=RESELLER)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        self.assertIn("ورود نماینده", resp["body"])
        # Admin surface is closed with a NEUTRAL signpost: the
        # reseller domain must not leak the admin address or
        # the master brand (round 15).
        for path in ("/login", "/setup", "/admin/dashboard",
                     "/admin/settings"):
            resp = anon.request("GET", path, headers=RESELLER)
            self.assertEqual(resp["status"], 403, path)
            self.assertNotIn("panel.example.com", resp["body"],
                             path)
            self.assertNotIn("RMD PANEL", resp["body"], path)
            self.assertIn("/reseller/login", resp["body"], path)
        # Even valid admin credentials cannot sign in here.
        anon.request("GET", "/reseller/login", headers=RESELLER)
        resp = anon.request(
            "POST", "/login",
            form={"username": "admin",
                  "password": "Master-Pass-12345",
                  "csrf": anon.cookies.get("wpd_csrf", "")},
            headers=RESELLER)
        self.assertEqual(resp["status"], 403)
        self.assertNotIn("wpd_session", anon.cookies)
        # No webhooks / subscriptions / health on the reseller host.
        for method, path in (("POST", "/telegram/webhook"),
                             ("GET", "/sub/abc123"),
                             ("GET", "/healthz")):
            resp = anon.request(method, path, json_body={},
                                headers=RESELLER)
            self.assertEqual(resp["status"], 404, path)

    def test_admin_host_rejects_reseller_panel(self):
        anon = Client(self.client.app)
        resp = anon.request("GET", "/reseller/login", headers=MASTER)
        self.assertEqual(resp["status"], 403)
        self.assertIn(
            "https://reseller.example.com/reseller/login",
            resp["body"])
        anon.request("GET", "/login", headers=MASTER)
        resp = anon.request(
            "POST", "/reseller/login",
            form={"username": "shop1", "password": "Reseller-Pass-1",
                  "csrf": anon.cookies.get("wpd_csrf", "")},
            headers=MASTER)
        self.assertEqual(resp["status"], 403)
        self.assertNotIn("wpd_reseller_session", anon.cookies)
        # Persian signpost too.
        anon.cookies["wpd_lang"] = "fa"
        resp = anon.request("GET", "/reseller/login", headers=MASTER)
        self.assertIn("ورود نماینده", resp["body"])
        self.assertIn("دامنه خودشان", resp["body"])

    def test_sessions_do_not_cross_domains(self):
        reseller = self.reseller_client()
        resp = reseller.request("GET", "/reseller", headers=RESELLER)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        # Session cookie is host-only: no Domain attribute, so the
        # browser never sends it to the admin subdomain.
        login_cookies = [c for c in resp["set_cookies"]]
        self.assertTrue(all("Domain=" not in c
                            for c in login_cookies))
        # Reseller session means nothing on the admin host.
        resp = reseller.request("GET", "/admin/dashboard",
                                headers=MASTER)
        self.assertEqual(resp["status"], 302)
        self.assertIn("/login",
                      dict(resp["headers"]).get("Location", ""))
        # Admin session means nothing on the reseller host.
        resp = self.client.request("GET", "/reseller",
                                   headers=RESELLER)
        self.assertEqual(resp["status"], 302)
        self.assertIn("/reseller/login",
                      dict(resp["headers"]).get("Location", ""))

    def test_unknown_host_gets_nothing(self):
        anon = Client(self.client.app)
        for path in ("/", "/login", "/reseller/login",
                     "/admin/dashboard", "/healthz", "/sub/abc123"):
            resp = anon.request("GET", path, headers=UNKNOWN)
            self.assertEqual(resp["status"], 404, path)
            self.assertNotIn("RMD PANEL", resp["body"], path)
        # Spoofed/odd Host values are not trusted either.
        for host in ("panel.example.com.evil.com",
                     "reseller.example.com@evil.com",
                     "panel_example_shop"):
            resp = anon.request("GET", "/login",
                                headers={"Host": host})
            self.assertEqual(resp["status"], 404, host)

    def test_admin_can_change_reseller_domain(self):
        form = {"master_lang": "en", "session_days": "30",
                "lockout_max_failures": "10",
                "lockout_window_minutes": "15",
                "lockout_minutes": "15",
                "heartbeat_lost_minutes": "10",
                "reseller_domain": "panel-resellers.example.org"}
        resp = self.client.post_form("/admin/settings/general", form)
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        # New domain serves the reseller login; the old one is dead.
        anon = Client(self.client.app)
        resp = anon.request(
            "GET", "/reseller/login",
            headers={"Host": "panel-resellers.example.org"})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        resp = anon.request("GET", "/reseller/login", headers=RESELLER)
        self.assertEqual(resp["status"], 404)
        # Signpost + bot delivery follow the new domain.
        resp = anon.request("GET", "/reseller/login", headers=MASTER)
        self.assertIn("https://panel-resellers.example.org"
                      "/reseller/login", resp["body"])
        import sqlite3
        import dns_sales
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        try:
            reseller = conn.execute(
                "SELECT * FROM resellers WHERE username='shop1'"
            ).fetchone()
            text = dns_sales.reseller_delivery_text(
                self.client.app.panel_app, conn, reseller,
                "shop1", None, "fa")
        finally:
            conn.close()
        self.assertIn("https://panel-resellers.example.org"
                      "/reseller/login", text)
        self.assertNotIn("panel.example.com", text)
        # Colliding / invalid domains are rejected, setting unchanged.
        for bad in ("panel.example.com",
                    "connect.example.com", "not a domain",
                    "reseller_domain"):
            form["reseller_domain"] = bad
            resp = self.client.post_form(
                "/admin/settings/general", form)
            self.assertEqual(resp["status"], 400, bad)
        resp = anon.request(
            "GET", "/reseller/login",
            headers={"Host": "panel-resellers.example.org"})
        self.assertEqual(resp["status"], 200)

class ConfiguredCentralSiblingDomainsTest(unittest.TestCase):
    """Regression: a deployment configuring only CENTRAL_URL must
    serve its conventional reseller/connect sibling subdomains."""

    def test_sibling_reseller_and_connect_hosts(self):
        client = make_client(
            self, central_url="https://panel.customer.test",
            reseller_domain="", connect_domain="")
        # Even a stale placeholder saved by an old settings form must
        # not shadow the real sibling domain.
        import sqlite3
        conn = sqlite3.connect(client.db_path)
        try:
            conn.execute(
                "INSERT INTO settings(key,value) VALUES(?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                ("reseller_domain", "reseller.example.com"))
            conn.commit()
        finally:
            conn.close()
        anon = Client(client.app)
        resp = anon.request(
            "GET", "/reseller/login",
            headers={"Host": "reseller.customer.test"})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        resp = anon.request(
            "GET", "/login",
            headers={"Host": "panel.customer.test"})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        resp = anon.request(
            "GET", "/", headers={"Host": "connect.customer.test"})
        self.assertEqual(resp["status"], 404)
        self.assertEqual(json.loads(resp["body"]),
                         {"status": "not_found"})
        resp = anon.request(
            "POST", "/api/node/join", json_body={},
            headers={"Host": "connect.customer.test"})
        self.assertNotEqual(resp["status"], 404, resp["body"])
        resp = anon.request(
            "GET", "/reseller/login",
            headers={"Host": "unknown.customer.test"})
        self.assertEqual(resp["status"], 404)


if __name__ == "__main__":
    unittest.main()
