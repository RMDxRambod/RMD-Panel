# -*- coding: utf-8 -*-
"""Server-panel parity on the host panel: TOTP, REST v1/v2
completion, per-user custom_policies / multi-IP sync, logo."""
import hashlib
import json
import os
import re
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel_app  # noqa: E402
from test_panel_host import (  # noqa: E402
    ADMIN_PASSWORD, Client, login, make_client)

PNG_1PX = ("data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB"
           "CAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=")


class ParityBase(unittest.TestCase):
    def setUp(self):
        self.clock = [1_800_000_000]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0],
            central_url="https://panel.example.org")
        login(self.client)
        self.seed_node()

    def db(self):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def seed_node(self):
        conn = self.db()
        now = self.clock[0]
        conn.execute(
            "INSERT INTO gateways(id,name,domain,server_ip,version,"
            "approval_status,enabled,config_version,"
            "last_applied_config_version,last_heartbeat_at,"
            "stats_json,created_at,updated_at) VALUES('gw1','host',"
            "'dns.example.org','203.0.113.7','1.0.32','approved',1,"
            "5,5,?,'{\"cache_hits\": 30, \"cache_misses\": 10,"
            " \"cache_items\": 7, \"dns_queries\": 40}',?,?)",
            (now, now, now))
        conn.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,plan,"
            "created_at,updated_at) VALUES('node1','gw1','tenant1',"
            "'Main','gaming',?,?)", (now, now))
        conn.execute(
            "INSERT INTO node_users(id,node_id,customer,username,"
            "plan,registered_ip,traffic_cap_bytes,max_clients,"
            "expires_at,usage_bytes,created_at,updated_at) "
            "VALUES('user1','node1','Ali','ali','gaming',"
            "'198.51.100.5,198.51.100.6',10737418240,0,?,"
            "1073741824,?,?)",
            (now + 30 * 86400, now, now))
        conn.commit()
        conn.close()

    def api_key(self):
        body = self.client.get(
            "/admin/settings?tab=advanced")["body"]
        match = re.search(r"rmd_api_[A-Za-z0-9_-]+", body)
        self.assertIsNotNone(match, body[:1000])
        return match.group(0)

    def auth(self):
        return {"Authorization": "Bearer " + self.api_key()}

    def gateway_config(self):
        conn = self.db()
        gateway = conn.execute(
            "SELECT * FROM gateways WHERE id='gw1'").fetchone()
        config = panel_app.gateway_config(
            conn, gateway, self.clock[0])
        conn.close()
        return config

    def synced_client(self, username="ali"):
        config = self.gateway_config()
        for tenant in config["tenants"]:
            for client in tenant["clients"]:
                if client["name"] == username:
                    return client
        self.fail("client %s not synced" % username)


class TotpTest(ParityBase):
    def test_totp_setup_enable_login_disable(self):
        body = self.client.get("/admin/settings?tab=general")["body"]
        self.assertIn("/admin/settings/totp/setup", body)
        resp = self.client.post_form(
            "/admin/settings/totp/setup",
            {"current_password": ADMIN_PASSWORD})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        match = re.search(r"secret=([A-Z2-7]+)", resp["body"])
        self.assertIsNotNone(match, resp["body"][:500])
        secret = match.group(1)
        # wrong code does not enable
        resp = self.client.post_form(
            "/admin/settings/totp/enable",
            {"current_password": ADMIN_PASSWORD,
             "totp_code": "000000"})
        self.assertEqual(resp["status"], 401)
        code = panel_app.totp_code(secret, self.clock[0])
        resp = self.client.post_form(
            "/admin/settings/totp/enable",
            {"current_password": ADMIN_PASSWORD,
             "totp_code": code})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        body = self.client.get("/admin/settings?tab=general")["body"]
        self.assertIn("/admin/settings/totp/disable", body)
        # setup again while on is refused
        resp = self.client.post_form(
            "/admin/settings/totp/setup",
            {"current_password": ADMIN_PASSWORD})
        self.assertEqual(resp["status"], 409)

        fresh = Client(self.client.app)
        fresh.cookies["wpd_lang"] = "en"
        page = fresh.get("/login")["body"]
        self.assertIn('name="totp_code"', page)
        # password alone is not enough
        resp = fresh.post_form("/login", {
            "username": "admin", "password": ADMIN_PASSWORD})
        self.assertEqual(resp["status"], 401)
        # the enrolment code cannot be replayed
        resp = fresh.post_form("/login", {
            "username": "admin", "password": ADMIN_PASSWORD,
            "totp_code": code})
        self.assertEqual(resp["status"], 401)
        # next period's code signs in
        self.clock[0] += 30
        code2 = panel_app.totp_code(secret, self.clock[0])
        resp = fresh.post_form("/login", {
            "username": "admin", "password": ADMIN_PASSWORD,
            "totp_code": code2})
        self.assertEqual(resp["status"], 302, resp["body"][:300])

        # disable needs password + a fresh code
        resp = fresh.post_form("/admin/settings/totp/disable", {
            "current_password": ADMIN_PASSWORD,
            "totp_code": code2})
        self.assertEqual(resp["status"], 401)  # replay
        self.clock[0] += 30
        resp = fresh.post_form("/admin/settings/totp/disable", {
            "current_password": "wrong-password",
            "totp_code": panel_app.totp_code(
                secret, self.clock[0])})
        self.assertEqual(resp["status"], 401)
        resp = fresh.post_form("/admin/settings/totp/disable", {
            "current_password": ADMIN_PASSWORD,
            "totp_code": panel_app.totp_code(
                secret, self.clock[0])})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        fresh2 = Client(self.client.app)
        fresh2.cookies["wpd_lang"] = "en"
        self.assertNotIn('name="totp_code"',
                         fresh2.get("/login")["body"])
        login(fresh2)

    def test_sub_admin_manages_only_own_totp(self):
        resp = self.client.post_form("/admin/advanced/admins", {
            "action": "create", "username": "boss2",
            "password": "Sub-Admin-Pass-1", "role": "admin",
            "current_password": ADMIN_PASSWORD})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        sub = Client(self.client.app)
        sub.cookies["wpd_lang"] = "en"
        login(sub, username="boss2", password="Sub-Admin-Pass-1")
        # Wrong (primary) password: refused. Own password: the
        # sub-admin enrols their own TOTP, primary unaffected.
        resp = sub.post_form(
            "/admin/settings/totp/setup",
            {"current_password": ADMIN_PASSWORD})
        self.assertEqual(resp["status"], 401)
        resp = sub.post_form(
            "/admin/settings/totp/setup",
            {"current_password": "Sub-Admin-Pass-1"})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        fresh = Client(self.client.app)
        self.assertNotIn('name="totp_code"',
                         fresh.get("/login")["body"])


class RestParityTest(ParityBase):
    def test_docs_openapi_stats_need_auth_and_answer(self):
        for path in ("/api/v1/docs", "/api/v1/openapi.json",
                     "/api/v1/stats", "/api/v2/stats"):
            resp = self.client.request("GET", path)
            self.assertEqual(resp["status"], 401, path)
        resp = self.client.request(
            "GET", "/api/v1/docs", headers=self.auth())
        self.assertEqual(resp["status"], 200)
        for needle in ("cache/flush", "regenerate-token",
                       "reset-traffic", "openapi.json"):
            self.assertIn(needle, resp["body"])
        spec = json.loads(self.client.request(
            "GET", "/api/v2/openapi.json",
            headers=self.auth())["body"])
        self.assertIn("/api/v2/clients/{id}/reset-traffic",
                      spec["paths"])
        stats = json.loads(self.client.request(
            "GET", "/api/v1/stats", headers=self.auth())["body"])
        self.assertEqual(stats["clients"], 1)
        self.assertEqual(stats["cache"]["hits"], 30)
        self.assertAlmostEqual(stats["cache"]["hit_ratio"], 0.75)
        self.assertEqual(stats["per_gateway"][0]["id"], "gw1")
        resp = self.client.request(
            "POST", "/api/v1/stats", headers=self.auth())
        self.assertEqual(resp["status"], 405)

    def test_client_crud_custom_policies_multi_ip(self):
        auth = self.auth()
        resp = self.client.post_json("/api/v1/clients", {
            "username": "bob", "max_clients": 3,
            "registered_ips": ["203.0.113.1", "203.0.113.2"],
            "custom_policies": ["enable_riot", "enable_steam"],
            "download_enabled": False,
            "traffic_cap_gb": 10, "expires_days": 30},
            headers=auth)
        self.assertEqual(resp["status"], 201, resp["body"])
        created = json.loads(resp["body"])["client"]
        self.assertEqual(created["custom_policies"],
                         ["enable_riot", "enable_steam"])
        self.assertTrue(created["custom_policies_explicit"])
        self.assertEqual(created["registered_ips"],
                         ["203.0.113.1", "203.0.113.2"])
        self.assertFalse(created["download_enabled"])
        synced = self.synced_client("bob")
        self.assertEqual(synced["custom_policies"],
                         ["enable_riot", "enable_steam"])
        self.assertEqual(synced["allowed_ips"],
                         ["203.0.113.1", "203.0.113.2"])

        # invalid policy / IP rejected, nothing created
        for payload in ({"username": "x1",
                         "custom_policies": ["enable_discord"]},
                        {"username": "x2",
                         "registered_ips": ["999.0.0.1"]},
                        {"username": "x3", "max_clients": 1,
                         "registered_ips": ["203.0.113.1",
                                            "203.0.113.2"]}):
            resp = self.client.post_json(
                "/api/v1/clients", payload, headers=auth)
            self.assertEqual(resp["status"], 400, payload)

        # PUT one client: policies, IPs, enabled, renewal
        resp = self.client.request(
            "PUT", "/api/v2/clients/" + created["id"],
            json_body={"custom_policies": ["enable_pubg"],
                       "registered_ips": ["203.0.113.9"],
                       "download_enabled": True,
                       "days_to_add": 10},
            headers=auth)
        self.assertEqual(resp["status"], 200, resp["body"])
        updated = json.loads(resp["body"])["client"]
        self.assertEqual(updated["custom_policies"], ["enable_pubg"])
        self.assertEqual(updated["registered_ips"], ["203.0.113.9"])
        self.assertGreater(updated["expires_at"],
                           created["expires_at"])
        synced = self.synced_client("bob")
        self.assertEqual(synced["custom_policies"],
                         ["enable_pubg", "enable_downloads"])

        # [] inherits globals again
        resp = self.client.request(
            "PUT", "/api/v1/clients/" + created["id"],
            json_body={"custom_policies": []}, headers=auth)
        updated = json.loads(resp["body"])["client"]
        self.assertFalse(updated["custom_policies_explicit"])
        synced = self.synced_client("bob")
        self.assertIn("enable_riot", synced["custom_policies"])
        self.assertEqual(len(synced["custom_policies"]), 18)

        # explicit none syncs the sentinel, never inherit
        resp = self.client.request(
            "PUT", "/api/v1/clients/" + created["id"],
            json_body={"custom_policies": [],
                       "custom_policies_explicit": True,
                       "download_enabled": False},
            headers=auth)
        updated = json.loads(resp["body"])["client"]
        self.assertTrue(updated["custom_policies_explicit"])
        self.assertEqual(self.synced_client("bob")["custom_policies"],
                         ["enable_none"])

        resp = self.client.request(
            "PUT", "/api/v1/clients/nope",
            json_body={"note": "x"}, headers=auth)
        self.assertEqual(resp["status"], 404)
        resp = self.client.request(
            "PUT", "/api/v1/clients/" + created["id"],
            json_body={"custom_policies": ["enable_nope"]},
            headers=auth)
        self.assertEqual(resp["status"], 400)

    def test_reset_traffic_and_regenerate_token(self):
        auth = self.auth()
        conn = self.db()
        conn.execute(
            "UPDATE node_users SET sub_token_hash=? WHERE id='user1'",
            (hashlib.sha256(b"oldtoken123").hexdigest(),))
        conn.commit()
        conn.close()
        resp = self.client.request(
            "POST", "/api/v1/clients/user1/reset-traffic",
            headers=auth)
        self.assertEqual(resp["status"], 200, resp["body"])
        payload = json.loads(resp["body"])
        self.assertTrue(payload["reset"])
        self.assertEqual(payload["client"]["usage_bytes"], 0)
        self.assertEqual(payload["client"]["usage_reset_at"],
                         self.clock[0])
        self.assertEqual(
            self.synced_client("ali")["traffic_reset_at"],
            self.clock[0])

        resp = self.client.request(
            "GET", "/api/v1/clients/user1/reset-traffic",
            headers=auth)
        self.assertEqual(resp["status"], 405)
        resp = self.client.request(
            "POST", "/api/v2/clients/user1/regenerate-token",
            headers=auth)
        self.assertEqual(resp["status"], 200, resp["body"])
        payload = json.loads(resp["body"])
        self.assertTrue(payload["token"].startswith("rmd_sub_"))
        self.assertIn(payload["token"],
                      payload["subscription_url"])
        # old subscription link is dead, the new one lives
        self.assertEqual(
            self.client.get("/sub/oldtoken123")["status"], 404)
        self.assertEqual(
            self.client.get("/sub/" + payload["token"])["status"],
            200)

    def test_policies_toggle_and_cache_flush_sync(self):
        auth = self.auth()
        catalog = json.loads(self.client.request(
            "GET", "/api/v1/policies", headers=auth)["body"])
        self.assertEqual(len(catalog["catalog"]), 17)
        self.assertTrue(all(c["enabled"]
                            for c in catalog["catalog"]))
        before = self.gateway_config()
        resp = self.client.post_json(
            "/api/v1/policies",
            {"key": "enable_riot", "enabled": False}, headers=auth)
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertNotIn(
            "enable_riot",
            json.loads(resp["body"])["plan_definitions"]["gaming"])
        synced = self.synced_client("ali")
        self.assertNotIn("enable_riot", synced["custom_policies"])
        self.assertIn("enable_steam", synced["custom_policies"])
        after = self.gateway_config()
        self.assertGreater(after["config_version"],
                           before["config_version"])
        resp = self.client.post_json(
            "/api/v1/policies",
            {"key": "enable_discord", "enabled": True},
            headers=auth)
        self.assertEqual(resp["status"], 400)

        resp = self.client.post_json(
            "/api/v1/cache/flush", {}, headers=auth)
        self.assertEqual(resp["status"], 200, resp["body"])
        flushed = json.loads(resp["body"])
        self.assertTrue(flushed["flushed"])
        self.assertEqual(flushed["gateways"][0]["cache_flush_seq"], 1)
        self.assertEqual(self.gateway_config()["cache_flush_seq"], 1)
        resp = self.client.post_json(
            "/api/v2/cache/flush", {"gateway_id": "nope"},
            headers=auth)
        self.assertEqual(resp["status"], 404)
        resp = self.client.request(
            "GET", "/api/v1/cache/flush", headers=auth)
        self.assertEqual(resp["status"], 405)


class SyncAndFormTest(ParityBase):
    def test_multi_ip_uncapped_syncs_all(self):
        synced = self.synced_client("ali")
        self.assertEqual(synced["allowed_ips"],
                         ["198.51.100.5", "198.51.100.6"])
        self.assertEqual(len(synced["custom_policies"]), 18)

    def test_user_form_category_selection(self):
        resp = self.client.post_form("/admin/nodes/users/new", {
            "node_id": "node1", "customer": "C", "username": "carol",
            "plan": "gaming", "traffic_cap_gb": "0",
            "max_clients": "2", "expires_at_input": "",
            "custom_policies_mode": "custom",
            "custom_policy": ["enable_riot", "enable_epic"]})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        self.assertEqual(self.synced_client("carol")["custom_policies"],
                         ["enable_riot", "enable_epic",
                          "enable_downloads"])
        body = self.client.get("/admin/users")["body"]
        self.assertIn('name="custom_policies_mode"', body)
        self.assertEqual(body.count('name="custom_policy"') % 17, 0)
        conn = self.db()
        carol = conn.execute(
            "SELECT * FROM node_users WHERE username='carol'"
        ).fetchone()
        conn.close()
        resp = self.client.post_form(
            "/admin/nodes/users/%s/edit" % carol["id"], {
                "customer": "C", "username": "carol",
                "plan": "gaming", "traffic_cap_gb": "0",
                "max_clients": "2", "expires_at_input": "",
                "custom_policies_mode": "inherit"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        self.assertEqual(
            len(self.synced_client("carol")["custom_policies"]), 18)

    def test_migration_columns_exist(self):
        conn = self.db()
        user_cols = {r[1] for r in conn.execute(
            "PRAGMA table_info(node_users)")}
        gw_cols = {r[1] for r in conn.execute(
            "PRAGMA table_info(gateways)")}
        conn.close()
        self.assertIn("custom_policies", user_cols)
        self.assertIn("cache_flush_seq", gw_cols)


class LogoTest(ParityBase):
    def test_setup_and_landing_have_logo(self):
        client = make_client(
            self, admin_password_hash="",
            setup_token="setup-secret-token")
        body = client.get("/setup")["body"]
        self.assertIn("brand-hero", body)
        self.assertIn("/assets/rambod-panel.svg", body)
        anon = Client(self.client.app)
        body = anon.get("/")["body"]
        self.assertIn("/assets/rambod-panel.svg", body)
        self.assertIn('rel="icon"', body)

    def test_custom_master_logo_everywhere_master(self):
        resp = self.client.post_form("/admin/advanced/branding", {
            "master_slogan": "hi", "master_logo_data": PNG_1PX})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        body = self.client.get("/admin/dashboard")["body"]
        # favicon + sidebar + footer
        self.assertGreaterEqual(body.count(PNG_1PX), 3)
        self.assertIn('rel="icon" href="%s"' % PNG_1PX, body)
        anon = Client(self.client.app)
        self.assertIn(PNG_1PX, anon.get("/")["body"])
        self.assertIn(PNG_1PX, anon.get("/login")["body"])
        # reseller sign-in does not leak the master custom logo
        reseller = Client(self.client.app)
        body = reseller.request(
            "GET", "/reseller/login",
            headers={"Host": "reseller.example.org"})["body"]
        self.assertNotIn(PNG_1PX, body)
        # Neutral reseller sign-in: no master logo at all.
        self.assertNotIn("/assets/rambod-panel.svg", body)
        self.assertNotIn("RMD PANEL", body)


if __name__ == "__main__":
    unittest.main()
