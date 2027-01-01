# -*- coding: utf-8 -*-
"""Round-80 regressions (host panel): role read matrix,
self-service 2FA for viewer/operator under the shared
reauth lockout, account/LDAP reauth, master brand/token
off the shared reseller domain, heartbeat live-holder IP
ownership, extend/enable IP-conflict refusal, device cap
by owner, exact micro balance_toman."""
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

import app as master  # noqa: E402
import dns_sales  # noqa: E402
from test_panel_host import (  # noqa: E402
    ADMIN_PASSWORD, Client, login, make_client)

NOW = 1_800_000_000
CONNECT = {"Host": "connect.example.com"}


class Round80Base(unittest.TestCase):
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

    def execute(self, sql, args=()):
        conn = self.conn()
        try:
            conn.execute(sql, args)
            conn.commit()
        finally:
            conn.close()

    def db(self, sql, args=()):
        conn = self.conn()
        try:
            return [dict(r) for r in
                    conn.execute(sql, args).fetchall()]
        finally:
            conn.close()

    def make_admin(self, username, role,
                   password="Extra-Admin-Pass-1"):
        resp = self.client.post_form("/admin/advanced/admins", {
            "action": "create", "username": username,
            "password": password, "role": role,
            "current_password": ADMIN_PASSWORD})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        sub = Client(self.client.app)
        login(sub, username=username, password=password)
        return sub

    def make_reseller(self, username="shop1"):
        resp = self.client.post_form("/admin/resellers/new", {
            "username": username, "password": "Reseller-Pass-1",
            "name": username, "brand_name": username,
            "max_users": "10", "traffic_cap_gb": "100",
            "expires_at_input": "", "allowed_plans": ["gaming"],
            "node_mode": "own", "node_ids": []})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        return self.db(
            "SELECT id FROM resellers WHERE username=?",
            (username,))[0]["id"]

    def seed_gateway_node(self):
        now = self.clock[0]
        self.execute(
            "INSERT INTO gateways(id,name,domain,server_ip,"
            "version,approval_status,enabled,config_version,"
            "last_applied_config_version,last_heartbeat_at,"
            "created_at,updated_at) VALUES('gw1','host',"
            "'dns.example.org','203.0.113.7','1.0.0','approved',"
            "1,5,5,?,?,?)", (now, now, now))
        self.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,"
            "plan,created_at,updated_at) VALUES('node1','gw1',"
            "'tenant1','Main','gaming',?,?)", (now, now))

    def seed_user(self, uid, username, ip="", enabled=1,
                  expires=None, reseller_id="", token="",
                  max_clients=5):
        now = self.clock[0]
        self.execute(
            "INSERT INTO node_users(id,node_id,customer,"
            "username,plan,registered_ip,max_clients,enabled,"
            "expires_at,reseller_id,sub_token_hash,created_at,"
            "updated_at) VALUES(?,'node1',?,?,'gaming',?,?,?,"
            "?,?,?,?,?)",
            (uid, username, username, ip, max_clients, enabled,
             expires, reseller_id,
             hashlib.sha256(token.encode()).hexdigest()
             if token else "", now, now))


class RoleMatrixTest(Round80Base):
    def test_read_matrix(self):
        for path in ("/admin/resellers", "/admin/sales",
                     "/admin/themes", "/admin/nodes"):
            self.assertTrue(master.admin_role_forbidden(
                "operator", path, "GET"), path)
            self.assertFalse(master.admin_role_forbidden(
                "viewer", path, "GET"), path)
        # Round 83: /admin/orders does not exist; the matrix
        # must not special-case it (it 404s for every role,
        # asserted in test_pages_follow_matrix).
        for role in ("admin", "viewer", "operator"):
            self.assertFalse(master.admin_role_forbidden(
                role, "/admin/orders", "GET"), role)
        for path in ("/admin/settings", "/admin/bot",
                     "/admin/logs", "/admin/api",
                     "/admin/system"):
            self.assertTrue(master.admin_role_forbidden(
                "viewer", path, "GET"), path)
        for role in ("viewer", "operator"):
            for path in ("/admin/dashboard", "/admin/users",
                         "/admin/policies", "/admin/guide"):
                self.assertFalse(master.admin_role_forbidden(
                    role, path, "GET"), (role, path))
            for action in ("setup", "enable", "disable"):
                self.assertFalse(master.admin_role_forbidden(
                    role,
                    "/admin/settings/totp/" + action, "POST"))
        self.assertTrue(master.admin_role_forbidden(
            "viewer", "/admin/settings/general", "POST"))

    def test_pages_follow_matrix(self):
        viewer = self.make_admin("looker", "viewer")
        self.assertEqual(
            viewer.get("/admin/settings")["status"], 403)
        self.assertEqual(
            viewer.get("/admin/dashboard")["status"], 200)
        operator = self.make_admin("runner", "operator")
        self.assertEqual(
            operator.get("/admin/resellers")["status"], 403)
        self.assertEqual(
            operator.get("/admin/nodes")["status"], 403)
        self.assertEqual(
            operator.get("/admin/dashboard")["status"], 200)
        self.assertEqual(
            operator.get("/admin/users")["status"], 200)
        # Round 83: no /admin/orders page for any role.
        for client in (self.client, viewer, operator):
            self.assertEqual(
                client.get("/admin/orders")["status"], 404)


class SelfTotpTest(Round80Base):
    def enrol(self, client, password):
        body = client.get("/admin/dashboard")["body"]
        self.assertIn("/admin/settings/totp/setup", body)
        resp = client.post_form(
            "/admin/settings/totp/setup",
            {"current_password": ADMIN_PASSWORD})
        self.assertEqual(resp["status"], 401)
        resp = client.post_form(
            "/admin/settings/totp/setup",
            {"current_password": password})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        secret = re.search(
            r"secret=([A-Z2-7]+)", resp["body"]).group(1)
        resp = client.post_form(
            "/admin/settings/totp/enable", {
                "current_password": password,
                "totp_code": master.totp_code(
                    secret, self.clock[0])})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        self.assertIn("/admin/dashboard",
                      dict(resp["headers"]).get("Location", ""))
        return secret

    def test_viewer_and_operator_enrol_own_totp(self):
        for username, role in (("looker", "viewer"),
                               ("runner", "operator")):
            sub = self.make_admin(username, role)
            secret = self.enrol(sub, "Extra-Admin-Pass-1")
            self.clock[0] += 30
            resp = sub.post_form(
                "/admin/settings/totp/disable", {
                    "current_password": "Extra-Admin-Pass-1",
                    "totp_code": master.totp_code(
                        secret, self.clock[0])})
            self.assertEqual(resp["status"], 302,
                             resp["body"][:300])
            self.assertIn(
                "/admin/dashboard",
                dict(resp["headers"]).get("Location", ""))

    def test_enable_code_guesses_hit_lockout(self):
        sub = self.make_admin("looker", "viewer")
        resp = sub.post_form(
            "/admin/settings/totp/setup",
            {"current_password": "Extra-Admin-Pass-1"})
        secret = re.search(
            r"secret=([A-Z2-7]+)", resp["body"]).group(1)
        for _ in range(master.DEFAULT_LOCKOUT_MAX_FAILURES):
            resp = sub.post_form(
                "/admin/settings/totp/enable", {
                    "current_password": "Extra-Admin-Pass-1",
                    "totp_code": "000000"})
            self.assertEqual(resp["status"], 401)
        # Even the right code is refused while locked out:
        # correct password + wrong code never cleared the
        # shared budget.
        resp = sub.post_form(
            "/admin/settings/totp/enable", {
                "current_password": "Extra-Admin-Pass-1",
                "totp_code": master.totp_code(
                    secret, self.clock[0])})
        self.assertEqual(resp["status"], 401)


class AccountLdapReauthTest(Round80Base):
    def enable_primary_totp(self):
        resp = self.client.post_form(
            "/admin/settings/totp/setup",
            {"current_password": ADMIN_PASSWORD})
        secret = re.search(
            r"secret=([A-Z2-7]+)", resp["body"]).group(1)
        resp = self.client.post_form(
            "/admin/settings/totp/enable", {
                "current_password": ADMIN_PASSWORD,
                "totp_code": master.totp_code(
                    secret, self.clock[0])})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        self.clock[0] += 30
        return secret

    def test_account_and_ldap_need_own_totp(self):
        secret = self.enable_primary_totp()
        resp = self.client.post_form("/admin/settings/account", {
            "username": "boss",
            "current_password": ADMIN_PASSWORD,
            "new_password": "", "new_password2": ""})
        self.assertEqual(resp["status"], 401, resp["body"][:300])
        resp = self.client.post_form("/admin/settings/account", {
            "username": "boss",
            "current_password": ADMIN_PASSWORD,
            "totp_code": master.totp_code(
                secret, self.clock[0]),
            "new_password": "", "new_password2": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        self.clock[0] += 30
        resp = self.client.post_form("/admin/settings/ldap", {
            "current_password": ADMIN_PASSWORD,
            "ldap_url": "", "ldap_login_mode": "both"})
        self.assertEqual(resp["status"], 401, resp["body"][:300])
        resp = self.client.post_form("/admin/settings/ldap", {
            "current_password": ADMIN_PASSWORD,
            "totp_code": master.totp_code(
                secret, self.clock[0]),
            "ldap_url": "", "ldap_login_mode": "both"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])


class SharedResellerDomainTest(Round80Base):
    def test_logo_and_master_token_neutral(self):
        rid = self.make_reseller()
        self.seed_gateway_node()
        self.seed_user("u-master", "mastercust",
                       token="master-token-80")
        self.seed_user("u-res", "rescust", reseller_id=rid,
                       token="reseller-token-80")
        anon = Client(self.client.app)
        host = {"Host": "reseller.example.com"}
        resp = anon.request(
            "GET", "/assets/rambod-panel.svg", headers=host)
        self.assertEqual(resp["status"], 404)
        resp = anon.request(
            "GET", "/assets/vazirmatn-var.woff2", headers=host)
        self.assertEqual(resp["status"], 200)
        resp = anon.request(
            "GET", "/assets/rambod-panel.svg",
            headers={"Host": "panel.example.com"})
        self.assertEqual(resp["status"], 200)
        resp = anon.request(
            "GET", "/sub/master-token-80", headers=host)
        self.assertEqual(resp["status"], 404, resp["body"][:300])
        self.assertNotIn("RMD PANEL", resp["body"])
        resp = anon.request(
            "GET", "/sub/reseller-token-80", headers=host)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        resp = anon.request(
            "GET", "/sub/master-token-80",
            headers={"Host": "panel.example.com"})
        self.assertEqual(resp["status"], 200, resp["body"][:300])


class ReviveConflictTest(Round80Base):
    def test_admin_extend_enable_conflict_refused(self):
        self.seed_gateway_node()
        now = self.clock[0]
        self.seed_user("u-live", "live", ip="198.51.100.9",
                       expires=now + 86400)
        self.seed_user("u-exp", "expired", ip="198.51.100.9",
                       expires=now - 86400)
        self.seed_user("u-dis", "disabled", ip="198.51.100.9",
                       enabled=0, expires=now + 86400)
        resp = self.client.post_form(
            "/admin/nodes/users/u-exp/extend", {})
        self.assertEqual(resp["status"], 409, resp["body"][:300])
        row = self.db(
            "SELECT expires_at FROM node_users WHERE id='u-exp'"
        )[0]
        self.assertEqual(row["expires_at"], now - 86400)
        resp = self.client.post_form(
            "/admin/nodes/users/u-dis/enable", {})
        self.assertEqual(resp["status"], 409, resp["body"][:300])
        row = self.db(
            "SELECT enabled FROM node_users WHERE id='u-dis'")[0]
        self.assertEqual(row["enabled"], 0)
        # No conflict: ordinary extend still works.
        self.seed_user("u-ok", "okuser", ip="198.51.100.10",
                       expires=now - 86400)
        resp = self.client.post_form(
            "/admin/nodes/users/u-ok/extend", {})
        self.assertEqual(resp["status"], 302, resp["body"][:300])

    def test_reseller_extend_conflict_refused(self):
        rid = self.make_reseller()
        self.seed_gateway_node()
        now = self.clock[0]
        self.seed_user("u-live", "live", ip="198.51.100.9",
                       expires=now + 86400)
        self.seed_user("u-exp", "expired", ip="198.51.100.9",
                       expires=now - 86400, reseller_id=rid)
        self.execute(
            "INSERT OR IGNORE INTO reseller_nodes"
            "(reseller_id,node_id) VALUES(?,'node1')", (rid,))
        res = Client(self.client.app)
        res.get("/reseller/login")
        resp = res.post_form("/reseller/login", {
            "username": "shop1",
            "password": "Reseller-Pass-1"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        resp = res.post_form("/reseller/users/u-exp/extend", {})
        self.assertEqual(resp["status"], 409, resp["body"][:300])
        row = self.db(
            "SELECT expires_at FROM node_users WHERE id='u-exp'"
        )[0]
        self.assertEqual(row["expires_at"], now - 86400)


class HeartbeatLiveHolderTest(Round80Base):
    def joined_gateway(self):
        resp = self.client.post_form(
            "/admin/nodes/gateways/new", {"name": "gw-80"})
        code = re.search(
            r"(rmd_join_[A-Za-z0-9_-]+)", resp["body"]).group(1)
        gid = self.db(
            "SELECT id FROM gateways WHERE name='gw-80'")[0]["id"]
        resp = self.client.post_form(
            "/admin/nodes/logical/new", {
                "gateway_id": gid, "name": "Tenant",
                "tenant_id": "tenant1", "plan": "gaming",
                "sni_domains": "example.com",
                "registered_user_ips": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        node_id = self.db(
            "SELECT id FROM nodes WHERE gateway_id=?",
            (gid,))[0]["id"]
        resp = self.client.request(
            "POST", "/api/node/join",
            json_body={"join_code": code,
                       "instance_id": "inst-80",
                       "domain": "gw.example.com",
                       "server_ip": "203.0.113.5",
                       "version": "1.0.0"},
            headers=CONNECT)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        provisional = json.loads(resp["body"])["credential"]
        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/approve" % gid, {})
        self.assertEqual(resp["status"], 302, resp["body"][:300])

        def beat(credential, **fields):
            payload = {"instance_id": "inst-80"}
            payload.update(fields)
            hdrs = dict(CONNECT)
            hdrs["Authorization"] = "Bearer " + credential
            return self.client.request(
                "POST", "/api/node/heartbeat",
                json_body=payload, headers=hdrs)

        resp = beat(provisional)
        final = json.loads(resp["body"])["credential"]
        resp = beat(final)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        return gid, node_id, beat, final

    def test_dead_holder_does_not_steal_ip_back(self):
        gid, node_id, beat, final = self.joined_gateway()
        now = self.clock[0]
        for uid, name, ip, enabled, expires in (
                ("u-dead", "dead", "198.51.100.9", 0,
                 now + 86400),
                ("u-live", "live", "198.51.100.9", 1,
                 now + 86400),
                ("u-owner", "owner", "198.51.100.10", 1,
                 now + 86400),
                ("u-thief", "thief", "", 1, now + 86400)):
            self.execute(
                "INSERT INTO node_users(id,node_id,customer,"
                "username,plan,registered_ip,max_clients,"
                "enabled,expires_at,created_at,updated_at) "
                "VALUES(?,?,?,?, 'gaming',?,5,?,?,?,?)",
                (uid, node_id, name, name, ip, enabled, expires,
                 now, now))
        version = self.db(
            "SELECT config_version FROM gateways WHERE id=?",
            (gid,))[0]["config_version"]
        resp = beat(final, applied_config_version=version,
                    tenants=[{
                        "tenant_id": "tenant1",
                        "client_usage": [
                            {"id": "u-dead",
                             "allowed_ips": ["198.51.100.9"]},
                            {"id": "u-live",
                             "allowed_ips": ["198.51.100.9"]},
                            {"id": "u-thief",
                             "allowed_ips": ["198.51.100.10"]},
                        ]}])
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        rows = {r["id"]: r["registered_ip"] for r in self.db(
            "SELECT id,registered_ip FROM node_users")}
        # Fresh bind on the dead holder's IP survives.
        self.assertEqual(rows["u-live"], "198.51.100.9")
        # A live holder still cannot be stolen from.
        self.assertEqual(rows["u-owner"], "198.51.100.10")
        self.assertEqual(rows["u-thief"], "")


class DeviceCapTest(Round80Base):
    def form(self, max_clients):
        return {"plan": "gaming", "price": "100000",
                "duration_months": "1",
                "max_clients": str(max_clients),
                "enabled": "1"}

    def test_cap_by_owner_explicit_error(self):
        values, error = dns_sales.parse_offer_form(
            self.form(16), "main", "dns")
        self.assertIsNone(error)
        self.assertEqual(values["max_clients"], 16)
        values, error = dns_sales.parse_offer_form(
            self.form(17), "main", "dns")
        self.assertIsNone(values)
        self.assertEqual(error, "max_clients_cap:16")
        values, error = dns_sales.parse_offer_form(
            self.form(5), "reseller-x", "dns")
        self.assertIsNone(error)
        values, error = dns_sales.parse_offer_form(
            self.form(6), "reseller-x", "dns")
        self.assertIsNone(values)
        self.assertEqual(error, "max_clients_cap:5")
        self.assertIn("16", dns_sales._offer_form_error_text(
            "max_clients_cap:16", True))
        self.assertIn('max="16"', dns_sales._offer_fields(
            "en", owner="main"))
        self.assertIn('max="5"', dns_sales._offer_fields(
            "en", owner="reseller-x"))

    def test_effective_count_shown(self):
        self.assertEqual(
            dns_sales.effective_max_clients("main", 10), 10)
        self.assertEqual(
            dns_sales.effective_max_clients("main", 99), 16)
        self.assertEqual(
            dns_sales.effective_max_clients("reseller-x", 10), 5)
        self.seed_gateway_node()
        self.seed_user("u-main", "maincust", max_clients=10,
                       token="tok-main-80")
        conn = self.conn()
        user = master.get_node_user(conn, "u-main")
        text = dns_sales.dns_delivery_text(
            self.panel, conn, user, "main", lang="en")
        conn.close()
        self.assertIn("IPs you can register: 10", text)


class BalanceMicroTest(Round80Base):
    def test_balance_toman_exact_with_fraction(self):
        rid = self.make_reseller()
        conn = self.conn()
        master.ensure_reseller_wallet(
            conn, rid, mode="payg", now=self.clock[0])
        conn.execute(
            "UPDATE reseller_wallets SET billing_mode='payg',"
            "balance_micro=?,last_billed_at=? WHERE reseller_id=?",
            (100 * master.MICRO + master.MICRO // 2,
             self.clock[0], rid))
        conn.commit()
        conn.close()
        body = self.client.get(
            "/admin/settings?tab=advanced")["body"]
        key = re.search(r"rmd_api_[A-Za-z0-9_-]+", body).group(0)
        auth = {"Authorization": "Bearer " + key}
        for target in (100, 101, 99):
            # Reset to a fractional balance before each target.
            self.execute(
                "UPDATE reseller_wallets SET balance_micro=?,"
                "last_billed_at=? WHERE reseller_id=?",
                (100 * master.MICRO + master.MICRO // 2,
                 self.clock[0], rid))
            resp = self.client.post_json(
                "/api/v1/wallet/%s/adjust" % rid,
                {"balance_toman": target}, headers=auth)
            self.assertEqual(resp["status"], 200,
                             resp["body"][:300])
            data = json.loads(resp["body"])["data"]
            self.assertEqual(
                data["wallet"]["balance_toman"], target)
            row = self.db(
                "SELECT balance_micro FROM reseller_wallets "
                "WHERE reseller_id=?", (rid,))[0]
            self.assertEqual(
                row["balance_micro"], target * master.MICRO)


if __name__ == "__main__":
    unittest.main()
