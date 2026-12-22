# -*- coding: utf-8 -*-
"""Regression: no license surface anywhere, and the two reseller node
modes (master nodes vs the reseller's own node) stay isolated.

Run from license-server/:  python3 -m unittest \
    tests.test_no_license_reseller_nodes -v
"""

import json
import os
import re
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
import dns_sales  # noqa: E402
from test_license_server import Client, login, make_client  # noqa: E402

CONNECT = {"Host": "connect.example.com"}
JOIN_CODE_RE = re.compile(r"(rmd_join_[A-Za-z0-9_-]+)")


class NoLicenseResellerNodesTest(unittest.TestCase):
    def setUp(self):
        self.clock = [1_800_000_000]
        self.client = make_client(self, now_fn=lambda: self.clock[0])
        login(self.client)

    def db(self, sql, params=()):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        try:
            return [dict(r) for r in conn.execute(sql, params).fetchall()]
        finally:
            conn.close()

    def master_node(self):
        resp = self.client.post_form("/admin/nodes/gateways/new",
                                     {"name": "master-gw"})
        code = JOIN_CODE_RE.search(resp["body"]).group(1)
        gw = self.db("SELECT * FROM gateways WHERE name='master-gw'")[0]
        resp = self.client.post_form(
            "/admin/nodes/logical/new",
            {"gateway_id": gw["id"], "name": "Master Node",
             "tenant_id": "master-a", "plan": "combined",
             "sni_domains": "", "registered_user_ips": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        node = self.db("SELECT * FROM nodes WHERE tenant_id='master-a'")[0]
        return gw, node, code

    def make_reseller(self, username, node_mode, node_ids=()):
        form = {"username": username, "password": "Reseller-Pass-1",
                "name": username, "brand_name": username,
                "max_users": "10", "traffic_cap_gb": "100",
                "expires_at_input": "",
                "allowed_plans": ["gaming", "social", "combined"],
                "node_mode": node_mode, "node_ids": list(node_ids)}
        resp = self.client.post_form("/admin/resellers/new", form)
        self.assertEqual(resp["status"], 302, resp["body"][:400])
        return self.db("SELECT * FROM resellers WHERE username=?",
                       (username,))[0]

    def reseller_client(self, username):
        client = Client(self.client.app)
        client.get("/reseller/login")
        resp = client.post_form(
            "/reseller/login",
            {"username": username, "password": "Reseller-Pass-1"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        return client

    def join(self, code, instance="inst-own"):
        return self.client.request(
            "POST", "/api/node/join",
            json_body={"join_code": code, "instance_id": instance,
                       "domain": "own.example.com",
                       "server_ip": "203.0.113.9", "version": "1.2.3"},
            headers=CONNECT)

    def heartbeat(self, credential, instance="inst-own"):
        return self.client.request(
            "POST", "/api/node/heartbeat",
            json_body={"instance_id": instance},
            headers=dict(CONNECT, Authorization="Bearer " + credential))

    # -- license surface is gone -------------------------------------
    def test_legacy_license_routes_404_and_ui_clean(self):
        for path in ("/admin/licenses", "/admin/licenses/new",
                     "/admin/licenses/bulk", "/admin/licenses/trial",
                     "/admin/orders", "/api/activate", "/api/heartbeat",
                     "/api/update-check"):
            resp = self.client.get(path)
            self.assertEqual(resp["status"], 404, path)
        for path in ("/admin/dashboard", "/admin/settings",
                     "/admin/sales", "/admin/resellers", "/admin/nodes",
                     "/admin/users"):
            body = self.client.get(path)["body"]
            self.assertNotIn("لایسنس", body, path)
            self.assertNotIn("License", body, path)
            self.assertNotIn("/admin/licenses", body, path)

    # -- own-node mode ------------------------------------------------
    def test_own_node_isolation_and_sales_scope(self):
        master_gw, master_node, _ = self.master_node()
        own = self.make_reseller("ownres", "own")
        master_res = self.make_reseller("masterres", "master",
                                        [master_node["id"]])
        self.assertEqual(own["node_mode"], "own")
        self.assertEqual(master_res["node_mode"], "master")

        rc = self.reseller_client("ownres")
        page = rc.get("/reseller/nodes")
        self.assertEqual(page["status"], 200)
        resp = rc.post_form("/reseller/nodes/gateways/new",
                            {"name": "own-gw"})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        code = JOIN_CODE_RE.search(resp["body"]).group(1)
        gw = self.db("SELECT * FROM gateways WHERE name='own-gw'")[0]
        self.assertEqual(gw["owner_reseller_id"], own["id"])
        own_node = self.db(
            "SELECT * FROM nodes WHERE gateway_id=?", (gw["id"],))[0]

        joined = self.join(code)
        self.assertEqual(joined["status"], 200, joined["body"])
        provisional = json.loads(joined["body"])["credential"]
        # Approve from the reseller's own panel, then final credential.
        resp = rc.post_form(
            "/reseller/nodes/gateways/%s/approve" % gw["id"], {})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        beat = json.loads(self.heartbeat(provisional)["body"])
        final = beat["credential"]
        beat = json.loads(self.heartbeat(final)["body"])
        self.assertEqual(beat["status"], "ok")

        # Own user on own node works; master node is refused.
        form = {"node_id": own_node["id"], "customer": "C",
                "username": "ownuser", "plan": "combined",
                "registered_ip": "203.0.113.1", "traffic_cap_gb": "10",
                "max_clients": "2", "expires_at_input": ""}
        self.assertEqual(
            rc.post_form("/reseller/users/new", form)["status"], 302)
        bad = dict(form, node_id=master_node["id"], username="baduser")
        self.assertEqual(
            rc.post_form("/reseller/users/new", bad)["status"], 400)

        # Gateway config carries only this reseller's users.
        beat = json.loads(self.heartbeat(final)["body"])
        usernames = {u["username"] for u in beat["config"]["users"]}
        self.assertEqual(usernames, {"ownuser"})

        # Master-mode reseller cannot create a gateway, and cannot
        # touch the own reseller's gateway.
        mc = self.reseller_client("masterres")
        resp = mc.post_form("/reseller/nodes/gateways/new",
                            {"name": "sneaky"})
        self.assertIn(resp["status"], (400, 403))
        self.assertEqual(self.db(
            "SELECT * FROM gateways WHERE name='sneaky'"), [])
        resp = mc.post_form(
            "/reseller/nodes/gateways/%s/disable" % gw["id"], {})
        self.assertEqual(resp["status"], 404)

        # Main sales never sells on a reseller node; the reseller's
        # own bot does.
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        try:
            main_ids = {r["id"] for r in dns_sales._candidate_nodes(
                conn, dns_sales.MAIN, "combined")}
            own_ids = {r["id"] for r in dns_sales._candidate_nodes(
                conn, own["id"], "combined")}
        finally:
            conn.close()
        self.assertNotIn(own_node["id"], main_ids)
        self.assertIn(own_node["id"], own_ids)

        # Admin sees the owner label and can disable the gateway.
        page = self.client.get("/admin/nodes")["body"]
        self.assertIn("ownres", page)
        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/disable" % gw["id"], {})
        self.assertEqual(resp["status"], 302)

        # Backup carries the new columns.
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        try:
            backup = panel.build_central_backup(
                self.client.app.license_app, conn)
        finally:
            conn.close()
        self.assertEqual(
            {r["username"]: r["node_mode"]
             for r in backup["resellers"]}["ownres"], "own")
        self.assertEqual(
            {r["name"]: r["owner_reseller_id"]
             for r in backup["gateways"]}["own-gw"], own["id"])

    # -- mode switch keeps existing users -----------------------------
    def test_mode_switch_grandfathers_existing_users(self):
        _, master_node, _ = self.master_node()
        reseller = self.make_reseller("switcher", "master",
                                      [master_node["id"]])
        rc = self.reseller_client("switcher")
        form = {"node_id": master_node["id"], "customer": "C",
                "username": "olduser", "plan": "combined",
                "registered_ip": "203.0.113.2", "traffic_cap_gb": "10",
                "max_clients": "2", "expires_at_input": ""}
        self.assertEqual(
            rc.post_form("/reseller/users/new", form)["status"], 302)
        user = self.db(
            "SELECT * FROM node_users WHERE username='olduser'")[0]

        edit = {"username": "switcher", "password": "",
                "name": "switcher", "brand_name": "switcher",
                "max_users": "10", "traffic_cap_gb": "100",
                "expires_at_input": "",
                "allowed_plans": ["gaming", "social", "combined"],
                "node_mode": "own", "node_ids": []}
        resp = self.client.post_form(
            "/admin/resellers/%s/edit" % reseller["id"], edit)
        self.assertEqual(resp["status"], 302, resp["body"][:400])
        # Existing user untouched and still extendable.
        rows = self.db("SELECT * FROM node_users WHERE id=?",
                       (user["id"],))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["node_id"], master_node["id"])
        resp = rc.post_form(
            "/reseller/users/%s/extend" % user["id"], {})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        # New users can no longer be created on the master node.
        bad = dict(form, username="newuser")
        self.assertEqual(
            rc.post_form("/reseller/users/new", bad)["status"], 400)


if __name__ == "__main__":
    unittest.main()
