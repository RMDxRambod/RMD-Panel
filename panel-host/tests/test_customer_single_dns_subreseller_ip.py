# -*- coding: utf-8 -*-
"""Live customer report regression:

- DNS Changer connects but nothing works; Primary and
  Secondary were the same IP and the router rejected them.
- The customer's own IP registers, but his sub-resellers
  cannot register IPs in the panel; every game fails.

Root causes covered here: a sub-reseller assigned the parent
reseller's own node was filtered out of the allowed-node list
(master gateways only), and the heartbeat config dropped every
user who was not the gateway owner, so a registered IP never
reached the node tenant. Plus: every buyer surface must hand
out a single DNS (second field empty, never a repeat, never a
public resolver) with honest mandatory-second-field guidance,
and a heartbeat without an applied config version must not
revert a panel-side IP registration.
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

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import miniapp  # noqa: E402
from test_panel_host import (  # noqa: E402
    Client, login, make_client, node_public_key_hex)

NODE_IP = "198.51.100.5"


class CustomerReportTest(unittest.TestCase):
    def setUp(self):
        self.clock = [1_800_000_000]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0])
        login(self.client)
        self.client.get("/lang/fa")
        now = self.clock[0]
        conn = self.conn()
        # Parent reseller's OWN gateway/node. Stored guide and
        # reported secondary deliberately duplicate the primary
        # (the live state behind the router error).
        conn.execute(
            "INSERT INTO gateways(id,name,enabled,credential_hash,"
            "approval_status,domain,server_ip,"
            "last_reported_secondary_ip,guide_primary,"
            "guide_secondary,owner_reseller_id,created_at,"
            "updated_at) VALUES('gwP','ParentGW',1,'x','approved',"
            "'',?,?,?,?, 'parent',?,?)",
            (NODE_IP, NODE_IP, NODE_IP, NODE_IP, now, now))
        conn.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,"
            "enabled,plan,created_at,updated_at) VALUES("
            "'nodeP','gwP','tenant-p','Node P',1,'gaming',?,?)",
            (now, now))
        for rid, uname, mode in (
                ("parent", "parent1", "own"),
                ("sub", "sub1", "master"),
                ("outsider", "outsider1", "master")):
            conn.execute(
                "INSERT INTO resellers(id,username,password_hash,"
                "name,brand_name,enabled,max_users,"
                "traffic_cap_bytes,allowed_plans,node_mode,"
                "created_at,updated_at) VALUES(?,?,?,'','Brand',"
                "1,0,0,?,?,?,?)",
                (rid, uname,
                 master.hash_password("password123"),
                 json.dumps(["gaming"]), mode, now, now))
        # Admin shares the parent's node with the sub-reseller.
        conn.execute(
            "INSERT INTO reseller_nodes(reseller_id,node_id) "
            "VALUES('sub','nodeP')")
        conn.commit()
        conn.close()

    def conn(self):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def reseller_client(self, username):
        client = Client(self.client.app)
        client.get("/lang/fa")
        client.get("/reseller/login")
        resp = client.post_form("/reseller/login", {
            "username": username, "password": "password123"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        return client

    def user(self, username):
        conn = self.conn()
        row = conn.execute(
            "SELECT * FROM node_users WHERE username=?",
            (username,)).fetchone()
        conn.close()
        return row

    def gateway_config(self):
        conn = self.conn()
        gateway = master.get_gateway(conn, "gwP")
        config = master.gateway_config(
            conn, gateway, self.clock[0],
            app=self.client.app.panel_app)
        conn.close()
        return config

    def tenant_clients(self):
        config = self.gateway_config()
        self.assertEqual(len(config["tenants"]), 1)
        tenant = config["tenants"][0]
        self.assertEqual(tenant["tenant_id"], "tenant-p")
        return {c["name"]: c for c in tenant["clients"]}

    def create_sub_user(self, client=None, ip="45.67.89.10"):
        client = client or self.reseller_client("sub1")
        resp = client.post_form("/reseller/users/new", {
            "node_id": "nodeP", "customer": "Cust",
            "username": "subuser", "plan": "gaming",
            "registered_ip": ip, "traffic_cap_gb": "10",
            "max_clients": "2", "expires_at_input": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:400])
        return client

    def test_sub_reseller_registers_ip_and_it_reaches_node(self):
        sub = self.create_sub_user()
        self.assertEqual(
            self.user("subuser")["registered_ip"], "45.67.89.10")
        # The tenant/client with the registered IP is in the
        # heartbeat config for the parent's gateway.
        clients = self.tenant_clients()
        self.assertIn("subuser", clients)
        self.assertEqual(
            clients["subuser"]["allowed_ips"], ["45.67.89.10"])
        self.assertTrue(clients["subuser"]["enabled"])

        # Manual IP edit from the sub-reseller panel.
        conn = self.conn()
        version_before = conn.execute(
            "SELECT config_version FROM gateways WHERE id='gwP'"
        ).fetchone()[0]
        conn.close()
        resp = sub.post_form(
            "/reseller/users/%s/edit" % self.user("subuser")["id"],
            {"customer": "Cust", "username": "subuser",
             "plan": "gaming", "registered_ip": "45.67.89.11",
             "traffic_cap_gb": "10", "max_clients": "2",
             "expires_at_input": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:400])
        self.assertEqual(
            self.user("subuser")["registered_ip"], "45.67.89.11")
        conn = self.conn()
        version_after = conn.execute(
            "SELECT config_version FROM gateways WHERE id='gwP'"
        ).fetchone()[0]
        conn.close()
        self.assertGreater(version_after, version_before)
        self.assertEqual(
            self.tenant_clients()["subuser"]["allowed_ips"],
            ["45.67.89.11"])

    def test_unassigned_reseller_still_isolated(self):
        self.create_sub_user()
        outsider = self.reseller_client("outsider1")
        # Not assigned the shared node: cannot create there.
        resp = outsider.post_form("/reseller/users/new", {
            "node_id": "nodeP", "customer": "Cust",
            "username": "outsideruser", "plan": "gaming",
            "registered_ip": "45.67.89.20",
            "traffic_cap_gb": "10", "max_clients": "1",
            "expires_at_input": ""})
        self.assertNotEqual(resp["status"], 302)
        self.assertIsNone(self.user("outsideruser"))
        # Cannot edit the sub-reseller's user either.
        resp = outsider.post_form(
            "/reseller/users/%s/edit" % self.user("subuser")["id"],
            {"customer": "X", "username": "subuser",
             "plan": "gaming", "registered_ip": "45.67.89.99",
             "traffic_cap_gb": "10", "max_clients": "2",
             "expires_at_input": ""})
        self.assertEqual(resp["status"], 404)
        self.assertEqual(
            self.user("subuser")["registered_ip"], "45.67.89.10")

    def test_buyer_register_ip_reaches_node_tenant(self):
        self.create_sub_user(ip="")
        conn = self.conn()
        user = self.user("subuser")
        token = master.ensure_user_sub_token(
            self.client.app.panel_app, conn, user)
        password = master.ensure_user_reg_password(
            self.client.app.panel_app, conn, user)
        version_before = conn.execute(
            "SELECT config_version FROM gateways WHERE id='gwP'"
        ).fetchone()[0]
        conn.close()
        resp = self.client.post_form(
            "/sub/%s/register-ip" % token,
            {"reg_password": password,
             "manual_ip": "45.67.89.30"}, csrf=False)
        self.assertEqual(resp["status"], 200, resp["body"][:400])
        self.assertEqual(
            self.user("subuser")["registered_ip"], "45.67.89.30")
        conn = self.conn()
        self.assertGreater(
            conn.execute(
                "SELECT config_version FROM gateways "
                "WHERE id='gwP'").fetchone()[0], version_before)
        conn.close()
        self.assertEqual(
            self.tenant_clients()["subuser"]["allowed_ips"],
            ["45.67.89.30"])

    def test_single_dns_on_every_buyer_surface(self):
        sub = self.create_sub_user()
        conn = self.conn()
        user = self.user("subuser")
        gateway = master.get_gateway(conn, "gwP")
        self.assertEqual(
            master.gateway_dns_pair(gateway, conn=conn),
            (NODE_IP, ""))
        guide = master.gateway_guide(
            gateway, conn=conn, reseller_id="sub",
            now=self.clock[0], lang="fa")
        self.assertEqual(guide["primary"], NODE_IP)
        self.assertEqual(guide["secondary"], "")
        self.assertEqual(guide["dns_pair_status"], "single")
        self.assertIn("خانهٔ دوم", guide["single_dns_note"])
        self.assertIn("هر دو خانه نزنید",
                      guide["single_dns_note"])

        # Subscription page (built-in theme): one DNS value, no
        # Secondary row, honest router/app guidance.
        token = master.ensure_user_sub_token(
            self.client.app.panel_app, conn, user)
        page = self.client.get("/sub/" + token)["body"]
        self.assertIn(NODE_IP, page)
        self.assertNotIn("Secondary DNS", page)
        self.assertIn("خانهٔ دوم را خالی", page)
        self.assertIn("قبول نکرد", page)
        for public in ("1.1.1.1", "8.8.8.8", "8.8.4.4"):
            self.assertNotIn(public, page)

        # Subscription JSON API.
        resp = self.client.get("/api/sub/" + token)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        data = json.loads(resp["body"])
        self.assertEqual(data["dns"]["primary"], NODE_IP)
        self.assertEqual(data["dns"]["secondary"], "")
        self.assertEqual(data["dns_servers"], [NODE_IP])
        self.assertEqual(data["dns_pair_status"], "single")

        # REST delivery fields (client create/read contract).
        delivery = master._rest_delivery_fields(
            self.client.app.panel_app, conn, user)
        self.assertEqual(delivery["dns_primary"], NODE_IP)
        self.assertEqual(delivery["dns_secondary"], "")

        # Bot delivery text.
        text = dns_sales.dns_delivery_text(
            self.client.app.panel_app, conn, user, "sub")
        self.assertIn("Primary DNS: <code>%s</code>" % NODE_IP,
                      text)
        self.assertNotIn("Secondary DNS", text)
        self.assertIn("خانهٔ دوم", text)

        # Mini-app payload.
        payload = miniapp.MiniApp(
            self.client.app.panel_app, "sub")._sub_json(
                conn, user)
        self.assertEqual(payload["dns_primary"], NODE_IP)
        self.assertEqual(payload["dns_secondary"], "")
        self.assertIn("خانهٔ دوم", payload["single_dns_note"])

        # Delivery card in the sub-reseller panel.
        users_page = sub.get("/reseller/users")["body"]
        self.assertIn("Primary DNS", users_page)
        self.assertNotIn("Secondary DNS", users_page)
        conn.close()

    def test_custom_theme_tokens_single_dns(self):
        self.create_sub_user()
        conn = self.conn()
        now = self.clock[0]
        conn.execute(
            "INSERT INTO sub_themes(id,owner_type,reseller_id,"
            "name,html,created_at) VALUES('theme1','reseller',"
            "'sub','T',?,?)",
            ("<html><body><p>DNS1={{dns_primary}}</p>"
             "<p>DNS2={{dns_secondary}}</p>"
             "<p>{{dns_servers}}</p>"
             "<p>{{single_dns_note}}</p></body></html>", now))
        conn.execute(
            "UPDATE resellers SET active_theme_id='theme1' "
            "WHERE id='sub'")
        conn.commit()
        user = self.user("subuser")
        token = master.ensure_user_sub_token(
            self.client.app.panel_app, conn, user)
        conn.close()
        page = self.client.get("/sub/" + token)["body"]
        self.assertIn("DNS1=" + NODE_IP, page)
        self.assertIn("DNS2=</p>", page)
        self.assertNotIn("DNS2=" + NODE_IP, page)
        self.assertIn("خانهٔ دوم", page)

    def test_heartbeat_without_applied_version_keeps_panel_ip(self):
        self.create_sub_user()
        conn = self.conn()
        conn.execute(
            "UPDATE gateways SET credential_hash=?,"
            "identity_public_key=?,instance_id='instance-1' "
            "WHERE id='gwP'",
            (master.node_secret_hash("node-cred"),
             node_public_key_hex()))
        conn.commit()
        conn.close()
        # Node reports its old applied IP list but no applied
        # config version: the panel registration must survive
        # and the heartbeat answer must carry the new IP in the
        # tenant client.
        resp = self.client.post_json(
            "/api/node/heartbeat",
            {"gateway_id": "gwP", "instance_id": "instance-1",
             "users_usage": [{
                 "user_id": self.user("subuser")["id"],
                 "client_count": 1, "traffic_bytes": 10,
                 "allowed_ips": ["45.67.89.1"]}]},
            headers={"Authorization": "Bearer node-cred"})
        self.assertEqual(resp["status"], 200, resp["body"][:400])
        self.assertEqual(
            self.user("subuser")["registered_ip"], "45.67.89.10")
        body = json.loads(resp["body"])
        clients = {
            c["name"]: c
            for tenant in body["config"]["tenants"]
            for c in tenant["clients"]}
        self.assertEqual(
            clients["subuser"]["allowed_ips"], ["45.67.89.10"])

    def test_admin_can_assign_shared_node_from_form(self):
        # The admin reseller form offers the parent-owned node
        # (labelled with its owner) and saving keeps it.
        page = self.client.get("/admin/resellers")["body"]
        self.assertIn('value="nodeP"', page)
        self.assertIn("parent1", page)
        conn = self.conn()
        values, error = master.parse_reseller_form(
            self.client.app.panel_app,
            _FakeReq({"username": "sub1", "password": "",
                      "node_mode": "master"},
                     {"node_ids": ["nodeP"],
                      "allowed_plans": ["gaming"]}),
            conn, existing=master.get_reseller(conn, "sub"))
        conn.close()
        self.assertIsNone(error)
        self.assertEqual(values["node_ids"], ["nodeP"])


class _FakeReq:
    lang = "fa"

    def __init__(self, form, form_multi):
        self.form = form
        self.form_multi = form_multi


if __name__ == "__main__":
    unittest.main()
