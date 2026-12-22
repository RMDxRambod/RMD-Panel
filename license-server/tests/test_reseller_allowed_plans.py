# -*- coding: utf-8 -*-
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
from test_license_server import Client, login, make_client  # noqa: E402


class ResellerAllowedPlansTest(unittest.TestCase):
    def setUp(self):
        self.clock = [1_800_000_000]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0])
        login(self.client)
        conn = self.conn()
        now = self.clock[0]
        conn.execute(
            "INSERT INTO gateways(id,name,enabled,credential_hash,"
            "approval_status,domain,server_ip,created_at,updated_at)"
            " VALUES('gw1','GW',1,'x','approved','gw.example.com',"
            "'203.0.113.5',?,?)", (now, now))
        conn.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,enabled,"
            "plan,created_at,updated_at) VALUES('node1','gw1',"
            "'tenant-a','Node A',1,'gaming',?,?)", (now, now))
        conn.commit()
        conn.close()

    def conn(self):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def make_reseller(self, username, plans):
        conn = self.conn()
        now = self.clock[0]
        rid = "res-" + username
        conn.execute(
            "INSERT INTO resellers(id,username,password_hash,name,"
            "brand_name,enabled,max_users,traffic_cap_bytes,"
            "allowed_plans,node_mode,created_at,updated_at) "
            "VALUES(?,?,?,'','Brand',1,0,0,?,'master',?,?)",
            (rid, username, master.hash_password("password123"),
             json.dumps(plans), now, now))
        conn.execute(
            "INSERT INTO reseller_nodes(reseller_id,node_id) "
            "VALUES(?, 'node1')", (rid,))
        conn.commit()
        conn.close()
        client = Client(self.client.app)
        client.get("/reseller/login")
        resp = client.post_form("/reseller/login", {
            "username": username, "password": "password123"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        return rid, client

    def add_options(self, client):
        body = client.get("/reseller/users")["body"]
        modal = body.split('id="add-user-modal"', 1)[1].split(
            "</form>", 1)[0]
        return re.findall(
            r'<option value="(gaming|social|combined)"', modal), body

    def create(self, client, username, plan):
        return client.post_form("/reseller/users/new", {
            "node_id": "node1", "customer": "Cust",
            "username": username, "plan": plan,
            "registered_ip": "", "traffic_cap_gb": "1",
            "max_clients": "1", "expires_at_input": ""})

    def stored_plan(self, username):
        conn = self.conn()
        row = conn.execute(
            "SELECT plan FROM node_users WHERE username=?",
            (username,)).fetchone()
        conn.close()
        return row[0] if row else None

    def test_each_allowed_plan_scope(self):
        # Gaming-only: a stored social/combined-only allowance
        # migrates to gaming; an explicit empty allowance stays
        # empty and blocks every plan, legacy names included.
        cases = [
            ("gamingonly", ["gaming"], ["gaming"]),
            ("socialonly", ["social"], ["gaming"]),
            ("combinedonly", ["combined"], ["gaming"]),
            ("noplan", [], []),
        ]
        for username, plans, options_expected in cases:
            with self.subTest(username=username):
                _rid, client = self.make_reseller(username, plans)
                options, _body = self.add_options(client)
                self.assertEqual(options, options_expected)
                if options_expected:
                    self.assertEqual(
                        self.create(client, username + "ok",
                                    "gaming")["status"], 302)
                    # Stale form posting a retired plan: gaming.
                    self.assertEqual(
                        self.create(client, username + "legacy",
                                    "social")["status"], 302)
                    self.assertEqual(
                        self.stored_plan(username + "legacy"),
                        "gaming")
                    self.assertEqual(
                        self.create(client, username + "bad",
                                    "bogus-plan")["status"], 400)
                else:
                    self.assertEqual(
                        self.create(client, username + "bad",
                                    "gaming")["status"], 400)
                    self.assertEqual(
                        self.create(client, username + "legacy",
                                    "combined")["status"], 400)

    def test_removed_allowance_blocks_renewal_legacy_plan_migrates(self):
        rid, client = self.make_reseller("reduced", ["gaming"])
        self.assertEqual(
            self.create(client, "olduser", "social")["status"], 302)
        self.assertEqual(self.stored_plan("olduser"), "gaming")
        conn = self.conn()
        user = conn.execute(
            "SELECT * FROM node_users WHERE username='olduser'"
        ).fetchone()
        expiry = self.clock[0] + 10 * 86400
        conn.execute(
            "UPDATE node_users SET expires_at=? WHERE id=?",
            (expiry, user["id"]))
        conn.execute(
            "UPDATE resellers SET allowed_plans='[]' WHERE id=?",
            (rid,))
        conn.commit()
        conn.close()

        options, body = self.add_options(client)
        self.assertEqual(options, [])
        self.assertIn("olduser", body)
        # Editing other fields while keeping the plan is allowed,
        # even when a stale form posts the retired plan name.
        from datetime import datetime, timedelta, timezone
        tehran = timezone(timedelta(hours=3, minutes=30))
        expiry_input = datetime.fromtimestamp(
            expiry, tehran).strftime("%Y-%m-%dT%H:%M")
        edit = {
            "customer": "Renamed", "username": "olduser",
            "plan": "combined", "registered_ip": "",
            "traffic_cap_gb": "1", "max_clients": "1",
            "expires_at_input": expiry_input}
        self.assertEqual(client.post_form(
            "/reseller/users/%s/edit" % user["id"],
            edit)["status"], 302)
        # Renewing (later expiry or extend) is blocked with no
        # allowed plan.
        later = datetime.fromtimestamp(
            expiry + 86400, tehran).strftime("%Y-%m-%dT%H:%M")
        self.assertEqual(client.post_form(
            "/reseller/users/%s/edit" % user["id"],
            dict(edit, expires_at_input=later))["status"], 400)
        self.assertEqual(client.post_form(
            "/reseller/users/%s/extend" % user["id"],
            {})["status"], 400)
        conn = self.conn()
        kept = conn.execute(
            "SELECT * FROM node_users WHERE id=?",
            (user["id"],)).fetchone()
        conn.close()
        self.assertEqual(kept["plan"], "gaming")
        self.assertEqual(kept["expires_at"], expiry)

    def test_sales_bot_offer_trial_and_provision_scope(self):
        rid, client = self.make_reseller("seller", ["gaming"])
        sales = client.get("/reseller/sales")["body"]
        self.assertIn('<option value="gaming"', sales)
        self.assertNotIn('<option value="social"', sales)
        self.assertNotIn('<option value="combined"', sales)

        conn = self.conn()
        # A stale offer form posting a retired plan becomes gaming.
        values, error = dns_sales.parse_offer_form({
            "title_fa": "x", "plan": "social", "price": "1000",
            "duration_months": "1", "duration_days": "0",
            "traffic_cap_gb": "1", "enabled": "1",
        }, rid, "dns", conn=conn)
        self.assertIsNone(error)
        self.assertEqual(values["plan"], "gaming")
        self.assertEqual(json.loads(values["allowed_plans"]),
                         ["gaming"])

        # A reseller with no allowed plan still cannot sell, even
        # under a retired plan name.
        noplan_id, _client = self.make_reseller("noplanseller", [])
        values, error = dns_sales.parse_offer_form({
            "title_fa": "x", "plan": "social", "price": "1000",
            "duration_months": "1", "duration_days": "0",
            "traffic_cap_gb": "1", "enabled": "1",
        }, noplan_id, "dns", conn=conn)
        self.assertIsNone(values)
        self.assertEqual(error, "plan_not_allowed")

        # A pre-existing legacy offer is sold/provisioned as gaming.
        conn.execute(
            "INSERT INTO sales_offers(id,owner,kind,title_fa,plan,"
            "allowed_plans,duration_months,duration_days,"
            "traffic_cap_bytes,max_users,max_clients,price,enabled,"
            "sort,created_at,updated_at) VALUES('offer-legacy',?,"
            "'dns','Legacy','social','[\"social\"]',1,0,0,0,1,1000,"
            "1,0,?,?)",
            (rid, self.clock[0], self.clock[0]))
        conn.commit()
        self.assertEqual(
            [o["id"] for o in dns_sales.list_offers(
                conn, rid, "dns", enabled_only=True)],
            ["offer-legacy"])
        offer = dns_sales.get_offer(conn, "offer-legacy")
        license_app = master.LicenseApp(master.load_config({
            "db_path": self.client.db_path,
            "now_fn": lambda: self.clock[0],
            "private_key_b64": __import__("base64").b64encode(
                bytes(range(32))).decode(),
        }))
        user = dns_sales.provision_dns(
            license_app, conn, rid, offer, 123, now=self.clock[0])
        self.assertEqual(user["plan"], "gaming")
        conn.execute(
            "UPDATE resellers SET bot_trial_days=1,"
            "bot_trial_plan='social' WHERE id=?", (rid,))
        conn.commit()
        trial_user = dns_sales.provision_dns(
            license_app, conn, rid, offer, 124,
            trial_days=1, now=self.clock[0])
        self.assertEqual(trial_user["plan"], "gaming")
        conn.close()


if __name__ == "__main__":
    unittest.main()
