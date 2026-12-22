# -*- coding: utf-8 -*-
"""Per-user download setting + admin users creator label.

Download routing is a per-user advanced setting, open by default on
every creation path (admin, reseller, sales bot, trial); closed
sends only that user's game download/update domains direct. The
node snapshot carries download_enabled per client and the
enable_downloads client policy only for open users; it is never a
plan category. The admin users section lists admin and reseller
users alike, naming the reseller who created a reseller user.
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
from test_panel_host import Client, login, make_client  # noqa: E402

RESELLER_NAME = "فروشنده یک"


class DownloadSettingTest(unittest.TestCase):
    def setUp(self):
        self.clock = [1_800_000_000]
        self.client = make_client(self, now_fn=lambda: self.clock[0])
        login(self.client)
        self.client.get("/lang/fa")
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
        conn.execute(
            "INSERT INTO resellers(id,username,password_hash,name,"
            "brand_name,enabled,max_users,traffic_cap_bytes,"
            "allowed_plans,node_mode,created_at,updated_at) "
            "VALUES('res1','seller',?,?,'Brand',1,0,0,?,'master',"
            "?,?)",
            (master.hash_password("password123"), RESELLER_NAME,
             json.dumps(["gaming"]), now, now))
        conn.execute(
            "INSERT INTO reseller_nodes(reseller_id,node_id) "
            "VALUES('res1','node1')")
        conn.commit()
        conn.close()

    def conn(self):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def user(self, username):
        conn = self.conn()
        row = conn.execute(
            "SELECT * FROM node_users WHERE username=?",
            (username,)).fetchone()
        conn.close()
        return row

    def reseller_client(self):
        client = Client(self.client.app)
        client.get("/lang/fa")
        client.get("/reseller/login")
        resp = client.post_form("/reseller/login", {
            "username": "seller", "password": "password123"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        return client

    def create_admin_user(self, username, **extra):
        form = {"node_id": "node1", "customer": "Cust",
                "username": username, "plan": "gaming",
                "traffic_cap_gb": "10", "max_clients": "1",
                "expires_at_input": ""}
        form.update(extra)
        resp = self.client.post_form("/admin/nodes/users/new", form)
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        return self.user(username)

    def edit_admin_user(self, user, **extra):
        form = {"customer": "Cust", "username": user["username"],
                "plan": "gaming", "traffic_cap_gb": "10",
                "max_clients": "1", "expires_at_input": ""}
        form.update(extra)
        resp = self.client.post_form(
            "/admin/nodes/users/%s/edit" % user["id"], form)
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        return self.user(user["username"])

    @staticmethod
    def row_segment(body, username):
        for segment in body.split("<tr>"):
            if "<b>%s</b>" % username in segment:
                return segment.split("</tr>")[0]
        raise AssertionError("row for %s not found" % username)

    # -- form ----------------------------------------------------

    def test_advanced_form_defaults_open_fa_and_en(self):
        body = self.client.get("/admin/users")["body"]
        self.assertIn("تنظیمات پیشرفته", body)
        self.assertIn("دانلود و آپدیت بازی", body)
        self.assertIn('<select name="download_enabled">', body)
        self.assertIn('<option value="1" selected>باز', body)
        self.assertIn('<option value="0">بسته', body)
        # The buyer-safe wording never names the node.
        advanced = body.split("تنظیمات پیشرفته", 1)[1].split(
            "</details>", 1)[0]
        self.assertNotIn("نود", advanced)

        rc = self.reseller_client()
        body = rc.get("/reseller/users")["body"]
        self.assertIn("تنظیمات پیشرفته", body)
        self.assertIn('<option value="1" selected>باز', body)

        self.client.get("/lang/en")
        body = self.client.get("/admin/users")["body"]
        self.assertIn("Advanced settings", body)
        self.assertIn("Game downloads and updates", body)
        self.assertIn('<option value="1" selected>Open', body)
        self.assertIn('<option value="0">Closed', body)

    def test_edit_form_shows_current_closed_choice(self):
        self.create_admin_user("closeduser", download_enabled="0")
        body = self.client.get("/admin/users")["body"]
        # The edit modal for the closed user selects closed; the
        # add-user modal still defaults open.
        self.assertIn('<option value="0" selected>بسته', body)
        self.assertIn('<option value="1" selected>باز', body)

    # -- admin create/edit ---------------------------------------

    def test_admin_create_default_open_and_closed_choice(self):
        self.assertEqual(
            self.create_admin_user("defaultopen")["download_enabled"],
            1)
        self.assertEqual(
            self.create_admin_user(
                "explicitclosed", download_enabled="0")
            ["download_enabled"], 0)
        self.assertEqual(
            self.create_admin_user(
                "explicitopen", download_enabled="1")
            ["download_enabled"], 1)

    def test_admin_edit_flips_and_absent_field_preserves(self):
        user = self.create_admin_user("flipuser")
        user = self.edit_admin_user(user, download_enabled="0")
        self.assertEqual(user["download_enabled"], 0)
        # An edit form without the field (older client) must not
        # silently reopen a closed user.
        user = self.edit_admin_user(user)
        self.assertEqual(user["download_enabled"], 0)
        user = self.edit_admin_user(user, download_enabled="1")
        self.assertEqual(user["download_enabled"], 1)

    def test_invalid_download_value_rejected(self):
        resp = self.client.post_form("/admin/nodes/users/new", {
            "node_id": "node1", "customer": "Cust",
            "username": "badvalue", "plan": "gaming",
            "traffic_cap_gb": "10", "max_clients": "1",
            "expires_at_input": "", "download_enabled": "maybe"})
        self.assertEqual(resp["status"], 400, resp["body"][:300])
        self.assertIsNone(self.user("badvalue"))

    def test_extend_preserves_closed_choice(self):
        user = self.create_admin_user(
            "extendclosed", download_enabled="0")
        resp = self.client.post_form(
            "/admin/nodes/users/%s/extend" % user["id"], {})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        self.assertEqual(
            self.user("extendclosed")["download_enabled"], 0)

    # -- reseller create/edit + isolation ------------------------

    def test_reseller_create_default_open_closed_and_edit(self):
        rc = self.reseller_client()
        for username, extra, want in (
                ("resdefault", {}, 1),
                ("resclosed", {"download_enabled": "0"}, 0)):
            form = {"node_id": "node1", "customer": "Cust",
                    "username": username, "plan": "gaming",
                    "traffic_cap_gb": "10", "max_clients": "1",
                    "expires_at_input": ""}
            form.update(extra)
            resp = rc.post_form("/reseller/users/new", form)
            self.assertEqual(resp["status"], 302, resp["body"][:300])
            row = self.user(username)
            self.assertEqual(row["download_enabled"], want)
            self.assertEqual(row["reseller_id"], "res1")
        closed = self.user("resclosed")
        resp = rc.post_form("/reseller/users/%s/edit" % closed["id"], {
            "customer": "Cust", "username": "resclosed",
            "plan": "gaming", "traffic_cap_gb": "10",
            "max_clients": "1", "expires_at_input": "",
            "download_enabled": "1"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        self.assertEqual(self.user("resclosed")["download_enabled"], 1)

    def test_reseller_isolation_unchanged(self):
        admin_user = self.create_admin_user(
            "adminonlyuser", download_enabled="0")
        rc = self.reseller_client()
        body = rc.get("/reseller/users")["body"]
        self.assertNotIn("adminonlyuser", body)
        resp = rc.post_form(
            "/reseller/users/%s/edit" % admin_user["id"], {
                "customer": "X", "username": "adminonlyuser",
                "plan": "gaming", "traffic_cap_gb": "10",
                "max_clients": "1", "expires_at_input": "",
                "download_enabled": "1"})
        self.assertEqual(resp["status"], 404, resp["body"][:300])
        self.assertEqual(
            self.user("adminonlyuser")["download_enabled"], 0)

    # -- sales bot provisioning / trial / renewal ----------------

    def _offer(self):
        return {"plan": "gaming", "duration_months": 1,
                "duration_days": 0, "traffic_cap_bytes": 0,
                "max_clients": 1}

    def test_bot_trial_and_reseller_bot_default_open(self):
        panel_app = self.client.app.panel_app
        conn = self.conn()
        paid = dns_sales.provision_dns(
            panel_app, conn, dns_sales.MAIN, self._offer(), 111,
            now=self.clock[0])
        self.assertEqual(paid["download_enabled"], 1)
        self.assertEqual(paid["reseller_id"], "")
        trial = dns_sales.provision_dns(
            panel_app, conn, dns_sales.MAIN, self._offer(), 112,
            trial_days=1, now=self.clock[0])
        self.assertEqual(trial["download_enabled"], 1)
        reseller_paid = dns_sales.provision_dns(
            panel_app, conn, "res1", self._offer(), 113,
            now=self.clock[0])
        self.assertEqual(reseller_paid["download_enabled"], 1)
        self.assertEqual(reseller_paid["reseller_id"], "res1")
        conn.commit()
        conn.close()

    def test_bot_renewal_preserves_closed_choice(self):
        panel_app = self.client.app.panel_app
        conn = self.conn()
        user = dns_sales.provision_dns(
            panel_app, conn, dns_sales.MAIN, self._offer(), 222,
            now=self.clock[0])
        conn.execute(
            "UPDATE node_users SET download_enabled=0 WHERE id=?",
            (user["id"],))
        conn.commit()
        renewed = dns_sales.provision_dns(
            panel_app, conn, dns_sales.MAIN, self._offer(), 222,
            renew_user_id=user["id"], now=self.clock[0])
        self.assertEqual(renewed["id"], user["id"])
        self.assertEqual(renewed["download_enabled"], 0)
        self.assertGreater(renewed["expires_at"], user["expires_at"])
        conn.commit()
        conn.close()

    # -- node snapshot -------------------------------------------

    def test_gateway_snapshot_per_user_download(self):
        open_user = self.create_admin_user("snapopen")
        closed_user = self.create_admin_user(
            "snapclosed", download_enabled="0")
        conn = self.conn()
        for user, ip in ((open_user, "203.0.113.10"),
                         (closed_user, "203.0.113.11")):
            conn.execute(
                "UPDATE node_users SET registered_ip=? WHERE id=?",
                (ip, user["id"]))
        conn.commit()
        gateway = conn.execute(
            "SELECT * FROM gateways WHERE id='gw1'").fetchone()
        config = master.gateway_config(
            conn, gateway, now=self.clock[0])
        conn.close()

        users = {u["username"]: u for u in config["users"]}
        self.assertIs(users["snapopen"]["download_enabled"], True)
        self.assertIs(users["snapclosed"]["download_enabled"], False)

        clients = {c["name"]: c
                   for c in config["tenants"][0]["clients"]}
        self.assertIs(clients["snapopen"]["download_enabled"], True)
        self.assertIn("enable_downloads",
                      clients["snapopen"]["custom_policies"])
        self.assertIn("enable_steam",
                      clients["snapopen"]["custom_policies"])
        self.assertIs(clients["snapclosed"]["download_enabled"],
                      False)
        self.assertNotIn("enable_downloads",
                         clients["snapclosed"]["custom_policies"])
        self.assertIn("enable_steam",
                      clients["snapclosed"]["custom_policies"])
        # Never a plan category: plan definitions / plan policies
        # stay gaming-only without the download key.
        self.assertNotIn(
            "enable_downloads",
            config["plan_definitions"]["gaming"])
        for plan in config["plans"]:
            self.assertEqual(plan["id"], "gaming")
            self.assertNotIn("enable_downloads", plan["policies"])

    # -- migration / old backup ----------------------------------

    def test_legacy_users_migrate_to_open_closed_stays(self):
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        conn.execute(
            "CREATE TABLE node_users ("
            "id TEXT PRIMARY KEY, node_id TEXT NOT NULL, "
            "customer TEXT NOT NULL DEFAULT '', "
            "username TEXT NOT NULL, "
            "plan TEXT NOT NULL DEFAULT 'gaming', "
            "registered_ip TEXT NOT NULL DEFAULT '', "
            "traffic_cap_bytes INTEGER NOT NULL DEFAULT 0, "
            "max_clients INTEGER NOT NULL DEFAULT 0, "
            "expires_at INTEGER, "
            "enabled INTEGER NOT NULL DEFAULT 1, "
            "created_at INTEGER NOT NULL, "
            "updated_at INTEGER NOT NULL)")
        conn.execute(
            "INSERT INTO node_users(id,node_id,username,created_at,"
            "updated_at) VALUES('legacy1','node1','legacyuser',1,1)")
        conn.execute(
            "CREATE TABLE gateways (id TEXT PRIMARY KEY, "
            "name TEXT NOT NULL, "
            "credential_hash TEXT NOT NULL DEFAULT '', "
            "config_version INTEGER NOT NULL "
            "DEFAULT 1, created_at INTEGER NOT NULL, "
            "updated_at INTEGER NOT NULL)")
        conn.execute(
            "INSERT INTO gateways(id,name,config_version,created_at,"
            "updated_at) VALUES('gw-old','GW',7,1,1)")
        conn.commit()
        master.migrate_db(conn)
        # The new download-open default must reach nodes: the
        # migration bumps the snapshot version exactly once.
        self.assertEqual(conn.execute(
            "SELECT config_version FROM gateways WHERE id='gw-old'"
        ).fetchone()[0], 8)
        row = conn.execute(
            "SELECT download_enabled FROM node_users "
            "WHERE id='legacy1'").fetchone()
        self.assertEqual(row[0], 1)
        conn.execute(
            "UPDATE node_users SET download_enabled=0 "
            "WHERE id='legacy1'")
        conn.commit()
        master.migrate_db(conn)
        row = conn.execute(
            "SELECT download_enabled FROM node_users "
            "WHERE id='legacy1'").fetchone()
        self.assertEqual(row[0], 0)
        self.assertEqual(conn.execute(
            "SELECT config_version FROM gateways WHERE id='gw-old'"
        ).fetchone()[0], 8)
        conn.close()

    def test_old_backup_restore_defaults_open(self):
        panel_app = self.client.app.panel_app
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        conn.executescript(master.SCHEMA)
        base = {"node_id": "node1", "customer": "",
                "plan": "gaming", "created_at": 1, "updated_at": 1}
        master.restore_central_backup(panel_app, conn, {
            "format": "RMD-PANEL-CENTRAL-BACKUP-2",
            "node_users": [
                dict(base, id="old1", username="oldbackup"),
                dict(base, id="old2", username="closedbackup",
                     download_enabled=0),
                dict(base, id="old3", username="nullbackup",
                     download_enabled=None),
            ],
            "settings": {},
        })
        got = {r["username"]: r["download_enabled"] for r in
               conn.execute("SELECT * FROM node_users").fetchall()}
        self.assertEqual(got, {"oldbackup": 1, "closedbackup": 0,
                               "nullbackup": 1})
        conn.close()

    # -- admin users: everyone + creator label -------------------

    def test_admin_users_lists_everyone_with_creator_label_fa(self):
        self.create_admin_user("aliceadmin")
        rc = self.reseller_client()
        resp = rc.post_form("/reseller/users/new", {
            "node_id": "node1", "customer": "Cust",
            "username": "bobreseller", "plan": "gaming",
            "traffic_cap_gb": "10", "max_clients": "1",
            "expires_at_input": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:300])

        body = self.client.get("/admin/users")["body"]
        self.assertIn("aliceadmin", body)
        self.assertIn("bobreseller", body)
        label = "%s نماینده این کاربر را ساخته است" % RESELLER_NAME
        self.assertIn(label, self.row_segment(body, "bobreseller"))
        admin_row = self.row_segment(body, "aliceadmin")
        self.assertNotIn("نماینده این کاربر را ساخته است", admin_row)
        self.assertIn("مدیر", admin_row)
        self.assertIn("ساخته‌شده توسط", body)

        # Search by reseller finds their user.
        body = self.client.get("/admin/users?q=seller")["body"]
        self.assertIn("bobreseller", body)
        self.assertNotIn("<b>aliceadmin</b>", body)

    def test_admin_users_creator_label_en(self):
        self.create_admin_user("aliceadmin")
        conn = self.conn()
        conn.execute(
            "INSERT INTO node_users(id,node_id,customer,username,"
            "plan,reseller_id,created_at,updated_at) VALUES("
            "'u-res','node1','Cust','bobreseller','gaming','res1',"
            "?,?)", (self.clock[0], self.clock[0]))
        conn.commit()
        conn.close()
        self.client.get("/lang/en")
        body = self.client.get("/admin/users")["body"]
        self.assertIn("Created by", body)
        self.assertIn(
            "Reseller %s created this user" % RESELLER_NAME,
            self.row_segment(body, "bobreseller"))
        admin_row = self.row_segment(body, "aliceadmin")
        self.assertNotIn("created this user", admin_row)
        self.assertIn("Admin", admin_row)

    def test_user_download_enabled_helper_defaults(self):
        self.assertTrue(master.user_download_enabled({}))
        self.assertTrue(master.user_download_enabled(
            {"download_enabled": None}))
        self.assertTrue(master.user_download_enabled(
            {"download_enabled": 1}))
        self.assertFalse(master.user_download_enabled(
            {"download_enabled": 0}))
        self.assertFalse(master.user_download_enabled(
            {"download_enabled": "0"}))


if __name__ == "__main__":
    unittest.main()
