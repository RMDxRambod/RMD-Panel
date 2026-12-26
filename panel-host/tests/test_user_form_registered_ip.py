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
from test_panel_host import Client, login, make_client  # noqa: E402


class UserFormRegisteredIpTest(unittest.TestCase):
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

    def make_reseller(self):
        conn = self.conn()
        now = self.clock[0]
        conn.execute(
            "INSERT INTO resellers(id,username,password_hash,name,"
            "brand_name,enabled,max_users,traffic_cap_bytes,"
            "allowed_plans,node_mode,created_at,updated_at) "
            "VALUES('res1','seller',?,'','Brand',1,0,0,?,'master',?,?)",
            (master.hash_password("password123"),
             json.dumps(["gaming"]), now, now))
        conn.execute(
            "INSERT INTO reseller_nodes(reseller_id,node_id) "
            "VALUES('res1','node1')")
        conn.commit()
        conn.close()
        client = Client(self.client.app)
        client.get("/lang/fa")
        client.get("/reseller/login")
        resp = client.post_form("/reseller/login", {
            "username": "seller", "password": "password123"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        return client

    def test_create_forms_have_no_registered_ip_input(self):
        for path, client in (("/admin/users", self.client),
                             ("/admin/nodes", self.client)):
            body = client.get(path)["body"]
            self.assertNotIn('name="registered_ip"', body, path)
            self.assertNotIn("IPهای ثبت‌شده (با کاما)", body, path)
            self.assertNotIn(
                "Registered IPs (comma-separated)", body, path)
        rc = self.make_reseller()
        body = rc.get("/reseller/users")["body"]
        self.assertNotIn('name="registered_ip"', body)
        self.assertNotIn("IPهای ثبت‌شده (با کاما)", body)

    def test_create_and_edit_set_submitted_ip(self):
        resp = self.client.post_form("/admin/nodes/users/new", {
            "node_id": "node1", "customer": "Cust",
            "username": "alice", "plan": "gaming",
            "registered_ip": "203.0.113.99",
            "traffic_cap_gb": "10", "max_clients": "2",
            "expires_at_input": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        alice = self.user("alice")
        self.assertEqual(alice["registered_ip"], "203.0.113.99")

        # Existing IPs registered from the subscription link survive
        # an edit, and the edit form shows them read-only.
        conn = self.conn()
        conn.execute(
            "UPDATE node_users SET registered_ip=? WHERE id=?",
            ("203.0.113.10,198.51.100.7", alice["id"]))
        conn.commit()
        conn.close()
        body = self.client.get("/admin/users")["body"]
        self.assertIn('name="registered_ip"', body)
        self.assertIn("203.0.113.10,198.51.100.7", body)
        resp = self.client.post_form(
            "/admin/nodes/users/%s/edit" % alice["id"], {
                "customer": "Renamed", "username": "alice",
                "plan": "gaming", "registered_ip": "192.0.2.1",
                "traffic_cap_gb": "10", "max_clients": "2",
                "expires_at_input": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        # Round 19: edit sets the IP list directly.
        self.assertEqual(self.user("alice")["registered_ip"],
                         "192.0.2.1")

    def test_reseller_create_and_edit_resets_registered_ip(self):
        rc = self.make_reseller()
        resp = rc.post_form("/reseller/users/new", {
            "node_id": "node1", "customer": "Cust",
            "username": "bob", "plan": "gaming",
            "registered_ip": "203.0.113.99",
            "traffic_cap_gb": "10", "max_clients": "1",
            "expires_at_input": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        bob = self.user("bob")
        self.assertEqual(bob["registered_ip"], "203.0.113.99")
        conn = self.conn()
        conn.execute(
            "UPDATE node_users SET registered_ip='203.0.113.20' "
            "WHERE id=?", (bob["id"],))
        conn.commit()
        conn.close()
        body = rc.get("/reseller/users")["body"]
        self.assertIn('name="registered_ip"', body)
        self.assertIn("203.0.113.20", body)
        resp = rc.post_form("/reseller/users/%s/edit" % bob["id"], {
            "customer": "Renamed", "username": "bob",
            "plan": "gaming", "registered_ip": "",
            "traffic_cap_gb": "10", "max_clients": "1",
            "expires_at_input": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        # Clearing the field resets the IPs.
        self.assertEqual(self.user("bob")["registered_ip"], "")

    def test_subscription_register_ip_still_works_with_cap(self):
        rc = self.make_reseller()
        resp = rc.post_form("/reseller/users/new", {
            "node_id": "node1", "customer": "Cust",
            "username": "carol", "plan": "gaming",
            "traffic_cap_gb": "10", "max_clients": "1",
            "expires_at_input": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        users_page = rc.get("/reseller/users")["body"]
        token = re.findall(
            r"/sub/(rmd_sub_[A-Za-z0-9_-]+)", users_page)[-1]
        password = re.search(
            r'رمز ثبت IP</label>\s*<input[^>]*value="([^"]+)"',
            users_page).group(1)
        page = self.client.get("/sub/" + token)["body"]
        self.assertIn("reg_password", page)
        resp = self.client.post_form(
            "/sub/%s/register-ip" % token,
            {"reg_password": password}, csrf=False)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        self.assertEqual(self.user("carol")["registered_ip"],
                         "198.51.100.7")


if __name__ == "__main__":
    unittest.main()


class IpCapAndPasswordTest(UserFormRegisteredIpTest):
    def _created_delivery(self, client, username, cap_choice):
        resp = client.post_form("/admin/nodes/users/new", {
            "node_id": "node1", "customer": "Cust",
            "username": username, "plan": "gaming",
            "traffic_cap_gb": "10",
            "max_clients": str(cap_choice),
            "expires_at_input": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        location = dict(resp["headers"]).get("Location", "")
        self.assertIn("created=", location)
        page = client.get(location)["body"]
        self.assertIn("تحویل اشتراک به کاربر", page)
        self.assertIn("رمز ثبت IP", page)
        self.assertIn("لینک اشتراک", page)
        self.assertIn("کپی رمز", page)
        token = re.search(r"/sub/(rmd_sub_[A-Za-z0-9_-]+)", page).group(1)
        # Delivery box is the first mono password-like value after label.
        password = re.search(
            r'رمز ثبت IP</label>\s*<input[^>]*value="([^"]+)"',
            page).group(1)
        return token, password, page

    def test_manual_cap_and_created_delivery(self):
        body = self.client.get("/admin/users")["body"]
        self.assertIn("تعداد کلاینت (تعداد IP های قابل ثبت)", body)
        self.assertIn(
            '<input type="number" name="max_clients" dir="ltr" '
            'min="1" max="1000000" step="1" required value="1">', body)
        self.assertNotIn('name="max_clients_choice"', body)
        self.assertNotIn('name="max_clients_custom"', body)
        self.assertNotIn("حداکثر کلاینت/دستگاه", body)
        token, _password, page = self._created_delivery(
            self.client, "cap3user", 3)
        self.assertEqual(self.user("cap3user")["max_clients"], 3)
        full_url = "https://panel.example.com/sub/" + token
        self.assertIn('value="%s"' % full_url, page)
        self.assertIn('data-copy="%s"' % full_url, page)
        self._created_delivery(self.client, "capcustom", 4)
        self.assertEqual(self.user("capcustom")["max_clients"], 4)
        for bad in ("0", "-1", "1.5", "abc"):
            resp = self.client.post_form("/admin/nodes/users/new", {
                "node_id": "node1", "customer": "Cust",
                "username": "badcap", "plan": "gaming",
                "traffic_cap_gb": "10", "max_clients": bad,
                "expires_at_input": ""})
            self.assertNotEqual(resp["status"], 302, bad)
            self.assertIsNone(self.user("badcap"))

    def test_subscription_url_domains(self):
        rc = self.make_reseller()
        resp = rc.post_form("/reseller/users/new", {
            "node_id": "node1", "customer": "Cust",
            "username": "reselleruser", "plan": "gaming",
            "traffic_cap_gb": "10", "max_clients": "2",
            "expires_at_input": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        page = rc.get(dict(resp["headers"])["Location"])["body"]
        token = re.search(r"/sub/(rmd_sub_[A-Za-z0-9_-]+)", page).group(1)
        full_url = "https://reseller.example.com/sub/" + token
        self.assertIn('value="%s"' % full_url, page)
        self.assertIn('data-copy="%s"' % full_url, page)

        conn = self.conn()
        conn.execute(
            "UPDATE resellers SET sub_domain='sub.example.com',"
            "sub_domain_status='verified',sub_tls_status='active' "
            "WHERE id='res1'")
        conn.commit()
        user = conn.execute(
            "SELECT * FROM node_users WHERE username='reselleruser'"
        ).fetchone()
        self.assertEqual(
            master.subscription_url(self.client.app.panel_app, conn, user),
            "https://sub.example.com/sub/" + token)
        import dns_sales
        self.assertEqual(
            dns_sales.subscription_url(
                self.client.app.panel_app, conn, user, "res1"),
            "https://sub.example.com/sub/" + token)
        conn.execute(
            "UPDATE node_users SET reseller_id='' WHERE id=?",
            (user["id"],))
        conn.commit()
        admin_user = conn.execute(
            "SELECT * FROM node_users WHERE id=?",
            (user["id"],)).fetchone()
        self.assertEqual(
            dns_sales.subscription_url(
                self.client.app.panel_app, conn, admin_user, dns_sales.MAIN),
            "https://panel.example.com/sub/" + token)
        conn.close()

    def test_cap_one_replaces_and_regenerated_password_invalidates_old(self):
        token, old_password, _page = self._created_delivery(
            self.client, "cap1user", 1)
        conn = self.conn()
        conn.execute(
            "UPDATE node_users SET registered_ip='203.0.113.1' "
            "WHERE username='cap1user'")
        conn.commit()
        conn.close()
        resp = self.client.post_form(
            "/sub/%s/register-ip" % token,
            {"reg_password": old_password, "ip_action": "register"},
            csrf=False)
        self.assertEqual(resp["status"], 200)
        self.assertEqual(self.user("cap1user")["registered_ip"],
                         "198.51.100.7")
        user = self.user("cap1user")
        resp = self.client.post_form(
            "/admin/nodes/users/%s/regen-reg-password" % user["id"], {})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        page = self.client.get(
            dict(resp["headers"])["Location"])["body"]
        new_password = re.search(
            r'رمز ثبت IP</label>\s*<input[^>]*value="([^"]+)"',
            page).group(1)
        self.assertNotEqual(new_password, old_password)
        resp = self.client.post_form(
            "/sub/%s/register-ip" % token,
            {"reg_password": old_password, "ip_action": "register"},
            csrf=False)
        self.assertEqual(resp["status"], 403)
        resp = self.client.post_form(
            "/sub/%s/register-ip" % token,
            {"reg_password": new_password, "ip_action": "register"},
            csrf=False)
        self.assertEqual(resp["status"], 200)

    def test_cap_three_fourth_delete_and_replace(self):
        token, password, _page = self._created_delivery(
            self.client, "fulluser", 3)
        conn = self.conn()
        conn.execute(
            "UPDATE node_users SET registered_ip=? "
            "WHERE username='fulluser'",
            ("203.0.113.1,203.0.113.2,203.0.113.3",))
        conn.commit()
        conn.close()
        page = self.client.get("/sub/" + token)["body"]
        self.assertIn("3 از 3 IP ثبت شده", page)
        self.assertIn("203.0.113.1", page)
        self.assertIn("سقف IP شما پر است", page)
        self.assertIn("رمز ثبت IP را که از فروشنده گرفته‌ای", page)
        # Fourth IP is refused, nothing silently dropped.
        resp = self.client.post_form(
            "/sub/%s/register-ip" % token,
            {"reg_password": password, "ip_action": "register"},
            csrf=False)
        self.assertEqual(resp["status"], 200)
        self.assertIn("سقف IP شما پر است", resp["body"])
        self.assertEqual(
            self.user("fulluser")["registered_ip"],
            "203.0.113.1,203.0.113.2,203.0.113.3")
        # Explicit replace-oldest works.
        resp = self.client.post_form(
            "/sub/%s/register-ip" % token,
            {"reg_password": password, "ip_action": "replace"},
            csrf=False)
        self.assertEqual(resp["status"], 200)
        self.assertEqual(
            self.user("fulluser")["registered_ip"],
            "203.0.113.2,203.0.113.3,198.51.100.7")
        # Delete works with the password.
        resp = self.client.post_form(
            "/sub/%s/register-ip" % token,
            {"reg_password": password, "confirm_delete": "1",
             "ip_action": "delete:203.0.113.2"}, csrf=False)
        self.assertEqual(resp["status"], 200)
        self.assertEqual(
            self.user("fulluser")["registered_ip"],
            "203.0.113.3,198.51.100.7")
        self.assertIn("2 از 3 IP ثبت شده", resp["body"])


class TwoClientCapTest(UserFormRegisteredIpTest):
    def test_edit_to_two_clients_shows_and_fills_second_slot(self):
        resp = self.client.post_form("/admin/nodes/users/new", {
            "node_id": "node1", "customer": "Cust",
            "username": "twouser", "plan": "gaming",
            "traffic_cap_gb": "0", "max_clients": "1",
            "expires_at_input": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        user = self.user("twouser")
        conn = self.conn()
        conn.execute(
            "UPDATE node_users SET registered_ip='203.0.113.10' "
            "WHERE id=?", (user["id"],))
        conn.commit()
        conn.close()
        # Admin raises the subscription to two clients.
        resp = self.client.post_form(
            "/admin/nodes/users/%s/edit" % user["id"], {
                "customer": "Cust", "username": "twouser",
                "plan": "gaming", "traffic_cap_gb": "0",
                "max_clients": "2", "expires_at_input": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        self.assertEqual(self.user("twouser")["max_clients"], 2)
        page = self.client.get("/admin/users")["body"]
        token = re.findall(
            r"/sub/(rmd_sub_[A-Za-z0-9_-]+)", page)[-1]
        password = re.search(
            r'رمز ثبت IP</label>\s*<input[^>]*value="([^"]+)"',
            page).group(1)
        body = self.client.get("/sub/" + token)["body"]
        self.assertIn("1 از 2 IP ثبت شده", body)
        self.assertIn("جای خالی IP", body)
        self.assertIn("می‌توانید 1 IP دیگر ثبت کنید", body)
        # Registering the current IP fills the second slot and
        # keeps the first one.
        resp = self.client.post_form(
            "/sub/%s/register-ip" % token,
            {"reg_password": password}, csrf=False)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        self.assertEqual(self.user("twouser")["registered_ip"],
                         "203.0.113.10,198.51.100.7")
        self.assertIn("2 از 2 IP ثبت شده", resp["body"])
