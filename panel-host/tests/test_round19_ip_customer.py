# -*- coding: utf-8 -*-
"""Round 19 customer report: resellers could not set client IPs."""
import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_user_form_registered_ip import UserFormRegisteredIpTest  # noqa: E402

class ResellerSetsClientIpTest(UserFormRegisteredIpTest):
    def test_reseller_add_delete_reset_and_persistence(self):
        rc = self.make_reseller()
        resp = rc.post_form("/reseller/users/new", {
            "node_id": "node1", "customer": "C", "username": "dave",
            "plan": "gaming", "traffic_cap_gb": "10",
            "max_clients": "2", "expires_at_input": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        uid = self.user("dave")["id"]
        # Add two IPs directly as the reseller.
        resp = rc.post_form("/reseller/users/%s/edit" % uid, {
            "customer": "C", "username": "dave", "plan": "gaming",
            "registered_ip": "203.0.113.50, 198.51.100.50",
            "traffic_cap_gb": "10", "max_clients": "2",
            "expires_at_input": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        self.assertEqual(self.user("dave")["registered_ip"],
                         "203.0.113.50,198.51.100.50")
        # Persistence: a day later nothing expires silently.
        self.clock[0] += 86400
        self.assertEqual(self.user("dave")["registered_ip"],
                         "203.0.113.50,198.51.100.50")
        # Delete one, then reset all.
        resp = rc.post_form("/reseller/users/%s/edit" % uid, {
            "customer": "C", "username": "dave", "plan": "gaming",
            "registered_ip": "203.0.113.50",
            "traffic_cap_gb": "10", "max_clients": "2",
            "expires_at_input": ""})
        self.assertEqual(resp["status"], 302)
        self.assertEqual(self.user("dave")["registered_ip"], "203.0.113.50")
        resp = rc.post_form("/reseller/users/%s/edit" % uid, {
            "customer": "C", "username": "dave", "plan": "gaming",
            "registered_ip": "", "traffic_cap_gb": "10",
            "max_clients": "2", "expires_at_input": ""})
        self.assertEqual(resp["status"], 302)
        self.assertEqual(self.user("dave")["registered_ip"], "")
        # Invalid IP and over-cap are refused, nothing saved.
        for bad in ("not-an-ip", "203.0.113.1,203.0.113.2,203.0.113.3"):
            resp = rc.post_form("/reseller/users/%s/edit" % uid, {
                "customer": "C", "username": "dave", "plan": "gaming",
                "registered_ip": bad, "traffic_cap_gb": "10",
                "max_clients": "2", "expires_at_input": ""})
            self.assertNotEqual(resp["status"], 302, bad)
            self.assertEqual(self.user("dave")["registered_ip"], "")

if __name__ == "__main__":
    unittest.main()

class NoPasswordRegisterTest(UserFormRegisteredIpTest):
    def test_master_opt_in_registers_without_password(self):
        import app as master
        rc = self.make_reseller()
        resp = rc.post_form("/reseller/users/new", {
            "node_id": "node1", "customer": "C", "username": "erin",
            "plan": "gaming", "traffic_cap_gb": "10",
            "max_clients": "1", "expires_at_input": ""})
        self.assertEqual(resp["status"], 302)
        page = rc.get("/reseller/users")["body"]
        import re
        token = re.findall(r"/sub/(rmd_sub_[A-Za-z0-9_-]+)", page)[-1]
        # Default: no password is refused.
        resp = self.client.post_form("/sub/%s/register-ip" % token,
                                     {"reg_password": ""}, csrf=False)
        self.assertEqual(self.user("erin")["registered_ip"], "")
        # Master turns the option on in general settings.
        conn = self.conn()
        master.set_setting(conn, "ip_register_no_password", "1")
        conn.commit(); conn.close()
        resp = self.client.post_form("/sub/%s/register-ip" % token,
                                     {"reg_password": ""}, csrf=False)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        self.assertEqual(self.user("erin")["registered_ip"], "198.51.100.7")

class ThemeActivateBusyTest(UserFormRegisteredIpTest):
    def test_activate_theme_succeeds_and_under_write_lock(self):
        import sqlite3, threading, time
        body = self.client.get("/admin/themes")["body"]
        self.assertIn("فعال‌سازی", body)
        # Hold the write lock briefly like a heartbeat/bot writer.
        locker = sqlite3.connect(self.client.db_path, timeout=10, check_same_thread=False)
        locker.execute("BEGIN IMMEDIATE")
        locker.execute("UPDATE settings SET value=value WHERE key='x'")
        def release():
            time.sleep(1.5)
            locker.commit(); locker.close()
        threading.Thread(target=release, daemon=True).start()
        resp = self.client.post_form(
            "/admin/themes/builtin/gaming-neon/activate", {})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        conn = self.conn()
        row = conn.execute(
            "SELECT value FROM settings WHERE key='active_sub_theme_id'"
        ).fetchone()
        conn.close()
        self.assertEqual(row[0], "builtin:gaming-neon")

class RenameUserTest(UserFormRegisteredIpTest):
    def test_persian_rename_preserves_data_and_duplicate_refused(self):
        rc = self.make_reseller()
        for name in ("frank", "grace"):
            resp = rc.post_form("/reseller/users/new", {
                "node_id": "node1", "customer": "C", "username": name,
                "plan": "gaming", "traffic_cap_gb": "10",
                "max_clients": "1", "expires_at_input": ""})
            self.assertEqual(resp["status"], 302)
        uid = self.user("frank")["id"]
        conn = self.conn()
        conn.execute("UPDATE node_users SET registered_ip='203.0.113.7',"
                     "usage_bytes=12345 WHERE id=?", (uid,))
        conn.commit(); conn.close()
        resp = rc.post_form("/reseller/users/%s/edit" % uid, {
            "customer": "C", "username": "فرانک جدید", "plan": "gaming",
            "registered_ip": "203.0.113.7", "traffic_cap_gb": "10",
            "max_clients": "1", "expires_at_input": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:400])
        renamed = self.user("فرانک جدید")
        self.assertIsNotNone(renamed)
        self.assertEqual(renamed["registered_ip"], "203.0.113.7")
        self.assertEqual(renamed["usage_bytes"], 12345)
        # Duplicate and invalid character refused with clear text,
        # no raw internal field names.
        resp = rc.post_form("/reseller/users/%s/edit" % uid, {
            "customer": "C", "username": "grace", "plan": "gaming",
            "traffic_cap_gb": "10", "max_clients": "1",
            "expires_at_input": ""})
        self.assertNotEqual(resp["status"], 302)
        resp = rc.post_form("/reseller/users/%s/edit" % uid, {
            "customer": "C", "username": "bad/name", "plan": "gaming",
            "traffic_cap_gb": "10", "max_clients": "1",
            "expires_at_input": ""})
        self.assertNotEqual(resp["status"], 302)
        self.assertIn("نویسهٔ نامعتبر", resp["body"])
        self.assertNotIn("custom_policies_mode", resp["body"])
        self.assertNotIn("download_enabled", resp["body"])

class ManualIpTest(UserFormRegisteredIpTest):
    def test_manual_ip_and_invalid_and_no_password(self):
        import app as master, re
        rc = self.make_reseller()
        resp = rc.post_form("/reseller/users/new", {
            "node_id": "node1", "customer": "C", "username": "henry",
            "plan": "gaming", "traffic_cap_gb": "10",
            "max_clients": "2", "expires_at_input": ""})
        self.assertEqual(resp["status"], 302)
        page = rc.get("/reseller/users")["body"]
        token = re.findall(r"/sub/(rmd_sub_[A-Za-z0-9_-]+)", page)[-1]
        password = re.search(
            r'رمز ثبت IP</label>\s*<input[^>]*value="([^"]+)"',
            page).group(1)
        sub = self.client.get("/sub/" + token)["body"]
        self.assertIn('name="manual_ip"', sub)
        resp = self.client.post_form("/sub/%s/register-ip" % token, {
            "reg_password": password, "manual_ip": "8.8.4.4"}, csrf=False)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        self.assertEqual(self.user("henry")["registered_ip"], "8.8.4.4")
        for bad in ("192.168.1.5", "not-ip"):
            resp = self.client.post_form("/sub/%s/register-ip" % token, {
                "reg_password": password, "manual_ip": bad}, csrf=False)
            self.assertIn("معتبر و عمومی نیست", resp["body"])
            self.assertEqual(self.user("henry")["registered_ip"], "8.8.4.4")
        conn = self.conn()
        master.set_setting(conn, "ip_register_no_password", "1")
        conn.commit(); conn.close()
        resp = self.client.post_form("/sub/%s/register-ip" % token, {
            "reg_password": "", "manual_ip": "1.1.1.1"}, csrf=False)
        self.assertEqual(resp["status"], 200)
        self.assertIn("1.1.1.1", self.user("henry")["registered_ip"])
