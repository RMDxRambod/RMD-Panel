# -*- coding: utf-8 -*-
"""1.0.32: server-panel features brought to the host panel."""
import hashlib
import io
import json
import os
import shutil
import re
import sqlite3
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel_app  # noqa: E402
from test_panel_host import ADMIN_PASSWORD, Client, login, make_client  # noqa: E402

PNG_1PX = ("data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB"
           "CAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=")


class Advanced1032Test(unittest.TestCase):
    def setUp(self):
        self.clock = [1_800_000_000]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0],
            central_url="https://panel.example.org",
            dns_record_resolver=lambda name, rtype: ["203.0.113.9"])
        login(self.client)
        self.client.get("/lang/fa")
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
            "created_at,updated_at) VALUES('gw1','host',"
            "'dns.example.org','203.0.113.7','1.0.31','approved',1,"
            "5,5,?,?,?)", (now, now, now))
        conn.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,plan,"
            "created_at,updated_at) VALUES('node1','gw1','tenant1',"
            "'Main','gaming',?,?)", (now, now))
        conn.execute(
            "INSERT INTO node_users(id,node_id,customer,username,"
            "plan,registered_ip,traffic_cap_bytes,max_clients,"
            "expires_at,usage_bytes,sub_token_hash,created_at,"
            "updated_at) VALUES('user1','node1','Ali','ali','gaming',"
            "'198.51.100.5',10737418240,2,?,1073741824,?,?,?)",
            (now + 30 * 86400,
             hashlib.sha256(b"subtoken123").hexdigest(), now, now))
        conn.commit()
        conn.close()

    def advanced(self):
        resp = self.client.get("/admin/settings?tab=advanced")
        self.assertEqual(resp["status"], 200, resp["body"][:500])
        return resp["body"]

    def api_key(self):
        body = self.advanced()
        match = re.search(r"rmd_api_[A-Za-z0-9_-]+", body)
        self.assertIsNotNone(match, body[:1000])
        return match.group(0)

    def sub_client(self, username, password):
        client = Client(self.client.app)
        client.cookies["wpd_lang"] = "fa"
        login(client, username=username, password=password)
        return client

    # 1) roles ------------------------------------------------------
    def test_panel_admin_roles(self):
        for username, role in (("op1", "operator"),
                               ("view1", "viewer")):
            resp = self.client.post_form("/admin/advanced/admins", {
                "action": "create", "username": username,
                "password": "Sub-Admin-Pass-1", "role": role,
                "current_password": ADMIN_PASSWORD})
            self.assertEqual(resp["status"], 302, resp["body"][:300])
        # duplicate + primary username rejected
        resp = self.client.post_form("/admin/advanced/admins", {
            "action": "create", "username": "admin",
            "password": "Sub-Admin-Pass-1", "role": "admin",
            "current_password": ADMIN_PASSWORD})
        self.assertEqual(resp["status"], 400)
        key = self.api_key()

        viewer = self.sub_client("view1", "Sub-Admin-Pass-1")
        self.assertEqual(
            viewer.get("/admin/dashboard")["status"], 200)
        resp = viewer.post_form("/admin/nodes/users/new", {
            "node_id": "node1", "username": "nope", "plan": "gaming",
            "traffic_cap_gb": "0", "max_clients": "1"})
        self.assertEqual(resp["status"], 403, resp["body"][:300])
        self.assertEqual(
            viewer.get("/admin/export/backup.json")["status"], 403)
        self.assertEqual(viewer.get("/admin/update")["status"], 403)
        body = viewer.get("/admin/settings?tab=advanced")["body"]
        self.assertNotIn(key, body)
        # logout still works for viewer
        self.assertEqual(
            viewer.post_form("/logout", {})["status"], 302)

        operator = self.sub_client("op1", "Sub-Admin-Pass-1")
        self.assertEqual(operator.get("/admin/users")["status"], 200)
        self.assertEqual(
            operator.get("/admin/settings?tab=advanced")["status"],
            403)
        self.assertEqual(operator.get("/admin/update")["status"], 403)
        resp = operator.post_form("/admin/settings/general", {
            "master_lang": "fa", "session_days": "365",
            "lockout_max_failures": "10",
            "lockout_window_minutes": "10", "lockout_minutes": "15",
            "heartbeat_lost_minutes": "15",
            "node_usage_alert_gb": "500"})
        self.assertEqual(resp["status"], 403)

        # role change applies to the live session; disable kills it
        viewer = self.sub_client("view1", "Sub-Admin-Pass-1")
        conn = self.db()
        view_id = conn.execute(
            "SELECT id FROM panel_admins WHERE username='view1'"
        ).fetchone()["id"]
        conn.close()
        resp = self.client.post_form("/admin/advanced/admins", {
            "action": "update", "admin_id": view_id, "role": "admin",
            "enabled": "1",
            "current_password": ADMIN_PASSWORD})
        self.assertEqual(resp["status"], 302)
        self.assertEqual(
            viewer.get("/admin/settings?tab=advanced")["status"], 200)
        resp = self.client.post_form("/admin/advanced/admins", {
            "action": "update", "admin_id": view_id, "role": "viewer",
            "current_password": ADMIN_PASSWORD})
        self.assertEqual(resp["status"], 302)
        resp = viewer.get("/admin/dashboard")
        self.assertEqual(resp["status"], 302)
        self.assertIn("/login", dict(resp["headers"]).get(
            "Location", ""))
        # delete
        resp = self.client.post_form("/admin/advanced/admins", {
            "action": "delete", "admin_id": view_id,
            "current_password": ADMIN_PASSWORD})
        self.assertEqual(resp["status"], 302)
        conn = self.db()
        self.assertIsNone(conn.execute(
            "SELECT 1 FROM panel_admins WHERE id=?",
            (view_id,)).fetchone())
        # sessions carry username/role/last_seen
        cols = {r[1] for r in conn.execute(
            "PRAGMA table_info(sessions)")}
        self.assertTrue({"username", "role", "last_seen"} <= cols)
        self.assertIn("panel_admins", panel_app.CURRENT_TABLES)
        self.assertIn("panel_admins", panel_app.BACKUP_TABLES)
        conn.close()

    # 2) REST API ---------------------------------------------------
    def test_rest_api(self):
        resp = self.client.request("GET", "/api/v1/status")
        self.assertEqual(resp["status"], 401)
        key = self.api_key()
        auth = {"Authorization": "Bearer " + key}
        for path in ("/api/v1/status", "/api/v2/status",
                     "/api/v1/version", "/api/v1/policies",
                     "/api/v1/clients"):
            resp = self.client.request("GET", path, headers=auth)
            self.assertEqual(resp["status"], 200, path + resp["body"])
        status = json.loads(self.client.request(
            "GET", "/api/v1/status", headers=auth)["body"])
        self.assertEqual(status["version"], panel_app.PANEL_VERSION)
        self.assertEqual(status["clients"], 1)
        # create on default node + validation + duplicate
        resp = self.client.post_json("/api/v1/clients", {
            "username": "sara", "traffic_cap_gb": 50,
            "expires_days": 30, "note": "vip",
            "traffic_reset_cycle": "monthly"}, headers=auth)
        self.assertEqual(resp["status"], 201, resp["body"])
        created = json.loads(resp["body"])["client"]
        self.assertEqual(created["node_id"], "node1")
        self.assertEqual(created["note"], "vip")
        self.assertEqual(created["traffic_reset_cycle"], "monthly")
        resp = self.client.post_json("/api/v1/clients", {
            "username": "sara"}, headers=auth)
        self.assertEqual(resp["status"], 409)
        resp = self.client.post_json("/api/v1/clients", {
            "username": "bad name!"}, headers=auth)
        self.assertEqual(resp["status"], 400)
        resp = self.client.post_json("/api/v2/clients", {
            "username": "reza", "gateway_id": "gw1",
            "registered_ip": "198.51.100.9", "max_clients": 1},
            headers=auth)
        self.assertEqual(resp["status"], 201, resp["body"])
        # delete + 404
        resp = self.client.request(
            "DELETE", "/api/v1/clients/" + created["id"],
            headers=auth)
        self.assertEqual(resp["status"], 200, resp["body"])
        resp = self.client.request(
            "DELETE", "/api/v1/clients/" + created["id"],
            headers=auth)
        self.assertEqual(resp["status"], 404)
        # regenerate kills the old key
        resp = self.client.post_form(
            "/admin/advanced/api-key-regen",
            {"current_password": ADMIN_PASSWORD})
        self.assertEqual(resp["status"], 302)
        resp = self.client.request("GET", "/api/v1/status",
                                   headers=auth)
        self.assertEqual(resp["status"], 401)
        new_key = self.api_key()
        self.assertNotEqual(new_key, key)

    # 3) backup restore UI ------------------------------------------
    def test_backup_restore_upload(self):
        plain = self.client.get("/admin/export/backup.json")["body"]
        resp = self.client.post_form("/admin/backup/restore", {
            "backup_restore_data": plain})
        self.assertEqual(resp["status"], 400)  # no confirmation
        resp = self.client.post_form("/admin/backup/restore", {
            "backup_restore_data": "{not json",
            "confirm_restore": "1"})
        self.assertEqual(resp["status"], 400)
        self.assertIn("JSON معتبر نیست", resp["body"])
        resp = self.client.post_form("/admin/backup/restore", {
            "backup_restore_data": plain, "confirm_restore": "1"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        # Restore invalidates every session (security epoch), so
        # the admin logs in again before the next step.
        login(self.client)
        # encrypted download restores too
        encrypted = self.client.get("/admin/backup/download")["body"]
        self.assertIn("RMD-BACKUP-1", encrypted)
        resp = self.client.post_form("/admin/backup/restore", {
            "backup_restore_data": encrypted,
            "confirm_restore": "1"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        login(self.client)
        body = self.client.get("/admin/settings?tab=backup")["body"]
        self.assertIn("بازیابی بکاپ مرکزی", body)
        self.assertIn("backup_restore_data", body)

    # 4) lockout unlock + idle --------------------------------------
    def test_unlock_and_idle(self):
        conn = self.db()
        for i in range(10):
            conn.execute(
                "INSERT INTO attempts(kind,ip,ts,success,subject) "
                "VALUES('login','198.51.100.7',?,0,'')",
                (self.clock[0] - i,))
        conn.commit()
        conn.close()
        anon = Client(self.client.app)
        anon.get("/login")
        resp = anon.post_form("/login", {
            "username": "admin",
            "password": "test-admin-password"})
        self.assertEqual(resp["status"], 429, resp["body"][:300])
        resp = self.client.post_form(
            "/admin/advanced/unlock-lockout",
            {"ip": "198.51.100.7"})
        self.assertEqual(resp["status"], 302)
        login(anon)
        # idle timeout: activity refreshes, inactivity logs out
        resp = self.client.post_form("/admin/advanced/security", {
            "session_idle_minutes": "1"})
        self.assertEqual(resp["status"], 302)
        self.clock[0] += 50
        self.assertEqual(
            self.client.get("/admin/dashboard")["status"], 200)
        self.clock[0] += 50
        self.assertEqual(
            self.client.get("/admin/dashboard")["status"], 200)
        self.clock[0] += 61
        resp = self.client.get("/admin/dashboard")
        self.assertEqual(resp["status"], 302)
        self.assertIn("/login", dict(resp["headers"]).get(
            "Location", ""))

    # 5+6) landing + branding ---------------------------------------
    def test_landing_and_branding(self):
        anon = Client(self.client.app)
        resp = anon.get("/")
        self.assertEqual(resp["status"], 200)
        self.assertIn('data-landing="matrix"', resp["body"])
        self.assertIn('<canvas id="matrix"', resp["body"])
        self.assertNotIn("/login", resp["body"])
        self.assertNotIn("/admin", resp["body"])
        resp = self.client.get("/")
        self.assertEqual(resp["status"], 302)
        self.assertIn("/admin/dashboard", dict(resp["headers"]).get(
            "Location", ""))
        resp = self.client.post_form("/admin/advanced/branding", {
            "master_slogan": "شعار تست", "master_logo_data": PNG_1PX})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        resp = anon.get("/")
        self.assertIn("شعار تست", resp["body"])
        self.assertIn("data:image/png", resp["body"])
        resp = anon.get("/login")
        self.assertIn("شعار تست", resp["body"])
        self.assertIn("data:image/png", resp["body"])
        resp = self.client.get("/sub/subtoken123")
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        self.assertIn("شعار تست", resp["body"])
        self.assertIn("data:image/png", resp["body"])
        # magic-byte rejection
        resp = self.client.post_form("/admin/advanced/branding", {
            "master_slogan": "x",
            "master_logo_data":
                "data:image/png;base64,aGVsbG8gd29ybGQ="})
        self.assertEqual(resp["status"], 400)

    # 7+14) sub JSON + portal toggle/title --------------------------
    def test_api_sub_and_portal(self):
        resp = self.client.get("/api/sub/subtoken123")
        self.assertEqual(resp["status"], 200, resp["body"])
        data = json.loads(resp["body"])
        self.assertEqual(data["status"], "active")
        # Round 22: typed guide hostname is not proof; the
        # proven node IP is Primary, honest single-address.
        self.assertEqual(data["dns"]["primary"], "203.0.113.7")
        self.assertEqual(data["dns"]["secondary"], "")
        self.assertEqual(data["dns"]["dns_pair_status"], "single")
        self.assertEqual(data["registered_ips"], ["198.51.100.5"])
        self.assertEqual(data["usage_bytes"], 1073741824)
        self.assertNotIn("sub_token", resp["body"])
        self.assertNotIn("reg_password", resp["body"])
        resp = self.client.post_form("/admin/advanced/portal", {
            "sub_portal_enabled": "1",
            "sub_portal_title": "پورتال تست"})
        self.assertEqual(resp["status"], 302)
        data = json.loads(self.client.get(
            "/api/sub/subtoken123")["body"])
        self.assertEqual(data["portal_title"], "پورتال تست")
        self.assertIn("پورتال تست",
                      self.client.get("/sub/subtoken123")["body"])
        resp = self.client.post_form("/admin/advanced/portal", {
            "sub_portal_title": "پورتال تست"})
        self.assertEqual(resp["status"], 302)
        self.assertEqual(
            self.client.get("/sub/subtoken123")["status"], 404)
        self.assertEqual(
            self.client.get("/api/sub/subtoken123")["status"], 404)

    # 8) auto update + rollback -------------------------------------
    def test_auto_update_and_rollback(self):
        app = self.client.app.panel_app
        conn = app.db()
        panel_app.set_setting(conn, "auto_update_enabled", "1")
        conn.commit()
        calls = []
        orig_status = panel_app.panel_update_status
        orig_apply = panel_app.apply_panel_update
        panel_app.panel_update_status = lambda a, c, **kw: {
            "available": True, "version": "9.9.9"}
        panel_app.apply_panel_update = lambda a, c, **kw: (
            calls.append(1), (True, "ok"))[1]
        try:
            self.assertTrue(panel_app.process_auto_update(app, conn))
            self.assertEqual(len(calls), 1)
            # throttled second attempt
            self.assertFalse(panel_app.process_auto_update(app, conn))
            self.assertEqual(len(calls), 1)
        finally:
            panel_app.panel_update_status = orig_status
            panel_app.apply_panel_update = orig_apply
        conn.close()
        # manual rollback from the pre-update backup zip
        ok, _msg = panel_app.rollback_panel_update(app, app.db())
        self.assertFalse(ok)  # no backup yet
        data_dir = os.path.dirname(os.path.abspath(
            app.cfg["db_path"]))
        backup_dir = os.path.join(data_dir, "backups")
        os.makedirs(backup_dir, exist_ok=True)
        with zipfile.ZipFile(os.path.join(
                backup_dir, "rmd-panel-backup-1.zip"), "w") as zf:
            zf.writestr("app.py", "# old app\n")
            zf.writestr("dns_sales.py", "# old sales\n")
            zf.writestr("miniapp.py", "# old mini\n")
            zf.writestr("gateways.py", "# old gateways\n")
            zf.writestr("../evil.py", "evil")
        install_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, install_dir, ignore_errors=True)
        with open(os.path.join(install_dir, "app.py"), "w") as fh:
            fh.write("# new app\n")
        ok, msg = panel_app.rollback_panel_update(
            app, app.db(), install_dir=install_dir)
        self.assertTrue(ok, msg)
        with open(os.path.join(install_dir, "app.py")) as fh:
            self.assertEqual(fh.read(), "# old app\n")
        self.assertFalse(os.path.exists(
            os.path.join(os.path.dirname(install_dir), "evil.py")))

    # 9+15) rules sync to gateway_config ----------------------------
    def test_rules_sync(self):
        resp = self.client.post_form("/admin/advanced/rules", {
            "custom_blocked_domains": "ads.example.com\n"
                                      "*.tracker.example.net",
            "custom_direct_domains": "bank.example.ir",
            "access_allow_all": "1",
            "rate_limit_qps": "250",
            "node_upstreams": "1.1.1.1\n8.8.8.8:53"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        conn = self.db()
        conn.row_factory = sqlite3.Row
        gateway = conn.execute(
            "SELECT * FROM gateways WHERE id='gw1'").fetchone()
        self.assertEqual(gateway["config_version"], 6)  # bumped
        config = panel_app.gateway_config(conn, gateway,
                                          self.clock[0])
        tenant = config["tenants"][0]
        self.assertEqual(tenant["custom_blocked"],
                         ["ads.example.com",
                          "*.tracker.example.net"])
        self.assertEqual(tenant["custom_direct"],
                         ["bank.example.ir"])
        self.assertTrue(tenant["allow_all"])
        self.assertEqual(tenant["rate_limit_qps"], 250)
        self.assertEqual(tenant["upstreams"],
                         ["1.1.1.1:53", "8.8.8.8:53"])
        conn.close()
        resp = self.client.post_form("/admin/advanced/rules", {
            "custom_blocked_domains": "not a domain!",
            "rate_limit_qps": "0"})
        self.assertEqual(resp["status"], 400)
        resp = self.client.post_form("/admin/advanced/rules", {
            "node_upstreams": "192.168.1.1", "rate_limit_qps": "0"})
        self.assertEqual(resp["status"], 400)

    # 10+11+12) stats, cache, events, diagnostics, guide ------------
    def test_stats_cache_events_diag_guide(self):
        conn = self.db()
        conn.execute(
            "UPDATE gateways SET credential_hash=? WHERE id='gw1'",
            (hashlib.sha256(b"node-cred").hexdigest(),))
        conn.commit()
        conn.close()
        resp = self.client.post_json("/api/node/heartbeat", {
            "node_id": "gw1", "config_version": 5,
            "usage": {
                "bytes_sent": 1000, "bytes_recv": 2000,
                "dns_queries": 1234, "access_denied": 12,
                "rate_limited": 3, "active_relays": 2,
                "total_relays": 40, "cache_items": 77,
                "cache_hits": 90, "cache_misses": 10,
                "goroutines": 33, "mem_used_mb": 128.0}},
            headers={"Authorization": "Bearer node-cred",
                     "Host": "connect.example.org"})
        self.assertEqual(resp["status"], 200, resp["body"])
        conn = self.db()
        stats = json.loads(conn.execute(
            "SELECT stats_json FROM gateways WHERE id='gw1'"
        ).fetchone()["stats_json"])
        self.assertEqual(stats["dns_queries"], 1234)
        self.assertEqual(stats["cache_hits"], 90)
        conn.close()
        body = self.advanced()
        self.assertIn("آمار heartbeat نودها", body)
        self.assertIn("1234", body)
        self.assertIn("90.0%", body)  # hit ratio
        # diagnostics with injected resolver
        body = self.client.get(
            "/admin/settings?tab=advanced&diag=1")["body"]
        self.assertIn("عیب‌یابی", body)
        self.assertIn("203.0.113.9", body)
        self.assertIn("سالم", body)
        # cache clear bumps + logs, event search finds it
        resp = self.client.post_form(
            "/admin/advanced/cache-clear", {})
        self.assertEqual(resp["status"], 302)
        conn = self.db()
        self.assertEqual(conn.execute(
            "SELECT config_version FROM gateways WHERE id='gw1'"
        ).fetchone()[0], 6)
        conn.close()
        body = self.client.get(
            "/admin/settings?tab=advanced&q=cache_clear")["body"]
        self.assertIn("cache_clear_requested", body)
        self.assertIn("لاگ رویدادها", body)
        # connection guide
        # Round 22: unproven typed guide pair rejected.
        resp = self.client.post_form("/admin/advanced/guide/gw1", {
            "guide_primary": "dns1.example.org",
            "guide_secondary": "203.0.113.8",
            "guide_doh_url": "https://dns.example.org/dns-query",
            "guide_public_ip": "203.0.113.7"})
        self.assertEqual(resp["status"], 400, resp["body"][:300])
        resp = self.client.post_form("/admin/advanced/guide/gw1", {
            "guide_primary": "203.0.113.7",
            "guide_secondary": "",
            "guide_doh_url": "https://dns.example.org/dns-query",
            "guide_public_ip": "203.0.113.7"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        body = self.advanced()
        self.assertIn("راهنمای اتصال ادمین", body)
        self.assertIn("203.0.113.7", body)
        self.assertIn("https://dns.example.org/dns-query", body)
        resp = self.client.post_form("/admin/advanced/guide/gw1", {
            "guide_doh_url": "http://insecure.example.org/dns-query"})
        self.assertEqual(resp["status"], 400)

    # 13) user note / cycle / reset ---------------------------------
    def test_user_note_cycle_reset(self):
        resp = self.client.post_form("/admin/nodes/users/new", {
            "node_id": "node1", "customer": "Sara",
            "username": "sara2", "plan": "gaming",
            "traffic_cap_gb": "10", "max_clients": "1",
            "note": "یادداشت مهم",
            "traffic_reset_cycle": "weekly"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        conn = self.db()
        user = conn.execute(
            "SELECT * FROM node_users WHERE username='sara2'"
        ).fetchone()
        self.assertEqual(user["note"], "یادداشت مهم")
        self.assertEqual(user["traffic_reset_cycle"], "weekly")
        gateway = conn.execute(
            "SELECT * FROM gateways WHERE id='gw1'").fetchone()
        config = panel_app.gateway_config(conn, gateway,
                                          self.clock[0])
        client = [c for c in config["tenants"][0]["clients"]
                  if c["name"] == "sara2"][0]
        self.assertEqual(client["note"], "یادداشت مهم")
        self.assertEqual(client["traffic_reset_cycle"], "weekly")
        conn.execute(
            "UPDATE node_users SET usage_bytes=999 WHERE id=?",
            (user["id"],))
        conn.commit()
        conn.close()
        body = self.client.get("/admin/users")["body"]
        self.assertIn("یادداشت مهم", body)
        self.assertIn("ریست مصرف", body)
        resp = self.client.post_form(
            "/admin/nodes/users/%s/reset-usage" % user["id"], {})
        self.assertEqual(resp["status"], 302)
        conn = self.db()
        user = conn.execute(
            "SELECT * FROM node_users WHERE id=?",
            (user["id"],)).fetchone()
        self.assertEqual(user["usage_bytes"], 0)
        self.assertEqual(user["usage_reset_at"], self.clock[0])
        gateway = conn.execute(
            "SELECT * FROM gateways WHERE id='gw1'").fetchone()
        config = panel_app.gateway_config(conn, gateway,
                                          self.clock[0])
        client = [c for c in config["tenants"][0]["clients"]
                  if c["name"] == "sara2"][0]
        self.assertEqual(client["traffic_reset_at"], self.clock[0])
        conn.close()

    # migration from a pre-1.0.32 shape ------------------------------
    def test_migration_additive(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        path = os.path.join(tmp, "old.db")
        conn = sqlite3.connect(path)
        conn.executescript(
            "CREATE TABLE sessions(token_hash TEXT PRIMARY KEY,"
            "created_at INTEGER,expires_at INTEGER);"
            "CREATE TABLE gateways(id TEXT PRIMARY KEY,name TEXT,"
            "enabled INTEGER DEFAULT 1,credential_hash TEXT DEFAULT '',"
            "approval_status TEXT DEFAULT 'approved',"
            "config_version INTEGER DEFAULT 1,"
            "created_at INTEGER,updated_at INTEGER);"
            "CREATE TABLE node_users(id TEXT PRIMARY KEY,"
            "node_id TEXT,username TEXT,created_at INTEGER,"
            "updated_at INTEGER);"
            "INSERT INTO sessions VALUES('h',1,9999999999);")
        conn.commit()
        conn.row_factory = sqlite3.Row
        panel_app.migrate_db(conn)
        cols = {r[1] for r in conn.execute(
            "PRAGMA table_info(sessions)")}
        self.assertTrue({"username", "role", "last_seen"} <= cols)
        cols = {r[1] for r in conn.execute(
            "PRAGMA table_info(gateways)")}
        self.assertTrue({"stats_json", "guide_primary",
                         "guide_doh_url"} <= cols)
        cols = {r[1] for r in conn.execute(
            "PRAGMA table_info(node_users)")}
        self.assertTrue({"note", "traffic_reset_cycle",
                         "usage_reset_at"} <= cols)
        self.assertIsNotNone(conn.execute(
            "SELECT name FROM sqlite_master WHERE "
            "name='panel_admins'").fetchone())
        self.assertEqual(conn.execute(
            "SELECT COUNT(*) FROM sessions").fetchone()[0], 1)
        conn.close()
        self.assertGreaterEqual(tuple(map(int,panel_app.PANEL_VERSION.split("."))), (1,0,32))


if __name__ == "__main__":
    unittest.main()
