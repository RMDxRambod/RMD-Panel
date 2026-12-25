# -*- coding: utf-8 -*-
"""Round-3 host-panel audit regressions (app.py only)."""

import base64
import io
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
from test_panel_host import ADMIN_PASSWORD, Client, login, make_client  # noqa: E402

RESELLER = {"Host": "reseller.example.com"}
NOW = 1_800_000_000


class Round3Test(unittest.TestCase):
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

    def db(self, sql, args=()):
        conn = self.conn()
        try:
            return conn.execute(sql, args).fetchall()
        finally:
            conn.close()

    def execute(self, sql, args=()):
        conn = self.conn()
        try:
            conn.execute(sql, args)
            conn.commit()
        finally:
            conn.close()

    def seed_node(self, gw_enabled=1, node_enabled=1,
                  approval="approved", owner=""):
        self.execute(
            "INSERT INTO gateways(id,name,enabled,approval_status,"
            "owner_reseller_id,server_ip,created_at,updated_at) "
            "VALUES('gw1','gw1',?,?,?,'203.0.113.53',?,?)",
            (gw_enabled, approval, owner, NOW, NOW))
        self.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,enabled,"
            "created_at,updated_at) "
            "VALUES('node1','gw1','tenant1','node1',?,?,?)",
            (node_enabled, NOW, NOW))

    def seed_reseller(self, rid="r1", username="shop1", **kw):
        cols = {"node_mode": "own", "sub_locked": 0, "enabled": 1,
                "expires_at": None, "neon_color": "#22d3ee"}
        cols.update(kw)
        self.execute(
            "INSERT INTO resellers(id,username,password_hash,"
            "node_mode,sub_locked,enabled,expires_at,neon_color,"
            "created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (rid, username,
             master.hash_password("Reseller-Pass-1", iterations=1000),
             cols["node_mode"], cols["sub_locked"], cols["enabled"],
             cols["expires_at"], cols["neon_color"], NOW, NOW))
        return rid

    def seed_user(self, uid="u1", username="alice", reseller_id="",
                  expires_at=None, node_id="node1"):
        self.execute(
            "INSERT INTO node_users(id,node_id,username,customer,"
            "registered_ip,expires_at,enabled,reseller_id,"
            "created_at,updated_at) VALUES(?,?,?,'Alice Secret',"
            "'198.51.100.9',?,1,?,?,?)",
            (uid, node_id, username, expires_at, reseller_id,
             NOW, NOW))
        return uid

    def reseller_client(self, username="shop1"):
        client = Client(self.client.app)
        client.cookies["wpd_lang"] = "en"
        client.request("GET", "/reseller/login", headers=RESELLER)
        resp = client.request(
            "POST", "/reseller/login",
            form={"username": username,
                  "password": "Reseller-Pass-1",
                  "csrf": client.cookies["wpd_csrf"]},
            headers=RESELLER)
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        return client

    def sub_admin_client(self, username, role):
        self.execute(
            "INSERT INTO panel_admins(id,username,password_hash,"
            "role,enabled,created_at,updated_at) "
            "VALUES(?,?,?,?,1,?,?)",
            ("pa-" + username, username,
             master.hash_password("SubAdmin-Pass-1", iterations=1000),
             role, NOW, NOW))
        client = Client(self.client.app)
        client.cookies["wpd_lang"] = "en"
        login(client, username=username, password="SubAdmin-Pass-1")
        return client

    # 1 + 2 -------------------------------------------------------
    def test_sub_and_register_ip_on_reseller_host(self):
        self.seed_node()
        self.seed_reseller()
        self.seed_user(reseller_id="r1")
        conn = self.conn()
        user = master.get_node_user(conn, "u1")
        token = master.ensure_user_sub_token(self.panel, conn, user)
        password = master.ensure_user_reg_password(
            self.panel, conn, user)
        conn.close()
        anon = Client(self.client.app)
        resp = anon.request("GET", "/sub/" + token, headers=RESELLER)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        resp = anon.request("GET", "/api/sub/" + token,
                            headers=RESELLER)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        resp = anon.request(
            "POST", "/sub/%s/register-ip" % token,
            form={"reg_password": password, "ip_action": "register"},
            headers=RESELLER)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        self.assertIn("198.51.100.7", resp["body"])

    def test_sample_user_is_fake(self):
        self.seed_node()
        self.seed_reseller()
        self.seed_user(reseller_id="r1")
        conn = self.conn()
        sample = master._sample_user(
            conn, master.get_reseller(conn, "r1"))
        conn.close()
        self.assertEqual(sample["username"], "sample-user")
        self.assertEqual(sample["node_id"], "")
        self.assertNotIn("alice", str(sample))

    # 3 -----------------------------------------------------------
    def test_primary_rename_to_sub_admin_rejected(self):
        self.sub_admin_client("viewer1", "viewer")
        resp = self.client.post_form(
            "/admin/settings/account",
            {"username": "Viewer1",
             "current_password": ADMIN_PASSWORD,
             "new_password": "", "new_password2": ""})
        self.assertEqual(resp["status"], 409, resp["body"][:300])
        conn = self.conn()
        self.assertEqual(self.panel.admin_username(conn), "admin")
        conn.close()

    def test_colliding_sub_admin_role_and_totp_not_bypassed(self):
        # Legacy collision: primary renamed onto a viewer record.
        viewer = self.sub_admin_client("boss", "viewer")
        conn = self.conn()
        master.set_setting(conn, "admin_username", "boss")
        master.set_setting(conn, "totp_enabled", "1")
        conn.commit()
        conn.close()
        # Existing viewer session keeps viewer role (POST refused).
        resp = viewer.post_form("/admin/nodes/gateways/new",
                                {"name": "x"})
        self.assertEqual(resp["status"], 403, resp["body"][:300])
        # Primary password under the colliding name must not mint
        # a primary session skipping TOTP.
        anon = Client(self.client.app)
        anon.get("/login")
        resp = anon.post_form(
            "/login", {"username": "boss",
                       "password": ADMIN_PASSWORD})
        self.assertEqual(resp["status"], 401, resp["body"][:300])

    # 4 -----------------------------------------------------------
    def test_viewer_sees_no_token_reg_password_or_db_path(self):
        self.seed_node()
        self.seed_user()
        conn = self.conn()
        user = master.get_node_user(conn, "u1")
        token = master.ensure_user_sub_token(self.panel, conn, user)
        password = master.ensure_user_reg_password(
            self.panel, conn, user)
        conn.close()
        viewer = self.sub_admin_client("looker", "viewer")
        for path in ("/admin/users", "/admin/nodes",
                     "/admin/users?created=u1",
                     "/admin/settings?tab=advanced"):
            body = viewer.get(path)["body"]
            self.assertNotIn(token, body, path)
            self.assertNotIn(password, body, path)
            self.assertNotIn(self.client.db_path, body, path)

    # 5 -----------------------------------------------------------
    def test_extend_unlimited_stays_unlimited(self):
        self.seed_node()
        self.seed_user(expires_at=None)
        resp = self.client.post_form(
            "/admin/nodes/users/u1/extend", {})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        self.assertIsNone(self.db(
            "SELECT expires_at FROM node_users WHERE id='u1'"
        )[0][0])

    # 6 + 11 ------------------------------------------------------
    def test_locked_reseller_neon_and_password_sessions(self):
        self.seed_reseller(sub_locked=1)
        client = self.reseller_client()
        other = self.reseller_client()
        resp = client.request(
            "POST", "/reseller/settings",
            form={"section": "theme", "neon_color": "#ff0000",
                  "csrf": client.cookies["wpd_csrf"]},
            headers=RESELLER)
        self.assertEqual(resp["status"], 400, resp["body"][:300])
        self.assertEqual(self.db(
            "SELECT neon_color FROM resellers WHERE id='r1'"
        )[0][0], "#22d3ee")
        resp = client.request(
            "POST", "/reseller/settings",
            form={"section": "security",
                  "password": "New-Reseller-Pass-1",
                  "current_password": "Reseller-Pass-1",
                  "csrf": client.cookies["wpd_csrf"]},
            headers=RESELLER)
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        # Other session revoked, current kept.
        resp = other.request("GET", "/reseller", headers=RESELLER)
        self.assertEqual(resp["status"], 302)
        self.assertIn("/reseller/login",
                      dict(resp["headers"]).get("Location", ""))
        resp = client.request("GET", "/reseller", headers=RESELLER)
        self.assertEqual(resp["status"], 200, resp["body"][:200])

    # 7 -----------------------------------------------------------
    def test_backup_ldap_webhook_secret_and_plain_restore(self):
        self.seed_node()
        self.seed_reseller()
        self.seed_user(reseller_id="r1")
        conn = self.conn()
        master.set_setting(conn, "ldap_url", "ldaps://ldap.example")
        master.set_setting(conn, "ldap_bind_password_enc", "enc-ldap")
        master.set_setting(conn, "bot_webhook_secret_hash", "hash1")
        master.set_setting(
            conn, "bot_webhook_secret_hash_prev", "hash0")
        user = master.get_node_user(conn, "u1")
        token = master.ensure_user_sub_token(self.panel, conn, user)
        plain = master.build_central_backup(
            self.panel, conn, include_secrets=False)
        secret = master.build_central_backup(
            self.panel, conn, include_secrets=True)
        conn.close()
        self.assertEqual(plain["settings"]["ldap_url"],
                         "ldaps://ldap.example")
        self.assertNotIn("ldap_bind_password_enc", plain["settings"])
        self.assertEqual(secret["settings"]["ldap_bind_password_enc"],
                         "enc-ldap")
        self.assertEqual(secret["settings"]["bot_webhook_secret_hash"],
                         "hash1")
        # Plain restore over the live DB keeps credentials.
        conn = self.conn()
        master.restore_central_backup(self.panel, conn, plain)
        conn.commit()
        user = master.get_node_user(conn, "u1")
        self.assertEqual(
            master.ensure_user_sub_token(self.panel, conn, user),
            token)
        self.assertEqual(
            master.get_setting(conn, "bot_webhook_secret_hash"),
            "hash1")
        self.assertNotEqual(
            master.get_reseller(conn, "r1")["password_hash"],
            "!reset-required")
        conn.close()
        # Restore caps.
        huge = {"format": "RMD-PANEL-CENTRAL-BACKUP-2",
                "node_users": [{"id": str(i)} for i in range(
                    master.MAX_RESTORE_ROWS + 1)]}
        conn = self.conn()
        with self.assertRaises(ValueError):
            master.restore_central_backup(self.panel, conn, huge)
        conn.close()

    # 8 -----------------------------------------------------------
    def test_theme_delete_refs_and_import_caps(self):
        self.seed_reseller()
        self.execute(
            "INSERT INTO sub_themes(id,owner_type,reseller_id,name,"
            "html,created_at) VALUES('t1','admin','','x','<p>x</p>',?)",
            (NOW,))
        self.execute(
            "UPDATE resellers SET active_theme_id='t1',"
            "assigned_theme_id='t1',allowed_theme_ids='[\"t1\"]' "
            "WHERE id='r1'")
        conn = self.conn()
        master.set_setting(conn, "active_sub_theme_id", "t1")
        master._delete_theme(conn, "t1")
        conn.commit()
        row = master.get_reseller(conn, "r1")
        self.assertEqual(row["active_theme_id"], "")
        self.assertEqual(row["assigned_theme_id"], "")
        self.assertEqual(row["allowed_theme_ids"], "[]")
        self.assertEqual(
            master.get_setting(conn, "active_sub_theme_id"), "")
        conn.close()
        # ZIP CSS total cap.
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("index.html", "<html><body>x</body></html>")
            for i in range(3):
                zf.writestr("s%d.css" % i, "a" * (200 * 1024))
        data = "data:application/zip;base64," + base64.b64encode(
            buf.getvalue()).decode()

        class Req:
            form = {"theme_file_data": data}
        html, error = master._theme_html_from_import(
            self.panel, Req())
        self.assertIsNone(html)
        self.assertIn("512 KB", error)
        # Theme count cap.
        conn = self.conn()
        for i in range(master.MAX_THEMES_PER_OWNER):
            conn.execute(
                "INSERT INTO sub_themes(id,owner_type,reseller_id,"
                "name,html,created_at) VALUES(?,'admin','','x',"
                "'<p>x</p>',?)", ("cap%d" % i, NOW))
        conn.commit()
        conn.close()
        resp = self.client.post_form(
            "/admin/themes", {"theme_html": "<html>x</html>",
                              "theme_name": "over"})
        self.assertIn("Theme limit", resp["body"])

    # 9 -----------------------------------------------------------
    def test_update_rollback_sync_and_cache(self):
        tmp = tempfile.mkdtemp(prefix="rmd-update-test-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        install = os.path.join(tmp, "panel-host")
        os.makedirs(os.path.join(install, "assets"))
        for name in master._UPDATE_CORE_MODULES:
            with open(os.path.join(install, name), "w") as fh:
                fh.write("# old\n")
        with open(os.path.join(install, "extra_module.py"), "w") as fh:
            fh.write("# added by update\n")
        with open(os.path.join(install, ".htaccess"), "w") as fh:
            fh.write("keep me\n")
        data_dir = os.path.join(tmp, "data")
        os.makedirs(os.path.join(data_dir, "backups"))
        backup_path = os.path.join(
            data_dir, "backups", "rmd-panel-backup-1.zip")
        with zipfile.ZipFile(backup_path, "w") as zf:
            for name in master._UPDATE_CORE_MODULES:
                zf.writestr(name, "# backup\n")
            zf.writestr("assets/logo.svg", "<svg/>")
        self.panel.cfg["db_path"] = os.path.join(data_dir, "panel.db")
        conn = self.conn()
        master.set_setting(conn, "panel_update_latest",
                           '{"version": "9.9.9"}')
        master.set_setting(conn, "panel_update_checked_at", NOW)
        conn.commit()
        ok, _msg = master.rollback_panel_update(
            self.panel, conn, install_dir=install)
        self.assertTrue(ok, _msg)
        self.assertFalse(os.path.exists(
            os.path.join(install, "extra_module.py")))
        self.assertTrue(os.path.exists(
            os.path.join(install, ".htaccess")))
        self.assertEqual(
            master.get_setting(conn, "panel_update_latest"), "")
        conn.close()
        # Broken gateways.py in staging is caught.
        staging = os.path.join(tmp, "staging")
        os.makedirs(staging)
        for name in master._UPDATE_CORE_MODULES:
            with open(os.path.join(staging, name), "w") as fh:
                fh.write("def broken(:\n" if name == "gateways.py"
                         else "# ok\n")
        with self.assertRaises(SyntaxError):
            master._compile_staged_panel(staging)

    # 10 ----------------------------------------------------------
    def test_master_lang_stored_and_domain_not_frozen(self):
        resp = self.client.post_form("/admin/settings/general", {
            "master_lang": "fa", "session_days": "30",
            "lockout_max_failures": "10",
            "lockout_window_minutes": "10", "lockout_minutes": "15",
            "heartbeat_lost_minutes": "15",
            "node_usage_alert_gb": "500",
            "reseller_domain": "reseller.example.com",
            "session_idle_minutes": "0"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        conn = self.conn()
        self.assertEqual(master.get_setting(conn, "master_lang"),
                         "fa")
        self.assertEqual(master.get_setting(conn, "reseller_domain"),
                         "")
        conn.close()

    # 12 ----------------------------------------------------------
    def test_operator_cannot_charge_and_amount_parse(self):
        self.seed_reseller()
        operator = self.sub_admin_client("oper1", "operator")
        resp = operator.post_form(
            "/admin/resellers/r1/wallet-charge", {"amount": "1000"})
        self.assertEqual(resp["status"], 403, resp["body"][:300])
        for bad in ("-500", "1.5", "abc", "99999999999999999", ""):
            resp = self.client.post_form(
                "/admin/resellers/r1/wallet-charge",
                {"amount": bad})
            self.assertEqual(resp["status"], 400, bad)
        resp = self.client.post_form(
            "/admin/resellers/r1/wallet-charge",
            {"amount": "۱۰۰,۰۰۰"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        conn = self.conn()
        wallet = master.get_reseller_wallet(conn, "r1")
        self.assertEqual(wallet["balance_micro"],
                         100000 * master.MICRO)
        conn.close()

    # 13 ----------------------------------------------------------
    def test_rest_amounts_and_idempotency(self):
        self.seed_reseller()
        conn = self.conn()
        key = master.ensure_api_key(self.panel, conn)
        conn.commit()
        conn.close()
        headers = {"Authorization": "Bearer " + key,
                   "Idempotency-Key": "round3-key-1"}
        for bad in (1.5, True, 10 ** 15, "1.5"):
            resp = self.client.post_json(
                "/api/v1/resellers/r1/wallet/charge",
                {"amount_toman": bad}, headers=headers)
            self.assertEqual(resp["status"], 400, (bad, resp["body"]))
        resp = self.client.post_json(
            "/api/v1/resellers/r1/wallet/charge",
            {"amount_toman": 5000}, headers=headers)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        resp = self.client.post_json(
            "/api/v1/resellers/r1/wallet/charge",
            {"amount_toman": 5000}, headers=headers)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        conn = self.conn()
        wallet = master.get_reseller_wallet(conn, "r1")
        self.assertEqual(wallet["balance_micro"],
                         5000 * master.MICRO)
        conn.close()

    # 14 ----------------------------------------------------------
    def test_delete_reseller_settles_and_no_orphans(self):
        self.seed_node()
        self.seed_reseller()
        self.seed_user(reseller_id="r1")
        conn = self.conn()
        master.ensure_reseller_wallet(
            conn, "r1", mode="payg", now=NOW)
        conn.execute(
            "UPDATE reseller_wallets SET billing_mode='payg',"
            "balance_micro=?,last_billed_at=? WHERE reseller_id='r1'",
            (100000 * master.MICRO, NOW))
        master.track_reseller_user_billing(conn, "u1", "r1", NOW)
        conn.commit()
        conn.close()
        self.execute(
            "INSERT INTO sales_bot_users(scope,telegram_user_id,"
            "balance,first_seen_at,updated_at) "
            "VALUES('r1','42',7000,?,?)", (NOW, NOW))
        self.execute(
            "INSERT INTO sales_bot_users(scope,telegram_user_id,"
            "balance,first_seen_at,updated_at) "
            "VALUES('main','42',3000,?,?)", (NOW, NOW))
        self.execute(
            "INSERT INTO sales_orders(id,owner,status,"
            "provisioned_reseller_id,created_at,updated_at) "
            "VALUES('o1','r1','approved','r1',?,?)", (NOW, NOW))
        self.execute(
            "INSERT INTO sales_tickets(id,scope,telegram_user_id,"
            "text,created_at) VALUES('t1','r1','42','help',?)",
            (NOW,))
        self.execute(
            "INSERT INTO sales_gift_codes(id,owner,code,amount,"
            "created_at) VALUES('g1','r1','GIFT1',5000,?)", (NOW,))
        self.execute(
            "INSERT INTO miniapp_sessions(token_hash,scope,"
            "telegram_user_id,csrf_hash,init_hash,created_at,"
            "expires_at) VALUES('h1','r1','42','c','i',?,?)",
            (NOW, NOW + 3600))
        self.clock[0] = NOW + 3600
        settled = []
        original = master.settle_reseller_billing
        master.settle_reseller_billing = (
            lambda conn, rid, now: settled.append((rid, now)))
        try:
            resp = self.client.post_form(
                "/admin/resellers/r1/delete", {})
        finally:
            master.settle_reseller_billing = original
        self.assertIn(("r1", NOW + 3600), settled)
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        self.assertEqual(self.db(
            "SELECT balance FROM sales_bot_users WHERE scope='main' "
            "AND telegram_user_id='42'")[0][0], 10000)
        self.assertEqual(self.db(
            "SELECT owner,provisioned_reseller_id FROM sales_orders "
            "WHERE id='o1'")[0][:], ("main", ""))
        self.assertEqual(self.db(
            "SELECT scope FROM sales_tickets WHERE id='t1'"
        )[0][0], "main")
        self.assertEqual(self.db(
            "SELECT owner FROM sales_gift_codes WHERE id='g1'"
        )[0][0], "main")
        self.assertFalse(self.db(
            "SELECT 1 FROM miniapp_sessions WHERE scope='r1'"))
        self.assertFalse(self.db(
            "SELECT 1 FROM resellers WHERE id='r1'"))

    # 15 ----------------------------------------------------------
    def test_payg_disabled_node_and_trial_sync(self):
        self.seed_node(node_enabled=0)
        self.seed_reseller()
        self.seed_user(reseller_id="r1")
        conn = self.conn()
        master.ensure_reseller_wallet(
            conn, "r1", mode="payg", now=NOW)
        conn.execute(
            "UPDATE reseller_wallets SET billing_mode='payg',"
            "balance_micro=?,last_billed_at=? WHERE reseller_id='r1'",
            (100000 * master.MICRO, NOW))
        master.track_reseller_user_billing(conn, "u1", "r1", NOW)
        master.bill_reseller_wallet(conn, "r1", NOW + 3600)
        conn.commit()
        wallet = master.get_reseller_wallet(conn, "r1")
        # Fixed fee only (70), no per-user fee on a disabled node.
        self.assertEqual(wallet["balance_micro"],
                         (100000 - 70) * master.MICRO)
        conn.close()
        # Trial end flips to PAYG and clears mirrored expiry.
        self.seed_reseller(rid="r2", username="shop2",
                           expires_at=NOW + 3600)
        conn = self.conn()
        master.ensure_reseller_wallet(
            conn, "r2", mode="trial", now=NOW,
            trial_ends_at=NOW + 3600)
        conn.execute(
            "UPDATE reseller_wallets SET billing_mode='trial',"
            "trial_ends_at=?,balance_micro=?,last_billed_at=? "
            "WHERE reseller_id='r2'",
            (NOW + 3600, 100000 * master.MICRO, NOW))
        master.bill_reseller_wallet(conn, "r2", NOW + 7200)
        conn.commit()
        wallet = master.get_reseller_wallet(conn, "r2")
        self.assertEqual(wallet["billing_mode"], "payg")
        self.assertIsNone(
            master.get_reseller(conn, "r2")["expires_at"])
        conn.close()

    # 16 ----------------------------------------------------------
    def test_misc_round3(self):
        # /admin bare path serves the dashboard.
        resp = self.client.get("/admin")
        self.assertEqual(resp["status"], 200, resp["body"][:200])
        # Reseller logout without CSRF is refused, session kept.
        self.seed_reseller()
        client = self.reseller_client()
        resp = client.request("POST", "/reseller/logout", form={},
                              headers=RESELLER)
        self.assertEqual(resp["status"], 403)
        resp = client.request("GET", "/reseller", headers=RESELLER)
        self.assertEqual(resp["status"], 200)
        # Regen log is committed.
        self.seed_node()
        self.seed_user()
        resp = self.client.post_form(
            "/admin/nodes/users/u1/regen-reg-password", {})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        self.assertTrue(self.db(
            "SELECT 1 FROM node_events WHERE "
            "event='reg_password_regenerated'"))
        # User creation on a disabled node is refused.
        self.execute("UPDATE nodes SET enabled=0 WHERE id='node1'")
        resp = self.client.post_form("/admin/nodes/users/new", {
            "node_id": "node1", "username": "bob", "customer": "Bob",
            "plan": "gaming", "max_clients": "1"})
        self.assertEqual(resp["status"], 409, resp["body"][:300])
        self.assertFalse(self.db(
            "SELECT 1 FROM node_users WHERE username='bob'"))
        # Master-mode reseller cannot act on its own gateway.
        self.execute(
            "UPDATE resellers SET node_mode='master' WHERE id='r1'")
        self.execute(
            "INSERT INTO gateways(id,name,owner_reseller_id,"
            "created_at,updated_at) VALUES('gwown','own','r1',?,?)",
            (NOW, NOW))
        resp = client.request(
            "POST", "/reseller/nodes/gateways/gwown/disable",
            form={"csrf": client.cookies["wpd_csrf"]},
            headers=RESELLER)
        self.assertEqual(resp["status"], 403, resp["body"][:300])
        # Reseller session idle timeout.
        conn = self.conn()
        master.set_setting(conn, "session_idle_minutes", "30")
        conn.execute(
            "UPDATE reseller_sessions SET last_seen=?", (NOW,))
        conn.commit()
        conn.close()
        self.clock[0] = NOW + 31 * 60
        resp = client.request("GET", "/reseller", headers=RESELLER)
        self.assertEqual(resp["status"], 302)
        self.assertIn("/reseller/login",
                      dict(resp["headers"]).get("Location", ""))


if __name__ == "__main__":
    unittest.main()
