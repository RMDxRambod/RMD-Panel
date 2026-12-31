# -*- coding: utf-8 -*-
"""Round-4 host-panel regressions (app.py only).

Update pipeline: protected paths in copy/restore, ``..data``
rel handling, update lock, unique/validated backups (incomplete
deleted, never selected, fallback), backup never contains
itself, staged import+migration on a DB copy before sync,
rollback errors never swallowed + current snapshot, broken
version blacklist, zip PANEL_VERSION cross-check.
UX: copy fallback/feedback, form-error input preservation,
smart 15s refresh, reseller brand/login, portal title fallback,
mobile data-label, Persian version, disable/delete confirms,
plan copy button, operator buttons hidden.
"""

import hashlib
import io
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
from test_panel_host import Client, login, make_client  # noqa: E402

NOW = 1_800_000_000
CORE = master._UPDATE_CORE_MODULES


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


class Round4Test(unittest.TestCase):
    def setUp(self):
        self.clock = [NOW]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0])
        login(self.client)
        self.panel = self.client.app.panel_app
        self.tmp = tempfile.mkdtemp(prefix="rmd-round4-")
        self.addCleanup(shutil.rmtree, self.tmp,
                        ignore_errors=True)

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

    def install_tree(self, app_text="# old app\n"):
        install = os.path.join(self.tmp, "install")
        for name in CORE:
            write(os.path.join(install, name),
                  app_text if name == "app.py" else "# old\n")
        return install

    def fake_release(self, version="9.9.9", app_text=None):
        if app_text is None:
            app_text = ("# new app\nPANEL_VERSION = %r\n"
                        "def migrate_db(conn):\n    pass\n" % version)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("panel-host/app.py", app_text)
            for name in CORE[1:]:
                zf.writestr("panel-host/" + name, "# new\n")
        payload = buf.getvalue()
        sha = hashlib.sha256(payload).hexdigest()
        release = {"tag_name": "v" + version, "assets": [
            {"name": "panel-version.json",
             "browser_download_url":
             "https://github.com/RMDxRambod/RMD-Panel/releases/download/v9.9.9/panel-version.json"},
            {"name": "RMD-PANEL-Host-cPanel.zip",
             "browser_download_url": "https://github.com/RMDxRambod/RMD-Panel/releases/download/v9.9.9/RMD-PANEL-Host-cPanel.zip"},
            {"name": "SHA256SUMS.txt",
             "browser_download_url":
             "https://github.com/RMDxRambod/RMD-Panel/releases/download/v9.9.9/SHA256SUMS.txt"}]}

        class Resp:
            def __init__(self, data):
                self.data = data
                self.pos = 0

            def read(self, n=-1):
                if n is None or n < 0:
                    chunk = self.data[self.pos:]
                    self.pos = len(self.data)
                    return chunk
                chunk = self.data[self.pos:self.pos + n]
                self.pos += len(chunk)
                return chunk

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def opener(url):
            if "releases/latest" in url:
                return Resp(json.dumps(release).encode())
            if url.endswith("panel-version.json"):
                return Resp(json.dumps(
                    {"version": version}).encode())
            if url.endswith("SHA256SUMS.txt"):
                return Resp(("%s  RMD-PANEL-Host-cPanel.zip\n"
                             % sha).encode())
            return Resp(payload)

        return opener

    # --- protected paths -------------------------------------------
    def test_protected_paths_copy_and_delete(self):
        install = self.install_tree()
        write(os.path.join(install, "..data", "panel.db"), "DB")
        write(os.path.join(install, "..data", "backups", "b.zip"),
              "BK")
        write(os.path.join(install, "..data", "bot-secret.key"),
              "SECRET")
        self.panel.cfg["db_path"] = os.path.join(
            install, "..data", "panel.db")
        protect = master._update_protected_paths(self.panel, install)
        self.assertIn(os.path.join("..data", "panel.db"), protect)
        self.assertIn(os.path.join("..data", "backups"), protect)
        self.assertIn(os.path.join("..data", "bot-secret.key"),
                      protect)
        staging = os.path.join(self.tmp, "staging")
        for name in CORE:
            write(os.path.join(staging, name), "# staged\n")
        # Hostile/mis-packaged staged tree tries to overwrite data.
        write(os.path.join(staging, "..data", "panel.db"), "EVIL")
        write(os.path.join(staging, "..data", "backups", "b.zip"),
              "EVIL")
        write(os.path.join(staging, "..data", "bot-secret.key"),
              "EVIL")
        master._sync_staged_panel(staging, install, protect)
        self.assertEqual(read(os.path.join(
            install, "..data", "panel.db")), "DB")
        self.assertEqual(read(os.path.join(
            install, "..data", "backups", "b.zip")), "BK")
        self.assertEqual(read(os.path.join(
            install, "..data", "bot-secret.key")), "SECRET")
        self.assertEqual(read(os.path.join(install, "app.py")),
                         "# staged\n")
        # Delete phase: staged tree without data must not remove it.
        staging2 = os.path.join(self.tmp, "staging2")
        for name in CORE:
            write(os.path.join(staging2, name), "# staged2\n")
        master._sync_staged_panel(staging2, install, protect)
        self.assertEqual(read(os.path.join(
            install, "..data", "panel.db")), "DB")

    def test_rel_outside_vs_dotdot_data(self):
        install = os.path.join(self.tmp, "install")
        os.makedirs(install)
        self.assertIsNone(master._rel_inside(
            os.path.join(self.tmp, "data", "panel.db"), install))
        self.assertEqual(
            master._rel_inside(
                os.path.join(install, "..data", "panel.db"),
                install),
            os.path.join("..data", "panel.db"))

    # --- lock --------------------------------------------------------
    def test_update_lock_blocks_apply_and_rollback(self):
        conn = self.conn()
        with master._update_lock(self.panel):
            # Round 47: resolve+download runs outside the
            # lock; with an update available the apply phase
            # still refuses behind a fresh lease.
            with mock.patch.object(
                    master, "panel_update_status",
                    return_value={"version": "9.9.9",
                                  "available": True,
                                  "sha256": "a" * 64,
                                  "zip_url": ""}), \
                    mock.patch.object(
                        master, "_download_update_zip_cached",
                        return_value=b"PK"):
                ok, msg = master.apply_panel_update(
                    self.panel, conn)
            self.assertFalse(ok)
            self.assertIn("در حال انجام", msg)
            ok, msg = master.rollback_panel_update(
                self.panel, conn)
            self.assertFalse(ok)
            self.assertIn("در حال انجام", msg)
        conn.close()

    # --- backups -----------------------------------------------------
    def test_unique_backup_excludes_itself_and_data(self):
        install = self.install_tree()
        data = os.path.join(install, "panel-data")
        write(os.path.join(data, "panel.db"), "DB")
        write(os.path.join(data, "bot-secret.key"), "SECRET")
        self.panel.cfg["db_path"] = os.path.join(data, "panel.db")
        first = master._create_update_backup(self.panel, install)
        second = master._create_update_backup(self.panel, install)
        self.assertNotEqual(first, second)  # same second, unique
        with zipfile.ZipFile(second) as zf:
            names = zf.namelist()
        self.assertIn("app.py", names)
        self.assertFalse(any("panel.db" in n for n in names), names)
        self.assertFalse(any("bot-secret" in n for n in names))
        self.assertFalse(any("backups/" in n for n in names), names)
        self.assertTrue(master._valid_update_backup(second))

    def test_incomplete_backup_deleted_and_never_selected(self):
        install = self.install_tree()
        good = master._create_update_backup(self.panel, install)
        backup_dir = os.path.dirname(good)
        partial = os.path.join(
            backup_dir, "rmd-panel-backup-9999999999-partial.zip")
        with open(partial, "wb") as fh:
            fh.write(b"PK\x03\x04half-written")
        os.utime(partial, (NOW + 100, NOW + 100))
        # Fallback past the incomplete newest backup.
        self.assertEqual(master.latest_update_backup(self.panel),
                         good)
        master._prune_update_backups(self.panel, keep_path=good)
        self.assertFalse(os.path.exists(partial))
        # A backup that fails validation at creation is deleted.
        orig = master._valid_update_backup
        master._valid_update_backup = lambda path: False
        try:
            with self.assertRaises(Exception):
                master._create_update_backup(self.panel, install)
        finally:
            master._valid_update_backup = orig
        leftovers = [n for n in os.listdir(backup_dir)
                     if n.startswith("rmd-panel-backup-")]
        self.assertEqual(leftovers, [os.path.basename(good)])

    # --- staged verification / blacklist -----------------------------
    def test_zip_version_mismatch_blacklists(self):
        install = self.install_tree()
        opener = self.fake_release(
            version="9.9.9",
            app_text="# new\nPANEL_VERSION = '8.8.8'\n"
                     "def migrate_db(conn):\n    pass\n")
        conn = self.conn()
        ok, msg = master.apply_panel_update(
            self.panel, conn, opener=opener, install_dir=install)
        self.assertFalse(ok, msg)
        self.assertEqual(read(os.path.join(install, "app.py")),
                         "# old app\n")
        status = master.panel_update_status(
            self.panel, conn, force=True, opener=opener)
        self.assertTrue(status["blacklisted"])
        self.assertFalse(status["available"])
        conn.close()

    def test_migration_runs_on_db_copy_before_sync(self):
        install = self.install_tree()
        opener = self.fake_release(
            app_text="# new\nPANEL_VERSION = '9.9.9'\n"
                     "def migrate_db(conn):\n"
                     "    conn.execute('CREATE TABLE _mig_ran(x)')\n"
                     "    raise RuntimeError('boom-migrate')\n")
        conn = self.conn()
        ok, msg = master.apply_panel_update(
            self.panel, conn, opener=opener, install_dir=install)
        self.assertFalse(ok, msg)
        self.assertIn("boom-migrate", msg)
        self.assertEqual(read(os.path.join(install, "app.py")),
                         "# old app\n")  # sync never started
        # The migration touched only the copy, never the live DB.
        row = conn.execute(
            "SELECT name FROM sqlite_master WHERE name='_mig_ran'"
        ).fetchone()
        self.assertIsNone(row)
        self.assertIn("9.9.9", master._blacklisted_versions(conn))
        conn.close()

    def test_apply_rollback_failure_not_swallowed(self):
        # Round 11: rollback runs only once sync has started,
        # so fail the sync itself (a pre-sync compile failure
        # now correctly touches nothing and never restores).
        install = self.install_tree()
        opener = self.fake_release()
        orig = master._restore_backup_zip
        orig_sync = master._sync_staged_panel

        def boom(*a, **kw):
            raise OSError("restore exploded")

        def sync_boom(*a, **kw):
            raise OSError("sync exploded")

        master._restore_backup_zip = boom
        master._sync_staged_panel = sync_boom
        try:
            conn = self.conn()
            ok, msg = master.apply_panel_update(
                self.panel, conn, opener=opener,
                install_dir=install)
            conn.close()
        finally:
            master._restore_backup_zip = orig
            master._sync_staged_panel = orig_sync
        self.assertFalse(ok)
        self.assertIn("برگشت خودکار هم ناموفق", msg)
        self.assertIn("restore exploded", msg)

    # --- manual rollback snapshot ------------------------------------
    def test_rollback_snapshots_current_and_is_undoable(self):
        install = self.install_tree("# current\n")
        backup = master._create_update_backup(
            self.panel, self.install_tree("# backup\n")
            if False else install)
        # Make the kept backup hold the old tree, install = current.
        write(os.path.join(install, "app.py"), "# current\n")
        conn = self.conn()
        ok, msg = master.rollback_panel_update(
            self.panel, conn, install_dir=install)
        self.assertTrue(ok, msg)
        self.assertIn("اسنپ‌شات", msg)
        kept = master.latest_update_backup(self.panel)
        self.assertTrue(kept)
        self.assertNotEqual(os.path.abspath(kept),
                            os.path.abspath(backup))
        # Undo: rolling back again restores the snapshot.
        ok, msg = master.rollback_panel_update(
            self.panel, conn, install_dir=install)
        self.assertTrue(ok, msg)
        self.assertEqual(read(os.path.join(install, "app.py")),
                         "# current\n")
        conn.close()

    def test_rollback_error_not_swallowed(self):
        install = self.install_tree()
        master._create_update_backup(self.panel, install)
        orig = master._restore_backup_zip
        calls = []

        def flaky(app, backup_path, install_dir):
            calls.append(1)
            if len(calls) == 1:
                raise OSError("sync exploded")
            return orig(app, backup_path, install_dir)

        master._restore_backup_zip = flaky
        try:
            conn = self.conn()
            ok, msg = master.rollback_panel_update(
                self.panel, conn, install_dir=install)
            conn.close()
        finally:
            master._restore_backup_zip = orig
        self.assertFalse(ok)
        self.assertIn("sync exploded", msg)
        self.assertIn("وضعیت فعلی بازگردانی شد", msg)

        def always_boom(*a, **kw):
            raise OSError("still exploded")

        master._restore_backup_zip = always_boom
        try:
            conn = self.conn()
            ok, msg = master.rollback_panel_update(
                self.panel, conn, install_dir=install)
            conn.close()
        finally:
            master._restore_backup_zip = orig
        self.assertFalse(ok)
        self.assertIn("بازگردانی وضعیت فعلی هم ناموفق", msg)
        self.assertIn("still exploded", msg)

    # --- UX ------------------------------------------------------------
    def seed_reseller_user(self):
        self.execute(
            "INSERT INTO gateways(id,name,enabled,approval_status,"
            "created_at,updated_at) VALUES('gw1','gw1',1,"
            "'approved',?,?)", (NOW, NOW))
        self.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,"
            "created_at,updated_at) VALUES('node1','gw1',"
            "'tenant1','node1',?,?)", (NOW, NOW))
        self.execute(
            "INSERT INTO node_users(id,node_id,username,customer,"
            "enabled,created_at,updated_at) VALUES('u1','node1',"
            "'user1','Customer',1,?,?)", (NOW, NOW))
        self.execute(
            "INSERT INTO resellers(id,username,password_hash,name,"
            "brand_name,enabled,created_at,updated_at) VALUES("
            "'r1','shop1',?,'Shop One','',1,?,?)",
            (master.hash_password("Reseller-Pass-1",
                                  iterations=1000), NOW, NOW))

    def test_copy_fallback_feedback_and_plan_copy(self):
        body = self.client.get("/admin/dashboard")["body"]
        self.assertIn("copyFallback", body)
        self.assertIn("execCommand('copy')", body)
        self.assertIn("کپی نشد", body)
        self.assertIn("data-label", body)  # auto-label script
        self.assertIn("heads[col]", body)
        card = master.offer_card_html(0, {
            "id": "o1", "plans": ["gaming"], "price": 1000,
            "duration_months": 1, "duration_days": 0,
            "max_clients": 0, "volume_gb": 0, "enabled": True,
            "label_fa": "", "label_en": ""}, "fa")
        self.assertIn("data-copy-offer", card)
        self.assertIn("data-delete-offer", card)
        self.assertNotIn(" data-copy>", card)
        editor = master.offers_editor_html([], "fa")
        self.assertIn("confirmDelete", editor)
        self.assertIn("حذف شود؟ برای تأیید دوباره بزنید", editor)

    def test_smart_refresh_and_form_error_preserves_input(self):
        body = self.client.get("/admin/nodes?live=1")["body"]
        self.assertNotIn('http-equiv="refresh"', body)
        self.assertIn("__rmdFormDirty", body)
        self.assertIn(".modal.open", body)
        resp = self.client.post_form(
            "/admin/advanced/rules",
            {"custom_blocked_domains": "not a domain!",
             "rate_limit_qps": "777"})
        self.assertEqual(resp["status"], 400)
        self.assertIn("history.back()", resp["body"])
        self.assertIn("777", resp["body"])  # input kept
        self.assertIn("not a domain!", resp["body"])

    def test_bot_settings_error_preserves_input(self):
        resp = self.client.post_form("/admin/bot", {
            "bot_admin_telegram_id": "not-numeric",
            "payment_card_holder": "Typed Holder Name",
            "bot_contact_username": "@typedcontact"})
        self.assertEqual(resp["status"], 400)
        self.assertIn("Typed Holder Name", resp["body"])
        self.assertIn("@typedcontact", resp["body"])

    def test_login_preserves_username(self):
        client = Client(self.client.app)
        client.cookies["wpd_lang"] = "fa"
        client.get("/login")
        resp = client.post_form("/login", {
            "username": "someadmin", "password": "wrong-password"})
        self.assertEqual(resp["status"], 401)
        self.assertIn('value="someadmin"', resp["body"])

    def test_reseller_brand_login_and_portal_fallback(self):
        self.seed_reseller_user()
        conn = self.conn()
        master.set_setting(conn, "sub_portal_title", "Master Title")
        conn.commit()
        user = conn.execute(
            "SELECT * FROM node_users WHERE id='u1'").fetchone()
        reseller = conn.execute(
            "SELECT * FROM resellers WHERE id='r1'").fetchone()

        class Req:
            lang = "fa"

        values = master.subscription_values(
            conn, user, reseller, Req())
        self.assertEqual(values["brand_name"], "Shop One")
        conn.close()
        # Reseller login: neutral, no master brand/logo.
        client = Client(self.client.app)
        body = client.get("/reseller/login")["body"]
        self.assertNotIn("RMD PANEL", body)
        self.assertNotIn("rambod-panel.svg", body)
        # Reseller panel with no brand set: own name, no master.
        client.get("/reseller/login")
        resp = client.post_form("/reseller/login", {
            "username": "shop1", "password": "Reseller-Pass-1"})
        self.assertEqual(resp["status"], 302, resp["body"][:200])
        body = client.get("/reseller")["body"]
        self.assertIn("Shop One", body)
        self.assertNotIn("RMD PANEL", body)
        self.assertNotIn("rambod-panel.svg", body)

    def test_fa_version_and_disable_confirm(self):
        self.seed_reseller_user()
        self.client.cookies["wpd_lang"] = "fa"
        body = self.client.get("/admin/dashboard")["body"]
        self.assertIn("نسخه", body)
        self.assertIn(master.fa_digits(master.PANEL_VERSION, "fa"),
                      body)
        self.assertIn('title="%s"' % master.PANEL_VERSION, body)
        body = self.client.get("/admin/users")["body"]
        self.assertIn("این کاربر غیرفعال شود؟", body)
        self.assertIn("data-confirm-body", body)

    def test_operator_buttons_hidden(self):
        self.execute(
            "INSERT INTO panel_admins(id,username,password_hash,"
            "role,enabled,created_at,updated_at) VALUES('op1',"
            "'operator1',?,'operator',1,?,?)",
            (master.hash_password("Operator-Pass-1",
                                  iterations=1000), NOW, NOW))
        client = Client(self.client.app)
        client.cookies["wpd_lang"] = "fa"
        login(client, username="operator1",
              password="Operator-Pass-1")
        for path in ("/admin/nodes", "/admin/resellers",
                     "/admin/dashboard"):
            body = client.get(path)["body"]
            self.assertNotIn('data-open="add-gateway-modal"', body,
                             path)
            self.assertNotIn('data-open="add-reseller-modal"',
                             body, path)
            self.assertNotIn('data-open="add-node-', body, path)
            self.assertNotIn("/admin/settings?tab=", body, path)
        # Operator still runs subscribers: add-user stays.
        body = client.get("/admin/users")["body"]
        self.assertIn('data-open="add-user-modal"', body)


if __name__ == "__main__":
    unittest.main()
