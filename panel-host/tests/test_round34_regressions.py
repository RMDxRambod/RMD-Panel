# -*- coding: utf-8 -*-
"""Round 34: automatic panel restart after update (LiteSpeed),
check_failed dashboard banner + last error, 503 load.

Live bug: update to 1.0.88 installed on the host but the page
said health after Restart was unproven and told the customer
to press Restart Python App in cPanel first; the running
version stayed 1.0.87. Root cause: _touch_restart only wrote
Passenger's tmp/restart.txt, which LiteSpeed/lswsgi ignores --
it watches the startup script mtime, and the update sync
preserves zip timestamps, so no worker ever recycled. Periodic
also did nothing inside the pending window. Now: touch every
trigger, probe the panel's own /healthz (version + install
fingerprint) from a background watcher and from periodic until
the deadline, confirm only on proof, roll back otherwise, and
never instruct a manual restart.

Run from panel-host/:
  python3 -m unittest tests.test_round34_regressions -v
"""

import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
from test_panel_host import (  # noqa: E402
    Client, login, make_client, node_public_key_hex)

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOW = 1_800_000_000


class _Resp:
    def __init__(self, payload):
        self._data = json.dumps(payload).encode()

    def read(self, n=-1):
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class Round34Base(unittest.TestCase):
    def setUp(self):
        self.clock = [NOW]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0],
            central_url="https://panel.shop-one.com",
            restart_probe_interval=0.05)
        login(self.client)
        self.panel = self.client.app.panel_app
        self.tmp = tempfile.mkdtemp(prefix="rmd-round34-")
        self.addCleanup(shutil.rmtree, self.tmp,
                        ignore_errors=True)

    def conn(self):
        return self.panel.db()

    def journal(self, payload):
        path = master._update_journal_path(self.panel)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
        self.addCleanup(
            lambda: os.path.exists(path) and os.remove(path))
        return path

    def install_tree(self, version="9.9.9"):
        install = tempfile.mkdtemp(dir=self.tmp)
        for name in ("app.py", "passenger_wsgi.py"):
            with open(os.path.join(install, name), "w") as fh:
                fh.write("PANEL_VERSION='%s'\n" % version)
            # Zip-preserved old timestamp, like the real sync.
            os.utime(os.path.join(install, name),
                     (NOW - 86400, NOW - 86400))
        backup = os.path.join(self.tmp, "backup.zip")
        with zipfile.ZipFile(backup, "w") as zf:
            zf.writestr("app.py", "PANEL_VERSION='1.0.0'\n")
            for name in ("dns_sales.py", "miniapp.py",
                         "gateways.py", "passenger_wsgi.py"):
                zf.writestr(name, "# stub\n")
        return install, backup

    def healthz_opener(self, version, fingerprint=None):
        calls = []

        def opener(request, timeout=None):
            calls.append(request.full_url)
            return _Resp({
                "status": "ok", "version": version,
                "install": fingerprint or ""})

        opener.calls = calls
        return opener

    def fingerprint(self):
        conn = self.conn()
        try:
            return master._install_id_fingerprint(
                master._panel_install_id(conn))
        finally:
            conn.close()


class TouchRestartTest(Round34Base):
    def test_touch_hits_litespeed_and_passenger_triggers(self):
        install, _backup = self.install_tree()
        before = {}
        for name in ("app.py", "passenger_wsgi.py"):
            with open(os.path.join(install, name)) as fh:
                before[name] = fh.read()
        master._touch_restart(self.panel, install)
        self.assertTrue(os.path.exists(
            os.path.join(install, "tmp", "restart.txt")))
        # Startup script touched: mtime strictly newer than the
        # zip-preserved one and at real wall-clock now, content
        # untouched.
        path = os.path.join(install, "passenger_wsgi.py")
        self.assertGreater(os.stat(path).st_mtime, NOW - 86400)
        self.assertGreater(os.stat(path).st_mtime,
                           time.time() - 60)
        with open(path) as fh:
            self.assertEqual(fh.read(), before["passenger_wsgi.py"])
        # Round 35: app.py is NOT touched while the hot-reload
        # wrapper is present -- its signature is the wrapper's
        # reload trigger and touching it would re-import the
        # panel on every watcher round.
        self.assertEqual(
            os.stat(os.path.join(install, "app.py")).st_mtime,
            NOW - 86400)
        with open(os.path.join(install, "app.py")) as fh:
            self.assertEqual(fh.read(), before["app.py"])
        # Without the wrapper (app.py is the startup file) it
        # is the trigger and does get touched.
        os.remove(path)
        master._touch_restart(self.panel, install)
        self.assertGreater(
            os.stat(os.path.join(install, "app.py")).st_mtime,
            time.time() - 60)

    def test_no_manual_restart_instruction_anywhere(self):
        with open(os.path.join(HERE, "app.py"),
                  encoding="utf-8") as fh:
            source = fh.read()
        self.assertNotIn("Restart کنید", source)
        self.assertNotIn("Restart the app in cPanel", source)
        self.assertNotIn("اول Python App را", source)


class ProbeTest(Round34Base):
    def test_placeholder_central_url_never_probed(self):
        self.panel.cfg["central_url"] = \
            "https://panel.example.com"
        opener = self.healthz_opener("9.9.9")
        conn = self.conn()
        try:
            self.assertIsNone(master._probe_panel_version(
                self.panel, conn=conn, opener=opener))
        finally:
            conn.close()
        self.assertEqual(opener.calls, [])

    def test_probe_requires_this_install_fingerprint(self):
        conn = self.conn()
        try:
            good = self.healthz_opener(
                "9.9.9", self.fingerprint())
            self.assertEqual(
                master._probe_panel_version(
                    self.panel, conn=conn, opener=good),
                "9.9.9")
            self.assertIn("/healthz", good.calls[0])
            # Another panel answering with the target version
            # must not prove our update.
            other = self.healthz_opener("9.9.9", "0" * 16)
            self.assertIsNone(master._probe_panel_version(
                self.panel, conn=conn, opener=other))
            # Old worker healthz (no version/fingerprint).
            old = self.healthz_opener("", "")
            self.assertIsNone(master._probe_panel_version(
                self.panel, conn=conn, opener=old))
        finally:
            conn.close()

    def test_probe_http_fallback_and_failure_is_unproven(self):
        fingerprint = self.fingerprint()
        seen = []

        def opener(request, timeout=None):
            seen.append(request.full_url)
            if request.full_url.startswith("https://"):
                raise OSError("cert broken")
            return _Resp({"status": "ok", "version": "9.9.9",
                          "install": fingerprint})

        conn = self.conn()
        try:
            self.assertEqual(
                master._probe_panel_version(
                    self.panel, conn=conn, opener=opener),
                "9.9.9")
            self.assertEqual(len(seen), 2)

            def dead(request, timeout=None):
                raise OSError("down")

            self.assertIsNone(master._probe_panel_version(
                self.panel, conn=conn, opener=dead))
        finally:
            conn.close()

    def test_healthz_reports_version_and_fingerprint(self):
        fingerprint = self.fingerprint()
        resp = self.client.get("/healthz")
        self.assertEqual(resp["status"], 200)
        payload = json.loads(resp["body"])
        self.assertEqual(payload["version"],
                         master.PANEL_VERSION)
        self.assertEqual(payload["install"], fingerprint)


class PendingHealthAutoRestartTest(Round34Base):
    def test_periodic_retries_touch_and_watcher_in_window(self):
        install, backup = self.install_tree()
        path = self.journal({
            "state": "pending_health", "version": "9.9.9",
            "backup_path": backup, "install_dir": install,
            "deadline": NOW + 600})
        conn = self.conn()
        try:
            with mock.patch.object(
                    master, "_kick_restart_watcher") as kick, \
                    mock.patch.object(
                        master, "__file__",
                        os.path.join(install, "app.py")):
                master._check_pending_update_health(
                    self.panel, conn)
            # Periodic no longer just waits: it re-touches the
            # LiteSpeed trigger and (re)starts the watcher.
            self.assertGreater(
                os.stat(os.path.join(
                    install, "passenger_wsgi.py")).st_mtime,
                NOW - 86400)
            kick.assert_called_once()
            self.assertEqual(
                kick.call_args.kwargs["target_version"], "9.9.9")
            self.assertTrue(os.path.exists(path))
            # A second update attempt is refused with the
            # automatic-restart message, not a manual one.
            with mock.patch.object(
                    master, "_kick_restart_watcher"):
                message = master._recover_update_journal_locked(
                    self.panel, install, conn=conn)
            self.assertIn("خودکار", message)
            self.assertIn("نیازی به Restart دستی", message)
            self.assertNotIn("Restart کنید", message)
        finally:
            conn.close()

    def test_deadline_probe_proof_confirms_instead_of_rollback(
            self):
        install, backup = self.install_tree()
        path = self.journal({
            "state": "pending_health", "version": "9.9.9",
            "backup_path": backup, "install_dir": install,
            "deadline": NOW - 1})
        self.panel.cfg["restart_probe_opener"] = \
            self.healthz_opener("9.9.9", self.fingerprint())
        conn = self.conn()
        try:
            error = master._recover_update_journal(
                self.panel, install, conn=conn, startup=True)
            self.assertEqual(error, "")
            self.assertFalse(os.path.exists(path))
            self.assertEqual(
                master.get_setting(
                    conn, "panel_update_applied_version"),
                "9.9.9")
            self.assertNotIn(
                "9.9.9", master._blacklisted_versions(conn))
            with open(os.path.join(install, "app.py")) as fh:
                self.assertIn("9.9.9", fh.read())
        finally:
            conn.close()

    def test_deadline_unproven_still_rolls_back(self):
        install, backup = self.install_tree()
        path = self.journal({
            "state": "pending_health", "version": "9.9.9",
            "backup_path": backup, "install_dir": install,
            "deadline": NOW - 1})
        # Probe answers, but it is not this install.
        self.panel.cfg["restart_probe_opener"] = \
            self.healthz_opener("9.9.9", "f" * 16)
        self.panel.cfg["disable_restart_watcher"] = True
        conn = self.conn()
        try:
            error = master._recover_update_journal(
                self.panel, install, conn=conn, startup=True)
            self.assertIn("اثبات نشد", error)
            self.assertFalse(os.path.exists(path))
            self.assertIn(
                "9.9.9", master._blacklisted_versions(conn))
            with open(os.path.join(install, "app.py")) as fh:
                self.assertIn("1.0.0", fh.read())
        finally:
            conn.close()

    def test_watcher_probes_and_confirms_health(self):
        install, backup = self.install_tree()
        path = self.journal({
            "state": "pending_health", "version": "9.9.9",
            "backup_path": backup, "install_dir": install,
            "deadline": NOW + 600})
        opener = self.healthz_opener(
            "9.9.9", self.fingerprint())
        self.panel.cfg["restart_probe_opener"] = opener
        self.assertTrue(master._kick_restart_watcher(
            self.panel, install, target_version="9.9.9",
            deadline=NOW + 600))
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and \
                os.path.exists(path):
            time.sleep(0.05)
        self.assertFalse(os.path.exists(path),
                         "watcher never confirmed health")
        self.assertTrue(opener.calls)
        conn = self.conn()
        try:
            self.assertEqual(
                master.get_setting(
                    conn, "panel_update_applied_version"),
                "9.9.9")
        finally:
            conn.close()

    def test_watcher_never_kills_own_worker(self):
        # Round 35 live failure: SIGTERM-ing the lswsgi worker
        # earned 503s and left the backend needing a manual
        # cPanel Restart. The watcher must never kill its own
        # worker; the passenger_wsgi hot-reload wrapper swaps
        # the code in-process and the probe proves it.
        install, backup = self.install_tree()
        self.journal({
            "state": "pending_health", "version": "9.9.9",
            "backup_path": backup, "install_dir": install,
            "deadline": NOW + 600})
        # Old worker keeps answering: version never proves.
        opener = self.healthz_opener("1.0.0", self.fingerprint())
        self.panel.cfg["restart_probe_opener"] = opener
        self.panel.cfg["restart_self_recycle_after"] = 3
        killed = threading.Event()
        self.panel.cfg["restart_self_recycle_kill"] = \
            killed.set
        self.assertTrue(master._kick_restart_watcher(
            self.panel, install, target_version="9.9.9",
            deadline=NOW + 600))
        # Several probe rounds pass with no kill.
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and \
                len(opener.calls) < 6:
            time.sleep(0.05)
        self.assertGreaterEqual(len(opener.calls), 6)
        self.assertFalse(killed.is_set(),
                         "watcher killed its own worker")


class CheckFailedBannerTest(Round34Base):
    def test_last_error_stored_shown_and_cleared(self):
        def opener(url):
            raise OSError("403 rate limited")

        conn = self.conn()
        try:
            status = master.panel_update_status(
                self.panel, conn, force=True, opener=opener)
            self.assertTrue(status["check_failed"])
            self.assertIn("403 rate limited",
                          status["check_error"])
            self.assertEqual(status["check_error_at"], NOW)
            self.assertIn(
                "403 rate limited",
                master.get_setting(
                    conn, "panel_update_check_error"))
        finally:
            conn.close()
        # Dashboard banner (was invisible there before).
        resp = self.client.get("/admin/dashboard")
        self.assertEqual(resp["status"], 200)
        self.assertIn("update check failed",
                      resp["body"].lower())
        self.assertIn("403 rate limited", resp["body"])
        # Update page shows the last error too.
        resp = self.client.get("/admin/update")
        self.assertIn("403 rate limited", resp["body"])
        # A later successful check clears flag + error.
        conn = self.conn()
        try:
            with mock.patch.object(
                    master, "fetch_panel_update",
                    return_value={
                        "version": master.PANEL_VERSION,
                        "zip_url": "https://x/z.zip",
                        "sha256": "a" * 64,
                        "release_url": "https://x",
                        "published_at": ""}):
                status = master.panel_update_status(
                    self.panel, conn, force=True)
            self.assertFalse(status["check_failed"])
            self.assertEqual(status["check_error"], "")
            self.assertEqual(
                master.get_setting(
                    conn, "panel_update_check_error"), "")
        finally:
            conn.close()
        resp = self.client.get("/admin/dashboard")
        self.assertNotIn("403 rate limited", resp["body"])

    def test_pending_health_banner_on_dashboard(self):
        self.panel.cfg["disable_restart_watcher"] = True
        self.journal({
            "state": "pending_health", "version": "9.9.9",
            "backup_path": "/nonexistent.zip",
            "install_dir": HERE, "deadline": NOW + 600})
        resp = self.client.get("/admin/dashboard")
        self.assertEqual(resp["status"], 200)
        self.assertIn("automatic restart", resp["body"])
        self.assertIn("No manual", resp["body"])
        resp = self.client.get("/admin/update")
        self.assertIn("automatic restart", resp["body"])


class Load503Round34Test(Round34Base):
    def test_heartbeat_bot_periodic_simultaneous_no_503(self):
        """Heartbeat + bot webhook + direct periodic passes +
        admin dashboard, all at once: no 503 anywhere."""
        # Real clock: heartbeat auth rejects the fake 2027 one.
        self.clock[0] = int(time.time())
        now = self.panel.now()
        # Default placeholder central: heartbeat routing on the
        # harness host (a real central_url moves node API to
        # the connect sibling domain).
        self.panel.cfg["central_url"] = \
            "https://panel.example.com"
        conn = self.conn()
        master.set_setting(conn, "auto_update_enabled", "0")
        master.set_setting(conn, "bot_enabled", "1")
        master.set_setting(
            conn, "bot_token_enc",
            master.encrypt_secret(self.panel, "123456:tok"))
        master.set_setting(conn, "bot_notify_admin", "1")
        master.set_setting(conn, "bot_admin_telegram_id", "12345")
        master.set_setting(
            conn, "bot_webhook_secret_hash",
            hashlib.sha256(b"whsec").hexdigest())
        master.set_setting(conn, "bot_webhook_status", "connected")
        master.set_setting(conn, "bot_webhook_checked_at", now)
        conn.execute(
            "INSERT INTO gateways(id,name,server_ip,enabled,"
            "approval_status,credential_hash,identity_public_key,"
            "instance_id,last_heartbeat_at,created_at,updated_at) "
            "VALUES('gw34','Load','203.0.113.5',1,'approved',"
            "?,?,?, ?,?,?)",
            (master.node_secret_hash("load-cred"),
             node_public_key_hex(), "instance-1", now, now, now))
        conn.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,"
            "created_at,updated_at) VALUES('node34','gw34',"
            "'tenant34','Load',?,?)", (now, now))
        conn.execute(
            "INSERT INTO node_users(id,node_id,username,plan,"
            "registered_ip,sub_token_hash,sub_token_enc,"
            "reg_password_hash,reg_password_enc,"
            "created_at,updated_at) VALUES('u34','node34',"
            "'buyer','gaming','198.51.100.7',?,?,?,?,?,?)",
            (master.node_secret_hash("load-sub-token"),
             master.encrypt_secret(self.panel, "load-sub-token"),
             master.node_secret_hash("reg-pass"),
             master.encrypt_secret(self.panel, "reg-pass"),
             now, now))
        conn.commit()
        conn.close()

        statuses = []
        errors = []
        lock = threading.Lock()

        def record(kind, resp):
            with lock:
                statuses.append((kind, resp["status"]))

        def heartbeat(n):
            client = Client(self.client.app)
            try:
                for i in range(15):
                    record("heartbeat", client.post_json(
                        "/api/node/heartbeat",
                        {"gateway_id": "gw34",
                         "instance_id": "instance-1",
                         "client_count": 1,
                         "usage_bytes": 1000 * (i + 1),
                         "users_usage": [{
                             "user_id": "u34",
                             "client_count": 1,
                             "traffic_bytes": 1000 * (i + 1)}],
                         "nodes_usage": [{
                             "node_id": "node34",
                             "tenant_id": "tenant34",
                             "client_count": 1,
                             "traffic_bytes": 1000 * (i + 1)}]},
                        headers={
                            "Authorization": "Bearer " + "load-cred"}))
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        def bot(n):
            client = Client(self.client.app)
            try:
                for i in range(15):
                    record("bot", client.post_json(
                        "/telegram/webhook",
                        {"update_id": 910000 + n * 1000 + i,
                         "message": {
                             "message_id": i + 1, "date": now,
                             "chat": {"id": 12345 + n,
                                      "type": "private"},
                             "from": {"id": 12345 + n,
                                      "first_name": "Load"},
                             "text": "/start"}},
                        headers={
                            "X-Telegram-Bot-Api-Secret-Token":
                                "whsec"}))
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        def periodic():
            try:
                for _ in range(15):
                    conn = self.panel.db()
                    try:
                        result = master.process_periodic(
                            self.panel, conn)
                        conn.commit()
                        if result["errors"]:
                            errors.append(result["errors"])
                    finally:
                        conn.close()
                    time.sleep(0.02)
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = (
            [threading.Thread(target=heartbeat, args=(n,))
             for n in range(3)] +
            [threading.Thread(target=bot, args=(n,))
             for n in range(2)] +
            [threading.Thread(target=periodic)
             for _ in range(2)])
        for thread in threads:
            thread.start()
        try:
            for _ in range(12):
                started = time.monotonic()
                resp = self.client.get("/admin/dashboard")
                record("dashboard", resp)
                self.assertEqual(
                    resp["status"], 200, resp["body"][:200])
                self.assertLess(time.monotonic() - started, 5.0)
        finally:
            for thread in threads:
                thread.join(60)
        self.assertEqual(errors, [])
        self.assertNotIn(503, [s for _k, s in statuses],
                         statuses)
        for kind in ("heartbeat", "bot"):
            got = [s for k, s in statuses if k == kind]
            self.assertTrue(got, kind)
            self.assertEqual(set(got), {200}, (kind, got))


if __name__ == "__main__":
    unittest.main()
