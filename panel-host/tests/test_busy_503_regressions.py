# -*- coding: utf-8 -*-
"""Regression tests for the "panel busy" 503 (پنل شلوغ است).

Root cause pinned here: the 503 came from sqlite3 "database is
locked" escaping dispatch.  WAL readers never block, so the
admin only got bounced when a request tried to WRITE while
another writer held the single write lock past busy_timeout --
or instantly, on a stale read snapshot (SQLITE_BUSY_SNAPSHOT).
The long lock holders were network calls inside write
transactions (bot webhook sync stamped a setting, then made up
to ~26s of Telegram calls), the periodic SAVEPOINT snapshot
across network sends, and the admin session touch on every GET.

These tests hold the write lock / commit concurrently and
assert the admin login/status/dashboard stay fast and 200,
webhook sync holds no lock across Telegram, periodic does not
duplicate a send after a concurrent commit, and a genuinely
stuck writer still yields an honest 503 + Retry-After.

Run from panel-host/:
  python3 -m unittest tests.test_busy_503_regressions -v
"""

import hashlib
import os
import sqlite3
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
from test_panel_host import (  # noqa: E402
    ADMIN_PASSWORD, Client, login, make_client,
    node_public_key_hex)


class _LockHolder:
    """Hold the SQLite write lock from another connection.

    ``hold_seconds=None`` holds until the context exits
    (event-driven, not a guessed duration): a test that must
    prove behaviour under a stuck writer cannot race the
    retry budget against a fixed sleep.
    """

    def __init__(self, db_path, hold_seconds):
        self.db_path = db_path
        self.hold_seconds = hold_seconds
        self.acquired = threading.Event()
        self.release = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        conn = sqlite3.connect(self.db_path, timeout=10)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO settings(key,value) VALUES('lock_probe','1') "
                "ON CONFLICT(key) DO UPDATE SET value='1'")
            self.acquired.set()
            if self.hold_seconds is None:
                # Bounded so a failed test cannot hang the suite.
                self.release.wait(60)
            else:
                time.sleep(self.hold_seconds)
            conn.commit()
        finally:
            conn.close()

    def __enter__(self):
        self.thread.start()
        assert self.acquired.wait(5)
        return self

    def __exit__(self, *exc):
        self.release.set()
        self.thread.join(10)
        return False


class Busy503Test(unittest.TestCase):
    def setUp(self):
        self.client = make_client(self)
        self.panel = self.client.app.panel_app
        self.db_path = self.client.db_path
        # Shrink the queueing budget so a held lock would 503 in
        # milliseconds under the old behaviour instead of 10s.
        self._busy = master.DB_BUSY_TIMEOUT_MS
        master.DB_BUSY_TIMEOUT_MS = 300
        self.addCleanup(
            setattr, master, "DB_BUSY_TIMEOUT_MS", self._busy)

    def conn(self):
        return self.panel.db()

    def enable_main_bot(self, conn):
        master.set_setting(conn, "bot_enabled", "1")
        master.set_setting(
            conn, "bot_token_enc",
            master.encrypt_secret(self.panel, "123456:test-token"))
        master.set_setting(conn, "bot_notify_admin", "1")
        master.set_setting(conn, "bot_admin_telegram_id", "12345")
        conn.commit()

    # -- admin must not be bounced by a busy writer ----------------

    def test_admin_pages_fast_while_writer_holds_lock(self):
        login(self.client)
        conn = self.conn()
        # Force the session touch to be due on the next GET.
        conn.execute(
            "UPDATE sessions SET last_seen=last_seen-3600")
        conn.commit()
        conn.close()
        with _LockHolder(self.db_path, 2.0):
            for path, want in (("/admin/dashboard", 200),
                               ("/status", 200),
                               ("/login", 302)):
                started = time.monotonic()
                resp = self.client.get(path)
                elapsed = time.monotonic() - started
                self.assertEqual(resp["status"], want,
                                 (path, resp["body"][:200]))
                # WAL reads + best-effort touch: no queueing
                # behind the 2s writer, let alone a 503.
                self.assertLess(elapsed, 1.0, path)

    def test_login_post_retries_past_busy_writer(self):
        self.client.get("/login")  # CSRF cookie
        with _LockHolder(self.db_path, 0.9):
            resp = self.client.post_form("/login", {
                "username": "admin", "password": ADMIN_PASSWORD})
        self.assertEqual(resp["status"], 302, resp["body"][:200])
        conn = self.conn()
        sessions = conn.execute(
            "SELECT COUNT(*) FROM sessions").fetchone()[0]
        conn.close()
        self.assertEqual(sessions, 1)

    def test_stuck_writer_still_honest_503_with_retry_after(self):
        # Round 22: heartbeat retries 8 short attempts so
        # ordinary writer traffic no longer 503s it; a writer
        # stuck past that whole budget still gets the honest
        # 503 + Retry-After. The lock is held until the
        # response returns (not for a fixed number of seconds
        # racing the retry budget -- at the old 6.0s hold the
        # last retry could land after release and answer 401,
        # making the test borderline), and the busy budget is
        # shrunk so the retry sleeps dominate the duration.
        master.DB_BUSY_TIMEOUT_MS = 50
        with _LockHolder(self.db_path, None):
            resp = self.client.request(
                "POST", "/api/node/heartbeat",
                json_body={"gateway_id": "x"},
                headers={"Authorization": "Bearer nope"})
        self.assertEqual(resp["status"], 503, resp["body"][:200])
        headers = dict(resp["headers"])
        self.assertEqual(headers.get("Retry-After"), "3")
        self.assertIn("database_busy", resp["body"])
        self.assertIn("retry_after_seconds", resp["body"])

    # -- no write lock across Telegram ------------------------------

    def _probe_transport(self, webhook_url):
        """Telegram double that tries to write (busy_timeout=0)
        from another connection during every API call."""
        probes = []

        def transport(url, payload, timeout):
            other = sqlite3.connect(self.db_path, timeout=0)
            try:
                other.execute("PRAGMA busy_timeout=0")
                other.execute(
                    "INSERT INTO settings(key,value) "
                    "VALUES('probe','1') ON CONFLICT(key) "
                    "DO UPDATE SET value='1'")
                other.commit()
                probes.append(True)
            except sqlite3.OperationalError:
                probes.append(False)
            finally:
                other.close()
            if url.endswith("/getMe"):
                return {"ok": True, "result": {"username": "testbot"}}
            if url.endswith("/getWebhookInfo"):
                return {"ok": True, "result": {"url": webhook_url}}
            return {"ok": True, "result": True}

        return transport, probes

    def test_bot_webhook_sync_holds_no_lock_across_telegram(self):
        conn = self.conn()
        self.enable_main_bot(conn)
        transport, probes = self._probe_transport(
            master.bot_webhook_url(self.panel))
        result = master.sync_bot_webhook(
            self.panel, conn, transport=transport)
        conn.commit()
        status = master.get_setting(conn, "bot_webhook_status")
        secret_hash = master.get_setting(
            conn, "bot_webhook_secret_hash")
        conn.close()
        self.assertTrue(result["ok"], result)
        self.assertEqual(status, "connected")
        self.assertTrue(secret_hash)
        self.assertGreaterEqual(len(probes), 3)
        self.assertTrue(all(probes),
                        "write lock held during Telegram call")

    def test_reseller_webhook_sync_holds_no_lock_across_telegram(self):
        conn = self.conn()
        conn.execute(
            "INSERT INTO resellers(id,username,password_hash,"
            "bot_enabled,bot_token_enc,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?)",
            ("r1", "res1", "x", 1,
             master.encrypt_secret(self.panel, "123456:res-token"),
             self.panel.now(), self.panel.now()))
        conn.commit()
        reseller = master.get_reseller(conn, "r1")
        transport, probes = self._probe_transport(
            dns_sales.reseller_webhook_url(self.panel, "r1"))
        result = dns_sales.sync_reseller_webhook(
            self.panel, conn, reseller, transport=transport)
        conn.commit()
        fresh = master.get_reseller(conn, "r1")
        conn.close()
        self.assertTrue(result["ok"], result)
        self.assertEqual(fresh["bot_webhook_status"], "connected")
        self.assertTrue(fresh["bot_webhook_secret_hash"])
        self.assertTrue(all(probes),
                        "write lock held during Telegram call")

    # -- periodic: concurrent commit must not duplicate a send -----

    def test_periodic_send_not_duplicated_by_concurrent_commit(self):
        conn = self.conn()
        self.enable_main_bot(conn)
        now = self.panel.now()
        conn.execute(
            "INSERT INTO admin_notifications(event,subject_id,text,"
            "status,created_at,next_retry_at,attempts) "
            "VALUES('test','','hello','failed',?,?,0)",
            (now - 60, now - 60))
        conn.commit()
        conn.close()
        sends = []

        def transport(url, payload, timeout):
            if payload.get("text") == "hello":
                sends.append(url)
            # A heartbeat/bot commit lands mid-send.
            other = sqlite3.connect(self.db_path, timeout=5)
            try:
                other.execute(
                    "INSERT INTO settings(key,value) "
                    "VALUES('concurrent','1') ON CONFLICT(key) "
                    "DO UPDATE SET value='1'")
                other.commit()
            finally:
                other.close()
            return {"ok": True, "result": {}}

        conn = self.conn()
        result = master.process_periodic(
            self.panel, conn, transport=transport)
        conn.commit()
        row = conn.execute(
            "SELECT status FROM admin_notifications").fetchone()
        conn.close()
        self.assertEqual(result["errors"], {}, result)
        self.assertEqual(len(sends), 1, sends)
        self.assertEqual(row[0], "sent")

    # -- concurrent load: admin + writers + periodic ---------------

    def test_concurrent_admin_reads_under_write_load(self):
        login(self.client)
        errors = []
        stop = threading.Event()

        def writer(n):
            conn = self.panel.db()
            try:
                for i in range(30):
                    # Like a real heartbeat/bot writer: a locked
                    # round is retried, not fatal.
                    for _try in range(20):
                        try:
                            conn.execute(
                                "INSERT INTO attempts(kind,ip,ts,"
                                "success,subject) "
                                "VALUES('load',?,?,1,'')",
                                ("10.0.0.%d" % n, self.panel.now()))
                            conn.commit()
                            break
                        except sqlite3.OperationalError:
                            conn.rollback()
                            time.sleep(0.05)
                    time.sleep(0.005)
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)
            finally:
                conn.close()

        def periodic():
            while not stop.is_set():
                conn = self.panel.db()
                try:
                    # Due every 2s: a heavy periodic pass lands
                    # mid-reads, like the real 60s claim would.
                    master.maybe_process_periodic(
                        self.panel, conn, interval=2)
                    conn.commit()
                except Exception as exc:  # noqa: BLE001
                    errors.append(exc)
                finally:
                    conn.close()
                time.sleep(0.05)

        threads = [threading.Thread(target=writer, args=(n,))
                   for n in range(4)]
        threads.append(threading.Thread(target=periodic))
        for thread in threads:
            thread.start()
        try:
            for i in range(15):
                for path in ("/admin/dashboard", "/status",
                             "/login"):
                    started = time.monotonic()
                    resp = self.client.get(path)
                    elapsed = time.monotonic() - started
                    self.assertIn(resp["status"], (200, 302),
                                  (path, resp["body"][:200]))
                    self.assertLess(elapsed, 2.0, path)
        finally:
            stop.set()
            for thread in threads:
                thread.join(10)
        self.assertEqual(errors, [])

    # -- root causes of the recurring 503 on the new panel ---------
    #
    # The panel commits constantly (heartbeat, bot updates,
    # session touches, periodic claims).  Three things turned
    # that into a standing writer queue on slow shared hosting:
    # synchronous=FULL fsynced the WAL on every tiny commit
    # while holding the write lock; every Passenger worker
    # recycle re-ran the full ~200-statement migration (ending
    # in a long write transaction under an flock); and the
    # periodic claim took BEGIN IMMEDIATE even when not due.

    def test_db_connections_use_wal_normal_sync(self):
        conn = self.conn()
        try:
            self.assertEqual(
                conn.execute(
                    "PRAGMA journal_mode").fetchone()[0], "wal")
            # 1 = NORMAL (FULL=2 fsyncs every commit).
            self.assertEqual(
                conn.execute(
                    "PRAGMA synchronous").fetchone()[0], 1)
        finally:
            conn.close()

    def test_worker_recycle_boot_takes_no_write_lock(self):
        # Stamp is current after the first boot: a recycled
        # worker must boot read-only even while another writer
        # holds the lock (before: full migration queued behind
        # it and every other writer queued behind the boot).
        cfg = dict(self.panel.cfg)
        with _LockHolder(self.db_path, 2.0):
            started = time.monotonic()
            master.PanelApp(cfg)
            self.assertLess(time.monotonic() - started, 1.0)
        # A stale/absent stamp still gets the full migration.
        conn = self.conn()
        conn.execute(
            "DELETE FROM settings WHERE key='schema_stamp'")
        conn.commit()
        conn.close()
        master.PanelApp(cfg)
        conn = self.conn()
        try:
            self.assertTrue(master._schema_stamp_current(conn))
        finally:
            conn.close()

    def test_periodic_claim_not_due_never_queues_for_lock(self):
        master.DB_BUSY_TIMEOUT_MS = 5000
        conn = self.conn()
        master.set_setting(
            conn, "last_periodic_check", self.panel.now())
        conn.commit()
        try:
            with _LockHolder(self.db_path, 2.0):
                started = time.monotonic()
                result = master.maybe_process_periodic(
                    self.panel, conn, interval=300)
                elapsed = time.monotonic() - started
            self.assertIsNone(result)
            self.assertLess(elapsed, 1.0)
        finally:
            conn.close()

    def test_realistic_load_no_503(self):
        """Heartbeat + bot updates + periodic + worker recycles
        + admin/subscription reads, all at once: no 503."""
        master.DB_BUSY_TIMEOUT_MS = 10000
        login(self.client)
        now = self.panel.now()
        conn = self.conn()
        self.enable_main_bot(conn)
        master.set_setting(
            conn, "bot_webhook_secret_hash",
            hashlib.sha256(b"whsec").hexdigest())
        master.set_setting(conn, "bot_webhook_status", "connected")
        master.set_setting(conn, "bot_webhook_error", "")
        master.set_setting(conn, "bot_webhook_checked_at", now)
        conn.execute(
            "INSERT INTO gateways(id,name,server_ip,enabled,"
            "approval_status,credential_hash,identity_public_key,"
            "instance_id,last_heartbeat_at,created_at,updated_at) "
            "VALUES('gw-load','Load','203.0.113.5',1,'approved',"
            "?,?,?, ?,?,?)",
            (master.node_secret_hash("load-cred"),
             node_public_key_hex(), "instance-1", now, now, now))
        conn.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,"
            "created_at,updated_at) VALUES('node-load','gw-load',"
            "'tenant-load','Load',?,?)", (now, now))
        conn.execute(
            "INSERT INTO node_users(id,node_id,username,plan,"
            "registered_ip,sub_token_hash,sub_token_enc,"
            "reg_password_hash,reg_password_enc,"
            "created_at,updated_at) VALUES('u-load','node-load',"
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
        stop = threading.Event()

        def record(resp):
            with lock:
                statuses.append(resp["status"])

        def heartbeat(n):
            client = Client(self.client.app)
            try:
                for i in range(12):
                    record(client.post_json(
                        "/api/node/heartbeat",
                        {"gateway_id": "gw-load",
                         "instance_id": "instance-1",
                         "client_count": 1,
                         "usage_bytes": 1000 * (i + 1),
                         "users_usage": [{
                             "user_id": "u-load",
                             "client_count": 1,
                             "traffic_bytes": 1000 * (i + 1)}],
                         "nodes_usage": [{
                             "node_id": "node-load",
                             "tenant_id": "tenant-load",
                             "client_count": 1,
                             "traffic_bytes": 1000 * (i + 1)}]},
                        headers={
                            "Authorization": "Bearer load-cred"}))
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        def bot(n):
            client = Client(self.client.app)
            try:
                for i in range(12):
                    record(client.post_json(
                        "/telegram/webhook",
                        {"update_id": 900000 + n * 1000 + i,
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
            while not stop.is_set():
                conn = self.panel.db()
                try:
                    master.maybe_process_periodic(
                        self.panel, conn, interval=1)
                    conn.commit()
                except Exception as exc:  # noqa: BLE001
                    errors.append(exc)
                finally:
                    conn.close()
                time.sleep(0.05)

        def recycle():
            # Passenger worker recycles: boot must stay read-only
            # (schema stamp fast path) under load.
            cfg = dict(self.panel.cfg)
            try:
                for _ in range(8):
                    master.PanelApp(cfg)
                    time.sleep(0.05)
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = (
            [threading.Thread(target=heartbeat, args=(n,))
             for n in range(2)] +
            [threading.Thread(target=bot, args=(n,))
             for n in range(2)] +
            [threading.Thread(target=periodic),
             threading.Thread(target=recycle)])
        for thread in threads:
            thread.start()
        try:
            for _ in range(10):
                for path in ("/admin/dashboard",
                             "/sub/load-sub-token", "/status"):
                    started = time.monotonic()
                    resp = self.client.get(path)
                    elapsed = time.monotonic() - started
                    record(resp)
                    self.assertEqual(
                        resp["status"], 200,
                        (path, resp["body"][:200]))
                    self.assertLess(elapsed, 5.0, path)
            for _ in range(3):
                resp = self.client.post_form(
                    "/sub/load-sub-token/dns-test", {},
                    csrf=False)
                record(resp)
                self.assertEqual(
                    resp["status"], 200, resp["body"][:200])
        finally:
            stop.set()
            for thread in threads:
                thread.join(30)
        self.assertEqual(errors, [])
        self.assertNotIn(503, statuses, statuses)
        self.assertGreaterEqual(len(statuses), 70)

    # -- login/status payload ---------------------------------------

    def test_login_and_status_gzip_when_accepted(self):
        for path in ("/login", "/status"):
            plain = self.client.get(path)
            zipped = self.client.request(
                "GET", path, headers={"Accept-Encoding": "gzip"})
            self.assertEqual(zipped["status"], 200)
            headers = dict(zipped["headers"])
            self.assertEqual(
                headers.get("Content-Encoding"), "gzip")
            raw = zipped["body"].encode("utf-8", "surrogateescape") \
                if isinstance(zipped["body"], str) else zipped["body"]
            # The harness decodes as utf-8/replace, so compare
            # sizes via Content-Length instead of round-tripping.
            self.assertLess(int(headers["Content-Length"]),
                            len(plain["body"]) // 2)
            self.assertTrue(raw)


if __name__ == "__main__":
    unittest.main()
