# -*- coding: utf-8 -*-
"""Round 46: the recurring 503 "panel busy" (پنل شلوغ است).

Root cause pinned here: background writers starved the
foreground.  SQLite's busy handler has no foreground
priority, and the panel's background writers each queued
for the full 10s budget: external-probe claim + verdict +
a second no-op release write, periodic claim, bot-sync /
update-check / webhook threads -- and, new in round 46,
the plain-DNS probe, which had NO cross-worker claim and
NO semaphore (every Passenger worker probed the same
gateway on every heartbeat) and wrote its verdict on a
bare connection (busy_timeout=10000, synchronous=FULL:
an fsync holding the write lock).  Foreground writes
(admin page bookkeeping, login, heartbeat) queued behind
that standing background queue until their own budget
expired and dispatch answered 503.

Fixes pinned: background/probe writes queue only briefly
then back off outside the queue or skip to the next
cycle; plain probe is single-flight across workers
(DB claim + semaphore, verdict+release atomic,
synchronous=NORMAL); external verdict no longer pays a
separate release write; read pages never queue for
housekeeping writes (probe-host memory, sub-view attempt
rows); GET attempts are short and jittered; periodic
claim is short and quiet under lock; probe kicks happen
after the heartbeat commit; a schema revision in the
stamp forces migration for same-version column adds and
the stamp write retries instead of silently re-migrating
on every worker recycle.

Run from panel-host/:
  python3 -m unittest tests.test_round46_503_regressions -v
"""

import os
import sqlite3
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
from test_busy_503_regressions import _LockHolder  # noqa: E402
from test_panel_host import (  # noqa: E402
    Client, login, make_client, node_public_key_hex)

NODE_IP = "45.33.20.9"
HOSTNAME = "dns.example.com"


def _external_ok(*args, **kwargs):
    time.sleep(0.05)
    return {
        "dot_ok": True, "doh_ok": True,
        "dot_error": "", "doh_error": "",
        "dot_inconclusive": False, "doh_inconclusive": False,
        "dot_network": False, "doh_network": False,
        "dot_skipped": False, "doh_skipped": False,
        "override_ok": False, "override_error": "",
        "override_network": False, "override_skipped": True}


class Round46Busy503Test(unittest.TestCase):
    def setUp(self):
        self.client = make_client(self)
        self.panel = self.client.app.panel_app
        self.db_path = self.client.db_path
        self.now = self.panel.now()
        conn = self.panel.db()
        try:
            conn.execute(
                "INSERT INTO gateways(id,name,server_ip,enabled,"
                "approval_status,credential_hash,"
                "identity_public_key,instance_id,"
                "last_heartbeat_at,transports_hostname,"
                "cert_not_after,doh_port,dot_port,"
                "created_at,updated_at) VALUES('gw46','Load',?,"
                "1,'approved',?,?, 'instance-46',?,?,?,?,?,?,?)",
                (NODE_IP, master.node_secret_hash("load-cred"),
                 node_public_key_hex(), self.now, HOSTNAME,
                 self.now + 86400, 8443, 853,
                 self.now, self.now))
            conn.execute(
                "INSERT INTO nodes(id,gateway_id,tenant_id,name,"
                "created_at,updated_at) VALUES('node46','gw46',"
                "'tenant46','Load',?,?)", (self.now, self.now))
            conn.execute(
                "INSERT INTO node_users(id,node_id,username,plan,"
                "registered_ip,sub_token_hash,sub_token_enc,"
                "reg_password_hash,reg_password_enc,"
                "created_at,updated_at) VALUES('u46','node46',"
                "'buyer','gaming','198.51.100.7',?,?,?,?,?,?)",
                (master.node_secret_hash("load-sub-token"),
                 master.encrypt_secret(
                     self.panel, "load-sub-token"),
                 master.node_secret_hash("reg-pass"),
                 master.encrypt_secret(self.panel, "reg-pass"),
                 self.now, self.now))
            conn.commit()
        finally:
            conn.close()

    def gateway_row(self):
        conn = self.panel.db()
        try:
            return conn.execute(
                "SELECT * FROM gateways WHERE id='gw46'"
            ).fetchone()
        finally:
            conn.close()

    def heartbeat_payload(self, seq):
        return {
            "gateway_id": "gw46",
            "instance_id": "instance-46",
            "server_ip": NODE_IP,
            "client_count": 1,
            "usage_bytes": 1000 * seq,
            "doh_port": 8443, "dot_port": 853,
            "transports": {
                "hostname": HOSTNAME,
                "doh_running": True, "dot_running": True,
                "available": True, "error": "",
                "doh_probe_ok": True, "dot_probe_ok": True,
                "probe_checked_at": self.now,
                "probe_error": "",
                "firewall_ok": True, "firewall_error": "",
                "cert_not_after": self.now + 86400,
                "acme_status": "issued:" + HOSTNAME,
                "plain_dns": {
                    "udp_listening": True,
                    "tcp_listening": True, "port": 53},
            },
            "users_usage": [{
                "user_id": "u46", "client_count": 1,
                "traffic_bytes": 1000 * seq}],
            "nodes_usage": [{
                "node_id": "node46", "tenant_id": "tenant46",
                "client_count": 1,
                "traffic_bytes": 1000 * seq}],
        }

    # -- probe connections: short queue, NORMAL sync ---------

    def test_probe_conn_pragmas(self):
        conn = master._probe_conn(self.db_path)
        try:
            self.assertEqual(
                conn.execute(
                    "PRAGMA busy_timeout").fetchone()[0],
                min(master.PROBE_BUSY_TIMEOUT_MS,
                    master.DB_BUSY_TIMEOUT_MS))
            # 1 = NORMAL; FULL (2) fsyncs holding the lock.
            self.assertEqual(
                conn.execute(
                    "PRAGMA synchronous").fetchone()[0], 1)
        finally:
            conn.close()
        conn = self.panel.db(
            busy_timeout_ms=master.BACKGROUND_BUSY_TIMEOUT_MS)
        try:
            self.assertEqual(
                conn.execute(
                    "PRAGMA busy_timeout").fetchone()[0],
                min(master.BACKGROUND_BUSY_TIMEOUT_MS,
                    master.DB_BUSY_TIMEOUT_MS))
        finally:
            conn.close()

    # -- plain probe: cross-worker single-flight -------------

    def test_plain_probe_single_flight_across_workers(self):
        exchanges = []
        lock = threading.Lock()

        def exchange(proto, ip, port, timeout=3.0):
            with lock:
                exchanges.append((proto, ip))
            time.sleep(0.2)
            return "REFUSED"

        gateway = self.gateway_row()
        fields = {"server_ip": NODE_IP, "transports": {}}
        with mock.patch.object(
                master, "_plain_dns_exchange", exchange):
            threads = []
            for _ in range(8):
                # Simulate another Passenger worker: its
                # in-process in-flight set is empty, so only
                # the DB claim can single-flight the probe.
                with master._PLAIN_PROBE_LOCK:
                    master._PLAIN_PROBE_IN_FLIGHT.clear()
                thread = threading.Thread(
                    target=master._maybe_plain_dns_probe,
                    args=(self.panel, gateway, fields,
                          self.now))
                thread.start()
                threads.append(thread)
                time.sleep(0.02)
            for thread in threads:
                thread.join(10)
            # Wait for the winning probe's verdict.
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                row = self.gateway_row()
                if row["plain_probe_checked_at"]:
                    break
                time.sleep(0.05)
        # Exactly one probe ran: UDP + TCP legs, no control
        # legs, no duplicates from the other seven workers.
        self.assertEqual(
            sorted(exchanges),
            [("tcp", NODE_IP), ("udp", NODE_IP)], exchanges)
        row = self.gateway_row()
        self.assertTrue(row["plain_probe_checked_at"], dict(row))
        # Verdict + claim release landed atomically.
        self.assertEqual(row["plain_probe_claim_token"], "")
        self.assertEqual(row["plain_probe_claim_until"], 0)
        stored = master._plain_dns_probe_stored(row)
        self.assertTrue(stored["udp_ok"] and stored["tcp_ok"],
                        stored)

    def test_plain_claim_due_gate_and_release(self):
        started = int(time.time())
        token = master._claim_plain_probe(
            self.db_path, "gw46", started)
        self.assertTrue(token)
        # Live lease blocks a second claim.
        self.assertIsNone(master._claim_plain_probe(
            self.db_path, "gw46", started))
        master._release_plain_probe_claim(
            self.db_path, "gw46", token)
        # Fresh verdict: due gate blocks re-probe even with
        # the lease free (stale heartbeat row in another
        # worker must not duplicate the probe).
        conn = self.panel.db()
        try:
            conn.execute(
                "UPDATE gateways SET plain_probe_checked_at=? "
                "WHERE id='gw46'", (started,))
            conn.commit()
        finally:
            conn.close()
        self.assertIsNone(master._claim_plain_probe(
            self.db_path, "gw46", started))

    # -- reads never queue behind a busy writer --------------

    def test_read_pages_fast_while_writer_holds_lock(self):
        login(self.client)
        conn = self.panel.db()
        try:
            # Force the dashboard probe-host write to be due
            # and the session touch to be due: neither may
            # queue behind the held write lock.
            master.set_setting(
                conn, "panel_probe_host", "other.example.com")
            conn.execute(
                "UPDATE sessions SET last_seen=last_seen-3600")
            conn.commit()
        finally:
            conn.close()
        if hasattr(self.panel, "_probe_host_remembered"):
            del self.panel._probe_host_remembered
        with _LockHolder(self.db_path, 2.0):
            for path, want in (
                    ("/admin/dashboard", 200),
                    ("/sub/load-sub-token", 200),
                    ("/sub/no-such-token", 404),
                    ("/api/sub/no-such-token", 404),
                    ("/status", 200)):
                started = time.monotonic()
                resp = self.client.get(path)
                elapsed = time.monotonic() - started
                self.assertEqual(
                    resp["status"], want,
                    (path, resp["body"][:200]))
                self.assertLess(elapsed, 1.0, path)

    def test_periodic_claim_quiet_and_fast_under_lock(self):
        conn = self.panel.db()
        try:
            master.set_setting(
                conn, "last_periodic_check", self.now - 3600)
            conn.commit()
            with _LockHolder(self.db_path, None) as holder:
                started = time.monotonic()
                result = master.maybe_process_periodic(
                    self.panel, conn, interval=60)
                elapsed = time.monotonic() - started
                holder.release.set()
            self.assertIsNone(result)
            # Short background queue, not the 10s budget.
            self.assertLess(
                elapsed,
                master.BACKGROUND_BUSY_TIMEOUT_MS / 1000 + 1.5)
        finally:
            conn.close()

    # -- migration stamp revision ----------------------------

    def test_same_version_column_add_migrates_on_boot(self):
        # Simulate a live DB from before the plain-probe
        # claim columns: drop them and stamp it with the old
        # (pre-revision) stamp format.  The next boot must
        # migrate despite the unchanged panel version.
        conn = sqlite3.connect(self.db_path)
        try:
            for column in ("plain_probe_claim_token",
                           "plain_probe_claim_until",
                           "plain_probe_checked_at"):
                conn.execute(
                    "ALTER TABLE gateways DROP COLUMN %s"
                    % column)
            conn.execute(
                "INSERT INTO settings(key,value) "
                "VALUES('schema_stamp','old-stamp') "
                "ON CONFLICT(key) DO UPDATE "
                "SET value='old-stamp'")
            conn.commit()
        finally:
            conn.close()
        master.PanelApp(dict(self.panel.cfg))
        conn = self.panel.db()
        try:
            cols = {row[1] for row in conn.execute(
                "PRAGMA table_info(gateways)").fetchall()}
            self.assertTrue(
                {"plain_probe_claim_token",
                 "plain_probe_claim_until",
                 "plain_probe_checked_at"} <= cols, cols)
            self.assertTrue(master._schema_stamp_current(conn))
        finally:
            conn.close()
        # Recycle boot is read-only again (fast path): it
        # must not queue behind a held write lock.
        with _LockHolder(self.db_path, 2.0):
            started = time.monotonic()
            master.PanelApp(dict(self.panel.cfg))
            self.assertLess(time.monotonic() - started, 1.0)

    # -- real concurrent load: no 503 ------------------------

    def test_concurrent_heartbeat_periodic_probe_reads_no_503(self):
        login(self.client)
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
                for seq in range(1, 13):
                    record(client.post_json(
                        "/api/node/heartbeat",
                        self.heartbeat_payload(seq + n * 100),
                        headers={
                            "Authorization":
                                "Bearer load-cred"}))
                    time.sleep(0.01)
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        def periodic():
            while not stop.is_set():
                conn = self.panel.db(
                    busy_timeout_ms=(
                        master.BACKGROUND_BUSY_TIMEOUT_MS))
                try:
                    master.maybe_process_periodic(
                        self.panel, conn, interval=1)
                    conn.commit()
                except Exception as exc:  # noqa: BLE001
                    errors.append(exc)
                finally:
                    conn.close()
                time.sleep(0.05)

        def exchange(proto, ip, port, timeout=3.0):
            time.sleep(0.03)
            return "REFUSED"

        threads = (
            [threading.Thread(target=heartbeat, args=(n,))
             for n in range(3)]
            + [threading.Thread(target=periodic)])
        with mock.patch.object(
                master, "_plain_dns_exchange", exchange), \
                mock.patch.object(
                    master, "_external_transport_probe",
                    _external_ok):
            for thread in threads:
                thread.start()
            try:
                for _ in range(12):
                    for path in ("/admin/dashboard",
                                 "/sub/load-sub-token",
                                 "/status"):
                        started = time.monotonic()
                        resp = self.client.get(path)
                        elapsed = time.monotonic() - started
                        record(resp)
                        self.assertEqual(
                            resp["status"], 200,
                            (path, resp["body"][:200]))
                        self.assertLess(elapsed, 5.0, path)
            finally:
                stop.set()
                for thread in threads:
                    thread.join(30)
            # Let in-flight probe verdicts land, then prove
            # both probes actually ran under the load (the
            # load test must not pass by probing nothing).
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                row = self.gateway_row()
                if row["plain_probe_checked_at"] and \
                        row["external_probe_checked_at"]:
                    break
                time.sleep(0.1)
        self.assertEqual(errors, [])
        self.assertNotIn(503, statuses, statuses)
        self.assertGreaterEqual(len(statuses), 60)
        row = self.gateway_row()
        self.assertTrue(row["plain_probe_checked_at"],
                        dict(row))
        self.assertTrue(row["external_probe_checked_at"],
                        dict(row))
        # No claim lease is left dangling by either probe.
        self.assertEqual(row["plain_probe_claim_token"], "")
        self.assertEqual(row["external_probe_claim_token"], "")


if __name__ == "__main__":
    unittest.main()
