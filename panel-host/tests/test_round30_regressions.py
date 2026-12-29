# -*- coding: utf-8 -*-
"""Round 30 host regressions.

1. Trickle/resolve bounds in the panel-side external probe:
   getaddrinfo has no timeout and a socket timeout is only an
   inactivity window, so a slow resolver or a peer trickling
   handshake/header/body bytes just inside every window used
   to hold the probe worker far past the 8s leg budget. The
   leg deadline is now absolute (bounded resolve thread,
   capped address list, watchdog shutdown at the deadline).
2. Cross-worker single-flight: the external probe is claimed
   atomically in the DB (lease token + expiry on the gateway
   row) before any network probe, so several cPanel workers
   cannot probe concurrently or race verdict writes; the
   verdict write itself is token-guarded.
"""
import os
import socket
import sqlite3
import struct
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_panel_host import login, make_client  # noqa: E402

NOW = 1_800_000_000
CERT_OK = 1_900_000_000
HOSTNAME = "dns.node.example.com"
OVERRIDE = "https://doh.manual.example.net:9443/custom/path"


def _addrinfo(*ips):
    return [(socket.AF_INET6 if ":" in ip else socket.AF_INET,
             socket.SOCK_STREAM, socket.IPPROTO_TCP, "",
             (ip, 0)) for ip in ips]


class _PlainCtx:
    """TLS context double: the socketpair IS the transport."""

    def set_alpn_protocols(self, protos):
        pass

    def wrap_socket(self, raw, server_hostname=None):
        return raw


class TrickleProbeTest(unittest.TestCase):
    def _trickle_probe(self, server_fn, doh_port=0, dot_port=853,
                       leg=0.6):
        """Run one probe leg against a trickling socketpair peer."""
        client_sock, server_sock = socket.socketpair()
        stop = threading.Event()

        def serve():
            try:
                server_fn(server_sock, stop)
            except OSError:
                pass
            finally:
                try:
                    server_sock.close()
                except OSError:
                    pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()

        def fake_getaddrinfo(name, *args, **kw):
            return _addrinfo("8.8.8.8")

        def fake_connect(address, timeout=None):
            return client_sock

        started = time.monotonic()
        try:
            with mock.patch.object(
                    panel, "_EXTERNAL_PROBE_LEG_SECONDS", leg), \
                    mock.patch("socket.getaddrinfo",
                               side_effect=fake_getaddrinfo), \
                    mock.patch("socket.create_connection",
                               side_effect=fake_connect), \
                    mock.patch("ssl.create_default_context",
                               return_value=_PlainCtx()):
                out = panel._external_transport_probe(
                    HOSTNAME, doh_port, dot_port)
        finally:
            elapsed = time.monotonic() - started
            stop.set()
            try:
                client_sock.close()
            except OSError:
                pass
            thread.join(2)
        return out, elapsed

    def test_dot_body_trickle_bounded_by_leg_deadline(self):
        def serve(sock, stop):
            # Declares a 100-byte answer, then one byte per
            # 150ms: every recv is well inside the socket
            # inactivity timeout, so only an absolute deadline
            # can cut this off.
            sock.sendall(struct.pack("!H", 100) + b"\x12\x34")
            while not stop.is_set():
                sock.sendall(b"\x00")
                stop.wait(0.15)

        out, elapsed = self._trickle_probe(serve)
        self.assertLess(elapsed, 2.0, out)
        self.assertFalse(out["dot_ok"], out)
        self.assertIn("deadline exceeded", out["dot_error"])
        # Deadline: network-class for hysteresis, never
        # inconclusive (round 29 rule kept).
        self.assertTrue(out["dot_network"], out)
        self.assertFalse(out["dot_inconclusive"], out)

    def test_doh_body_trickle_bounded_by_leg_deadline(self):
        def serve(sock, stop):
            sock.sendall(
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/dns-message\r\n"
                b"Content-Length: 100\r\n\r\n\x12\x34")
            while not stop.is_set():
                sock.sendall(b"\x00")
                stop.wait(0.15)

        out, elapsed = self._trickle_probe(
            serve, doh_port=8443, dot_port=0)
        self.assertLess(elapsed, 2.0, out)
        self.assertFalse(out["doh_ok"], out)
        self.assertIn("deadline exceeded", out["doh_error"])
        self.assertTrue(out["doh_network"], out)
        self.assertFalse(out["doh_inconclusive"], out)

    def test_doh_header_trickle_bounded_by_leg_deadline(self):
        def serve(sock, stop):
            sock.sendall(b"HTTP/1.1 200 OK\r\nX-Trickle: ")
            while not stop.is_set():
                sock.sendall(b"a")
                stop.wait(0.15)

        out, elapsed = self._trickle_probe(
            serve, doh_port=8443, dot_port=0)
        self.assertLess(elapsed, 2.0, out)
        self.assertFalse(out["doh_ok"], out)
        self.assertIn("deadline exceeded", out["doh_error"])

    def test_handshake_trickle_bounded_by_leg_deadline(self):
        class HandshakeCtx(_PlainCtx):
            def wrap_socket(self, raw, server_hostname=None):
                # Simulate a TLS handshake whose peer trickles
                # records: recv keeps succeeding, so the
                # inactivity timeout never fires.
                while True:
                    chunk = raw.recv(1)
                    if not chunk:
                        raise OSError("handshake eof")

        client_sock, server_sock = socket.socketpair()
        stop = threading.Event()

        def serve():
            try:
                while not stop.is_set():
                    server_sock.sendall(b"\x16")
                    stop.wait(0.15)
            except OSError:
                pass
            finally:
                server_sock.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        started = time.monotonic()
        try:
            with mock.patch.object(
                    panel, "_EXTERNAL_PROBE_LEG_SECONDS", 0.6), \
                    mock.patch(
                        "socket.getaddrinfo",
                        side_effect=lambda *a, **k:
                        _addrinfo("8.8.8.8")), \
                    mock.patch(
                        "socket.create_connection",
                        side_effect=lambda *a, **k: client_sock), \
                    mock.patch("ssl.create_default_context",
                               return_value=HandshakeCtx()):
                out = panel._external_transport_probe(
                    HOSTNAME, 0, 853)
        finally:
            elapsed = time.monotonic() - started
            stop.set()
            client_sock.close()
            thread.join(2)
        self.assertLess(elapsed, 2.0, out)
        self.assertIn("deadline exceeded", out["dot_error"])
        self.assertTrue(out["dot_network"], out)
        self.assertFalse(out["dot_inconclusive"], out)

    def test_resolve_hang_bounded_by_leg_deadline(self):
        def slow_getaddrinfo(name, *args, **kw):
            time.sleep(1.2)
            return _addrinfo("8.8.8.8")

        calls = []
        started = time.monotonic()
        with mock.patch.object(
                panel, "_EXTERNAL_PROBE_LEG_SECONDS", 0.4), \
                mock.patch("socket.getaddrinfo",
                           side_effect=slow_getaddrinfo), \
                mock.patch(
                    "socket.create_connection",
                    side_effect=lambda *a, **k: calls.append(a)):
            out = panel._external_transport_probe(
                HOSTNAME, 0, 853)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 1.0, out)
        self.assertEqual(calls, [])
        self.assertIn("deadline exceeded", out["dot_error"])
        self.assertTrue(out["dot_network"], out)
        self.assertFalse(out["dot_inconclusive"], out)
        # Let the abandoned resolver thread finish and release
        # its slot before other tests run.
        time.sleep(1.0)

    def test_resolve_slots_exhausted_fails_fast(self):
        slots = panel._EXTERNAL_PROBE_RESOLVE_SLOTS
        # Round 46: at least 12 slots (five rescue providers
        # resolve in parallel); exhaust every one of them.
        acquired = []
        while slots.acquire(blocking=False):
            acquired.append(True)
        self.assertGreaterEqual(len(acquired), 12)
        try:
            started = time.monotonic()
            with mock.patch(
                    "socket.getaddrinfo",
                    side_effect=lambda *a, **k:
                    _addrinfo("8.8.8.8")):
                out = panel._external_transport_probe(
                    HOSTNAME, 0, 853)
            self.assertLess(time.monotonic() - started, 1.0, out)
            self.assertIn("deadline exceeded", out["dot_error"])
        finally:
            for _ in acquired:
                slots.release()

    def test_resolve_result_count_capped(self):
        ips = tuple("11.%d.%d.1" % (i // 256, i % 256)
                    for i in range(300))
        calls = []
        with mock.patch(
                "socket.getaddrinfo",
                side_effect=lambda *a, **k: _addrinfo(*ips)), \
                mock.patch(
                    "socket.create_connection",
                    side_effect=lambda *a, **k: calls.append(a)):
            out = panel._external_transport_probe(
                HOSTNAME, 0, 853)
        self.assertEqual(calls, [])
        self.assertIn("too many addresses", out["dot_error"])
        # A definite failure, not a network/hysteresis one.
        self.assertFalse(out["dot_network"], out)
        self.assertFalse(out["dot_inconclusive"], out)

    def test_dialled_addresses_capped_at_eight(self):
        ips = tuple("11.0.0.%d" % i for i in range(1, 21))
        calls = []

        def fake_connect(address, timeout=None):
            calls.append(address)
            raise ConnectionRefusedError(111, "refused")

        with mock.patch(
                "socket.getaddrinfo",
                side_effect=lambda *a, **k: _addrinfo(*ips)), \
                mock.patch("socket.create_connection",
                           side_effect=fake_connect):
            out = panel._external_transport_probe(
                HOSTNAME, 0, 8853)
        self.assertEqual(len(calls), 8, calls)
        # Round 48: every candidate refused on a custom port
        # is a definite not-ready, not inconclusive.
        self.assertFalse(out["dot_inconclusive"], out)
        self.assertTrue(out["dot_network"], out)


class ClaimPanelTest(unittest.TestCase):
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

    def execute(self, sql, params=()):
        conn = self.conn()
        try:
            conn.execute(sql, params)
            conn.commit()
        finally:
            conn.close()

    def row(self, gid="gw1"):
        conn = self.conn()
        try:
            return dict(conn.execute(
                "SELECT * FROM gateways WHERE id=?",
                (gid,)).fetchone())
        finally:
            conn.close()

    def seed_gateway(self, gid="gw1", **overrides):
        values = {
            "name": gid, "server_ip": "203.0.113.5",
            "owner_reseller_id": "",
            "acme_domain": HOSTNAME,
            "acme_email": "ops@example.com",
            "acme_status": "issued:" + HOSTNAME,
            "cert_not_after": CERT_OK,
            "doh_enabled": 1, "dot_enabled": 1,
            "doh_running": 1, "dot_running": 1,
            "transports_hostname": HOSTNAME,
            "doh_port": 8443, "dot_port": 853,
            "external_doh_probe_ok": 1,
            "external_dot_probe_ok": 1,
            "external_probe_checked_at": 0,
            "enabled": 1, "approval_status": "approved",
        }
        values.update(overrides)
        cols = ",".join(values)
        marks = ",".join("?" for _ in values)
        self.execute(
            "INSERT INTO gateways(id,%s,created_at,updated_at) "
            "VALUES(?,%s,?,?)" % (cols, marks),
            (gid, *values.values(), NOW, NOW))

    def snapshot(self, **overrides):
        snap = {
            "host": HOSTNAME, "doh_port": 8443, "dot_port": 853,
            "doh_enabled": 1, "dot_enabled": 1,
            "cert_not_after": CERT_OK, "enabled": 1,
            "approval_status": "approved",
            "acme_domain": HOSTNAME, "override_url": "",
            "transports_due": True,
        }
        snap.update(overrides)
        return snap

    def claim(self, snap=None, started_at=None):
        return panel._claim_external_probe(
            self.client.db_path, "gw1",
            snap or self.snapshot(),
            int(time.time()) if started_at is None
            else started_at)

    def test_claim_columns_migrated_and_token_not_in_plain_backup(
            self):
        self.seed_gateway()
        row = self.row()
        self.assertIn("external_probe_claim_token", row)
        self.assertIn("external_probe_claim_until", row)
        self.assertIn(
            "external_probe_claim_token",
            panel.BACKUP_SECRET_COLUMNS["gateways"])

    def test_claim_single_winner_under_concurrency(self):
        self.seed_gateway()
        started_at = int(time.time())
        barrier = threading.Barrier(8)
        tokens = []
        lock = threading.Lock()

        def contend():
            barrier.wait(5)
            token = self.claim(started_at=started_at)
            with lock:
                tokens.append(token)

        threads = [threading.Thread(target=contend)
                   for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        winners = [t for t in tokens if t]
        self.assertEqual(len(tokens), 8, tokens)
        self.assertEqual(len(winners), 1, tokens)
        row = self.row()
        self.assertEqual(
            row["external_probe_claim_token"], winners[0], row)
        self.assertGreater(
            row["external_probe_claim_until"], int(time.time()),
            row)

    def test_claim_lease_release_and_expiry(self):
        self.seed_gateway()
        token = self.claim()
        self.assertTrue(token)
        # A live lease blocks every other worker.
        self.assertIsNone(self.claim())
        # Releasing with someone else's token is a no-op.
        panel._release_external_probe_claim(
            self.client.db_path, "gw1", "not-the-holder")
        self.assertIsNone(self.claim())
        # The holder releases: the next claim succeeds.
        panel._release_external_probe_claim(
            self.client.db_path, "gw1", token)
        token2 = self.claim()
        self.assertTrue(token2)
        self.assertNotEqual(token2, token)
        # A crashed holder's expired lease is taken over.
        self.execute(
            "UPDATE gateways SET external_probe_claim_until=? "
            "WHERE id='gw1'", (int(time.time()) - 1,))
        token3 = self.claim()
        self.assertTrue(token3)
        self.assertNotEqual(token3, token2)

    def test_claim_due_rechecked_against_db(self):
        started_at = int(time.time())
        # Another worker's verdict landed 10s before this
        # worker's decision: no lease is held, but the probe
        # is no longer due and must not re-run.
        self.seed_gateway(
            external_probe_checked_at=started_at - 10)
        self.assertIsNone(self.claim(started_at=started_at))
        # Genuinely old verdict: claim succeeds.
        self.execute(
            "UPDATE gateways SET external_probe_checked_at=? "
            "WHERE id='gw1'", (started_at - 61,))
        self.assertTrue(self.claim(started_at=started_at))

    def test_claim_override_due_rechecked_against_db(self):
        started_at = int(time.time())
        self.seed_gateway(
            guide_doh_url=OVERRIDE,
            doh_override_probe_ok=1,
            doh_override_checked_at=started_at - 10,
            doh_override_url=OVERRIDE)
        snap = self.snapshot(transports_due=False,
                             override_url=OVERRIDE)
        self.assertIsNone(
            self.claim(snap, started_at=started_at))
        # A different override URL is due immediately.
        other = OVERRIDE + "2"
        snap = self.snapshot(transports_due=False,
                             override_url=other)
        self.assertTrue(self.claim(snap, started_at=started_at))

    def test_claim_mixed_snapshot_needs_every_leg_due(self):
        started_at = int(time.time())
        # Transports verdict just landed (another worker),
        # override leg genuinely due: the mixed snapshot must
        # not sneak a duplicate transports probe through the
        # override clause.
        self.seed_gateway(
            guide_doh_url=OVERRIDE,
            external_probe_checked_at=started_at - 10,
            doh_override_checked_at=0,
            doh_override_url="")
        snap = self.snapshot(override_url=OVERRIDE)
        self.assertIsNone(
            self.claim(snap, started_at=started_at))
        # Both legs due in the DB: claim succeeds.
        self.execute(
            "UPDATE gateways SET external_probe_checked_at=? "
            "WHERE id='gw1'", (started_at - 61,))
        self.assertTrue(self.claim(snap, started_at=started_at))

    def test_verdict_write_requires_claim_token(self):
        self.seed_gateway(
            external_probe_claim_token="mine",
            external_probe_claim_until=int(time.time()) + 60)
        result = {
            "dot_ok": False, "doh_ok": False,
            "dot_error": "external DoT %s:853: refused"
            % HOSTNAME,
            "doh_error": "external DoH %s:8443: refused"
            % HOSTNAME,
            "dot_inconclusive": False,
            "doh_inconclusive": False,
            "dot_network": False, "doh_network": False,
            "dot_skipped": False, "doh_skipped": False,
            "override_skipped": True}
        started_at = int(time.time())
        # A stale holder (lease lost) cannot overwrite.
        conn = self.conn()
        try:
            panel._write_external_probe_verdict(
                conn, "gw1", self.snapshot(), result, started_at,
                claim_token="stale-holder")
            conn.commit()
        finally:
            conn.close()
        row = self.row()
        self.assertEqual(row["external_dot_probe_ok"], 1, row)
        self.assertEqual(row["external_probe_checked_at"], 0, row)
        self.assertEqual(
            row["external_probe_claim_token"], "mine", row)
        # The real holder writes and releases in one commit.
        conn = self.conn()
        try:
            panel._write_external_probe_verdict(
                conn, "gw1", self.snapshot(), result, started_at,
                claim_token="mine")
            conn.commit()
        finally:
            conn.close()
        row = self.row()
        self.assertEqual(row["external_dot_probe_ok"], 0, row)
        self.assertGreater(row["external_probe_checked_at"], 0,
                           row)
        self.assertEqual(row["external_probe_claim_token"], "",
                         row)
        self.assertEqual(row["external_probe_claim_until"], 0,
                         row)

    def _gateway_row(self):
        conn = self.conn()
        try:
            return conn.execute(
                "SELECT * FROM gateways WHERE id='gw1'"
            ).fetchone()
        finally:
            conn.close()

    def _wait_in_flight_empty(self):
        deadline = time.time() + 10
        while panel._EXTERNAL_PROBE_IN_FLIGHT \
                and time.time() < deadline:
            time.sleep(0.05)
        self.assertFalse(panel._EXTERNAL_PROBE_IN_FLIGHT)

    def test_maybe_probe_blocked_by_other_worker_lease(self):
        self.seed_gateway(
            external_probe_claim_token="other-worker",
            external_probe_claim_until=int(time.time()) + 600)
        fields = {"transports": {"hostname": HOSTNAME,
                                 "cert_not_after": CERT_OK},
                  "doh_port": 8443, "dot_port": 853}
        calls = []

        def fake_probe(host, doh_port, dot_port,
                       override_url="", fallback_ip="", proven_ips=None):
            calls.append((host, doh_port, dot_port))
            return {"dot_ok": True, "doh_ok": True,
                    "dot_error": "", "doh_error": "",
                    "dot_inconclusive": False,
                    "doh_inconclusive": False,
                    "dot_network": False, "doh_network": False,
                    "dot_skipped": False, "doh_skipped": False,
                    "override_skipped": True}

        with mock.patch.object(panel, "_external_transport_probe",
                               side_effect=fake_probe):
            panel._maybe_external_transport_probe(
                self.panel, self._gateway_row(), fields,
                int(time.time()))
            self._wait_in_flight_empty()
            # The other worker's lease blocks the probe
            # entirely: no network probe, verdict untouched,
            # lease untouched.
            self.assertEqual(calls, [])
            row = self.row()
            self.assertEqual(
                row["external_probe_checked_at"], 0, row)
            self.assertEqual(
                row["external_probe_claim_token"],
                "other-worker", row)
            # Once that lease expires, the next heartbeat
            # claims, probes, writes and releases.
            self.execute(
                "UPDATE gateways SET "
                "external_probe_claim_until=? WHERE id='gw1'",
                (int(time.time()) - 1,))
            panel._maybe_external_transport_probe(
                self.panel, self._gateway_row(), fields,
                int(time.time()))
            self._wait_in_flight_empty()
        self.assertEqual(len(calls), 1, calls)
        row = self.row()
        self.assertGreater(row["external_probe_checked_at"], 0,
                           row)
        self.assertEqual(row["external_dot_probe_ok"], 1, row)
        self.assertEqual(row["external_probe_claim_token"], "",
                         row)
        self.assertEqual(row["external_probe_claim_until"], 0,
                         row)


if __name__ == "__main__":
    unittest.main()
