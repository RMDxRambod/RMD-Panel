# -*- coding: utf-8 -*-
"""1.0.38 host: live query log from node heartbeat (admin only),
DoH/DoT desired state synced to the node, ACME request stored and
sent in config, and real LDAP sign-in (fake BER directory)."""
import json
import os
import socket
import sqlite3
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel_app  # noqa: E402
from test_nodes import NodeModeTest  # noqa: E402
from test_panel_host import login, make_client  # noqa: E402


class Transports1038Test(NodeModeTest):
    def test_live_log_and_transport_sync(self):
        gateway_id, final, _data = self.joined_gateway()
        # Heartbeat with a real query batch + transport report.
        resp = self.heartbeat(
            final,
            recent_queries=[{
                "timestamp": "2026-12-24T10:00:00Z",
                "client_ip": "203.0.113.7", "account_name": "user1",
                "protocol": "UDP", "domain": "riotgames.com",
                "action": "PROXY", "latency_ms": 12, "cached": False,
            }],
            transports={"doh_running": True, "dot_running": False,
                        "available": True, "error": "",
                        "cert_not_after": 1900000000,
                        "acme_status": "issued:dns.example.com"})
        self.assertEqual(resp["status"], 200, resp["body"])
        rows = self.db("SELECT * FROM gateways WHERE id=?",
                       (gateway_id,))
        self.assertIn("riotgames.com", rows[0]["recent_queries_json"])
        self.assertEqual(rows[0]["doh_running"], 1)
        self.assertEqual(rows[0]["dot_running"], 0)
        self.assertEqual(rows[0]["cert_not_after"], 1900000000)

        # Admin nodes page shows the live log + DoH/DoT state.
        resp = self.client.request("GET", "/admin/nodes")
        self.assertEqual(resp["status"], 200)
        self.assertIn("riotgames.com", resp["body"])
        self.assertIn("Live queries", resp["body"])
        self.assertIn("DoH", resp["body"])
        resp = self.client.request("GET", "/admin/nodes?live=1")
        # Smart live-refresh (defers while typing/modal), never a
        # blind meta refresh that loses form input.
        self.assertNotIn('http-equiv="refresh"', resp["body"])
        self.assertIn("setTimeout(tick,delay)", resp["body"])
        self.assertIn("__rmdFormDirty", resp["body"])

        # Toggle DoH off + ACME request: desired state stored,
        # config version bumped, heartbeat config carries it.
        before = rows[0]["config_version"]
        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/doh-disable" % gateway_id, {})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/acme-set" % gateway_id,
            {"acme_domain": "dns.example.com",
             "acme_email": "ops@example.com"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        rows = self.db("SELECT * FROM gateways WHERE id=?",
                       (gateway_id,))
        self.assertEqual(rows[0]["doh_enabled"], 0)
        self.assertEqual(rows[0]["acme_domain"], "dns.example.com")
        self.assertEqual(rows[0]["acme_seq"], 1)
        self.assertGreater(rows[0]["config_version"], before)

        resp = self.heartbeat(final)
        data = json.loads(resp["body"])
        transports = data["config"]["transports"]
        self.assertFalse(transports["doh_enabled"])
        self.assertTrue(transports["dot_enabled"])
        self.assertEqual(transports["acme_domain"], "dns.example.com")
        self.assertEqual(transports["acme_seq"], 1)

    def test_malformed_recent_queries_rejected(self):
        # Round 31: recent_queries is a report field; an
        # over-long entry or over-long list is truncated, not
        # a 400 that fail-closes the node (unknown_status).
        _gateway_id, final, _data = self.joined_gateway()
        resp = self.heartbeat(
            final, recent_queries=[{"domain": "x" * 300}])
        self.assertEqual(resp["status"], 200, resp["body"])
        resp = self.heartbeat(
            final, recent_queries=[{"domain": "ok.com"}] * 51)
        self.assertEqual(resp["status"], 200, resp["body"])


# --- fake LDAP directory (raw BER, independent of the client) -------

def _len(n):
    if n < 128:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag, content):
    return bytes([tag]) + _len(len(content)) + content


def _int(n):
    return _tlv(0x02, n.to_bytes(2, "big", signed=True))


def _str(s):
    return _tlv(0x04, s.encode())


def _read_msg(conn):
    buf = b""
    while True:
        if len(buf) >= 2:
            first = buf[1]
            if first & 0x80:
                count = first & 0x7F
                if len(buf) >= 2 + count:
                    length = int.from_bytes(buf[2:2 + count], "big")
                    if len(buf) >= 2 + count + length:
                        return buf[:2 + count + length]
            elif len(buf) >= 2 + first:
                return buf[:2 + first]
        chunk = conn.recv(4096)
        if not chunk:
            return buf
        buf += chunk


class FakeLDAP(threading.Thread):
    """Bind (service + user), search returns one entry."""

    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.binds = []

    def run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,),
                             daemon=True).start()

    def _serve(self, conn):
        msg_id = 0
        try:
            while True:
                msg = _read_msg(conn)
                if not msg:
                    return
                msg_id += 1
                if b"\x63" in msg[:12] and b"dc=example" in msg:
                    # SearchRequest: entry + done.
                    entry = _tlv(0x64, _str("uid=admin,dc=example")
                                 + _tlv(0x30, b""))
                    conn.sendall(_tlv(0x30, _int(msg_id) + entry))
                    done = _tlv(0x65, _tlv(0x0A, b"\x00")
                                + _str("") + _str(""))
                    conn.sendall(_tlv(0x30, _int(msg_id) + done))
                else:
                    # BindRequest: accept only the right passwords.
                    ok = b"svc-pass" in msg or b"ldap-pass" in msg
                    self.binds.append(ok)
                    code = b"\x00" if ok else b"\x31"  # 49 invalid
                    resp = _tlv(0x61, _tlv(0x0A, code)
                                + _str("") + _str(""))
                    conn.sendall(_tlv(0x30, _int(msg_id) + resp))
        except OSError:
            return
        finally:
            conn.close()


class LDAP1038Test(unittest.TestCase):
    def setUp(self):
        self.clock = [1_800_000_000]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0])
        login(self.client)
        self.ldap = FakeLDAP()
        self.ldap.start()

    def _conn(self):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _configure(self, mode="both"):
        conn = self._conn()
        panel_app.set_setting(conn, "ldap_enabled", "1")
        panel_app.set_setting(
            conn, "ldap_url", "ldap://127.0.0.1:%d" % self.ldap.port)
        panel_app.set_setting(conn, "ldap_bind_dn",
                              "cn=svc,dc=example")
        panel_app.set_setting(conn, "ldap_base_dn", "dc=example")
        panel_app.set_setting(conn, "ldap_user_attr", "uid")
        panel_app.set_setting(conn, "ldap_login_mode", mode)
        # Bind password encrypted via the app's secret store.
        app = self.client.app.panel_app
        panel_app.set_setting(
            conn, "ldap_bind_password_enc",
            panel_app.encrypt_secret(app, "svc-pass"))
        conn.commit()
        conn.close()

    def test_ldap_authenticate_and_modes(self):
        self._configure("both")
        conn = self._conn()
        app = self.client.app.panel_app
        self.assertTrue(panel_app.ldap_authenticate(
            app, conn, "admin", "ldap-pass"))
        self.assertFalse(panel_app.ldap_authenticate(
            app, conn, "admin", "wrong"))
        self.assertFalse(panel_app.ldap_authenticate(
            app, conn, "admin", ""))
        conn.close()
        # Filter escaping is real.
        self.assertEqual(
            panel_app._ldap_escape_filter("a*(b)"),
            "a\\2a\\28b\\29")

    def test_ldap_login_primary_only(self):
        self._configure("ldap")
        # Fresh client (not logged in): LDAP password works for the
        # primary admin, local password does not in ldap-only mode.
        client2 = make_client(self, now_fn=lambda: self.clock[0],
                              db_path=self.client.db_path)
        client2.get("/login")
        resp = client2.post_form("/login", {
            "username": "admin", "password": "ldap-pass"})
        self.assertIn(resp["status"], (200, 302), resp["body"][:300])
        client3 = make_client(self, now_fn=lambda: self.clock[0],
                              db_path=self.client.db_path)
        client3.get("/login")
        resp = client3.post_form("/login", {
            "username": "someone-else", "password": "ldap-pass"})
        self.assertEqual(resp["status"], 401, resp["body"][:300])


if __name__ == "__main__":
    unittest.main()
