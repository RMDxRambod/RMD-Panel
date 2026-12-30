# -*- coding: utf-8 -*-
"""Round 33: 503 on register-ip, popup close, DoT probe
classification, update-check fallback, tenant IP delivery."""
import os
import socket
import sqlite3
import sys
import threading
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_sub_register_ip_live_fix import (  # noqa: E402
    CLIENT_IP, NODE_IP, TOKEN, SubscriptionLivePathTest)


class PopupCloseTest(unittest.TestCase):
    def test_close_rule_beats_inline_display(self):
        html = panel._sub_popup_html(
            False, "x-notice", "t", "<p>b</p>", ok=True)
        self.assertIn("display:none!important", html)

    def test_sample_preview_popup_still_closable(self):
        req = types.SimpleNamespace(lang="fa", ip=CLIENT_IP)
        user = {"registered_ip": "203.0.113.1",
                "max_clients": 1, "reg_password_hash": "x"}
        html = panel.register_ip_form_html(
            req, "sample", CLIENT_IP, message="done", ok=True,
            user=user, sample=True, no_password=True)
        self.assertNotIn("sub-popup-toggle\" disabled", html)
        self.assertNotIn('disabled style="position:absolute', html)


class RegisterIpBusy503Test(SubscriptionLivePathTest):
    def test_register_ip_survives_transient_write_lock(self):
        # Hold the write lock ~1.2s: the old single attempt
        # with a capped queue 503'd; the idempotent replay
        # must land after the writer commits.
        acquired = threading.Event()

        def hold():
            conn = sqlite3.connect(self.client.db_path,
                                   timeout=10)
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "INSERT INTO settings(key,value) "
                    "VALUES('lock33','1') ON CONFLICT(key) "
                    "DO UPDATE SET value='1'")
                acquired.set()
                time.sleep(1.2)
                conn.commit()
            finally:
                conn.close()

        t = threading.Thread(target=hold, daemon=True)
        t.start()
        self.assertTrue(acquired.wait(5))
        old = panel.DB_BUSY_TIMEOUT_MS
        panel.DB_BUSY_TIMEOUT_MS = 300
        try:
            resp = self.post_register({"ip_action": "register"})
        finally:
            panel.DB_BUSY_TIMEOUT_MS = old
        t.join(5)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        self.assertIn(CLIENT_IP, self.registered())


class ProbeClassification33Test(unittest.TestCase):
    def _probe(self, gai, connect, **kw):
        calls = []

        def fake_connect(address, timeout=None):
            calls.append(address)
            return connect(address)

        with mock.patch("socket.getaddrinfo",
                        side_effect=gai), \
                mock.patch("socket.create_connection",
                           side_effect=fake_connect):
            out = panel._external_transport_probe(
                "dns.example.com", kw.pop("doh_port", 0),
                kw.pop("dot_port", 853), **kw)
        return out, calls

    def test_control_gaierror_is_inconclusive(self):
        def gai(name, *a, **k):
            if name == "dns.google":
                raise socket.gaierror(-2, "nope")
            return [(socket.AF_INET, socket.SOCK_STREAM, 6,
                     "", ("8.8.8.8", 0))]

        out, _ = self._probe(
            gai, lambda a: (_ for _ in ()).throw(
                ConnectionRefusedError(111, "refused")))
        self.assertTrue(out["dot_inconclusive"], out)

    def test_node_gaierror_with_fallback_dials_fallback(self):
        def gai(name, *a, **k):
            raise socket.gaierror(-2, "nope")

        out, calls = self._probe(
            gai, lambda a: (_ for _ in ()).throw(
                ConnectionRefusedError(111, "refused")),
            fallback_ip="8.8.8.8")
        self.assertIn(("8.8.8.8", 853), calls)
        self.assertIn("panel resolver failed", out["dot_error"])


class UpdateCheckFallbackTest(unittest.TestCase):
    def test_api_rate_limit_falls_back_to_version_asset(self):
        def opener(url):
            if "api.github.com" in url:
                raise OSError("403 rate limited")
            import io, json
            return io.BytesIO(json.dumps(
                {"version": "9.9.9"}).encode())

        # BytesIO lacks context manager protocol used with
        # `with`; wrap it.
        class CM:
            def __init__(self, data):
                self.data = data

            def __enter__(self):
                import io
                return io.BytesIO(self.data)

            def __exit__(self, *a):
                return False

        def opener2(url):
            if "api.github.com" in url:
                raise OSError("403 rate limited")
            if url.endswith("SHA256SUMS.txt"):
                # Round 52: a newer version without its
                # checksum is a failed check, so the direct
                # leg must serve sums too.
                return CM(("%s  %s\n" % (
                    "a" * 64, panel.PANEL_ZIP_ASSET)).encode())
            return CM(b'{"version": "9.9.9"}')

        found = panel.fetch_panel_update(opener=opener2)
        self.assertIsNotNone(found)
        self.assertEqual(found["version"], "9.9.9")
        self.assertTrue(found["available"])


class TenantDelivery33Test(SubscriptionLivePathTest):
    def test_tenant_carries_registered_ips_and_no_password(self):
        self.execute(
            "UPDATE nodes SET registered_user_ips=? "
            "WHERE id='node1'", ('["203.0.113.9"]',))
        conn = self.conn()
        try:
            gw = conn.execute(
                "SELECT * FROM gateways WHERE id='gw1'"
            ).fetchone()
            cfg = panel.gateway_config(conn, gw)
        finally:
            conn.close()
        tenant = cfg["tenants"][0]
        self.assertEqual(tenant["registered_user_ips"],
                         ["203.0.113.9"])
        self.assertTrue(tenant["ip_register_no_password"])

    def test_newest_ip_wins_over_cap(self):
        self.execute(
            "UPDATE node_users SET max_clients=2, "
            "registered_ip='203.0.113.1,203.0.113.2,"
            "203.0.113.3' WHERE id='u1'")
        conn = self.conn()
        try:
            gw = conn.execute(
                "SELECT * FROM gateways WHERE id='gw1'"
            ).fetchone()
            cfg = panel.gateway_config(conn, gw)
        finally:
            conn.close()
        ips = cfg["tenants"][0]["clients"][0]["allowed_ips"]
        self.assertEqual(ips, ["203.0.113.2", "203.0.113.3"])

    def test_gateway_dns_pair_disabled_and_hostname(self):
        self.assertEqual(panel.gateway_dns_pair(
            {"server_ip": NODE_IP, "enabled": 0,
             "approval_status": "approved"}), ("", ""))
        self.assertEqual(panel.gateway_dns_pair(
            {"server_ip": "", "guide_primary": "dns.x.com",
             "enabled": 1, "approval_status": "approved"}),
            ("", ""))


if __name__ == "__main__":
    unittest.main()


class ShortRegPasswordTest(unittest.TestCase):
    def test_reg_password_is_8_readable_chars(self):
        import inspect
        src = inspect.getsource(panel.ensure_user_reg_password)
        self.assertIn("range(8)", src)
        src2 = inspect.getsource(
            panel.regenerate_user_reg_password)
        self.assertIn("range(8)", src2)
