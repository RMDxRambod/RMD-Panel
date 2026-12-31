# -*- coding: utf-8 -*-
"""Round 67 regressions.

1. IPv6 registration reported success on an IPv4-only node
   and evicted the working IPv4; manual CGNAT was rejected
   while detected CGNAT was accepted.
2. An expired/disabled holder blocked a recycled CGNAT IP
   for every new buyer.
3. A prepare/download run record for the already-installed
   version kept the lock banner after a manual install, and
   fresh progress made a run immortal.
4. Special IPv6 ranges (NAT64/site-local) passed is_global
   in upstream/TLS-check paths.
"""
import ipaddress
import os
import sqlite3
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import app as panel  # noqa: E402


class RegistrableIPTest(unittest.TestCase):
    def test_ipv6_refused(self):
        addr = ipaddress.ip_address("2606:4700:4700::1111")
        self.assertFalse(panel.registrable_client_ip(addr))
        self.assertFalse(
            panel.registrable_client_ip(addr, manual=True))

    def test_manual_cgnat_accepted_like_detected(self):
        addr = ipaddress.ip_address("100.64.1.2")
        self.assertTrue(panel.registrable_client_ip(addr))
        self.assertTrue(
            panel.registrable_client_ip(addr, manual=True))

    def test_manual_private_refused(self):
        addr = ipaddress.ip_address("192.168.1.5")
        self.assertFalse(
            panel.registrable_client_ip(addr, manual=True))


class LiveHolderConflictTest(unittest.TestCase):
    def _conn(self, enabled, expires_at):
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        conn.execute(
            "CREATE TABLE nodes(id TEXT, gateway_id TEXT)")
        conn.execute(
            "CREATE TABLE node_users(id TEXT, node_id TEXT, "
            "registered_ip TEXT, enabled INTEGER, "
            "expires_at INTEGER)")
        conn.execute("INSERT INTO nodes VALUES('n1','g1')")
        conn.execute(
            "INSERT INTO node_users VALUES"
            "('u1','n1','100.64.1.2',?,?)",
            (enabled, expires_at))
        conn.commit()
        return conn

    def test_expired_holder_does_not_block(self):
        conn = self._conn(1, int(time.time()) - 10)
        self.assertIsNone(panel.registered_ip_conflict(
            conn, "g1", ["100.64.1.2"], "u2"))

    def test_disabled_holder_does_not_block(self):
        conn = self._conn(0, None)
        self.assertIsNone(panel.registered_ip_conflict(
            conn, "g1", ["100.64.1.2"], "u2"))

    def test_live_holder_blocks(self):
        conn = self._conn(1, int(time.time()) + 10000)
        self.assertEqual(
            panel.registered_ip_conflict(
                conn, "g1", ["100.64.1.2"], "u2"),
            "100.64.1.2")


class UpdateBannerTest(unittest.TestCase):
    def test_superseded_target(self):
        self.assertTrue(panel._update_target_superseded(
            panel.PANEL_VERSION, "prepare"))
        self.assertTrue(panel._update_target_superseded(
            "0.0.1", "download"))
        self.assertFalse(panel._update_target_superseded(
            "99.0.0", "prepare"))
        self.assertFalse(panel._update_target_superseded(
            panel.PANEL_VERSION, "health"))

    def test_absolute_phase_cap(self):
        now = time.time()
        # Fresh progress, phase started 10h ago: dead.
        self.assertFalse(panel._update_run_provably_live(
            "prepare", now - 36000, now, 120, now=now,
            phase_started_wall=now - 36000))
        self.assertTrue(panel._update_run_provably_live(
            "prepare", now - 60, now, 120, now=now,
            phase_started_wall=now - 60))


class SpecialRangeTest(unittest.TestCase):
    def test_upstream_rejects_special_ipv6(self):
        for raw in ("fec0::1", "64:ff9b::7f00:1",
                    "2001:20::1", "5f00::1"):
            out, err = panel.parse_upstream_list(raw)
            self.assertIsNone(out, raw)
            self.assertTrue(err, raw)

    def test_upstream_accepts_public(self):
        out, err = panel.parse_upstream_list("1.1.1.1")
        self.assertEqual(out, ["1.1.1.1:53"])
        self.assertEqual(err, "")


if __name__ == "__main__":
    unittest.main()
