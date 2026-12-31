# -*- coding: utf-8 -*-
"""Round 66 regressions (live 1.2.16 findings).

1. A stale/foreign cached zip_url (rashedi-2006/RMD-PANEL
   404 live) passed the host-only check and was tried first;
   only the official repo path is ever a candidate.
2. An inconclusive plain-DNS probe round dropped a verified
   verdict instantly and the label flapped; verified legs
   now hold through 2 inconclusive rounds, 3rd drops.
"""
import json
import os
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import app as panel  # noqa: E402


class ForeignZipUrlTest(unittest.TestCase):
    def test_candidate_urls_drop_foreign_primary(self):
        urls = panel._update_zip_candidate_urls({
            "version": "9.9.9",
            "zip_url": "https://github.com/rashedi-2006/"
                       "RMD-PANEL/releases/download/v9.9.9/"
                       "RMD-PANEL-Host-cPanel.zip"})
        self.assertTrue(urls)
        self.assertTrue(all(
            panel._official_release_path(u) for u in urls))

    def test_official_primary_kept_first(self):
        official = ("https://github.com/RMDxRambod/RMD-Panel/"
                    "releases/download/v9.9.9/"
                    "RMD-PANEL-Host-cPanel.zip")
        urls = panel._update_zip_candidate_urls({
            "version": "9.9.9", "zip_url": official})
        self.assertEqual(urls[0], official)


class PlainProbeHysteresisTest(unittest.TestCase):
    def _conn(self, prev):
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        conn.execute(
            "CREATE TABLE gateways(id TEXT, plain_probe_json "
            "TEXT, server_ip TEXT, last_reported_ip TEXT, "
            "last_reported_secondary_ip TEXT, enabled INTEGER, "
            "approval_status TEXT, plain_probe_checked_at "
            "INTEGER, plain_probe_claim_token TEXT, "
            "plain_probe_claim_until INTEGER)")
        conn.execute(
            "INSERT INTO gateways VALUES('g1', ?, "
            "'206.1.98.26', '', '', 1, 'approved', 0, '', 0)",
            (json.dumps(prev),))
        conn.commit()
        return conn

    def _inconclusive(self, checked):
        return {"udp_ok": False, "tcp_ok": False,
                "udp_inconclusive": True,
                "tcp_inconclusive": True,
                "udp_rcode": "", "tcp_rcode": "",
                "checked_at": checked, "error": "egress",
                "ip": "206.1.98.26"}

    def test_inconclusive_holds_verified_twice_then_drops(self):
        prev = {"udp_ok": True, "tcp_ok": True,
                "udp_rcode": "REFUSED", "tcp_rcode": "REFUSED",
                "checked_at": 1000, "ip": "206.1.98.26",
                "fail_streak": 0}
        conn = self._conn(prev)
        for i, expect_ok in enumerate((True, True, False)):
            self.assertTrue(panel._apply_plain_probe_verdict(
                conn, "g1", self._inconclusive(2000 + i)))
            conn.commit()
            stored = json.loads(conn.execute(
                "SELECT plain_probe_json FROM gateways "
                "WHERE id='g1'").fetchone()[0])
            self.assertEqual(
                bool(stored.get("udp_ok")
                     and stored.get("tcp_ok")), expect_ok,
                "round %d" % i)


if __name__ == "__main__":
    unittest.main()
