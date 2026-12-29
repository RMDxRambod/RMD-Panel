# -*- coding: utf-8 -*-
"""Round 49 regressions (live 1.1.5 findings).

1. Dead update-lock sidecar over a free flock bannered
   "in progress" forever; holder liveness is now proven by
   probing the flock and dead sidecars are cleared.
2. Prepare ran the forced GitHub status fetch before the
   cache; a sha-verified cached zip now applies with no
   network at all.
3. A second click for the same update action joins the live
   run instead of reading as a stale lock.
4. dns-test rate-limit bookkeeping is best-effort (the
   busy-snapshot 503) and the route replays like
   register-ip.
5. PS5 guide carries the honest NAT Type 3 note; mini-app
   ticket reply exists (host/server parity).

Run from panel-host/:
  python3 -m unittest tests.test_round49_regressions -v
"""
import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_panel_host import make_client  # noqa: E402
from test_private_dns_1069 import NOW  # noqa: E402

PAYLOAD = b"PK\x03\x04" + b"z" * 100


class _Base(unittest.TestCase):
    def setUp(self):
        self.clock = [NOW]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0])
        self.panel = self.client.app.panel_app
        self.tmp = tempfile.mkdtemp(prefix="rmd-r49-")
        self.addCleanup(lambda: __import__("shutil").rmtree(
            self.tmp, ignore_errors=True))

    def conn(self):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        return conn


class DeadLockSidecarTest(_Base):
    def test_dead_sidecar_no_banner_and_cleared(self):
        lock = panel._update_lock(self.panel)
        os.makedirs(os.path.dirname(lock.path), exist_ok=True)
        open(lock.path, "a").close()
        with open(lock.owner_path, "w", encoding="utf-8") as fh:
            json.dump({
                "state": "held", "action": "update",
                "inode": lock._path_inode(),
                "started_at": NOW - 3600}, fh)
        info = panel._update_operation_info(self.panel)
        self.assertFalse(info.get("running"), info)
        self.assertFalse(os.path.exists(lock.owner_path))


class CacheFirstPrepareTest(_Base):
    def test_cached_zip_prepare_needs_no_network(self):
        sha = hashlib.sha256(PAYLOAD).hexdigest()
        status = {"version": "9.9.9", "sha256": sha,
                  "available": True}
        zip_path, _part, meta_path = \
            panel._update_cache_paths(self.panel, status)
        os.makedirs(os.path.dirname(zip_path), exist_ok=True)
        with open(zip_path, "wb") as fh:
            fh.write(PAYLOAD)
        with open(meta_path, "w", encoding="utf-8") as fh:
            json.dump(status, fh)
        conn = self.conn()
        try:
            with mock.patch.object(
                    panel, "panel_update_status",
                    side_effect=AssertionError(
                        "network status fetch ran")):
                got_status, payload, error = \
                    panel._prepare_panel_update(
                        self.panel, conn,
                        install_dir=self.tmp)
            self.assertEqual(error, "")
            self.assertEqual(payload, PAYLOAD)
            self.assertEqual(got_status["version"], "9.9.9")
        finally:
            conn.close()


class JoinLiveRunTest(_Base):
    def test_same_action_click_joins(self):
        run, busy = panel._claim_update_run(self.panel, "update")
        self.assertIsNotNone(run, busy)
        try:
            joined, busy2 = panel._claim_update_run(
                self.panel, "update")
            self.assertEqual(busy2, "")
            self.assertTrue(joined.get("joined"))
            other, busy3 = panel._claim_update_run(
                self.panel, "rollback")
            self.assertIsNone(other)
            self.assertTrue(busy3)
        finally:
            panel._finish_update_run(self.panel, run)


class GuideAndParityTextTest(_Base):
    def test_ps5_nat_note_and_ticket_reply(self):
        src = open(os.path.join(
            os.path.dirname(os.path.dirname(
                os.path.abspath(__file__))), "app.py"),
            encoding="utf-8").read()
        self.assertIn("NAT Type 3", src)
        mini = open(os.path.join(
            os.path.dirname(os.path.dirname(
                os.path.abspath(__file__))), "miniapp.py"),
            encoding="utf-8").read()
        self.assertIn('"ticket/reply"', mini)
        self.assertIn("record_attempt_best_effort", src)


if __name__ == "__main__":
    unittest.main()
