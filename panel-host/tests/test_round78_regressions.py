# -*- coding: utf-8 -*-
"""Round 78 (area A): update-check fallback gating, direct
lane deadline, zip curl lane, repeat-click cache/join,
503 busy caps + retention batches, webhook redaction.

Audit shape: round 77's no-API-fallback rule never fired
because the final _download_update_bytes error carried no
deadline/too-slow flag when every lane timed out, so the
API leg over the same dead egress stretched the check.
"""
import io
import json
import os
import shutil
import sqlite3
import stat
import sys
import tempfile
import threading
import time
import types
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import app as panel  # noqa: E402
from test_panel_host import Client, login, make_client  # noqa: E402,F401

URL = ("https://github.com/RMDxRambod/RMD-Panel/releases/"
       "latest/download/panel-version.json")
NOW = 1_800_000_000


def _src():
    with open(os.path.join(os.path.dirname(panel.__file__),
                           "app.py"), encoding="utf-8") as fh:
        return fh.read()


class FallbackGate78Test(unittest.TestCase):
    def test_opener_timeout_both_lanes_no_api_fallback(self):
        # Regression with a REAL opener that times out on
        # every attempt (not a flagged mock error): the
        # final error must carry the network verdict and
        # fetch must not touch api.github.com.
        calls = []

        def opener(url, headers=None):
            calls.append(url)
            raise TimeoutError("lane timed out")

        with self.assertRaises(
                panel._UpdateDownloadError) as ctx:
            panel._download_update_bytes(
                URL, 65536, opener=opener, max_attempts=2,
                backoff_seconds=0,
                overall_deadline_seconds=30,
                sleep_fn=lambda s: None)
        exc = ctx.exception
        self.assertTrue(exc.network_dead)
        self.assertTrue(exc.download_deadline)
        self.assertTrue(exc.too_slow)
        self.assertFalse(exc.http_answered)

        calls.clear()
        errors = []
        found = panel.fetch_panel_update(
            opener=opener, error_out=errors)
        self.assertIsNone(found)
        self.assertTrue(calls)
        self.assertTrue(all(
            "panel-version.json" in u for u in calls), calls)
        self.assertFalse(any(
            "api.github.com" in u for u in calls), calls)

    def test_sums_network_death_no_api_fallback(self):
        calls = []
        newer = "9.9.9"

        def opener(url, headers=None):
            calls.append(url)
            if "panel-version.json" in url:
                return io.BytesIO(json.dumps(
                    {"version": newer}).encode())
            raise TimeoutError("sums lane timed out")

        errors = []
        found = panel.fetch_panel_update(
            opener=opener, error_out=errors)
        self.assertIsNone(found)
        self.assertFalse(any(
            "api.github.com" in u for u in calls), calls)
        self.assertTrue(any(
            "SHA256SUMS" in e for e in errors), errors)

    def test_http_invalid_answer_falls_back_fast(self):
        calls = []

        def opener(url, headers=None):
            calls.append(url)
            if "api.github.com" in url:
                return io.BytesIO(json.dumps({
                    "tag_name": "v" + panel.PANEL_VERSION,
                    "assets": [{
                        "name": panel.PANEL_ZIP_ASSET,
                        "browser_download_url":
                            "https://github.com/%s/releases/"
                            "download/v%s/%s" % (
                                panel.UPDATE_REPO,
                                panel.PANEL_VERSION,
                                panel.PANEL_ZIP_ASSET)}],
                    "published_at": ""}).encode())
            return io.BytesIO(b"not json")

        found = panel.fetch_panel_update(opener=opener)
        self.assertIsNotNone(found)
        self.assertTrue(any(
            "api.github.com" in u for u in calls), calls)

    def test_http_404_falls_back_but_slow_direct_does_not(self):
        def opener404(url, headers=None):
            if "api.github.com" in url:
                return io.BytesIO(json.dumps({
                    "tag_name": "v" + panel.PANEL_VERSION,
                    "assets": [{
                        "name": panel.PANEL_ZIP_ASSET,
                        "browser_download_url":
                            "https://github.com/%s/releases/"
                            "download/v%s/%s" % (
                                panel.UPDATE_REPO,
                                panel.PANEL_VERSION,
                                panel.PANEL_ZIP_ASSET)}],
                    "published_at": ""}).encode())
            raise urllib.error.HTTPError(
                url, 404, "not found", None, None)

        self.assertIsNotNone(
            panel.fetch_panel_update(opener=opener404))

        # Elapsed >= 20s: no fallback even for an unusable
        # HTTP answer.
        clock = [1000.0]
        calls = []

        def fake_fetch(url, limit, opener=None,
                       deadline_at=None):
            calls.append(url)
            clock[0] = 1025.0
            return b"{}"

        with mock.patch.object(panel, "_fetch_update_bytes",
                               fake_fetch), \
                mock.patch.object(panel.time, "monotonic",
                                  lambda: clock[0]):
            found = panel.fetch_panel_update()
        self.assertIsNone(found)
        self.assertEqual(len(calls), 1)


class DirectLaneDeadline78Test(unittest.TestCase):
    def test_direct_open_bounded_by_slice(self):
        class SlowOpener:
            def open(self, req, timeout=None):
                time.sleep(5)
                raise AssertionError("unreachable")

        req = urllib.request.Request(URL)
        started = time.monotonic()
        with mock.patch.object(
                panel.urllib.request, "build_opener",
                lambda *a, **k: SlowOpener()), \
                mock.patch.object(
                    panel.urllib.request, "getproxies",
                    lambda: {"https": "http://127.0.0.1:9"}):
            with self.assertRaises(TimeoutError):
                panel._update_urlopen(
                    req, timeout=0.3, read_timeout=0.3,
                    deadline_at=time.monotonic() + 0.3)
        # Bounded open + no proxy leg past the deadline.
        self.assertLess(time.monotonic() - started, 2.0)

    def test_body_read_timeout_refreshed_capped(self):
        seen = []

        class Sock:
            def settimeout(self, value):
                seen.append(value)

        resp = types.SimpleNamespace(
            fp=types.SimpleNamespace(
                raw=types.SimpleNamespace(_sock=Sock())))
        panel._refresh_resp_timeout(
            resp, 60.0, time.monotonic() + 2.0)
        self.assertEqual(len(seen), 1)
        self.assertLessEqual(seen[0], 2.0)
        # File-backed / injected responses: no socket, no-op.
        panel._refresh_resp_timeout(
            io.BytesIO(b"x"), 60.0, time.monotonic() + 2.0)

    def test_resolve_slot_and_join_share_budget(self):
        slots = threading.BoundedSemaphore(1)
        slots.acquire()

        def release():
            time.sleep(0.3)
            slots.release()

        threading.Thread(target=release, daemon=True).start()
        flight = {"event": threading.Event()}
        started = time.monotonic()
        with self.assertRaises(TimeoutError):
            panel._webhook_resolve_leader(
                lambda: time.sleep(5) or ["1.2.3.4"],
                slots, 0.45, "update", flight)
        # Slot wait (~0.3) + join share the 0.45 budget;
        # the old join(timeout) after the slot wait ran
        # ~0.75s.
        self.assertLess(time.monotonic() - started, 0.65)


class CurlLane78Test(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.mkdtemp(prefix="rmd-round78-")
        self.addCleanup(shutil.rmtree, self._dir,
                        ignore_errors=True)

    def _fake_curl(self, body_code):
        path = os.path.join(self._dir, "curl")
        script = (
            "#!/usr/bin/env python3\n"
            "import os, sys, time\n"
            "argv = sys.argv[1:]\n"
            "hdr = body = ''\n"
            "for i, a in enumerate(argv):\n"
            "    if a == '-D': hdr = argv[i + 1]\n"
            "    if a == '-o': body = argv[i + 1]\n"
            "with open(body + '.argv', 'w') as fh:\n"
            "    fh.write(repr(argv))\n"
        ) + body_code
        with open(path, "w") as fh:
            fh.write(script)
        os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
        return path

    def _temp_paths(self):
        paths = []
        for suffix in ("body", "hdr", "err"):
            fd, path = tempfile.mkstemp(
                prefix="rmd78-%s-" % suffix, dir=self._dir)
            os.close(fd)
            paths.append(path)
        return tuple(paths)

    def test_stall_budgets(self):
        self.assertEqual(panel._CURL_METADATA_STALL_SECONDS,
                         12.0)
        self.assertEqual(panel._curl_stall_budgets(30.0),
                         (12.0, 20.0))
        self.assertEqual(panel._curl_stall_budgets(16.0),
                         (8.0, 15.0))
        # Zip grace reaches the asset host's ~60s stall
        # when the slice allows it.
        self.assertEqual(panel._curl_stall_budgets(120.0),
                         (12.0, 60.0))
        self.assertEqual(panel._curl_stall_budgets(75.0)[1],
                         60.0)

    def test_asset_lane_no_identity_headers_connect25(self):
        fake = self._fake_curl(
            "with open(hdr, 'w') as fh:\n"
            "    fh.write('HTTP/1.1 200 OK\\r\\n"
            "content-length: 2\\r\\n\\r\\n')\n"
            "with open(body, 'wb') as fh: fh.write(b'{}')\n")
        paths = self._temp_paths()
        with mock.patch.object(panel.shutil, "which",
                               lambda name: fake), \
                mock.patch.object(panel, "_curl_temp_paths",
                                  lambda: paths):
            resp = panel._curl_update_open(
                URL,
                {"User-Agent": "RMD-PANEL",
                 "Accept": "application/octet-stream"},
                time.monotonic() + 60, 65536,
                stall_profile="metadata")
            with resp:
                self.assertEqual(resp.read(), b"{}")
        with open(paths[0] + ".argv") as fh:
            argv = fh.read()
        self.assertNotIn("User-Agent", argv)
        self.assertNotIn("Accept", argv)
        self.assertIn("'--connect-timeout', '25'", argv)

    def test_metadata_stall_kills_at_half_slice(self):
        fake = self._fake_curl("time.sleep(10)\n")
        started = time.monotonic()
        with mock.patch.object(panel.shutil, "which",
                               lambda name: fake), \
                mock.patch.object(panel, "_curl_temp_paths",
                                  self._temp_paths):
            with self.assertRaises(TimeoutError) as ctx:
                panel._curl_update_open(
                    URL, {}, time.monotonic() + 2.0, 65536,
                    stall_profile="metadata")
        self.assertIn("metadata stall", str(ctx.exception))
        self.assertLess(time.monotonic() - started, 1.9)

    def test_mirror_skipped_on_network_death_only(self):
        status = {"version": "9.9.9", "sha256": "a" * 64,
                  "zip_url": ""}
        seen = []

        def dead(url, *a, **k):
            seen.append(url)
            raise panel._UpdateDownloadError(
                "all lanes timed out", received=0,
                network_dead=True, download_deadline=True,
                too_slow=True,
                lane_summary="curl lane: TimeoutError: "
                             "exit 28; stderr boom")

        with mock.patch.object(panel,
                               "_download_update_bytes", dead):
            with self.assertRaises(
                    panel._UpdateDownloadError):
                panel._download_update_zip(status)
        self.assertFalse(any(
            "latest/download" in u for u in seen), seen)

        seen.clear()

        def sha_bad(url, *a, **k):
            seen.append(url)
            raise panel._UpdateDownloadError(
                "sha256 mismatch", received=10,
                sha_mismatch=True, http_answered=True)

        with mock.patch.object(panel,
                               "_download_update_bytes",
                               sha_bad):
            with self.assertRaises(
                    panel._UpdateDownloadError):
                panel._download_update_zip(status)
        self.assertTrue(any(
            "latest/download" in u for u in seen), seen)

    def test_lane_summary_in_stored_message(self):
        exc = panel._UpdateDownloadError(
            "TimeoutError: lane timed out; lanes: curl "
            "lane: TimeoutError: exit 28; curl: (28) timed "
            "out", attempts=4, received=0,
            lane_summary="curl lane: TimeoutError: exit 28; "
                         "curl: (28) timed out")
        message = panel._update_download_error_message(exc)
        self.assertIn("lanes:", message)
        self.assertIn("exit 28", message)
        self.assertIn("str(message)[:1200]", _src())


class RepeatClick78Test(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.mkdtemp(prefix="rmd-round78-db-")
        self.addCleanup(shutil.rmtree, self._dir,
                        ignore_errors=True)
        self.db_path = os.path.join(self._dir, "panel.db")
        conn = sqlite3.connect(self.db_path)
        conn.execute("CREATE TABLE settings(key TEXT PRIMARY "
                     "KEY, value TEXT)")
        conn.commit()
        conn.close()

    def _conn(self):
        return sqlite3.connect(self.db_path)

    def test_positive_cache_and_lease_helpers(self):
        conn = self._conn()
        try:
            panel.set_setting(
                conn, "panel_update_checked_at", NOW - 30)
            panel.set_setting(
                conn, "panel_update_latest",
                json.dumps({"version": panel.PANEL_VERSION}))
            panel.set_setting(
                conn, "panel_update_check_failed", "0")
            conn.commit()
            self.assertEqual(
                panel._recent_positive_update_check_age(
                    conn, NOW), 30)
            self.assertIsNone(
                panel._recent_positive_update_check_age(
                    conn, NOW + 120))
            panel.set_setting(
                conn, "panel_update_latest",
                json.dumps({"version": "9.9.9"}))
            conn.commit()
            self.assertIsNone(
                panel._recent_positive_update_check_age(
                    conn, NOW))
            panel.set_setting(
                conn, "panel_update_check_lease_at",
                "%d:tok" % (NOW - 10))
            conn.commit()
            self.assertEqual(
                panel._update_check_lease_age(conn, NOW), 10)
            self.assertIsNone(panel._update_check_lease_age(
                conn, NOW + 1000))
        finally:
            conn.close()

    def test_join_message_and_auto_refresh_wired(self):
        src = _src()
        page = src[src.index(
            "def handle_panel_update(app, req, conn):"):]
        self.assertIn("live_refresh_html(5, lang", page)
        self.assertIn('status.get("check_in_progress")', page)
        self.assertIn("_recent_positive_update_check_age",
                      page)
        self.assertIn("_update_check_lease_age", page)


class BusyRetention78Test(unittest.TestCase):
    def test_busy_caps_wired(self):
        src = _src()
        dispatch = src[src.index("def _dispatch_inner"):]
        self.assertIn('req.path == "/telegram/webhook"',
                      dispatch)
        self.assertIn("/pay/callback/", dispatch)
        self.assertIn("min(2500, DB_BUSY_TIMEOUT_MS)",
                      dispatch)

    def test_retention_batches_commit_and_yield(self):
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        try:
            panel.migrate_db(conn, panel.load_config({}))
            old = NOW - 40 * 86400
            for i in range(1200):
                conn.execute(
                    "INSERT INTO telegram_updates(update_id,"
                    "processed_at) VALUES(?,?)", (i, old))
            conn.commit()
            sleeps = []
            with mock.patch.object(
                    panel.time, "sleep",
                    lambda s: sleeps.append(s)):
                deleted = panel.prune_retention(conn, NOW)
            self.assertEqual(
                deleted.get("telegram_updates"), 1200)
            left = conn.execute(
                "SELECT COUNT(*) FROM telegram_updates"
            ).fetchone()[0]
            self.assertEqual(left, 0)
            # 500+500+200: yields between full batches.
            self.assertGreaterEqual(
                sleeps.count(0.05), 2)
            import inspect
            self.assertEqual(
                inspect.signature(
                    panel.prune_retention).parameters[
                        "batch"].default, 500)
        finally:
            conn.close()


class WebhookRedaction78Test(unittest.TestCase):
    def setUp(self):
        self.clock = [NOW]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0],
            webhook_transport=lambda url, body, headers: 200,
            webhook_sync=True)
        login(self.client)

    def db(self):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def master_key(self):
        import re
        body = self.client.get(
            "/admin/settings?tab=advanced")["body"]
        match = re.search(r"rmd_api_[A-Za-z0-9_-]+", body)
        self.assertIsNotNone(match)
        return match.group(0)

    def auth(self, key=None):
        return {"Authorization": "Bearer " + (
            key or self.master_key())}

    def scoped_key(self):
        resp = self.client.post_json(
            "/api/v1/api-keys",
            {"name": "bot", "scopes": ["webhooks:write"]},
            headers=self.auth())
        self.assertEqual(resp["status"], 201, resp["body"])
        return json.loads(resp["body"])["data"]["raw_key"]

    def test_userinfo_stripped_and_loopback_redacted(self):
        conn = self.db()
        now = self.clock[0]
        conn.execute(
            "INSERT INTO webhooks(id,name,url,secret_enc,"
            "events,enabled,created_at,updated_at) VALUES"
            "('hook-user','u',"
            "'https://alice:s3cretpw@example.com/hook',"
            "'x','[\"ping\"]',1,?,?)", (now, now))
        conn.execute(
            "INSERT INTO webhooks(id,name,url,secret_enc,"
            "events,enabled,created_at,updated_at) VALUES"
            "('hook-loop','l','http://127.0.0.1:9999/hook',"
            "'x','[\"ping\"]',1,?,?)", (now, now))
        conn.execute(
            "INSERT INTO webhook_deliveries(id,webhook_id,"
            "event,payload_json,status,attempts,"
            "next_attempt_at,created_at,updated_at,"
            "last_error) VALUES('del-loop','hook-loop',"
            "'order.paid',?,'failed',1,?,?,?,"
            "'connect https://alice:s3cretpw@example.com/x "
            "failed')",
            (json.dumps({"data": {"secret_field": "PAYLOAD"}}),
             now, now, now))
        conn.execute(
            "INSERT INTO webhook_deliveries(id,webhook_id,"
            "event,payload_json,status,attempts,"
            "next_attempt_at,created_at,updated_at) VALUES"
            "('del-user','hook-user','order.paid',?,"
            "'success',1,?,?,?)",
            (json.dumps({"data": {"secret_field": "PAYLOAD"}}),
             now, now, now))
        conn.commit()
        conn.close()

        scoped = self.scoped_key()
        # List: userinfo gone for everyone; loopback URL
        # redacted for the scoped (non-admin) identity.
        listed = self.client.request(
            "GET", "/api/v1/webhooks",
            headers=self.auth(scoped))["body"]
        self.assertNotIn("s3cretpw", listed)
        self.assertNotIn("alice", listed)
        self.assertNotIn("127.0.0.1", listed)
        self.assertIn("https://example.com/hook", listed)
        # Admin still sees the loopback URL (userinfo still
        # stripped).
        admin_listed = self.client.request(
            "GET", "/api/v1/webhooks",
            headers=self.auth())["body"]
        self.assertIn("127.0.0.1", admin_listed)
        self.assertNotIn("s3cretpw", admin_listed)
        # Single read redaction.
        single = self.client.request(
            "GET", "/api/v1/webhooks/hook-loop",
            headers=self.auth(scoped))["body"]
        self.assertNotIn("127.0.0.1", single)
        # Loopback deliveries admin-only.
        resp = self.client.request(
            "GET", "/api/v1/webhooks/hook-loop/deliveries",
            headers=self.auth(scoped))
        self.assertEqual(resp["status"], 403, resp["body"])
        resp = self.client.request(
            "GET", "/api/v1/webhooks/hook-loop/deliveries",
            headers=self.auth())
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertIn("PAYLOAD", resp["body"])
        # Global log: loopback delivery hidden and payload
        # withheld from the scoped identity; admin gets it.
        scoped_log = self.client.request(
            "GET", "/api/v1/webhooks/deliveries",
            headers=self.auth(scoped))["body"]
        self.assertNotIn("del-loop", scoped_log)
        self.assertNotIn("PAYLOAD", scoped_log)
        self.assertIn("del-user", scoped_log)
        admin_log = self.client.request(
            "GET", "/api/v1/webhooks/deliveries",
            headers=self.auth())["body"]
        self.assertIn("del-loop", admin_log)
        self.assertIn("PAYLOAD", admin_log)


if __name__ == "__main__":
    unittest.main()
