# -*- coding: utf-8 -*-
"""Round 71: curl update lane rewrite + check persist/banner.

Audit fixes: curl downloads to temp files (-o/-D) with an
absolute-path lookup, -q first, no optional flags or custom
headers (Range only), stderr + exit code in errors, deadline
wait with kill, manual allowlisted redirects, CONNECT/1xx
header blocks rejected, lowercase headers, temp cleanup and
closed HTTPError fp. Lane order is curl, curl, Python, each
on its own attempt/deadline slice, and both lane errors
survive into the final message. Check persist retries with
rollback + re-applied idempotent writes, only while the
lease is still ours. The check-failed banner is scoped to
the recording panel version and shows the error age; a
rejected check kick says so honestly.

Run from panel-host/:
  python3 -m unittest tests.test_round71_regressions -v
"""

import json
import os
import shutil
import sqlite3
import stat
import sys
import tempfile
import time
import types
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_panel_host import login, make_client  # noqa: E402

URL = ("https://github.com/RMDxRambod/RMD-Panel/releases/"
       "latest/download/panel-version.json")
NOW = 1_800_000_000


def _fake_curl(directory, body_code):
    """Executable fake curl; body_code sees argv/hdr/body/
    range_value/url and a write(headers, body) helper. Every
    invocation's argv is JSON-logged to $FAKE_LOG."""
    path = os.path.join(directory, "curl")
    script = (
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "argv = sys.argv[1:]\n"
        "hdr = body = range_value = ''\n"
        "url = argv[-1] if argv else ''\n"
        "for i, a in enumerate(argv):\n"
        "    if a == '-D': hdr = argv[i + 1]\n"
        "    if a == '-o': body = argv[i + 1]\n"
        "    if a == '-H' and argv[i + 1].startswith('Range:'):\n"
        "        range_value = argv[i + 1][6:].strip()\n"
        "log = os.environ.get('FAKE_LOG')\n"
        "if log:\n"
        "    with open(log, 'a') as fh:\n"
        "        fh.write(json.dumps(argv) + '\\n')\n"
        "def write(headers, data=b''):\n"
        "    with open(hdr, 'w') as fh: fh.write(headers)\n"
        "    with open(body, 'wb') as fh: fh.write(data)\n"
    ) + body_code
    with open(path, "w") as fh:
        fh.write(script)
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
    return path


class CurlLane71Test(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.mkdtemp(prefix="rmd-round71-")
        self.addCleanup(shutil.rmtree, self._dir,
                        ignore_errors=True)
        self._log = os.path.join(self._dir, "argv.log")
        os.environ["FAKE_LOG"] = self._log
        self.addCleanup(os.environ.pop, "FAKE_LOG", None)

    def _logged_argv(self):
        if not os.path.exists(self._log):
            return []
        with open(self._log) as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def _open(self, headers=None):
        return panel._curl_update_open(
            URL, headers or {}, time.monotonic() + 30, 65536)

    def test_exit2_stderr_and_minimal_argv(self):
        fake = _fake_curl(
            self._dir,
            "sys.stderr.write("
            "'curl: option --proto: is unknown\\n')\n"
            "sys.exit(2)\n")
        with mock.patch.object(panel.shutil, "which",
                               lambda name: fake):
            with self.assertRaises(OSError) as ctx:
                self._open({
                    "User-Agent": "RMD-PANEL",
                    "Accept": "application/octet-stream",
                    "Range": "bytes=10-"})
        text = str(ctx.exception)
        self.assertIn("exit 2", text)
        self.assertIn("option --proto: is unknown", text)
        (argv,) = self._logged_argv()
        self.assertEqual(argv[0], "-q")
        for banned in ("--proto", "--tlsv1.2", "--speed-limit",
                       "--speed-time", "-A"):
            self.assertNotIn(banned, argv)
        headers = [argv[i + 1] for i, a in enumerate(argv)
                   if a == "-H"]
        # Round 78: identity headers ride ONLY to
        # api.github.com; this asset-host lane stays
        # identical to shell curl (Range only).
        self.assertEqual(headers, ["Range: bytes=10-"])
        # Every temp output was cleaned up.
        for flag in ("-D", "-o"):
            self.assertFalse(os.path.exists(
                argv[argv.index(flag) + 1]))

    def test_lowercase_headers_case_insensitive(self):
        fake = _fake_curl(
            self._dir,
            "write('HTTP/2 206\\r\\n"
            "content-range: bytes 10-14/100\\r\\n"
            "content-length: 5\\r\\n\\r\\n', b'hello')\n")
        with mock.patch.object(panel.shutil, "which",
                               lambda name: fake):
            resp = self._open({"Range": "bytes=10-"})
            with resp:
                self.assertEqual(resp.status, 206)
                self.assertIn("content-range", resp.headers)
                self.assertEqual(
                    panel._resp_header(resp, "Content-Range"),
                    "bytes 10-14/100")
                self.assertEqual(
                    panel._resp_header(resp, "CONTENT-LENGTH"),
                    "5")
                self.assertEqual(resp.read(), b"hello")
                body_path = resp._paths[0]
            self.assertFalse(os.path.exists(body_path))

    def test_connect_and_1xx_blocks_rejected_before_302(self):
        raw = (b"HTTP/1.1 200 Connection established\r\n\r\n"
               b"HTTP/2 100 Continue\r\n\r\n"
               b"HTTP/2 302\r\n"
               b"location: https://release-assets."
               b"githubusercontent.com/x\r\n\r\n")
        status, headers = panel._parse_curl_headers(raw)
        self.assertEqual(status, 302)
        self.assertEqual(
            headers["location"],
            "https://release-assets.githubusercontent.com/x")
        # A lone CONNECT block is not a response at all.
        status, _ = panel._parse_curl_headers(
            b"HTTP/1.1 200 Connection established\r\n\r\n")
        self.assertIsNone(status)
        fake = _fake_curl(
            self._dir,
            "if 'release-assets' in url:\n"
            "    write('HTTP/2 200\\r\\n"
            "content-length: 2\\r\\n\\r\\n', b'ok')\n"
            "else:\n"
            "    write('HTTP/1.1 200 Connection "
            "established\\r\\n\\r\\n"
            "HTTP/2 100 Continue\\r\\n\\r\\n"
            "HTTP/2 302\\r\\nlocation: https://release-"
            "assets.githubusercontent.com/x\\r\\n\\r\\n')\n")
        with mock.patch.object(panel.shutil, "which",
                               lambda name: fake):
            with self._open() as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.read(), b"ok")
        self.assertEqual(len(self._logged_argv()), 2)

    def test_empty_path_falls_back_to_absolute_curl(self):
        fake = _fake_curl(
            self._dir,
            "write('HTTP/2 200\\r\\n"
            "content-length: 2\\r\\n\\r\\n', b'ok')\n")
        with mock.patch.object(panel.shutil, "which",
                               lambda name: None), \
                mock.patch.object(panel, "_CURL_CANDIDATE_PATHS",
                                  (fake,)):
            self.assertEqual(panel._find_curl(), fake)
            with self._open() as resp:
                self.assertEqual(resp.read(), b"ok")

    def test_http_error_fp_closed_and_files_cleaned(self):
        fake = _fake_curl(
            self._dir,
            "write('HTTP/2 403\\r\\nretry-after: 60\\r\\n"
            "content-length: 2\\r\\n\\r\\n', b'no')\n")
        with mock.patch.object(panel.shutil, "which",
                               lambda name: fake):
            with self.assertRaises(
                    urllib.error.HTTPError) as ctx:
                self._open()
        self.assertEqual(ctx.exception.code, 403)
        self.assertEqual(
            panel._header_value(ctx.exception.headers,
                                "Retry-After"), "60")
        # urllib wraps fp=None in a BytesIO; it must
        # already be closed, with no temp files left.
        self.assertTrue(ctx.exception.fp.closed)
        (argv,) = self._logged_argv()
        for flag in ("-D", "-o"):
            self.assertFalse(os.path.exists(
                argv[argv.index(flag) + 1]))

    def test_temp_paths_prefer_panel_data_then_fallback(self):
        paths = panel._curl_temp_paths()
        try:
            self.assertIn(os.path.join(
                "panel-data", "update-cache"), paths[0])
            for path in paths:
                self.assertTrue(os.path.exists(path))
        finally:
            for path in paths:
                os.remove(path)
        with mock.patch.object(panel.os, "makedirs",
                               side_effect=OSError("read-only")):
            paths = panel._curl_temp_paths()
        try:
            self.assertNotIn("panel-data", paths[0])
            for path in paths:
                self.assertTrue(os.path.exists(path))
        finally:
            for path in paths:
                os.remove(path)

    def test_stale_curl_temp_files_swept(self):
        paths = panel._curl_temp_paths()
        directory = os.path.dirname(paths[0])
        stale = os.path.join(
            directory, "rmd-update-curl-body-stale71")
        with open(stale, "w") as fh:
            fh.write("x")
        old = time.time() - 7200
        os.utime(stale, (old, old))
        fresh = panel._curl_temp_paths()
        try:
            self.assertFalse(os.path.exists(stale))
            for path in fresh:
                self.assertTrue(os.path.exists(path))
        finally:
            for path in paths + fresh:
                if os.path.exists(path):
                    os.remove(path)

    def test_resume_with_small_content_range(self):
        payload = bytes(range(120))
        os.environ["FAKE_PAYLOAD"] = payload.hex()
        self.addCleanup(os.environ.pop, "FAKE_PAYLOAD", None)
        fake = _fake_curl(
            self._dir,
            "data = bytes.fromhex(os.environ['FAKE_PAYLOAD'])\n"
            "start = int(range_value.split('=')[1]"
            ".rstrip('-'))\n"
            "chunk = data[start:start + 10]\n"
            "write('HTTP/2 206\\r\\ncontent-range: bytes "
            "%d-%d/120\\r\\ncontent-length: %d\\r\\n\\r\\n' % "
            "(start, start + len(chunk) - 1, len(chunk)), "
            "chunk)\n")
        # Round 75: without an ambient proxy the duplicate
        # curl-direct lane is dropped, so pin a proxy env to
        # keep both attempts on the curl lane (CI has none).
        with mock.patch.dict(
                os.environ,
                {"https_proxy": "http://127.0.0.1:9"}), \
                mock.patch.object(panel.shutil, "which",
                                  lambda name: fake):
            got = panel._download_update_bytes(
                URL, 65536, max_attempts=2, backoff_seconds=0,
                overall_deadline_seconds=30,
                initial=payload[:100])
        self.assertEqual(got, payload)
        ranges = []
        for argv in self._logged_argv():
            ranges.append(next(
                argv[i + 1] for i, a in enumerate(argv)
                if a == "-H"
                and argv[i + 1].startswith("Range:")))
        self.assertEqual(
            ranges, ["Range: bytes=100-", "Range: bytes=110-"])

    def test_lane_order_curl_curl_python_both_errors_kept(self):
        fake = _fake_curl(
            self._dir,
            "sys.stderr.write('curl boom\\n')\n"
            "sys.exit(2)\n")
        python_calls = []

        def fake_python(req, timeout=10, read_timeout=None,
                        force_proxy=False, deadline_at=None):
            python_calls.append(req)
            raise OSError("python boom connection reset")

        with mock.patch.object(panel.shutil, "which",
                               lambda name: fake), \
                mock.patch.object(panel, "_ambient_proxy_present",
                                  lambda: True), \
                mock.patch.object(panel, "_update_urlopen",
                                  fake_python):
            with self.assertRaises(
                    panel._UpdateDownloadError) as ctx:
                panel._download_update_bytes(
                    URL, 65536, max_attempts=2,
                    backoff_seconds=0,
                    overall_deadline_seconds=30)
        # curl, curl, then Python -- even though the caller
        # asked for only 2 attempts (metadata shape).
        self.assertEqual(len(self._logged_argv()), 2)
        self.assertEqual(len(python_calls), 2)  # round72 direct+proxy
        text = str(ctx.exception)
        self.assertIn("curl lane", text)
        self.assertIn("curl boom", text)
        self.assertIn("exit 2", text)
        self.assertIn("python lane", text)
        self.assertIn("python boom", text)
        self.assertEqual(ctx.exception.attempts, 4)


class CheckPersistBanner71Test(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.mkdtemp(prefix="rmd-round71-db-")
        self.addCleanup(shutil.rmtree, self._dir,
                        ignore_errors=True)
        self.db_path = os.path.join(self._dir, "panel.db")
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "CREATE TABLE settings(key TEXT PRIMARY KEY, "
            "value TEXT)")
        conn.commit()
        conn.close()
        self.app = types.SimpleNamespace(
            now=lambda: NOW, cfg={})

    def conn(self):
        return sqlite3.connect(self.db_path)

    def seed(self, **settings):
        conn = self.conn()
        try:
            for key, value in settings.items():
                panel.set_setting(conn, key, value)
            conn.commit()
        finally:
            conn.close()

    def stored(self, key):
        conn = self.conn()
        try:
            return panel.get_setting(conn, key, "")
        finally:
            conn.close()

    def test_persist_rollback_reapplies_idempotent_writes(self):
        real_set = panel.set_setting
        calls = [0]

        def flaky_set(conn, key, value):
            calls[0] += 1
            if calls[0] == 2:
                raise sqlite3.OperationalError(
                    "database is locked")
            return real_set(conn, key, value)

        def fake_fetch(opener=None, error_out=None):
            if error_out is not None:
                error_out.append(
                    "curl lane: exit 2 curl boom | "
                    "python lane: reset")
            return None

        conn = self.conn()
        try:
            with mock.patch.object(panel, "fetch_panel_update",
                                   fake_fetch), \
                    mock.patch.object(panel, "set_setting",
                                      flaky_set):
                status = panel.panel_update_status(
                    self.app, conn, force=True)
        finally:
            conn.close()
        self.assertTrue(status["check_failed"])
        self.assertEqual(self.stored(
            "panel_update_check_failed"), "1")
        self.assertIn("curl boom", self.stored(
            "panel_update_check_error"))
        self.assertIn("python lane", self.stored(
            "panel_update_check_error"))
        self.assertEqual(self.stored(
            "panel_update_check_failed_version"),
            panel.PANEL_VERSION)
        self.assertEqual(self.stored(
            "panel_update_check_lease_at"), "0")
        # First pass died on write #2; the retry re-applied
        # the whole list instead of committing an empty txn.
        self.assertGreater(calls[0], 5)

    def test_persist_skipped_when_lease_taken_over(self):
        def fake_fetch(opener=None, error_out=None):
            other = sqlite3.connect(self.db_path)
            try:
                panel.set_setting(
                    other, "panel_update_check_lease_at",
                    "%d:other" % NOW)
                other.commit()
            finally:
                other.close()
            if error_out is not None:
                error_out.append("curl lane: exit 2 boom")
            return None

        conn = self.conn()
        try:
            with mock.patch.object(panel, "fetch_panel_update",
                                   fake_fetch):
                status = panel.panel_update_status(
                    self.app, conn, force=True)
        finally:
            conn.close()
        # Our verdict was not persisted over the new owner.
        self.assertEqual(self.stored(
            "panel_update_check_failed"), "")
        self.assertEqual(self.stored(
            "panel_update_check_lease_at"), "%d:other" % NOW)
        self.assertFalse(status["check_failed"])

    def test_banner_scoped_to_recording_version_with_age(self):
        base = {
            "panel_update_check_failed": "1",
            "panel_update_check_error": "old boom",
            "panel_update_check_error_at": str(NOW - 7200),
            "panel_update_last_attempt_at": str(NOW),
        }
        # Failure from an older version (manual install since):
        # no banner on the new code.
        self.seed(**dict(
            base, panel_update_check_failed_version="0.0.1"))
        conn = self.conn()
        try:
            status = panel.panel_update_status(self.app, conn)
        finally:
            conn.close()
        self.assertFalse(status["check_failed"])
        self.assertEqual(status["check_error"], "")
        # Legacy row with no version: same treatment.
        self.seed(panel_update_check_failed_version="")
        conn = self.conn()
        try:
            status = panel.panel_update_status(self.app, conn)
        finally:
            conn.close()
        self.assertFalse(status["check_failed"])
        # Failure recorded by the running version: banner,
        # with its age.
        self.seed(panel_update_check_failed_version=
                  panel.PANEL_VERSION)
        conn = self.conn()
        try:
            status = panel.panel_update_status(self.app, conn)
        finally:
            conn.close()
        self.assertTrue(status["check_failed"])
        self.assertEqual(status["check_error"], "old boom")
        self.assertEqual(
            status["check_error_age_seconds"], 7200)
        self.assertEqual(
            panel._check_error_age_text(status, True), "2h ago")


class KickHonest71Test(unittest.TestCase):
    def test_rejected_kick_does_not_claim_check_started(self):
        client = make_client(self, now_fn=lambda: NOW)
        login(client)
        app = client.app.panel_app
        app._update_check_running = True
        app._update_check_kicked_at = time.monotonic()
        try:
            resp = client.post_form(
                "/admin/update", {"action": "check"})
        finally:
            app._update_check_running = False
        self.assertEqual(resp["status"], 200)
        # Round 78: honest join wording (a check IS
        # running; this click joined it) instead of the
        # old rejected-kick error.
        self.assertIn(
            "this click joined that check", resp["body"])
        self.assertNotIn(
            "Checking for a new version in the background",
            resp["body"])


if __name__ == "__main__":
    unittest.main()
