# -*- coding: utf-8 -*-
"""Round 57 regressions.

Update downloader/lock (phase-budget liveness, proxy
fallback, Retry-After, restarted partial, mutex never
unlocked, advisory single-flight, stale failure banner),
API key/webhook reauth + revoked-key resurrection, XFF
rightmost, and Idempotency-Key on manual reseller renewal
and client days_to_add.
"""
import fcntl
import io
import json
import os
import sys
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_panel_host import ADMIN_PASSWORD  # noqa: E402
from test_public_api_webhooks import ApiBase  # noqa: E402

ZIP_URL = ("https://github.com/RMDxRambod/RMD-Panel/releases/"
           "download/v9.9.9/RMD-PANEL-Host-cPanel.zip")


class FakeResp:
    def __init__(self, body=b"", code=200, headers=None):
        self._body = body
        self.status = code
        self.headers = headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def geturl(self):
        return ZIP_URL

    def read1(self, size):
        chunk, self._body = self._body[:size], self._body[size:]
        return chunk

    read = read1


class UpdateLivenessTest(unittest.TestCase):
    def test_silent_download_inside_budget_is_live(self):
        now = time.time()
        self.assertTrue(panel._update_run_provably_live(
            "download", now - 200, now - 150, 120, now=now))
        self.assertTrue(panel._update_run_provably_live(
            "prepare", now - 200, now - 150, 120, now=now))

    def test_mutation_phase_and_over_budget_are_stale(self):
        now = time.time()
        self.assertFalse(panel._update_run_provably_live(
            "sync", now - 200, now - 150, 120, now=now))
        # Round 62: download budget is 720s from phase start
        # (mutex wait + download deadline), not 420s.
        self.assertFalse(panel._update_run_provably_live(
            "download", now - 800, now - 150, 120, now=now))
        self.assertTrue(panel._update_run_provably_live(
            "sync", now - 200, now - 10, 120, now=now))

    def test_failed_banner_from_other_version_hidden(self):
        self.assertFalse(panel._update_last_result_visible(
            "failed: zero bytes", "0.0.1"))
        self.assertFalse(panel._update_last_result_visible(
            "failed: zero bytes", ""))
        self.assertTrue(panel._update_last_result_visible(
            "failed: zero bytes", panel.PANEL_VERSION))
        self.assertTrue(panel._update_last_result_visible(
            "ok: updated", "0.0.1"))


class UpdateDownloadTest(unittest.TestCase):
    def test_retry_after_stops_immediately(self):
        calls = []

        def opener(url, headers=None):
            calls.append(url)
            raise urllib.error.HTTPError(
                url, 403, "rate limited",
                {"Retry-After": "60"}, None)

        with self.assertRaises(
                panel._UpdateDownloadError) as ctx:
            panel._download_update_zip(
                {"version": "9.9.9", "zip_url": ZIP_URL,
                 "sha256": "0" * 64},
                opener=opener)
        self.assertTrue(ctx.exception.rate_limited)
        self.assertEqual(ctx.exception.retry_after, 60)
        self.assertEqual(len(calls), 1)

    def test_restarted_partial_replaces_stale_longer(self):
        def opener(url, headers=None):
            # Range ignored: 200 from zero, then cut short.
            return FakeResp(b"0123456789", code=200,
                            headers={"Content-Length": "1000"})

        with self.assertRaises(
                panel._UpdateDownloadError) as ctx:
            panel._download_update_bytes(
                ZIP_URL, 50 * 1024 * 1024, opener=opener,
                max_attempts=1, backoff_seconds=0,
                initial=b"x" * 100)
        self.assertTrue(ctx.exception.restarted_from_zero)
        self.assertEqual(ctx.exception.partial, b"0123456789")

    def test_proxy_fallback_on_connect_failure(self):
        seen = []

        class FakeOpener:
            def __init__(self, handlers):
                self.handlers = handlers

            def open(self, req, timeout=None):
                seen.append(self.handlers)
                if len(seen) == 1:
                    raise urllib.error.URLError("refused")
                return "via-proxy"

        def fake_build_opener(*handlers):
            return FakeOpener(handlers)

        req = urllib.request.Request(ZIP_URL)
        with mock.patch.object(
                panel.urllib.request, "build_opener",
                side_effect=fake_build_opener), \
                mock.patch.object(
                    panel.urllib.request, "getproxies",
                    return_value={
                        "https": "http://proxy.example:3128"}):
            self.assertEqual(
                panel._update_urlopen(req), "via-proxy")
        self.assertEqual(len(seen), 2)
        proxy_handlers = [h for h in seen[1] if isinstance(
            h, urllib.request.ProxyHandler)]
        self.assertEqual(
            proxy_handlers[0].proxies,
            {"https": "http://proxy.example:3128"})

    def test_mutex_never_proceeds_unlocked(self):
        import tempfile
        tmp = tempfile.mkdtemp()
        app = mock.Mock()
        with mock.patch.object(
                panel, "_update_cache_dir", return_value=tmp), \
                mock.patch.object(
                    panel, "_UPDATE_DOWNLOAD_DEADLINE_SECONDS",
                    -1):
            mutex = panel._update_download_mutex(app)
            os.makedirs(tmp, exist_ok=True)
            fh = open(mutex.path, "a+")
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                with self.assertRaises(
                        panel._UpdateDownloadError):
                    with panel._update_download_mutex(app):
                        pass
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                fh.close()


class XffTest(unittest.TestCase):
    def test_rightmost_forwarded_for_wins(self):
        class FakeApp:
            cfg = {"trust_x_forwarded_for": "1"}

        req = panel.Request(FakeApp(), {
            "REQUEST_METHOD": "GET", "PATH_INFO": "/",
            "REMOTE_ADDR": "10.0.0.1",
            "HTTP_X_FORWARDED_FOR":
                "198.51.100.99, 203.0.113.7",
            "wsgi.url_scheme": "https",
            "wsgi.input": io.BytesIO(b""),
            "CONTENT_LENGTH": "0"})
        self.assertEqual(req.ip, "203.0.113.7")


class AdvancedReauthTest(ApiBase):
    def test_key_and_webhook_mutations_need_password(self):
        resp = self.client.post_form("/admin/advanced/api-keys", {
            "action": "create", "name": "x",
            "rate_limit_per_minute": "60",
            "scopes": ["wallet:write"]})
        self.assertEqual(resp["status"], 401, resp["body"][:300])
        resp = self.client.post_form("/admin/advanced/webhooks", {
            "action": "create", "name": "x",
            "url": "https://example.com/hook",
            "events": ["order.paid"], "enabled": "1"})
        self.assertEqual(resp["status"], 401, resp["body"][:300])
        conn = self.db()
        self.assertEqual(conn.execute(
            "SELECT COUNT(*) FROM api_keys").fetchone()[0], 0)
        self.assertEqual(conn.execute(
            "SELECT COUNT(*) FROM webhooks").fetchone()[0], 0)
        conn.close()

    def test_revoked_key_cannot_be_reenabled_by_edit(self):
        _raw, info = self.make_key(["read"])
        resp = self.client.post_form("/admin/advanced/api-keys", {
            "current_password": ADMIN_PASSWORD,
            "action": "revoke", "key_id": info["id"]})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        resp = self.client.post_form("/admin/advanced/api-keys", {
            "current_password": ADMIN_PASSWORD,
            "action": "update", "key_id": info["id"],
            "name": "x", "scopes": ["read"],
            "rate_limit_per_minute": "30", "expires_at": "",
            "enabled": "1"})
        self.assertEqual(resp["status"], 400, resp["body"][:300])
        conn = self.db()
        row = conn.execute(
            "SELECT enabled, revoked_at FROM api_keys "
            "WHERE id=?", (info["id"],)).fetchone()
        conn.close()
        self.assertEqual(row["enabled"], 0)
        self.assertTrue(row["revoked_at"])


class IdempotentRenewalTest(ApiBase):
    def test_manual_reseller_renewal_replays(self):
        auth = self.auth()
        headers = dict(auth)
        headers["Idempotency-Key"] = "manual-renew-1"
        payload = {"billing_mode": "manual",
                   "manual_duration_days": 30,
                   "manual_price": 100000}
        ends = []
        for _ in range(2):
            resp = self.client.request(
                "PATCH", "/api/v1/resellers/res1",
                json_body=payload, headers=headers)
            self.assertEqual(resp["status"], 200, resp["body"])
            ends.append(json.loads(resp["body"])["data"]
                        ["reseller"]["panel_offer_expires_at"])
        self.assertEqual(ends[0], ends[1])
        self.assertEqual(
            ends[0], self.clock[0] + 30 * 86400)
        resp = self.client.request(
            "PATCH", "/api/v1/resellers/res1",
            json_body=dict(payload, manual_duration_days=31),
            headers=headers)
        self.assertEqual(resp["status"], 409, resp["body"])

    def test_client_days_to_add_replays(self):
        auth = self.auth()
        headers = dict(auth)
        headers["Idempotency-Key"] = "client-renew-1"
        expiries = []
        for _ in range(2):
            resp = self.client.request(
                "PATCH", "/api/v1/clients/user1",
                json_body={"days_to_add": 30}, headers=headers)
            self.assertEqual(resp["status"], 200, resp["body"])
            expiries.append(
                json.loads(resp["body"])["expires_at"])
        self.assertEqual(expiries[0], expiries[1])
        self.assertEqual(
            expiries[0], self.clock[0] + 60 * 86400)


if __name__ == "__main__":
    unittest.main()
