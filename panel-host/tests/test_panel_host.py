# -*- coding: utf-8 -*-
"""unittest suite with an in-process WSGI harness (no server needed).

Run from panel-host/:  python3 -m unittest discover -s tests -v
"""

import base64
import io
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import unittest
from urllib.parse import urlencode

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

from app import b64_decode_loose, create_app, hash_password  # noqa: E402

ADMIN_PASSWORD = "test-admin-password"


class FakeTelegramTransport:
    """Offline Telegram API double, including webhook registration."""

    def __init__(self):
        self.calls = []
        self.webhook = {}
        self.fail_with = None
        self._message_id = 1000

    def __call__(self, url, payload, timeout):
        method = url.rsplit("/", 1)[-1]
        self.calls.append((method, dict(payload or {})))
        if self.fail_with:
            return {"ok": False, "description": self.fail_with}
        if method == "getMe":
            return {"ok": True, "result": {
                "id": 1, "username": "RambodSalesBot"}}
        if method == "setWebhook":
            self.webhook = dict(payload)
            return {"ok": True, "result": True}
        if method == "deleteWebhook":
            self.webhook = {}
            return {"ok": True, "result": True}
        if method == "getWebhookInfo":
            return {"ok": True, "result": {
                "url": self.webhook.get("url", ""),
                "pending_update_count": 0}}
        self._message_id += 1
        return {"ok": True, "result": {"message_id": self._message_id}}


class Client:
    """Minimal WSGI test client with a cookie jar."""

    def __init__(self, wsgi_app):
        self.app = wsgi_app
        self.cookies = {}

    def request(self, method, path, form=None, json_body=None,
                headers=None):
        if "?" in path:
            path_info, query = path.split("?", 1)
        else:
            path_info, query = path, ""
        body = b""
        content_type = ""
        if form is not None:
            body = urlencode(form, doseq=True).encode()
            content_type = "application/x-www-form-urlencoded"
        elif json_body is not None:
            body = json.dumps(json_body).encode()
            content_type = "application/json"
        # Host split: customer API paths go to the neutral connect host,
        # everything else to the master host, unless a test overrides
        # the Host header explicitly (host-routing tests).
        if path_info in ("/api/activate", "/api/heartbeat",
                         "/api/update-check",
                         "/api/node/join", "/api/node/heartbeat"):
            default_host = "connect.example.com"
        elif path_info == "/reseller" or \
                path_info.startswith("/reseller/"):
            # Resellers sign in on their own subdomain.
            default_host = "reseller.example.com"
        else:
            default_host = "panel.example.com"
        environ = {
            "HTTP_HOST": default_host,
            "REQUEST_METHOD": method,
            "PATH_INFO": path_info,
            "QUERY_STRING": query,
            "CONTENT_TYPE": content_type,
            "CONTENT_LENGTH": str(len(body)),
            "wsgi.input": io.BytesIO(body),
            "wsgi.url_scheme": "https",
            "REMOTE_ADDR": "198.51.100.7",
            "HTTP_COOKIE": "; ".join(
                "%s=%s" % kv for kv in self.cookies.items()),
        }
        for name, value in (headers or {}).items():
            environ["HTTP_" + name.upper().replace("-", "_")] = value
        captured = {}

        def start_response(status, headers):
            captured["status"] = int(status.split()[0])
            captured["headers"] = headers

        chunks = self.app(environ, start_response)
        raw = b"".join(chunks)
        for name, value in captured["headers"]:
            if name.lower() == "set-cookie":
                pair = value.split(";")[0]
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    if v:
                        self.cookies[k.strip()] = v.strip()
                    else:
                        self.cookies.pop(k.strip(), None)
        captured["body"] = raw.decode("utf-8", "replace")
        captured["set_cookies"] = [v for n, v in captured["headers"]
                                   if n.lower() == "set-cookie"]
        return captured

    def get(self, path):
        return self.request("GET", path)

    def post_form(self, path, form, csrf=True):
        form = dict(form)
        if csrf and "wpd_csrf" in self.cookies:
            form.setdefault("csrf", self.cookies["wpd_csrf"])
        return self.request("POST", path, form=form)

    def post_json(self, path, obj, headers=None):
        return self.request("POST", path, json_body=obj, headers=headers)


def make_client(test_case, **overrides):
    tmp = tempfile.mkdtemp(prefix="wpd-panel-test-")
    # Every test DB lives here; without cleanup a full suite
    # leaks >1000 dirs and fills /tmp (tmpfs) mid-run.
    test_case.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
    cfg = {
        "db_path": os.path.join(tmp, "panel.db"),
        "admin_password_hash": hash_password(ADMIN_PASSWORD,
                                             iterations=1000),
        "setup_token": "",
        "cookie_secure": "1",
        "telegram_transport": FakeTelegramTransport(),
    }
    cfg.update(overrides)
    wsgi_app = create_app(cfg)
    # Tests jump the fake clock by days (expiry/billing); the
    # production 12h session idle timeout would log the admin
    # out mid-test for an unrelated reason. Idle behaviour has
    # its own explicit tests that turn it back on.
    _conn = sqlite3.connect(cfg["db_path"])
    try:
        _conn.execute(
            "INSERT INTO settings(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            ("session_idle_minutes", "0"))
        _conn.commit()
    finally:
        _conn.close()
    client = Client(wsgi_app)
    client.cookies["wpd_lang"] = "en"
    client.db_path = cfg["db_path"]
    client.telegram_transport = cfg["telegram_transport"]
    return client


def login(client, username="admin", password=ADMIN_PASSWORD, **extra):
    client.get("/login")
    form = {"username": username, "password": password}
    form.update(extra)
    resp = client.post_form("/login", form)
    assert resp["status"] == 302, resp["body"]
    return resp





class AdminAuthTest(unittest.TestCase):
    def test_login_csrf_and_cookie_flags(self):
        client = make_client(self)
        resp = client.get("/admin/dashboard")
        self.assertEqual(resp["status"], 302)  # redirect to login
        client.get("/login")
        # wrong password
        resp = client.post_form("/login", {"username": "admin",
                                           "password": "wrong-password"})
        self.assertEqual(resp["status"], 401)
        # missing CSRF
        resp = client.request("POST", "/login",
                              form={"password": ADMIN_PASSWORD})
        self.assertEqual(resp["status"], 403)
        # correct login: HttpOnly + SameSite + Secure session cookie
        resp = client.post_form("/login", {"username": "admin",
                                           "password": ADMIN_PASSWORD})
        self.assertEqual(resp["status"], 302)
        session_cookies = [c for c in resp["set_cookies"]
                           if c.startswith("wpd_session=")]
        self.assertTrue(session_cookies)
        self.assertIn("HttpOnly", session_cookies[0])
        self.assertIn("SameSite=Lax", session_cookies[0])
        self.assertIn("Secure", session_cookies[0])
        resp = client.get("/admin/dashboard")
        self.assertEqual(resp["status"], 200)
        # admin POST without CSRF is rejected
        resp = client.request("POST", "/admin/nodes/gateways/new",
                              form={"name": "x"})
        self.assertEqual(resp["status"], 403)

    def test_setup_flow(self):
        client = make_client(self, admin_password_hash="",
                             setup_token="setup-secret-token")
        resp = client.get("/login")
        self.assertEqual(resp["status"], 302)
        client.get("/setup")
        resp = client.post_form("/setup", {
            "setup_token": "wrong", "username": "adminuser",
            "password": "long-enough-pass",
            "password2": "long-enough-pass"})
        self.assertEqual(resp["status"], 403)
        resp = client.post_form("/setup", {
            "setup_token": "setup-secret-token", "username": "adminuser",
            "password": "long-enough-pass",
            "password2": "long-enough-pass"})
        self.assertEqual(resp["status"], 302)
        # setup is now closed
        resp = client.get("/setup")
        self.assertEqual(resp["status"], 302)
        # and the new password works
        client.get("/login")
        resp = client.post_form("/login", {"username": "adminuser",
                                           "password": "long-enough-pass"})
        self.assertEqual(resp["status"], 302)




if __name__ == "__main__":
    unittest.main()
