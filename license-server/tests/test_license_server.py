# -*- coding: utf-8 -*-
"""unittest suite with an in-process WSGI harness (no server needed).

Run from license-server/:  python3 -m unittest discover -s tests -v
"""

import base64
import io
import json
import os
import re
import sqlite3
import sys
import tempfile
import unittest
from urllib.parse import urlencode

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import ed25519  # noqa: E402
from app import b64_decode_loose, create_app, hash_password  # noqa: E402

TEST_SEED = bytes(range(32))  # test-only seed, never a real key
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
    tmp = tempfile.mkdtemp(prefix="wpd-license-test-")
    cfg = {
        "db_path": os.path.join(tmp, "licenses.db"),
        "private_key_b64": base64.b64encode(TEST_SEED).decode(),
        "private_key_file": "",
        "admin_password_hash": hash_password(ADMIN_PASSWORD,
                                             iterations=1000),
        "setup_token": "",
        "cookie_secure": "1",
        "telegram_transport": FakeTelegramTransport(),
    }
    cfg.update(overrides)
    wsgi_app = create_app(cfg)
    client = Client(wsgi_app)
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




def decode_token(token):
    parts = token.split(".")
    assert parts[0] == "WPDNS1" and len(parts) == 3, token
    payload = json.loads(b64_decode_loose(parts[1]).decode("utf-8"))
    signature = b64_decode_loose(parts[2])
    return payload, signature, parts[1]


class Ed25519Test(unittest.TestCase):
    def test_rfc8032_vector_1(self):
        seed = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae"
            "7f60")
        pub = ed25519.public_key_from_seed(seed)
        self.assertEqual(
            pub.hex(),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f70"
            "7511a")
        sig = ed25519.sign(seed, b"")
        self.assertEqual(
            sig.hex(),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224"
            "901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe246551414"
            "38e7a100b")
        self.assertTrue(ed25519.verify(pub, b"", sig))
        self.assertFalse(ed25519.verify(pub, b"x", sig))

    def test_rfc8032_vector_2(self):
        # Cross-checked against OpenSSL 3.0 pkeyutl during development.
        seed = bytes.fromhex(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb"
            "8a6fb")
        pub = ed25519.public_key_from_seed(seed)
        self.assertEqual(
            pub.hex(),
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af"
            "4660c")
        sig = ed25519.sign(seed, bytes([0x72]))
        self.assertEqual(
            sig.hex(),
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebd"
            "b69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d29"
            "1612bb0c00")
        self.assertTrue(ed25519.verify(pub, bytes([0x72]), sig))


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
