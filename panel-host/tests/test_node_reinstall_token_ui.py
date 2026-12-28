# -*- coding: utf-8 -*-
"""Reinstall token choice in the host panel (admin + reseller).

Both reinstall modes are visible wherever node install/reinstall
commands are shown: default keeps the current token (no new join
code, no re-approval); --new-token rotates it (old token revoked,
same identity/time/data, no re-approval). The token/connection
status comes from stored state only; no raw token ever renders,
and the initial install command is unchanged.

Run from panel-host/:  python3 -m unittest \
    tests.test_node_reinstall_token_ui -v
"""

import json
import os
import re
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_panel_host import Client, login, make_client  # noqa: E402

CONNECT = {"Host": "connect.example.com"}
JOIN_CODE_RE = re.compile(r"(rmd_join_[A-Za-z0-9_-]+)")
BASE = ("curl -fsSL https://github.com/RMDxRambod/RMD-Panel/"
        "releases/latest/download/install-rmd-node.sh "
        "| sudo bash -s -- reinstall --name %s --yes")
INITIAL_INSTALL = ("curl -fsSL https://github.com/RMDxRambod/"
                   "RMD-Panel/releases/latest/download/"
                   "install-rmd-node.sh | sudo bash -s -- install")


class NodeReinstallTokenUiTest(unittest.TestCase):
    def setUp(self):
        self.clock = [1_800_000_000]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0])
        login(self.client)
        self.client.get("/lang/fa")

    def db(self, sql, params=()):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        try:
            return [dict(r) for r in
                    conn.execute(sql, params).fetchall()]
        finally:
            conn.close()

    def join(self, code, instance="inst-1"):
        return self.client.request(
            "POST", "/api/node/join",
            json_body={"join_code": code, "instance_id": instance,
                       "domain": "gw.example.com",
                       "server_ip": "203.0.113.5",
                       "version": "1.2.3"},
            headers=CONNECT)

    def heartbeat(self, credential, instance="inst-1"):
        return self.client.request(
            "POST", "/api/node/heartbeat",
            json_body={"instance_id": instance},
            headers=dict(CONNECT,
                         Authorization="Bearer " + credential))

    def assert_both_modes(self, body, name, status=True):
        same = BASE % name
        self.assertIn(same, body)
        self.assertIn(same + " --new-token", body)
        texts = [
            "نصب مجدد / آپدیت نود و چرخش توکن",
            "همان توکن قبلی (پیش‌فرض)",
            "توکن فعلی نگه داشته می‌شود؛ کد اتصال تازه و "
            "تأیید دوباره لازم نیست",
            "توکن جدید (چرخش توکن)",
            "توکن تازه صادر و توکن قبلی باطل می‌شود؛ همان "
            "هویت و تایم و داده حفظ می‌شود و تأیید دوباره "
            "لازم نیست",
        ]
        if status:
            texts.append("وضعیت توکن")
        for text in texts:
            self.assertIn(text, body)

    def test_admin_nodes_page_both_modes_status_no_raw_token(self):
        resp = self.client.post_form(
            "/admin/nodes/gateways/new", {"name": "node1"})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        code = JOIN_CODE_RE.search(resp["body"]).group(1)
        # Join-code page already shows both reinstall modes.
        self.assert_both_modes(resp["body"], "node1")
        gw = self.db("SELECT * FROM gateways WHERE name='node1'")[0]
        joined = json.loads(self.join(code)["body"])
        provisional = joined["credential"]
        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/approve" % gw["id"], {})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        final = json.loads(
            self.heartbeat(provisional)["body"])["credential"]
        self.assertEqual(self.heartbeat(final)["status"], 200)

        page = self.client.get("/admin/nodes")["body"]
        self.assert_both_modes(page, "node1")
        self.assertIn("توکن فعلی نهایی و تأییدشده است؛ چرخشی در "
                      "انتظار نیست", page)
        self.assertIn("اتصال: آنلاین", page)
        for secret in (code, provisional, final):
            self.assertNotIn(secret, page)
        self.assertNotIn("rmd_node_", page)
        self.assertNotIn("rmd_join_", page)

        # Rotation started from the panel: status flips to pending
        # delivery/confirmation, still without any raw token.
        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/rotate-credential" % gw["id"],
            {})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        page = self.client.get("/admin/nodes")["body"]
        self.assert_both_modes(page, "node1")
        self.assertIn("توکن جدید صادر شده و منتظر تأیید نود است",
                      page)
        self.assertIn("آخرین چرخش", page)
        self.assertNotIn(final, page)
        self.assertNotIn("rmd_node_", page)

        # Advanced/API guide: initial install command unchanged,
        # plus both reinstall modes with the name placeholder.
        advanced = self.client.get(
            "/admin/settings?tab=advanced")["body"]
        self.assertIn(INITIAL_INSTALL, advanced)
        self.assert_both_modes(advanced, "&lt;نام-نود&gt;",
                               status=False)

    def test_reseller_nodes_page_both_modes_no_raw_token(self):
        form = {"username": "ownres", "password": "Reseller-Pass-1",
                "name": "ownres", "brand_name": "ownres",
                "max_users": "10", "traffic_cap_gb": "100",
                "expires_at_input": "",
                "allowed_plans": ["gaming"],
                "node_mode": "own", "node_ids": []}
        resp = self.client.post_form("/admin/resellers/new", form)
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        rc = Client(self.client.app)
        rc.get("/reseller/login")
        resp = rc.post_form(
            "/reseller/login",
            {"username": "ownres", "password": "Reseller-Pass-1"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        rc.get("/lang/fa")
        resp = rc.post_form("/reseller/nodes/gateways/new",
                            {"name": "own-gw"})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        code = JOIN_CODE_RE.search(resp["body"]).group(1)
        # Initial install command unchanged on the join page, and
        # both reinstall modes are shown there too.
        self.assertIn(
            "curl -fsSL https://github.com/RMDxRambod/RMD-Panel/"
            "releases/latest/download/install-rmd-node.sh | "
            "sudo bash -s -- install",
            resp["body"])
        self.assert_both_modes(resp["body"], "own-gw")
        gw = self.db("SELECT * FROM gateways WHERE name='own-gw'")[0]
        joined = json.loads(self.join(code, "inst-own")["body"])
        provisional = joined["credential"]
        resp = rc.post_form(
            "/reseller/nodes/gateways/%s/approve" % gw["id"], {})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        final = json.loads(self.heartbeat(
            provisional, "inst-own")["body"])["credential"]
        self.assertEqual(
            self.heartbeat(final, "inst-own")["status"], 200)

        page = rc.get("/reseller/nodes")["body"]
        self.assert_both_modes(page, "own-gw")
        self.assertIn("توکن فعلی نهایی و تأییدشده است", page)
        for secret in (code, provisional, final):
            self.assertNotIn(secret, page)
        self.assertNotIn("rmd_node_", page)
        self.assertNotIn("rmd_join_", page)

    def test_unsafe_gateway_name_uses_placeholder(self):
        # A panel-side name the installer would reject (or that
        # carries shell syntax) is never embedded in the command.
        resp = self.client.post_form(
            "/admin/nodes/gateways/new",
            {"name": "نود من; rm -rf /"})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        page = self.client.get("/admin/nodes")["body"]
        self.assert_both_modes(page, "&lt;نام-نود&gt;")
        self.assertIn("به‌جای &lt;نام-نود&gt; نام نصب‌شدهٔ نود",
                      page)
        self.assertNotIn("--name نود", page)
        self.assertNotIn("reinstall --name نود من;", page)
        # Not connected / no token yet: status says so plainly.
        self.assertIn("توکنی صادر نشده یا باطل شده است", page)


if __name__ == "__main__":
    unittest.main()
