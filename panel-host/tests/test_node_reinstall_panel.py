# -*- coding: utf-8 -*-
"""In-panel node reinstall (host panel): owner-only button,
heartbeat directive + reported status, both token modes, expiry.

Contract: heartbeat answer carries
  reinstall {id, new_token, requested_at, expires_at}
and the node reports back in its heartbeat request
  reinstall_status {id, state, message, updated_at}
with state running|succeeded|failed|rolled_back. No raw token
ever renders; the initial install command is unchanged.

Run from panel-host/:  python3 -m unittest \
    tests.test_node_reinstall_panel -v
"""

import json
import os
import re
import sqlite3
import sys
import unittest
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_panel_host import Client, login, make_client  # noqa: E402

CONNECT = {"Host": "connect.example.com"}
JOIN_CODE_RE = re.compile(r"(rmd_join_[A-Za-z0-9_-]+)")
INITIAL_INSTALL = ("curl -fsSL https://github.com/RMDxRambod/"
                   "RMD-Panel/releases/latest/download/"
                   "install-rmd-node.sh | sudo bash -s -- install")


class NodeReinstallPanelTest(unittest.TestCase):
    def setUp(self):
        self.clock = [1_800_000_000]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0])
        login(self.client)
        self.client.get("/lang/fa")

    # -- helpers -------------------------------------------------
    def db(self, sql, params=()):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        try:
            return [dict(r) for r in
                    conn.execute(sql, params).fetchall()]
        finally:
            conn.close()

    def gateway(self, name):
        return self.db(
            "SELECT * FROM gateways WHERE name=?", (name,))[0]

    def join(self, code, instance):
        return self.client.request(
            "POST", "/api/node/join",
            json_body={"join_code": code, "instance_id": instance,
                       "domain": "gw.example.com",
                       "server_ip": "203.0.113.5",
                       "version": "1.2.3"},
            headers=CONNECT)

    def heartbeat(self, credential, instance, extra=None):
        body = {"instance_id": instance}
        body.update(extra or {})
        return self.client.request(
            "POST", "/api/node/heartbeat", json_body=body,
            headers=dict(CONNECT,
                         Authorization="Bearer " + credential))

    def report(self, credential, instance, request_id, state,
               message):
        return self.heartbeat(credential, instance, {
            "reinstall_status": {
                "id": request_id, "state": state,
                "message": message,
                "updated_at": self.clock[0]}})

    def approved_master_node(self, name, instance):
        resp = self.client.post_form(
            "/admin/nodes/gateways/new", {"name": name})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        code = JOIN_CODE_RE.search(resp["body"]).group(1)
        gw = self.gateway(name)
        provisional = json.loads(
            self.join(code, instance)["body"])["credential"]
        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/approve" % gw["id"], {})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        final = json.loads(self.heartbeat(
            provisional, instance)["body"])["credential"]
        self.assertEqual(
            self.heartbeat(final, instance)["status"], 200)
        return self.gateway(name), final

    def make_reseller(self, username):
        form = {"username": username,
                "password": "Reseller-Pass-1",
                "name": username, "brand_name": username,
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
            {"username": username,
             "password": "Reseller-Pass-1"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        rc.get("/lang/fa")
        return rc

    def approved_reseller_node(self, rc, name, instance):
        resp = rc.post_form("/reseller/nodes/gateways/new",
                            {"name": name})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        code = JOIN_CODE_RE.search(resp["body"]).group(1)
        gw = self.gateway(name)
        provisional = json.loads(
            self.join(code, instance)["body"])["credential"]
        resp = rc.post_form(
            "/reseller/nodes/gateways/%s/approve" % gw["id"], {})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        final = json.loads(self.heartbeat(
            provisional, instance)["body"])["credential"]
        self.assertEqual(
            self.heartbeat(final, instance)["status"], 200)
        return self.gateway(name), final

    def request_reinstall(self, client, base, gateway_id,
                          mode="same", confirm=True):
        form = {"reinstall_token_mode": mode}
        if confirm:
            form["reinstall_confirm"] = "1"
        return client.post_form(
            "%s/nodes/gateways/%s/reinstall" % (base, gateway_id),
            form)

    # -- admin / master node -------------------------------------
    def test_admin_same_then_new_token_full_cycle(self):
        gw, final = self.approved_master_node("node1", "inst-1")
        action = "/admin/nodes/gateways/%s/reinstall" % gw["id"]

        page = self.client.get("/admin/nodes")["body"]
        self.assertIn('action="%s"' % action, page)
        self.assertIn("<h3>عملیات</h3><h3>نصب مجدد نود</h3>", page)
        self.assertIn(">نصب مجدد نود</button>", page)
        self.assertIn('name="reinstall_token_mode" value="same"',
                      page)
        self.assertIn('name="reinstall_token_mode" value="new"',
                      page)
        self.assertIn('name="reinstall_confirm"', page)
        self.assertIn("هویت نود، کاربران، مصرف و زمان "
                      "باقی‌مانده حفظ می‌شود", page)
        self.assertNotIn(final, page)
        self.assertNotIn("rmd_node_", page)
        advanced = self.client.get(
            "/admin/settings?tab=advanced")["body"]
        self.assertIn(INITIAL_INSTALL, advanced)

        # No explicit confirmation -> nothing is requested.
        resp = self.request_reinstall(
            self.client, "/admin", gw["id"], confirm=False)
        self.assertEqual(resp["status"], 400, resp["body"][:300])
        self.assertEqual(self.gateway("node1")["reinstall_id"],
                         "")

        # Same-token request: stored pending, delivered on the
        # node's next heartbeat with the exact contract fields.
        resp = self.request_reinstall(
            self.client, "/admin", gw["id"], mode="same")
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        row = self.gateway("node1")
        self.assertEqual(row["reinstall_state"], "pending")
        self.assertEqual(row["reinstall_new_token"], 0)
        self.assertEqual(row["reinstall_requested_at"],
                         self.clock[0])
        # Round 48: stored expiry is the 24-hour offline
        # queue bound; the 30-minute execution window starts
        # at first heartbeat delivery (asserted below).
        self.assertEqual(row["reinstall_expires_at"],
                         self.clock[0] + 86400)
        uuid.UUID(row["reinstall_id"])  # a real uuid
        page = self.client.get("/admin/nodes")["body"]
        self.assertIn("وضعیت نصب مجدد", page)
        self.assertIn("در انتظار", page)
        self.assertIn("همان توکن قبلی", page)

        # Simultaneous duplicate is rejected, id unchanged.
        resp = self.request_reinstall(
            self.client, "/admin", gw["id"], mode="new")
        self.assertEqual(resp["status"], 400, resp["body"][:300])
        self.assertIn("درخواست دومی ثبت نشد", resp["body"])
        self.assertEqual(self.gateway("node1")["reinstall_id"],
                         row["reinstall_id"])

        body = json.loads(
            self.heartbeat(final, "inst-1")["body"])
        self.assertEqual(body["reinstall"], {
            "id": row["reinstall_id"], "new_token": False,
            "requested_at": self.clock[0],
            "expires_at": self.clock[0] + 1800})

        # Running report (with a token-shaped leak attempt in
        # the message) is stored sanitized and shown.
        resp = self.report(
            final, "inst-1", row["reinstall_id"], "running",
            "در حال نصب مجدد rmd_node_secretvalue123")
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        row = self.gateway("node1")
        self.assertEqual(row["reinstall_state"], "running")
        self.assertNotIn("rmd_node_", row["reinstall_message"])
        page = self.client.get("/admin/nodes")["body"]
        self.assertIn("در حال نصب مجدد", page)
        self.assertNotIn("rmd_node_", page)
        self.assertNotIn(final, page)

        # Succeeded: shown as success, directive stops, and a
        # late running report cannot regress the terminal state.
        self.report(final, "inst-1", row["reinstall_id"],
                    "succeeded", "نصب مجدد کامل شد")
        page = self.client.get("/admin/nodes")["body"]
        self.assertIn("موفق (گزارش خود نود)", page)
        self.assertIn("نصب مجدد کامل شد", page)
        body = json.loads(
            self.heartbeat(final, "inst-1")["body"])
        self.assertNotIn("reinstall", body)
        self.report(final, "inst-1", row["reinstall_id"],
                    "running", "دیر رسید")
        self.assertEqual(self.gateway("node1")["reinstall_state"],
                         "succeeded")

        # New-token request: directive carries new_token=true;
        # a failed report is shown honestly as failed.
        resp = self.request_reinstall(
            self.client, "/admin", gw["id"], mode="new")
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        row = self.gateway("node1")
        self.assertEqual(row["reinstall_new_token"], 1)
        body = json.loads(
            self.heartbeat(final, "inst-1")["body"])
        self.assertEqual(body["reinstall"]["id"],
                         row["reinstall_id"])
        self.assertIs(body["reinstall"]["new_token"], True)
        self.report(final, "inst-1", row["reinstall_id"],
                    "failed", "دانلود ناموفق بود")
        page = self.client.get("/admin/nodes")["body"]
        self.assertIn("ناموفق (گزارش خود نود)", page)
        self.assertIn("توکن جدید", page)
        self.assertIn("دانلود ناموفق بود", page)

        # Rolled-back report is its own honest state.
        resp = self.request_reinstall(
            self.client, "/admin", gw["id"], mode="same")
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        row = self.gateway("node1")
        self.report(final, "inst-1", row["reinstall_id"],
                    "rolled_back", "به نسخهٔ قبلی برگشت")
        page = self.client.get("/admin/nodes")["body"]
        self.assertIn("rollback", page)
        self.assertIn("به نسخهٔ قبلی برگشت", page)

    def test_expiry_is_unknown_then_fresh_request_and_late_report(
            self):
        gw, final = self.approved_master_node("node2", "inst-2")
        resp = self.request_reinstall(
            self.client, "/admin", gw["id"], mode="same")
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        first_id = self.gateway("node2")["reinstall_id"]

        # Round 48: two hours offline is still queued (24-hour
        # bound), not expired; first heartbeat delivers it
        # with a fresh 30-minute execution window.
        self.clock[0] += 7200
        page = self.client.get("/admin/nodes")["body"]
        self.assertIn("در انتظار", page)
        self.assertIn("صف آفلاین ۲۴ ساعته", page)
        body = json.loads(
            self.heartbeat(final, "inst-2")["body"])
        self.assertEqual(body["reinstall"]["id"], first_id)
        self.assertEqual(body["reinstall"]["expires_at"],
                         self.clock[0] + 1800)
        # Re-delivery never extends the execution window.
        self.clock[0] += 600
        body = json.loads(
            self.heartbeat(final, "inst-2")["body"])
        self.assertEqual(body["reinstall"]["expires_at"],
                         self.clock[0] - 600 + 1800)

        # Execution deadline passes with no node report:
        # unknown, never success, directive no longer sent.
        self.clock[0] += 1201
        page = self.client.get("/admin/nodes")["body"]
        self.assertIn("نامشخص/ناموفق", page)
        self.assertIn("موفقیت تأیید نشده است", page)
        body = json.loads(
            self.heartbeat(final, "inst-2")["body"])
        self.assertNotIn("reinstall", body)

        # A fresh request is allowed after expiry; the old id's
        # late report is ignored against the new request.
        resp = self.request_reinstall(
            self.client, "/admin", gw["id"], mode="new")
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        second_id = self.gateway("node2")["reinstall_id"]
        self.assertNotEqual(second_id, first_id)
        self.report(final, "inst-2", first_id, "succeeded",
                    "گزارش قدیمی")
        row = self.gateway("node2")
        self.assertEqual(row["reinstall_state"], "pending")
        self.assertEqual(row["reinstall_id"], second_id)

        # A late terminal report for the current id, even
        # after its 24-hour queue bound, replaces "unknown"
        # with the truth.
        self.clock[0] += 86401
        page = self.client.get("/admin/nodes")["body"]
        self.assertIn("نامشخص/ناموفق", page)
        self.report(final, "inst-2", second_id, "succeeded",
                    "دیر ولی کامل شد")
        page = self.client.get("/admin/nodes")["body"]
        self.assertIn("موفق (گزارش خود نود)", page)
        self.assertIn("دیر ولی کامل شد", page)

    def test_not_approved_node_cannot_be_reinstalled(self):
        resp = self.client.post_form(
            "/admin/nodes/gateways/new", {"name": "node3"})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        gw = self.gateway("node3")
        page = self.client.get("/admin/nodes")["body"]
        self.assertNotIn(
            'action="/admin/nodes/gateways/%s/reinstall"'
            % gw["id"], page)
        resp = self.request_reinstall(
            self.client, "/admin", gw["id"], mode="same")
        self.assertEqual(resp["status"], 400, resp["body"][:300])
        self.assertEqual(self.gateway("node3")["reinstall_id"],
                         "")

    # -- reseller owner / non-owner ------------------------------
    def test_reseller_owner_only(self):
        master, _final = self.approved_master_node(
            "master1", "inst-master")
        owner = self.make_reseller("ownres")
        gw, final = self.approved_reseller_node(
            owner, "own-gw", "inst-own")
        other = self.make_reseller("otherres")
        other_gw, _ofinal = self.approved_reseller_node(
            other, "other-gw", "inst-other")

        # Owner sees the button on their own node card.
        page = owner.get("/reseller/nodes")["body"]
        self.assertIn(
            'action="/reseller/nodes/gateways/%s/reinstall"'
            % gw["id"], page)
        self.assertIn(">نصب مجدد نود</button>", page)
        self.assertIn("هویت نود، کاربران، مصرف و زمان "
                      "باقی‌مانده حفظ می‌شود", page)
        self.assertNotIn(final, page)
        self.assertNotIn("rmd_node_", page)

        # Admin sees the reseller node but gets no reinstall
        # form for it (only its owner may request it), while
        # the master node's form is there.
        admin_page = self.client.get("/admin/nodes")["body"]
        self.assertIn(
            'action="/admin/nodes/gateways/%s/reinstall"'
            % master["id"], admin_page)
        self.assertNotIn(
            'action="/admin/nodes/gateways/%s/reinstall"'
            % gw["id"], admin_page)
        self.assertIn("فقط توسط صاحب همین نود", admin_page)

        # Non-owners cannot start it: admin on the reseller
        # node, another reseller on it, owner on the master
        # node and on the other reseller's node.
        resp = self.request_reinstall(
            self.client, "/admin", gw["id"], mode="same")
        self.assertEqual(resp["status"], 403, resp["body"][:300])
        for client, target in ((other, gw["id"]),
                               (owner, master["id"]),
                               (owner, other_gw["id"])):
            resp = self.request_reinstall(
                client, "/reseller", target, mode="same")
            self.assertEqual(resp["status"], 404,
                             resp["body"][:300])
        self.assertEqual(self.gateway("own-gw")["reinstall_id"],
                         "")
        self.assertEqual(
            self.gateway("master1")["reinstall_id"], "")
        self.assertEqual(
            self.gateway("other-gw")["reinstall_id"], "")

        # The owner can, with a new token; directive + status
        # round-trip through heartbeat and back to their page.
        resp = self.request_reinstall(
            owner, "/reseller", gw["id"], mode="new")
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        row = self.gateway("own-gw")
        body = json.loads(
            self.heartbeat(final, "inst-own")["body"])
        self.assertEqual(body["reinstall"], {
            "id": row["reinstall_id"], "new_token": True,
            "requested_at": self.clock[0],
            "expires_at": self.clock[0] + 1800})
        self.report(final, "inst-own", row["reinstall_id"],
                    "running", "در حال نصب مجدد")
        page = owner.get("/reseller/nodes")["body"]
        self.assertIn("در حال نصب مجدد", page)
        self.report(final, "inst-own", row["reinstall_id"],
                    "succeeded", "نصب مجدد کامل شد")
        page = owner.get("/reseller/nodes")["body"]
        self.assertIn("موفق (گزارش خود نود)", page)
        self.assertIn("نصب مجدد کامل شد", page)
        self.assertNotIn(final, page)
        self.assertNotIn("rmd_node_", page)


if __name__ == "__main__":
    unittest.main()
