# -*- coding: utf-8 -*-
"""Round-13 regressions (host panel, 10 bugs): retention deleted
the miniapp initData tombstone at session expiry (replay window),
miniapp scope was not bound to the host (master shop on reseller
domains and vice versa), viewer saw dead POST forms and the sales
card number, update/rollback failures rendered as success, the
per-node connection guide was stored but never applied, renaming
the primary admin silently killed the live session, miniapp
discount edits left a stale quoted amount, a refresh failure
after a successful miniapp operation read as operation failure
(and re-armed the pay button), label association grabbed the
hidden CSRF input, and miniapp payment methods / confirm-sheet
focus / local validation lacked radio semantics, safe initial
focus, aria-invalid and focus."""

import json
import os
import re
import shutil
import sqlite3
import time
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import miniapp  # noqa: E402
from test_panel_host import (  # noqa: E402
    ADMIN_PASSWORD, Client, login, make_client)

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOW = 1_800_000_000
MASTER_HOST = {"Host": "panel.example.com"}
RESELLER_HOST = {"Host": "reseller.example.com"}


def source(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as fh:
        return fh.read()


class Round13Base(unittest.TestCase):
    def setUp(self):
        self.clock = [NOW]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0])
        login(self.client)
        self.panel = self.client.app.panel_app

    def conn(self):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def execute(self, sql, args=()):
        conn = self.conn()
        try:
            conn.execute(sql, args)
            conn.commit()
        finally:
            conn.close()

    def db(self, sql, args=()):
        conn = self.conn()
        try:
            return [dict(r) for r in
                    conn.execute(sql, args).fetchall()]
        finally:
            conn.close()

    def seed_node_user(self):
        self.execute(
            "INSERT INTO gateways(id,name,domain,server_ip,enabled,"
            "approval_status,created_at,updated_at) VALUES('gw1',"
            "'gw1','gw.example.com','203.0.113.5',1,'approved',?,?)",
            (NOW, NOW))
        self.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,"
            "enabled,created_at,updated_at) VALUES('node1',"
            "'gw1','tenant1','node1',1,?,?)", (NOW, NOW))
        self.execute(
            "INSERT INTO node_users(id,node_id,username,customer,"
            "enabled,created_at,updated_at) VALUES('u1','node1',"
            "'alice','Alice',1,?,?)", (NOW, NOW))

    def make_reseller(self):
        resp = self.client.post_form("/admin/resellers/new", {
            "username": "shop1", "password": "Reseller-Pass-1",
            "name": "shop1", "brand_name": "shop1",
            "max_users": "10", "traffic_cap_gb": "100",
            "expires_at_input": "", "allowed_plans": ["gaming"],
            "node_mode": "own", "node_ids": []})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        return self.db("SELECT id FROM resellers")[0]["id"]


class RetentionTombstoneTest(Round13Base):
    def test_expired_session_row_kept_until_initdata_too_old(self):
        self.assertEqual(
            master.MINIAPP_INITDATA_TOMBSTONE_SECONDS,
            miniapp.INITDATA_MAX_AGE + 300)
        rows = [
            # Session expired 30 min after login; initData still
            # replayable -> tombstone must survive retention.
            ("fresh", NOW - miniapp.SESSION_TTL, NOW - 1),
            # Boundary: auth_date may be created+300 (skew), so at
            # created+3900 the payload is still just valid.
            ("edge", NOW - 3900, NOW - 2000),
            # Past the whole window: pruned.
            ("old", NOW - 3901, NOW - 2000),
            # Live session: never pruned.
            ("live", NOW - 3901, NOW + 600),
        ]
        for name, created, expires in rows:
            self.execute(
                "INSERT INTO miniapp_sessions(token_hash,scope,"
                "telegram_user_id,username,csrf_hash,init_hash,"
                "created_at,expires_at) VALUES(?,?,?,?,?,?,?,?)",
                (name, "main", "111", "buyer", "c" + name,
                 "i" + name, created, expires))
        conn = self.panel.db()
        try:
            master.prune_retention(conn, NOW)
            conn.commit()
        finally:
            conn.close()
        kept = {r["token_hash"] for r in self.db(
            "SELECT token_hash FROM miniapp_sessions")}
        self.assertEqual(kept, {"fresh", "edge", "live"})


class MiniappHostBindingTest(Round13Base):
    def test_scope_bound_to_host(self):
        rid = self.make_reseller()
        # Main shop only on the central domain.
        self.assertEqual(self.client.request(
            "GET", "/miniapp", headers=MASTER_HOST)["status"], 200)
        resp = self.client.request(
            "GET", "/miniapp", headers=RESELLER_HOST)
        self.assertEqual(resp["status"], 404, resp["body"][:200])
        self.assertNotIn("RMD", resp["body"])
        resp = self.client.request(
            "GET", "/miniapp/api/status?scope=main",
            headers=RESELLER_HOST)
        self.assertEqual(resp["status"], 404)
        # Reseller shop only on the reseller domain.
        self.assertEqual(self.client.request(
            "GET", "/miniapp/" + rid,
            headers=RESELLER_HOST)["status"], 200)
        resp = self.client.request(
            "GET", "/miniapp/" + rid, headers=MASTER_HOST)
        self.assertEqual(resp["status"], 404, resp["body"][:200])
        resp = self.client.request(
            "GET", "/miniapp/api/status?scope=" + rid,
            headers=MASTER_HOST)
        self.assertEqual(resp["status"], 404)

    def test_custom_domain_only_its_own_reseller(self):
        rid = self.make_reseller()
        self.execute(
            "UPDATE resellers SET sub_domain='shop.example.org',"
            "sub_domain_status='verified' WHERE id=?", (rid,))
        custom = {"Host": "shop.example.org"}
        self.assertEqual(self.client.request(
            "GET", "/miniapp/" + rid, headers=custom)["status"],
            200)
        # Neither the main shop nor another reseller's shop.
        self.assertEqual(self.client.request(
            "GET", "/miniapp", headers=custom)["status"], 404)
        self.assertEqual(self.client.request(
            "GET", "/miniapp/someone-else",
            headers=custom)["status"], 404)
        self.assertEqual(self.client.request(
            "GET", "/miniapp/api/status?scope=main",
            headers=custom)["status"], 404)


class ViewerReadonlyTest(Round13Base):
    def viewer_client(self):
        self.execute(
            "INSERT INTO panel_admins(id,username,password_hash,"
            "role,enabled,created_at,updated_at) VALUES('pa-v',"
            "'looker',?,'viewer',1,?,?)",
            (master.hash_password("SubAdmin-Pass-1",
                                  iterations=1000), NOW, NOW))
        viewer = Client(self.client.app)
        viewer.cookies["wpd_lang"] = "en"
        login(viewer, username="looker",
              password="SubAdmin-Pass-1")
        return viewer

    def test_transform_disables_post_forms_and_masks(self):
        body = (
            '<form method="post" action="/admin/x">'
            '<input type="hidden" name="csrf" value="tok">'
            '<input name="card_number" '
            'value="6037 9912 3456 7890">'
            '<button type="submit">Save</button></form>'
            '<form method="get" action="/admin/users">'
            '<input name="q" value="alice"></form>'
            '<form method="post" action="/logout">'
            '<button type="submit">Logout</button></form>'
            '<p>6037 9912 3456 7890</p>')
        out = master._viewer_readonly_body(body, "en")
        self.assertIn("viewer-readonly-note", out)
        self.assertIn("<fieldset disabled", out)
        self.assertNotIn("6037", out)
        self.assertNotIn("3456 7890", out)
        self.assertIn("••••", out)
        self.assertIn("7890", out)  # last4 only
        # GET search and logout stay usable: exactly one fieldset.
        self.assertEqual(out.count("<fieldset disabled"), 1)
        self.assertIn('name="q" value="alice"', out)

    def test_viewer_pages_disabled_and_card_masked(self):
        card = "6037991234567890"
        conn = self.conn()
        master.set_setting(conn, "bot_card_number", card)
        master.set_setting(conn, "dns_sales_card_number", card)
        conn.commit()
        conn.close()
        viewer = self.viewer_client()
        # Round 80 matrix: settings/bot reads are admin-only
        # for viewer now (403, card never rendered); nodes and
        # sales stay readable, masked and form-disabled.
        resp = viewer.get("/admin/settings?tab=bot")
        self.assertEqual(resp["status"], 403, resp["body"][:200])
        self.assertNotIn(card, resp["body"])
        for path in ("/admin/nodes", "/admin/sales"):
            resp = viewer.get(path)
            self.assertEqual(resp["status"], 200,
                             (path, resp["body"][:200]))
            self.assertNotIn(card, resp["body"], path)
            self.assertNotIn("6037 9912 3456 7890", resp["body"],
                             path)
            self.assertIn("viewer-readonly-note", resp["body"],
                          path)
        body = viewer.get("/admin/sales")["body"]
        self.assertIn("<fieldset disabled", body)
        # Logout form in the shell is not disabled, and the
        # viewer's own 2FA card on the dashboard stays usable.
        body = viewer.get("/admin/dashboard")["body"]
        logout = body.split('action="/logout"', 1)[1][:200]
        self.assertNotIn("fieldset", logout)
        self.assertIn("/admin/settings/totp/setup", body)
        self.assertEqual(
            viewer.post_form("/logout", {})["status"], 302)
        # Admin still sees the card and working forms.
        admin_body = self.client.get(
            "/admin/settings?tab=bot")["body"]
        self.assertIn(card, admin_body)
        self.assertNotIn("<fieldset disabled", admin_body)


class UpdateAlertKindTest(Round13Base):
    def post_update(self, action):
        with mock.patch.object(
                master, "panel_update_status",
                return_value={"available": False}), \
                mock.patch.object(
                    master, "latest_update_backup",
                    return_value=""):
            return self.client.post_form(
                "/admin/update", {"action": action})

    def test_apply_and_rollback_failure_show_error(self):
        # Round 35: apply runs in the background (the POST used
        # to 503 under LiteSpeed's backend timeout); the POST
        # answers "started" at once and the failure result is
        # shown on the update page, never hidden.
        import time as _time
        with mock.patch.object(
                master, "apply_panel_update",
                return_value=(False, "apply-boom")):
            resp = self.post_update("apply")
            self.assertEqual(resp["status"], 200)
            body = ""
            for _ in range(100):
                body = self.client.get("/admin/update")["body"]
                if "apply-boom" in body:
                    break
                _time.sleep(0.05)
        self.assertIn('class="alert err"', body)
        self.assertIn("apply-boom", body)
        self.assertNotIn(
            '<div class="alert ok">apply-boom</div>', body)
        with mock.patch.object(
                master, "rollback_panel_update",
                return_value=(False, "rollback-boom")):
            resp = self.post_update("rollback")
            self.assertEqual(resp["status"], 200)
            body = ""
            for _ in range(100):
                body = self.client.get("/admin/update")["body"]
                if "rollback-boom" in body:
                    break
                _time.sleep(0.05)
        self.assertIn('class="alert err"', body)
        self.assertIn("rollback-boom", body)

    def test_apply_success_still_shows_ok(self):
        import time as _time
        with mock.patch.object(
                master, "apply_panel_update",
                return_value=(True, "updated-fine")):
            resp = self.post_update("apply")
            self.assertEqual(resp["status"], 200)
            body = ""
            for _ in range(100):
                body = self.client.get("/admin/update")["body"]
                if "updated-fine" in body:
                    break
                _time.sleep(0.05)
        self.assertIn("updated-fine", body)
        self.assertIn('class="alert ok"', body)


class ConnectionGuideTest(Round13Base):
    def test_guide_overrides_pair_doh_and_public_ip(self):
        gw = {"domain": "gw.example.com",
              "server_ip": "203.0.113.5",
              "last_reported_ip": "198.51.100.7",
              "guide_primary": "dns1.example.org",
              "guide_secondary": "203.0.113.6",
              "guide_doh_url": "https://dns.example.org/dns-query",
              # Round 29: override delivers only after a fresh
              # successful probe of that exact URL.
              "doh_override_probe_ok": 1,
              "doh_override_checked_at": int(time.time()),
              "doh_override_url":
                  "https://dns.example.org/dns-query",
              "guide_public_ip": "203.0.113.99",
              # Round 31: a healthy override delivers only
              # while DoH itself is ready, so seed a ready
              # node (valid cert, serving, fresh probes).
              "acme_domain": "dns.node.example.com",
              "acme_status": "issued:dns.node.example.com",
              "cert_not_after": int(time.time()) + 86400,
              "doh_enabled": 1, "dot_enabled": 1,
              "doh_running": 1, "dot_running": 1,
              "doh_probe_ok": 1, "dot_probe_ok": 1,
              "probe_checked_at": int(time.time()),
              "external_doh_probe_ok": 1,
              "external_dot_probe_ok": 1,
              "external_probe_checked_at": int(time.time()),
              "enabled": 1, "approval_status": "approved",
              "last_heartbeat_at": int(time.time()),
              "last_health_status": "serving",
              "last_error": ""}
        # Round 22: typed guide primary/secondary are not
        # proof; only this node's proven addresses deliver.
        # Round 31: single DNS everywhere, second empty.
        self.assertEqual(master.gateway_dns_pair(gw),
                         ("203.0.113.5", ""))
        guide = master.gateway_guide(gw)
        self.assertEqual(guide["doh_url"],
                         "https://dns.example.org/dns-query")
        self.assertEqual(guide["public_ip"], "")
        # Empty guide keeps the derived defaults.
        bare = {"domain": "gw.example.com",
                "server_ip": "203.0.113.5"}
        self.assertEqual(master.gateway_dns_pair(bare),
                         ("203.0.113.5", ""))
        guide = master.gateway_guide(bare)
        # No ACME cert / running DoH reported: no derived DoH
        # URL or Private DNS hostname is promised to buyers.
        self.assertEqual(guide["doh_url"], "")
        self.assertEqual(guide["private_dns_hostname"], "")
        self.assertFalse(guide["doh_ready"])
        self.assertFalse(guide["dot_ready"])
        # Behind a domain the raw server IP stays undisclosed;
        # it is the public IP only when it is the primary DNS.
        self.assertEqual(guide["public_ip"], "")
        self.assertEqual(master.gateway_guide(
            {"server_ip": "203.0.113.5"})["public_ip"],
            "203.0.113.5")

    def test_saved_guide_reaches_subscription_outputs(self):
        self.seed_node_user()
        # Round 22: pair = proven addresses of this same node;
        # typed unproven guide values are rejected on save.
        resp = self.client.post_form(
            "/admin/advanced/guide/gw1", {
                "guide_primary": "dns1.example.org",
                "guide_secondary": "203.0.113.6",
                "guide_doh_url":
                    "https://dns.example.org/dns-query",
                "guide_public_ip": "203.0.113.99"})
        self.assertEqual(resp["status"], 400, resp["body"][:300])
        self.execute(
            "UPDATE gateways SET last_reported_secondary_ip="
            "'203.0.113.6' WHERE id='gw1'")
        resp = self.client.post_form(
            "/admin/advanced/guide/gw1", {
                "guide_primary": "203.0.113.5",
                "guide_secondary": "",
                "guide_doh_url":
                    "https://dns.example.org/dns-query",
                "guide_public_ip": "203.0.113.5"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        # Round 29: simulate the fresh successful override probe.
        # Round 31: the override delivers only while DoH is
        # ready, so seed the ready node state too.
        self.execute(
            "UPDATE gateways SET doh_override_probe_ok=1,"
            "doh_override_checked_at=?,doh_override_url=?,"
            "acme_domain='dns.node.example.com',"
            "acme_status='issued:dns.node.example.com',"
            "cert_not_after=?,doh_enabled=1,dot_enabled=1,"
            "doh_running=1,dot_running=1,doh_probe_ok=1,"
            "dot_probe_ok=1,probe_checked_at=?,"
            "external_doh_probe_ok=1,external_dot_probe_ok=1,"
            "external_probe_checked_at=?,last_heartbeat_at=?,"
            "last_health_status='serving' WHERE id='gw1'",
            (NOW, "https://dns.example.org/dns-query",
             NOW + 86400, NOW, NOW, NOW))
        conn = self.panel.db()
        try:
            user = conn.execute(
                "SELECT * FROM node_users WHERE id='u1'"
            ).fetchone()
            req = types.SimpleNamespace(lang="en", ip="198.51.100.7")
            values = master.subscription_values(
                conn, user, None, req, now=NOW)
            self.assertEqual(values["dns_servers"],
                             "203.0.113.5")
            self.assertEqual(values["dns_pair_status"], "single")
            self.assertEqual(values["doh_url"],
                             "https://dns.example.org/dns-query")
            self.assertEqual(values["public_ip"], "203.0.113.5")
            delivery = master._reg_password_note(
                self.panel, conn, user, "en")
            for expected in ("203.0.113.5",
                             "https://dns.example.org/dns-query"):
                self.assertIn(expected, delivery)
            self.assertNotIn("203.0.113.6", delivery)
            fields = master._rest_delivery_fields(
                self.panel, conn, user)
            self.assertEqual(fields["dns_primary"],
                             "203.0.113.5")
            self.assertEqual(fields["dns_secondary"], "")
            self.assertEqual(fields["dns_pair_status"], "single")
            self.assertEqual(fields["doh_url"],
                             "https://dns.example.org/dns-query")
            self.assertEqual(fields["public_ip"], "203.0.113.5")
        finally:
            conn.close()
        self.execute(
            "UPDATE node_users SET sub_token_hash=? WHERE id='u1'",
            (master.node_secret_hash("sub-token-1"),))
        resp = self.client.get("/api/sub/sub-token-1")
        self.assertEqual(resp["status"], 200, resp["body"][:200])
        dns = json.loads(resp["body"])["dns"]
        self.assertEqual(dns["primary"], "203.0.113.5")
        self.assertEqual(dns["secondary"], "")
        self.assertEqual(dns["dns_pair_status"], "single")
        self.assertEqual(dns["doh_url"],
                         "https://dns.example.org/dns-query")
        self.assertEqual(dns["public_ip"], "203.0.113.5")
        # Clearing the guide + secondary report: honest single.
        self.execute(
            "UPDATE gateways SET last_reported_secondary_ip=''"
            " WHERE id='gw1'")
        resp = self.client.post_form(
            "/admin/advanced/guide/gw1", {
                "guide_primary": "", "guide_secondary": "",
                "guide_doh_url": "", "guide_public_ip": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        resp = self.client.get("/api/sub/sub-token-1")
        dns = json.loads(resp["body"])["dns"]
        self.assertEqual(dns["primary"], "203.0.113.5")
        self.assertEqual(dns["secondary"], "")
        self.assertEqual(dns["dns_pair_status"], "single")
        # The ready node now delivers its derived values.
        self.assertEqual(
            dns["doh_url"],
            "https://dns.node.example.com:8443/dns-query")
        self.assertEqual(dns["private_dns_hostname"],
                         "dns.node.example.com")
        self.assertTrue(dns["doh_ready"])


class PrimaryRenameSessionTest(Round13Base):
    def test_rename_keeps_current_session(self):
        resp = self.client.post_form("/admin/settings/account", {
            "username": "boss2",
            "current_password": ADMIN_PASSWORD,
            "new_password": "", "new_password2": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        # The very next request is still signed in, as boss2.
        resp = self.client.get("/admin/dashboard")
        self.assertEqual(resp["status"], 200, resp["body"][:200])
        self.assertIn("boss2", resp["body"])
        rows = self.db("SELECT username FROM sessions")
        self.assertTrue(rows)
        self.assertTrue(all(r["username"] == "boss2"
                            for r in rows), rows)


class MiniappJsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = miniapp.page_html("main")
        cls.js = re.findall(r"<script>(.*?)</script>",
                            cls.html, re.S)[-1]

    def test_js_parses(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node unavailable")
        with tempfile.NamedTemporaryFile(
                "w", suffix=".js", delete=False) as fh:
            fh.write(self.js)
            path = fh.name
        try:
            proc = subprocess.run([node, "--check", path],
                                  capture_output=True, text=True,
                                  timeout=30)
            self.assertEqual(proc.returncode, 0, proc.stderr)
        finally:
            os.unlink(path)

    def test_discount_edit_voids_quote(self):
        js = self.js
        # Editing the code input invalidates amount + discount and
        # re-renders with payment disabled until re-applied.
        self.assertIn('d.addEventListener("input"', js)
        self.assertIn("payCtx.quoteStale=true;payCtx.off=0;", js)
        self.assertIn("payCtx.amount=payCtx.baseAmount;", js)
        self.assertIn("dead||payCtx.quoteStale", js)
        # A fresh quote clears the stale flag and records the code.
        self.assertIn(
            "payCtx.quotedCode=code;payCtx.quoteStale=false;", js)
        # submitPay refuses while stale, before charging.
        guard = js.index("if(payCtx.quoteStale){")
        self.assertLess(guard, js.index("busy=true;", guard))

    def test_success_separated_from_refresh(self):
        js = self.js
        refresh = 't("refreshFail")'  # round 14: bilingual string table
        # submitPay + simple both separate the two failures.
        self.assertGreaterEqual(js.count(refresh), 2)
        segment = js[js.index("async function submitPay()"):]
        segment = segment[:segment.index("window.submitPay")]
        # The pay button is re-armed only on operation failure.
        self.assertEqual(segment.count("btn.disabled=false"), 1)
        self.assertLess(segment.index("btn.disabled=false"),
                        segment.index(refresh))
        simple = js[js.index("async function simple("):]
        simple = simple[:simple.index("window.chargePanelAmt")]
        self.assertIn("return false;", simple)
        self.assertIn("return true;", simple)
        self.assertLess(simple.index(refresh),
                        simple.index("return true;"))

    def test_method_radio_semantics_and_safe_focus(self):
        js = self.js
        self.assertIn('role="radiogroup"', js)
        self.assertIn('role="radio"', js)
        self.assertIn("aria-checked", js)
        self.assertIn(
            'b.setAttribute("aria-checked",b===el?"true":"false")',
            js)
        # Confirm sheets focus Cancel (data-autofocus), never the
        # sensitive confirm button. Five remain: the mini-app IP
        # delete/reset confirm sheet was removed with the new
        # registration design (a new IP auto-replaces the oldest;
        # there is no buyer delete to confirm).
        self.assertGreaterEqual(js.count('data-autofocus="1"'), 5)
        for match in re.finditer(r"<button[^>]*>", js):
            tag = match.group(0)
            if "confirm" in tag and "onclick" in tag:
                self.assertNotIn("data-autofocus", tag, tag)

    def test_local_validation_aria_invalid_and_focus(self):
        js = self.js
        self.assertIn('el.setAttribute("aria-invalid","true")', js)
        self.assertIn("el.focus()", js)
        for field in ("chargeAmt", "panelAmt", "giftCode",
                      "ticketText"):
            self.assertIn('invalidField("%s"' % field, js, field)
        # Below-minimum charge is rejected locally with the min.
        self.assertIn("amount<(w.min_charge||0)", js)
        self.assertIn("amount<min", js)
        self.assertIn("text.length<3", js)


class LabelHeuristicTest(unittest.TestCase):
    def test_labels_skip_csrf_and_claim_own_control(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node unavailable")
        page_js = master.PAGE_JS
        start = page_js.index("/* The control a label")
        end_marker = "label.setAttribute('for',control.id);});"
        end = page_js.index(end_marker, start) + len(end_marker)
        segment = page_js[start:end]
        harness = r"""
class El {
  constructor(tag, attrs) {
    this.tagName = tag.toUpperCase();
    this.attrs = attrs || {};
    this.id = this.attrs.id || "";
    this.type = this.attrs.type || "";
    this.children = []; this.parentElement = null;
  }
  append(child) { child.parentElement = this;
    this.children.push(child); return child; }
  get nextElementSibling() {
    if (!this.parentElement) return null;
    const sibs = this.parentElement.children;
    const i = sibs.indexOf(this);
    return i >= 0 && i + 1 < sibs.length ? sibs[i + 1] : null;
  }
  setAttribute(k, v) { this.attrs[k] = v; if (k === 'id') this.id = v; }
  getAttribute(k) { return this.attrs[k] || null; }
  matches(sel) {
    return sel.split(',').some(part => {
      part = part.trim();
      if (part === 'label:not([for])')
        return this.tagName === 'LABEL' && !this.attrs.for;
      if (part === 'input:not([type=hidden])')
        return this.tagName === 'INPUT' && this.type !== 'hidden';
      return this.tagName === part.toUpperCase();
    });
  }
  querySelectorAll(sel) {
    const out = [];
    const walk = el => { el.children.forEach(c => {
      if (c.matches(sel)) out.push(c); walk(c); }); };
    walk(this); return out;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}
const root = new El('div');
const form = root.append(new El('form'));
form.append(new El('input', {type: 'hidden', name: 'csrf'}));
const labelA = form.append(new El('label'));
const inputA = form.append(new El('input', {type: 'text'}));
const labelB = form.append(new El('label'));
const wrapB = form.append(new El('div'));
const inputB = wrapB.append(new El('input', {type: 'text'}));
const labelGroup = form.append(new El('label'));
const labelD = form.append(new El('label'));
const inputD = form.append(new El('input', {type: 'text'}));
const wrapE = form.append(new El('div'));
const labelE = wrapE.append(new El('label'));
const inputE = form.append(new El('input', {type: 'text'}));
const labelF = form.append(new El('label'));
labelF.append(new El('input', {type: 'checkbox', id: 'inside-f'}));
global.document = {querySelectorAll: sel => root.querySelectorAll(sel)};
"""
        checks = r"""
const result = {
  a: labelA.getAttribute('for'), aId: inputA.id,
  b: labelB.getAttribute('for'), bId: inputB.id,
  group: labelGroup.getAttribute('for'),
  d: labelD.getAttribute('for'), dId: inputD.id,
  e: labelE.getAttribute('for'), eId: inputE.id,
  f: labelF.getAttribute('for'),
};
console.log(JSON.stringify(result));
"""
        with tempfile.NamedTemporaryFile(
                "w", suffix=".js", delete=False) as fh:
            fh.write(harness + segment + checks)
            path = fh.name
        try:
            proc = subprocess.run([node, path], capture_output=True,
                                  text=True, timeout=30)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            result = json.loads(proc.stdout.strip())
        finally:
            os.unlink(path)
        # Direct form: label A gets input A, not the CSRF hidden.
        self.assertTrue(result["a"])
        self.assertEqual(result["a"], result["aId"])
        self.assertEqual(result["b"], result["bId"])
        # Group label does not steal the next field's control.
        self.assertIsNone(result["group"])
        self.assertEqual(result["d"], result["dId"])
        # Label in a wrapper pairs with the following control.
        self.assertEqual(result["e"], result["eId"])
        self.assertEqual(result["f"], "inside-f")
        ids = [result[k] for k in ("a", "b", "d", "e", "f")]
        self.assertEqual(len(set(ids)), len(ids))


if __name__ == "__main__":
    unittest.main()
