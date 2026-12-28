# -*- coding: utf-8 -*-
"""Live buyer-path fix: subscription IP registration + DNS test.

Regression for the live report: the per-IP delete forms (each
with a required «confirm delete» checkbox) were rendered INSIDE
the register form, so «Register my IP» / manual IP silently
failed browser validation with no message and no POST. The
buyer delete section is now removed entirely: registering a
new IP automatically replaces the oldest one when the cap is
full, with a clear notice on the page.

Also locked here: every register failure (full cap, invalid /
private manual IP, wrong password, inactive subscription)
returns a clear message on the page and success says so; the
DNS connection test honestly reports registered-IP / node /
last-query in plain language with no raw technical error text;
and the phone guide gives the explicit DNS Changer alternative
(node IP as the only DNS, second field always empty, register
on the same internet first, then Start).
"""
import json
import os
import sqlite3
import sys
import types
import unittest
from html.parser import HTMLParser

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_panel_host import login, make_client  # noqa: E402

NOW = 1_800_000_000
CLIENT_IP = "198.51.100.7"
NODE_IP = "203.0.113.5"
TOKEN = "sub-token-live"


class FormParser(HTMLParser):
    """Collect forms with nesting depth and their controls."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self.stack = []
        self.max_depth = 0

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            form = {"action": attrs.get("action", ""),
                    "inputs": [], "buttons": []}
            self.forms.append(form)
            self.stack.append(form)
            self.max_depth = max(self.max_depth, len(self.stack))
        elif tag == "input" and self.stack:
            self.stack[-1]["inputs"].append(attrs)
        elif tag == "button" and self.stack:
            self.stack[-1]["buttons"].append(attrs)

    def handle_endtag(self, tag):
        if tag == "form" and self.stack:
            self.stack.pop()


def parse_forms(html):
    parser = FormParser()
    parser.feed(html)
    return parser


def register_form(parser):
    for form in parser.forms:
        if any(b.get("value") == "register"
               for b in form["buttons"]):
            return form
    return None


class RegisterFormStructureTest(unittest.TestCase):
    def form_html(self, no_password, sample=False):
        req = types.SimpleNamespace(lang="fa", ip=CLIENT_IP)
        user = {"registered_ip": "203.0.113.1,203.0.113.2",
                "max_clients": 2,
                "reg_password_hash": "x"}
        return panel.register_ip_form_html(
            req, TOKEN, CLIENT_IP, user=user,
            no_password=no_password, sample=sample)

    def test_no_delete_section_no_nested_forms(self):
        for no_password in (True, False):
            for sample in (False, True):
                html = self.form_html(no_password, sample)
                parser = parse_forms(html)
                self.assertEqual(parser.max_depth, 1,
                                 (no_password, sample))
                self.assertEqual(parser.stack, [])
                # Exactly one form on the section: register.
                self.assertEqual(len(parser.forms), 1,
                                 (no_password, sample))
                reg = register_form(parser)
                self.assertIsNotNone(reg, (no_password, sample))
                names = {i.get("name") for i in reg["inputs"]}
                self.assertLessEqual(
                    names, {"manual_ip", "reg_password"},
                    (no_password, sample, names))
                self.assertIn("manual_ip", names)
                # No checkbox at all, so nothing required can
                # silently block the POST.
                self.assertFalse(
                    [i for i in reg["inputs"]
                     if i.get("type") == "checkbox"],
                    (no_password, sample))
                if no_password:
                    self.assertNotIn("reg_password", names)
                else:
                    self.assertIn("reg_password", names)
                # No delete section/button/checkbox anywhere;
                # registered IPs are listed plainly and the
                # full-cap note promises automatic replacement.
                self.assertNotIn("confirm_delete", html)
                self.assertNotIn("تأیید حذف", html)
                self.assertNotIn('value="delete:', html)
                self.assertNotIn('value="replace"', html)
                self.assertIn("203.0.113.1", html)
                self.assertIn("جایگزین قدیمی‌ترین", html)


class GuideDnsChangerTest(unittest.TestCase):
    def test_dns_changer_single_dns_both_languages(self):
        fa = panel._sub_guide_html(False, NODE_IP, "")
        self.assertIn('data-device="dns-changer"', fa)
        section = fa.split('data-device="dns-changer"')[1] \
            .split("</details>")[0]
        self.assertIn(NODE_IP, section)
        self.assertIn("خانهٔ دوم", section)
        self.assertIn("همیشه خالی", section)
        self.assertIn("تک‌DNS", section)
        self.assertIn("Start", section)
        # Register on the same internet BEFORE Start.
        self.assertLess(section.index("ثبت IP من"),
                        section.index("Start"))
        self.assertIn("همان دیتا", section)
        # The old "you do not need DNS Changer" text is gone.
        self.assertNotIn("لازم نیست نصبشان", fa)
        self.assertNotIn("DNS Changer هم لازم نیست", fa)
        self.assertNotIn("برنامه‌ای نصب نمی‌کنی", fa)

        en = panel._sub_guide_html(True, NODE_IP, "")
        section = en.split('data-device="dns-changer"')[1] \
            .split("</details>")[0]
        self.assertIn(NODE_IP, section)
        self.assertIn("second field", section)
        self.assertIn("empty", section)
        self.assertIn("single-DNS", section)
        self.assertLess(section.index("Register my IP"),
                        section.index("Start"))
        self.assertNotIn("do not need to install", en)
        self.assertNotIn("You do not need a DNS Changer", en)


class SubscriptionLivePathTest(unittest.TestCase):
    def setUp(self):
        self.clock = [NOW]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0])
        login(self.client)
        self.client.cookies["wpd_lang"] = "fa"
        self.execute(
            "INSERT INTO gateways(id,name,server_ip,"
            "guide_primary,enabled,approval_status,"
            "last_heartbeat_at,last_health_status,"
            "recent_queries_json,probe_error,firewall_error,"
            "external_probe_error,created_at,updated_at) "
            "VALUES('gw1','node',?,?,1,'approved',?,'serving',"
            "?,?,?,?,?,?)",
            (NODE_IP, NODE_IP, NOW,
             json.dumps([{
                 "timestamp": "2027-01-15T08:00:00Z",
                 "client_ip": CLIENT_IP,
                 "account_name": "buyer1",
                 "protocol": "DoT",
                 "domain": "secret-game.example",
                 "action": "PROXY",
                 "tenant_id": "tenant1"}]),
             "DoT ufw split-horizon 10.0.0.9",
             "ufw deny 853",
             "external DoH 10.0.0.9:8443 refused",
             NOW, NOW))
        self.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,"
            "created_at,updated_at) VALUES('node1','gw1',"
            "'tenant1','node1',?,?)", (NOW, NOW))
        self.execute(
            "INSERT INTO node_users(id,node_id,username,plan,"
            "max_clients,registered_ip,sub_token_hash,"
            "reg_password_hash,created_at,updated_at) "
            "VALUES('u1','node1','buyer1','gaming',2,"
            "'203.0.113.1',?,?,?,?)",
            (panel.node_secret_hash(TOKEN),
             panel.node_secret_hash("reg-pass"), NOW, NOW))
        self.set_no_password(True)

    def conn(self):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def execute(self, sql, params=()):
        conn = self.conn()
        try:
            conn.execute(sql, params)
            conn.commit()
        finally:
            conn.close()

    def set_no_password(self, on):
        conn = self.conn()
        try:
            panel.set_setting(conn, "ip_register_no_password",
                              "1" if on else "")
            conn.commit()
        finally:
            conn.close()

    def registered(self):
        conn = self.conn()
        try:
            return conn.execute(
                "SELECT registered_ip FROM node_users "
                "WHERE id='u1'").fetchone()[0]
        finally:
            conn.close()

    def post_register(self, form):
        return self.client.post_form(
            "/sub/%s/register-ip" % TOKEN, form, csrf=False)

    def test_page_has_no_nested_forms_and_changer_guide(self):
        resp = self.client.get("/sub/" + TOKEN)
        self.assertEqual(resp["status"], 200)
        parser = parse_forms(resp["body"])
        self.assertEqual(parser.max_depth, 1)
        self.assertIsNotNone(register_form(parser))
        self.assertNotIn("confirm_delete", resp["body"])
        self.assertNotIn("تأیید حذف", resp["body"])
        self.assertIn('data-device="dns-changer"', resp["body"])
        self.assertIn("خانهٔ دوم را همیشه خالی", resp["body"])
        self.assertNotIn("DNS Changer هم لازم نیست",
                         resp["body"])

    def test_register_without_password_actually_registers(self):
        resp = self.post_register({"ip_action": "register"})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        self.assertIn("ثبت شد", resp["body"])
        self.assertIn('id="ip-register-notice"', resp["body"])
        self.assertIn(CLIENT_IP, resp["body"])
        self.assertEqual(self.registered(),
                         "203.0.113.1," + CLIENT_IP)
        # Manual IP too (the other silently-blocked button).
        self.execute(
            "UPDATE node_users SET registered_ip='203.0.113.1' "
            "WHERE id='u1'")
        resp = self.post_register(
            {"ip_action": "register", "manual_ip": "8.8.4.4"})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        self.assertIn("ثبت شد", resp["body"])
        self.assertEqual(self.registered(), "203.0.113.1,8.8.4.4")

    def test_every_failure_shows_clear_message(self):
        # Invalid / private manual IP.
        for manual in ("192.168.1.5", "not-an-ip", "10.0.0.3"):
            resp = self.post_register(
                {"ip_action": "register", "manual_ip": manual})
            self.assertIn("معتبر و عمومی نیست", resp["body"],
                          manual)
            self.assertEqual(self.registered(), "203.0.113.1")
        # Full cap: the new IP replaces the oldest, with a
        # clear notice; the buyer never gets stuck.
        self.execute(
            "UPDATE node_users SET registered_ip="
            "'203.0.113.1,203.0.113.2' WHERE id='u1'")
        resp = self.post_register(
            {"ip_action": "register", "manual_ip": "8.8.4.4"})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        self.assertIn('id="ip-register-notice"', resp["body"])
        self.assertIn("جایگزین قدیمی‌ترین IP شد", resp["body"])
        self.assertEqual(self.registered(), "203.0.113.2,8.8.4.4")
        # A crafted/old delete post deletes nothing and says so.
        resp = self.post_register(
            {"ip_action": "delete:8.8.4.4",
             "confirm_delete": "1"})
        self.assertIn("از این صفحه IP حذف نمی‌شود", resp["body"])
        self.assertEqual(self.registered(), "203.0.113.2,8.8.4.4")
        self.execute(
            "UPDATE node_users SET registered_ip="
            "'203.0.113.1,203.0.113.2' WHERE id='u1'")
        # Wrong password (password mode on).
        self.set_no_password(False)
        resp = self.post_register(
            {"ip_action": "register", "manual_ip": "8.8.4.4",
             "reg_password": "wrong"})
        self.assertEqual(resp["status"], 403)
        self.assertIn("رمز ثبت IP اشتباه است", resp["body"])
        self.assertEqual(self.registered(),
                         "203.0.113.1,203.0.113.2")
        # Inactive subscription.
        self.set_no_password(True)
        self.execute(
            "UPDATE node_users SET enabled=0 WHERE id='u1'")
        resp = self.post_register({"ip_action": "register"})
        self.assertIn("این اشتراک فعال نیست", resp["body"])
        self.assertEqual(self.registered(),
                         "203.0.113.1,203.0.113.2")

    def test_dns_test_honest_plain_language(self):
        self.execute(
            "UPDATE node_users SET registered_ip=? WHERE id='u1'",
            (CLIENT_IP,))
        resp = self.client.request(
            "POST", "/sub/%s/dns-test?format=json" % TOKEN,
            form={})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        data = json.loads(resp["body"])
        self.assertEqual(data["verdict"], "seen")
        self.assertTrue(data["current_ip_registered"])
        self.assertTrue(data["node_online"])
        joined = " ".join(data["lines"])
        self.assertIn("ثبت شده است", joined)
        self.assertIn("نود آنلاین است", joined)
        self.assertIn("آخرین کوئری گزارش‌شده", joined)
        self.assertNotIn("secret-game.example", resp["body"])

        # Not seen: plain next steps incl. DNS Changer, and no
        # raw technical error text anywhere in the result.
        self.execute(
            "UPDATE node_users SET registered_ip='203.0.113.99' "
            "WHERE id='u1'")
        self.execute(
            "UPDATE gateways SET recent_queries_json='[]' "
            "WHERE id='gw1'")
        resp = self.client.request(
            "POST", "/sub/%s/dns-test?format=json" % TOKEN,
            form={})
        data = json.loads(resp["body"])
        self.assertEqual(data["verdict"], "not_seen")
        self.assertFalse(data["current_ip_registered"])
        joined = " ".join(
            data["lines"] + data["next_steps"] + [data["note"],
            data["private_dns_status"], data["doh_status"],
            data["cert_status"]])
        self.assertIn("هنوز برای این اشتراک ثبت نشده", joined)
        self.assertIn("نود آنلاین است", joined)
        self.assertIn("آخرین کوئری: هنوز", joined)
        self.assertIn("DNS Changer", joined)
        self.assertIn(NODE_IP, joined)
        self.assertIn("خانهٔ دوم را همیشه خالی", joined)
        self.assertIn("ثبت IP من", joined)
        for raw in ("DoT", "DoH", "ufw", "split-horizon",
                    "inconclusive", "853", "8443", "TCP",
                    "فایروال", "10.0.0.9"):
            self.assertNotIn(raw, joined)
        # Structured JSON keys (dot_inconclusive etc.) are the
        # API contract; the raw error values must not appear.
        for raw in ("ufw", "split-horizon", "853", "8443",
                    "فایروال", "10.0.0.9"):
            self.assertNotIn(raw, resp["body"])


class PopupNoticeTest(unittest.TestCase):
    """Round 32 live: the register/replace notice and the DNS
    test verdict were buried inside cards below the fold (or in
    a hidden tab) after the POST reload, so the buyer saw
    neither. Both must render as a real fixed popup, once."""

    def test_register_notice_is_fixed_popup_once(self):
        req = types.SimpleNamespace(lang="fa", ip=CLIENT_IP)
        user = {"registered_ip": "203.0.113.1",
                "max_clients": 1, "reg_password_hash": "x"}
        html = panel.register_ip_form_html(
            req, TOKEN, CLIENT_IP,
            message="IP تازه ثبت شد و جایگزین قدیمی‌ترین IP شد.",
            ok=True, user=user, no_password=True)
        self.assertEqual(html.count('id="ip-register-notice"'), 1)
        self.assertIn('role="alertdialog"', html)
        self.assertIn("position:fixed", html)
        self.assertIn('for="ip-register-notice-close"', html)
        self.assertIn("متوجه شدم", html)
        # The dismiss checkbox must not sit inside the register
        # form, where a required control once blocked the POST.
        parser = parse_forms(html)
        reg = register_form(parser)
        self.assertFalse(
            [i for i in reg["inputs"]
             if i.get("type") == "checkbox"])

    def test_dns_test_result_is_fixed_popup_once(self):
        result = {"verdict": "not_seen", "title": "هنوز دیده نشد",
                  "lines": ["IP فعلی ثبت نشده است."],
                  "next_steps": [], "note": "دوباره تست کن."}
        html = panel._dns_test_html(False, TOKEN, result)
        self.assertEqual(html.count('id="dns-test-result"'), 1)
        self.assertIn('role="alertdialog"', html)
        self.assertIn("position:fixed", html)
        self.assertIn('for="dns-test-result-close"', html)
        # Guide copy of the test block must not repeat the popup.
        guide = panel._sub_guide_html(
            False, NODE_IP, "", sub_token=TOKEN,
            dns_test=result, dns_test_popup=False)
        self.assertNotIn('id="dns-test-result"', guide)


if __name__ == "__main__":
    unittest.main()
