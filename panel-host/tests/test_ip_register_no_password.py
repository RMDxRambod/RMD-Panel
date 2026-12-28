# -*- coding: utf-8 -*-
"""Master opt-in "register IP without password" (ip_register_no_password).

Regression for the buyer report: with the option ON, the
registration password still showed up on the subscription page
(guide text), the delivery card, the bot delivery and the FAQ.
With it ON no surface may show/ask for the registration password
and register/manual/delete/replace must work without it; with it
OFF the password field is visible and required as before.
"""
import hashlib
import hmac
import json
import os
import sys
import unittest
from urllib.parse import urlencode

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
from test_dns_sales import DnsSalesTest  # noqa: E402

_dns_sales_setup = DnsSalesTest.setUp

CLIENT_IP = "198.51.100.7"  # test client REMOTE_ADDR


def init_data(token, user_id, username="buyer", clock=None):
    data = {
        "auth_date": str(clock),
        "query_id": "AAEtest",
        "user": json.dumps({"id": int(user_id),
                            "username": username,
                            "first_name": "Buyer"}),
    }
    check = "\n".join("%s=%s" % (k, data[k]) for k in sorted(data))
    secret = hmac.new(b"WebAppData", token.encode(),
                      hashlib.sha256).digest()
    data["hash"] = hmac.new(secret, check.encode(),
                            hashlib.sha256).hexdigest()
    return urlencode(data)


class NoPasswordBase(unittest.TestCase):
    # Reuse DnsSalesTest's fixture/helpers without re-running
    # its own test methods under this module.
    conn = DnsSalesTest.conn
    db = DnsSalesTest.db
    seed_node = DnsSalesTest.seed_node
    make_reseller = DnsSalesTest.make_reseller
    add_offer = DnsSalesTest.add_offer
    enable_main_sales = DnsSalesTest.enable_main_sales
    enable_reseller_bot = DnsSalesTest.enable_reseller_bot
    sent_texts = DnsSalesTest.sent_texts

    def setUp(self):
        _dns_sales_setup(self)

    def set_no_password(self, on):
        conn = self.conn()
        master.set_setting(conn, "ip_register_no_password",
                           "1" if on else "")
        conn.commit()
        conn.close()

    def make_user(self, username="buyer1", max_clients=2,
                  registered_ip="", telegram_user_id=""):
        conn = self.conn()
        now = self.clock[0]
        conn.execute(
            "INSERT INTO node_users(id,node_id,customer,username,"
            "plan,max_clients,registered_ip,telegram_user_id,"
            "created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            ("u-" + username, "node1", "c", username, "gaming",
             max_clients, registered_ip, telegram_user_id,
             now, now))
        master.mint_user_delivery_secrets(
            self.panel_app, conn, "u-" + username)
        user = master.get_node_user(conn, "u-" + username)
        token = master.ensure_user_sub_token(
            self.panel_app, conn, user)
        password = master.decrypt_secret(
            self.panel_app, user["reg_password_enc"])
        conn.commit()
        conn.close()
        return token, password

    def registered(self, username="buyer1"):
        return self.db(
            "SELECT registered_ip FROM node_users WHERE username=?",
            (username,))[0]["registered_ip"]

    def assert_no_password_surface(self, body, password, where=""):
        self.assertNotIn('name="reg_password"', body, where)
        self.assertNotIn("رمز ثبت IP", body, where)
        self.assertNotIn("registration password", body.lower(),
                         where)
        if password:
            self.assertNotIn(password, body, where)

    def assert_password_surface(self, body, where=""):
        self.assertIn('name="reg_password"', body, where)
        self.assertIn("رمز ثبت IP", body, where)


class SubscriptionPageNoPasswordTest(NoPasswordBase):
    def test_every_builtin_theme_both_modes(self):
        self.client.get("/lang/fa")
        token, password = self.make_user(
            registered_ip="203.0.113.1")
        for on in (True, False):
            self.set_no_password(on)
            for key, _fa, _en, _style in master.BUILTIN_THEMES:
                conn = self.conn()
                master.set_setting(conn, "active_sub_theme_id",
                                   "builtin:" + key)
                conn.commit()
                conn.close()
                resp = self.client.get("/sub/" + token)
                self.assertEqual(resp["status"], 200, (on, key))
                body = resp["body"]
                self.assertIn("ثبت IP من", body, (on, key))
                self.assertIn('name="manual_ip"', body, (on, key))
                self.assertIn("راهنمای تنظیم", body, (on, key))
                # No buyer delete section in any theme.
                self.assertNotIn("confirm_delete", body, (on, key))
                self.assertNotIn("تأیید حذف", body, (on, key))
                if on:
                    self.assert_no_password_surface(
                        body, password, key)
                else:
                    self.assert_password_surface(body, key)

    def test_custom_theme_both_modes(self):
        self.client.get("/lang/fa")
        token, password = self.make_user(
            registered_ip="203.0.113.1")
        conn = self.conn()
        conn.execute(
            "INSERT INTO sub_themes(id,owner_type,reseller_id,"
            "name,html,created_at) VALUES('custom-np','admin','',"
            "'Custom','<html><body><h1>{{username}}</h1>"
            "</body></html>',?)", (self.clock[0],))
        master.set_setting(conn, "active_sub_theme_id",
                           "custom-np")
        conn.commit()
        conn.close()
        for on in (True, False):
            self.set_no_password(on)
            resp = self.client.get("/sub/" + token)
            self.assertEqual(resp["status"], 200, on)
            body = resp["body"]
            self.assertIn("buyer1", body)
            self.assertIn("ثبت IP من", body)
            self.assertIn('name="manual_ip"', body)
            self.assertIn("راهنمای تنظیم", body)
            if on:
                self.assert_no_password_surface(body, password)
            else:
                self.assert_password_surface(body)

    def test_guide_text_both_modes_both_languages(self):
        for en in (False, True):
            on = master._sub_guide_html(
                en, "203.0.113.5", "203.0.113.5",
                no_password=True)
            self.assertNotIn("رمز ثبت IP", on)
            self.assertNotIn("registration password", on.lower())
            off = master._sub_guide_html(
                en, "203.0.113.5", "203.0.113.5",
                no_password=False)
            if en:
                self.assertIn("registration password", off.lower())
            else:
                self.assertIn("رمز ثبت IP", off)

    def test_register_manual_auto_replace_both_modes(self):
        self.client.get("/lang/fa")
        token, password = self.make_user(
            max_clients=2,
            registered_ip="203.0.113.1,203.0.113.2")
        url = "/sub/%s/register-ip" % token
        # ON: registering at a full cap auto-replaces the
        # oldest IP, manual register too, no password needed.
        # There is no buyer delete section or path.
        self.set_no_password(True)
        resp = self.client.post_form(
            url, {"ip_action": "register"}, csrf=False)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        self.assertIn("جایگزین قدیمی‌ترین IP شد", resp["body"])
        self.assertEqual(self.registered(),
                         "203.0.113.2," + CLIENT_IP)
        resp = self.client.post_form(
            url, {"ip_action": "delete:203.0.113.2",
                  "confirm_delete": "1"}, csrf=False)
        self.assertIn("از این صفحه IP حذف نمی‌شود", resp["body"])
        self.assertEqual(self.registered(),
                         "203.0.113.2," + CLIENT_IP)
        resp = self.client.post_form(
            url, {"ip_action": "register",
                  "manual_ip": "8.8.4.4"}, csrf=False)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        self.assertEqual(self.registered(), CLIENT_IP + ",8.8.4.4")
        self.assert_no_password_surface(resp["body"], password)
        self.assertNotIn("confirm_delete", resp["body"])
        # OFF: no/wrong password is refused, nothing changes.
        self.set_no_password(False)
        for form in ({"ip_action": "register",
                      "manual_ip": "1.1.1.1"},
                     {"ip_action": "register",
                      "manual_ip": "1.1.1.1",
                      "reg_password": "wrong"},
                     {"ip_action": "delete:8.8.4.4",
                      "confirm_delete": "1"}):
            resp = self.client.post_form(url, form, csrf=False)
            self.assertEqual(resp["status"], 403, form)
            self.assertEqual(self.registered(),
                             CLIENT_IP + ",8.8.4.4")
        self.assert_password_surface(resp["body"])
        # OFF with the real password still works (and replaces).
        resp = self.client.post_form(
            url, {"ip_action": "register", "manual_ip": "1.1.1.1",
                  "reg_password": password}, csrf=False)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        self.assertIn("جایگزین قدیمی‌ترین IP شد", resp["body"])
        self.assertEqual(self.registered(), "8.8.4.4,1.1.1.1")
        resp = self.client.post_form(
            url, {"ip_action": "delete:1.1.1.1",
                  "confirm_delete": "1",
                  "reg_password": password}, csrf=False)
        self.assertIn("از این صفحه IP حذف نمی‌شود", resp["body"])
        self.assertEqual(self.registered(), "8.8.4.4,1.1.1.1")


class DeliverySurfacesNoPasswordTest(NoPasswordBase):
    def test_delivery_card_and_admin_page_both_modes(self):
        self.client.get("/lang/fa")
        _token, password = self.make_user()
        for on in (True, False):
            self.set_no_password(on)
            conn = self.conn()
            user = master.get_node_user(conn, "u-buyer1")
            note = master._reg_password_note(
                self.panel_app, conn, user, "fa",
                "/admin/nodes/users/u-buyer1/regen-reg-password")
            conn.close()
            self.assertIn("تحویل اشتراک به کاربر", note)
            self.assertIn("لینک اشتراک", note)
            self.assertIn("/sub/", note)
            if on:
                self.assert_no_password_surface(note, password)
                self.assertNotIn("regen-reg-password", note)
                self.assertNotIn("کپی رمز", note)
                self.assertNotIn("ساخت رمز تازه", note)
            else:
                self.assertIn("رمز ثبت IP", note)
                self.assertIn(password, note)
                self.assertIn("regen-reg-password", note)
            # The admin users page embeds the same card + the
            # registered-IP note in the edit modal.
            body = self.client.get("/admin/users")["body"]
            if on:
                self.assertNotIn("رمز ثبت IP", body)
                self.assertNotIn(password, body)
                self.assertNotIn("regen-reg-password", body)
                self.assertNotIn("با رمز ثبت", body)
            else:
                self.assertIn("رمز ثبت IP", body)
                self.assertIn(password, body)

    def test_bot_delivery_and_faq_both_modes(self):
        _token, password = self.make_user()
        for on in (True, False):
            self.set_no_password(on)
            conn = self.conn()
            user = master.get_node_user(conn, "u-buyer1")
            for lang in ("fa", "en"):
                text = dns_sales.dns_delivery_text(
                    self.panel_app, conn, user,
                    dns_sales.MAIN, lang)
                self.assertIn("/sub/", text)
                if on:
                    self.assertNotIn("رمز ثبت IP", text)
                    self.assertNotIn("registration password",
                                     text.lower())
                    self.assertNotIn(password, text)
                else:
                    self.assertIn(password, text)
                    if lang == "fa":
                        self.assertIn("رمز ثبت IP", text)
                    else:
                        self.assertIn("registration password",
                                      text.lower())
            conn.close()
            for lang in ("fa", "en"):
                faq = dns_sales.faq_text(
                    {}, lang, no_password=on)
                custom = dns_sales.custom_text(
                    {}, "faq", lang, no_password=on)
                self.assertEqual(faq, custom)
                if on:
                    self.assertNotIn("رمز ثبت IP", faq)
                    self.assertNotIn("registration password",
                                     faq.lower())
                elif lang == "fa":
                    self.assertIn("رمز ثبت IP", faq)
                else:
                    self.assertIn("registration password",
                                  faq.lower())
        # Seller-written FAQ is never rewritten by the mode.
        settings = {"faq": "متن خود فروشنده"}
        self.assertEqual(
            dns_sales.faq_text(settings, "fa", no_password=True),
            "متن خود فروشنده")

    def test_rest_delivery_fields_both_modes(self):
        _token, password = self.make_user()
        for on in (True, False):
            self.set_no_password(on)
            conn = self.conn()
            user = master.get_node_user(conn, "u-buyer1")
            fields = master._rest_delivery_fields(
                self.panel_app, conn, user)
            conn.close()
            self.assertIn("/sub/", fields["subscription_url"])
            self.assertEqual(fields["ip_password"],
                             "" if on else password)


class MiniAppNoPasswordTest(NoPasswordBase):
    _idem_seq = 0

    def setUp(self):
        super().setUp()
        self.enable_main_sales()
        self.add_offer("main", price=100000)

    def session(self, user_id=111):
        resp = self.client.post_json("/miniapp/api/auth", {
            "scope": "main",
            "init_data": init_data(
                "123:main-token", user_id, clock=self.clock[0])})
        self.assertEqual(resp["status"], 200, resp["body"])
        body = json.loads(resp["body"])
        return {"Authorization": "Bearer " + body["session"],
                "X-CSRF-Token": body["csrf"]}

    def api(self, headers, action, body=None):
        path = "/miniapp/api/%s?scope=main" % action
        if body is None:
            return self.client.request("GET", path,
                                       headers=headers)
        body = dict(body)
        if action != "rules/accept" and \
                "idempotency_key" not in body:
            MiniAppNoPasswordTest._idem_seq += 1
            body["idempotency_key"] = "np-%d" % \
                MiniAppNoPasswordTest._idem_seq
        return self.client.post_json(path, body, headers=headers)

    def test_miniapp_both_modes(self):
        _token, password = self.make_user(
            max_clients=2, registered_ip="203.0.113.1,203.0.113.2",
            telegram_user_id="111")
        headers = self.session(111)
        resp = self.api(headers, "rules/accept", {})
        self.assertEqual(resp["status"], 200, resp["body"])
        # Client JS: field + client-side check are gated on the
        # no-password flag (rendering/validation, both modes).
        page = self.client.get("/miniapp")["body"]
        self.assertIn(
            "(data.ip_register_no_password||"
            "s.ip_register_no_password)", page)
        self.assertIn("!ipNoPassword(id)&&!ipPassword(id)", page)
        # ON: bootstrap hides the password everywhere and every
        # IP action works with an empty password.
        self.set_no_password(True)
        data = json.loads(self.api(headers, "bootstrap")["body"])
        self.assertTrue(data["ip_register_no_password"])
        self.assertEqual(len(data["subs"]), 1)
        sub = data["subs"][0]
        self.assertTrue(sub["ip_register_no_password"])
        self.assertEqual(sub["reg_password"], "")
        self.assertNotIn("رمز ثبت IP", data["faq"])
        self.assertNotIn("رمز ثبت IP", data["texts"]["faq"])
        # Registering at a full cap auto-replaces the oldest.
        resp = self.api(headers, "sub/register-ip", {
            "sub_id": sub["id"], "password": ""})
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertIn("جایگزین قدیمی‌ترین IP شد",
                      json.loads(resp["body"])["message"])
        self.assertEqual(self.registered(),
                         "203.0.113.2," + CLIENT_IP)
        # No buyer delete path in the mini-app either.
        resp = self.api(headers, "sub/register-ip", {
            "sub_id": sub["id"], "password": "",
            "ip_action": "delete:203.0.113.2"})
        self.assertEqual(resp["status"], 400, resp["body"])
        self.assertIn("حذف نمی‌شود", resp["body"])
        self.assertEqual(self.registered(),
                         "203.0.113.2," + CLIENT_IP)
        resp = self.api(headers, "sub/reset-ip",
                        {"sub_id": sub["id"]})
        self.assertEqual(resp["status"], 404, resp["body"])
        self.assertEqual(self.registered(),
                         "203.0.113.2," + CLIENT_IP)
        resp = self.api(headers, "sub/register-ip", {
            "sub_id": sub["id"], "password": "",
            "manual_ip": "8.8.4.4"})
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertEqual(self.registered(), CLIENT_IP + ",8.8.4.4")
        # OFF: password is delivered again and required.
        self.set_no_password(False)
        data = json.loads(self.api(headers, "bootstrap")["body"])
        self.assertFalse(data["ip_register_no_password"])
        sub = data["subs"][0]
        self.assertFalse(sub["ip_register_no_password"])
        self.assertEqual(sub["reg_password"], password)
        self.assertIn("رمز ثبت IP", data["faq"])
        for form in ({"manual_ip": "1.1.1.1", "password": ""},
                     {"manual_ip": "1.1.1.1",
                      "password": "wrong"}):
            resp = self.api(headers, "sub/register-ip",
                            dict(form, sub_id=sub["id"]))
            self.assertEqual(resp["status"], 403, form)
            self.assertEqual(self.registered(),
                             CLIENT_IP + ",8.8.4.4")
        resp = self.api(headers, "sub/register-ip", {
            "sub_id": sub["id"], "password": password,
            "manual_ip": "1.1.1.1"})
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertIn("جایگزین قدیمی‌ترین IP شد",
                      json.loads(resp["body"])["message"])
        self.assertEqual(self.registered(), "8.8.4.4,1.1.1.1")


# Fixture only: do not let the loader re-run DnsSalesTest here.
del DnsSalesTest

if __name__ == "__main__":
    unittest.main()
