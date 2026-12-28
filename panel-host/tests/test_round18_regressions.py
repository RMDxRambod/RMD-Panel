# -*- coding: utf-8 -*-
"""Round 18 host-panel regressions: effect fallback, stale
pages/clicks, texts defaults, Secondary/resolver safety,
layout preview, trial button, education guides, picker and
gateway weight, partial features saves, offers banner and
host front-end accessibility/copy."""
import json
import os
import re
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import miniapp  # noqa: E402
from test_dns_sales import CARD, cb  # noqa: E402
from test_panel_host import (  # noqa: E402
    FakeTelegramTransport, login, make_client)

FIRE = "5104841245755180586"
PARTY = [e[1] for e in dns_sales.MESSAGE_EFFECT_CATALOG
         if e[0] == "🎉"][0]


class Round18Base(unittest.TestCase):
    def setUp(self):
        self.clock = [1_800_000_000]
        self.transport = FakeTelegramTransport()
        self.client = make_client(
            self, now_fn=lambda: self.clock[0],
            telegram_transport=self.transport)
        login(self.client)
        self.panel_app = master.PanelApp(master.load_config({
            "db_path": self.client.db_path,
            "now_fn": lambda: self.clock[0],
            "telegram_transport": self.transport}))
        conn = self.conn()
        now = self.clock[0]
        conn.execute(
            "INSERT INTO gateways(id,name,enabled,credential_hash,"
            "approval_status,domain,server_ip,created_at,"
            "updated_at) VALUES('gw1','GW',1,'x','approved',"
            "'gw.example.com','203.0.113.5',?,?)", (now, now))
        conn.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,"
            "enabled,plan,created_at,updated_at) "
            "VALUES('node1','gw1','tenant-a','Node A',1,"
            "'gaming',?,?)", (now, now))
        master.set_setting(conn, "dns_sales_enabled", "1")
        master.set_setting(conn, "dns_sales_card_number", CARD)
        master.set_setting(conn, "dns_sales_card_holder",
                           "Holder")
        master.set_setting(conn, "bot_enabled", "1")
        master.set_setting(
            conn, "bot_token_enc",
            master.encrypt_secret(self.panel_app,
                                  "123:main-token"))
        master.set_setting(conn, "bot_manager_chat_id", "999")
        conn.commit()
        conn.close()
        self.bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)

    def conn(self):
        return self.panel_app.db()

    def add_offer(self, owner, kind="dns", price=100000):
        conn = self.conn()
        values, error = dns_sales.parse_offer_form({
            "title_fa": "پلن تست", "title_en": "Test plan",
            "plan": "gaming", "price": str(price),
            "duration_months": "1", "duration_days": "0",
            "traffic_cap_gb": "50", "max_users": "0",
            "enabled": "1", "allowed_plans": "gaming",
        }, owner, kind)
        self.assertIsNone(error)
        offer_id = dns_sales.save_offer(
            conn, values, now=self.clock[0])
        conn.commit()
        conn.close()
        return offer_id

    def settings(self):
        conn = self.conn()
        try:
            return dns_sales.settings_for(
                self.panel_app, conn, "main")
        finally:
            conn.close()

    def cfg(self):
        conn = self.conn()
        try:
            return dns_sales.bot_config(conn, "main")
        finally:
            conn.close()

    def post(self, form):
        resp = self.client.post_form("/admin/sales", form)
        self.assertEqual(resp["status"], 302, resp["body"][:400])
        return resp

    def add_gateway(self, gid, ip, heartbeat=None, created=None,
                    node=False, health=""):
        conn = self.conn()
        now = created if created is not None else self.clock[0]
        conn.execute(
            "INSERT INTO gateways(id,name,enabled,approval_status,"
            "owner_reseller_id,domain,server_ip,created_at,"
            "updated_at,last_heartbeat_at,last_health_status) "
            "VALUES(?,?,1,'approved','','',?,?,?,?,?)",
            (gid, gid, ip, now, now, heartbeat, health))
        if node:
            conn.execute(
                "INSERT INTO nodes(id,gateway_id,tenant_id,name,"
                "enabled,created_at,updated_at) "
                "VALUES(?,?,?,'N',1,?,?)",
                ("node-" + gid, gid, "tenant-" + gid, now, now))
        conn.commit()
        conn.close()


class EffectFallbackTest(Round18Base):
    def _bot(self, handler):
        calls = []

        def transport(url, payload, timeout):
            calls.append((url.rsplit("/", 1)[-1],
                          dict(payload), timeout))
            return handler(calls[-1][0], payload)

        return dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=transport), calls

    def test_explicit_effect_rejection_falls_back(self):
        def handler(_m, payload):
            if payload.get("message_effect_id"):
                return {"ok": False, "error_code": 400,
                        "description":
                        "Bad Request: message effect not allowed"}
            return {"ok": True, "result": {"message_id": 7}}

        bot, calls = self._bot(handler)
        bot.send("tok", 111, "سلام", effect_id=FIRE)
        self.assertEqual(len(calls), 2)
        self.assertNotIn("message_effect_id", calls[1][1])
        # Bounded: effect attempt + fallback stay in budget.
        self.assertLessEqual(calls[0][2] + calls[1][2], 8)

    def test_timeout_429_network_never_fall_back(self):
        for result in (
                {"ok": False, "error_code": 429,
                 "description": "Too Many Requests: retry after 5",
                 "parameters": {"retry_after": 5}},
                {"ok": False, "error_code": 400,
                 "description": "Bad Request: chat not found"}):
            bot, calls = self._bot(lambda _m, _p, r=result: r)
            with self.assertRaises(RuntimeError):
                bot.send("tok", 111, "سلام", effect_id=FIRE)
            self.assertEqual(len(calls), 1, result)

        def boom(_m, _p):
            raise TimeoutError("timed out")

        bot, calls = self._bot(boom)
        with self.assertRaises(Exception):
            bot.send("tok", 111, "سلام", effect_id=FIRE)
        self.assertEqual(len(calls), 1)

    def test_present_effect_strips_stale_keyboard(self):
        self.bot.present("tok", 111, "صفحه تازه",
                         dns_sales.kb([dns_sales.btn("x", "ds:x")]),
                         message_id=55, effect_id=FIRE)
        methods = [m for m, _p in self.transport.calls]
        self.assertIn("sendMessage", methods)
        strips = [p for m, p in self.transport.calls
                  if m == "editMessageReplyMarkup"]
        self.assertEqual(len(strips), 1)
        self.assertEqual(strips[0]["message_id"], 55)
        self.assertEqual(
            strips[0]["reply_markup"], {"inline_keyboard": []})

    def test_present_edit_timeout_does_not_duplicate(self):
        def handler(method, _p):
            if method == "editMessageText":
                return {"ok": False, "error_code": 429,
                        "description": "Too Many Requests"}
            return {"ok": True, "result": {"message_id": 9}}

        bot, calls = self._bot(handler)
        with self.assertRaises(RuntimeError):
            bot.present("tok", 111, "متن", message_id=55)
        self.assertEqual([c[0] for c in calls],
                         ["editMessageText"])

    def test_stale_click_keeps_buy_session(self):
        self.add_offer("main")
        self.bot.process_update(
            {"message": {"message_id": 1,
                         "chat": {"id": 111, "type": "private"},
                         "from": {"id": 111, "username": "buyer"},
                         "text": "/start"}})
        self.bot.process_update(cb(111, "ds:rules:accept"))
        conn = self.conn()
        self.bot.set_session(conn, 111, "choosing_payment",
                             {"offer_id": "x", "kind": "dns"})
        conn.commit()
        conn.close()
        self.transport.calls.clear()
        self.bot.process_update(cb(111, "ds:menu"))
        conn = self.conn()
        state, data = self.bot.get_session(conn, 111)
        conn.close()
        self.assertEqual(state, "choosing_payment")
        self.assertEqual(data.get("offer_id"), "x")
        methods = [m for m, _p in self.transport.calls]
        self.assertIn("editMessageReplyMarkup", methods)
        self.assertTrue(any(
            "گم نشده" in (p.get("text") or "")
            for _m, p in self.transport.calls))


class TextsTest(Round18Base):
    def test_saving_defaults_does_not_customise(self):
        settings = self.settings()
        form = {"section": "texts"}
        for key in dns_sales.TEXT_CATALOG:
            form["text_" + key] = dns_sales.custom_text(
                settings, key, "fa")
        self.post(form)
        cfg = self.cfg()
        stored = {k: v for k, v in
                  (cfg.get("custom_texts") or {}).items() if v}
        self.assertEqual(stored, {})

    def test_english_default_not_customised(self):
        settings = self.settings()
        form = {"section": "texts"}
        for key in dns_sales.TEXT_CATALOG_EN:
            form["text_" + key] = dns_sales.custom_text(
                settings, key, "en")
        self.post(form)
        stored = {k: v for k, v in
                  (self.cfg().get("custom_texts") or {}).items()
                  if v}
        self.assertEqual(stored, {})

    def test_status_line_survives_custom_and_default(self):
        settings = self.settings()
        text = dns_sales.menu_section_text(
            settings, "dns", "fa", "سرور: آنلاین")
        self.assertIn("سرور: آنلاین", text)
        self.assertNotIn("سرویس تست", text)  # trial off
        conn = self.conn()
        dns_sales.update_bot_config(conn, "main", {
            "custom_texts": {"menu_dns_intro": "متن خودم"}},
            now=self.clock[0])
        conn.commit()
        conn.close()
        text = dns_sales.menu_section_text(
            self.settings(), "dns", "fa", "سرور: آفلاین")
        self.assertTrue(text.startswith("سرور: آفلاین"))
        self.assertIn("متن خودم", text)

    def test_partial_texts_post_keeps_other_texts(self):
        conn = self.conn()
        dns_sales.update_bot_config(conn, "main", {
            "custom_texts": {"faq": "پرسش خودم"},
            "donate_url": "https://example.com/donate"},
            now=self.clock[0])
        conn.commit()
        conn.close()
        self.post({"section": "texts",
                   "text_welcome": "سلام سفارشی"})
        cfg = self.cfg()
        self.assertEqual(cfg["custom_texts"]["faq"], "پرسش خودم")
        self.assertEqual(
            dns_sales.custom_text(self.settings(), "welcome",
                                  "fa"), "سلام سفارشی")
        self.assertEqual(cfg.get("donate_url"),
                         "https://example.com/donate")


class SecondaryResolverTest(Round18Base):
    def pair(self, **row_over):
        conn = self.conn()
        gw = dict(master.get_gateway(conn, "gw1"))
        gw.update(row_over)
        try:
            return master.gateway_dns_pair(gw, conn=conn)
        finally:
            conn.close()

    def test_public_resolver_forms_rejected(self):
        for value in (
                "1.1.1.1", "8.8.8.8", "2606:4700:4700:0:0:0:0:1111",
                "2606:4700:4700::1111", "::ffff:1.1.1.1",
                "https://dns.google/dns-query",
                "https://1.1.1.1/dns-query", "[2606:4700:4700::1111]",
                "[2606:4700:4700::1111]:53", "1.1.1.1:53",
                "dns.google.", "one.one.one.one", "16843009",
                "0x01010101", "1.1.1", "01.01.01.01",
                "192.168.1.1", "10.0.0.5", "172.16.0.9",
                "127.0.0.1", "169.254.1.1", "100.64.1.1",
                "fd00::1", "fe80::1", "::1"):
            self.assertEqual(master._own_dns_value(value), "",
                             value)
            # Round 22: a rejected typed Secondary becomes
            # empty (honest single-address), never the Primary
            # repeated.
            self.assertEqual(self.pair(guide_secondary=value),
                             ("203.0.113.5", ""), value)

    def test_dead_second_node_not_used_online_preferred(self):
        # Round 22: another node is NEVER the Secondary -- dead
        # or online, it does not serve this client. Only a
        # distinct second address of the SAME node completes
        # the pair; otherwise honest single-address.
        old = int(time.time()) - 86400
        self.add_gateway("gw-dead", "203.0.113.6", heartbeat=old,
                         created=self.clock[0] + 1, node=True)
        self.assertEqual(self.pair(), ("203.0.113.5", ""))
        self.add_gateway("gw-live", "203.0.113.7",
                         heartbeat=int(time.time()),
                         created=self.clock[0] + 2)
        self.assertEqual(self.pair(), ("203.0.113.5", ""))
        # Round 31: single DNS everywhere, second empty.
        self.assertEqual(
            self.pair(last_reported_secondary_ip="203.0.113.9"),
            ("203.0.113.5", ""))

    def test_serving_preferred_over_heartbeat_only(self):
        # Round 22: serving/heartbeat state of OTHER nodes is
        # irrelevant -- their addresses are never handed out
        # as this client's Secondary.
        now = int(time.time())
        self.add_gateway("gw-hb", "203.0.113.6", heartbeat=now,
                         created=self.clock[0] + 1)
        self.add_gateway("gw-serve", "203.0.113.7", heartbeat=now,
                         created=self.clock[0] + 2, node=True)
        self.assertEqual(self.pair(), ("203.0.113.5", ""))

    def test_guide_form_rejects_public_and_private(self):
        for value in ("1.1.1.1", "192.168.1.1",
                      "https://dns.google/dns-query",
                      "2606:4700:4700:0:0:0:0:1111"):
            resp = self.client.post_form(
                "/admin/advanced/guide/gw1", {
                    "guide_primary": value, "guide_secondary": "",
                    "guide_doh_url": "", "guide_public_ip": ""})
            self.assertIn(resp["status"], (200, 302, 400))
            conn = self.conn()
            gw = master.get_gateway(conn, "gw1")
            conn.close()
            self.assertNotEqual(gw["guide_primary"], value)


class LayoutTrialTest(Round18Base):
    def test_trial_button_only_when_configured(self):
        settings = self.settings()
        conn = self.conn()
        markup = self.bot.menu_markup(
            conn, settings, "fa", 111, "dns")
        labels = [b["text"] for row in
                  markup["inline_keyboard"] for b in row]
        self.assertNotIn("سرویس تست", labels)
        markup = self.bot.menu_markup(
            conn, settings, "fa", 111, "panel")
        labels = [b["text"] for row in
                  markup["inline_keyboard"] for b in row]
        self.assertIn("سرویس تست", labels)  # panel trial = 1
        conn.close()

    def test_section_switch_cannot_be_hidden(self):
        conn = self.conn()
        dns_sales.update_bot_config(conn, "main", {
            "menu_layout": {"order": [], "columns": 3,
                            "hidden": ["section_panel",
                                       "section_dns"]}},
            now=self.clock[0])
        conn.commit()
        conn.close()
        cfg = self.cfg()
        self.assertNotIn("section_panel",
                         cfg["menu_layout"]["hidden"])
        settings = self.settings()
        conn = self.conn()
        markup = self.bot.menu_markup(
            conn, settings, "fa", 111, "dns")
        conn.close()
        labels = [b["text"] for row in
                  markup["inline_keyboard"] for b in row]
        self.assertIn("بخش خرید پنل", labels)

    def test_preview_matches_real_fixed_rows(self):
        settings = self.settings()
        html = dns_sales._appearance_html(
            settings, settings["config"], "/base", "csrf",
            False, "keyboard", "main")
        match = re.search(
            r"window\.__menuPreview=(.*?);</script>", html, re.S)
        self.assertIsNotNone(match)
        sections = json.loads(match.group(1))
        self.assertEqual(len(sections), 2)
        dns_keys = [[c["key"] for c in row]
                    for row in sections[0]["rows"]]
        self.assertEqual(dns_keys[0], ["buy"])
        self.assertNotIn("trial",
                         [k for row in dns_keys for k in row])
        self.assertIn(["section_panel"], dns_keys)
        panel_keys = [[c["key"] for c in row]
                      for row in sections[1]["rows"]]
        self.assertIn("trial",
                      [k for row in panel_keys for k in row])
        # Section switch checkbox is locked on.
        self.assertIn("همیشه نمایش", html)
        self.assertRegex(
            html, r'name="menu_show_section_panel"[^>]*disabled')


class EducationTest(Round18Base):
    def items(self, section="panel"):
        return self.bot.education_items(
            self.settings(), "fa", section)

    def test_delete_default_panel_guide(self):
        before = self.items()
        self.assertTrue(before)
        self.post({"section": "education",
                   "action": "panel_remove:0"})
        after = self.items()
        self.assertEqual(len(after), len(before) - 1)
        self.assertNotEqual(after[0]["title"], before[0]["title"])

    def test_first_add_keeps_defaults(self):
        before = self.items()
        self.post({"section": "education", "action": "panel_add",
                   "edu_title": "آموزش من", "edu_body": "بدنه"})
        after = self.items()
        self.assertEqual(len(after), len(before) + 1)
        self.assertEqual(after[-1]["title"], "آموزش من")
        self.assertEqual(after[0]["title"], before[0]["title"])

    def test_delete_all_stays_empty(self):
        for _ in range(len(self.items()) + 1):
            if not self.items():
                break
            self.post({"section": "education",
                       "action": "panel_remove:0"})
        self.assertEqual(self.items(), [])

    def test_dns_guides_same_rules(self):
        before = self.items("dns")
        self.post({"section": "education", "action": "add",
                   "edu_title": "DNS من", "edu_body": "بدنه"})
        after = self.items("dns")
        self.assertEqual(len(after), len(before) + 1)


class PickerGatewaysTest(Round18Base):
    def test_picker_light_and_english(self):
        settings = self.settings()
        fa = (dns_sales._effects_picker_html(settings, "main",
                                            False)
              + dns_sales._reactions_picker_html({}, False))
        self.assertLess(len(fa.encode()), 60000)  # was ~383KB
        # Name + fa search key, once per picker catalog.
        self.assertLessEqual(fa.count('"آتش"'), 4)
        en = dns_sales._effects_picker_html(settings, "main",
                                            True)
        self.assertIn("Fire", en)
        self.assertIn("Popular", en)
        # Visible labels are English (fa only as search data).
        self.assertNotIn("🔥 آتش ·", en)
        self.assertIn('aria-label="', en)
        self.assertIn("e.key==='Enter'", en)
        for name in re.findall(r'<select name="(effect_[^"]+)"',
                               en):
            self.assertRegex(
                en, r'<select name="%s"[^>]*aria-label="[^"]+"'
                % name)

    def test_pay_tab_summary_and_save_preserves_gateways(self):
        conn = self.conn()
        dns_sales._save_gateway_config(self.panel_app, conn,
                                       "main", {
            "zarinpal": {"enabled": True,
                         "merchant_id": "m-123"}})
        conn.commit()
        conn.close()
        body = self.client.get("/admin/sales?tab=pay")["body"]
        self.assertNotIn('name="gw_zarinpal_merchant_id"', body)
        self.assertIn("tab=pay&amp;sub=zarinpal", body)
        self.post({"section": "pay", "pay_card": "1",
                   "card_number": "", "card_holder": "",
                   "min_charge": "1000", "max_charge": "0",
                   "charge_amounts": "50000"})
        settings = self.settings()
        entry = (settings.get("gateways") or {}).get(
            "zarinpal") or {}
        self.assertTrue(entry.get("enabled"))
        self.assertEqual(entry.get("merchant_id"), "m-123")
        # The gateway's own sub-tab still has the full form.
        body = self.client.get(
            "/admin/sales?tab=pay&sub=zarinpal")["body"]
        self.assertIn('name="gw_zarinpal_merchant_id"', body)
        self.assertRegex(
            body, r'<input[^>]*aria-label="[^"]+"[^>]*'
                  r'name="gw_zarinpal_merchant_id"')


class FeaturesOffersTest(Round18Base):
    def test_partial_features_save_keeps_rest(self):
        conn = self.conn()
        dns_sales.update_bot_config(conn, "main", {
            "antispam": {"reactions": {"start": "🔥",
                                       "wallet": "👍"}},
            "message_effects": {"wallet": PARTY,
                                "buy_dns": FIRE}},
            now=self.clock[0])
        conn.commit()
        conn.close()
        self.post({"section": "features",
                   "reaction_start": "🎉"})
        cfg = self.cfg()
        self.assertEqual(
            cfg["antispam"]["reactions"]["start"], "🎉")
        self.assertEqual(
            cfg["antispam"]["reactions"]["wallet"], "👍")
        self.assertEqual(cfg["message_effects"]["wallet"], PARTY)
        self.post({"section": "features",
                   "effect_buy_dns": ""})
        cfg = self.cfg()
        self.assertEqual(cfg["message_effects"]["buy_dns"], "")
        self.assertEqual(cfg["message_effects"]["wallet"], PARTY)
        self.assertEqual(
            cfg["antispam"]["reactions"]["wallet"], "👍")
        # Full form (marker): unchecked checkbox turns off.
        self.post({"section": "features", "features_form": "1",
                   "feat_wallet": "1"})
        cfg = self.cfg()
        self.assertTrue(cfg["features"]["wallet"])
        self.assertFalse(cfg["features"]["referral"])
        self.assertEqual(cfg["message_effects"]["wallet"], PARTY)

    def test_offers_banner_once_and_not_on_pagination(self):
        for i in range(25):
            self.add_offer("main", price=100000 + i)
        conn = self.conn()
        dns_sales.update_bot_config(conn, "main", {
            "section_banners": {
                "buy": "https://example.com/banner.png"}},
            now=self.clock[0])
        conn.commit()
        settings = dns_sales.settings_for(
            self.panel_app, conn, "main")
        self.transport.calls.clear()
        self.bot.show_buy(conn, settings, "tok", 111, "fa", 111)
        photos = [1 for m, _p in self.transport.calls
                  if m == "sendPhoto"]
        self.assertEqual(len(photos), 1)
        self.transport.calls.clear()
        self.bot.show_offers(conn, settings, "tok", 111, "fa",
                             "dns", message_id=5, user_id=111,
                             page=1)
        photos = [1 for m, _p in self.transport.calls
                  if m == "sendPhoto"]
        self.assertEqual(len(photos), 0)
        conn.close()


class FrontEndTest(Round18Base):
    def test_delivery_card_no_dead_copy(self):
        conn = self.conn()
        conn.execute(
            "INSERT INTO node_users(id,node_id,customer,username,"
            "plan,max_clients,expires_at,created_at,updated_at) "
            "VALUES('user1','node1','Ali','ali','gaming',1,?,?,?)",
            (self.clock[0] + 86400, self.clock[0],
             self.clock[0]))
        conn.execute(
            "UPDATE gateways SET domain='',server_ip='' "
            "WHERE id='gw1'")
        conn.commit()
        user = conn.execute(
            "SELECT * FROM node_users WHERE id='user1'"
        ).fetchone()
        html = master._reg_password_note(
            self.panel_app, conn, user, "fa")
        # Only password + link copy buttons; no dead DNS copy.
        self.assertNotIn('data-copy="—"', html)
        self.assertNotIn('data-copy=""', html)
        self.assertEqual(html.count("data-copy"), 2)
        conn.execute(
            "UPDATE gateways SET domain='gw.example.com',"
            "server_ip='203.0.113.5' WHERE id='gw1'")
        conn.commit()
        html = master._reg_password_note(
            self.panel_app, conn, user, "fa")
        conn.close()
        # Round 22: Primary copy is the node's proven IP (the
        # domain is not plain DNS), and there is no Secondary
        # row/copy to repeat it -- single-address is labelled.
        self.assertIn('aria-label="Primary DNS"', html)
        self.assertNotIn('data-copy="gw.example.com"', html)
        self.assertIn('data-copy="203.0.113.5"', html)
        self.assertNotIn('aria-label="Secondary DNS"', html)
        self.assertIn("تک‌آدرس", html)

    def test_search_enter_and_select_labels_in_shell(self):
        body = self.client.get("/admin/sales?tab=texts")["body"]
        self.assertIn('id="text-search"', body)
        self.assertIn('for="text-search"', body)
        self.assertRegex(
            body, r'<textarea id="text-welcome"[^>]*'
                  r'aria-label="[^"]+"')
        # Global shell guard: Enter in search never saves.
        self.assertIn("t.type!=='search'", body)

    def test_miniapp_copy_primary_secondary(self):
        page = miniapp.page_html("main")
        self.assertIn("copySub", page)
        self.assertIn("dns_primary", page)
        self.assertIn("dns_secondary", page)
        self.assertIn('aria-label="Copy Primary DNS"', page)
        self.assertIn('aria-label="Copy Secondary DNS"', page)


if __name__ == "__main__":
    unittest.main()
