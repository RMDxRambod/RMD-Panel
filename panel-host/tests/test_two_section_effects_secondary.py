# -*- coding: utf-8 -*-
"""Two-section bot menu, full Telegram effects/reactions and
own-node Secondary DNS (never a public resolver)."""
import os
import sys
import time
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import miniapp  # noqa: E402
from test_dns_sales import DnsSalesTest, cb, msg  # noqa: E402
from test_panel_host import FakeTelegramTransport  # noqa: E402

DNS_ROWS = [
    ["⚡ خرید اشتراک DNS"],
    ["اشتراک‌های من", "کیف پول"],
    # DNS trial defaults to 0 days: no dead test button.
    ["پشتیبانی"],
    ["بخش خرید پنل"],
    ["آموزش استفاده", "سوالات متداول"],
    ["زیرمجموعه‌گیری"],
]
PANEL_ROWS = [
    ["⚡ خرید پنل"],
    ["پنل‌های من", "کیف پول"],
    ["پشتیبانی", "سرویس تست"],
    ["بخش خرید اشتراک DNS"],
    ["آموزش استفاده", "سوالات متداول"],
    ["زیرمجموعه‌گیری"],
]
FIRE = "5104841245755180586"


class TwoSectionBase(DnsSalesTest):
    def setUp(self):
        super().setUp()
        self.enable_main_sales()
        self.add_offer("main")
        self.add_offer("main", kind="reseller", max_users=5)
        self.bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)

    def menu_payloads(self):
        return [p for _m, p in self.transport.calls
                if (p.get("reply_markup") or {}).get(
                    "inline_keyboard")
                and "بخش خرید" in (p.get("text") or "")]

    def rows(self, payload):
        return [[b.get("text", "") for b in row]
                for row in payload["reply_markup"]
                ["inline_keyboard"]]

    def open_menu(self, bot=None, user=111):
        bot = bot or self.bot
        bot.process_update(msg(user, "/start"))
        bot.process_update(cb(user, "ds:rules:accept"))
        return self.menu_payloads()[-1]


class TwoSectionMenuTest(TwoSectionBase):
    def test_default_dns_section_exact_rows_and_text(self):
        payload = self.open_menu()
        rows = self.rows(payload)
        # Exact requested rows, then the kept Mini App row.
        self.assertEqual(rows[:6], DNS_ROWS)
        self.assertTrue(any("مینی‌اپ" in b for b in rows[6]))
        text = payload["text"]
        self.assertIn("🎮 بخش خرید اشتراک DNS", text)
        self.assertTrue("سرورها: آفلاین" in text
                        or "سرور: آفلاین" in text, text)
        self.assertIn("DNS گیمینگ", text)
        for gone in ("تعرفه", "چه چیزی می‌خرید؟", "made by",
                     "Made by"):
            self.assertNotIn(gone, text)
            self.assertFalse(any(gone in b for row in rows
                                 for b in row))

    def test_switch_edits_same_message_to_panel_and_back(self):
        self.open_menu()
        self.transport.calls.clear()
        self.bot.process_update(cb(111, "ds:section:panel"))
        edits = [(m, p) for m, p in self.transport.calls
                 if m == "editMessageText"]
        self.assertEqual(len(edits), 1)
        self.assertEqual(edits[0][1]["message_id"], 5)
        self.assertNotIn("message_effect_id", edits[0][1])
        payload = self.menu_payloads()[-1]
        self.assertEqual(self.rows(payload)[:6], PANEL_ROWS)
        text = payload["text"]
        self.assertIn("👑 بخش خرید پنل", text)
        self.assertIn("پنل نمایندگی", text)
        self.assertIn("Pay as you go", text)
        self.assertIn("دستی", text)
        self.assertNotIn("VPN", text)
        self.assertNotIn("کانفیگ", text)
        self.transport.calls.clear()
        self.bot.process_update(cb(111, "ds:section:dns"))
        edits = [(m, p) for m, p in self.transport.calls
                 if m == "editMessageText"]
        self.assertEqual(edits[0][1]["message_id"], 5)
        self.assertEqual(
            self.rows(self.menu_payloads()[-1])[:6], DNS_ROWS)

    def test_reseller_only_dns_section_no_brand_leak(self):
        rid = self.make_reseller()
        self.enable_reseller_bot(rid)
        self.add_offer(rid)
        self.transport.calls.clear()
        rbot = dns_sales.DnsSalesBot(
            self.panel_app, rid, transport=self.transport)
        payload = self.open_menu(rbot, user=222)
        flat = [b for row in self.rows(payload) for b in row]
        self.assertIn("⚡ خرید اشتراک DNS", flat)
        self.assertFalse(any("خرید پنل" in b for b in flat))
        self.assertNotIn("RMD", payload["text"])
        # A stale panel-section callback lands on DNS.
        rbot.process_update(cb(222, "ds:section:panel"))
        flat = [b for row in
                self.rows(self.menu_payloads()[-1]) for b in row]
        self.assertIn("⚡ خرید اشتراک DNS", flat)
        self.assertFalse(any("خرید پنل" in b for b in flat))

    def test_sell_modes_single_section_no_switch(self):
        for mode, first, switch in (
                ("dns", "⚡ خرید اشتراک DNS", "بخش خرید پنل"),
                ("panel", "⚡ خرید پنل", "بخش خرید اشتراک DNS")):
            conn = self.conn()
            master.set_setting(
                conn, "dns_sales_sell_mode", mode)
            conn.commit()
            conn.close()
            self.transport.calls.clear()
            payload = self.open_menu(user=333)
            flat = [b for row in self.rows(payload) for b in row]
            self.assertIn(first, flat, mode)
            self.assertNotIn(switch, flat, mode)

    def test_old_saved_layout_kept_and_hidden_applied(self):
        cfg = dns_sales.normalize_bot_config({"menu_layout": {
            "order": ["wallet", "buy", "mysubs"],
            "hidden": ["wallet"], "columns": 3}})
        layout = cfg["menu_layout"]
        self.assertEqual(layout["order"][:3],
                         ["wallet", "buy", "mysubs"])
        self.assertEqual(layout["hidden"], ["wallet"])
        self.assertEqual(layout["columns"], 3)
        for key in ("trial", "faq", "referral", "section_panel",
                    "buy_panel", "mypanels", "section_dns"):
            self.assertIn(key, layout["order"])
        conn = self.conn()
        dns_sales.update_bot_config(
            conn, "main", {"menu_layout": layout},
            now=self.clock[0])
        conn.commit()
        settings = dns_sales.settings_for(
            self.panel_app, conn, "main")
        markup = self.bot.menu_markup(
            conn, settings, "fa", 111, "dns")
        conn.close()
        flat = [b["text"] for row in markup["inline_keyboard"]
                for b in row]
        self.assertNotIn("کیف پول", flat)
        self.assertIn("⚡ خرید اشتراک DNS", flat)

    def test_education_and_faq_are_per_section(self):
        self.open_menu()
        self.transport.calls.clear()
        self.bot.process_update(cb(111, "ds:education"))
        dns_text = "\n".join(self.sent_texts())
        self.transport.calls.clear()
        self.bot.process_update(cb(111, "ds:education:panel"))
        panel_text = "\n".join(self.sent_texts())
        self.assertNotEqual(dns_text, panel_text)
        self.assertIn("پنل", panel_text)
        self.transport.calls.clear()
        self.bot.process_update(cb(111, "ds:faq"))
        dns_faq = "\n".join(self.sent_texts())
        self.transport.calls.clear()
        self.bot.process_update(cb(111, "ds:faq:panel"))
        panel_faq = "\n".join(self.sent_texts())
        self.assertNotEqual(dns_faq, panel_faq)
        self.assertIn("Pay as you go", panel_faq)
        # Legacy education item callback still opens DNS guide.
        self.transport.calls.clear()
        self.bot.process_update(cb(111, "ds:edu:0"))
        self.assertTrue(self.sent_texts())


class EffectsReactionsTest(TwoSectionBase):
    def test_catalogs_complete_and_defaults(self):
        effects = dns_sales.MESSAGE_EFFECT_CATALOG
        self.assertEqual(len(effects), 122)
        self.assertEqual(
            len({e[1] for e in effects}), 122)
        self.assertTrue(all(e[2] and e[3] for e in effects))
        self.assertEqual(len(dns_sales.EFFECT_SECTIONS), 16)
        reactions = dns_sales.REACTION_CATALOG
        self.assertEqual(len(reactions), 73)
        self.assertEqual(len({r[0] for r in reactions}), 73)
        self.assertTrue(all(r[1] and r[2] for r in reactions))
        settings = {"config": {}}
        self.assertEqual(
            dns_sales.effect_id_for(settings, "main_menu"), FIRE)
        for key, _f, _e in dns_sales.EFFECT_SECTIONS:
            if key != "main_menu":
                self.assertEqual(
                    dns_sales.effect_id_for(settings, key), "")
        off = {"config": {"message_effects": {"main_menu": ""}}}
        self.assertEqual(
            dns_sales.effect_id_for(off, "main_menu"), "")
        bad = {"config": {"message_effects": {
            "wallet": "999999"}}}
        self.assertEqual(
            dns_sales.effect_id_for(bad, "wallet"), "")
        # Heart with variation selector normalizes to the
        # allowed reaction.
        cfg = dns_sales.normalize_bot_config({"antispam": {
            "reactions": {"start": "❤️"}}})
        self.assertEqual(
            cfg["antispam"]["reactions"]["start"], "❤")

    def test_main_menu_fire_effect_on_fresh_start(self):
        conn = self.conn()
        dns_sales.update_bot_config(
            conn, "main", {"features": {"rules": False}},
            now=self.clock[0])
        conn.commit()
        conn.close()
        self.transport.calls.clear()
        self.bot.process_update(msg(111, "/start"))
        menus = [p for _m, p in self.menu_payloads()
                 and self.transport.calls]
        sent = [p for m, p in self.transport.calls
                if m == "sendMessage"
                and "بخش خرید اشتراک DNS" in (p.get("text")
                                              or "")]
        self.assertTrue(sent)
        self.assertEqual(sent[-1].get("message_effect_id"), FIRE)
        self.assertTrue(menus)

    def test_effect_fallback_sends_without_effect(self):
        calls = []

        def transport(url, payload, timeout):
            calls.append((url.rsplit("/", 1)[-1], dict(payload)))
            if payload.get("message_effect_id"):
                return {"ok": False,
                        "description": "effect not allowed"}
            return {"ok": True, "result": {"message_id": 7}}

        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=transport)
        bot.send("tok", 111, "سلام", effect_id=FIRE)
        self.assertEqual(len(calls), 2)
        self.assertEqual(
            calls[0][1].get("message_effect_id"), FIRE)
        self.assertNotIn("message_effect_id", calls[1][1])
        self.assertEqual(calls[1][1]["text"], "سلام")

    def test_reaction_failure_is_silent(self):
        transport = FakeTelegramTransport()
        transport.fail_with = "REACTION_INVALID"
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=transport)
        settings = {"config": {"antispam": {
            "reactions": {"start": "🔥"}}}}
        bot.react(settings, "tok", 111, 5, "start")  # no raise
        self.assertEqual(transport.calls[0][0],
                         "setMessageReaction")
        # An emoji outside the allowed list is never sent.
        transport.calls.clear()
        transport.fail_with = None
        settings["config"]["antispam"]["reactions"]["start"] = \
            "🫠"
        bot.react(settings, "tok", 111, 5, "start")
        self.assertEqual(transport.calls, [])

    def test_web_panel_pickers_and_save_isolation(self):
        body = self.client.get(
            "/admin/sales?tab=features")["body"]
        for key, _f, _e in dns_sales.EFFECT_SECTIONS:
            self.assertIn('name="effect_%s"' % key, body)
        self.assertIn('id="effect-search"', body)
        self.assertIn('id="effect-cat"', body)
        self.assertIn('id="reaction-search"', body)
        self.assertIn('id="reaction-cat"', body)
        self.assertIn("آتش", body)          # Persian name
        # Catalog ships once as JSON; selects populate from it.
        self.assertIn('dataset.cat', body)  # category filter
        self.assertLess(len(body.encode()), 200000)
        self.assertIn("effect-preview", body)
        self.assertIn("reaction-preview", body)
        # Reseller picker has no panel sections.
        reseller_html = dns_sales._effects_picker_html(
            {"config": {}}, "res-x", False)
        self.assertNotIn('name="effect_buy_panel"',
                         reseller_html)
        self.assertNotIn('name="effect_my_panels"',
                         reseller_html)
        self.assertNotIn('name="effect_delivery_panel"',
                         reseller_html)
        self.assertEqual(
            reseller_html.count('name="effect_'), 13)
        # Save: master wallet effect + a reaction; a partial
        # form without effect fields must not reset them.
        party = [e[1] for e in dns_sales.MESSAGE_EFFECT_CATALOG
                 if e[0] == "🎉"][0]
        form = {"section": "features",
                "effect_wallet": party,
                "effect_main_menu": "",
                "reaction_start": "🔥"}
        for key in dns_sales.CONFIG_DEFAULTS["features"]:
            form["feat_" + key] = "1"
        resp = self.client.post_form("/admin/sales", form)
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        conn = self.conn()
        cfg = dns_sales.bot_config(conn, "main")
        self.assertEqual(
            cfg["message_effects"]["wallet"], party)
        self.assertEqual(cfg["message_effects"]["main_menu"], "")
        self.assertEqual(
            cfg["antispam"]["reactions"]["start"], "🔥")
        # Reseller config is independent.
        rid = self.make_reseller()
        rcfg = dns_sales.bot_config(conn, rid)
        self.assertEqual(rcfg.get("message_effects") or {}, {})
        conn.close()
        form2 = {"section": "features"}
        for key in dns_sales.CONFIG_DEFAULTS["features"]:
            form2["feat_" + key] = "1"
        resp = self.client.post_form("/admin/sales", form2)
        self.assertEqual(resp["status"], 302)
        conn = self.conn()
        cfg = dns_sales.bot_config(conn, "main")
        conn.close()
        self.assertEqual(
            cfg["message_effects"]["wallet"], party)


class SecondaryDnsTest(TwoSectionBase):
    def add_gateway(self, gid, ip, owner="", created=None,
                    domain=""):
        conn = self.conn()
        now = created or self.clock[0]
        conn.execute(
            "INSERT INTO gateways(id,name,enabled,"
            "approval_status,owner_reseller_id,domain,server_ip,"
            "created_at,updated_at,last_heartbeat_at) "
            "VALUES(?,?,1,'approved',?,?,?,?,?,?)",
            (gid, gid, owner, domain, ip, now, now,
             int(time.time())))
        conn.commit()
        gw = master.get_gateway(conn, gid)
        conn.close()
        return gw

    def test_single_node_repeats_and_public_corrected(self):
        # Round 22 (all networks/devices): no distinct second
        # address of the SAME node means honest single-address
        # delivery; typed/public/foreign values never leak.
        conn = self.conn()
        gw = master.get_gateway(conn, "gw1")
        self.assertEqual(
            master.gateway_dns_pair(gw, conn=conn),
            ("203.0.113.5", ""))
        self.assertEqual(
            master.dns_pair_status("203.0.113.5", ""), "single")
        for bad in ("1.1.1.1", "8.8.8.8", "9.9.9.9",
                    "dns.google", "one.one.one.one",
                    "203.0.113.5", "203.0.113.8"):
            row = dict(gw)
            row["guide_secondary"] = bad
            self.assertEqual(
                master.gateway_dns_pair(row, conn=conn)[1],
                "", bad)
        # A distinct second address reported by the same node
        # (plain DNS really serving there) completes the pair.
        row = dict(gw)
        row["last_reported_secondary_ip"] = "203.0.113.7"
        self.assertEqual(
            master.gateway_dns_pair(row, conn=conn),
            ("203.0.113.5", "203.0.113.7"))
        conn.close()

    def test_second_node_master_and_reseller_scope(self):
        # Round 22: another node is NEVER the Secondary, even
        # when assigned to the reseller.
        self.add_gateway("gw2", "203.0.113.6",
                         created=self.clock[0] + 10)
        conn = self.conn()
        gw = master.get_gateway(conn, "gw1")
        self.assertEqual(
            master.gateway_dns_pair(gw, conn=conn),
            ("203.0.113.5", ""))
        conn.close()
        rid = self.make_reseller()
        conn = self.conn()
        self.assertEqual(
            master.gateway_dns_pair(
                gw, conn=conn, reseller_id=rid),
            ("203.0.113.5", ""))
        conn.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,"
            "created_at,updated_at) VALUES('node2','gw2',"
            "'tenant-b','Node B',?,?)",
            (self.clock[0], self.clock[0]))
        conn.execute(
            "INSERT INTO reseller_nodes(reseller_id,node_id) "
            "VALUES(?,'node2')", (rid,))
        conn.commit()
        self.assertEqual(
            master.gateway_dns_pair(
                gw, conn=conn, reseller_id=rid),
            ("203.0.113.5", ""))
        conn.close()

    def test_migration_export_import_and_save_reject(self):
        conn = self.conn()
        conn.execute(
            "UPDATE gateways SET guide_secondary='1.1.1.1',"
            "guide_primary='8.8.8.8' WHERE id='gw1'")
        conn.commit()
        payload, _skipped = master.build_portable_payload(
            self.panel_app, conn)
        exported = [g for g in payload["gateways"]
                    if g["id"] == "gw1"][0]
        self.assertEqual(exported["guide_secondary"], "")
        self.assertEqual(exported["guide_primary"], "")
        master.migrate_db(conn)
        conn.commit()
        gw = master.get_gateway(conn, "gw1")
        self.assertEqual(gw["guide_secondary"], "")
        self.assertEqual(gw["guide_primary"], "")
        # Import of a public secondary is cleaned too.
        payload.pop("host_backup", None)
        payload["gateways"][0]["guide_secondary"] = "8.8.8.8"
        master.restore_portable_payload(
            self.panel_app, conn, payload)
        conn.commit()
        gw = master.get_gateway(conn, "gw1")
        self.assertEqual(gw["guide_secondary"], "")
        conn.close()
        # Saving a public resolver in node settings is refused;
        # the placeholder shows the own-node secondary.
        resp = self.client.post_form(
            "/admin/advanced/guide/gw1",
            {"guide_secondary": "1.1.1.1"})
        self.assertEqual(resp["status"], 400, resp["body"][:300])
        body = self.client.get(
            "/admin/settings?tab=advanced")["body"]
        self.assertIn('placeholder="203.0.113.5"', body)
        self.assertNotIn('placeholder="1.1.1.1"', body)

    def test_delivery_miniapp_api_surfaces(self):
        # Another online node must not become Secondary; the
        # same node's reported second address must, on every
        # surface, with dns_pair_status.
        self.add_gateway("gw2", "203.0.113.6",
                         created=self.clock[0] + 10)
        conn = self.conn()
        now = self.clock[0]
        conn.execute(
            "INSERT INTO node_users(id,node_id,username,plan,"
            "expires_at,created_at,updated_at) VALUES('u1',"
            "'node1','buyer1','gaming',?,?,?)",
            (now + 86400, now, now))
        conn.commit()
        user = master.get_node_user(conn, "u1")
        text = dns_sales.dns_delivery_text(
            self.panel_app, conn, user, "main")
        self.assertIn(
            "Primary DNS: <code>203.0.113.5</code>", text)
        self.assertNotIn("Secondary DNS:", text)
        self.assertNotIn("203.0.113.6", text)
        self.assertIn("تک‌آدرس", text)
        values = master.subscription_values(
            conn, user, None,
            types.SimpleNamespace(lang="fa", ip="198.51.100.1"))
        self.assertEqual(values["dns_servers"], "203.0.113.5")
        self.assertEqual(values["dns_pair_status"], "single")
        fields = master._rest_delivery_fields(
            self.panel_app, conn, user)
        self.assertEqual(fields["dns_secondary"], "")
        self.assertEqual(fields["dns_pair_status"], "single")
        # Same node reports its real second address: pair.
        conn.execute(
            "UPDATE gateways SET last_reported_secondary_ip="
            "'203.0.113.7' WHERE id='gw1'")
        conn.commit()
        text = dns_sales.dns_delivery_text(
            self.panel_app, conn, user, "main")
        self.assertIn(
            "Secondary DNS: <code>203.0.113.7</code>", text)
        values = master.subscription_values(
            conn, user, None,
            types.SimpleNamespace(lang="fa", ip="198.51.100.1"))
        self.assertEqual(values["dns_servers"],
                         "203.0.113.5\n203.0.113.7")
        self.assertEqual(values["dns_pair_status"], "pair")
        fields = master._rest_delivery_fields(
            self.panel_app, conn, user)
        self.assertEqual(fields["dns_secondary"], "203.0.113.7")
        self.assertEqual(fields["dns_pair_status"], "pair")
        gw = master.get_gateway(conn, "gw1")
        gw_json = master._rest_gateway_json(conn, gw, now)
        self.assertEqual(
            gw_json["dns_secondary"], "203.0.113.7")
        self.assertEqual(gw_json["dns_pair_status"], "pair")
        app_mini = miniapp.MiniApp(
            self.panel_app, "main", transport=self.transport)
        sub = app_mini._sub_json(conn, user)
        self.assertEqual(sub["dns_primary"], "203.0.113.5")
        self.assertEqual(sub["dns_secondary"], "203.0.113.7")
        self.assertEqual(sub["dns_pair_status"], "pair")
        conn.close()


if __name__ == "__main__":
    unittest.main()


def load_tests(loader, tests, pattern):
    # The harness base class carries its own tests; only run
    # the classes defined in this module.
    suite = unittest.TestSuite()
    for cls in (TwoSectionMenuTest, EffectsReactionsTest,
                SecondaryDnsTest):
        for name in sorted(cls.__dict__):
            if name.startswith("test_"):
                suite.addTest(cls(name))
    return suite
