# -*- coding: utf-8 -*-
"""Rambod UX fixes: min balance, plain cap alert, no invite code,
temporary panel disable, one-step back, web-only appearance."""

import base64
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
from test_dns_sales import DnsSalesTest, cb, msg  # noqa: E402

PNG = "data:image/png;base64," + base64.b64encode(
    b"\x89PNG\r\n\x1a\n" + b"\x00" * 64).decode()


class PanelUxTest(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts",
                     "main_bot", "accept", "buttons"):
            if hasattr(DnsSalesTest, name):
                setattr(self, name,
                        getattr(DnsSalesTest, name).__get__(self))
        DnsSalesTest.setUp(self)
        self.enable_main_sales()
        self.client.cookies["wpd_lang"] = "fa"

    def main_bot(self):
        self.enable_main_sales()
        return dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)

    def accept(self, bot, user=111):
        bot.process_update(cb(user, "ds:rules:accept"))

    def buttons(self):
        out = []
        for _m, payload in self.transport.calls:
            markup = payload.get("reply_markup") or {}
            for row in markup.get("inline_keyboard") or []:
                out += [b.get("text", "") for b in row]
        return out

    def callbacks(self):
        out = []
        for _m, payload in self.transport.calls:
            markup = payload.get("reply_markup") or {}
            for row in markup.get("inline_keyboard") or []:
                out += [b.get("callback_data", "") for b in row]
        return out

    def seed_wallet(self, bot, uid, amount):
        bot.process_update(cb(uid, "ds:rules:accept"))
        conn = self.conn()
        dns_sales.wallet_move(conn, "main", uid, amount, "charge",
                              "seed-%s" % uid)
        conn.commit()
        conn.close()

    def test_min_balance_insufficient_creates_nothing(self):
        bot = self.main_bot()
        self.seed_wallet(bot, 111, 5000)
        bot.process_update(cb(111, "ds:panelcreate"))
        self.assertEqual(self.db("SELECT * FROM resellers"), [])
        conn = self.conn()
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 111), 5000)
        conn.close()
        self.assertTrue(any("حداقل 10,000 تومان" in t
                            for t in self.sent_texts()))

    def test_min_balance_moves_and_idempotent(self):
        bot = self.main_bot()
        self.seed_wallet(bot, 111, 30000)
        bot.process_update(cb(111, "ds:panelcreate"))
        bot.process_update(cb(111, "ds:panelcreate"))
        rows = self.db("SELECT * FROM resellers")
        self.assertEqual(len(rows), 1)
        conn = self.conn()
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 111), 20000)
        wallet = conn.execute(
            "SELECT balance_micro FROM reseller_wallets "
            "WHERE reseller_id=?", (rows[0]["id"],)).fetchone()
        self.assertEqual(wallet["balance_micro"],
                         10000 * master.MICRO)
        # Direct repeat call moves nothing.
        _r, _u, _p, moved = dns_sales.create_panel_with_min_balance(
            self.panel_app, conn, 111)
        self.assertEqual(moved, 0)
        conn.close()

    def test_min_balance_configurable_bot_and_web(self):
        bot = self.main_bot()
        bot.process_update(cb(999, "ds:adm:set:panel_min_balance",
                              username="admin"))
        bot.process_update(msg(999, "25000", username="admin"))
        conn = self.conn()
        self.assertEqual(dns_sales.panel_min_balance(conn), 25000)
        conn.close()
        resp = self.client.post_form("/admin/sales", {
            "section": "panel", "panel_sales_cap": "0",
            "cap_alert_remaining": "3", "panel_min_balance": "7000",
            "payg_display_dns_price": "50000",
            "payg_fixed_hourly": "70", "payg_user_hourly": "70",
            "payg_min_charge": "10000"})
        self.assertEqual(resp["status"], 302)
        conn = self.conn()
        self.assertEqual(dns_sales.panel_min_balance(conn), 7000)
        cfg = dns_sales.bot_config(conn, "main")
        self.assertEqual(cfg["cap_alert_remaining"], 3)
        self.assertNotIn("cap_alert_percent", cfg)
        conn.close()

    def test_cap_alert_plain_remaining_and_full(self):
        conn = self.conn()
        master.set_setting(conn, "dns_sales_panel_sales_cap", "2")
        dns_sales.update_bot_config(
            conn, "main", {"cap_alert_remaining": 1},
            now=self.clock[0])
        conn.commit()
        # 1 of 2 used: 1 slot remains -> warn once, no percent.
        rid = self.make_reseller(username="cap1")
        sent = dns_sales.check_panel_cap_alert(
            self.panel_app, conn, transport=self.transport)
        conn.commit()
        self.assertEqual(sent, 1)
        texts = self.sent_texts()
        self.assertTrue(any("فقط 1 جای خالی" in t for t in texts))
        self.assertFalse(any("٪" in t or "%" in t for t in texts
                             if "جای خالی" in t))
        sent = dns_sales.check_panel_cap_alert(
            self.panel_app, conn, transport=self.transport)
        self.assertEqual(sent, 0)
        # Full.
        self.make_reseller(username="cap2")
        sent = dns_sales.check_panel_cap_alert(
            self.panel_app, conn, transport=self.transport)
        conn.commit()
        conn.close()
        self.assertEqual(sent, 1)
        self.assertTrue(any("سقف فروش پنل پر شد" in t
                            for t in self.sent_texts()))

    def test_no_invite_anywhere(self):
        bot = self.main_bot()
        conn = self.conn()
        master.set_setting(
            conn, "dns_sales_panel_invite_required", "1")
        conn.commit()
        conn.close()
        self.seed_wallet(bot, 111, 10000)
        bot.process_update(cb(111, "ds:offers:reseller"))
        self.assertFalse(any("کد دعوت" in t
                             for t in self.sent_texts()))
        body = self.client.get("/admin/sales?tab=panel")["body"]
        self.assertNotIn("کد دعوت", body)
        self.assertNotIn("invite", body.lower())
        self.assertIn("حداقل موجودی کیف پول ربات", body)
        self.assertIn("جای خالی", body)

    def test_panel_toggle_removes_and_restores_users(self):
        bot = self.main_bot()
        rid = self.make_reseller(username="tog1")
        conn = self.conn()
        conn.execute(
            "INSERT INTO node_users(id,node_id,username,plan,"
            "max_clients,enabled,reseller_id,created_at,updated_at)"
            " VALUES('u-tog','node1','toguser','gaming',1,1,?,?,?)",
            (rid, self.clock[0], self.clock[0]))
        conn.commit()
        gateway = conn.execute(
            "SELECT * FROM gateways WHERE id='gw1'").fetchone()

        def effective():
            cfg = master.gateway_config(conn, gateway,
                                        self.clock[0])
            rows = [u for u in cfg["users"]
                    if u["user_id"] == "u-tog"]
            return rows[0]["effective_enabled"] if rows else False

        self.assertTrue(effective())
        conn.close()
        bot.process_update(cb(999, "ds:adm:panelres:" + rid,
                              username="admin"))
        self.assertTrue(any("غیرفعال‌کردن موقت پنل" in b for b in self.buttons()))
        bot.process_update(cb(999, "ds:adm:paneltoggle:" + rid,
                              username="admin"))
        row = self.db("SELECT * FROM resellers WHERE id=?",
                      (rid,))[0]
        self.assertEqual(row["enabled"], 0)
        conn = self.conn()
        self.assertFalse(effective())
        # Data kept.
        self.assertEqual(len(self.db(
            "SELECT * FROM node_users WHERE id='u-tog'")), 1)
        conn.close()
        self.assertTrue(any("فعال‌کردن دوباره پنل" in b for b in self.buttons()))
        bot.process_update(cb(999, "ds:adm:paneltoggle:" + rid,
                              username="admin"))
        conn = self.conn()
        self.assertTrue(effective())
        conn.close()

    def test_back_one_step_admin_and_buyer(self):
        bot = self.main_bot()
        # Rambod's example: shop -> sales -> back = shop.
        bot.process_update(cb(999, "ds:adm:sec:sales",
                              username="admin"))
        self.assertIn("ds:adm:sec:shop", self.callbacks())
        bot.process_update(cb(999, "ds:adm:sec:pay",
                              username="admin"))
        self.assertIn("ds:adm:sec:shop", self.callbacks())
        bot.process_update(cb(999, "ds:adm:sec:wallet",
                              username="admin"))
        self.assertIn("ds:adm:sec:finance", self.callbacks())
        bot.process_update(cb(999, "ds:adm:sec:shop",
                              username="admin"))
        self.assertIn("ds:adm", self.callbacks())
        # Buyer: offers back to buy chooser in both mode.
        self.accept(bot)
        bot.process_update(cb(111, "ds:offers:dns"))
        self.assertIn("ds:buy", self.callbacks())

    def test_appearance_only_web_drag_upload_colors(self):
        bot = self.main_bot()
        bot.process_update(cb(999, "ds:adm:sec:shop",
                              username="admin"))
        labels = self.buttons()
        self.assertFalse(any("بنر و متن" in b or "ظاهر" in b
                             for b in labels))
        body = self.client.get(
            "/admin/sales?tab=appearance")["body"]
        self.assertIn("draggable=\"true\"", body)
        self.assertIn("drag-handle", body)
        self.assertIn("menu-preview", body)
        self.assertIn('type="file"', body)
        self.assertIn("menu_style_buy", body)
        self.assertNotIn("لینک https", body)
        self.assertNotIn('name="banner_buy"', body)
        # Save drag order + per-button color + uploaded banner.
        form = {"section": "appearance", "menu_columns": "2",
                "button_style": "default",
                "accent_color": "#00e5ff",
                "menu_style_buy": "success",
                "banner_data_buy": PNG}
        order = list(reversed(dns_sales.MENU_ITEMS))
        form["menu_order"] = order
        form["profile_order"] = list(dns_sales.PROFILE_FIELDS)
        for key in dns_sales.MENU_ITEMS:
            form["menu_show_" + key] = "1"
        for key in dns_sales.PROFILE_FIELDS:
            form["profile_show_" + key] = "1"
        resp = self.client.post_form("/admin/sales", form)
        self.assertEqual(resp["status"], 302, resp["body"][:200])
        conn = self.conn()
        cfg = dns_sales.bot_config(conn, "main")
        self.assertEqual(cfg["menu_layout"]["order"], order)
        self.assertEqual(
            cfg["appearance"]["button_styles"]["buy"], "success")
        self.assertEqual(cfg["section_banners"]["buy"], PNG)
        # Uploaded banner is served for Telegram.
        conn.close()
        resp = self.client.get("/sales/banner/main/buy")
        self.assertEqual(resp["status"], 200)
        self.assertIn("PNG", resp["body"])
        resp = self.client.get("/sales/banner/main/nope")
        self.assertEqual(resp["status"], 404)

    def test_texts_web_upload_start_banner(self):
        body = self.client.get("/admin/sales?tab=texts")["body"]
        self.assertIn('type="file"', body)
        self.assertNotIn("لینک عکس بنر", body)
        resp = self.client.post_form("/admin/sales", {
            "section": "texts", "banner_data": PNG,
            "support": "@sup"})
        self.assertEqual(resp["status"], 302)
        conn = self.conn()
        settings = dns_sales.main_settings(self.panel_app, conn)
        self.assertEqual(settings["banner"], PNG)
        conn.close()

    def test_pending_limit_default_and_plain_text(self):
        conn = self.conn()
        cfg = dns_sales.bot_config(conn, "main")
        self.assertEqual(cfg["pending_limit"], 3)
        conn.close()
        body = self.client.get("/admin/sales?tab=sales")["body"]
        self.assertIn("سفارش پرداخت‌نشده/در انتظار تأیید", body)
        self.assertIn("جلوی سفارش‌های الکی", body)


if __name__ == "__main__":
    unittest.main()
