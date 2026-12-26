# -*- coding: utf-8 -*-
"""Main-bot sell modes (both/dns/panel) and reseller isolation."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
from test_dns_sales import DnsSalesTest, cb, msg, photo_msg  # noqa: E402


class SellModeTest(DnsSalesTest):
    def main_bot(self):
        self.enable_main_sales()
        return dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)

    def set_mode(self, mode):
        conn = self.conn()
        master.set_setting(conn, "dns_sales_sell_mode", mode)
        conn.commit()
        conn.close()

    def buttons(self):
        out = []
        for _m, payload in self.transport.calls:
            markup = payload.get("reply_markup") or {}
            for row in markup.get("inline_keyboard") or []:
                out += [b.get("text", "") for b in row]
        return out

    def test_both_mode_buy_shows_two_options(self):
        bot = self.main_bot()
        self.add_offer("main")
        self.add_offer("main", kind="reseller", max_users=5)
        bot.process_update(cb(111, "ds:rules:accept"))
        # Default section: DNS subscription; panel is its own
        # section reached by the switch button.
        self.assertIn("⚡ خرید اشتراک DNS", self.buttons())
        self.assertIn("بخش خرید پنل", self.buttons())
        bot.process_update(cb(111, "ds:section:panel"))
        self.assertIn("⚡ خرید پنل", self.buttons())
        self.assertIn("بخش خرید اشتراک DNS", self.buttons())

    def test_dns_only_hides_and_rejects_panel(self):
        bot = self.main_bot()
        dns_id = self.add_offer("main")
        panel_id = self.add_offer("main", kind="reseller",
                                  max_users=5)
        self.set_mode("dns")
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:buy"))
        self.assertNotIn("⚡ خرید پنل", self.buttons())
        self.assertNotIn("بخش خرید پنل", self.buttons())
        # Old panel button / direct offer callback is rejected.
        bot.process_update(cb(111, "ds:offers:reseller"))
        bot.process_update(cb(111, "ds:offer:" + panel_id))
        bot.process_update(photo_msg(111))
        self.assertEqual(self.db("SELECT * FROM sales_orders"), [])
        conn = self.conn()
        offer = dns_sales.get_offer(conn, panel_id)
        self.assertFalse(dns_sales.offer_sellable(
            conn, "main", offer))
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.create_order(conn, "main", offer, 111, "b")
        conn.close()
        # DNS still sells.
        bot.process_update(cb(111, "ds:offer:" + dns_id))
        bot.process_update(photo_msg(111))
        self.assertEqual(len(self.db("SELECT * FROM sales_orders")), 1)

    def test_panel_only_hides_and_rejects_dns(self):
        bot = self.main_bot()
        dns_id = self.add_offer("main")
        panel_id = self.add_offer("main", kind="reseller",
                                  max_users=5)
        self.set_mode("panel")
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:buy"))
        self.assertNotIn("⚡ خرید اشتراک DNS", self.buttons())
        self.assertNotIn("بخش خرید اشتراک DNS", self.buttons())
        bot.process_update(cb(111, "ds:offers:dns"))
        bot.process_update(cb(111, "ds:offer:" + dns_id))
        bot.process_update(photo_msg(111))
        self.assertEqual(self.db("SELECT * FROM sales_orders"), [])
        # Buyer never chooses the node mode: the admin default
        # (own) applies and no master nodes are assigned.
        bot.process_update(cb(111, "ds:offer:" + panel_id))
        bot.process_update(photo_msg(111))
        order = self.db("SELECT * FROM sales_orders")[0]
        bot.process_update(cb(999, "ds:adm:okc:" + order["id"],
                              username="admin"))
        reseller = self.db("SELECT * FROM resellers")[0]
        self.assertEqual(reseller["node_mode"], "own")
        self.assertEqual(self.db(
            "SELECT * FROM reseller_nodes WHERE reseller_id=?",
            (reseller["id"],)), [])

    def test_pending_order_rejected_after_mode_switch(self):
        bot = self.main_bot()
        panel_id = self.add_offer("main", kind="reseller",
                                  max_users=5)
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:offer:" + panel_id))
        bot.process_update(photo_msg(111))
        order = self.db("SELECT * FROM sales_orders")[0]
        self.set_mode("dns")
        bot.process_update(cb(999, "ds:adm:okc:" + order["id"],
                              username="admin"))
        self.assertEqual(self.db("SELECT * FROM resellers"), [])
        self.assertEqual(
            self.db("SELECT status FROM sales_orders")[0]["status"],
            "pending")

    def test_admin_can_switch_mode_in_bot(self):
        bot = self.main_bot()
        bot.process_update(cb(999, "ds:adm", username="admin"))
        bot.process_update(cb(999, "ds:adm:sec:sales",
                              username="admin"))
        self.assertIn("✅ هم پنل و هم اشتراک", self.buttons())
        bot.process_update(cb(999, "ds:adm:mode:panel",
                              username="admin"))
        conn = self.conn()
        self.assertEqual(dns_sales.sell_mode_for(conn, "main"),
                         "panel")
        conn.close()
        # A buyer cannot switch the mode.
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:adm:mode:dns"))
        conn = self.conn()
        self.assertEqual(dns_sales.sell_mode_for(conn, "main"),
                         "panel")
        conn.close()

    def test_reseller_bot_never_sells_panel(self):
        rid = self.make_reseller()
        self.enable_reseller_bot(rid)
        self.add_offer(rid)
        # Even a (forged) reseller-kind offer owned by the
        # reseller and a main sell-mode of panel cannot enable it.
        panel_id = self.add_offer(rid, kind="reseller",
                                  max_users=5)
        self.set_mode("panel")
        bot = dns_sales.DnsSalesBot(self.panel_app, rid,
                                    transport=self.transport)
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:buy"))
        self.assertNotIn("⚡ خرید پنل", self.buttons())
        self.assertNotIn("بخش خرید پنل", self.buttons())
        bot.process_update(cb(111, "ds:offers:reseller"))
        bot.process_update(cb(111, "ds:offer:" + panel_id))
        bot.process_update(photo_msg(111))
        self.assertEqual(self.db("SELECT * FROM sales_orders"), [])
        conn = self.conn()
        self.assertEqual(dns_sales.sell_mode_for(conn, rid), "dns")
        self.assertFalse(dns_sales.kind_allowed(
            conn, rid, "reseller"))
        offer = dns_sales.get_offer(conn, panel_id)
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.create_order(conn, rid, offer, 111, "b")
        conn.close()
        # Reseller admin has no sell-mode buttons.
        bot.process_update(cb(888, "ds:adm", username="resadmin"))
        self.assertFalse(any("فقط پنل" in b
                             for b in self.buttons()))

    def test_web_panel_sell_mode_setting(self):
        resp = self.client.get("/admin/sales")
        self.assertEqual(resp["status"], 200)
        self.assertIn("Bot web panel", resp["body"])
        self.assertIn('name="sell_mode"', resp["body"])
        self.assertIn("Both panel & subscription", resp["body"])

    def test_panel_trial_once_and_server_status_wording(self):
        bot = self.main_bot()
        self.add_offer("main", kind="reseller", max_users=5)
        conn = self.conn()
        master.set_setting(conn, "dns_sales_panel_trial_days", "3")
        conn.execute(
            "UPDATE gateways SET last_heartbeat_at=? WHERE id='gw1'",
            (self.clock[0],))
        conn.commit(); conn.close()
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:offers:reseller"))
        texts = self.sent_texts()
        self.assertTrue(any("سرور: آنلاین" in t for t in texts))
        self.assertFalse(any("نود" in t for t in texts))
        self.assertIn("🎁 تست رایگان پنل", self.buttons())
        bot.process_update(cb(111, "ds:paneltrial"))
        resellers = self.db("SELECT * FROM resellers")
        self.assertEqual(len(resellers), 1)
        self.assertEqual(resellers[0]["max_users"], 5)
        bot.process_update(cb(111, "ds:paneltrial"))
        self.assertEqual(len(self.db("SELECT * FROM resellers")), 1)

    def test_reset_panel_password_from_bot(self):
        bot = self.main_bot()
        rid = self.make_reseller()
        conn = self.conn()
        conn.execute(
            "UPDATE resellers SET telegram_user_id='111' WHERE id=?",
            (rid,))
        conn.commit(); conn.close()
        old = self.db("SELECT password_hash FROM resellers")[0]
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:mysubs"))
        bot.process_update(cb(111, "ds:mypanels"))
        self.assertIn("🔑 بازنشانی رمز پنل", self.buttons())
        bot.process_update(cb(111, "ds:resetpw:" + rid))
        new = self.db("SELECT password_hash FROM resellers")[0]
        self.assertNotEqual(old["password_hash"],
                            new["password_hash"])
        self.assertTrue(any("بازنشانی شد" in t
                            for t in self.sent_texts()))
        # Another user cannot reset it.
        bot.process_update(cb(222, "ds:rules:accept"))
        bot.process_update(cb(222, "ds:resetpw:" + rid))
        self.assertEqual(
            self.db("SELECT password_hash FROM resellers")[0]
            ["password_hash"], new["password_hash"])

    def test_maintenance_pause_separate(self):
        bot = self.main_bot()
        dns_id = self.add_offer("main")
        panel_id = self.add_offer("main", kind="reseller",
                                  max_users=5)
        conn = self.conn()
        master.set_setting(conn, "dns_sales_pause_dns", "1")
        conn.commit(); conn.close()
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:offer:" + dns_id))
        bot.process_update(photo_msg(111))
        self.assertEqual(self.db("SELECT * FROM sales_orders"), [])
        # Panel still sells while subscription is paused.
        bot.process_update(cb(111, "ds:offer:" + panel_id))
        bot.process_update(photo_msg(111))
        self.assertEqual(len(self.db("SELECT * FROM sales_orders")), 1)
        # Admin toggles pause from the bot.
        bot.process_update(cb(999, "ds:adm:pause:panel",
                              username="admin"))
        conn = self.conn()
        self.assertFalse(dns_sales.kind_allowed(
            conn, "main", "reseller"))
        self.assertFalse(dns_sales.kind_allowed(
            conn, "main", "dns"))
        conn.close()

    def test_broadcast_separate_audiences(self):
        bot = self.main_bot()
        dns_id = self.add_offer("main")
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:offer:" + dns_id))
        bot.process_update(photo_msg(111))
        order = self.db("SELECT * FROM sales_orders")[0]
        bot.process_update(cb(999, "ds:adm:okc:" + order["id"],
                              username="admin"))
        rid = self.make_reseller()
        conn = self.conn()
        conn.execute(
            "UPDATE resellers SET telegram_user_id='222' WHERE id=?",
            (rid,))
        conn.commit()
        sent = dns_sales.broadcast(
            self.panel_app, conn, "main", "dns", "سلام خریدارها",
            transport=self.transport)
        self.assertEqual(sent, 1)
        sent = dns_sales.broadcast(
            self.panel_app, conn, "main", "panel", "سلام نماینده‌ها",
            transport=self.transport)
        self.assertEqual(sent, 1)
        # Reseller scope cannot broadcast to panels.
        self.assertEqual(dns_sales.broadcast(
            self.panel_app, conn, rid, "panel", "x",
            transport=self.transport), 0)
        conn.close()
        texts = self.sent_texts()
        self.assertTrue(any("سلام خریدارها" in t for t in texts))
        self.assertTrue(any("سلام نماینده‌ها" in t for t in texts))

    def test_dashboard_split_revenue(self):
        resp = self.client.get("/admin/dashboard")
        self.assertEqual(resp["status"], 200)
        self.assertIn("Bot web panel", resp["body"])

    def test_panel_cap_invite_and_per_user_pricing(self):
        # Invite codes are gone: legacy invite settings are ignored
        # and panel creation only needs the minimum bot-wallet
        # balance, which moves into the panel wallet.
        bot = self.main_bot()
        conn = self.conn()
        master.set_setting(
            conn, "dns_sales_panel_invite_required", "1")
        master.set_setting(
            conn, "dns_sales_panel_min_balance", "10000")
        conn.commit(); conn.close()
        bot.process_update(cb(111, "ds:rules:accept"))
        conn = self.conn()
        dns_sales.wallet_move(conn, "main", 111, 10000, "charge",
                              "seed-111")
        conn.commit(); conn.close()
        bot.process_update(cb(111, "ds:offers:reseller"))
        self.assertFalse(any("کد دعوت" in t
                             for t in self.sent_texts()))
        bot.process_update(cb(111, "ds:panelcreate"))
        rows = self.db("SELECT * FROM resellers")
        self.assertEqual(len(rows), 1)
        conn = self.conn()
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 111), 0)
        wallet = conn.execute(
            "SELECT balance_micro FROM reseller_wallets "
            "WHERE reseller_id=?", (rows[0]["id"],)).fetchone()
        self.assertEqual(wallet["balance_micro"],
                         10000 * master.MICRO)
        conn.close()
        # Cap of 1 active panel blocks further panel sales.
        conn = self.conn()
        master.set_setting(conn, "dns_sales_panel_sales_cap", "1")
        conn.commit(); conn.close()
        bot.process_update(cb(222, "ds:rules:accept"))
        conn = self.conn()
        dns_sales.wallet_move(conn, "main", 222, 10000, "charge",
                              "seed-222")
        conn.commit(); conn.close()
        bot.process_update(cb(222, "ds:panelcreate"))
        self.assertEqual(len(self.db("SELECT * FROM resellers")), 1)

    def test_daily_report_once(self):
        self.main_bot()
        conn = self.conn()
        sent = dns_sales.process_daily_report(
            self.panel_app, conn, transport=self.transport)
        self.assertEqual(sent, 1)
        sent = dns_sales.process_daily_report(
            self.panel_app, conn, transport=self.transport)
        self.assertEqual(sent, 0)
        conn.close()
        self.assertTrue(any("گزارش روزانه فروش" in t
                            for t in self.sent_texts()))

    def test_panel_trial_defaults(self):
        self.main_bot()
        conn = self.conn()
        settings = dns_sales.main_settings(self.panel_app, conn)
        self.assertEqual(settings["panel_trial_days"], 1)
        self.assertEqual(settings["panel_trial_max_users"], 5)
        conn.close()


if __name__ == "__main__":
    unittest.main()


class PanelNodeModeAdminTest(SellModeTest):
    """Buyer never chooses node mode; master admin default applies."""

    def test_admin_default_master_and_old_callback_ignored(self):
        bot = self.main_bot()
        conn = self.conn()
        master.set_setting(
            conn, "dns_sales_panel_default_node_mode", "master")
        conn.commit(); conn.close()
        bot.process_update(cb(111, "ds:rules:accept"))
        # Old nodemode button creates nothing and shows no choice.
        bot.process_update(cb(111, "ds:nodemode:own"))
        self.assertEqual(self.db("SELECT * FROM resellers"), [])
        self.assertNotIn("🧩 سرور خودم", self.buttons())
        conn = self.conn()
        dns_sales.wallet_move(conn, "main", 111, 10000, "charge",
                              "seed-mode")
        conn.commit(); conn.close()
        bot.process_update(cb(111, "ds:panelcreate"))
        rows = self.db("SELECT * FROM resellers")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["node_mode"], "master")
        texts = [p.get("text", "") for _m, p in self.transport.calls]
        self.assertFalse(any("حالت سرور" in t for t in texts))

    def test_safe_default_is_own(self):
        bot = self.main_bot()
        bot.process_update(cb(112, "ds:rules:accept"))
        conn = self.conn()
        dns_sales.wallet_move(conn, "main", 112, 10000, "charge",
                              "seed-own")
        conn.commit(); conn.close()
        bot.process_update(cb(112, "ds:panelcreate"))
        rows = self.db("SELECT * FROM resellers")
        self.assertEqual(rows[0]["node_mode"], "own")
