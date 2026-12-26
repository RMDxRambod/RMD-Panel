# -*- coding: utf-8 -*-
"""Stage 2: full in-bot admin, sectioned web panel, per-method
payment switches and the ten Faoxima-style features adapted to
gaming DNS / reseller sales."""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
from test_dns_sales import DnsSalesTest, cb, msg, photo_msg  # noqa: E402
from test_panel_host import Client, FakeTelegramTransport  # noqa: E402


class JoinTransport(FakeTelegramTransport):
    def __init__(self):
        super().__init__()
        self.members = set()

    def __call__(self, url, payload, timeout):
        method = url.rsplit("/", 1)[-1]
        if method == "getChatMember":
            self.calls.append((method, dict(payload or {})))
            # The bot itself (getMe id=1) is a channel admin, as
            # the panel validation now requires.
            if str(payload.get("user_id")) == "1":
                return {"ok": True,
                        "result": {"status": "administrator"}}
            status = "member" if str(payload.get("user_id")) \
                in self.members else "left"
            return {"ok": True, "result": {"status": status}}
        if method == "getChat":
            self.calls.append((method, dict(payload or {})))
            return {"ok": True, "result": {"title": "کانال تست"}}
        return super().__call__(url, payload, timeout)


class Stage2Test(DnsSalesTest):
    def setUp(self):
        super().setUp()
        self.transport = JoinTransport()
        self.panel_app.cfg["telegram_transport"] = self.transport
        self.client.telegram_transport = self.transport
        self.client.app.panel_app.cfg["telegram_transport"] = \
            self.transport

    def main_bot(self):
        self.enable_main_sales()
        return dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)

    def buttons(self):
        out = []
        for _method, payload in self.transport.calls:
            markup = payload.get("reply_markup") or {}
            for row in markup.get("inline_keyboard") or []:
                for button in row:
                    out.append(button.get("text", ""))
        return out

    def callbacks(self):
        out = []
        for _method, payload in self.transport.calls:
            markup = payload.get("reply_markup") or {}
            for row in markup.get("inline_keyboard") or []:
                for button in row:
                    if button.get("callback_data"):
                        out.append(button["callback_data"])
        return out

    def set_config(self, scope, **changes):
        conn = self.conn()
        dns_sales.update_bot_config(conn, scope, changes,
                                    now=self.clock[0])
        conn.commit()
        conn.close()

    def set_gateway(self, scope="main", enabled=True):
        config = {"zarinpal": {"enabled": enabled,
                               "merchant_id": "m1"}}
        conn = self.conn()
        encoded = dns_sales.dump_gateway_config(
            self.panel_app, config)
        if scope == "main":
            master.set_setting(conn, "dns_sales_gateways_enc",
                               encoded)
        else:
            conn.execute(
                "UPDATE resellers SET bot_gateways_enc=? WHERE id=?",
                (encoded, scope))
        conn.commit()
        conn.close()
        self.panel_app.cfg["gateway_http"] = lambda *a, **k: (
            200, {"data": {"authority": "A123", "code": 100}})

    def accept(self, bot, user=111):
        bot.process_update(cb(user, "ds:rules:accept"))

    # -- payment method switches ------------------------------------
    def test_card_off_gateway_only_and_old_button_rejected(self):
        bot = self.main_bot()
        offer_id = self.add_offer("main")
        self.set_gateway()
        self.set_config("main", pay_card=False)
        self.accept(bot)
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        self.assertNotIn("ds:pay:card", self.callbacks()[-6:])
        self.assertIn("ds:pay:gw:zarinpal", self.callbacks())
        # Old card button is rejected server-side, no receipt state.
        bot.process_update(cb(111, "ds:pay:card"))
        self.assertTrue(any("غیرفعال شده" in t
                            for t in self.sent_texts()))
        bot.process_update(photo_msg(111))
        self.assertEqual(self.db("SELECT * FROM sales_orders"), [])
        # Gateway still works.
        bot.process_update(cb(111, "ds:paymethods"))
        bot.process_update(cb(111, "ds:pay:gw:zarinpal"))
        orders = self.db("SELECT * FROM sales_orders")
        self.assertEqual(len(orders), 1)
        self.assertEqual(orders[0]["payment_method"],
                         "gateway:zarinpal")

    def test_no_payment_method_clear_message(self):
        bot = self.main_bot()
        offer_id = self.add_offer("main")
        self.set_config("main", pay_card=False, pay_wallet=False)
        self.accept(bot)
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        self.assertTrue(any("هیچ روش پرداختی فعال نیست" in t
                            for t in self.sent_texts()))
        bot.process_update(cb(111, "ds:pay:card"))
        bot.process_update(cb(111, "ds:pay:wallet"))
        bot.process_update(cb(111, "ds:pay:gw:zarinpal"))
        self.assertEqual(self.db("SELECT * FROM sales_orders"), [])

    def test_wallet_off_and_charge_respects_methods(self):
        bot = self.main_bot()
        offer_id = self.add_offer("main", price=50000)
        conn = self.conn()
        bot.get_user(conn, 111)
        dns_sales.wallet_move(conn, "main", 111, 100000, "manual",
                              now=self.clock[0])
        conn.commit()
        conn.close()
        self.set_config("main", pay_wallet=False)
        self.accept(bot)
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        self.assertNotIn("ds:pay:wallet", self.callbacks())
        bot.process_update(cb(111, "ds:pay:wallet"))
        self.assertTrue(any("غیرفعال شده" in t
                            for t in self.sent_texts()))
        self.assertEqual(self.db("SELECT * FROM sales_orders"), [])
        # Round 18: the rejected wallet click keeps the buy
        # session; cancel it before the wallet-charge scenario.
        bot.process_update(cb(111, "ds:cancel"))
        # Wallet charge with card off and no gateway: blocked.
        self.set_config("main", pay_wallet=True, pay_card=False)
        bot.process_update(cb(111, "ds:wallet"))
        self.assertTrue(any("هیچ روش پرداختی فعال نیست" in t
                            for t in self.sent_texts()))
        bot.process_update(cb(111, "ds:charge:50000"))
        bot.process_update(cb(111, "ds:pay:card"))
        self.assertEqual(self.db("SELECT * FROM sales_orders"), [])
        # Charge via gateway works when card is off.
        self.set_gateway()
        bot.process_update(cb(111, "ds:charge:50000"))
        bot.process_update(cb(111, "ds:pay:gw:zarinpal"))
        orders = self.db("SELECT * FROM sales_orders")
        self.assertEqual(len(orders), 1)
        self.assertEqual(orders[0]["kind"], "wallet")

    def test_gateway_toggle_off_old_button_rejected(self):
        bot = self.main_bot()
        offer_id = self.add_offer("main")
        self.set_gateway(enabled=False)
        self.accept(bot)
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        bot.process_update(cb(111, "ds:paymethods"))
        bot.process_update(cb(111, "ds:pay:gw:zarinpal"))
        self.assertTrue(any("غیرفعال شده" in t
                            for t in self.sent_texts()))
        self.assertEqual(self.db("SELECT * FROM sales_orders"), [])

    def test_payment_toggles_in_bot_admin_and_web(self):
        bot = self.main_bot()
        bot.process_update(cb(999, "ds:adm:sec:pay",
                              username="admin"))
        bot.process_update(cb(999, "ds:adm:tog:pay_card",
                              username="admin"))
        conn = self.conn()
        self.assertFalse(dns_sales.bot_config(conn, "main")
                         ["pay_card"])
        conn.close()
        resp = self.client.post_form("/admin/sales", {
            "section": "pay", "pay_card": "1",
            "card_number": "6037991234567890",
            "card_holder": "Holder", "min_charge": "1000",
            "max_charge": "1000000",
            "charge_amounts": "50000,100000"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        conn = self.conn()
        cfg = dns_sales.bot_config(conn, "main")
        conn.close()
        self.assertTrue(cfg["pay_card"])
        self.assertFalse(cfg["pay_wallet"])  # unchecked = off
        self.assertEqual(cfg["charge_amounts"], [50000, 100000])

    # -- forced join / ban / search / multi-admin --------------------
    def test_forced_join_before_buy(self):
        bot = self.main_bot()
        self.add_offer("main")
        self.set_config("main", join_channels=[
            {"chat": "@mychannel", "title": "کانال ما",
             "link": "https://t.me/mychannel"}])
        self.accept(bot)
        bot.process_update(cb(111, "ds:buy"))
        self.assertTrue(any("عضو شوید" in t
                            for t in self.sent_texts()))
        self.transport.members.add("111")
        bot.process_update(cb(111, "ds:buy"))
        self.assertTrue(any("خرید اشتراک" in b for b in self.buttons()))

    def test_ban_search_and_multi_admin(self):
        bot = self.main_bot()
        self.accept(bot, 111)
        # Primary adds an extra admin in-bot.
        bot.process_update(cb(999, "ds:adm:set:admin_add",
                              username="admin"))
        bot.process_update(msg(999, "777", username="admin"))
        # Extra admin can open management and ban a buyer.
        bot.process_update(cb(777, "ds:adm", username="extra"))
        self.assertTrue(any("مدیریت ربات" in t
                            for t in self.sent_texts()))
        bot.process_update(cb(777, "ds:adm:set:search_user",
                              username="extra"))
        bot.process_update(msg(777, "111", username="extra"))
        bot.process_update(cb(777, "ds:adm:user:111:ban",
                              username="extra"))
        bot.process_update(msg(111, "/start"))
        self.assertTrue(any("محدود شده" in t
                            for t in self.sent_texts()))
        # Extra admin cannot add admins or export backup.
        bot.process_update(cb(777, "ds:adm:set:admin_add",
                              username="extra"))
        self.assertTrue(any("فقط ادمین اصلی" in t
                            for t in self.sent_texts()))
        bot.process_update(cb(777, "ds:adm:backup",
                              username="extra"))
        self.assertTrue(any("فقط با ادمین اصلی" in t
                            for t in self.sent_texts()))
        # Search order by code.
        offer_id = self.add_offer("main")
        bot.process_update(cb(777, "ds:adm:user:111:unban",
                              username="extra"))
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        bot.process_update(photo_msg(111))
        order = self.db("SELECT * FROM sales_orders")[0]
        bot.process_update(cb(999, "ds:adm:set:search_order",
                              username="admin"))
        bot.process_update(msg(
            999, dns_sales.order_code(order["id"]),
            username="admin"))
        self.assertTrue(any(order_code_in(t, order)
                            for t in self.sent_texts()))
        logs = self.db("SELECT * FROM sales_admin_log")
        actions = {row["action"] for row in logs}
        self.assertIn("user_ban", actions)
        self.assertIn("admin_add", actions)

    def test_reseller_isolation_no_panel_settings(self):
        rid = self.make_reseller()
        self.enable_reseller_bot(rid)
        self.add_offer(rid)
        self.add_offer("main", kind="reseller", max_users=5)
        bot = dns_sales.DnsSalesBot(self.panel_app, rid,
                                    transport=self.transport)
        bot.process_update(cb(888, "ds:adm", username="resadmin"))
        self.assertFalse(any("پنل نمایندگی" in b
                             for b in self.buttons()))
        self.assertFalse(any("فقط پنل" in b
                             for b in self.buttons()))
        bot.process_update(cb(888, "ds:adm:sec:panel",
                              username="resadmin"))
        self.assertTrue(any("فقط در ربات اصلی" in t
                            for t in self.sent_texts()))
        bot.process_update(cb(888, "ds:adm:set:panel_cap",
                              username="resadmin"))
        self.assertTrue(any("فقط در ربات اصلی" in t
                            for t in self.sent_texts()))
        # Ban in reseller bot does not ban in main bot.
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(888, "ds:adm:user:111:ban",
                              username="resadmin"))
        main_bot = self.main_bot()
        main_bot.process_update(msg(111, "/start"))
        self.assertFalse(any("محدود شده" in t
                             for t in self.sent_texts()[-3:]))

    # -- campaign / discount wizard / first buy / stock -------------
    def test_campaign_discount_wizard_and_first_buy(self):
        bot = self.main_bot()
        offer_id = self.add_offer("main", price=100000)
        # Discount wizard in bot admin.
        bot.process_update(cb(999, "ds:adm:discnew",
                              username="admin"))
        bot.process_update(msg(999, "OFF10", username="admin"))
        bot.process_update(msg(999, "10", username="admin"))
        bot.process_update(msg(999, "5", username="admin"))
        bot.process_update(msg(999, "7", username="admin"))
        rows = self.db("SELECT * FROM sales_discounts")
        self.assertEqual(rows[0]["code"], "OFF10")
        self.assertTrue(rows[0]["expires_at"])
        # Campaign 20% beats the 10% code (no stacking).
        self.set_config("main", campaign={
            "enabled": True, "percent": 20, "title": "جشنواره",
            "starts_at": self.clock[0] - 10,
            "ends_at": self.clock[0] + 86400})
        self.accept(bot)
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        bot.process_update(cb(111, "ds:discount"))
        bot.process_update(msg(111, "OFF10"))
        bot.process_update(cb(111, "ds:pay:card"))
        bot.process_update(photo_msg(111))
        order = self.db("SELECT * FROM sales_orders")[0]
        self.assertEqual(order["price"], 80000)
        # First-buy discount for a fresh buyer.
        self.set_config("main", campaign={
            "enabled": False, "percent": 0, "title": "",
            "starts_at": 0, "ends_at": 0}, first_buy_percent=30)
        self.accept(bot, 222)
        bot.process_update(cb(222, "ds:offer:" + offer_id))
        bot.process_update(cb(222, "ds:pay:card"))
        bot.process_update(photo_msg(222))
        orders = self.db(
            "SELECT * FROM sales_orders WHERE "
            "telegram_user_id='222'")
        self.assertEqual(orders[0]["price"], 70000)

    def test_stock_limit_and_pending_limit(self):
        bot = self.main_bot()
        offer_id = self.add_offer("main")
        conn = self.conn()
        conn.execute(
            "UPDATE sales_offers SET stock_limit=1 WHERE id=?",
            (offer_id,))
        conn.commit()
        conn.close()
        self.accept(bot)
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        bot.process_update(photo_msg(111))
        self.accept(bot, 222)
        bot.process_update(cb(222, "ds:offers:dns"))
        self.assertTrue(any("پلنی برای فروش فعال نیست" in t
                            for t in self.sent_texts()))
        # Pending limit.
        self.set_config("main", pending_limit=1)
        offer2 = self.add_offer("main")
        bot.process_update(cb(111, "ds:offer:" + offer2))
        self.assertTrue(any("سفارش پرداخت‌نشده/در انتظار تأیید دارید" in t
                            for t in self.sent_texts()))

    # -- bot admin settings prompts ----------------------------------
    def test_bot_admin_settings_prompts(self):
        bot = self.main_bot()
        panel_id = self.add_offer("main", kind="reseller",
                                  max_users=5, price=200000)
        bot.process_update(cb(999, "ds:adm:set:payg_user",
                              username="admin"))
        bot.process_update(msg(999, "80", username="admin"))
        bot.process_update(cb(999, "ds:adm:set:panel_cap",
                              username="admin"))
        bot.process_update(msg(999, "3", username="admin"))
        bot.process_update(cb(999, "ds:adm:set:trial_days",
                              username="admin"))
        bot.process_update(msg(999, "2", username="admin"))
        # Texts/appearance/invite moved out of the bot: old
        # callbacks only point to the web panel.
        bot.process_update(cb(999, "ds:adm:set:welcome",
                              username="admin"))
        bot.process_update(cb(999, "ds:adm:invnew",
                              username="admin"))
        conn = self.conn()
        settings = dns_sales.main_settings(self.panel_app, conn)
        self.assertEqual(settings["payg"]["user_hourly"], 80)
        self.assertEqual(settings["panel_sales_cap"], 3)
        self.assertEqual(settings["trial_days"], 2)
        self.assertEqual(settings["welcome"], "")
        self.assertTrue(any("پنل تحت وب" in t
                            for t in self.sent_texts()))
        # Legacy reseller offers keep their stored price for old
        # pending orders; new panel sales are PAYG.
        offer = dns_sales.get_offer(conn, panel_id)
        self.assertEqual(dns_sales.offer_price(conn, offer), 200000)
        conn.close()
        # Offer price edit + new offer wizard.
        bot.process_update(cb(
            999, "ds:adm:offer:%s:price" % panel_id,
            username="admin"))
        bot.process_update(msg(999, "250000", username="admin"))
        bot.process_update(cb(999, "ds:adm:offernew:dns",
                              username="admin"))
        bot.process_update(msg(999, "پلن جدید", username="admin"))
        bot.process_update(msg(999, "75000", username="admin"))
        bot.process_update(msg(999, "1", username="admin"))
        offers = self.db("SELECT * FROM sales_offers")
        self.assertEqual(len(offers), 2)
        self.assertTrue(any(o["price"] == 75000 for o in offers))

    def test_gateway_test_and_cap_alert(self):
        bot = self.main_bot()
        self.set_gateway()
        bot.process_update(cb(999, "ds:adm:gw:zarinpal:test",
                              username="admin"))
        self.assertTrue(any("درگاه پاسخ داد" in t
                            for t in self.sent_texts()))
        self.assertEqual(self.db("SELECT * FROM sales_orders"), [])
        # Cap alert: 1 slot remains of 10 (warn at <=5 remaining).
        conn = self.conn()
        master.set_setting(conn, "dns_sales_panel_sales_cap", "10")
        for i in range(9):
            conn.execute(
                "INSERT INTO resellers(id,username,password_hash,"
                "enabled,created_at,updated_at) VALUES(?,?,?,1,?,?)",
                ("cap%d" % i, "cap%d" % i, "x", self.clock[0],
                 self.clock[0]))
        conn.commit()
        sent = dns_sales.check_panel_cap_alert(
            self.panel_app, conn, transport=self.transport)
        conn.commit()
        conn.close()
        self.assertEqual(sent, 1)
        self.assertTrue(any("جای خالی برای پنل تازه" in t
                            for t in self.sent_texts()))
        # Once only for the same cap state.
        conn = self.conn()
        sent = dns_sales.check_panel_cap_alert(
            self.panel_app, conn, transport=self.transport)
        conn.close()
        self.assertEqual(sent, 0)

    def test_scheduled_broadcast_and_daily_report(self):
        bot = self.main_bot()
        self.accept(bot)
        bot.process_update(cb(999, "ds:adm:sched:all",
                              username="admin"))
        bot.process_update(msg(999, "پیام زمان‌بندی",
                               username="admin"))
        bot.process_update(msg(999, "1", username="admin"))
        rows = self.db("SELECT * FROM sales_scheduled_broadcasts")
        self.assertEqual(len(rows), 1)
        conn = self.conn()
        sent = dns_sales.process_scheduled_broadcasts(
            self.panel_app, conn, transport=self.transport)
        conn.commit()
        conn.close()
        self.assertEqual(sent, 0)  # not due yet
        self.clock[0] += 3601
        conn = self.conn()
        sent = dns_sales.process_scheduled_broadcasts(
            self.panel_app, conn, transport=self.transport)
        conn.commit()
        conn.close()
        self.assertEqual(sent, 1)
        self.assertTrue(any("پیام زمان‌بندی" in t
                            for t in self.sent_texts()))
        # Daily report to main + reseller admins, once a day.
        rid = self.make_reseller()
        self.enable_reseller_bot(rid)
        conn = self.conn()
        sent = dns_sales.process_daily_report(
            self.panel_app, conn, transport=self.transport)
        conn.commit()
        again = dns_sales.process_daily_report(
            self.panel_app, conn, transport=self.transport)
        conn.close()
        self.assertEqual(sent, 2)
        self.assertEqual(again, 0)

    def test_export_backup_restore_bot(self):
        bot = self.main_bot()
        self.add_offer("main", price=123000)
        self.set_config("main", pay_card=False)
        bot.process_update(cb(999, "ds:adm:export",
                              username="admin"))
        docs = [p for m, p in self.transport.calls
                if m == "sendDocument"]
        self.assertTrue(docs)
        self.assertIn(b"order_code", docs[-1]["document"])
        bot.process_update(cb(999, "ds:adm:backup",
                              username="admin"))
        docs = [p for m, p in self.transport.calls
                if m == "sendDocument"]
        payload = json.loads(docs[-1]["document"].decode("utf-8"))
        self.assertEqual(payload["format"], "BOT-SETTINGS-1")
        self.assertNotIn("token", json.dumps(payload).lower()
                         .replace("bot token", ""))
        self.assertFalse(payload["config"]["pay_card"])
        # Change, then restore by pasting the JSON.
        self.set_config("main", pay_card=True)
        conn = self.conn()
        conn.execute("DELETE FROM sales_offers")
        conn.commit()
        conn.close()
        bot.process_update(cb(999, "ds:adm:restore",
                              username="admin"))
        bot.process_update(msg(999, json.dumps(payload),
                               username="admin"))
        bot.process_update(cb(999, "ds:adm:restoreconfirm",
                              username="admin"))
        conn = self.conn()
        self.assertFalse(dns_sales.bot_config(conn, "main")
                         ["pay_card"])
        conn.close()
        self.assertEqual(len(self.db("SELECT * FROM sales_offers")),
                         1)
        # Main backup into a reseller bot strips panel sales.
        payload["offers"].append({
            "kind": "reseller", "title_fa": "پنل", "price": 1000,
            "duration_months": 1, "max_users": 5, "enabled": 1})
        payload["panel_settings"] = {"sell_mode": "panel",
                                     "panel_sales_cap": 1}
        rid = self.make_reseller()
        conn = self.conn()
        dns_sales.import_bot_settings(self.panel_app, conn, rid,
                                      payload)
        conn.commit()
        offers = conn.execute(
            "SELECT * FROM sales_offers WHERE owner=?",
            (rid,)).fetchall()
        conn.close()
        self.assertTrue(all(o["kind"] == "dns" for o in offers))
        conn = self.conn()
        self.assertEqual(dns_sales.sell_mode_for(conn, rid), "dns")
        conn.close()

    # -- web panel sections ------------------------------------------
    def test_web_sections_independent_save(self):
        self.client.cookies["wpd_lang"] = "fa"
        for tab, label in (
                ("sales", "فروش و حالت فروش"),
                ("pay", "روش‌های پرداخت"),
                ("plans", "پلن‌ها و قیمت‌ها"),
                ("panel", "پنل نمایندگی"),
                ("wallet", "کیف پول"),
                ("discount", "تخفیف، کمپین و کمیسیون"),
                ("tickets", "تیکت‌ها"),
                ("texts", "متن‌های ربات"),
                ("join", "جوین اجباری"),
                ("bcast", "پیام همگانی"),
                ("stats", "آمار و سفارش‌ها"),
                ("users", "کاربران"),
                ("admins", "ادمین‌های ربات"),
                ("tools", "بکاپ و لاگ")):
            body = self.client.get(
                "/admin/sales?tab=" + tab)["body"]
            self.assertIn(label, body, tab)
            self.assertIn('class="sales-tree"', body, tab)
            self.assertIn('dir="rtl"', body, tab)
        # Saving texts does not wipe payment switches.
        self.set_config("main", pay_card=False)
        resp = self.client.post_form("/admin/sales", {
            "section": "texts", "welcome": "خوش آمدید",
            "rules": "", "faq": "", "support": "@sup",
            "banner": "", "support_text": "",
            "pause_message": "", "delivery_footer": ""})
        self.assertEqual(resp["status"], 302)
        conn = self.conn()
        self.assertFalse(dns_sales.bot_config(conn, "main")
                         ["pay_card"])
        self.assertEqual(
            dns_sales.main_settings(self.panel_app, conn)
            ["welcome"], "خوش آمدید")
        conn.close()
        # Panel section save.
        resp = self.client.post_form("/admin/sales", {
            "section": "panel", "panel_sales_cap": "5",
            "cap_alert_remaining": "2",
            "panel_min_balance": "15000",
            "payg_display_dns_price": "60000",
            "payg_fixed_hourly": "70", "payg_user_hourly": "80",
            "payg_min_charge": "20000"})
        self.assertEqual(resp["status"], 302)
        conn = self.conn()
        settings = dns_sales.main_settings(self.panel_app, conn)
        conn.close()
        self.assertEqual(settings["panel_sales_cap"], 5)
        self.assertEqual(settings["panel_min_balance"], 15000)
        self.assertFalse(settings["panel_invite_required"])

    def test_web_reseller_sections_no_panel(self):
        rid = self.make_reseller()
        self.enable_reseller_bot(rid)
        rc = Client(self.client.app)
        rc.get("/reseller/login")
        resp = rc.post_form("/reseller/login", {
            "username": "res1", "password": "password123"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        rc.cookies["wpd_lang"] = "fa"
        body = rc.get("/reseller/sales")["body"]
        self.assertIn("پنل تحت وب ربات", body)
        self.assertNotIn("کد دعوت", body)
        self.assertNotIn('name="sell_mode"', body)
        self.assertNotIn("panel_sales_cap", body)
        # Pay section: card off, gateway stays configurable.
        resp = rc.post_form("/reseller/sales", {
            "section": "pay", "card_number": "6037991234567890",
            "card_holder": "R", "min_charge": "1000",
            "max_charge": "1000000", "charge_amounts": "50000"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        conn = self.conn()
        cfg = dns_sales.bot_config(conn, rid)
        conn.close()
        self.assertFalse(cfg["pay_card"])
        self.assertFalse(cfg["pay_wallet"])
        # Legacy reseller form: pause flag is stored as 0/1, not a
        # timestamp (regression).
        resp = rc.post_form("/reseller/sales", {
            "enabled": "1", "bot_username": "@RBot",
            "card_number": "6037991234567890", "card_holder": "R",
            "support": "", "admin_telegram_id": "888",
            "trial_days": "0", "trial_plan": "gaming",
            "welcome": "", "rules": "", "faq": "", "banner": "",
            "referral_percent": "0"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        row = self.db("SELECT * FROM resellers WHERE id=?",
                      (rid,))[0]
        self.assertEqual(row["bot_pause_dns"], 0)
        # Section save persists trial/pending/reminder/report.
        resp = rc.post_form("/reseller/sales", {
            "section": "sales", "enabled": "1",
            "bot_username": "@RBot", "admin_telegram_id": "888",
            "trial_days": "3", "trial_plan": "gaming",
            "pending_limit": "2", "reminder_days": "5,2"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        row = self.db("SELECT * FROM resellers WHERE id=?",
                      (rid,))[0]
        self.assertEqual(row["bot_trial_days"], 3)
        conn = self.conn()
        cfg = dns_sales.bot_config(conn, rid)
        conn.close()
        self.assertEqual(cfg["pending_limit"], 2)
        self.assertEqual(cfg["reminder_days"], [5, 2])
        self.assertFalse(cfg["daily_report"])

    def test_web_users_admins_join_tickets_tools(self):
        self.client.cookies["wpd_lang"] = "fa"
        bot = self.main_bot()
        self.accept(bot)
        bot.process_update(cb(111, "ds:support"))
        bot.process_update(msg(111, "مشکل اتصال دارم"))
        # Ticket reply from web.
        ticket = self.db("SELECT * FROM sales_tickets")[0]
        resp = self.client.post_form("/admin/sales", {
            "section": "tickets", "action": "reply",
            "ticket_id": ticket["id"],
            "reply_text": "دوباره ثبت IP کنید"})
        self.assertEqual(resp["status"], 302)
        self.assertEqual(
            self.db("SELECT status FROM sales_tickets")[0]
            ["status"], "answered")
        # Ban from web users section.
        resp = self.client.post_form("/admin/sales", {
            "section": "users", "action": "ban", "target": "111"})
        self.assertEqual(resp["status"], 302)
        self.assertEqual(
            self.db("SELECT blocked FROM sales_bot_users")[0]
            ["blocked"], 1)
        # Admins + join from web.
        self.client.post_form("/admin/sales", {
            "section": "admins", "action": "add",
            "admin_id": "777"})
        self.assertEqual(
            len(self.db("SELECT * FROM sales_bot_admins")), 1)
        self.client.post_form("/admin/sales", {
            "section": "join", "action": "add",
            "join_chat": "@mychannel", "join_title": "کانال",
            "join_link": ""})
        conn = self.conn()
        channels = dns_sales.bot_config(conn, "main")[
            "join_channels"]
        conn.close()
        self.assertEqual(channels[0]["chat"], "@mychannel")
        # CSV + backup downloads.
        resp = self.client.get("/admin/sales/export.csv")
        self.assertEqual(resp["status"], 200)
        self.assertIn("order_code", resp["body"])
        resp = self.client.get("/admin/sales/backup.json")
        self.assertEqual(resp["status"], 200)
        payload = json.loads(resp["body"])
        self.assertEqual(payload["format"], "BOT-SETTINGS-1")
        # Restore from web tools (needs confirm).
        resp = self.client.post_form("/admin/sales", {
            "section": "tools", "action": "restore",
            "backup_json": json.dumps(payload)})
        location = dict(resp["headers"]).get("Location", "")
        self.assertIn("err=", location)
        resp = self.client.post_form("/admin/sales", {
            "section": "tools", "action": "restore",
            "backup_json": json.dumps(payload),
            "confirm_restore": "1"})
        self.assertEqual(resp["status"], 302)
        logs = {r["action"] for r in
                self.db("SELECT * FROM sales_admin_log")}
        self.assertIn("ticket_reply", logs)
        self.assertIn("user_ban", logs)
        self.assertIn("backup_restore", logs)


def order_code_in(text, order):
    return dns_sales.order_code(order["id"]) in text


if __name__ == "__main__":
    unittest.main()
