# -*- coding: utf-8 -*-
"""Round-five bot / mini-app / gateway regression tests."""

import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import gateways as gw  # noqa: E402
from test_dns_sales import DnsSalesTest as _DnsSalesTest
from test_miniapp import init_data  # noqa: E402

PERSIAN = re.compile(r"[\u0600-\u06ff]")


class Round5Test(unittest.TestCase):
    _base = _DnsSalesTest

    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name,
                    getattr(self._base, name).__get__(self))
        self._base.setUp(self)
        self.enable_main_sales()
        self.offer_id = self.add_offer(
            "main", price=100000, months=1, days=15, cap_gb=1.5)
        self.bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)

    def offer(self, conn, offer_id=None):
        return dns_sales.get_offer(conn, offer_id or self.offer_id)

    def mini_session(self, user_id=111):
        resp = self.client.post_json("/miniapp/api/auth", {
            "scope": "main",
            "init_data": init_data(
                "123:main-token", user_id, clock=self.clock[0])})
        self.assertEqual(resp["status"], 200, resp["body"])
        body = json.loads(resp["body"])
        headers = {"Authorization": "Bearer " + body["session"],
                   "X-CSRF-Token": body["csrf"]}
        resp = self.client.post_json(
            "/miniapp/api/rules/accept?scope=main", {},
            headers=headers)
        self.assertEqual(resp["status"], 200, resp["body"])
        return headers

    # 1) unknown config keys + orphan reseller scope -------------
    def test_unknown_config_keys_survive_round_trip(self):
        raw = {
            "future_top": {"nested": [1, "x", True]},
            "cap_alert_percent": 90,
            "renew_cashback_percent": 5,
            "wholesale_min_amount": 1000,
            "campaign": {"enabled": True, "percent": 10,
                         "future_campaign": "yes"},
            "features": {"wallet": True, "future_feature": 3},
            "join_channels": [{
                "chat": "@channel", "title": "Channel",
                "future_join": 7}],
            "education": [{"title": "T", "body": "B",
                           "future_edu": 8}],
            "custom_texts": {"welcome": "Hi",
                             "future_text": "keep"},
            "appearance": {"button_styles": {
                "buy": "primary", "future_button": "danger"}},
            "section_banners": {
                "future_section": "https://example.com/b.png",
                "bad_section": "not-a-banner"},
            "misc": {"future_misc": {"deep": [1, 2]}},
            "huge_unknown": "x" * 70000,
            "nan_unknown": float("nan"),
        }
        cfg = dns_sales.normalize_bot_config(raw)
        self.assertEqual(cfg["future_top"],
                         {"nested": [1, "x", True]})
        self.assertEqual(cfg["campaign"]["future_campaign"], "yes")
        self.assertEqual(cfg["features"]["future_feature"], 3)
        self.assertEqual(cfg["join_channels"][0]["future_join"], 7)
        self.assertEqual(cfg["education"][0]["future_edu"], 8)
        self.assertEqual(cfg["custom_texts"]["future_text"], "keep")
        self.assertEqual(
            cfg["appearance"]["button_styles"]["future_button"],
            "danger")
        self.assertEqual(
            cfg["section_banners"]["future_section"],
            "https://example.com/b.png")
        self.assertNotIn("bad_section", cfg["section_banners"])
        self.assertEqual(cfg["misc"]["future_misc"],
                         {"deep": [1, 2]})
        for removed in dns_sales.REMOVED_BOT_CONFIG_KEYS:
            self.assertNotIn(removed, cfg)
        self.assertNotIn("huge_unknown", cfg)
        self.assertNotIn("nan_unknown", cfg)
        # Deep copy: mutating the input cannot mutate the config.
        raw["future_top"]["nested"].append(99)
        self.assertEqual(cfg["future_top"]["nested"],
                         [1, "x", True])
        conn = self.conn()
        dns_sales.save_bot_config(conn, "main", cfg,
                                  now=self.clock[0])
        conn.commit()
        loaded = dns_sales.bot_config(conn, "main")
        self.assertEqual(loaded["future_top"], cfg["future_top"])
        self.assertEqual(loaded["misc"]["future_misc"],
                         {"deep": [1, 2]})
        conn.close()

    def test_deleted_reseller_scope_inherits_nothing(self):
        rid = self.make_reseller("gone")
        self.enable_reseller_bot(rid)
        conn = self.conn()
        now = self.clock[0]
        dns_sales.save_bot_config(
            conn, rid, {"future_top": "old",
                        "custom_texts": {"welcome": "OLD"}},
            now=now)
        conn.execute(
            "INSERT INTO sales_bot_admins(scope,telegram_user_id,"
            "added_by,created_at) VALUES(?,?,?,?)",
            (rid, "777", "test", now))
        conn.execute(
            "INSERT INTO sales_bot_sessions(scope,telegram_user_id,"
            "state,data_json,updated_at) VALUES(?,?,?,?,?)",
            (rid, "111", "awaiting_receipt", "{}", now))
        conn.execute(
            "INSERT INTO sales_scheduled_broadcasts(id,scope,"
            "audience,text,send_at,created_by,created_at) "
            "VALUES('b-old',?,'dns','old',?,'test',?)",
            (rid, now, now))
        # Buyer money in the old scope and in main: merge to main.
        self.bot.get_user(conn, 111, "buyer")
        conn.execute(
            "INSERT INTO sales_bot_users(scope,telegram_user_id,"
            "username,balance,first_seen_at,updated_at) "
            "VALUES(?,?,?,?,?,?)",
            (rid, "111", "buyer", 30000, now, now))
        conn.execute(
            "UPDATE sales_bot_users SET balance=20000 "
            "WHERE scope='main' AND telegram_user_id='111'")
        conn.execute(
            "INSERT INTO gateways(id,name,enabled,credential_hash,"
            "approval_status,owner_reseller_id,created_at,"
            "updated_at) VALUES('gw-old','Old',1,'secret-hash',"
            "'approved',?,?,?)", (rid, now, now))
        master.set_setting(
            conn, "dns_sales_daily_report_day:" + rid, "1405-10-04")
        conn.commit()
        # Reseller row removed outside the panel delete flow.
        conn.execute(
            "DELETE FROM reseller_nodes WHERE reseller_id=?", (rid,))
        conn.execute("DELETE FROM resellers WHERE id=?", (rid,))
        conn.commit()
        cleaned = dns_sales.cleanup_orphan_reseller_scopes(conn)
        conn.commit()
        self.assertIn(rid, cleaned)
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 111), 50000)
        gateway = conn.execute(
            "SELECT * FROM gateways WHERE id='gw-old'").fetchone()
        self.assertEqual(gateway["owner_reseller_id"],
                         "deleted:" + rid)
        self.assertEqual(gateway["enabled"], 0)
        self.assertEqual(gateway["credential_hash"], "")
        for table, column in (
                ("sales_bot_config", "scope"),
                ("sales_bot_admins", "scope"),
                ("sales_bot_sessions", "scope"),
                ("sales_scheduled_broadcasts", "scope")):
            count = conn.execute(
                "SELECT COUNT(*) FROM %s WHERE %s=?" % (table, column),
                (rid,)).fetchone()[0]
            self.assertEqual(count, 0, table)
        self.assertEqual(master.get_setting(
            conn, "dns_sales_daily_report_day:" + rid, ""), "")
        # A new reseller reusing the id starts clean.
        conn.execute(
            "INSERT INTO resellers(id,username,password_hash,name,"
            "brand_name,enabled,max_users,allowed_plans,created_at,"
            "updated_at) VALUES(?,?,?,'','Brand',1,0,"
            "'[\"gaming\"]',?,?)",
            (rid, "gone2", master.hash_password("password123"),
             now, now))
        conn.commit()
        cfg = dns_sales.bot_config(conn, rid)
        self.assertNotIn("future_top", cfg)
        self.assertNotEqual(
            (cfg.get("custom_texts") or {}).get("welcome"), "OLD")
        self.assertEqual(dns_sales.extra_admin_ids(conn, rid), [])
        gateway = conn.execute(
            "SELECT owner_reseller_id FROM gateways "
            "WHERE id='gw-old'").fetchone()
        self.assertEqual(gateway[0], "deleted:" + rid)
        conn.close()

    # 2) auto-receipt retry ---------------------------------------
    def _card_order(self, conn, user_id, receipt, poison=False):
        order = dns_sales.create_order(
            conn, "main", self.offer(conn), user_id, "buyer",
            receipt_file_id=receipt, receipt_kind="photo",
            now=self.clock[0])
        if poison:
            conn.execute(
                "UPDATE sales_orders SET offer_id='missing',"
                "offer_snapshot='' WHERE id=?", (order["id"],))
        conn.commit()
        return order

    def _auto_mode(self, conn):
        dns_sales.update_bot_config(
            conn, "main", {"card_review_mode": "none"},
            now=self.clock[0])
        conn.commit()

    def test_auto_receipt_poison_does_not_starve_queue(self):
        conn = self.conn()
        self._auto_mode(conn)
        self.bot.get_user(conn, 111, "buyer")
        conn.execute(
            "UPDATE sales_bot_users SET lang='en' "
            "WHERE scope='main' AND telegram_user_id='111'")
        conn.commit()
        poison1 = self._card_order(conn, 112, "poison-1", True)
        poison2 = self._card_order(conn, 113, "poison-2", True)
        good = self._card_order(conn, 111, "good-1")
        done = dns_sales.process_auto_receipts(
            self.panel_app, conn, transport=self.transport)
        conn.commit()
        self.assertEqual(done, 1)
        self.assertEqual(
            dns_sales.get_order(conn, good["id"])["status"],
            "approved")
        for poison in (poison1, poison2):
            row = conn.execute(
                "SELECT * FROM sales_auto_receipt_attempts "
                "WHERE order_id=?", (poison["id"],)).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["attempts"], 1)
            self.assertEqual(row["next_retry_at"],
                             self.clock[0] + 60)
            self.assertTrue(row["last_error"])
        logs = conn.execute(
            "SELECT detail FROM sales_admin_log "
            "WHERE action='auto_receipt_error'").fetchall()
        self.assertEqual(len(logs), 2)
        # EN buyer delivery is English.
        self.assertTrue(any(
            "Your DNS subscription is active" in text
            for text in self.sent_texts()))
        # No early retry before next_retry_at.
        done = dns_sales.process_auto_receipts(
            self.panel_app, conn, transport=self.transport)
        self.assertEqual(done, 0)
        row = conn.execute(
            "SELECT attempts FROM sales_auto_receipt_attempts "
            "WHERE order_id=?", (poison1["id"],)).fetchone()
        self.assertEqual(row[0], 1)
        # Decided orders lose their attempt rows.
        conn.execute(
            "UPDATE sales_orders SET status='rejected' WHERE id=?",
            (poison1["id"],))
        conn.commit()
        dns_sales.process_auto_receipts(
            self.panel_app, conn, transport=self.transport)
        self.assertIsNone(conn.execute(
            "SELECT 1 FROM sales_auto_receipt_attempts "
            "WHERE order_id=?", (poison1["id"],)).fetchone())
        conn.close()

    def test_auto_receipt_cap_and_secret_sanitizing(self):
        conn = self.conn()
        self._auto_mode(conn)
        order = self._card_order(conn, 111, "poison-cap", True)
        dns_sales._ensure_auto_receipt_attempts(conn)
        conn.execute(
            "INSERT INTO sales_auto_receipt_attempts(order_id,scope,"
            "attempts,last_attempt_at,next_retry_at,last_error) "
            "VALUES(?,'main',11,?,0,'old')",
            (order["id"], self.clock[0]))
        conn.commit()
        # Round 20: auto-receipt calls approve_order_ex (it needs
        # the already-approved flag for the atomic delivery
        # claim); patch that entry point, not the approve_order
        # wrapper, or the real approval runs and this cap /
        # sanitizing scenario never happens.
        original = dns_sales.approve_order_ex
        calls = []

        def boom(*args, **kwargs):
            calls.append(1)
            raise RuntimeError(
                "failed https://api.telegram.org/bot123:SECRET/"
                "sendMessage?token=SECRET Bearer abcdefghijklmnop")

        dns_sales.approve_order_ex = boom
        try:
            dns_sales.process_auto_receipts(
                self.panel_app, conn, transport=self.transport)
            # At the cap: never attempted again automatically.
            dns_sales.process_auto_receipts(
                self.panel_app, conn, transport=self.transport)
        finally:
            dns_sales.approve_order_ex = original
        self.assertEqual(len(calls), 1)
        row = conn.execute(
            "SELECT * FROM sales_auto_receipt_attempts "
            "WHERE order_id=?", (order["id"],)).fetchone()
        self.assertEqual(row["attempts"],
                         dns_sales.AUTO_RECEIPT_MAX_ATTEMPTS)
        self.assertEqual(row["next_retry_at"], 0)
        self.assertNotIn("SECRET", row["last_error"])
        self.assertNotIn("abcdefghijklmnop", row["last_error"])
        log = conn.execute(
            "SELECT detail FROM sales_admin_log "
            "WHERE action='auto_receipt_error'").fetchone()
        self.assertIn("manual", log[0])
        self.assertNotIn("SECRET", log[0])
        conn.close()

    # 2b) scheduled broadcast parity ------------------------------
    def _scheduled(self, conn, bid, send_at, audience="dns",
                   scope="main", text="hello"):
        conn.execute(
            "INSERT INTO sales_scheduled_broadcasts(id,scope,"
            "audience,text,send_at,created_by,created_at) "
            "VALUES(?,?,?,?,?,'test',?)",
            (bid, scope, audience, text, send_at, self.clock[0]))
        conn.commit()

    def _approved_buyer(self, conn, user_id, blocked=0):
        self.bot.get_user(conn, user_id, "buyer")
        conn.execute(
            "UPDATE sales_bot_users SET blocked=? WHERE scope='main' "
            "AND telegram_user_id=?", (blocked, str(user_id)))
        order = dns_sales.create_order(
            conn, "main", self.offer(conn), user_id, "buyer",
            receipt_file_id="rc-%s" % user_id,
            receipt_kind="photo", now=self.clock[0])
        conn.execute(
            "UPDATE sales_orders SET status='approved' WHERE id=?",
            (order["id"],))
        conn.commit()

    def test_broadcast_zero_delivery_retries_one_hour(self):
        conn = self.conn()
        self._scheduled(conn, "b-zero", self.clock[0])
        sent = dns_sales.process_scheduled_broadcasts(
            self.panel_app, conn, transport=self.transport)
        self.assertEqual(sent, 0)
        row = conn.execute(
            "SELECT * FROM sales_scheduled_broadcasts "
            "WHERE id='b-zero'").fetchone()
        self.assertIsNone(row["sent_at"])
        self.assertEqual(row["send_at"], self.clock[0] + 3600)
        claim = conn.execute(
            "SELECT * FROM sales_broadcast_claims WHERE id='b-zero'"
        ).fetchone()
        self.assertEqual(claim["attempts"], 1)
        self.assertEqual(claim["last_error"], "zero deliveries")
        # A recipient appears; after the hour it really sends.
        self._approved_buyer(conn, 111)
        self.clock[0] += 3600
        sent = dns_sales.process_scheduled_broadcasts(
            self.panel_app, conn, transport=self.transport)
        self.assertEqual(sent, 1)
        row = conn.execute(
            "SELECT * FROM sales_scheduled_broadcasts "
            "WHERE id='b-zero'").fetchone()
        self.assertEqual(row["sent_at"], self.clock[0])
        self.assertEqual(row["sent_count"], 1)
        self.assertIsNone(conn.execute(
            "SELECT 1 FROM sales_broadcast_claims WHERE id='b-zero'"
        ).fetchone())
        conn.close()

    def test_broadcast_exception_continues_and_claims(self):
        conn = self.conn()
        self._approved_buyer(conn, 111)
        self._scheduled(conn, "b-bad", self.clock[0] - 10)
        self._scheduled(conn, "b-good", self.clock[0])
        original = dns_sales.broadcast
        calls = []

        def flaky(*args, **kwargs):
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("boom token=SECRETVALUE")
            return original(*args, **kwargs)

        dns_sales.broadcast = flaky
        try:
            sent = dns_sales.process_scheduled_broadcasts(
                self.panel_app, conn, transport=self.transport)
        finally:
            dns_sales.broadcast = original
        self.assertEqual(sent, 1)
        bad = conn.execute(
            "SELECT * FROM sales_scheduled_broadcasts "
            "WHERE id='b-bad'").fetchone()
        self.assertIsNone(bad["sent_at"])
        self.assertEqual(bad["send_at"], self.clock[0] + 3600)
        good = conn.execute(
            "SELECT * FROM sales_scheduled_broadcasts "
            "WHERE id='b-good'").fetchone()
        self.assertIsNotNone(good["sent_at"])
        claim = conn.execute(
            "SELECT last_error FROM sales_broadcast_claims "
            "WHERE id='b-bad'").fetchone()
        self.assertNotIn("SECRETVALUE", claim[0])
        # Fresh claim blocks both sending and cancelling.
        self._scheduled(conn, "b-claimed", self.clock[0])
        dns_sales._ensure_broadcast_claims(conn)
        conn.execute(
            "INSERT INTO sales_broadcast_claims(id,claimed_at,"
            "attempts,last_error) VALUES('b-claimed',?,1,'')",
            (self.clock[0],))
        conn.commit()
        # Round 78: cancel returns a status dict, not a bool —
        # a fresh claim reports "sending" (not cancelled), which
        # is what the old assertFalse meant.
        self.assertEqual(
            dns_sales.cancel_scheduled_broadcast(
                conn, "main", "b-claimed", now=self.clock[0]),
            {"status": "sending", "sent": 0})
        sent = dns_sales.process_scheduled_broadcasts(
            self.panel_app, conn, transport=self.transport)
        self.assertEqual(sent, 0)
        # Stale claim is recovered and sends.
        conn.execute(
            "UPDATE sales_broadcast_claims SET claimed_at=? "
            "WHERE id='b-claimed'", (self.clock[0] - 901,))
        conn.commit()
        sent = dns_sales.process_scheduled_broadcasts(
            self.panel_app, conn, transport=self.transport)
        self.assertEqual(sent, 1)
        conn.close()

    def test_broadcast_audiences_skip_blocked_and_inactive(self):
        conn = self.conn()
        self._approved_buyer(conn, 111)
        self._approved_buyer(conn, 112, blocked=1)
        rid = self.make_reseller("aud")
        conn.execute(
            "UPDATE resellers SET telegram_user_id='222' "
            "WHERE id=?", (rid,))
        conn.commit()
        rid2 = self.make_reseller("aud2")
        conn.execute(
            "UPDATE resellers SET telegram_user_id='223',enabled=0 "
            "WHERE id=?", (rid2,))
        self.bot.get_user(conn, 222, "panel")
        conn.execute(
            "UPDATE sales_bot_users SET blocked=1 WHERE scope='main' "
            "AND telegram_user_id='222'")
        conn.commit()
        sent = dns_sales.broadcast(
            self.panel_app, conn, "main", "dns", "dns hi",
            transport=self.transport)
        self.assertEqual(sent, 1)
        sent = dns_sales.broadcast(
            self.panel_app, conn, "main", "panel", "panel hi",
            transport=self.transport)
        self.assertEqual(sent, 0)
        conn.execute(
            "UPDATE sales_bot_users SET blocked=0 WHERE scope='main' "
            "AND telegram_user_id='222'")
        conn.commit()
        sent = dns_sales.broadcast(
            self.panel_app, conn, "main", "panel", "panel hi",
            transport=self.transport)
        self.assertEqual(sent, 1)
        conn.close()

    # 3) English texts / guides / checklist / sales tabs ----------
    def test_english_catalog_education_and_readiness(self):
        settings = {"brand": "RMD", "config": {}}
        for key in dns_sales.TEXT_CATALOG:
            text = dns_sales.custom_text(settings, key, "en")
            self.assertIsNone(PERSIAN.search(text), key)
        # Stored built-in FA default follows the buyer language;
        # seller-written text is preserved exactly.
        fa_default = dns_sales.TEXT_CATALOG["buy_intro"][2]
        settings = {"brand": "RMD", "config": {
            "custom_texts": {"buy_intro": fa_default,
                             "wallet_intro": "متن فروشنده"}}}
        self.assertEqual(
            dns_sales.custom_text(settings, "buy_intro", "en"),
            dns_sales.TEXT_CATALOG_EN["buy_intro"][2])
        self.assertEqual(
            dns_sales.custom_text(settings, "wallet_intro", "en"),
            "متن فروشنده")
        items = self.bot.education_items({"config": {}}, "en")
        self.assertEqual(len(items), 3)
        for item in items:
            self.assertIsNone(PERSIAN.search(
                item["title"] + item["body"]))
        custom = [{"title": "عنوان من", "body": "متن من"}]
        self.assertEqual(
            self.bot.education_items(
                {"config": {"education": custom}}, "en"), custom)
        conn = self.conn()
        settings = dns_sales.settings_for(
            self.panel_app, conn, "main")
        for label, _ok, _target in self.bot._readiness_items(
                conn, settings, "en"):
            self.assertIsNone(PERSIAN.search(label), label)
        conn.close()
        self.assertEqual(
            dns_sales.department_label("فروش", "en"), "Sales")
        self.assertEqual(
            dns_sales.department_label("دپارتمان من", "en"),
            "دپارتمان من")
        self.assertEqual(
            dns_sales.buyer_error_text(
                "موجودی کیف پول کافی نیست.", "en"),
            "Insufficient wallet balance.")
        self.assertIsNone(PERSIAN.search(
            dns_sales.buyer_error_text("خطای ناشناخته", "en")))

    def test_english_buyer_screens_have_no_persian_ui(self):
        conn = self.conn()
        settings = dns_sales.settings_for(
            self.panel_app, conn, "main")
        self.bot.get_user(conn, 111, "buyer")
        conn.commit()
        self.transport.calls.clear()
        self.bot.show_menu(conn, settings, "tok", 111, "en", 111)
        self.bot.show_buy(conn, settings, "tok", 111, "en", 111)
        self.bot.show_wallet(conn, settings, "tok", 111, "en", 111)
        self.bot.show_offers(conn, settings, "tok", 111, "en",
                             "dns", user_id=111)
        self.bot.show_education(
            conn, settings, "tok", 111, "en", 111)
        self.bot.show_education(
            conn, settings, "tok", 111, "en", 111, index=0)
        self.bot.show_support_departments(
            conn, settings, "tok", 111, "en", 111)
        self.bot.show_my_subs(conn, settings, "tok", 111, "en", 111)
        self.bot.show_orders(conn, settings, "tok", 111, "en", 111)
        self.bot.show_panel_payg(
            conn, settings, "tok", 111, "en", user_id=111)
        payload = json.dumps(
            [p for _m, p in self.transport.calls],
            ensure_ascii=False)
        self.assertIsNone(PERSIAN.search(payload), payload[:2000])
        conn.close()

    def test_english_sales_tabs_ui(self):
        checks = {
            "readiness": ("Bot webhook", "وبهوک ربات"),
            "pay": ("Zarinpal", "زرین‌پال"),
            "panel": ("Panel sales model", "مدل فروش پنل"),
            "texts": ("Start · Welcome text", "شروع · متن خوش‌آمد"),
            "appearance": ("Buy DNS subscription", "خرید اشتراک DNS"),
            "education": ("Enable the Mini App", "آموزش فعال‌سازی"),
            "features": ("Bot start", "شروع ربات"),
            "tickets": ("Sales", None),
        }
        for tab, (present, absent) in checks.items():
            resp = self.client.get("/admin/sales?tab=" + tab)
            self.assertEqual(resp["status"], 200, tab)
            self.assertIn(present, resp["body"], tab)
            if absent:
                self.assertNotIn(absent, resp["body"], tab)
        resp = self.client.get(
            "/admin/sales?tab=appearance&sub=banners")
        self.assertIn("Choose the image directly", resp["body"])
        self.assertNotIn("عکس را مستقیم انتخاب کنید", resp["body"])
        resp = self.client.get("/admin/sales?tab=stats")
        self.assertNotIn("٪", resp["body"])

    def test_gateway_note_and_error_english(self):
        def http(method, url, json_body=None, headers=None):
            return 200, {"success": True,
                         "pay_page_url": "https://pay.example.com/x",
                         "authority": "auth1",
                         "pay_amount_toman": 101000}

        _url, _ref, note = gw.create_payment(
            "cubepay", {"enabled": True, "api_key": "k"},
            100000, "order1", "https://panel.example.com/cb",
            http=http, lang="en")
        self.assertEqual(
            note, "Exact amount payable: 101,000 Toman")
        with self.assertRaises(gw.GatewayError) as caught:
            gw.create_payment(
                "missing", {}, 1000, "o1",
                "https://panel.example.com/cb", lang="en")
        self.assertIsNone(PERSIAN.search(str(caught.exception)))
        methods = dns_sales.payment_methods(
            {"card_number": "6037991234567890",
             "config": dns_sales.normalize_bot_config({}),
             "gateways": {}}, "dns", "en")
        self.assertIn(("card", "Card-to-card"), methods)

    # 4) duration + fractional GB ---------------------------------
    def test_fractional_gb_everywhere(self):
        for raw, expected in (("0.5", 0.5), ("1.5", 1.5),
                              ("1.25", 1.25), ("۱٫۵", 1.5)):
            values, error = dns_sales.parse_offer_form({
                "title_fa": "t", "title_en": "T", "plan": "gaming",
                "price": "1000", "duration_months": "1",
                "duration_days": "15", "traffic_cap_gb": raw,
                "enabled": "1"}, "main", "dns")
            self.assertIsNone(error, raw)
            self.assertEqual(values["traffic_cap_bytes"],
                             int(expected * dns_sales.GB), raw)
            self.assertEqual(
                dns_sales.format_gb_value(
                    values["traffic_cap_bytes"]),
                str(expected).rstrip("0").rstrip(".")
                if expected != int(expected) else str(int(expected)))
        for raw in ("-1", "inf", "nan", "abc"):
            _values, error = dns_sales.parse_offer_form({
                "title_fa": "t", "title_en": "T", "plan": "gaming",
                "price": "1000", "duration_months": "1",
                "duration_days": "0", "traffic_cap_gb": raw,
                "enabled": "1"}, "main", "dns")
            self.assertEqual(error, "traffic_cap", raw)
        self.assertEqual(
            dns_sales.format_traffic_cap(
                int(1.5 * dns_sales.GB), "en"), "1.5 GB")
        self.assertIn("۱٫۵", dns_sales.format_traffic_cap(
            int(1.5 * dns_sales.GB), "fa"))
        conn = self.conn()
        offer = self.offer(conn)
        self.assertIn("1.5 GB",
                      dns_sales.offer_summary(offer, "en"))
        fields = dns_sales._offer_fields(
            "en", dict(offer), "dns")
        self.assertIn('name="traffic_cap_gb"', fields)
        self.assertIn('step="any"', fields)
        self.assertIn('value="1.5"', fields)
        conn.close()

    def test_miniapp_duration_month_plus_days_and_cap(self):
        headers = self.mini_session()
        resp = self.client.request(
            "GET", "/miniapp/api/bootstrap?scope=main",
            headers=headers)
        self.assertEqual(resp["status"], 200, resp["body"])
        data = json.loads(resp["body"])
        offer = [o for o in data["offers"]
                 if o["id"] == self.offer_id][0]
        self.assertEqual(offer["months"], 1)
        self.assertEqual(offer["days"], 15)
        self.assertIn("۱", offer["duration_text"])
        self.assertIn("۱۵", offer["duration_text"])
        self.assertIn("ماه", offer["duration_text"])
        self.assertIn("روز", offer["duration_text"])
        self.assertIn("۱٫۵", offer["cap_text"])
        # The shipped JS renders the combined duration text.
        with open(os.path.join(
                os.path.dirname(os.path.dirname(
                    os.path.abspath(__file__))), "miniapp.py"),
                encoding="utf-8") as fh:
            source = fh.read()
        self.assertIn("o.duration_text", source)

    # 5) Jalali / Tehran dates -------------------------------------
    def test_jalali_conversion_and_tehran_bounds(self):
        cases = {
            (2024, 3, 20): (1403, 1, 1),
            (2025, 3, 20): (1403, 12, 30),
            (2025, 3, 21): (1404, 1, 1),
            (2026, 12, 25): (1405, 10, 4),
        }
        for greg, jalali in cases.items():
            self.assertEqual(
                dns_sales.jalali_from_gregorian(*greg), jalali)
            self.assertEqual(
                dns_sales.gregorian_from_jalali(*jalali), greg)
        self.assertEqual(
            dns_sales.fmt_jalali_ts(1800000000, "en"),
            "1405/10/25 11:30 (Tehran)")
        self.assertIn("۱۴۰۵/۱۰/۲۵",
                      dns_sales.fmt_jalali_ts(1800000000, "fa"))
        start = dns_sales.parse_tehran_date("1405/10/04")
        self.assertEqual(
            dns_sales.fmt_jalali_date(start, "en"), "1405/10/04")
        self.assertEqual(
            dns_sales.parse_tehran_date("۱۴۰۵/۱۰/۰۴"), start)
        self.assertEqual(
            dns_sales.parse_tehran_date("2026-12-25"), start)
        self.assertIsNone(dns_sales.parse_tehran_date("1404/12/30"))
        bounds = dns_sales.tehran_period_bounds(1800000000)
        self.assertEqual(
            dns_sales.fmt_jalali_date(bounds["today"], "en"),
            "1405/10/25")
        self.assertEqual(
            dns_sales.fmt_jalali_date(bounds["yesterday"], "en"),
            "1405/10/24")
        self.assertEqual(
            dns_sales.fmt_jalali_date(bounds["month"], "en"),
            "1405/10/01")
        self.assertEqual(
            dns_sales.fmt_jalali_date(bounds["prev_month"], "en"),
            "1405/09/01")

    def test_daily_report_once_per_tehran_day(self):
        conn = self.conn()
        sent = dns_sales.process_daily_report(
            self.panel_app, conn, transport=self.transport)
        conn.commit()
        self.assertEqual(sent, 1)
        self.assertEqual(master.get_setting(
            conn, "dns_sales_daily_report_day", ""),
            dns_sales.fmt_jalali_date(
                self.clock[0], "en").replace("/", "-"))
        sent = dns_sales.process_daily_report(
            self.panel_app, conn, transport=self.transport)
        self.assertEqual(sent, 0)
        self.assertTrue(any(
            "امروز" in text for text in self.sent_texts()))
        conn.close()


if __name__ == "__main__":
    unittest.main()
