# -*- coding: utf-8 -*-
"""Telegram Mini App + web-panel dashboard/bulk features."""

import hashlib
import hmac
import json
import os
import sys
import threading
import unittest
from urllib.parse import urlencode

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import miniapp  # noqa: E402
from test_dns_sales import DnsSalesTest, cb, msg  # noqa: E402


def init_data(token, user_id, username="buyer", auth_date=None,
              clock=None):
    data = {
        "auth_date": str(auth_date if auth_date is not None
                         else clock),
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


class MiniAppTest(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name,
                    getattr(DnsSalesTest, name).__get__(self))
        DnsSalesTest.setUp(self)
        self.enable_main_sales()
        self.offer_id = self.add_offer("main", price=100000)

    def auth(self, user_id=111, token="123:main-token",
             scope="main", auth_date=None):
        resp = self.client.post_json("/miniapp/api/auth", {
            "scope": scope,
            "init_data": init_data(token, user_id,
                                   auth_date=auth_date,
                                   clock=self.clock[0])})
        return resp

    def session(self, user_id=111, **kw):
        resp = self.auth(user_id, **kw)
        self.assertEqual(resp["status"], 200, resp["body"])
        body = json.loads(resp["body"])
        return {"Authorization": "Bearer " + body["session"],
                "X-CSRF-Token": body["csrf"]}

    _idem_seq = 0

    def api(self, headers, action, body=None, scope="main"):
        path = "/miniapp/api/%s?scope=%s" % (action, scope)
        if body is None:
            return self.client.request("GET", path, headers=headers)
        body = dict(body)
        if action != "rules/accept" and \
                "idempotency_key" not in body:
            MiniAppTest._idem_seq += 1
            body["idempotency_key"] = "test-%d" % \
                MiniAppTest._idem_seq
        return self.client.post_json(path, body, headers=headers)

    def accept(self, headers, scope="main"):
        resp = self.api(headers, "rules/accept", {}, scope)
        self.assertEqual(resp["status"], 200, resp["body"])

    # auth ------------------------------------------------------------
    def test_auth_valid_fake_expired_replay_and_csrf(self):
        headers = self.session(111)
        resp = self.api(headers, "bootstrap")
        self.assertEqual(resp["status"], 200, resp["body"])
        data = json.loads(resp["body"])
        self.assertTrue(data["is_main"])
        # Before rules acceptance nothing sellable leaks.
        self.assertFalse(data["rules_accepted"])
        self.assertEqual(data["offers"], [])
        self.assertIsNone(data["card"])
        self.accept(headers)
        resp = self.api(headers, "bootstrap")
        data = json.loads(resp["body"])
        self.assertEqual(len(data["offers"]), 1)
        self.assertIn("panel", data)
        # No CSRF header -> rejected.
        bad = {"Authorization": headers["Authorization"]}
        self.assertEqual(self.api(bad, "bootstrap")["status"], 401)
        # Forged initData (wrong token).
        self.assertEqual(self.auth(222, token="999:fake")["status"],
                         401)
        # Expired auth_date.
        self.assertEqual(self.auth(
            333, auth_date=self.clock[0] - 7200)["status"], 401)
        # Replay of the exact same initData.
        raw = init_data("123:main-token", 444, clock=self.clock[0])
        first = self.client.post_json(
            "/miniapp/api/auth",
            {"scope": "main", "init_data": raw})
        second = self.client.post_json(
            "/miniapp/api/auth",
            {"scope": "main", "init_data": raw})
        self.assertEqual(first["status"], 200)
        # initData is single-use: replay is rejected and the
        # original session stays valid.
        self.assertEqual(second["status"], 401)
        old = json.loads(first["body"])
        old_headers = {"Authorization": "Bearer " + old["session"],
                       "X-CSRF-Token": old["csrf"]}
        self.assertEqual(self.api(old_headers, "bootstrap")["status"],
                         200)
        # Public server status loads even before auth.
        status = self.client.get("/miniapp/api/status?scope=main")
        self.assertEqual(status["status"], 200)
        self.assertIn("server_online", json.loads(status["body"]))
        # Client-sent user_id is never trusted.
        self.assertIsNone(miniapp.validate_init_data(
            "user=" + urlencode({"x": 1}) +
            "&auth_date=" + str(self.clock[0]) +
            "&hash=" + "0" * 64,
            "123:main-token", now=self.clock[0]))

    def test_page_and_menu_button(self):
        resp = self.client.get("/miniapp")
        self.assertEqual(resp["status"], 200)
        self.assertIn("telegram-web-app.js", resp["body"])
        self.assertIn("مینی‌اپ DNS گیمینگ", resp["body"])
        # Regression: a JS syntax error froze the real Telegram app.
        self.assertIn("confirmTransfer(\\'", resp["body"])
        self.assertIn("retryAuth", resp["body"])
        self.assertIn("AbortController", resp["body"])
        self.assertNotIn("زبان", resp["body"].split("nav")[0][-200:])
        bot = dns_sales.DnsSalesBot(self.panel_app, "main",
                                    transport=self.transport)
        bot.process_update(msg(111, "/start"))
        bot.process_update(cb(111, "ds:rules:accept"))
        markups = [p.get("reply_markup") or {}
                   for _m, p in self.transport.calls]
        buttons = [b for m in markups
                   for row in m.get("inline_keyboard", [])
                   for b in row]
        web = [b for b in buttons if b.get("web_app")]
        self.assertTrue(web)
        self.assertIn("/miniapp?v=", web[0]["web_app"]["url"])
        self.assertIn("مینی‌اپ", web[0]["text"])

    # purchase flows ----------------------------------------------------
    def test_buy_wallet_trial_gift_ticket_and_sub(self):
        headers = self.session(111)
        self.accept(headers)
        # Free trial (enable first).
        conn = self.conn()
        master.set_setting(conn, "dns_sales_trial_days", "1")
        conn.commit(); conn.close()
        resp = self.api(headers, "trial",
                        {"idempotency_key": "trial-1"})
        self.assertEqual(resp["status"], 200, resp["body"])
        # Idempotent replay: same result, no second trial user.
        # The sensitive delivery text is not stored/replayed
        # (round 9); the live first response still carries it.
        self.assertIn("delivery", json.loads(resp["body"]))
        resp2 = self.api(headers, "trial",
                         {"idempotency_key": "trial-1"})
        replay = json.loads(resp2["body"])
        self.assertEqual(replay["message"],
                         json.loads(resp["body"])["message"])
        self.assertNotIn("delivery", replay)
        self.assertEqual(len(self.db("SELECT * FROM node_users")), 1)
        # Wallet charge by card -> pending; admin approves.
        resp = self.api(headers, "wallet/charge", {
            "amount": 200000, "method": "card",
            "receipt_image": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=",
            "idempotency_key": "charge-1"})
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertEqual(json.loads(resp["body"])["status"],
                         "pending")
        order = self.db("SELECT * FROM sales_orders "
                        "WHERE kind='wallet'")[0]
        conn = self.conn()
        dns_sales.approve_order(self.panel_app, conn, order["id"],
                                "panel")
        conn.commit(); conn.close()
        # Buy with wallet + discount-less; delivery automatic.
        resp = self.api(headers, "buy", {
            "offer_id": self.offer_id, "method": "wallet",
            "idempotency_key": "buy-1"})
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertEqual(json.loads(resp["body"])["status"],
                         "approved")
        self.assertEqual(len(self.db("SELECT * FROM node_users")), 2)
        # Replay same idempotency key: no second delivery/charge.
        resp = self.api(headers, "buy", {
            "offer_id": self.offer_id, "method": "wallet",
            "idempotency_key": "buy-1"})
        self.assertEqual(resp["status"], 200)
        self.assertEqual(len(self.db("SELECT * FROM node_users")), 2)
        # Gift code.
        conn = self.conn()
        conn.execute(
            "INSERT INTO sales_gift_codes(id,owner,code,amount,"
            "max_uses,enabled,created_at) VALUES('g1','main',"
            "'GIFT50',50000,5,1,?)", (self.clock[0],))
        conn.commit(); conn.close()
        resp = self.api(headers, "gift", {"code": "GIFT50"})
        self.assertEqual(resp["status"], 200, resp["body"])
        # Ticket.
        resp = self.api(headers, "ticket",
                        {"text": "سلام، اتصال مشکل دارد"})
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertEqual(len(self.db("SELECT * FROM sales_tickets")),
                         1)
        # Subscription detail + register IP with password.
        data = json.loads(self.api(headers, "bootstrap")["body"])
        sub = data["subs"][-1]
        self.assertTrue(sub["subscription_url"])
        resp = self.api(headers, "sub/register-ip", {
            "sub_id": sub["id"], "password": sub["reg_password"]})
        self.assertEqual(resp["status"], 200, resp["body"])
        resp = self.api(headers, "sub/register-ip", {
            "sub_id": sub["id"], "password": "wrong"})
        self.assertEqual(resp["status"], 403)
        # Another buyer cannot touch this sub.
        other = self.session(222)
        self.accept(other)
        resp = self.api(other, "sub/reset-ip",
                        {"sub_id": sub["id"]})
        self.assertEqual(resp["status"], 404)

    def test_panel_create_and_charge_main_only(self):
        headers = self.session(555)
        self.accept(headers)
        conn = self.conn()
        dns_sales.wallet_move(conn, "main", 555, 10000, "charge",
                              "seed-mini")
        conn.commit(); conn.close()
        resp = self.api(headers, "panel/create", {
            "node_mode": "master", "idempotency_key": "panel-1",
            "confirm_amount": 10000})
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertEqual(len(self.db("SELECT * FROM resellers")), 1)
        # node_mode in the body is ignored: admin default (own).
        self.assertEqual(
            self.db("SELECT node_mode FROM resellers")[0]
            ["node_mode"], "own")
        data = json.loads(self.api(headers, "bootstrap")["body"])
        self.assertIsNotNone(data["panel"]["panel"])
        resp = self.api(headers, "panel/charge", {
            "amount": 50000, "method": "card",
            "receipt_image": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=",
            "idempotency_key": "pcharge-1"})
        self.assertEqual(resp["status"], 200, resp["body"])
        order = self.db("SELECT * FROM sales_orders "
                        "WHERE kind='panel_wallet'")[0]
        conn = self.conn()
        dns_sales.approve_order(self.panel_app, conn, order["id"],
                                "panel")
        # Duplicate callback/approve never double-credits.
        dns_sales.approve_order(self.panel_app, conn, order["id"],
                                "panel")
        conn.commit(); conn.close()
        wallet = self.db("SELECT * FROM reseller_wallets")[0]
        # 10k minimum moved in at creation + 50k charge.
        self.assertEqual(wallet["balance_micro"],
                         60000 * master.MICRO)

    def test_reseller_scope_isolation_and_no_panel(self):
        rid = self.make_reseller()
        self.enable_reseller_bot(rid)
        self.add_offer(rid, price=80000)
        headers = self.session(777, token="456:res-token", scope=rid)
        self.accept(headers, scope=rid)
        data = json.loads(
            self.api(headers, "bootstrap", scope=rid)["body"])
        self.assertFalse(data["is_main"])
        self.assertIsNone(data["panel"])
        self.assertEqual(len(data["offers"]), 1)
        self.assertEqual(data["offers"][0]["price"], 80000)
        # Panel purchase is closed server-side for reseller scope.
        for action, body in (
                ("panel/create", {"node_mode": "master"}),
                ("panel/charge", {"amount": 50000,
                                  "method": "card",
                                  "receipt_text": "x" * 8}),
                ("panel/trial", {})):
            resp = self.api(headers, action, body, scope=rid)
            self.assertEqual(resp["status"], 404, (action, resp))
        # Main-bot token does not authenticate the reseller scope.
        self.assertEqual(
            self.auth(778, token="123:main-token",
                      scope=rid)["status"], 401)
        # Reseller menu button URL is on the reseller domain.
        conn = self.conn()
        url = miniapp.miniapp_url(self.panel_app, conn, rid)
        conn.close()
        self.assertIn("reseller.example.com/miniapp/", url)

    def test_concurrent_same_idempotency_key_executes_once(self):
        headers = self.session(111)
        self.accept(headers)
        barrier = threading.Barrier(8)
        results, errors = [], []

        def worker():
            try:
                barrier.wait(timeout=10)
                results.append(self.api(headers, "buy", {
                    "offer_id": self.offer_id, "method": "card",
                    "receipt_text": "receipt concurrent",
                    "idempotency_key": "concurrent-1"}))
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker)
                   for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        self.assertFalse(errors)
        self.assertEqual([r["status"] for r in results], [200] * 8)
        codes = {json.loads(r["body"])["order_code"]
                 for r in results}
        self.assertEqual(len(codes), 1)
        self.assertEqual(
            len(self.db("SELECT * FROM sales_orders")), 1)
        # A failed action releases its claim: the same key can be
        # retried after fixing the input.
        resp = self.api(headers, "buy", {
            "offer_id": self.offer_id, "method": "card",
            "receipt_text": "receipt retry",
            "discount_code": "NOPE",
            "idempotency_key": "retry-1"})
        self.assertEqual(resp["status"], 400)
        resp = self.api(headers, "buy", {
            "offer_id": self.offer_id, "method": "card",
            "receipt_text": "receipt retry",
            "idempotency_key": "retry-1"})
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertEqual(
            len(self.db("SELECT * FROM sales_orders")), 2)
        # An abandoned pending claim (owner crashed) is taken over
        # instead of locking the key forever.
        conn = self.conn()
        miniapp.ensure_tables(conn)
        conn.execute(
            "INSERT INTO miniapp_idempotency(scope,"
            "telegram_user_id,idem_key,response_json,created_at,"
            "state) VALUES('main','111','stale-1','',?,'pending')",
            (self.clock[0] - miniapp.IDEM_PENDING_TTL - 1,))
        conn.commit(); conn.close()
        resp = self.api(headers, "buy", {
            "offer_id": self.offer_id, "method": "card",
            "receipt_text": "receipt stale",
            "idempotency_key": "stale-1"})
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertEqual(
            len(self.db("SELECT * FROM sales_orders")), 3)

    def test_resend_receipt_auto_timer_and_none_parity(self):
        headers = self.session(111)
        self.accept(headers)
        conn = self.conn()
        offer = dns_sales.get_offer(conn, self.offer_id)
        # Old order, rejected; the resubmitted receipt must wait
        # the full auto window from resubmission, not created_at.
        order = dns_sales.create_order(
            conn, "main", offer, 111, "buyer",
            receipt_kind="text", receipt_text="old receipt",
            now=self.clock[0] - 7200, payment_method="card")
        dns_sales.reject_order(conn, order["id"], "panel",
                               now=self.clock[0] - 3600)
        dns_sales.update_bot_config(
            conn, "main", {"card_review_mode": "auto",
                           "card_auto_minutes": 30},
            now=self.clock[0])
        conn.commit(); conn.close()
        resp = self.api(headers, "orders/resend", {
            "order_id": order["id"],
            "receipt_text": "new receipt",
            "idempotency_key": "resend-auto-1"})
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertEqual(json.loads(resp["body"])["status"],
                         "pending")
        row = self.db("SELECT * FROM sales_orders WHERE id=?",
                      (order["id"],))[0]
        self.assertEqual(row["receipt_submitted_at"],
                         self.clock[0])
        conn = self.conn()
        self.assertEqual(dns_sales.process_auto_receipts(
            self.panel_app, conn, transport=self.transport), 0)
        self.clock[0] += 31 * 60
        self.assertEqual(dns_sales.process_auto_receipts(
            self.panel_app, conn, transport=self.transport), 1)
        conn.close()
        # "none" parity with the bot: a resubmitted receipt is
        # approved immediately in the mini app too.
        headers = self.session(111)
        conn = self.conn()
        offer = dns_sales.get_offer(conn, self.offer_id)
        order2 = dns_sales.create_order(
            conn, "main", offer, 111, "buyer",
            receipt_kind="text", receipt_text="old receipt 2",
            now=self.clock[0] - 7200, payment_method="card")
        dns_sales.reject_order(conn, order2["id"], "panel",
                               now=self.clock[0] - 3600)
        dns_sales.update_bot_config(
            conn, "main", {"card_review_mode": "none"},
            now=self.clock[0])
        conn.commit(); conn.close()
        resp = self.api(headers, "orders/resend", {
            "order_id": order2["id"],
            "receipt_text": "new receipt 2",
            "idempotency_key": "resend-none-1"})
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertEqual(json.loads(resp["body"])["status"],
                         "approved")
        self.assertEqual(
            self.db("SELECT status FROM sales_orders WHERE id=?",
                    (order2["id"],))[0]["status"], "approved")

    def test_miniapp_disable_setting(self):
        conn = self.conn()
        dns_sales.update_bot_config(
            conn, "main", {"miniapp_enabled": False},
            now=self.clock[0])
        conn.commit(); conn.close()
        self.assertEqual(self.auth(111)["status"], 404)

    # web panel upgrades --------------------------------------------------
    def test_web_dashboard_bulk_orders_and_bulk_price(self):
        self.client.cookies["wpd_lang"] = "fa"
        headers = self.session(111)
        self.accept(headers)
        for i in range(2):
            resp = self.api(headers, "buy", {
                "offer_id": self.offer_id, "method": "card",
                "receipt_text": "receipt %d" % i,
                "idempotency_key": "bulk-%d" % i})
            self.assertEqual(resp["status"], 200, resp["body"])
        page = self.client.get("/admin/sales?tab=stats")
        self.assertEqual(page["status"], 200)
        self.assertIn("داشبورد فروش", page["body"])
        self.assertIn("گزارش مالی", page["body"])
        self.assertIn("تأیید گروهی", page["body"])
        ids = [o["id"] for o in self.db(
            "SELECT id FROM sales_orders WHERE status='pending'")]
        self.assertEqual(len(ids), 2)
        resp = self.client.post_form("/admin/sales", {
            "section": "stats", "action": "bulk_approve",
            "bulk_confirm": "1",
            "order_ids": ids})
        self.assertEqual(resp["status"], 302)
        self.assertEqual(len(self.db(
            "SELECT * FROM sales_orders WHERE status='approved'")),
            2)
        # Bulk price +10% on DNS plans.
        resp = self.client.post_form("/admin/sales", {
            "section": "plans", "bulk_percent": "10",
            "bulk_enabled_only": "1"})
        self.assertEqual(resp["status"], 302)
        offer = self.db("SELECT price FROM sales_offers "
                        "WHERE id=?", (self.offer_id,))[0]
        self.assertEqual(offer["price"], 110000)
        # Users tab shows buyer summary; tickets filter renders.
        page = self.client.get("/admin/sales?tab=users")
        self.assertIn("خرج‌کرده", page["body"])
        page = self.client.get("/admin/sales?tab=tickets&tstatus=open")
        self.assertEqual(page["status"], 200)


if __name__ == "__main__":
    unittest.main()
