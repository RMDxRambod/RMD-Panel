# -*- coding: utf-8 -*-
"""DNS sales: main bot + reseller bots, provisioning, isolation."""

import hashlib
import os
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
from test_panel_host import (  # noqa: E402
    FakeTelegramTransport, login, make_client)

CARD = "6037991234567890"


def msg(user_id, text, username="buyer"):
    return {"message": {
        "message_id": 1, "chat": {"id": user_id, "type": "private"},
        "from": {"id": user_id, "username": username},
        "text": text}}


def cb(user_id, data, username="buyer"):
    return {"callback_query": {
        "id": "cb1", "from": {"id": user_id, "username": username},
        "data": data,
        "message": {"message_id": 5,
                    "chat": {"id": user_id, "type": "private"}}}}


_photo_seq = [0]


def photo_msg(user_id, username="buyer", file_id=None):
    _photo_seq[0] += 1
    return {"message": {
        "message_id": 2, "chat": {"id": user_id, "type": "private"},
        "from": {"id": user_id, "username": username},
        "photo": [{"file_id": file_id or
                   "receipt-photo-%d" % _photo_seq[0]}]}}


class DnsSalesTest(unittest.TestCase):
    def setUp(self):
        self.clock = [1_800_000_000]
        self.transport = FakeTelegramTransport()
        self.client = make_client(
            self, now_fn=lambda: self.clock[0],
            telegram_transport=self.transport)
        login(self.client)
        self.app = self.client.app_obj if hasattr(
            self.client, "app_obj") else None
        # make_client stores the WSGI app; rebuild a PanelApp on
        # the same DB for direct engine calls.
        self.panel_app = master.PanelApp(
            master.load_config({
                "db_path": self.client.db_path,
                "now_fn": lambda: self.clock[0],
                "telegram_transport": self.transport,
            }))
        self.seed_node()

    def conn(self):
        return self.panel_app.db()

    def db(self, sql, params=()):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        try:
            return [dict(r) for r in
                    conn.execute(sql, params).fetchall()]
        finally:
            conn.close()

    def seed_node(self):
        conn = self.conn()
        now = self.clock[0]
        conn.execute(
            "INSERT INTO gateways(id,name,enabled,credential_hash,"
            "approval_status,domain,server_ip,created_at,updated_at)"
            " VALUES('gw1','GW',1,'x','approved','gw.example.com',"
            "'203.0.113.5',?,?)", (now, now))
        conn.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,enabled,"
            "plan,created_at,updated_at) VALUES('node1','gw1',"
            "'tenant-a','Node A',1,'gaming',?,?)", (now, now))
        conn.commit()
        conn.close()

    def make_reseller(self, username="res1", max_users=0,
                      plans='["gaming"]'):
        conn = self.conn()
        now = self.clock[0]
        rid = "res-" + username
        conn.execute(
            "INSERT INTO resellers(id,username,password_hash,name,"
            "brand_name,enabled,max_users,allowed_plans,created_at,"
            "updated_at) VALUES(?,?,?,'','Brand',1,?,?,?,?)",
            (rid, username, master.hash_password("password123"),
             max_users, plans, now, now))
        conn.execute(
            "INSERT INTO reseller_nodes(reseller_id,node_id) "
            "VALUES(?, 'node1')", (rid,))
        conn.commit()
        conn.close()
        return rid

    def add_offer(self, owner, kind="dns", price=100000, months=1,
                  days=0, plan="gaming", cap_gb=50, max_users=0):
        conn = self.conn()
        values, error = dns_sales.parse_offer_form({
            "title_fa": "پلن تست", "title_en": "Test plan",
            "plan": plan, "price": str(price),
            "duration_months": str(months),
            "duration_days": str(days),
            "traffic_cap_gb": str(cap_gb),
            "max_users": str(max_users), "enabled": "1",
            "allowed_plans": "gaming",
        }, owner, kind)
        self.assertIsNone(error)
        offer_id = dns_sales.save_offer(conn, values,
                                        now=self.clock[0])
        conn.commit()
        conn.close()
        return offer_id

    def enable_main_sales(self):
        conn = self.conn()
        master.set_setting(conn, "dns_sales_enabled", "1")
        master.set_setting(conn, "dns_sales_card_number", CARD)
        master.set_setting(conn, "dns_sales_card_holder", "Holder")
        master.set_setting(conn, "bot_enabled", "1")
        master.set_setting(conn, "bot_token_enc",
                           master.encrypt_secret(
                               self.panel_app, "123:main-token"))
        master.set_setting(conn, "bot_manager_chat_id", "999")
        conn.commit()
        conn.close()

    def enable_reseller_bot(self, rid, admin_id="888"):
        conn = self.conn()
        conn.execute(
            "UPDATE resellers SET bot_enabled=1,bot_username='@RBot',"
            "bot_token_enc=?,bot_card_number=?,bot_card_holder='R',"
            "bot_admin_telegram_id=? WHERE id=?",
            (master.encrypt_secret(self.panel_app, "456:res-token"),
             CARD, admin_id, rid))
        conn.commit()
        conn.close()

    def sent_texts(self):
        return [p.get("text", "") or p.get("caption", "")
                for _m, p in self.transport.calls]

    # -- main bot DNS purchase ---------------------------------------
    def test_main_dns_buy_approve_deliver_and_renew(self):
        self.enable_main_sales()
        offer_id = self.add_offer("main")
        bot = dns_sales.DnsSalesBot(self.panel_app, "main",
                                    transport=self.transport)
        self.assertTrue(bot.process_update(msg(111, "/start")))
        self.assertTrue(bot.process_update(
            cb(111, "ds:rules:accept")))
        self.assertTrue(bot.process_update(
            cb(111, "ds:offer:" + offer_id)))
        self.assertTrue(bot.process_update(photo_msg(111)))
        orders = self.db("SELECT * FROM sales_orders")
        self.assertEqual(len(orders), 1)
        self.assertEqual(orders[0]["status"], "pending")
        # admin notified with approve button
        self.assertTrue(any("سفارش جدید" in t
                            for t in self.sent_texts()))
        # buyer cannot approve own order
        bot.process_update(cb(111, "ds:adm:okc:" + orders[0]["id"]))
        self.assertEqual(
            self.db("SELECT status FROM sales_orders")[0]["status"],
            "pending")
        # admin approves -> user provisioned + delivered
        bot.process_update(cb(999, "ds:adm:okc:" + orders[0]["id"],
                              username="admin"))
        order = self.db("SELECT * FROM sales_orders")[0]
        self.assertEqual(order["status"], "approved")
        users = self.db("SELECT * FROM node_users")
        self.assertEqual(len(users), 1)
        self.assertEqual(users[0]["telegram_user_id"], "111")
        self.assertEqual(users[0]["reseller_id"], "")
        self.assertTrue(any("/sub/rmd_sub_" in t
                            for t in self.sent_texts()))
        # double approve does not provision twice
        bot.process_update(cb(999, "ds:adm:okc:" + orders[0]["id"],
                              username="admin"))
        self.assertEqual(len(self.db("SELECT * FROM node_users")), 1)
        # renew extends from current expiry
        old_expiry = users[0]["expires_at"]
        bot.process_update(cb(111, "ds:renew:u:" + users[0]["id"]))
        bot.process_update(cb(
            111, "ds:offer:%s:u:%s" % (offer_id, users[0]["id"])))
        bot.process_update(photo_msg(111))
        pending = self.db(
            "SELECT * FROM sales_orders WHERE status='pending'")
        self.assertEqual(len(pending), 1)
        bot.process_update(cb(999, "ds:adm:okc:" + pending[0]["id"],
                              username="admin"))
        new_expiry = self.db("SELECT expires_at FROM node_users")[0][
            "expires_at"]
        self.assertGreater(new_expiry, old_expiry)
        self.assertEqual(len(self.db("SELECT * FROM node_users")), 1)

    def test_offer_form_persian_decimal_and_negative(self):
        values, error = dns_sales.parse_offer_form({
            "plan": "gaming", "price": "۱۰۰۰۰۰",
            "duration_months": "۱", "duration_days": "۰",
            "traffic_cap_gb": "1.5", "max_clients": "۳",
            "enabled": "1"}, "main", "dns")
        self.assertIsNone(error)
        self.assertEqual(values["price"], 100000)
        self.assertEqual(values["traffic_cap_bytes"],
                         int(1.5 * dns_sales.GB))
        self.assertEqual(values["max_clients"], 3)
        values, error = dns_sales.parse_offer_form({
            "plan": "gaming", "price": "-5000",
            "duration_months": "1"}, "main", "dns")
        self.assertIsNotNone(error)
        values, error = dns_sales.parse_offer_form({
            "plan": "gaming", "price": "100000",
            "duration_months": "1"}, "main", "dns")
        self.assertIsNone(error)
        self.assertEqual(values["max_clients"], 1)
        for bad in ("0", "-1", "1.5", "abc"):
            values, error = dns_sales.parse_offer_form({
                "plan": "gaming", "price": "100000",
                "duration_months": "1", "max_clients": bad},
                "main", "dns")
            self.assertIsNone(values, bad)
            self.assertEqual(error, "max_clients")

    def test_renew_callback_within_telegram_limit_and_snapshot(self):
        self.enable_main_sales()
        offer_id = self.add_offer("main")
        bot = dns_sales.DnsSalesBot(self.panel_app, "main",
                                    transport=self.transport)
        bot.process_update(msg(111, "/start"))
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        bot.process_update(photo_msg(111))
        order = self.db("SELECT * FROM sales_orders")[0]
        # Offer deleted after payment: snapshot still approves.
        conn = self.conn()
        conn.execute("DELETE FROM sales_offers WHERE id=?",
                     (offer_id,))
        conn.commit(); conn.close()
        bot.process_update(cb(999, "ds:adm:okc:" + order["id"],
                              username="admin"))
        self.assertEqual(self.db(
            "SELECT status FROM sales_orders")[0]["status"],
            "approved")
        user = self.db("SELECT * FROM node_users")[0]
        self.transport.calls.clear()
        bot.process_update(cb(111, "ds:renew:u:" + user["id"]))
        datas = []
        for _m, payload in self.transport.calls:
            markup = payload.get("reply_markup") or {}
            for row in markup.get("inline_keyboard", []):
                datas += [b.get("callback_data", "") for b in row]
        self.assertTrue(datas)
        self.assertTrue(all(len(d.encode()) <= 64 for d in datas),
                        datas)

    def test_reject_and_resend_receipt(self):
        self.enable_main_sales()
        offer_id = self.add_offer("main")
        bot = dns_sales.DnsSalesBot(self.panel_app, "main",
                                    transport=self.transport)
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        bot.process_update(photo_msg(111))
        order_id = self.db("SELECT id FROM sales_orders")[0]["id"]
        bot.process_update(cb(999, "ds:adm:no:" + order_id,
                              username="admin"))
        bot.process_update(cb(999, "ds:adm:rej:%s:wrong_amount"
                              % order_id, username="admin"))
        order = self.db("SELECT * FROM sales_orders")[0]
        self.assertEqual(order["status"], "rejected")
        self.assertEqual(order["reject_reason"], "wrong_amount")
        bot.process_update(cb(111, "ds:resend:" + order_id))
        bot.process_update(photo_msg(111))
        order = self.db("SELECT * FROM sales_orders")[0]
        self.assertEqual(order["status"], "pending")
        self.assertEqual(order["receipt_resubmits"], 1)

    def test_main_reseller_account_sale_and_renewal(self):
        self.enable_main_sales()
        offer_id = self.add_offer("main", kind="reseller",
                                  max_users=20, cap_gb=500)
        bot = dns_sales.DnsSalesBot(self.panel_app, "main",
                                    transport=self.transport)
        bot.process_update(cb(222, "ds:rules:accept"))
        bot.process_update(cb(222, "ds:offer:" + offer_id))
        bot.process_update(photo_msg(222))
        order_id = self.db("SELECT id FROM sales_orders")[0]["id"]
        bot.process_update(cb(999, "ds:adm:okc:" + order_id,
                              username="admin"))
        resellers = self.db("SELECT * FROM resellers")
        self.assertEqual(len(resellers), 1)
        self.assertEqual(resellers[0]["telegram_user_id"], "222")
        # PAYG: the paid amount became panel-wallet balance
        # instead of a fixed-duration panel, and the plan's
        # user cap (20) is stamped on the panel.
        self.assertEqual(resellers[0]["max_users"], 20)
        wallet = self.db("SELECT * FROM reseller_wallets")[0]
        self.assertEqual(wallet["billing_mode"], "payg")
        self.assertEqual(wallet["balance_micro"], 100000 * 1000000)
        self.assertTrue(any("پنل شما آماده است" in t
                            for t in self.sent_texts()))
        # second purchase renews the same account, no duplicate
        bot.process_update(cb(222, "ds:offer:" + offer_id))
        bot.process_update(photo_msg(222))
        pending = self.db(
            "SELECT * FROM sales_orders WHERE status='pending'")
        bot.process_update(cb(999, "ds:adm:okc:" + pending[0]["id"],
                              username="admin"))
        self.assertEqual(len(self.db("SELECT * FROM resellers")), 1)
        wallet = self.db("SELECT * FROM reseller_wallets")[0]
        self.assertEqual(wallet["balance_micro"], 200000 * 1000000)

    def test_trial_once_per_scope(self):
        self.enable_main_sales()
        conn = self.conn()
        master.set_setting(conn, "dns_sales_trial_days", "1")
        conn.commit()
        conn.close()
        bot = dns_sales.DnsSalesBot(self.panel_app, "main",
                                    transport=self.transport)
        bot.process_update(cb(333, "ds:rules:accept"))
        bot.process_update(cb(333, "ds:trial"))
        bot.process_update(cb(333, "ds:trial"))
        self.assertEqual(len(self.db("SELECT * FROM node_users")), 1)

    # -- reseller bot --------------------------------------------------
    def test_reseller_bot_isolation_and_caps(self):
        rid = self.make_reseller(max_users=1)
        self.enable_reseller_bot(rid)
        offer_id = self.add_offer(rid)
        bot = dns_sales.DnsSalesBot(self.panel_app, rid,
                                    transport=self.transport)
        bot.process_update(cb(444, "ds:rules:accept"))
        bot.process_update(cb(444, "ds:offer:" + offer_id))
        bot.process_update(photo_msg(444))
        order_id = self.db("SELECT id FROM sales_orders")[0]["id"]
        # main admin id is not this bot's admin
        bot.process_update(cb(999, "ds:adm:okc:" + order_id,
                              username="admin"))
        self.assertEqual(
            self.db("SELECT status FROM sales_orders")[0]["status"],
            "pending")
        bot.process_update(cb(888, "ds:adm:okc:" + order_id,
                              username="resadmin"))
        users = self.db("SELECT * FROM node_users")
        self.assertEqual(len(users), 1)
        self.assertEqual(users[0]["reseller_id"], rid)
        # cap reached: second buyer approval fails, order stays
        # pending, no user created
        bot.process_update(cb(555, "ds:rules:accept"))
        bot.process_update(cb(555, "ds:offer:" + offer_id))
        bot.process_update(photo_msg(555))
        pending = self.db(
            "SELECT * FROM sales_orders WHERE status='pending'")
        self.assertEqual(len(pending), 1)
        bot.process_update(cb(888, "ds:adm:okc:" + pending[0]["id"],
                              username="resadmin"))
        self.assertEqual(len(self.db("SELECT * FROM node_users")), 1)
        self.assertEqual(
            self.db("SELECT status FROM sales_orders "
                    "WHERE id=?", (pending[0]["id"],))[0]["status"],
            "pending")
        # revenue only counts approved, scoped to reseller
        conn = self.conn()
        stats = dns_sales.owner_stats(conn, rid)
        conn.close()
        self.assertEqual(stats["approved"], 1)
        self.assertEqual(stats["revenue"], 100000)

    def test_reseller_webhook_secret_and_dedupe(self):
        rid = self.make_reseller()
        self.enable_reseller_bot(rid)
        secret = "test-secret"
        conn = self.conn()
        conn.execute(
            "UPDATE resellers SET bot_webhook_secret_hash=? "
            "WHERE id=?",
            (hashlib.sha256(secret.encode()).hexdigest(), rid))
        conn.commit()
        conn.close()
        update = {"update_id": 42, "message": {
            "message_id": 1,
            "chat": {"id": 444, "type": "private"},
            "from": {"id": 444, "username": "buyer"},
            "text": "/start"}}
        resp = self.client.request(
            "POST", "/telegram/webhook/reseller/" + rid,
            json_body=update,
            headers={"X-Telegram-Bot-Api-Secret-Token": "wrong"})
        self.assertEqual(resp["status"], 403)
        resp = self.client.request(
            "POST", "/telegram/webhook/reseller/" + rid,
            json_body=update,
            headers={"X-Telegram-Bot-Api-Secret-Token": secret})
        self.assertEqual(resp["status"], 200, resp["body"])
        resp = self.client.request(
            "POST", "/telegram/webhook/reseller/" + rid,
            json_body=update,
            headers={"X-Telegram-Bot-Api-Secret-Token": secret})
        self.assertEqual(resp["status"], 200)
        self.assertIn("duplicate", resp["body"])
        # same update_id on main scope is independent
        conn = self.conn()
        conn.execute(
            "INSERT INTO telegram_updates(scope,update_id,"
            "processed_at) VALUES('main',42,?)", (self.clock[0],))
        conn.commit()
        conn.close()

    def test_sync_reseller_webhook_registers(self):
        rid = self.make_reseller()
        self.enable_reseller_bot(rid)
        conn = self.conn()
        reseller = master.get_reseller(conn, rid)
        result = dns_sales.sync_reseller_webhook(
            self.panel_app, conn, reseller,
            transport=self.transport)
        conn.commit()
        fresh = master.get_reseller(conn, rid)
        conn.close()
        self.assertTrue(result["ok"], result)
        self.assertEqual(fresh["bot_webhook_status"], "connected")
        self.assertTrue(fresh["bot_webhook_secret_hash"])
        self.assertIn("/telegram/webhook/reseller/" + rid,
                      self.transport.webhook.get("url", ""))

    # -- panel pages ---------------------------------------------------
    def test_admin_sales_page_and_offer_crud(self):
        resp = self.client.get("/admin/sales")
        self.assertEqual(resp["status"], 200)
        self.assertIn("Bot web panel", resp["body"])
        resp = self.client.post_form("/admin/sales/offers/new", {
            "kind": "dns", "title_fa": "پلن", "plan": "gaming",
            "price": "50000", "duration_months": "1",
            "duration_days": "0", "traffic_cap_gb": "10",
            "enabled": "1"})
        self.assertEqual(resp["status"], 302, resp["body"][:200])
        offers = self.db("SELECT * FROM sales_offers")
        self.assertEqual(len(offers), 1)
        self.assertEqual(offers[0]["owner"], "main")

    def test_reseller_sales_page_requires_login_and_is_scoped(self):
        rid = self.make_reseller()
        # login as reseller through the panel
        resp = self.client.post_form("/reseller/login", {
            "username": "res1", "password": "password123"})
        self.assertIn(resp["status"], (200, 302))
        resp = self.client.get("/reseller/sales")
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        self.assertIn("Bot web panel", resp["body"])
        resp = self.client.post_form("/reseller/sales/offers/new", {
            "kind": "reseller", "title_fa": "x", "plan": "gaming",
            "price": "1000", "duration_months": "1",
            "enabled": "1"})
        self.assertEqual(resp["status"], 302)
        offers = self.db("SELECT * FROM sales_offers")
        # reseller cannot create reseller-kind offers; coerced to dns
        self.assertEqual(offers[0]["kind"], "dns")
        self.assertEqual(offers[0]["owner"], rid)

    def test_backup_includes_sales(self):
        self.add_offer("main")
        conn = self.conn()
        backup = master.build_central_backup(
            self.panel_app, conn, include_secrets=True)
        conn.close()
        self.assertEqual(len(backup["sales_offers"]), 1)
        self.assertIn("sales_orders", backup)


if __name__ == "__main__":
    unittest.main()


class CredentialRotationTest(DnsSalesTest):
    def test_rotate_credential_and_update_directive(self):
        conn = self.conn()
        conn.execute(
            "UPDATE gateways SET credential_hash=? WHERE id='gw1'",
            (master.node_secret_hash("old-credential"),))
        conn.commit()
        conn.close()
        resp = self.client.post_form(
            "/admin/nodes/gateways/gw1/rotate-credential", {})
        self.assertEqual(resp["status"], 302, resp["body"][:200])
        gw = self.db("SELECT * FROM gateways WHERE id='gw1'")[0]
        self.assertTrue(gw["prev_credential_hash"])
        self.assertNotEqual(
            gw["credential_hash"],
            master.node_secret_hash("old-credential"))
        # set update directive
        resp = self.client.post_form(
            "/admin/nodes/gateways/gw1/update-directive", {
                "update_version": "9.9.9",
                "update_url": "https://github.com/RMDxRambod/RMD-Panel/releases/download/v9.9.9/rmd-panel-linux-amd64",
                "update_sha256": "a" * 64})
        self.assertEqual(resp["status"], 302, resp["body"][:200])
        payload = {"node_id": "gw1", "instance_id": "inst-1",
                   "config_version": 0,
                   "usage": {"disk_percent": 55.0,
                             "disk_free_mb": 1234.0},
                   "update_status": "staged 9.9.9"}
        headers = {"Host": "connect.example.com",
                   "Authorization": "Bearer old-credential"}
        resp = self.client.request(
            "POST", "/api/node/heartbeat", json_body=payload,
            headers=headers)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        import json as _json
        body = _json.loads(resp["body"])
        new_credential = body["credential"]
        self.assertTrue(new_credential)
        self.assertEqual(body["update"]["version"], "9.9.9")
        gw = self.db("SELECT * FROM gateways WHERE id='gw1'")[0]
        self.assertEqual(gw["disk_percent"], 55.0)
        self.assertEqual(gw["update_status"], "staged 9.9.9")
        # new credential confirms rotation; old dies
        headers["Authorization"] = "Bearer " + new_credential
        resp = self.client.request(
            "POST", "/api/node/heartbeat", json_body=payload,
            headers=headers)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        gw = self.db("SELECT * FROM gateways WHERE id='gw1'")[0]
        self.assertEqual(gw["prev_credential_hash"], "")
        headers["Authorization"] = "Bearer old-credential"
        resp = self.client.request(
            "POST", "/api/node/heartbeat", json_body=payload,
            headers=headers)
        self.assertEqual(resp["status"], 401)
