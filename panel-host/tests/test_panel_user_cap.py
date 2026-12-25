# -*- coding: utf-8 -*-
"""Reseller panel user cap: sale, renewal, enforcement, display.

Contract (2026-12-25): a panel plan has two limits -- duration
and max users (0 = unlimited). Buying/renewing stamps the cap
on reseller.max_users (PAYG included), existing users are never
deleted by a lower cap, creation is blocked at the cap on every
path, and the buyer sees the cap before buying.
"""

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
from test_dns_sales import DnsSalesTest, cb, msg  # noqa: E402
from test_miniapp import init_data  # noqa: E402


class PanelUserCapTest(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name,
                    getattr(DnsSalesTest, name).__get__(self))
        DnsSalesTest.setUp(self)

    # helpers ------------------------------------------------------
    def offer(self, max_users, months=1, days=0):
        return {"duration_months": months, "duration_days": days,
                "allowed_plans": '["gaming"]', "plan": "gaming",
                "max_users": max_users, "traffic_cap_bytes": 0}

    def add_user(self, rid, username):
        conn = self.conn()
        uid = "u-" + username
        conn.execute(
            "INSERT INTO node_users(id,node_id,username,plan,"
            "max_clients,enabled,reseller_id,created_at,updated_at)"
            " VALUES(?,'node1',?,'gaming',1,1,?,?,?)",
            (uid, username, rid, self.clock[0], self.clock[0]))
        master.track_reseller_user_billing(
            conn, uid, rid, self.clock[0])
        conn.commit()
        conn.close()
        return uid

    def check_err(self, rid):
        conn = self.conn()
        try:
            return master._reseller_check_user_values(
                self.panel_app, conn,
                master.get_reseller(conn, rid), "node1",
                {"plan": "gaming", "traffic_cap_bytes": 0,
                 "max_clients": 1, "expires_at": None})
        finally:
            conn.rollback()
            conn.close()

    def cap_of(self, rid):
        return self.db(
            "SELECT max_users FROM resellers WHERE id=?",
            (rid,))[0]["max_users"]

    # purchase / renewal -------------------------------------------
    def test_offer_purchase_stamps_cap_renewal_updates_it(self):
        conn = self.conn()
        reseller, _u, _p = dns_sales.provision_reseller(
            self.panel_app, conn, self.offer(20), 222, "buyer")
        rid = reseller["id"]
        conn.execute(
            "INSERT OR IGNORE INTO reseller_nodes"
            "(reseller_id,node_id) VALUES(?,'node1')", (rid,))
        conn.execute(
            "UPDATE resellers SET node_mode='master' WHERE id=?",
            (rid,))
        conn.commit()
        self.assertEqual(self.cap_of(rid), 20)
        wallet = self.db("SELECT * FROM reseller_wallets")[0]
        self.assertEqual(wallet["billing_mode"], "payg")
        # Existing users survive a lower renewal cap; creation
        # stays blocked until the count is back under it.
        for i in range(5):
            self.add_user(rid, "old%d" % i)
        master.credit_reseller_wallet(
            conn, rid, 100000, kind="charge", order_id="seed-1",
            now=self.clock[0])
        conn.commit()
        dns_sales.provision_reseller(
            self.panel_app, conn, self.offer(3), 222, "buyer",
            renew_reseller_id=rid)
        conn.commit()
        self.assertEqual(self.cap_of(rid), 3)
        self.assertEqual(len(self.db("SELECT * FROM node_users")), 5)
        err = self.check_err(rid)
        self.assertIn("سقف کاربر پنل شما پر شده است", err)
        self.assertIn("حداکثر 3 کاربر", err)
        # Renewal with a higher cap opens creation again, and an
        # unlimited plan (0) removes the ceiling.
        dns_sales.provision_reseller(
            self.panel_app, conn, self.offer(10), 222, "buyer",
            renew_reseller_id=rid)
        conn.commit()
        self.assertEqual(self.cap_of(rid), 10)
        self.assertIsNone(self.check_err(rid))
        dns_sales.provision_reseller(
            self.panel_app, conn, self.offer(0), 222, "buyer",
            renew_reseller_id=rid)
        conn.commit()
        conn.close()
        self.assertEqual(self.cap_of(rid), 0)
        self.assertIsNone(self.check_err(rid))

    def test_payg_create_stamps_configured_cap_preserves_old(self):
        self.enable_main_sales()
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(333, "ds:rules:accept"))
        conn = self.conn()
        master.set_setting(
            conn, "dns_sales_panel_max_users", "7")
        dns_sales.wallet_move(conn, "main", 111, 100000,
                              "charge", "seed-a")
        dns_sales.wallet_move(conn, "main", 333, 100000,
                              "charge", "seed-b")
        conn.commit()
        reseller, _u, _p, _m = \
            dns_sales.create_panel_with_min_balance(
                self.panel_app, conn, 111)
        conn.commit()
        self.assertEqual(reseller["max_users"], 7)
        # Changing the setting never rewrites an existing panel:
        # a repeat create returns it with its cap untouched.
        master.set_setting(
            conn, "dns_sales_panel_max_users", "2")
        conn.commit()
        again, _u, _p, moved = \
            dns_sales.create_panel_with_min_balance(
                self.panel_app, conn, 111)
        conn.commit()
        self.assertEqual(again["max_users"], 7)
        self.assertEqual(moved, 0)
        # A new buyer gets the new cap.
        fresh, _u, _p, _m = \
            dns_sales.create_panel_with_min_balance(
                self.panel_app, conn, 333)
        conn.commit()
        conn.close()
        self.assertEqual(fresh["max_users"], 2)

    def test_trial_one_day_five_users_then_paid_cap(self):
        conn = self.conn()
        master.set_setting(
            conn, "dns_sales_panel_max_users", "9")
        trial = dict(self.offer(5, months=0, days=1),
                     panel_trial=True)
        r1, _u, _p = dns_sales.provision_reseller(
            self.panel_app, conn, trial, 111, "t1")
        r2, _u, _p = dns_sales.provision_reseller(
            self.panel_app, conn, trial, 222, "t2")
        conn.commit()
        self.assertEqual(r1["max_users"], 5)
        self.assertEqual(
            r1["expires_at"], self.clock[0] + 86400)
        # Admin set a manual cap for the second panel: the
        # trial->PAYG conversion must preserve it.
        conn.execute(
            "UPDATE resellers SET max_users=4 WHERE id=?",
            (r2["id"],))
        conn.commit()
        self.clock[0] += 90000
        master.bill_reseller_wallet(
            conn, r1["id"], self.clock[0])
        master.bill_reseller_wallet(
            conn, r2["id"], self.clock[0])
        conn.commit()
        conn.close()
        self.assertEqual(self.cap_of(r1["id"]), 9)
        self.assertEqual(self.cap_of(r2["id"]), 4)

    # enforcement ----------------------------------------------------
    def test_cap_enforced_payg_bot_and_delete_frees_slot(self):
        rid = self.make_reseller(max_users=2)
        # Explicit cap (parity): a legacy PAYG cap without the
        # enforced flag is grandfathered and does not bind.
        conn = self.conn()
        conn.execute("UPDATE resellers SET user_cap_enforced=1 "
                     "WHERE id=?", (rid,))
        conn.commit()
        master.ensure_reseller_wallet(
            conn, rid, mode="payg", now=self.clock[0])
        conn.execute(
            "UPDATE reseller_wallets SET billing_mode='payg',"
            "balance_micro=?,last_billed_at=? WHERE reseller_id=?",
            (100000 * master.MICRO, self.clock[0], rid))
        conn.commit()
        conn.close()
        self.add_user(rid, "a")
        uid_b = self.add_user(rid, "b")
        err = self.check_err(rid)
        self.assertIn("سقف کاربر پنل شما پر شده است", err)
        self.assertIn("حداکثر 2 کاربر", err)
        # The reseller-bot sale path (provision_dns) is blocked
        # with the same plain message and creates nothing.
        offer_id = self.add_offer(rid)
        conn = self.conn()
        offer = dns_sales.get_offer(conn, offer_id)
        with self.assertRaises(dns_sales.ProvisionError) as ctx:
            dns_sales.provision_dns(
                self.panel_app, conn, rid, offer, 444, "buyer")
        conn.rollback()
        self.assertIn("سقف کاربر پنل شما پر شده است",
                      str(ctx.exception))
        self.assertEqual(len(self.db("SELECT * FROM node_users")), 2)
        # Deleting a user frees a slot on both paths.
        master.end_reseller_user_billing(
            conn, uid_b, self.clock[0])
        conn.execute("DELETE FROM node_users WHERE id=?", (uid_b,))
        conn.commit()
        self.assertIsNone(self.check_err(rid))
        user = dns_sales.provision_dns(
            self.panel_app, conn, rid, offer, 444, "buyer")
        conn.commit()
        conn.close()
        self.assertEqual(user["reseller_id"], rid)
        self.assertEqual(len(self.db("SELECT * FROM node_users")), 2)

    def test_cap_enforced_legacy_and_unlimited(self):
        rid = self.make_reseller(username="legacy1", max_users=1)
        self.add_user(rid, "only")
        self.assertIn("سقف کاربر", self.check_err(rid))
        free = self.make_reseller(username="free1", max_users=0)
        conn = self.conn()
        master.ensure_reseller_wallet(
            conn, free, mode="payg", now=self.clock[0])
        conn.execute(
            "UPDATE reseller_wallets SET billing_mode='payg',"
            "balance_micro=?,last_billed_at=? WHERE reseller_id=?",
            (100000 * master.MICRO, self.clock[0], free))
        conn.commit()
        conn.close()
        for i in range(12):
            self.add_user(free, "f%d" % i)
        self.assertIsNone(self.check_err(free))

    def test_suspended_payg_still_blocked_by_balance(self):
        rid = self.make_reseller(username="susp1", max_users=5)
        conn = self.conn()
        master.ensure_reseller_wallet(
            conn, rid, mode="payg", now=self.clock[0])
        conn.execute(
            "UPDATE reseller_wallets SET billing_mode='payg',"
            "balance_micro=0,suspended=1,last_billed_at=? "
            "WHERE reseller_id=?", (self.clock[0], rid))
        conn.commit()
        conn.close()
        self.assertIn("کیف پول", self.check_err(rid))

    # validation -----------------------------------------------------
    def test_offer_form_hard_validation(self):
        base = {"title_fa": "t", "plan": "gaming",
                "price": "1000", "duration_months": "1",
                "enabled": "1", "allowed_plans": "gaming"}
        for raw in ("abc", "-1", "2.5", "1000001", "1e3"):
            _v, error = dns_sales.parse_offer_form(
                dict(base, max_users=raw), "main", "reseller")
            self.assertEqual(error, "max_users", raw)
        for raw, expected in (("", 0), ("0", 0), ("10", 10),
                              ("۱۰", 10), ("1000000", 1000000)):
            values, error = dns_sales.parse_offer_form(
                dict(base, max_users=raw), "main", "reseller")
            self.assertIsNone(error, raw)
            self.assertEqual(values["max_users"], expected, raw)

    # buyer display ----------------------------------------------------
    def test_buyer_sees_duration_and_cap(self):
        conn = self.conn()
        offer_id = self.add_offer(
            "main", kind="reseller", max_users=20, months=3)
        offer = dns_sales.get_offer(conn, offer_id)
        summary = dns_sales.offer_summary(offer, "fa")
        self.assertIn("سقف کاربر: 20 کاربر", summary)
        unlimited_id = self.add_offer(
            "main", kind="reseller", max_users=0, months=1)
        summary = dns_sales.offer_summary(
            dns_sales.get_offer(conn, unlimited_id), "fa")
        self.assertIn("سقف کاربر: نامحدود", summary)
        # PAYG card in the main bot.
        master.set_setting(
            conn, "dns_sales_panel_max_users", "7")
        conn.commit()
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        card = bot.payg_card_text(
            conn, dns_sales.settings_for(
                self.panel_app, conn, "main"), "fa")
        self.assertIn("سقف کاربر: حداکثر 7 کاربر", card)
        self.assertIn("اعتبار پنل", card)
        # Delivery card carries the panel's own cap.
        reseller, username, password = \
            dns_sales.provision_reseller(
                self.panel_app, conn, self.offer(7), 555, "b")
        conn.commit()
        text = dns_sales.reseller_delivery_text(
            self.panel_app, conn, reseller, username, password,
            "fa")
        conn.close()
        self.assertIn("سقف کاربر: 7 کاربر", text)

    def test_miniapp_shows_and_confirms_cap(self):
        self.enable_main_sales()
        conn = self.conn()
        master.set_setting(
            conn, "dns_sales_panel_max_users", "7")
        conn.commit()
        conn.close()
        resp = self.client.post_json("/miniapp/api/auth", {
            "scope": "main",
            "init_data": init_data(
                "123:main-token", 111, clock=self.clock[0])})
        self.assertEqual(resp["status"], 200, resp["body"])
        body = json.loads(resp["body"])
        headers = {"Authorization": "Bearer " + body["session"],
                   "X-CSRF-Token": body["csrf"]}
        resp = self.client.post_json(
            "/miniapp/api/rules/accept?scope=main",
            {"idempotency_key": "cap-rules"}, headers=headers)
        self.assertEqual(resp["status"], 200, resp["body"])
        conn = self.conn()
        dns_sales.wallet_move(conn, "main", 111, 100000,
                              "charge", "seed-mini")
        conn.commit()
        conn.close()
        resp = self.client.request(
            "GET", "/miniapp/api/bootstrap?scope=main",
            headers=headers)
        self.assertEqual(resp["status"], 200, resp["body"])
        panel = json.loads(resp["body"])["panel"]
        self.assertEqual(panel["max_users"], 7)
        self.assertEqual(panel["trial_max_users"], 5)
        # A stale cap confirmation is rejected, nothing created.
        resp = self.client.post_json(
            "/miniapp/api/panel/create?scope=main",
            {"confirm_amount": panel["min_balance"],
             "confirm_max_users": 3,
             "idempotency_key": "cap-stale"}, headers=headers)
        self.assertNotEqual(resp["status"], 200, resp["body"])
        self.assertEqual(self.db("SELECT * FROM resellers"), [])
        resp = self.client.post_json(
            "/miniapp/api/panel/create?scope=main",
            {"confirm_amount": panel["min_balance"],
             "confirm_max_users": 7,
             "idempotency_key": "cap-ok"}, headers=headers)
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertIn("سقف کاربر: 7 کاربر", resp["body"])
        rows = self.db("SELECT * FROM resellers")
        self.assertEqual(rows[0]["max_users"], 7)

    # admin surfaces ---------------------------------------------------
    def test_admin_sets_cap_bot_web_and_backup(self):
        self.enable_main_sales()
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        bot.process_update(cb(999, "ds:adm:set:panel_max_users",
                              username="admin"))
        bot.process_update(msg(999, "12", username="admin"))
        conn = self.conn()
        self.assertEqual(dns_sales.panel_max_users(conn), 12)
        # Invalid in-bot value is rejected, cap unchanged.
        bot.process_update(cb(999, "ds:adm:set:panel_max_users",
                              username="admin"))
        bot.process_update(msg(999, "-3", username="admin"))
        self.assertEqual(dns_sales.panel_max_users(conn), 12)
        # Web bot panel shows and saves the field; an invalid
        # value is an error page, not a silent clamp.
        body = self.client.get("/admin/sales?tab=panel")["body"]
        self.assertIn('name="panel_max_users"', body)
        self.assertIn("User cap for new panels", body)
        form = {"section": "panel", "panel_sales_cap": "0",
                "cap_alert_remaining": "3",
                "panel_min_balance": "7000",
                "payg_display_dns_price": "50000",
                "payg_fixed_hourly": "70",
                "payg_user_hourly": "70",
                "payg_min_charge": "10000",
                "panel_max_users": "8"}
        resp = self.client.post_form("/admin/sales", form)
        self.assertEqual(resp["status"], 302)
        self.assertEqual(dns_sales.panel_max_users(conn), 8)
        resp = self.client.post_form(
            "/admin/sales", dict(form, panel_max_users="abc"))
        self.assertEqual(dns_sales.panel_max_users(conn), 8)
        # Settings backup carries the cap and restores it.
        payload = dns_sales.export_bot_settings(
            self.panel_app, conn, "main")
        self.assertEqual(
            payload["panel_settings"]["panel_max_users"], 8)
        master.set_setting(
            conn, "dns_sales_panel_max_users", "1")
        conn.commit()
        dns_sales.import_bot_settings(
            self.panel_app, conn, "main", payload)
        conn.commit()
        self.assertEqual(dns_sales.panel_max_users(conn), 8)
        conn.close()

    def test_inbot_reseller_plan_asks_user_cap(self):
        self.enable_main_sales()
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        bot.process_update(cb(999, "ds:adm:offernew:reseller",
                              username="admin"))
        # Type first, no default: both models are offered and
        # nothing is created until the admin picks one.
        texts = "\n".join(self.sent_texts())
        self.assertIn("نوع محصول پنل را انتخاب کنید", texts)
        markup = str([p for _m, p in self.transport.calls])
        self.assertIn("Pay as you go", markup)
        self.assertIn("دستی", markup)
        self.assertIn("ds:adm:offernew:reseller:manual", markup)
        self.assertEqual(self.db(
            "SELECT * FROM sales_offers WHERE kind='reseller'"), [])
        bot.process_update(cb(
            999, "ds:adm:offernew:reseller:payg",
            username="admin"))
        bot.process_update(msg(999, "پلن ویژه", username="admin"))
        bot.process_update(msg(999, "200000", username="admin"))
        bot.process_update(msg(999, "3", username="admin"))
        self.assertTrue(any(
            "سقف تعداد کاربر" in t for t in self.sent_texts()))
        bot.process_update(msg(999, "15", username="admin"))
        offers = self.db(
            "SELECT * FROM sales_offers WHERE kind='reseller'")
        self.assertEqual(len(offers), 1)
        self.assertEqual(offers[0]["max_users"], 15)
        self.assertEqual(offers[0]["duration_months"], 3)

    def test_rest_api_create_blocked_at_cap(self):
        rid = self.make_reseller(max_users=1)
        conn = self.conn()
        conn.execute("UPDATE resellers SET user_cap_enforced=1 "
                     "WHERE id=?", (rid,))
        conn.commit()
        master.ensure_reseller_wallet(
            conn, rid, mode="payg", now=self.clock[0])
        conn.execute(
            "UPDATE reseller_wallets SET billing_mode='payg',"
            "balance_micro=?,last_billed_at=? WHERE reseller_id=?",
            (100000 * master.MICRO, self.clock[0], rid))
        conn.execute(
            "UPDATE resellers SET node_mode='master' WHERE id=?",
            (rid,))
        conn.commit()
        conn.close()
        self.add_user(rid, "rest1")
        body = self.client.get(
            "/admin/settings?tab=advanced")["body"]
        key = re.search(r"rmd_api_[A-Za-z0-9_-]+", body).group(0)
        resp = self.client.post_json(
            "/api/v1/clients",
            {"username": "rest2", "reseller_id": rid},
            headers={"Authorization": "Bearer " + key})
        self.assertEqual(resp["status"], 400, resp["body"])
        self.assertIn("سقف کاربر پنل شما پر شده است", resp["body"])
        self.assertEqual(len(self.db("SELECT * FROM node_users")), 1)

    def test_central_restore_cap_validation_and_grandfather(self):
        rid = self.make_reseller(max_users=1)
        self.add_user(rid, "r1")
        self.add_user(rid, "r2")
        conn = self.conn()
        data = master.build_central_backup(self.panel_app, conn)
        # A corrupt cap is rejected before anything is written.
        bad = json.loads(json.dumps(data))
        bad["resellers"][0]["max_users"] = -1
        with self.assertRaises(ValueError):
            master.restore_central_backup(
                self.panel_app, conn, bad)
        conn.rollback()
        self.assertEqual(self.cap_of(rid), 1)
        # A legit over-cap panel (cap lowered after users were
        # created) restores with users and cap intact; new
        # creation stays blocked until under the cap.
        master.restore_central_backup(self.panel_app, conn, data)
        conn.commit()
        conn.close()
        self.assertEqual(self.cap_of(rid), 1)
        self.assertEqual(len(self.db("SELECT * FROM node_users")), 2)
        self.assertIn("سقف کاربر", self.check_err(rid))


if __name__ == "__main__":
    unittest.main()
