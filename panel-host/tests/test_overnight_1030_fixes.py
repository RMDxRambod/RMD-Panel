# -*- coding: utf-8 -*-
"""1.0.30 fixes: PAYG bills only active users / enabled panels,
one DNS pair everywhere, gateway_txn claimed atomically/unique."""

import io
import os
import sqlite3
import sys
import threading
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
from test_dns_sales import DnsSalesTest, cb, msg  # noqa: E402
from test_gateways import FakeHttp  # noqa: E402


class Fixes1030Test(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales", "sent_texts"):
            setattr(self, name,
                    getattr(DnsSalesTest, name).__get__(self))
        DnsSalesTest.setUp(self)
        self.t0 = self.clock[0]

    # helpers ------------------------------------------------------
    def make_payg(self, balance_toman=100000, username="payg1"):
        rid = self.make_reseller(username=username)
        conn = self.conn()
        master.ensure_reseller_wallet(
            conn, rid, mode="payg", now=self.t0)
        conn.execute(
            "UPDATE reseller_wallets SET billing_mode='payg',"
            "balance_micro=?,last_billed_at=? WHERE reseller_id=?",
            (balance_toman * master.MICRO, self.t0, rid))
        conn.commit()
        conn.close()
        return rid

    def add_user(self, rid, username, expires_at=None, enabled=1,
                 telegram_user_id=""):
        conn = self.conn()
        uid = "u-" + username
        conn.execute(
            "INSERT INTO node_users(id,node_id,username,plan,"
            "max_clients,enabled,expires_at,reseller_id,"
            "telegram_user_id,created_at,updated_at)"
            " VALUES(?,'node1',?,'gaming',1,?,?,?,?,?,?)",
            (uid, username, enabled, expires_at, rid,
             telegram_user_id, self.t0, self.t0))
        if rid:
            master.track_reseller_user_billing(
                conn, uid, rid, self.t0)
        conn.commit()
        conn.close()
        return uid

    def balance(self, rid):
        return self.db(
            "SELECT balance_micro FROM reseller_wallets "
            "WHERE reseller_id=?", (rid,))[0]["balance_micro"]

    def bill(self, rid, now):
        conn = self.conn()
        master.bill_reseller_wallet(conn, rid, now)
        conn.commit()
        conn.close()

    def insert_order(self, oid, owner="main",
                     method="gateway:zarinpal", status="pending",
                     txn="", created=None):
        conn = self.conn()
        conn.execute(
            "INSERT INTO sales_orders(id,owner,kind,price,status,"
            "payment_method,gateway_txn,created_at,updated_at) "
            "VALUES(?,?,'dns',100000,?,?,?,?,?)",
            (oid, owner, status, method, txn,
             created or self.t0, created or self.t0))
        conn.commit()
        conn.close()

    # 1) PAYG active-only billing ---------------------------------
    def test_expired_user_stops_and_renewal_resumes(self):
        rid = self.make_payg()
        uid = self.add_user(
            rid, "exp", expires_at=self.t0 + 1800,
            telegram_user_id="111")
        # 1h: fixed 70 + user active only 30m (35) = 105.
        self.bill(rid, self.t0 + 3600)
        self.assertEqual(self.balance(rid),
                         (100000 - 105) * master.MICRO)
        # Next hour fully expired: fixed only.
        self.bill(rid, self.t0 + 7200)
        self.assertEqual(self.balance(rid),
                         (100000 - 175) * master.MICRO)
        # Renew through the real bot provisioning path at +2h.
        conn = self.conn()
        offer = {"plan": "gaming", "duration_months": 1,
                 "duration_days": 0, "traffic_cap_bytes": 0,
                 "max_clients": 1}
        user = dns_sales.provision_dns(
            self.panel_app, conn, rid, offer, "111",
            renew_user_id=uid, now=self.t0 + 7200)
        conn.commit()
        conn.close()
        self.assertGreater(user["expires_at"], self.t0 + 7200)
        # Renewed hour: fixed + user again, expired gap not billed.
        self.bill(rid, self.t0 + 10800)
        self.assertEqual(self.balance(rid),
                         (100000 - 315) * master.MICRO)

    def test_renewal_without_prior_bill_skips_expired_gap(self):
        rid = self.make_payg(username="payg2")
        uid = self.add_user(
            rid, "gap", expires_at=self.t0 + 1800,
            telegram_user_id="222")
        # No billing run until renewal at +2h: settle under the old
        # expiry charges fixed 140 + user 35, never the expired gap.
        conn = self.conn()
        offer = {"plan": "gaming", "duration_months": 1,
                 "duration_days": 0, "traffic_cap_bytes": 0,
                 "max_clients": 1}
        dns_sales.provision_dns(
            self.panel_app, conn, rid, offer, "222",
            renew_user_id=uid, now=self.t0 + 7200)
        conn.commit()
        conn.close()
        self.assertEqual(self.balance(rid),
                         (100000 - 175) * master.MICRO)
        self.bill(rid, self.t0 + 10800)
        self.assertEqual(self.balance(rid),
                         (100000 - 315) * master.MICRO)

    def test_disabled_user_not_billed_and_reenable_resumes(self):
        rid = self.make_payg(username="payg3")
        uid = self.add_user(rid, "dis")
        # Disable via the admin panel at +30m: settles 35+35 first.
        self.clock[0] = self.t0 + 1800
        resp = self.client.post_form(
            "/admin/nodes/users/%s/disable" % uid, {})
        self.assertEqual(resp["status"], 302)
        self.assertEqual(self.balance(rid),
                         (100000 - 70) * master.MICRO)
        # One disabled hour: fixed only, no per-user fee.
        self.bill(rid, self.t0 + 5400)
        self.assertEqual(self.balance(rid),
                         (100000 - 140) * master.MICRO)
        # Re-enable at +90m; next hour bills fixed + user again.
        self.clock[0] = self.t0 + 5400
        resp = self.client.post_form(
            "/admin/nodes/users/%s/enable" % uid, {})
        self.assertEqual(resp["status"], 302)
        self.bill(rid, self.t0 + 9000)
        self.assertEqual(self.balance(rid),
                         (100000 - 280) * master.MICRO)

    def test_disabled_reseller_bills_neither_fee(self):
        rid = self.make_payg(username="payg4")
        self.add_user(rid, "act")
        # Disable the panel at +30m: settles 35 fixed + 35 user.
        self.clock[0] = self.t0 + 1800
        resp = self.client.post_form(
            "/admin/resellers/%s/disable" % rid, {})
        self.assertEqual(resp["status"], 302)
        self.assertEqual(self.balance(rid),
                         (100000 - 70) * master.MICRO)
        # Two disabled hours: neither fixed nor per-user fee, and
        # the billing clock advances so it is never back-billed.
        self.bill(rid, self.t0 + 9000)
        self.assertEqual(self.balance(rid),
                         (100000 - 70) * master.MICRO)
        wallet = self.db(
            "SELECT last_billed_at,suspended FROM reseller_wallets "
            "WHERE reseller_id=?", (rid,))[0]
        self.assertEqual(wallet["last_billed_at"], self.t0 + 9000)
        self.assertEqual(wallet["suspended"], 0)
        # Re-enable; the next hour bills fixed + user from then.
        self.clock[0] = self.t0 + 9000
        resp = self.client.post_form(
            "/admin/resellers/%s/enable" % rid, {})
        self.assertEqual(resp["status"], 302)
        self.bill(rid, self.t0 + 12600)
        self.assertEqual(self.balance(rid),
                         (100000 - 210) * master.MICRO)

    # 2) one DNS pair everywhere -----------------------------------
    def test_gateway_dns_pair_helper(self):
        # Round 22: Secondary is only a DIFFERENT proven address
        # of the same node -- never a repeat of the Primary,
        # never the (misleading, non-numeric) domain handed out
        # as plain DNS, never a public resolver. One proven
        # address is honest single-address delivery. The raw IP
        # was already the Secondary behind a domain before
        # round 22, so Primary=IP discloses nothing new; the
        # separate public_ip field stays suppressed behind a
        # domain (round 13).
        pair = master.gateway_dns_pair
        self.assertEqual(
            pair({"domain": "gw.example.com",
                  "server_ip": "203.0.113.5"}),
            ("203.0.113.5", ""))
        self.assertEqual(
            pair({"domain": "", "server_ip": "203.0.113.5"}),
            ("203.0.113.5", ""))
        # No proven IP at all: legacy hostname Primary only,
        # Secondary still empty (never repeated).
        self.assertEqual(
            pair({"domain": "gw.example.com", "server_ip": ""}),
            ("gw.example.com", ""))
        self.assertEqual(pair({"domain": "", "server_ip": ""}),
                         ("", ""))
        self.assertEqual(pair(None), ("", ""))
        # Each candidate is stripped on its own: a
        # whitespace-only domain must not shadow the server IP,
        # and the last reported IP is the final fallback.
        self.assertEqual(
            pair({"domain": "  gw.example.com  ",
                  "server_ip": "203.0.113.5",
                  "last_reported_ip": "198.51.100.7"}),
            # Different proven address of the SAME gateway is
            # the Secondary (server vs last reported).
            ("203.0.113.5", "198.51.100.7"))
        self.assertEqual(
            pair({"domain": "   ",
                  "server_ip": " 203.0.113.5 ",
                  "last_reported_ip": "198.51.100.7"}),
            ("203.0.113.5", "198.51.100.7"))
        self.assertEqual(
            pair({"domain": " ", "server_ip": None,
                  "last_reported_ip": " 198.51.100.7 "}),
            ("198.51.100.7", ""))
        # Safe access: missing keys / None values in a dict, and
        # a Row whose query did not select every column.
        self.assertEqual(pair({}), ("", ""))
        self.assertEqual(
            pair({"last_reported_ip": "198.51.100.7"}),
            ("198.51.100.7", ""))
        mem = sqlite3.connect(":memory:")
        mem.row_factory = sqlite3.Row
        try:
            row = mem.execute(
                "SELECT '   ' AS domain, "
                "' 203.0.113.9 ' AS server_ip").fetchone()
            self.assertEqual(pair(row),
                             ("203.0.113.9", ""))
            row = mem.execute(
                "SELECT '   ' AS domain").fetchone()
            self.assertEqual(pair(row), ("", ""))
        finally:
            mem.close()

    def test_dns_pair_last_reported_fallback_all_surfaces(self):
        # Domain/server IP blank (whitespace): the subscription
        # values and the bot delivery text must both fall back
        # to the last reported IP via the one helper.
        uid = self.add_user("", "fallback")
        conn = self.conn()
        conn.execute(
            "UPDATE gateways SET domain='  ',server_ip=' ',"
            "last_reported_ip='198.51.100.7' WHERE id='gw1'")
        conn.commit()
        user = master.get_node_user(conn, uid)
        values = master.subscription_values(
            conn, user, None,
            types.SimpleNamespace(lang="fa", ip="198.51.100.1"))
        # Round 22: single-address, Primary never repeated.
        self.assertEqual(values["dns_servers"], "198.51.100.7")
        self.assertEqual(values["dns_pair_status"], "single")
        text = dns_sales.dns_delivery_text(
            self.panel_app, conn, user, "main")
        conn.close()
        self.assertIn(
            "Primary DNS: <code>198.51.100.7</code>", text)
        self.assertNotIn("Secondary DNS:", text)
        self.assertIn("تک‌آدرس", text)

    def test_rich_page_and_values_use_same_dns_pair(self):
        # Seeded gateway: domain gw.example.com, IP 203.0.113.5.
        uid = self.add_user("", "rich")
        conn = self.conn()
        user = master.get_node_user(conn, uid)
        token = master.ensure_user_sub_token(
            self.panel_app, conn, user)
        values = master.subscription_values(
            conn, user, None,
            types.SimpleNamespace(lang="fa", ip="198.51.100.1"))
        # Round 22: plain DNS Primary is the node's proven IP
        # (the domain is not a numeric DNS address), Secondary
        # empty -- honest single-address, no repeat.
        self.assertEqual(values["dns_servers"], "203.0.113.5")
        self.assertEqual(values["dns_pair_status"], "single")
        # Behind a domain the separate public_ip field stays
        # undisclosed (pre-round-22 contract).
        self.assertEqual(values["public_ip"], "")
        note = master._reg_password_note(
            self.panel_app, conn, user, "fa")
        conn.close()
        self.assertNotIn('value="gw.example.com"', note)
        # Primary is the node's own IP, no Secondary row, never
        # a public resolver; single-address is labelled.
        self.assertIn('value="203.0.113.5"', note)
        self.assertNotIn('aria-label="Secondary DNS"', note)
        self.assertIn("تک‌آدرس", note)
        self.assertNotIn("1.1.1.1", note)
        page = self.client.get("/sub/" + token)
        self.assertEqual(page["status"], 200)
        self.assertIn(
            '<span>Primary</span><code dir="ltr">'
            '203.0.113.5</code>', page["body"])
        self.assertNotIn(
            '<span>Secondary</span>', page["body"])
        self.assertIn("only one DNS address", page["body"])
        self.assertNotIn("1.1.1.1", page["body"])

    # 3) gateway_txn unique / atomic claim -------------------------
    def test_claim_gateway_txn_unique_scoped_and_retry(self):
        self.insert_order("o1")
        self.insert_order("o2")
        self.insert_order("o3", owner="res-x")
        self.insert_order("o4", method="gateway:blupal")
        self.insert_order("o5", status="rejected")
        conn = self.conn()
        o1 = dns_sales.get_order(conn, "o1")
        self.assertTrue(
            dns_sales.claim_gateway_txn(conn, o1, "777"))
        conn.commit()
        # Same payment, another pending order: refused.
        o2 = dns_sales.get_order(conn, "o2")
        self.assertFalse(
            dns_sales.claim_gateway_txn(conn, o2, "777"))
        conn.rollback()
        # Retry for the holder itself: still holds it.
        self.assertTrue(
            dns_sales.claim_gateway_txn(conn, o1, "777"))
        conn.commit()
        # Same txn id under another owner / gateway is a different
        # payment and stays claimable.
        self.assertTrue(dns_sales.claim_gateway_txn(
            conn, dns_sales.get_order(conn, "o3"), "777"))
        self.assertTrue(dns_sales.claim_gateway_txn(
            conn, dns_sales.get_order(conn, "o4"), "777"))
        conn.commit()
        # A rejected order recording a txn also blocks reuse.
        self.assertTrue(dns_sales.claim_gateway_txn(
            conn, dns_sales.get_order(conn, "o5"), "888",
            only_if_empty=True))
        conn.commit()
        self.assertFalse(
            dns_sales.claim_gateway_txn(conn, o2, "888"))
        conn.rollback()
        # The unique index itself rejects a direct duplicate write.
        with self.assertRaises(sqlite3.IntegrityError):
            conn.execute(
                "UPDATE sales_orders SET gateway_txn='777' "
                "WHERE id='o2'")
        conn.rollback()
        conn.close()

    def test_claim_gateway_txn_concurrent_callbacks(self):
        self.insert_order("c1")
        self.insert_order("c2")
        conn1 = self.conn()
        self.assertTrue(dns_sales.claim_gateway_txn(
            conn1, dns_sales.get_order(conn1, "c1"), "999"))
        result = {}

        def rival():
            conn2 = self.conn()
            try:
                result["claimed"] = dns_sales.claim_gateway_txn(
                    conn2, dns_sales.get_order(conn2, "c2"), "999")
                conn2.commit()
            finally:
                conn2.close()

        thread = threading.Thread(target=rival)
        thread.start()
        # Rival blocks on the write lock until the first claim
        # commits, then must see the txn as taken.
        conn1.commit()
        conn1.close()
        thread.join(15)
        self.assertFalse(thread.is_alive())
        self.assertEqual(result.get("claimed"), False)
        rows = self.db(
            "SELECT id,gateway_txn FROM sales_orders "
            "WHERE gateway_txn='999'")
        self.assertEqual([r["id"] for r in rows], ["c1"])

    def test_migration_dedupes_existing_gateway_txn(self):
        conn = self.conn()
        conn.execute(
            "DROP INDEX IF EXISTS idx_sales_orders_gateway_txn")
        conn.commit()
        conn.close()
        self.insert_order("m1", status="pending", txn="555",
                          created=self.t0)
        self.insert_order("m2", status="approved", txn="555",
                          created=self.t0 + 10)
        self.insert_order("m3", status="pending", txn="555",
                          created=self.t0 + 20)
        conn = self.conn()
        master.migrate_db(conn)
        conn.commit()
        rows = {r["id"]: r["gateway_txn"] for r in self.db(
            "SELECT id,gateway_txn FROM sales_orders "
            "WHERE id IN ('m1','m2','m3')")}
        # Approved order keeps the real txn; others are suffixed,
        # never deleted.
        self.assertEqual(rows["m2"], "555")
        self.assertTrue(rows["m1"].startswith("555#dup-"))
        self.assertTrue(rows["m3"].startswith("555#dup-"))
        index = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index' "
            "AND name='idx_sales_orders_gateway_txn'").fetchone()
        self.assertIsNotNone(index)
        conn.close()

    def test_one_payment_cannot_approve_two_orders(self):
        self.enable_main_sales()
        conn = self.conn()
        config = {"zarinpal": {"enabled": True,
                               "merchant_id": "m1"}}
        master.set_setting(
            conn, "dns_sales_gateways_enc",
            dns_sales.dump_gateway_config(self.panel_app, config))
        conn.commit()
        conn.close()
        self.panel_app.cfg["gateway_http"] = FakeHttp([
            ("request.json", (200, {"data": {
                "authority": "A999", "code": 100}})),
            ("verify.json", (200, {"data": {
                "message": "Verified", "ref_id": 777}})),
        ])
        offer_id = self.add_offer("main", price=100000)
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        order_ids = []
        for buyer in (111, 222):
            bot.process_update(msg(buyer, "/start"))
            bot.process_update(cb(buyer, "ds:rules:accept"))
            bot.process_update(cb(buyer, "ds:offer:" + offer_id))
            bot.process_update(cb(buyer, "ds:pay:gw:zarinpal"))
            order_ids.append(self.db(
                "SELECT id FROM sales_orders "
                "WHERE telegram_user_id=? ORDER BY created_at",
                (str(buyer),))[0]["id"])

        def callback(order_id):
            environ = {
                "REQUEST_METHOD": "GET",
                "PATH_INFO": "/pay/callback/zarinpal/x",
                "QUERY_STRING": "Authority=A999&Status=OK",
                "CONTENT_LENGTH": "0",
                "CONTENT_TYPE": "",
                "wsgi.input": io.BytesIO(b""),
                "REMOTE_ADDR": "203.0.113.9",
                "HTTP_HOST": "panel.example",
            }
            req = master.Request(self.panel_app, environ)
            conn = self.conn()
            try:
                return dns_sales.handle_gateway_callback(
                    self.panel_app, req, conn, "zarinpal", order_id)
            finally:
                conn.close()

        callback(order_ids[0])
        # Same verified payment replayed against the second order.
        callback(order_ids[1])
        orders = {r["id"]: r for r in self.db(
            "SELECT * FROM sales_orders")}
        self.assertEqual(orders[order_ids[0]]["status"], "approved")
        self.assertEqual(orders[order_ids[0]]["gateway_txn"], "777")
        self.assertEqual(orders[order_ids[1]]["status"], "pending")
        self.assertEqual(orders[order_ids[1]]["gateway_txn"], "")
        self.assertEqual(
            len(self.db("SELECT * FROM node_users")), 1)

    # 4) audit fixes: reseller delete / restore scope ------------
    def test_delete_reseller_pending_txn_collision_with_main(self):
        rid = self.make_reseller(username="delres")
        # Main already holds this payment (and even the first
        # suffixed candidate) under the same method.
        self.insert_order("main1", status="approved", txn="777")
        self.insert_order("main2", status="approved",
                          txn="777#dup-pend1")
        # Pending reseller orders move to main on delete: the
        # colliding one must be suffixed, not abort the delete
        # on the unique (owner, payment_method, gateway_txn)
        # index; the others keep their txn untouched.
        self.insert_order("pend1", owner=rid, txn="777")
        self.insert_order("pend2", owner=rid, txn="888")
        self.insert_order("pend3", owner=rid,
                          method="gateway:blupal", txn="777")
        # Round 3: order history is preserved under main too
        # (financial records never vanish with the reseller).
        self.insert_order("gone1", owner=rid,
                          status="approved", txn="999")
        resp = self.client.post_form(
            "/admin/resellers/%s/delete" % rid, {})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        self.assertEqual(
            self.db("SELECT id FROM resellers WHERE id=?",
                    (rid,)), [])
        orders = {r["id"]: r for r in self.db(
            "SELECT * FROM sales_orders")}
        self.assertEqual(
            (orders["gone1"]["owner"],
             orders["gone1"]["status"],
             orders["gone1"]["gateway_txn"]),
            ("main", "approved", "999"))
        self.assertEqual(orders["main1"]["gateway_txn"], "777")
        self.assertEqual(orders["pend1"]["owner"], "main")
        self.assertEqual(orders["pend1"]["status"], "pending")
        self.assertTrue(
            orders["pend1"]["gateway_txn"].startswith(
                "777#dup-pend1"))
        self.assertNotEqual(orders["pend1"]["gateway_txn"],
                            "777#dup-pend1")
        self.assertEqual(
            (orders["pend2"]["owner"],
             orders["pend2"]["gateway_txn"]), ("main", "888"))
        self.assertEqual(
            (orders["pend3"]["owner"],
             orders["pend3"]["payment_method"],
             orders["pend3"]["gateway_txn"]),
            ("main", "gateway:blupal", "777"))

    def test_restore_normalises_empty_owner_and_method(self):
        # Holder in the normalised scope (main/card).
        self.insert_order("holder", method="card",
                          status="approved", txn="4242")
        conn = self.conn()
        master.restore_central_backup(self.panel_app, conn, {
            "format": "RMD-PANEL-CENTRAL-BACKUP-2",
            "sales_orders": [
                # Empty/None scope: normalised to main/card
                # before the collision check, so the txn that
                # main/card already holds gets suffixed and the
                # row itself lands in main/card.
                {"id": "r1", "owner": "", "payment_method": None,
                 "gateway_txn": "4242",
                 "created_at": self.t0, "updated_at": self.t0},
                {"id": "r2", "owner": None, "payment_method": "",
                 "gateway_txn": "5151",
                 "created_at": self.t0, "updated_at": self.t0},
                # Missing keys entirely: same defaults.
                {"id": "r3", "gateway_txn": "",
                 "created_at": self.t0, "updated_at": self.t0},
                # Explicit scope is preserved as-is.
                {"id": "r4", "owner": "res-x",
                 "payment_method": "gateway:zarinpal",
                 "gateway_txn": "4242",
                 "created_at": self.t0, "updated_at": self.t0},
            ],
            "settings": {},
        })
        conn.commit()
        conn.close()
        orders = {r["id"]: r for r in self.db(
            "SELECT * FROM sales_orders")}
        self.assertEqual(
            (orders["r1"]["owner"],
             orders["r1"]["payment_method"],
             orders["r1"]["gateway_txn"]),
            ("main", "card", "4242#dup-r1"))
        self.assertEqual(
            (orders["r2"]["owner"],
             orders["r2"]["payment_method"],
             orders["r2"]["gateway_txn"]),
            ("main", "card", "5151"))
        self.assertEqual(
            (orders["r3"]["owner"],
             orders["r3"]["payment_method"]),
            ("main", "card"))
        self.assertEqual(
            (orders["r4"]["owner"],
             orders["r4"]["payment_method"],
             orders["r4"]["gateway_txn"]),
            ("res-x", "gateway:zarinpal", "4242"))
        self.assertEqual(orders["holder"]["gateway_txn"], "4242")


if __name__ == "__main__":
    unittest.main()
