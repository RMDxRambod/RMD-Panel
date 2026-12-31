# -*- coding: utf-8 -*-
"""Round 71 money/reseller/API regressions (host panel).

1. Deleting a reseller cascade-deletes its users in the same
   transaction (server parity) instead of transferring them to
   the admin for free; orders, buyer balances, tickets and
   gift/discount codes still move to main so no financial
   record vanishes.
2. The admin manual panel-wallet charge claims the form's
   one-time token and keys the credit order_id="manual:"+token,
   so a double-submit never charges twice.
3. A manual renewal from the reseller edit form
   (manual_duration_days>0) claims the form token, so a
   double-submit adds neither days nor volume again.
4. API scope parity: GET orders needs orders:read and GET
   tickets needs tickets:read, with blanket read / the write
   scope also allowed (server publicapi.Allowed); ticket text
   stays empty and the discount code masked for plain read.
"""

import hashlib
import json
import os
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
from test_panel_host import login, make_client  # noqa: E402

NOW = 1_800_000_000
GB = 1024 ** 3


class Round71Base(unittest.TestCase):
    def setUp(self):
        self.clock = [NOW]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0])
        login(self.client)
        self.panel = self.client.app.panel_app

    def conn(self):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def db(self, sql, args=()):
        conn = self.conn()
        try:
            return conn.execute(sql, args).fetchall()
        finally:
            conn.close()

    def execute(self, sql, args=()):
        conn = self.conn()
        try:
            conn.execute(sql, args)
            conn.commit()
        finally:
            conn.close()

    def seed_node(self, gid="gw1", node_id="node1", owner=""):
        self.execute(
            "INSERT INTO gateways(id,name,enabled,approval_status,"
            "owner_reseller_id,server_ip,created_at,updated_at) "
            "VALUES(?,?,1,'approved',?,'203.0.113.53',?,?)",
            (gid, gid, owner, NOW, NOW))
        self.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,enabled,"
            "created_at,updated_at) VALUES(?,?,?, ?,1,?,?)",
            (node_id, gid, "tenant-" + node_id, node_id, NOW, NOW))

    def seed_reseller(self, rid="r1", username="shop1", **kw):
        cols = {"id": rid, "username": username,
                "password_hash": master.hash_password(
                    "Reseller-Pass-1", iterations=1000),
                "created_at": NOW, "updated_at": NOW}
        cols.update(kw)
        names = ",".join(cols)
        marks = ",".join("?" for _ in cols)
        self.execute(
            "INSERT INTO resellers(%s) VALUES(%s)" % (names, marks),
            tuple(cols.values()))
        return rid

    def seed_user(self, uid, username, reseller_id="",
                  node_id="node1"):
        self.execute(
            "INSERT INTO node_users(id,node_id,username,customer,"
            "registered_ip,enabled,reseller_id,created_at,"
            "updated_at) VALUES(?,?,?,'Cust','198.51.100.9',1,?,?,?)",
            (uid, node_id, username, reseller_id, NOW, NOW))
        return uid

    def wallet(self, rid):
        rows = self.db(
            "SELECT * FROM reseller_wallets WHERE reseller_id=?",
            (rid,))
        return rows[0] if rows else None


class DeleteResellerCascadeTest(Round71Base):
    def test_users_deleted_financial_data_moves_to_main(self):
        self.seed_node()
        # The reseller's own gateway/node, with another
        # reseller's user sitting on it.
        self.seed_node(gid="gw-own", node_id="node-own", owner="r1")
        self.seed_reseller("r1", "shop1")
        self.seed_reseller("r2", "shop2")
        self.seed_user("u1", "alice", reseller_id="r1")
        self.seed_user("u2", "bob", reseller_id="")       # admin's
        self.seed_user("u3", "carol", reseller_id="r2",
                       node_id="node-own")                # other's
        conn = self.conn()
        master.ensure_reseller_wallet(conn, "r1", mode="payg",
                                      now=NOW)
        master.track_reseller_user_billing(conn, "u1", "r1", NOW)
        conn.commit()
        conn.close()
        # Financial / buyer data that must survive under main.
        self.execute(
            "INSERT INTO sales_orders(id,owner,status,renew_user_id,"
            "created_at,updated_at) "
            "VALUES('pend1','r1','pending','u1',?,?)", (NOW, NOW))
        self.execute(
            "INSERT INTO sales_orders(id,owner,status,"
            "provisioned_user_id,provisioned_reseller_id,"
            "created_at,updated_at) "
            "VALUES('done1','r1','approved','u1','r1',?,?)",
            (NOW, NOW))
        self.execute(
            "INSERT INTO sales_bot_users(scope,telegram_user_id,"
            "balance,first_seen_at,updated_at) "
            "VALUES('r1','42',7000,?,?)", (NOW, NOW))
        self.execute(
            "INSERT INTO sales_bot_users(scope,telegram_user_id,"
            "balance,first_seen_at,updated_at) "
            "VALUES('main','42',3000,?,?)", (NOW, NOW))
        self.execute(
            "INSERT INTO sales_tickets(id,scope,telegram_user_id,"
            "text,created_at) VALUES('t1','r1','42','help',?)",
            (NOW,))
        self.execute(
            "INSERT INTO sales_gift_codes(id,owner,code,amount,"
            "created_at) VALUES('g1','r1','GIFT1',5000,?)", (NOW,))
        self.execute(
            "INSERT INTO sales_discounts(id,owner,code,created_at) "
            "VALUES('d1','r1','OFF10',?)", (NOW,))
        self.execute(
            "INSERT INTO sales_auto_renew_claims(user_id,expires_at,"
            "claimed_at) VALUES('u1',?,?)", (NOW + 86400, NOW))
        self.execute(
            "INSERT INTO sales_reminders(subject_type,subject_id,"
            "owner,telegram_user_id,days_before,expires_at,sent_at) "
            "VALUES('dns','u1','r1','42',3,?,?)",
            (NOW + 86400, NOW))

        # The delete confirmation warns users are deleted.
        self.client.cookies["wpd_lang"] = "fa"
        body = self.client.get("/admin/resellers")["body"]
        self.assertIn("برای همیشه", body)
        self.assertNotIn("کاربرانش به مدیر منتقل", body)

        resp = self.client.post_form("/admin/resellers/r1/delete",
                                     {})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        self.assertFalse(self.db(
            "SELECT 1 FROM resellers WHERE id='r1'"))
        # Its user is gone -- not transferred to the admin.
        self.assertFalse(self.db(
            "SELECT 1 FROM node_users WHERE id='u1'"))
        self.assertFalse(self.db(
            "SELECT 1 FROM node_users WHERE reseller_id='' "
            "AND username='alice'"))
        # Admin's user and the other reseller's user survive;
        # the owned gateway is disabled, so u3 gets no service.
        self.assertTrue(self.db(
            "SELECT 1 FROM node_users WHERE id='u2'"))
        self.assertTrue(self.db(
            "SELECT 1 FROM node_users WHERE id='u3'"))
        self.assertEqual(self.db(
            "SELECT enabled FROM gateways WHERE id='gw-own'"
        )[0][0], 0)
        # Per-user leftovers of the deleted user are gone.
        self.assertFalse(self.db(
            "SELECT 1 FROM reseller_user_billing "
            "WHERE user_id='u1'"))
        self.assertFalse(self.db(
            "SELECT 1 FROM sales_auto_renew_claims "
            "WHERE user_id='u1'"))
        self.assertFalse(self.db(
            "SELECT 1 FROM sales_reminders WHERE subject_id='u1'"))
        # Orders survive under main; the pending renewal no
        # longer dangles at the deleted user, the approved
        # order keeps its provisioned id as history.
        orders = {r["id"]: r for r in self.db(
            "SELECT * FROM sales_orders")}
        self.assertEqual(orders["pend1"]["owner"], "main")
        self.assertEqual(orders["pend1"]["status"], "pending")
        self.assertEqual(orders["pend1"]["renew_user_id"], "")
        self.assertEqual(orders["done1"]["owner"], "main")
        self.assertEqual(orders["done1"]["provisioned_user_id"],
                         "u1")
        # Balance merged, ticket/gift/discount moved to main.
        self.assertEqual(self.db(
            "SELECT balance FROM sales_bot_users WHERE scope='main' "
            "AND telegram_user_id='42'")[0][0], 10000)
        self.assertEqual(self.db(
            "SELECT scope FROM sales_tickets WHERE id='t1'"
        )[0][0], "main")
        self.assertEqual(self.db(
            "SELECT owner FROM sales_gift_codes WHERE id='g1'"
        )[0][0], "main")
        self.assertEqual(self.db(
            "SELECT owner FROM sales_discounts WHERE id='d1'"
        )[0][0], "main")
        # Success message says users were deleted.
        body = self.client.get(
            "/admin/resellers?msg=reseller_deleted")["body"]
        self.assertIn("همهٔ کاربرانش حذف شدند", body)


class ManualWalletChargeTest(Round71Base):
    def test_double_submit_charges_once(self):
        self.seed_reseller("r1", "shop1")
        conn = self.conn()
        master.ensure_reseller_wallet(conn, "r1", mode="payg",
                                      now=NOW)
        conn.commit()
        conn.close()
        # The rendered charge form carries a one-time token.
        body = self.client.get(
            "/admin/resellers/r1/settings")["body"]
        self.assertIn("wallet-charge", body)
        self.assertIn('name="form_token"', body)

        form = {"amount": "50000", "form_token": "tok71charge"}
        resp = self.client.post_form(
            "/admin/resellers/r1/wallet-charge", form)
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        self.assertEqual(self.wallet("r1")["balance_micro"],
                         50000 * master.MICRO)
        # Same form submitted again: rejected, no second charge.
        resp = self.client.post_form(
            "/admin/resellers/r1/wallet-charge", form)
        self.assertEqual(resp["status"], 400, resp["body"][:300])
        self.assertEqual(self.wallet("r1")["balance_micro"],
                         50000 * master.MICRO)
        tx = self.db(
            "SELECT * FROM reseller_wallet_tx "
            "WHERE reseller_id='r1' AND kind='manual'")
        self.assertEqual(len(tx), 1)
        self.assertEqual(tx[0]["order_id"], "manual:tok71charge")
        # A fresh form (new token) still charges normally.
        resp = self.client.post_form(
            "/admin/resellers/r1/wallet-charge",
            {"amount": "10000", "form_token": "tok71charge2"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        self.assertEqual(self.wallet("r1")["balance_micro"],
                         60000 * master.MICRO)


class ManualRenewalEditTest(Round71Base):
    def edit_form(self, **extra):
        form = {"username": "shop1", "password": "",
                "billing_mode_ui": "1", "billing_mode": "manual",
                "max_users": "0", "max_users_unlimited": "1",
                "max_users_cap_ui": "1",
                "traffic_cap_gb": "10",
                "traffic_cap_gb_cap_ui": "1",
                "manual_duration_days": "10",
                "manual_price": "300000",
                "form_token": "tok71renew"}
        form.update(extra)
        return form

    def test_double_submit_extends_once(self):
        end = NOW + 30 * 86400
        self.seed_reseller(
            "r1", "shop1", panel_offer_expires_at=end,
            traffic_cap_bytes=10 * GB)
        conn = self.conn()
        master.ensure_reseller_wallet(conn, "r1", mode="manual",
                                      now=NOW)
        conn.execute(
            "UPDATE reseller_wallets SET billing_mode='manual',"
            "manual_traffic_used_bytes=?,manual_traffic_seen='{}',"
            "last_billed_at=? WHERE reseller_id='r1'",
            (4 * GB, NOW))
        conn.commit()
        conn.close()
        # The edit form carries a one-time token.
        body = self.client.get("/admin/resellers")["body"]
        self.assertIn('name="form_token"', body)

        resp = self.client.post_form(
            "/admin/resellers/r1/edit", self.edit_form())
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        row = self.db("SELECT * FROM resellers WHERE id='r1'")[0]
        self.assertEqual(row["panel_offer_expires_at"],
                         end + 10 * 86400)
        # Remaining 6GB stacks on the form's 10GB.
        self.assertEqual(row["traffic_cap_bytes"], 16 * GB)

        # Same form again: no extra days, no extra volume.
        resp = self.client.post_form(
            "/admin/resellers/r1/edit", self.edit_form())
        self.assertEqual(resp["status"], 400, resp["body"][:300])
        row = self.db("SELECT * FROM resellers WHERE id='r1'")[0]
        self.assertEqual(row["panel_offer_expires_at"],
                         end + 10 * 86400)
        self.assertEqual(row["traffic_cap_bytes"], 16 * GB)

        # A plain edit (no renewal days) is not token-gated:
        # the same already-claimed token still saves.
        resp = self.client.post_form(
            "/admin/resellers/r1/edit",
            self.edit_form(manual_duration_days="",
                           traffic_cap_gb="16"))
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        row = self.db("SELECT * FROM resellers WHERE id='r1'")[0]
        self.assertEqual(row["panel_offer_expires_at"],
                         end + 10 * 86400)
        self.assertEqual(row["traffic_cap_bytes"], 16 * GB)


class ApiScopeTest(Round71Base):
    def make_key(self, scopes):
        raw = "rmd_live_" + "-".join(
            s.replace(":", "-") for s in scopes)
        self.execute(
            "INSERT INTO api_keys(id,name,key_hash,scopes,"
            "rate_limit_per_minute,enabled,created_at,updated_at) "
            "VALUES(?,?,?,?,0,1,?,?)",
            ("k-" + raw, "bot",
             hashlib.sha256(raw.encode()).hexdigest(),
             json.dumps(scopes), NOW, NOW))
        return {"Authorization": "Bearer " + raw}

    def setUp(self):
        super().setUp()
        self.execute(
            "INSERT INTO sales_orders(id,owner,kind,"
            "telegram_user_id,price,status,discount_code,"
            "created_at,updated_at) VALUES('o1','main','dns',"
            "'42',100000,'approved','SECRET10',?,?)", (NOW, NOW))
        self.execute(
            "INSERT INTO sales_tickets(id,scope,telegram_user_id,"
            "username,text,reply_text,status,created_at) "
            "VALUES('t1','main','42','buyer','private text',"
            "'private reply','open',?)", (NOW,))

    def items(self, resp):
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        return json.loads(resp["body"])["data"]["items"]

    def test_required_scopes(self):
        self.assertEqual(
            master._rest_required_scope("GET", "orders"),
            "orders:read")
        self.assertEqual(
            master._rest_required_scope("GET", "orders/o1"),
            "orders:read")
        self.assertEqual(
            master._rest_required_scope("GET", "tickets"),
            "tickets:read")
        self.assertEqual(
            master._rest_required_scope("GET", "tickets/t1"),
            "tickets:read")
        self.assertEqual(
            master._rest_required_scope("POST", "orders/o1/approve"),
            "orders:write")
        self.assertEqual(
            master._rest_required_scope("POST", "tickets/t1/reply"),
            "tickets:write")

    def test_orders_read_key_reads_orders_only(self):
        auth = self.make_key(["orders:read"])
        orders = self.items(self.client.request(
            "GET", "/api/v1/orders", headers=auth))
        self.assertEqual(orders[0]["discount_code"], "SECRET10")
        resp = self.client.request(
            "GET", "/api/v1/tickets", headers=auth)
        self.assertEqual(resp["status"], 403, resp["body"][:300])
        resp = self.client.request(
            "GET", "/api/v1/clients", headers=auth)
        self.assertEqual(resp["status"], 403, resp["body"][:300])

    def test_tickets_read_key_reads_tickets_only(self):
        auth = self.make_key(["tickets:read"])
        tickets = self.items(self.client.request(
            "GET", "/api/v1/tickets", headers=auth))
        self.assertEqual(tickets[0]["text"], "private text")
        self.assertEqual(tickets[0]["reply_text"],
                         "private reply")
        resp = self.client.request(
            "GET", "/api/v1/orders", headers=auth)
        self.assertEqual(resp["status"], 403, resp["body"][:300])

    def test_plain_read_allowed_but_redacted(self):
        auth = self.make_key(["read"])
        orders = self.items(self.client.request(
            "GET", "/api/v1/orders", headers=auth))
        self.assertNotEqual(orders[0]["discount_code"],
                            "SECRET10")
        self.assertNotIn("SECRET10", json.dumps(orders))
        tickets = self.items(self.client.request(
            "GET", "/api/v1/tickets", headers=auth))
        self.assertEqual(tickets[0]["text"], "")
        self.assertEqual(tickets[0]["reply_text"], "")

    def test_write_scopes_read_their_resource(self):
        auth = self.make_key(["orders:write"])
        orders = self.items(self.client.request(
            "GET", "/api/v1/orders", headers=auth))
        self.assertEqual(orders[0]["discount_code"], "SECRET10")
        auth = self.make_key(["tickets:write"])
        tickets = self.items(self.client.request(
            "GET", "/api/v1/tickets", headers=auth))
        self.assertEqual(tickets[0]["text"], "private text")

    def test_unrelated_scope_denied(self):
        auth = self.make_key(["clients:write"])
        for path in ("/api/v1/orders", "/api/v1/tickets"):
            resp = self.client.request("GET", path, headers=auth)
            self.assertEqual(resp["status"], 403, path)


if __name__ == "__main__":
    unittest.main()
