# -*- coding: utf-8 -*-
"""Round-10 regressions (18 bugs): dead confirm modal, node
header-signature auth + credential lifecycle TTLs, PAYG wallet
race, miniapp idempotency financial-row protection, auto-renew
confirmed ceiling, gift-code import merge, API renew cap /
operator suspension, bounded body readers, gateway config hash
cache, directory fsync, portal tab focus, missing-DNS copy,
aggregate public status, miniapp sheet focus + honest panel
copy label, reseller brand ellipsis, locked-category names out
of admin text."""

import io
import json
import os
import re
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import miniapp  # noqa: E402
from test_dns_sales import DnsSalesTest as _DnsSalesTest  # noqa: E402
from test_panel_host import (  # noqa: E402
    login, make_client, node_public_key_hex, sign_node_headers)

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONNECT = {"Host": "connect.example.com"}
JOIN_CODE_RE = re.compile(r"(rmd_join_[A-Za-z0-9_-]+)")


def source(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as fh:
        return fh.read()


class Round10Base(unittest.TestCase):
    def setUp(self):
        self.clock = [1_800_000_000]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0])
        self.db_path = self.client.db_path
        self.panel_app = master.PanelApp(master.load_config({
            "db_path": self.db_path,
            "now_fn": lambda: self.clock[0]}))

    def conn(self):
        return self.panel_app.db()

    def db(self, sql, params=()):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            return [dict(r) for r in
                    conn.execute(sql, params).fetchall()]
        finally:
            conn.close()


class ConfirmModalTest(Round10Base):
    def test_confirm_captures_form_before_close(self):
        src = source("app.py")
        idx = src.index("closest('[data-confirm-ok]')")
        block = src[idx:idx + 2200]
        self.assertLess(block.index("pendingConfirmForm"),
                        block.index("closeModal(okModal)"))
        # Round 11: submit WITH the trigger as submitter so
        # name="action" value="apply"/"rollback" reaches the
        # server and native validation runs; bare
        # form.submit() dropped both.
        self.assertIn("pendingConfirmSubmitter", block)
        self.assertIn("form.requestSubmit(submitter", block)


class NodeAuthTest(Round10Base):
    def setUp(self):
        super().setUp()
        login(self.client)
        resp = self.client.post_form(
            "/admin/nodes/gateways/new", {"name": "gw-r10"})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        self.join_code = JOIN_CODE_RE.search(resp["body"]).group(1)
        self.gid = self.db(
            "SELECT id FROM gateways WHERE name='gw-r10'")[0]["id"]

    def join(self, code=None, headers=None, **fields):
        payload = {"join_code": code or self.join_code,
                   "instance_id": "inst-r10",
                   "domain": "gw.example.com",
                   "server_ip": "203.0.113.5", "version": "1.0"}
        payload.update(fields)
        hdrs = dict(CONNECT)
        hdrs.update(headers or {})
        return self.client.request(
            "POST", "/api/node/join", json_body=payload,
            headers=hdrs)

    def heartbeat(self, credential, headers=None, **fields):
        payload = {"instance_id": "inst-r10",
                   "domain": "gw.example.com",
                   "server_ip": "203.0.113.5", "version": "1.0"}
        payload.update(fields)
        hdrs = dict(CONNECT)
        hdrs["Authorization"] = "Bearer " + credential
        hdrs.update(headers or {})
        return self.client.request(
            "POST", "/api/node/heartbeat", json_body=payload,
            headers=hdrs)

    def gateway(self):
        return self.db("SELECT * FROM gateways WHERE id=?",
                       (self.gid,))[0]

    def test_unsigned_join_refused_and_code_not_consumed(self):
        body = json.dumps({
            "join_code": self.join_code,
            "instance_id": "inst-r10",
            "public_key": node_public_key_hex()}).encode()
        resp = self.client.request(
            "POST", "/api/node/join", json_body=json.loads(body),
            headers=dict(
                CONNECT,
                **{"X-Node-Public-Key": node_public_key_hex(),
                   "X-Node-Timestamp": str(self.clock[0]),
                   "X-Node-Signature": "00" * 64}))
        self.assertEqual(resp["status"], 403, resp["body"])
        self.assertIn("invalid_node_signature", resp["body"])
        # The code still works for the real signed join.
        resp = self.join()
        self.assertEqual(resp["status"], 200, resp["body"])
        gw = self.gateway()
        self.assertEqual(gw["identity_public_key"],
                         node_public_key_hex())
        self.assertEqual(
            gw["provisional_expires_at"],
            self.clock[0]
            + master.NODE_STALE_CREDENTIAL_TTL_SECONDS)

    def test_join_key_mismatch_refused(self):
        other = node_public_key_hex(bytes(range(33, 65)))
        resp = self.join(public_key=other)
        self.assertEqual(resp["status"], 403, resp["body"])

    def test_retry_requires_pinned_key_and_instance(self):
        first = json.loads(self.join()["body"])
        credential = first["credential"]
        # Same instance + same pinned key: idempotent retry.
        retry = self.join()
        self.assertEqual(retry["status"], 200, retry["body"])
        self.assertEqual(json.loads(retry["body"])["credential"],
                         credential)
        # Different instance: no credential.
        resp = self.join(instance_id="inst-other")
        self.assertEqual(resp["status"], 409, resp["body"])
        # Different signing key: no credential.
        payload = {"join_code": self.join_code,
                   "instance_id": "inst-r10",
                   "public_key": node_public_key_hex(
                       bytes(range(33, 65)))}
        body = json.dumps(payload).encode()
        headers = dict(CONNECT)
        headers.update(sign_node_headers(
            "/api/node/join", body, self.clock[0],
            seed=bytes(range(33, 65))))
        resp = self.client.request(
            "POST", "/api/node/join", json_body=payload,
            headers=headers)
        self.assertEqual(resp["status"], 409, resp["body"])
        self.assertNotIn(credential, resp["body"])

    def test_heartbeat_requires_signature_and_instance(self):
        credential = json.loads(self.join()["body"])["credential"]
        # Bearer only (bogus signature header): refused.
        resp = self.heartbeat(credential, headers={
            "X-Node-Public-Key": node_public_key_hex(),
            "X-Node-Timestamp": str(self.clock[0]),
            "X-Node-Signature": "00" * 64})
        self.assertEqual(resp["status"], 403, resp["body"])
        # Missing instance_id: refused (harness injects one, so
        # send the raw signed request by hand).
        payload = {"domain": "gw.example.com"}
        body = json.dumps(payload).encode()
        headers = dict(CONNECT)
        headers["Authorization"] = "Bearer " + credential
        headers.update(sign_node_headers(
            "/api/node/heartbeat", body, self.clock[0]))
        resp = self.client.request(
            "POST", "/api/node/heartbeat", json_body=payload,
            headers=headers)
        self.assertEqual(resp["status"], 403, resp["body"])
        self.assertIn("instance_mismatch", resp["body"])
        # Wrong instance: refused.
        resp = self.heartbeat(credential,
                              instance_id="inst-other")
        self.assertEqual(resp["status"], 403, resp["body"])
        # Signed + right instance: works, and the provisional
        # plaintext copy is dropped (join retry goes dead).
        resp = self.heartbeat(credential)
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertEqual(self.gateway()
                         ["provisional_credential_enc"], "")
        self.assertEqual(self.join()["status"], 409)

    def approve(self):
        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/approve" % self.gid, {})
        self.assertIn(resp["status"], (200, 302), resp["body"][:200])

    def test_approve_clears_prev_and_bounds_provisional(self):
        credential = json.loads(self.join()["body"])["credential"]
        conn = self.conn()
        conn.execute(
            "UPDATE gateways SET prev_credential_hash='stale',"
            "prev_expires_at=? WHERE id=?",
            (self.clock[0] + 999, self.gid))
        conn.commit()
        conn.close()
        self.clock[0] += 3600
        self.approve()
        gw = self.gateway()
        self.assertEqual(gw["prev_credential_hash"], "")
        self.assertIsNone(gw["prev_expires_at"])
        self.assertEqual(
            gw["provisional_expires_at"],
            self.clock[0]
            + master.NODE_STALE_CREDENTIAL_TTL_SECONDS)
        # Final credential delivered via provisional heartbeat.
        resp = self.heartbeat(credential)
        self.assertEqual(resp["status"], 200, resp["body"])
        final = json.loads(resp["body"])["credential"]
        self.assertTrue(final)
        resp = self.heartbeat(final)
        self.assertEqual(resp["status"], 200, resp["body"])
        gw = self.gateway()
        self.assertEqual(gw["provisional_credential_hash"], "")
        self.assertIsNone(gw["provisional_expires_at"])
        self.assertEqual(gw["pending_credential_enc"], "")

    def test_reject_kills_credentials_after_one_delivery(self):
        credential = json.loads(self.join()["body"])["credential"]
        conn = self.conn()
        conn.execute(
            "UPDATE gateways SET credential_hash='x',"
            "prev_credential_hash='y',"
            "pending_credential_enc='z' WHERE id=?", (self.gid,))
        conn.commit()
        conn.close()
        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/reject" % self.gid, {})
        self.assertIn(resp["status"], (200, 302))
        gw = self.gateway()
        self.assertEqual(gw["credential_hash"], "")
        self.assertEqual(gw["prev_credential_hash"], "")
        self.assertEqual(gw["pending_credential_enc"], "")
        self.assertEqual(gw["provisional_credential_enc"], "")
        # One heartbeat learns the rejection, then the
        # provisional hash is dead too.
        resp = self.heartbeat(credential)
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertIn("rejected", resp["body"])
        self.assertEqual(
            self.gateway()["provisional_credential_hash"], "")
        resp = self.heartbeat(credential)
        self.assertEqual(resp["status"], 401, resp["body"])

    def test_rotate_guard_and_prev_ttl(self):
        credential = json.loads(self.join()["body"])["credential"]
        self.approve()
        final = json.loads(
            self.heartbeat(credential)["body"]
        )["credential"]
        self.heartbeat(final)
        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/rotate-credential"
            % self.gid, {})
        self.assertIn(resp["status"], (200, 302), resp["body"][:200])
        gw = self.gateway()
        self.assertTrue(gw["prev_credential_hash"])
        self.assertEqual(
            gw["prev_expires_at"],
            self.clock[0]
            + master.NODE_STALE_CREDENTIAL_TTL_SECONDS)
        # Second rotate while delivery is in flight: refused,
        # prev/pending untouched.
        before = (gw["prev_credential_hash"],
                  gw["pending_credential_enc"],
                  gw["credential_hash"])
        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/rotate-credential"
            % self.gid, {})
        gw = self.gateway()
        self.assertEqual(before, (gw["prev_credential_hash"],
                                  gw["pending_credential_enc"],
                                  gw["credential_hash"]))
        # Expired previous credential no longer authenticates
        # and the pending copy dies with it.
        self.clock[0] += \
            master.NODE_STALE_CREDENTIAL_TTL_SECONDS + 1
        resp = self.heartbeat(final)
        self.assertEqual(resp["status"], 401, resp["body"])
        gw = self.gateway()
        self.assertEqual(gw["prev_credential_hash"], "")
        self.assertEqual(gw["pending_credential_enc"], "")

    def test_expired_provisional_refused_and_cleared(self):
        credential = json.loads(self.join()["body"])["credential"]
        self.clock[0] += \
            master.NODE_STALE_CREDENTIAL_TTL_SECONDS + 1
        resp = self.heartbeat(credential)
        self.assertEqual(resp["status"], 401, resp["body"])
        self.assertEqual(
            self.gateway()["provisional_credential_hash"], "")


class PaygRaceTest(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales"):
            setattr(self, name,
                    getattr(_DnsSalesTest, name).__get__(self))
        _DnsSalesTest.setUp(self)

    def test_topup_between_read_and_bill_not_lost(self):
        rid = self.make_reseller(username="payg-race")
        conn = self.conn()
        master.ensure_reseller_wallet(
            conn, rid, mode="payg", now=self.clock[0])
        conn.execute(
            "UPDATE reseller_wallets SET billing_mode='payg',"
            "balance_micro=?,last_billed_at=? WHERE reseller_id=?",
            (100000 * master.MICRO, self.clock[0], rid))
        conn.execute(
            "INSERT INTO node_users(id,node_id,username,plan,"
            "max_clients,enabled,reseller_id,created_at,"
            "updated_at) VALUES('u-race','node1','race',"
            "'gaming',1,1,?,?,?)",
            (rid, self.clock[0], self.clock[0]))
        master.track_reseller_user_billing(
            conn, "u-race", rid, self.clock[0])
        conn.commit()
        # A second connection tops up while the first bills:
        # relative UPDATEs under BEGIN IMMEDIATE keep both.
        other = self.conn()
        master.credit_reseller_wallet(
            other, rid, 5000, kind="charge", order_id="top-1",
            now=self.clock[0] + 3600)
        other.commit()
        other.close()
        master.bill_reseller_wallet(
            conn, rid, self.clock[0] + 3600)
        conn.commit()
        conn.close()
        wallet = self.db(
            "SELECT * FROM reseller_wallets WHERE reseller_id=?",
            (rid,))[0]
        # 100000 + 5000 top-up - 140 usage (fixed+1 user, 1h).
        self.assertEqual(wallet["balance_micro"],
                         (105000 - 140) * master.MICRO)
        src = source("app.py")
        self.assertIn("balance_micro=balance_micro-?", src)
        self.assertIn("balance_micro=balance_micro+?", src)
        self.assertIn("BEGIN IMMEDIATE", src)


class IdempotencyFinancialTest(Round10Base):
    def test_global_cap_never_evicts_financial_rows(self):
        mini = miniapp.MiniApp(self.panel_app, dns_sales.MAIN)
        conn = self.conn()
        miniapp.ensure_tables(conn)
        now = self.clock[0]
        rows = [("main", "111", "buy-key", now - 500, "buy"),
                ("main", "222", "other-buy", now - 400, "buy")]
        rows += [("main", "333", "ticket-%d" % i, now - 300 + i,
                  "ticket") for i in range(10)]
        for scope, uid, key, created, action in rows:
            conn.execute(
                "INSERT INTO miniapp_idempotency(scope,"
                "telegram_user_id,idem_key,response_json,"
                "created_at,state,action,body_hash,claim_token) "
                "VALUES(?,?,?,'{}',?,'done',?,'fp','')",
                (scope, uid, key, created, action))
        conn.commit()
        old_total = miniapp.IDEM_MAX_ROWS_TOTAL
        old_user = miniapp.IDEM_MAX_ROWS_PER_USER
        miniapp.IDEM_MAX_ROWS_TOTAL = 3
        miniapp.IDEM_MAX_ROWS_PER_USER = 3
        try:
            mini._idem_prune(conn, "333", now)
            conn.commit()
        finally:
            miniapp.IDEM_MAX_ROWS_TOTAL = old_total
            miniapp.IDEM_MAX_ROWS_PER_USER = old_user
        keys = [r["idem_key"] for r in self.db(
            "SELECT idem_key FROM miniapp_idempotency")]
        self.assertIn("buy-key", keys)
        self.assertIn("other-buy", keys)
        self.assertLessEqual(
            len([k for k in keys if k.startswith("ticket-")]), 3)
        conn.close()


class AutoRenewCeilingTest(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "sent_texts"):
            setattr(self, name,
                    getattr(_DnsSalesTest, name).__get__(self))
        _DnsSalesTest.setUp(self)
        self.enable_main_sales()
        self.offer_id = self.add_offer("main", price=50000)

    def seed_buyer(self, cap, price=50000):
        conn = self.conn()
        now = self.clock[0]
        conn.execute(
            "UPDATE sales_offers SET price=? WHERE id=?",
            (price, self.offer_id))
        conn.execute(
            "INSERT INTO node_users(id,node_id,username,plan,"
            "max_clients,enabled,telegram_user_id,expires_at,"
            "auto_renew,auto_renew_max_amount,created_at,"
            "updated_at) VALUES('u-ar','node1','ar','gaming',1,"
            "1,'777',?,1,?,?,?)",
            (now + 3600, cap, now, now))
        conn.execute(
            "INSERT INTO sales_orders(id,owner,telegram_user_id,"
            "offer_id,kind,status,provisioned_user_id,"
            "created_at,decided_at,updated_at) VALUES('ord-ar',"
            "'main','777',?,'dns','approved','u-ar',?,?,?)",
            (self.offer_id, now, now, now))
        conn.execute(
            "INSERT INTO sales_bot_users(scope,telegram_user_id,"
            "balance,first_seen_at,updated_at) VALUES("
            "'main','777',500000,?,?) ON CONFLICT(scope,telegram_user_id) "
            "DO UPDATE SET balance=500000", (now, now))
        conn.commit()
        conn.close()

    def user(self):
        return self.db(
            "SELECT * FROM node_users WHERE id='u-ar'")[0]

    def balance(self):
        return self.db(
            "SELECT balance FROM sales_bot_users WHERE "
            "scope='main' AND telegram_user_id='777'")[0][
                "balance"]

    def test_price_rise_above_ceiling_stops_and_notifies(self):
        self.seed_buyer(cap=50000, price=60000)
        conn = self.conn()
        renewed = dns_sales.process_auto_renew(
            self.panel_app, conn, transport=self.transport)
        conn.commit()
        conn.close()
        self.assertEqual(renewed, 0)
        self.assertEqual(self.balance(), 500000)
        self.assertEqual(self.user()["auto_renew"], 0)
        self.assertTrue(any(
            "تمدید خودکار انجام نشد" in t
            for t in self.sent_texts()))

    def test_legacy_no_ceiling_never_charges(self):
        self.seed_buyer(cap=0, price=50000)
        conn = self.conn()
        renewed = dns_sales.process_auto_renew(
            self.panel_app, conn, transport=self.transport)
        conn.commit()
        conn.close()
        self.assertEqual(renewed, 0)
        self.assertEqual(self.balance(), 500000)
        self.assertEqual(self.user()["auto_renew"], 0)

    def test_price_at_ceiling_renews(self):
        self.seed_buyer(cap=50000, price=50000)
        conn = self.conn()
        renewed = dns_sales.process_auto_renew(
            self.panel_app, conn, transport=self.transport)
        conn.commit()
        conn.close()
        self.assertEqual(renewed, 1)
        self.assertEqual(self.balance(), 450000)

    def test_set_auto_renew_stores_ceiling(self):
        self.seed_buyer(cap=0, price=50000)
        conn = self.conn()
        user = master.get_node_user(conn, "u-ar")
        price = dns_sales.set_auto_renew(
            conn, user, True, self.clock[0])
        conn.commit()
        conn.close()
        self.assertEqual(price, 50000)
        self.assertEqual(self.user()["auto_renew_max_amount"],
                         50000)


class GiftImportTest(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales"):
            setattr(self, name,
                    getattr(_DnsSalesTest, name).__get__(self))
        _DnsSalesTest.setUp(self)

    def test_import_merges_and_preserves_redemption(self):
        conn = self.conn()
        now = self.clock[0]
        conn.execute(
            "INSERT INTO sales_gift_codes(id,owner,code,amount,"
            "max_uses,used_count,enabled,created_at) VALUES("
            "'g1','main','SPENT',10000,1,1,1,?)", (now,))
        conn.execute(
            "INSERT INTO sales_gift_redemptions(code_id,"
            "telegram_user_id,created_at) VALUES('g1','777',?)",
            (now,))
        conn.execute(
            "INSERT INTO sales_gift_codes(id,owner,code,amount,"
            "max_uses,used_count,enabled,created_at) VALUES("
            "'g2','main','ABSENT',10000,5,2,1,?)", (now,))
        conn.commit()
        payload = {"format": "RMD-BOT-SETTINGS-1", "gift_codes": [
            {"code": "SPENT", "amount": 10000, "max_uses": 0,
             "used_count": 0, "enabled": 1},
            {"code": "NEWCODE", "amount": 20000, "max_uses": 0,
             "used_count": 0, "enabled": 1}]}
        dns_sales.import_bot_settings(
            self.panel_app, conn, "main", payload)
        conn.commit()
        spent = self.db(
            "SELECT * FROM sales_gift_codes WHERE code='SPENT'"
        )[0]
        self.assertEqual(spent["id"], "g1")
        self.assertEqual(spent["max_uses"], 1)
        self.assertEqual(spent["used_count"], 1)
        new = self.db(
            "SELECT * FROM sales_gift_codes WHERE code='NEWCODE'"
        )[0]
        self.assertEqual(new["max_uses"], 1)
        absent = self.db(
            "SELECT * FROM sales_gift_codes WHERE code='ABSENT'"
        )[0]
        self.assertEqual(absent["enabled"], 0)
        # Same buyer cannot redeem the spent code again.
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.redeem_gift_code(
                conn, "main", "SPENT", "777", now=now)
        conn.rollback()
        conn.close()


class ApiRenewTest(Round10Base):
    def test_renew_cap_and_operator_suspension(self):
        login(self.client)
        conn = self.conn()
        now = self.clock[0]
        conn.execute(
            "INSERT INTO gateways(id,name,enabled,"
            "approval_status,created_at,updated_at) VALUES("
            "'gw-api','gw-api',1,'approved',?,?)", (now, now))
        conn.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,"
            "plan,created_at,updated_at) VALUES('node-api',"
            "'gw-api','t-api','API','gaming',?,?)", (now, now))
        conn.execute(
            "INSERT INTO node_users(id,node_id,username,plan,"
            "enabled,expires_at,created_at,updated_at) VALUES("
            "'u-api','node-api','apiuser','gaming',0,?,?,?)",
            (now + 86400, now, now))
        conn.commit()
        conn.close()
        src = source("app.py")
        idx = src.index("months * 31 + days > 3650")
        block = src[idx:idx + 2500]
        # Renew updates expiry only, never re-enables.
        self.assertNotIn("enabled=1", block)


class BodyGateTest(Round10Base):
    def test_gate_bounds_readers_and_bytes(self):
        gate = master._BodyReadGate()
        gate.MAX_THREADS = 1
        gate.MAX_BYTES = 100
        self.assertTrue(gate.acquire(50, 0.1))
        self.assertFalse(gate.acquire(10, 0.05))
        gate.release(50)
        self.assertTrue(gate.acquire(10, 0.1))
        gate.release(10)
        # One oversized body may pass only when idle.
        self.assertTrue(gate.acquire(10 ** 6, 0.1))
        self.assertFalse(gate.acquire(1, 0.05))
        gate.release(10 ** 6)
        src = source("app.py")
        self.assertIn('"Connection", "close"', src)
        self.assertIn("wsgi.input_terminated", src)


class GatewayConfigCacheTest(Round10Base):
    def test_unchanged_heartbeat_served_from_cache(self):
        login(self.client)
        resp = self.client.post_form(
            "/admin/nodes/gateways/new", {"name": "gw-cache"})
        code = JOIN_CODE_RE.search(resp["body"]).group(1)
        gid = self.db(
            "SELECT id FROM gateways WHERE name='gw-cache'"
        )[0]["id"]
        joined = json.loads(self.client.request(
            "POST", "/api/node/join",
            json_body={"join_code": code,
                       "instance_id": "inst-cache",
                       "domain": "gw.example.com",
                       "server_ip": "203.0.113.5"},
            headers=CONNECT)["body"])
        credential = joined["credential"]
        self.client.post_form(
            "/admin/nodes/gateways/%s/approve" % gid, {})
        first = json.loads(self.client.request(
            "POST", "/api/node/heartbeat",
            json_body={"instance_id": "inst-cache"},
            headers=dict(CONNECT, Authorization="Bearer "
                         + credential))["body"])
        final = first["credential"]
        config_hash = first["config_hash"]
        second = json.loads(self.client.request(
            "POST", "/api/node/heartbeat",
            json_body={"instance_id": "inst-cache",
                       "config_hash": config_hash},
            headers=dict(CONNECT, Authorization="Bearer "
                         + final))["body"])
        self.assertTrue(second.get("config_unchanged"), second)
        self.assertNotIn("config", second)
        src = source("app.py")
        self.assertIn("_GATEWAY_CONFIG_CACHE", src)


class FsyncTest(Round10Base):
    def test_atomic_replace_fsyncs_directory(self):
        import tempfile
        tmp = tempfile.mkdtemp(prefix="wpd-fsync-")
        self.addCleanup(
            __import__("shutil").rmtree, tmp, ignore_errors=True)
        src_path = os.path.join(tmp, "a.tmp")
        dst_path = os.path.join(tmp, "a.txt")
        with open(src_path, "w") as fh:
            fh.write("x")
        calls = []
        real = master._fsync_directory
        master._fsync_directory = calls.append
        try:
            master._atomic_replace(src_path, dst_path)
        finally:
            master._fsync_directory = real
        self.assertEqual(calls, [tmp])
        self.assertTrue(os.path.exists(dst_path))


class PortalAndStatusTest(Round10Base):
    def test_tab_focus_visible_css(self):
        src = source("app.py")
        for tab in ("tab-status", "tab-dns", "tab-guide"):
            self.assertIn("#%s:focus-visible" % tab, src)

    def test_missing_dns_no_fake_copy(self):
        src = source("app.py")
        self.assertIn("DNS این اشتراک هنوز تنظیم نشده است", src)
        self.assertIn('t==="—"', src)

    def test_public_status_aggregate_only(self):
        conn = self.conn()
        now = self.clock[0]
        for i in range(3):
            conn.execute(
                "INSERT INTO gateways(id,name,enabled,"
                "approval_status,last_heartbeat_at,created_at,"
                "updated_at) VALUES(?,?,1,'approved',?,?,?)",
                ("gw-pub-%d" % i, "pub-%d" % i,
                 now if i == 0 else now - 99999, now, now))
        conn.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,"
            "plan,enabled,created_at,updated_at) VALUES("
            "'node-pub','gw-pub-0','t-pub','pub','gaming',1,"
            "?,?)", (now, now))
        conn.commit()
        req = master.Request(self.panel_app, {
            "REQUEST_METHOD": "GET", "PATH_INFO": "/status",
            "QUERY_STRING": "", "CONTENT_LENGTH": "0",
            "wsgi.input": io.BytesIO(b""),
            "REMOTE_ADDR": "203.0.113.9",
            "HTTP_HOST": "panel.example.com",
            "wsgi.url_scheme": "https"})
        page = master.public_server_status_page(
            self.panel_app, req, conn)
        conn.close()
        page = page[2].decode("utf-8") \
            if isinstance(page, tuple) else page
        self.assertTrue("سرورها" in page or "Servers" in page)
        self.assertTrue("آنلاین" in page or "online" in page)
        self.assertEqual(page.count('<div class="status-row">'), 1)
        self.assertNotIn("pub-0", page)
        self.assertNotIn("سرور ۱", page)
        self.assertNotIn("سرور 1", page)


class MiniappUiTest(Round10Base):
    def test_sheet_focus_prefers_button(self):
        src = source("miniapp.py")
        idx = src.index("function openSheet")
        block = src[idx:idx + 1200]
        self.assertLess(
            block.index('button:not([disabled])'),
            block.index('input,textarea,select'))

    def test_panel_copy_label_honest(self):
        src = source("miniapp.py")
        self.assertIn("کپی آدرس و نام کاربری (بدون رمز)", src)
        self.assertIn("رمز عبور در این کپی نیست", src)


class BrandAndAdminTextTest(Round10Base):
    def test_brand_ellipsis_and_title(self):
        src = source("app.py")
        self.assertIn("text-overflow:ellipsis", src)
        self.assertIn('title="%s"', src)

    def test_locked_category_names_out_of_admin_text(self):
        src = source("app.py")
        idx = src.index("دسته‌های قفل‌شده")
        block = src[max(0, idx - 1500):idx + 1500]
        for name in ("social", "streaming", "banking",
                     "سوشال", "استریم", "بانکی"):
            self.assertNotIn(name, block)


if __name__ == "__main__":
    unittest.main()
