# -*- coding: utf-8 -*-
"""Round-15 regressions (host panel): PAYG gateway settle,
miniapp continue-payment serialization + _pay status guard +
panel charge caps, unlimited trial, honest update-check
failure, brand leak on reseller domain, sub-domain claim TTL,
extend/days_to_add suspension + unlimited, strict bot numeric
parsing, expired API key enable, webhook port range, previous
webhook secret TTL, false-success revoke/snapshot delete, and
miniapp/offer-editor UI (accent contrast, lifetime buttons,
reset-IP empty, delete-IP aria, focus + reduced motion)."""

import hashlib
import json
import os
import re
import sqlite3
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import miniapp  # noqa: E402
from test_dns_sales import DnsSalesTest as _DnsSalesTest  # noqa: E402

_DNS_BASE = [_DnsSalesTest]
del _DnsSalesTest
from test_miniapp import init_data  # noqa: E402
from test_panel_host import ADMIN_PASSWORD, Client, login, make_client  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOW = 1_800_000_000


def source(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as fh:
        return fh.read()


class HostBase(unittest.TestCase):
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

    def execute(self, sql, args=()):
        conn = self.conn()
        try:
            conn.execute(sql, args)
            conn.commit()
        finally:
            conn.close()

    def db(self, sql, args=()):
        conn = self.conn()
        try:
            return [dict(r) for r in
                    conn.execute(sql, args).fetchall()]
        finally:
            conn.close()

    def make_reseller(self, username="shop1", node_mode="own"):
        resp = self.client.post_form("/admin/resellers/new", {
            "username": username, "password": "Reseller-Pass-1",
            "name": username, "brand_name": username,
            "max_users": "10", "traffic_cap_gb": "100",
            "expires_at_input": "", "allowed_plans": ["gaming"],
            "node_mode": node_mode, "node_ids": []})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        return self.db(
            "SELECT id FROM resellers WHERE username=?",
            (username,))[0]["id"]

    def reseller_client(self, username="shop1"):
        client = Client(self.client.app)
        client.get("/reseller/login")
        resp = client.post_form("/reseller/login", {
            "username": username,
            "password": "Reseller-Pass-1"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        return client

    def master_key(self):
        body = self.client.get(
            "/admin/settings?tab=advanced")["body"]
        match = re.search(r"rmd_api_[A-Za-z0-9_-]+", body)
        self.assertIsNotNone(match)
        return match.group(0)

    def api(self, method, path, body=None):
        return self.client.request(
            method, path, json_body=body,
            headers={"Authorization": "Bearer " + self.master_key()})


class GatewaySettleTest(HostBase):
    """1: approve/reject/revoke settle PAYG first."""

    def seed(self, approval="pending_approval", owner=""):
        rid = self.make_reseller()
        now = self.clock[0]
        conn = self.conn()
        master.ensure_reseller_wallet(
            conn, rid, mode="payg", now=now)
        conn.execute(
            "UPDATE reseller_wallets SET billing_mode='payg',"
            "balance_micro=?,last_billed_at=? WHERE reseller_id=?",
            (100000 * master.MICRO, now, rid))
        conn.execute(
            "INSERT INTO gateways(id,name,enabled,"
            "approval_status,owner_reseller_id,created_at,"
            "updated_at) VALUES('gw1','GW',1,?,?,?,?)",
            (approval, owner or rid, now, now))
        conn.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,"
            "enabled,plan,created_at,updated_at) VALUES"
            "('node1','gw1','t1','N',1,'gaming',?,?)", (now, now))
        conn.execute(
            "INSERT INTO node_users(id,node_id,username,plan,"
            "enabled,reseller_id,created_at,updated_at) VALUES"
            "('u1','node1','alice','gaming',1,?,?,?)",
            (rid, now, now))
        master.track_reseller_user_billing(conn, "u1", rid, now)
        conn.commit()
        conn.close()
        return rid

    def balance(self, rid):
        return self.db(
            "SELECT balance_micro FROM reseller_wallets "
            "WHERE reseller_id=?", (rid,))[0]["balance_micro"]

    def test_admin_approve_settles_pending_period_fixed_only(self):
        rid = self.seed()
        self.clock[0] += 3600
        resp = self.client.post_form(
            "/admin/nodes/gateways/gw1/approve", {})
        self.assertEqual(resp["status"], 302, resp["body"][:200])
        # Pending hour: fixed 70 only, user fee not back-billed.
        self.assertEqual(self.balance(rid),
                         (100000 - 70) * master.MICRO)
        # Next approved hour bills fixed + user.
        conn = self.conn()
        master.bill_reseller_wallet(conn, rid, self.clock[0] + 3600)
        conn.commit(); conn.close()
        self.assertEqual(self.balance(rid),
                         (100000 - 70 - 140) * master.MICRO)

    def test_admin_reject_settles(self):
        rid = self.seed()
        self.clock[0] += 3600
        resp = self.client.post_form(
            "/admin/nodes/gateways/gw1/reject", {})
        self.assertEqual(resp["status"], 302)
        self.assertEqual(self.balance(rid),
                         (100000 - 70) * master.MICRO)

    def test_admin_revoke_settles_approved_period(self):
        rid = self.seed(approval="approved")
        self.clock[0] += 3600
        resp = self.client.post_form(
            "/admin/nodes/gateways/gw1/revoke-credential", {})
        self.assertEqual(resp["status"], 302)
        # Approved hour charged in full before revoke.
        self.assertEqual(self.balance(rid),
                         (100000 - 140) * master.MICRO)

    def test_reseller_approve_reject_revoke_settle(self):
        for action, approval, charge in (
                ("approve", "pending_approval", 70),
                ("reject", "pending_approval", 70),
                ("revoke-credential", "approved", 140)):
            with self.subTest(action=action):
                self.setUp()
                rid = self.seed(approval=approval)
                rc = self.reseller_client()
                self.clock[0] += 3600
                resp = rc.post_form(
                    "/reseller/nodes/gateways/gw1/" + action, {})
                self.assertEqual(resp["status"], 302,
                                 resp["body"][:200])
                self.assertEqual(
                    self.balance(rid),
                    (100000 - charge) * master.MICRO)


class TrialUnlimitedTest(HostBase):
    """5: parity — a trial without an end is NOT unlimited
    free; it converts to PAYG (no back-billing, no data loss)
    and clearing the expiry never mints one."""

    def test_null_trial_ends_converts_to_payg(self):
        rid = self.make_reseller()
        now = self.clock[0]
        conn = self.conn()
        master.ensure_reseller_wallet(
            conn, rid, mode="trial", now=now, trial_ends_at=None)
        conn.execute(
            "UPDATE reseller_wallets SET billing_mode='trial',"
            "trial_ends_at=NULL,balance_micro=0,suspended=1,"
            "last_billed_at=? WHERE reseller_id=?", (now, rid))
        conn.commit()
        wallet = master.bill_reseller_wallet(
            conn, rid, now + 30 * 86400)
        conn.commit()
        self.assertEqual(wallet["billing_mode"], "payg")
        self.assertEqual(wallet["balance_micro"], 0)
        reseller = master.get_reseller(conn, rid)
        _w, active = master.reseller_wallet_state(
            conn, reseller, now + 30 * 86400)
        self.assertFalse(active)
        conn.close()

    def test_clearing_expiry_in_edit_keeps_trial_end(self):
        rid = self.make_reseller()
        now = self.clock[0]
        conn = self.conn()
        master.ensure_reseller_wallet(
            conn, rid, mode="trial", now=now,
            trial_ends_at=now + 86400)
        conn.execute(
            "UPDATE reseller_wallets SET billing_mode='trial',"
            "trial_ends_at=?,suspended=1 WHERE reseller_id=?",
            (now + 86400, rid))
        conn.execute(
            "UPDATE resellers SET expires_at=? WHERE id=?",
            (now + 86400, rid))
        conn.commit(); conn.close()
        # Admin edits reseller clearing the expiry field.
        resp = self.client.post_form(
            "/admin/resellers/%s/edit" % rid, {
                "username": "shop1", "password": "",
                "name": "shop1", "brand_name": "shop1",
                "max_users": "10", "traffic_cap_gb": "100",
                "expires_at_input": "",
                "allowed_plans": ["gaming"],
                "node_mode": "own", "node_ids": []})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        wallet = self.db(
            "SELECT * FROM reseller_wallets WHERE reseller_id=?",
            (rid,))[0]
        # The previous trial end survives the cleared field:
        # no unlimited free trial was created.
        self.assertEqual(wallet["trial_ends_at"], now + 86400)
        self.clock[0] += 30 * 86400
        conn = self.conn()
        wallet2 = master.bill_reseller_wallet(
            conn, rid, self.clock[0])
        conn.commit(); conn.close()
        self.assertEqual(wallet2["billing_mode"], "payg")


class UpdateCheckTest(HostBase):
    """6: failed fetch is honest, checked_at/cache untouched."""

    def test_failed_fetch(self):
        conn = self.conn()
        master.set_setting(conn, "panel_update_latest", json.dumps({
            "version": "9.9.9", "zip_url": "https://x/z.zip",
            "sha256": "a" * 64}))
        master.set_setting(conn, "panel_update_checked_at", NOW - 10)
        conn.commit()
        with mock.patch.object(master, "fetch_panel_update",
                               return_value=None):
            status = master.panel_update_status(
                self.panel, conn, force=True)
        self.assertTrue(status["check_failed"])
        self.assertEqual(status["checked_at"], NOW - 10)
        self.assertEqual(status["version"], "9.9.9")  # cache kept
        self.assertEqual(
            master.get_setting(conn, "panel_update_checked_at"),
            str(NOW - 10))
        conn.close()
        # Page head does not claim up-to-date when no cache.
        self.execute(
            "UPDATE settings SET value='' WHERE "
            "key='panel_update_latest'")
        with mock.patch.object(master, "fetch_panel_update",
                               return_value=None):
            resp = self.client.post_form("/admin/update",
                                         {"action": "check"})
        self.assertNotIn("پنل به‌روز است", resp["body"])
        self.assertNotIn("Panel is up to date", resp["body"])
        self.assertIn("check failed", resp["body"].lower())


class BrandLeakTest(HostBase):
    """7: reseller domain leaks no admin address/brand."""

    def test_wrong_host_on_reseller_domain_neutral(self):
        resp = self.client.request(
            "GET", "/admin/dashboard",
            headers={"Host": "reseller.example.com"})
        self.assertEqual(resp["status"], 403)
        self.assertNotIn("panel.example.com", resp["body"])
        self.assertNotIn("RMD PANEL", resp["body"])
        self.assertIn("/reseller/login", resp["body"])

    def test_reseller_logout_csrf_neutral_title(self):
        resp = self.client.request(
            "POST", "/reseller/logout", form={},
            headers={"Host": "reseller.example.com"})
        self.assertEqual(resp["status"], 403, resp["body"][:200])
        self.assertNotIn("RMD PANEL", resp["body"])


class SubDomainClaimTest(HostBase):
    """8: unverified claim expires and frees the domain."""

    def test_expired_claim_released_for_other(self):
        rid1 = self.make_reseller("shop1")
        rid2 = self.make_reseller("shop2")
        now = self.clock[0]
        self.execute(
            "UPDATE resellers SET sub_domain='shop.example.org',"
            "sub_domain_status='pending',"
            "sub_domain_claimed_at=? WHERE id=?",
            (now - master.SUB_DOMAIN_CLAIM_TTL_SECONDS - 10, rid1))
        conn = self.conn()
        reseller2 = master.get_reseller(conn, rid2)

        class Req:
            lang = "en"
        error = master._apply_sub_domain(
            self.panel, Req(), conn, reseller2,
            "shop.example.org")
        conn.commit(); conn.close()
        self.assertIsNone(error)
        rows = {r["id"]: r for r in self.db(
            "SELECT id,sub_domain,sub_domain_claimed_at "
            "FROM resellers")}
        self.assertIsNone(rows[rid1]["sub_domain"])
        self.assertEqual(rows[rid2]["sub_domain"],
                         "shop.example.org")
        self.assertEqual(rows[rid2]["sub_domain_claimed_at"], now)

    def test_fresh_claim_and_verified_not_released(self):
        rid1 = self.make_reseller("shop1")
        rid2 = self.make_reseller("shop2")
        now = self.clock[0]
        for status, claimed in (
                ("pending", now - 60),
                ("verified",
                 now - master.SUB_DOMAIN_CLAIM_TTL_SECONDS - 10)):
            self.execute(
                "UPDATE resellers SET "
                "sub_domain='shop.example.org',"
                "sub_domain_status=?,sub_domain_claimed_at=? "
                "WHERE id=?", (status, claimed, rid1))
            conn = self.conn()
            error = master._apply_sub_domain(
                self.panel, type("R", (), {"lang": "en"})(), conn,
                master.get_reseller(conn, rid2),
                "shop.example.org")
            conn.rollback(); conn.close()
            self.assertIsNotNone(error, status)


class ExtendTest(HostBase):
    """9+10: extend/days_to_add keep suspension + unlimited."""

    def seed_user(self, expires_at=None, enabled=0):
        now = self.clock[0]
        self.execute(
            "INSERT INTO gateways(id,name,enabled,"
            "approval_status,created_at,updated_at) VALUES"
            "('gw1','GW',1,'approved',?,?)", (now, now))
        self.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,"
            "enabled,plan,created_at,updated_at) VALUES"
            "('node1','gw1','t1','N',1,'gaming',?,?)", (now, now))
        self.execute(
            "INSERT INTO node_users(id,node_id,username,plan,"
            "enabled,expires_at,created_at,updated_at) VALUES"
            "('u1','node1','alice','gaming',?,?,?,?)",
            (enabled, expires_at, now, now))

    def user(self):
        return self.db(
            "SELECT * FROM node_users WHERE id='u1'")[0]

    def renewed_count(self):
        return self.db(
            "SELECT COUNT(*) AS c FROM webhook_deliveries "
            "WHERE event='client.renewed'")[0]["c"] \
            if self.db("SELECT name FROM sqlite_master WHERE "
                       "type='table' AND "
                       "name='webhook_deliveries'") else 0

    def test_extend_unlimited_disabled_stays_disabled(self):
        self.seed_user(expires_at=None, enabled=0)
        resp = self.client.post_form(
            "/admin/nodes/users/u1/extend", {})
        self.assertEqual(resp["status"], 302)
        user = self.user()
        self.assertEqual(user["enabled"], 0)
        self.assertIsNone(user["expires_at"])
        self.assertEqual(self.renewed_count(), 0)

    def test_extend_finite_disabled_stays_disabled(self):
        self.seed_user(expires_at=NOW + 86400, enabled=0)
        self.client.post_form("/admin/nodes/users/u1/extend", {})
        user = self.user()
        self.assertEqual(user["enabled"], 0)
        self.assertEqual(user["expires_at"],
                         NOW + 86400 + 30 * 86400)

    def test_days_to_add_unlimited_stays_unlimited(self):
        self.seed_user(expires_at=None, enabled=1)
        resp = self.api("PUT", "/api/v1/clients/u1",
                        {"days_to_add": 30})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        self.assertIsNone(self.user()["expires_at"])
        self.assertEqual(self.renewed_count(), 0)

    def test_days_to_add_finite_extends(self):
        self.seed_user(expires_at=NOW + 86400, enabled=1)
        resp = self.api("PUT", "/api/v1/clients/u1",
                        {"days_to_add": 10})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        self.assertEqual(self.user()["expires_at"],
                         NOW + 11 * 86400)


class BotNumericTest(HostBase):
    """11: -500 / 1.5 / 1e9 are errors, never mangled."""

    def post_offer(self, price):
        return self.client.post_form("/admin/bot", {
            "offer_count": "1", "offer_0_id": "o1",
            "offer_0_plans": ["gaming"],
            "offer_0_price": price, "offer_0_months": "1",
            "offer_0_days": "0", "offer_0_max_clients": "1",
            "offer_0_volume_gb": "10", "offer_0_enabled": "1"})

    def test_mangled_numbers_rejected(self):
        for bad in ("-500", "1.5", "1e9", "10x"):
            with self.subTest(price=bad):
                resp = self.post_offer(bad)
                self.assertEqual(resp["status"], 400,
                                 resp["body"][:200])

    def test_grouped_and_persian_digits_ok(self):
        resp = self.post_offer("۵۰٬۰۰۰")
        self.assertIn(resp["status"], (302, 200),
                      resp["body"][:200])
        self.assertNotEqual(resp["status"], 400)


class ApiKeyWebhookTest(HostBase):
    """12+13+15: expired key enable, port range, false success."""

    def test_enable_expired_key_rejected(self):
        conn = self.conn()
        row, _raw = master.create_api_key(
            conn, "k", ["read"], expires_at=NOW + 3600, now=NOW)
        conn.commit(); conn.close()
        self.clock[0] = NOW + 7200
        resp = self.api("PUT", "/api/v1/api-keys/" + row["id"],
                        {"enabled": True})
        self.assertEqual(resp["status"], 400, resp["body"][:300])
        # Fresh future expiry enables fine.
        resp = self.api("PUT", "/api/v1/api-keys/" + row["id"],
                        {"enabled": True,
                         "expires_at": NOW + 99999})
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        # Null expiry (never) also enables.
        self.execute(
            "UPDATE api_keys SET expires_at=? WHERE id=?",
            (NOW, row["id"]))
        resp = self.api("PUT", "/api/v1/api-keys/" + row["id"],
                        {"enabled": True, "expires_at": None})
        self.assertEqual(resp["status"], 200, resp["body"][:300])

    def test_webhook_port_range(self):
        for url in ("https://example.com:0/hook",
                    "https://example.com:65536/hook",
                    "https://example.com:99999/hook"):
            ok, _err = master.valid_webhook_url(url)
            self.assertFalse(ok, url)
        ok, _err = master.valid_webhook_url(
            "https://example.com:8443/hook")
        self.assertTrue(ok)

    def test_revoke_missing_key_404(self):
        resp = self.client.post_form("/admin/advanced/api-keys", {
            "current_password": ADMIN_PASSWORD,
            "action": "revoke", "key_id": "no-such-key"})
        self.assertEqual(resp["status"], 404, resp["body"][:200])

    def test_snapshot_delete_failure_honest(self):
        snap_dir = master._snapshot_dir(self.panel)
        os.makedirs(snap_dir, exist_ok=True)
        name = "pre-restore-test15.json.enc"
        path = os.path.join(snap_dir, name)
        with open(path, "wb") as fh:
            fh.write(b"x")
        with mock.patch.object(
                master.os, "remove",
                side_effect=PermissionError("denied")):
            resp = self.client.post_form(
                "/admin/backup/snapshot/%s/delete" % name,
                {})
        # Route shape may differ; fall back to direct handler.
        if resp["status"] == 404:
            class Req:
                lang = "en"
                form = {}
            conn = self.conn()
            resp = master.handle_backup_snapshot_action(
                self.panel, Req(), conn, name, "delete")
            conn.close()
            self.assertEqual(resp[0] if isinstance(resp, tuple)
                             else resp["status"], 500)
        else:
            self.assertEqual(resp["status"], 500,
                             resp["body"][:200])
        self.assertTrue(os.path.exists(path))
        os.remove(path)


class PrevSecretTest(HostBase):
    """14: previous webhook secret TTL."""

    def test_helper_window(self):
        prev = hashlib.sha256(b"old").hexdigest()
        ok, stamp, clear = master._prev_webhook_secret_ok(
            NOW, prev, prev, None, "")
        self.assertTrue(ok)
        self.assertEqual(
            stamp, NOW + master.PREV_WEBHOOK_SECRET_TTL_SECONDS)
        ok, _s, clear = master._prev_webhook_secret_ok(
            stamp + 1, prev, prev, stamp, prev)
        self.assertFalse(ok)
        self.assertTrue(clear)
        ok, _s, _c = master._prev_webhook_secret_ok(
            NOW, prev, prev, NOW + 60, prev)
        self.assertTrue(ok)

    def test_main_handler_rejects_expired_prev(self):
        conn = self.conn()
        master.set_setting(conn, "bot_enabled", "1")
        # Token present but transport unused: auth fails first.
        master.set_setting(
            conn, "bot_token_enc",
            master.encrypt_secret(self.panel, "123:abc"))
        prev = hashlib.sha256(b"old-secret").hexdigest()
        master.set_setting(
            conn, "bot_webhook_secret_hash",
            hashlib.sha256(b"new-secret").hexdigest())
        master.set_setting(
            conn, "bot_webhook_secret_hash_prev", prev)
        master.set_setting(
            conn, "bot_webhook_secret_hash_prev_expires_at",
            NOW - 10)
        master.set_setting(
            conn, "bot_webhook_secret_hash_prev_expiry_hash", prev)
        conn.commit(); conn.close()
        resp = self.client.request(
            "POST", "/telegram/webhook", json_body={},
            headers={"X-Telegram-Bot-Api-Secret-Token":
                     "old-secret"})
        self.assertEqual(resp["status"], 403, resp["body"][:200])
        # Cleared after expiry.
        conn = self.conn()
        self.assertEqual(master.get_setting(
            conn, "bot_webhook_secret_hash_prev"), "")
        conn.close()


class MiniBase(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name,
                    getattr(_DNS_BASE[0], name).__get__(self))
        _DNS_BASE[0].setUp(self)
        self.enable_main_sales()
        self.offer_id = self.add_offer("main", price=100000)
        conn = self.conn()
        config = {"zarinpal": {"enabled": True,
                               "merchant_id": "m1"}}
        master.set_setting(
            conn, "dns_sales_gateways_enc",
            dns_sales.dump_gateway_config(self.panel_app, config))
        conn.commit(); conn.close()
        self.mint_calls = []

        def fake(*args, **kwargs):
            self.mint_calls.append(args)
            n = len(self.mint_calls)
            return 200, {"data": {
                "authority": "A%d" % n, "code": 100}}
        self.panel_app.cfg["gateway_http"] = fake
        self.client.app.panel_app.cfg["gateway_http"] = fake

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

    def pending_order(self, user_id=111):
        conn = self.conn()
        offer = dns_sales.get_offer(conn, self.offer_id)
        order = dns_sales.create_order(
            conn, "main", offer, user_id, "buyer",
            payment_method="gateway:zarinpal", now=self.clock[0])
        conn.commit(); conn.close()
        return order


class ContinuePaymentTest(MiniBase):
    """2: concurrent continue-payment = one link."""

    def test_duplicate_gets_same_link_one_mint(self):
        order = self.pending_order()
        headers = self.mini_session(111)
        results = []

        def call(key):
            resp = self.client.post_json(
                "/miniapp/api/orders/continue-payment?scope=main",
                {"order_id": order["id"],
                 "idempotency_key": key}, headers=headers)
            results.append(resp)

        threads = [threading.Thread(target=call, args=(k,))
                   for k in ("dup-a", "dup-b")]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        self.assertEqual(len(results), 2)
        urls = []
        for resp in results:
            self.assertEqual(resp["status"], 200, resp["body"])
            urls.append(json.loads(resp["body"])["payment_url"])
        self.assertEqual(urls[0], urls[1])
        self.assertEqual(len(self.mint_calls), 1)
        body = json.loads(results[0]["body"])
        self.assertNotIn("دیگر معتبر نیست", body["message"])
        # Sequential duplicate inside the window: same link.
        resp = self.client.post_json(
            "/miniapp/api/orders/continue-payment?scope=main",
            {"order_id": order["id"],
             "idempotency_key": "dup-c"}, headers=headers)
        self.assertEqual(
            json.loads(resp["body"])["payment_url"], urls[0])
        self.assertEqual(len(self.mint_calls), 1)
        self.assertIn("orders/continue-payment",
                      miniapp.IDEMPOTENT_ACTIONS)


class PayStatusGuardTest(MiniBase):
    """3: _pay does not hand a link for a dead order."""

    def test_source_guard_and_rejected_order(self):
        src = source("miniapp.py")
        block = src[src.index("if base.startswith(\"gateway:\")"):]
        block = block[:block.index(
            "raise MiniAppError(\"روش پرداخت معتبر نیست.\")")]
        self.assertIn("status IN", block)
        self.assertIn("cur.rowcount != 1", block)


class PanelChargeCapTest(MiniBase):
    """4: panel/charge max_charge + wallet cap pre-check."""

    def setup_panel(self, balance_toman=0):
        # Buyer 111 owns a panel (reseller row linked by tg id).
        rid = self.make_reseller(username="panelowner")
        conn = self.conn()
        conn.execute(
            "UPDATE resellers SET telegram_user_id='111' "
            "WHERE id=?", (rid,))
        master.ensure_reseller_wallet(
            conn, rid, mode="payg", now=self.clock[0])
        conn.execute(
            "UPDATE reseller_wallets SET billing_mode='payg',"
            "balance_micro=? WHERE reseller_id=?",
            (balance_toman * master.MICRO, rid))
        conn.commit(); conn.close()
        return rid

    def charge(self, headers, amount, key):
        return self.client.post_json(
            "/miniapp/api/panel/charge?scope=main",
            {"amount": amount, "method": "gateway:zarinpal",
             "idempotency_key": key}, headers=headers)

    def test_max_charge_rejected(self):
        self.setup_panel()
        headers = self.mini_session(111)
        resp = self.charge(headers, 100000001, "cap-1")
        self.assertEqual(resp["status"], 400, resp["body"])
        self.assertEqual(self.mint_calls, [])

    def test_wallet_cap_rejected_before_payment(self):
        self.setup_panel(
            balance_toman=master.MAX_WALLET_AMOUNT_TOMAN - 5000)
        headers = self.mini_session(111)
        resp = self.charge(headers, 10000, "cap-2")
        self.assertEqual(resp["status"], 400, resp["body"])
        self.assertEqual(self.mint_calls, [])
        orders = self.db(
            "SELECT COUNT(*) AS c FROM sales_orders "
            "WHERE kind='panel_wallet'")
        self.assertEqual(orders[0]["c"], 0)


class MiniUiSourceTest(unittest.TestCase):
    """16+17+18: UI contracts in source."""

    def test_accent_text_derived(self):
        src = source("miniapp.py")
        self.assertIn("function readableAccent", src)
        self.assertIn('"--accent-text"', src)
        self.assertIn(".price{color:var(--accent-text", src)
        self.assertIn("nav button.active{background:#0d2129;"
                      "color:var(--accent-text", src)
        self.assertIn("outline:2px solid var(--accent-text", src)
        self.assertIn("a{color:var(--accent-text", src)
        self.assertNotIn("color:var(--accent,", src)

    def test_lifetime_and_no_ip_delete_aria(self):
        src = source("miniapp.py")
        subs = src[src.index("function vSubs"):]
        subs = subs[:subs.index("function vWallet")]
        self.assertIn("s.expires_at?", subs)
        self.assertIn("aria-label", subs)
        # No buyer delete/reset IP control; auto-replace note.
        self.assertNotIn("deleteIpAria", subs)
        self.assertNotIn("confirmResetIp", src)
        self.assertIn('t("ipReplaceNote")', subs)
        # Server guards too.
        self.assertIn("اشتراک مادام‌العمر تمدید خودکار ندارد", src)
        self.assertIn("از اینجا IP حذف نمی‌شود", src)

    def test_offer_editor_focus_reduced_motion(self):
        src = source("app.py")
        self.assertIn("prefers-reduced-motion", src)
        self.assertIn("focusCard(clone)", src)
        self.assertIn("focusCard(node)", src)
        self.assertIn("errNumber", src)
        editor = src[src.index("_OFFER_EDITOR_JS"):]
        editor = editor[:editor.index("def offers_editor_html")]
        self.assertNotIn('behavior:"smooth"', editor)


if __name__ == "__main__":
    unittest.main()
