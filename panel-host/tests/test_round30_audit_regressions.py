# -*- coding: utf-8 -*-
"""Round 30 audit fixes (host side).

1. REST scope check was substring-based: a wallet:write key
   reached reseller/order CRUD through ids containing
   "wallet". Only exact wallet-operation routes are wallet
   scope now.
2. Portable import accepted negative/unbounded caps,
   balances and usage, and an unvalidated guide_doh_url;
   central restore accepted a negative traffic_cap_bytes.
3. Mini-app bootstrap scrubbed only rules/faq/welcome/
   support; brand, offers, texts, education, departments,
   order titles and ticket text went out raw.
4. A panel-renewal order naming another buyer's panel was
   created and paid, then refused at delivery. Ownership is
   checked at order creation now.
5. API client renew and bulk_extend_dns pushed expiry past
   the reseller panel term; the term cap applies now.
"""
import copy
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import test_dns_sales  # noqa: E402
from test_miniapp import init_data  # noqa: E402

NOW = 1_800_000_000
DIRTY = "panel.example.com"  # scrubbed to اشتراک


class Round30Base(unittest.TestCase):
    # Borrow DnsSalesTest's harness without re-running its
    # own test methods under every class here.
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name,
                    getattr(test_dns_sales.DnsSalesTest, name).__get__(self))
        test_dns_sales.DnsSalesTest.setUp(self)


class RestScopeTest(unittest.TestCase):
    def test_wallet_substring_no_longer_grants_scope(self):
        cases = {
            ("PUT", "resellers/wallet-1"): "resellers:write",
            ("POST", "orders/wallet/approve"): "orders:write",
            ("POST", "tickets/wallet/reply"): "tickets:write",
            ("POST", "nodes/wallet/restart"): "nodes:write",
            ("POST", "resellers/r1/walletx"): "resellers:write",
            ("POST", "resellers/r1/wallet/extra"):
                "resellers:write",
            ("PUT", "resellers/r1"): "resellers:write",
            ("POST", "orders/o1/approve"): "orders:write",
            # Exact wallet operations keep wallet:write.
            ("POST", "resellers/r1/wallet"): "wallet:write",
            ("POST", "resellers/r1/wallet/charge"):
                "wallet:write",
            ("POST", "resellers/r1/wallet/adjust"):
                "wallet:write",
            ("POST", "wallet/r1/charge"): "wallet:write",
            ("POST", "wallets/main/123/adjust"): "wallet:write",
        }
        for (method, rest), scope in cases.items():
            self.assertEqual(
                master._rest_required_scope(method, rest), scope,
                (method, rest))


class PortableBoundsTest(Round30Base):
    def payload(self):
        rid = "res-res1"
        if not self.db("SELECT id FROM resellers WHERE id=?",
                       (rid,)):
            rid = self.make_reseller()
        conn = self.conn()
        master.ensure_reseller_wallet(
            conn, rid, mode="manual", now=NOW)
        conn.commit()
        payload, _skipped = master.build_portable_payload(
            self.panel_app, conn)
        conn.close()
        payload.pop("host_backup", None)
        return payload

    def assert_rejected(self, payload):
        conn = self.conn()
        try:
            with self.assertRaises(ValueError):
                master.restore_portable_payload(
                    self.panel_app, conn, payload)
        finally:
            conn.rollback()
            conn.close()

    def test_valid_payload_restores(self):
        conn = self.conn()
        counts = master.restore_portable_payload(
            self.panel_app, conn, self.payload())
        conn.commit()
        conn.close()
        self.assertEqual(counts["resellers"], 1)

    def test_negative_and_unbounded_rejected(self):
        mutations = [
            ("resellers", "traffic_cap_bytes", -1),
            ("resellers", "traffic_cap_bytes", 10 ** 30),
            ("resellers", "max_users", -1),
            ("resellers", "max_users", 1000001),
            ("resellers", "bot_referral_percent", 101),
            ("resellers", "expires_at", -5),
            ("reseller_wallets", "balance_micro", -1),
            ("reseller_wallets", "balance_micro", 10 ** 30),
            ("reseller_wallets", "manual_traffic_used_bytes",
             -1),
            ("gateways", "usage_bytes", -1),
            ("logical_nodes", "usage_bytes", -1),
        ]
        for section, field, value in mutations:
            payload = self.payload()
            self.assertTrue(payload[section], section)
            payload[section][0][field] = value
            with self.subTest(section=section, field=field,
                              value=value):
                self.assert_rejected(payload)

    def test_guide_doh_url_validated(self):
        for bad in ("http://dns.example.net/dns-query",
                    "https://cloudflare-dns.com/dns-query",
                    "https://user:pass@dns.example.net/dns-query",
                    "not a url", "javascript:alert(1)"):
            payload = self.payload()
            payload["gateways"][0]["guide_doh_url"] = bad
            with self.subTest(url=bad):
                self.assert_rejected(payload)
        payload = self.payload()
        payload["gateways"][0]["guide_doh_url"] = \
            "https://dns.example.net/dns-query"
        conn = self.conn()
        master.restore_portable_payload(
            self.panel_app, conn, payload)
        conn.commit()
        gw = master.get_gateway(conn, "gw1")
        self.assertEqual(gw["guide_doh_url"],
                         "https://dns.example.net/dns-query")
        conn.close()

    def test_central_restore_negative_traffic_cap(self):
        rid = self.make_reseller()
        conn = self.conn()
        data = master.build_central_backup(self.panel_app, conn)
        for table in ("resellers", "sales_offers",
                      "node_users"):
            bad = copy.deepcopy(data)
            if not bad.get(table):
                bad[table] = [dict(bad["resellers"][0])]
            bad[table][0]["traffic_cap_bytes"] = -1
            with self.subTest(table=table):
                with self.assertRaises(ValueError):
                    master.restore_central_backup(
                        self.panel_app, conn, bad)
                conn.rollback()
        # The untouched backup still restores.
        master.restore_central_backup(self.panel_app, conn, data)
        conn.commit()
        conn.close()
        self.assertIsNotNone(self.db(
            "SELECT id FROM resellers WHERE id=?", (rid,)))


class MiniAppScrubTest(Round30Base):
    def test_bootstrap_scrubs_buyer_texts(self):
        self.enable_main_sales()
        offer_id = self.add_offer("main")
        conn = self.conn()
        master.set_setting(conn, "sub_portal_title",
                           "Brand " + DIRTY)
        master.set_setting(conn, "dns_sales_card_holder",
                           "Holder " + DIRTY)
        conn.execute(
            "UPDATE sales_offers SET title_fa=? WHERE id=?",
            ("Offer " + DIRTY, offer_id))
        dns_sales.update_bot_config(conn, "main", {
            "custom_texts": {"buy_intro": "Intro " + DIRTY},
            "education": [{"title": "Edu " + DIRTY,
                           "body": "Body " + DIRTY}],
            "education_customized": True,
            "ticket_departments": ["Dept " + DIRTY],
            "trust_channel": {
                "enabled": True, "show_button": True,
                "chat": "@trustchan",
                "title": "Trust " + DIRTY,
                "link": "https://t.me/trustchan"},
        }, now=NOW)
        offer = dns_sales.get_offer(conn, offer_id)
        dns_sales.create_order(
            conn, "main", offer, 111, "buyer", now=NOW)
        dns_sales.create_support_ticket(
            conn, "main", 111, "buyer", "Ticket " + DIRTY,
            department="Dept " + DIRTY, now=NOW)
        conn.commit()
        conn.close()

        resp = self.client.post_json("/miniapp/api/auth", {
            "scope": "main",
            "init_data": init_data("123:main-token", 111,
                                   clock=self.clock[0])})
        self.assertEqual(resp["status"], 200, resp["body"])
        body = json.loads(resp["body"])
        headers = {"Authorization": "Bearer " + body["session"],
                   "X-CSRF-Token": body["csrf"]}

        def api(action, payload=None):
            path = "/miniapp/api/%s?scope=main" % action
            if payload is None:
                return self.client.request(
                    "GET", path, headers=headers)
            payload = dict(payload,
                           idempotency_key="scrub-" + action)
            return self.client.post_json(
                path, payload, headers=headers)

        # Rules gate: brand is scrubbed before acceptance too.
        data = json.loads(api("bootstrap")["body"])
        self.assertNotIn(DIRTY, data["brand"])
        self.assertEqual(api("rules/accept", {})["status"], 200)
        data = json.loads(api("bootstrap")["body"])
        self.assertNotIn(DIRTY, data["brand"])
        self.assertNotIn(DIRTY, data["offers"][0]["title"])
        self.assertNotIn(DIRTY, data["offers"][0]["summary"])
        self.assertNotIn(DIRTY, data["texts"]["buy_intro"])
        self.assertNotIn(DIRTY, data["education"][0]["title"])
        self.assertNotIn(DIRTY, data["education"][0]["body"])
        self.assertNotIn(DIRTY, data["ticket_departments"][0])
        self.assertNotIn(DIRTY, data["orders"][0]["title"])
        self.assertNotIn(DIRTY, data["tickets"][0]["text"])
        self.assertNotIn(DIRTY, data["tickets"][0]["department"])
        self.assertNotIn(DIRTY, data["card"]["holder"])
        self.assertNotIn(DIRTY, data["trust_channel"]["title"])
        # The scrubbed department still selects its department.
        resp = api("ticket", {
            "text": "second ticket text",
            "department": data["ticket_departments"][0]})
        self.assertEqual(resp["status"], 200, resp["body"])
        rows = self.db(
            "SELECT department FROM sales_tickets "
            "ORDER BY created_at, rowid")
        self.assertEqual(rows[-1]["department"],
                         "Dept " + DIRTY)


class RenewOwnershipTest(Round30Base):
    def test_foreign_panel_renewal_order_never_created(self):
        self.enable_main_sales()
        offer_id = self.add_offer("main", kind="reseller",
                                  max_users=5)
        rid = self.make_reseller()
        conn = self.conn()
        conn.execute(
            "UPDATE resellers SET telegram_user_id='222' "
            "WHERE id=?", (rid,))
        conn.commit()
        offer = dns_sales.get_offer(conn, offer_id)
        # Another buyer's panel id: refused at creation.
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.create_order(
                conn, "main", offer, 111, "buyer",
                renew_reseller_id=rid, now=NOW)
        conn.rollback()
        # A missing panel id: also refused, not silently
        # treated as a new-panel purchase.
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.create_order(
                conn, "main", offer, 111, "buyer",
                renew_reseller_id="no-such-panel", now=NOW)
        conn.rollback()
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM sales_orders")
            .fetchone()[0], 0)
        # The owner renewing their own panel still works.
        order = dns_sales.create_order(
            conn, "main", offer, 222, "owner",
            renew_reseller_id=rid, now=NOW)
        conn.commit()
        self.assertEqual(order["renew_reseller_id"], rid)
        conn.close()


class TermCapTest(Round30Base):
    def seed(self, term_end, user_expires):
        rid = self.make_reseller()
        conn = self.conn()
        conn.execute(
            "UPDATE resellers SET panel_offer_expires_at=? "
            "WHERE id=?", (term_end, rid))
        master.ensure_reseller_wallet(
            conn, rid, mode="manual", now=NOW)
        conn.execute(
            "INSERT INTO node_users(id,node_id,username,"
            "reseller_id,expires_at,enabled,created_at,"
            "updated_at) VALUES('u1','node1','buyer1',?,?,1,"
            "?,?)", (rid, user_expires, NOW, NOW))
        conn.commit()
        conn.close()
        return rid

    def expiry(self):
        return self.db(
            "SELECT expires_at FROM node_users WHERE id='u1'"
        )[0]["expires_at"]

    def test_bulk_extend_capped_at_term(self):
        rid = self.seed(NOW + 5 * 86400, NOW + 86400)
        conn = self.conn()
        count = dns_sales.bulk_extend_dns(
            conn, rid, 30, now=NOW)
        conn.commit()
        conn.close()
        self.assertEqual(count, 1)
        self.assertEqual(self.expiry(), NOW + 5 * 86400)

    def test_bulk_extend_lifetime_capped_at_term(self):
        rid = self.seed(NOW + 5 * 86400, None)
        conn = self.conn()
        dns_sales.bulk_extend_dns(conn, rid, 30, now=NOW)
        conn.commit()
        conn.close()
        self.assertEqual(self.expiry(), NOW + 5 * 86400)

    def test_bulk_extend_term_ended_refused(self):
        rid = self.seed(NOW - 86400, NOW + 86400)
        conn = self.conn()
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.bulk_extend_dns(conn, rid, 30, now=NOW)
        conn.rollback()
        conn.close()
        self.assertEqual(self.expiry(), NOW + 86400)

    def test_api_renew_capped_at_term(self):
        self.seed(NOW + 5 * 86400, NOW + 86400)
        conn = self.conn()
        _row, raw = master.create_api_key(
            conn, "k", ["clients:write"], now=NOW)
        conn.commit()
        conn.close()
        resp = self.client.post_json(
            "/api/v1/clients/u1/renew", {"days": 30},
            headers={"Authorization": "Bearer " + raw})
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertEqual(self.expiry(), NOW + 5 * 86400)

    def test_api_renew_term_ended_refused(self):
        self.seed(NOW - 86400, NOW + 86400)
        conn = self.conn()
        _row, raw = master.create_api_key(
            conn, "k", ["clients:write"], now=NOW)
        conn.commit()
        conn.close()
        resp = self.client.post_json(
            "/api/v1/clients/u1/renew", {"days": 30},
            headers={"Authorization": "Bearer " + raw})
        self.assertEqual(resp["status"], 400, resp["body"])
        self.assertEqual(self.expiry(), NOW + 86400)


if __name__ == "__main__":
    unittest.main()
