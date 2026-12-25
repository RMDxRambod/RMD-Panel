# -*- coding: utf-8 -*-
"""Round-16 audit regressions (host panel only).

Manual/PAYG term enforcement across the node config cache,
usage reset, PAYG billing horizon, reseller shop sellability,
panel sales cap vs renewal, free-trial cap, admin-disabled
panels, reseller user extend, admin model conversion, bulk
wallet charge, manual edit-form duration, manual wallet page
and exact traffic-cap round-trips.
"""

import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import test_dns_sales as _ds  # noqa: E402
import test_panel_manual_models as _mm  # noqa: E402

cb = _ds.cb
from test_panel_host import Client  # noqa: E402

GB = 1024 ** 3


class Round16Test(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name,
                    getattr(_ds.DnsSalesTest, name).__get__(self))
        for name in ("req", "create_panel", "wallet", "add_user",
                     "set_usage", "active", "check_err",
                     "manual_offer"):
            setattr(self, name,
                    getattr(_mm.ManualModelsTest, name).__get__(self))
        _ds.DnsSalesTest.setUp(self)

    # helpers ------------------------------------------------------
    def reseller_row(self, rid):
        return self.db(
            "SELECT * FROM resellers WHERE id=?", (rid,))[0]

    def sql(self, statement, params=()):
        conn = self.conn()
        conn.execute(statement, params)
        conn.commit()
        conn.close()

    def panel_offer(self, price=300000):
        conn = self.conn()
        values, error = dns_sales.parse_offer_form({
            "title_fa": "دستی", "price": str(price),
            "duration_months": "1", "duration_days": "0",
            "enabled": "1", "allowed_plans": "gaming",
            "billing_mode": "manual", "billing_mode_ui": "1",
            "max_users": "10", "max_users_cap_ui": "1",
            "traffic_cap_gb": "100",
            "traffic_cap_gb_cap_ui": "1",
            "sales_capacity": "0",
            "sales_capacity_unlimited": "1",
            "sales_capacity_cap_ui": "1"}, "main", "reseller")
        self.assertIsNone(error)
        offer_id = dns_sales.save_offer(
            conn, values, now=self.clock[0])
        conn.commit()
        offer = dns_sales.get_offer(conn, offer_id)
        conn.close()
        return offer

    def provision_manual(self, telegram_id=222, order_id="ord-r16"):
        conn = self.conn()
        reseller, _u, _p = dns_sales.provision_reseller(
            self.panel_app, conn, self.manual_offer(),
            telegram_id, "buyer", order_id=order_id)
        conn.commit()
        conn.close()
        return reseller["id"]

    def gateway_config(self, now, known_hash=""):
        conn = self.conn()
        try:
            gateway = master.get_gateway(conn, "gw1")
            return master.gateway_config(
                conn, gateway, now=now, app=self.panel_app,
                known_hash=known_hash)
        finally:
            conn.close()

    # 1: parse_node_user_form billing_mode -------------------------
    def test_parse_node_user_form_billing_mode(self):
        base = {"username": "u1", "plan": "gaming",
                "traffic_cap_gb": "5", "traffic_cap_gb_cap_ui": "1",
                "max_clients": "1"}
        # No billing_mode at all (the old NameError crash).
        values, error = master.parse_node_user_form(
            self.req(dict(base)))
        self.assertIsNone(error)
        self.assertEqual(values["traffic_cap_bytes"], 5 * GB)
        values, error = master.parse_node_user_form(
            self.req(dict(base, billing_mode="payg")))
        self.assertIsNone(error)
        self.assertEqual(values["traffic_cap_bytes"], 0)
        values, error = master.parse_node_user_form(
            self.req(dict(base, billing_mode="manual")))
        self.assertIsNone(error)
        self.assertEqual(values["traffic_cap_bytes"], 5 * GB)

    # 2: config cache vs manual term/volume ------------------------
    def test_config_cache_manual_term_end(self):
        rid = self.create_panel("cacheterm", "manual")
        self.add_user(rid, "ct1")
        end = self.clock[0] + 3600
        self.sql("UPDATE resellers SET panel_offer_expires_at=? "
                 "WHERE id=?", (end, rid))
        first = self.gateway_config(self.clock[0])
        self.assertFalse(first["config_unchanged"])
        again = self.gateway_config(
            end - 60, known_hash=first["config_hash"])
        self.assertTrue(again["config_unchanged"])
        # At/after the manual term end the cache must not answer
        # "unchanged" (it served up to ~24h past the term).
        after = self.gateway_config(
            end + 60, known_hash=first["config_hash"])
        self.assertFalse(after["config_unchanged"])
        users = [u for u in after["users"]
                 if u["reseller_id"] == rid]
        self.assertTrue(users)
        self.assertFalse(users[0]["effective_enabled"])

    def test_config_cache_manual_volume(self):
        rid = self.create_panel(
            "cachevol", "manual", traffic_cap_gb="1",
            traffic_cap_gb_unlimited="")
        uid = self.add_user(rid, "cv1")
        first = self.gateway_config(self.clock[0])
        # Ordinary traffic below the cap still hits the cache.
        self.set_usage(uid, GB // 2)
        again = self.gateway_config(
            self.clock[0] + 60, known_hash=first["config_hash"])
        self.assertTrue(again["config_unchanged"])
        # Unsynced usage reaching the cap flips the config at
        # once, not at cache expiry.
        self.set_usage(uid, GB)
        after = self.gateway_config(
            self.clock[0] + 120, known_hash=first["config_hash"])
        self.assertFalse(after["config_unchanged"])
        users = [u for u in after["users"]
                 if u["reseller_id"] == rid]
        self.assertFalse(users[0]["effective_enabled"])

    # 3: reset before sync -----------------------------------------
    def test_reset_usage_syncs_manual_first(self):
        rid = self.create_panel(
            "resetvol", "manual", traffic_cap_gb="1",
            traffic_cap_gb_unlimited="")
        uid = self.add_user(rid, "rv1")
        self.set_usage(uid, GB // 2)
        self.assertTrue(self.active(rid))  # syncs 0.5 GB
        self.set_usage(uid, GB)  # unsynced delta
        conn = self.conn()
        user = master.get_node_user(conn, uid)
        master.reset_node_user_usage(conn, user, self.clock[0])
        conn.commit()
        conn.close()
        # The pre-reset bytes stayed counted: cap is spent.
        self.assertEqual(
            self.wallet(rid)["manual_traffic_used_bytes"], GB)
        self.assertFalse(self.active(rid))
        self.assertEqual(self.db(
            "SELECT usage_bytes FROM node_users WHERE id=?",
            (uid,))[0]["usage_bytes"], 0)

    # 4: PAYG billing stops at product term end --------------------
    def test_payg_billing_stops_at_term_end(self):
        rid = self.create_panel("paygterm", "payg")
        end = self.clock[0] + 3600
        self.sql("UPDATE resellers SET panel_offer_expires_at=? "
                 "WHERE id=?", (end, rid))
        conn = self.conn()
        wallet = master.bill_reseller_wallet(
            conn, rid, end + 7200)
        conn.commit()
        conn.close()
        # Only the one in-term hour of the fixed fee (70/h).
        self.assertEqual(
            wallet["balance_micro"],
            (200000 - 70) * master.MICRO)
        self.assertTrue(wallet["suspended"])
        conn = self.conn()
        wallet = master.bill_reseller_wallet(
            conn, rid, end + 30 * 86400)
        conn.commit()
        conn.close()
        self.assertEqual(
            wallet["balance_micro"],
            (200000 - 70) * master.MICRO)

    # 5: reseller shop stops selling when panel exhausted ----------
    def test_reseller_shop_not_sellable_when_manual_over(self):
        rid = self.create_panel(
            "shopmanual", "manual", traffic_cap_gb="1",
            traffic_cap_gb_unlimited="")
        self.enable_reseller_bot(rid)
        offer_id = self.add_offer(rid)
        conn = self.conn()
        offer = dns_sales.get_offer(conn, offer_id)
        self.assertTrue(dns_sales.offer_sellable(
            conn, rid, offer, now=self.clock[0]))
        conn.close()
        # Volume spent (unsynced) -> not sellable, no order taken.
        uid = self.add_user(rid, "shop1")
        self.set_usage(uid, GB)
        conn = self.conn()
        offer = dns_sales.get_offer(conn, offer_id)
        self.assertFalse(dns_sales.offer_sellable(
            conn, rid, offer, now=self.clock[0]))
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.create_order(
                conn, rid, offer, 555, "buyer",
                now=self.clock[0])
        conn.rollback()
        conn.close()
        # Term over -> also not sellable.
        self.set_usage(uid, 0)
        self.sql("UPDATE resellers SET panel_offer_expires_at=? "
                 "WHERE id=?", (self.clock[0] - 60, rid))
        conn = self.conn()
        offer = dns_sales.get_offer(conn, offer_id)
        self.assertFalse(dns_sales.offer_sellable(
            conn, rid, offer, now=self.clock[0]))
        conn.close()
        self.assertEqual(self.db("SELECT * FROM sales_orders"), [])

    # 6: sales cap does not block renewal --------------------------
    def test_sales_cap_allows_renewal_of_existing_panel(self):
        rid = self.provision_manual(222)
        offer = self.panel_offer()
        conn = self.conn()
        master.set_setting(conn, "dns_sales_panel_sales_cap", "1")
        conn.commit()
        self.assertTrue(dns_sales.panel_sales_cap_reached(conn))
        self.assertTrue(dns_sales.offer_sellable(
            conn, "main", offer, telegram_user_id=222,
            now=self.clock[0]))
        self.assertFalse(dns_sales.offer_sellable(
            conn, "main", offer, telegram_user_id=999,
            now=self.clock[0]))
        order = dns_sales.create_order(
            conn, "main", offer, 222, "buyer",
            renew_reseller_id=rid, now=self.clock[0])
        self.assertEqual(order["status"], "pending")
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.create_order(
                conn, "main", offer, 999, "newbuyer",
                now=self.clock[0])
        conn.rollback()
        conn.close()

    # 7: free panel trial obeys the sales cap ----------------------
    def test_panel_trial_blocked_by_sales_cap(self):
        self.enable_main_sales()
        self.make_reseller("existing1")
        conn = self.conn()
        master.set_setting(conn, "dns_sales_panel_sales_cap", "1")
        master.set_setting(conn, "dns_sales_panel_trial_days", "1")
        conn.commit()
        conn.close()
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        bot.process_update(cb(555, "ds:rules:accept"))
        bot.process_update(cb(555, "ds:paneltrial"))
        self.assertEqual(len(self.db("SELECT * FROM resellers")), 1)
        self.assertEqual(self.db(
            "SELECT * FROM dns_trial_claims "
            "WHERE scope='main-panel'"), [])
        self.assertTrue(any(
            "سقف فروش پنل" in t for t in self.sent_texts()))

    # 8: admin-disabled panel is not re-enabled by purchase --------
    def test_disabled_panel_purchase_refused(self):
        rid = self.provision_manual(222)
        end_before = self.reseller_row(rid)[
            "panel_offer_expires_at"]
        self.sql("UPDATE resellers SET enabled=0 WHERE id=?",
                 (rid,))
        offer = self.panel_offer()
        conn = self.conn()
        self.assertFalse(dns_sales.offer_sellable(
            conn, "main", offer, telegram_user_id=222,
            now=self.clock[0]))
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.create_order(
                conn, "main", offer, 222, "buyer",
                renew_reseller_id=rid, now=self.clock[0])
        conn.rollback()
        with self.assertRaises(dns_sales.ProvisionError):
            dns_sales.provision_reseller(
                self.panel_app, conn, self.manual_offer(), 222,
                "buyer", renew_reseller_id=rid,
                order_id="ord-disabled")
        conn.rollback()
        conn.close()
        row = self.reseller_row(rid)
        self.assertEqual(row["enabled"], 0)
        self.assertEqual(row["panel_offer_expires_at"], end_before)

    # 9: reseller extend capped at manual term ---------------------
    def test_reseller_extend_capped_at_manual_term(self):
        rid = self.create_panel("extendmanual", "manual")
        end = self.reseller_row(rid)["panel_offer_expires_at"]
        uid = self.add_user(rid, "ext1")
        self.sql("UPDATE node_users SET expires_at=? WHERE id=?",
                 (end - 86400, uid))
        rc = Client(self.client.app)
        rc.get("/reseller/login")
        resp = rc.post_form("/reseller/login", {
            "username": "extendmanual",
            "password": "password123"})
        self.assertEqual(resp["status"], 302)
        resp = rc.post_form(
            "/reseller/users/%s/extend" % uid, {})
        self.assertEqual(resp["status"], 302)
        self.assertEqual(self.db(
            "SELECT expires_at FROM node_users WHERE id=?",
            (uid,))[0]["expires_at"], end)

    # 10: admin conversion clears the old term ---------------------
    def test_admin_conversion_clears_manual_term(self):
        for mode in ("payg", "trial", "legacy"):
            rid = self.create_panel("conv" + mode, "manual")
            self.assertTrue(self.reseller_row(rid)[
                "panel_offer_expires_at"])
            conn = self.conn()
            existing = master.get_reseller(conn, rid)
            form = {"username": "conv" + mode, "password": "",
                    "billing_mode_ui": "1", "billing_mode": mode,
                    "max_users": "0", "max_users_unlimited": "1",
                    "max_users_cap_ui": "1",
                    "traffic_cap_gb": "0",
                    "traffic_cap_gb_unlimited": "1",
                    "traffic_cap_gb_cap_ui": "1",
                    "manual_duration_days": "",
                    # A trial always has an end (server parity):
                    # conversion to trial supplies the expiry the
                    # form shows; without it the form is rejected
                    # instead of minting an unlimited free trial.
                    "expires_at_input": (
                        "2027-02-01T00:00" if mode == "trial"
                        else ""),
                    "initial_balance": "0"}
            values, error = master.parse_reseller_form(
                self.panel_app, self.req(form), conn,
                existing=existing)
            self.assertIsNone(error, mode)
            master._save_reseller(
                self.panel_app, conn, values, existing=existing)
            conn.commit()
            conn.close()
            self.assertIsNone(self.reseller_row(rid)[
                "panel_offer_expires_at"], mode)
            if mode == "trial":
                self.assertTrue(
                    self.reseller_row(rid)["expires_at"])
            self.assertEqual(
                self.wallet(rid)["billing_mode"], mode)

    # 11: bulk charge survives a manual panel ----------------------
    def test_bulk_charge_with_manual_panel(self):
        manual_rid = self.provision_manual(222, "ord-bulk-m")
        conn = self.conn()
        payg, _u, _p = dns_sales.provision_reseller(
            self.panel_app, conn,
            {"duration_months": 0, "duration_days": 0,
             "allowed_plans": '["gaming"]', "plan": "gaming",
             "max_users": 0, "traffic_cap_bytes": 0,
             "billing_mode": "payg"}, 333, "paygbuyer",
            order_id="ord-bulk-p")
        for uid in ("222", "333", "444"):
            conn.execute(
                "INSERT INTO sales_bot_users(scope,"
                "telegram_user_id,first_seen_at,updated_at) "
                "VALUES('main',?,?,?)",
                (uid, self.clock[0], self.clock[0]))
        conn.commit()
        # Smart: manual owner gets the bot wallet, PAYG owner the
        # panel wallet, plain user the bot wallet. No 500.
        report = dns_sales.bulk_charge_wallets(
            conn, "main", 10000, mode="smart",
            now=self.clock[0], batch_id="r16-smart")
        conn.commit()
        self.assertEqual(
            (report["panel_count"], report["bot_count"]), (1, 2))
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", "222"), 10000)
        self.assertEqual(
            self.wallet(payg["id"])["balance_micro"],
            10000 * master.MICRO)
        # Panel mode: manual is skipped, the rest still charged.
        report = dns_sales.bulk_charge_wallets(
            conn, "main", 5000, mode="panel",
            now=self.clock[0], batch_id="r16-panel")
        conn.commit()
        conn.close()
        self.assertEqual(report["panel_count"], 1)
        self.assertGreaterEqual(report["skipped"], 1)
        self.assertEqual(
            self.wallet(manual_rid)["balance_micro"], 0)

    # 12: manual edit-form duration semantics ----------------------
    def test_manual_edit_duration_form_and_save(self):
        rid = self.create_panel("editmanual", "manual")
        end = self.reseller_row(rid)["panel_offer_expires_at"]
        conn = self.conn()
        html = master._reseller_form_fields("fa", conn, {
            "username": "editmanual", "billing_mode": "manual",
            "manual_duration_days": 0}, creating=False)
        conn.close()
        self.assertIn('name="manual_term_unlimited"', html)
        self.assertNotIn(
            'name="manual_duration_days_unlimited"', html)
        self.assertIn("تمدید مدت دستی", html)

        def edit(**extra):
            form = {"username": "editmanual", "password": "",
                    "billing_mode_ui": "1",
                    "billing_mode": "manual",
                    "max_users": "0", "max_users_unlimited": "1",
                    "max_users_cap_ui": "1",
                    "traffic_cap_gb": "0",
                    "traffic_cap_gb_unlimited": "1",
                    "traffic_cap_gb_cap_ui": "1",
                    "manual_duration_days": ""}
            form.update(extra)
            conn = self.conn()
            existing = master.get_reseller(conn, rid)
            values, error = master.parse_reseller_form(
                self.panel_app, self.req(form), conn,
                existing=existing)
            self.assertIsNone(error)
            master._save_reseller(
                self.panel_app, conn, values, existing=existing)
            conn.commit()
            conn.close()

        edit()  # plain edit: term untouched
        self.assertEqual(self.reseller_row(rid)[
            "panel_offer_expires_at"], end)
        edit(manual_duration_days="10")  # extends from the end
        self.assertEqual(self.reseller_row(rid)[
            "panel_offer_expires_at"], end + 10 * 86400)
        edit(manual_term_unlimited="1")  # really unlimited
        self.assertIsNone(self.reseller_row(rid)[
            "panel_offer_expires_at"])

    # 13: manual reseller wallet page has no PAYG charge form ------
    def test_manual_wallet_page_no_charge_form(self):
        self.create_panel("walletmanual", "manual")
        rc = Client(self.client.app)
        rc.get("/reseller/login")
        resp = rc.post_form("/reseller/login", {
            "username": "walletmanual",
            "password": "password123"})
        self.assertEqual(resp["status"], 302)
        body = rc.get("/reseller/wallet")["body"]
        self.assertIn("پنل دستی", body)
        self.assertIn("کیف پول ندارد", body)
        self.assertNotIn('action="/reseller/wallet"', body)
        self.assertNotIn("تومان/ساعت", body)

    # 14: exact traffic-cap round-trip -----------------------------
    def test_traffic_cap_exact_roundtrip(self):
        for cap in (123456789, 1, 10 ** 15 + 12345):
            text = master.format_cap_gb_value(cap)
            value, error = master.parse_cap_field(
                {"v": text, "v_cap_ui": "1"}, "v",
                allow_float=True)
            self.assertIsNone(error)
            self.assertEqual(master.cap_bytes_from_gb(value), cap)
            html = master.cap_field_html(
                "traffic_cap_gb", text, "fa", step="any")
            self.assertIn('value="%s"' % text, html)
        # Through the node-user form as a plain edit would post it.
        cap = 123456789
        values, error = master.parse_node_user_form(self.req({
            "username": "exact1", "plan": "gaming",
            "traffic_cap_gb": master.format_cap_gb_value(cap),
            "traffic_cap_gb_cap_ui": "1", "max_clients": "1"}))
        self.assertIsNone(error)
        self.assertEqual(values["traffic_cap_bytes"], cap)


if __name__ == "__main__":
    unittest.main()
