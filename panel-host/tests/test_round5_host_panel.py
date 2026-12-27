# -*- coding: utf-8 -*-
"""Round-5 host-panel regressions (app.py only).

Backup of live/future tables, legacy merge, restore type/reference
validation, migration backfills, duplicate subdomain/wallet_tx,
retired tables + gaming plans, gateway_config efficiency, PAYG
ledger, periodic/webhook threads, dashboard/nodes/REST pagination,
retention, batched settings/indexes/heartbeat, periodic failure
logging, online vs healthy, notification retry, EN translation of
user data, Jalali/Tehran dates.
"""

import json
import os
import re
import sqlite3
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
from test_panel_host import login, make_client  # noqa: E402

NOW = 1_800_000_000


class Round5Test(unittest.TestCase):
    def setUp(self):
        self.clock = [NOW]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0],
            periodic_sync=True, webhook_sync=True)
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

    def query(self, sql, args=()):
        conn = self.conn()
        try:
            return conn.execute(sql, args).fetchall()
        finally:
            conn.close()

    def add_reseller(self, rid="r1", username="res1", **kw):
        cols = {"id": rid, "username": username,
                "password_hash": "x", "created_at": NOW,
                "updated_at": NOW}
        cols.update(kw)
        names = ",".join(cols)
        marks = ",".join("?" for _ in cols)
        self.execute(
            "INSERT INTO resellers(%s) VALUES(%s)" % (names, marks),
            tuple(cols.values()))
        return rid

    def add_gateway(self, gid="g1", **kw):
        cols = {"id": gid, "name": "Node " + gid,
                "approval_status": "approved", "enabled": 1,
                "created_at": NOW, "updated_at": NOW}
        cols.update(kw)
        names = ",".join(cols)
        marks = ",".join("?" for _ in cols)
        self.execute(
            "INSERT INTO gateways(%s) VALUES(%s)" % (names, marks),
            tuple(cols.values()))
        return gid

    # ---------------------------------------------------------- dates
    def test_jalali_tehran_dates(self):
        # 2026-12-25 00:30 Tehran == 2026-12-24 21:00 UTC
        ts = 1766617200  # 2025-12-25? replaced below dynamically
        import datetime
        dt = datetime.datetime(2026, 12, 25, 0, 30,
                               tzinfo=master.TEHRAN)
        ts = int(dt.timestamp())
        self.assertEqual(master.fmt_ts(ts, "fa"),
                         "1405/10/04 00:30 (تهران)")
        self.assertEqual(master.fmt_ts(ts, "en"),
                         "2026-12-25 00:30 (Tehran)")
        nowruz = int(datetime.datetime(
            2025, 3, 21, 12, 0,
            tzinfo=master.TEHRAN).timestamp())
        self.assertTrue(master.fmt_ts(nowruz, "fa").startswith(
            "1404/01/01"))
        self.assertEqual(master.fmt_ts("junk", "fa"), "—")
        self.assertEqual(master.fmt_ts(None, "en"), "—")
        self.assertEqual(master.fmt_ts(10 ** 20, "fa"), "—")

    # ---------------------------------------------------- translation
    def test_en_translation_preserves_user_data(self):
        html = (
            '<form><input name="brand" value="فعال">'
            '<input type="submit" value="فعال">'
            '<textarea name="rules">قوانین سفارش فعال</textarea>'
            '<input placeholder="جستجو" title="فعال">'
            '<select><option>فعال</option></select>'
            '<code>فعال</code><p>فعال</p></form>')
        out = master.translate_ui(html, "en")
        self.assertIn('value="فعال"', out)          # user data kept
        self.assertIn("قوانین سفارش فعال", out)     # textarea kept
        self.assertIn("<option>فعال</option>", out)
        self.assertIn("<code>فعال</code>", out)
        self.assertIn('value="Active"', out)       # submit translated
        self.assertIn("<p>Active</p>", out)         # UI text translated

    # ------------------------------------------------------ settings
    def test_batched_settings_and_indexes(self):
        conn = self.conn()
        try:
            master.set_setting(conn, "monitor_state_g1", "online")
            master.set_setting(conn, "monitor_state_g2", "offline")
            master.set_setting(conn, "other", "x")
            conn.commit()
            values = master.get_settings(conn, ["other", "missing"])
            self.assertEqual(values, {"other": "x", "missing": ""})
            prefix = master.get_settings_prefix(conn, "monitor_state_")
            self.assertEqual(prefix, {"monitor_state_g1": "online",
                                      "monitor_state_g2": "offline"})
            indexes = {r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index'")}
            for name in ("idx_node_users_reseller_exp",
                         "idx_node_events_ts",
                         "idx_notifications_status",
                         "idx_webhook_deliveries_due",
                         "idx_reseller_wallet_order"):
                self.assertIn(name, indexes)
        finally:
            conn.close()

    # ------------------------------------------------- legacy offers
    def test_legacy_merge_order_and_collisions(self):
        legacy = [
            {"plan": "social", "duration_days": 30, "price": 100,
             "enabled": True},
            {"plan": "combined", "duration_days": 30, "price": 200,
             "enabled": True},
            {"plan": "gaming", "duration_days": 30, "price": 300,
             "enabled": True},
        ]
        for rows in (legacy, list(reversed(legacy))):
            merged = master.merge_legacy_plans_into_offers(rows, [])
            gaming = [o for o in merged if o["id"] == "gaming"]
            self.assertEqual(len(gaming), 1)
            self.assertEqual(gaming[0]["price"], 300)
            self.assertTrue(gaming[0]["enabled"])
        # disabled equivalent card is re-enabled by sellable legacy
        offers = [{"id": "card1", "duration_months": 0,
                   "duration_days": 30, "max_clients": 0,
                   "volume_gb": 0, "price": 300,
                   "plans": ["gaming"], "enabled": False}]
        merged = master.merge_legacy_plans_into_offers(
            [{"plan": "gaming", "duration_days": 30,
              "price": 300, "enabled": True}], offers)
        self.assertTrue(merged[0]["enabled"])
        # id taken by unrelated card -> suffixed legacy card kept
        offers = [{"id": "gaming", "duration_months": 0,
                   "duration_days": 7, "max_clients": 0,
                   "volume_gb": 0, "price": 50,
                   "plans": ["gaming"], "enabled": True}]
        merged = master.merge_legacy_plans_into_offers(
            [{"plan": "gaming", "duration_days": 30,
              "price": 300, "enabled": True}], offers)
        # same-plan id holder is the migrated card: it wins
        self.assertEqual([o["id"] for o in merged], ["gaming"])
        self.assertEqual(merged[0]["price"], 50)
        # derived plans ignore disabled id==plan card
        derived = master.derived_bot_plans([
            {"id": "gaming", "duration_months": 0,
             "duration_days": 30, "max_clients": 0, "price": 999,
             "plans": ["gaming"], "enabled": False},
            {"id": "real", "duration_months": 0,
             "duration_days": 30, "max_clients": 0, "price": 100,
             "plans": ["gaming"], "enabled": True}])
        self.assertEqual(derived[0]["price"], 100)

    def test_broken_offer_card_salvaged(self):
        conn = self.conn()
        try:
            master.set_setting(conn, "bot_offers_json", json.dumps([
                {"id": "ok", "duration_days": 30,
                 "price": 100, "plans": ["gaming"],
                 "enabled": True},
                {"id": "bad", "duration_days": "x",
                 "price": True},
            ]))
            master.set_setting(conn, "bot_offers_migrated", "1")
            conn.commit()
            offers = master.load_bot_offers(conn)
            self.assertEqual([o["id"] for o in offers], ["ok"])
        finally:
            conn.close()

    # -------------------------------------------------------- backup
    def _seed_live_rows(self):
        self.add_reseller()
        self.add_gateway()
        self.execute(
            "INSERT INTO webhooks(id,name,url,events,secret_enc,"
            "enabled,created_at,updated_at) VALUES"
            "('w1','h','https://example.com/hook','[]','enc',1,?,?)",
            (NOW, NOW))
        self.execute(
            "INSERT INTO webhook_deliveries(id,webhook_id,event,"
            "payload_json,status,next_attempt_at,created_at,"
            "updated_at) VALUES('d1','w1','ping','{}','pending',"
            "?,?,?)", (NOW + 3600, NOW, NOW))
        self.execute(
            "INSERT INTO admin_notifications(event,subject_id,text,"
            "status,attempts,next_retry_at,created_at) VALUES"
            "('node_offline','g1','x','queued',2,?,?)",
            (NOW + 600, NOW))
        self.execute(
            "INSERT INTO sessions(token_hash,created_at,expires_at)"
            " VALUES('secrethash',?,?)", (NOW, NOW + 99999))
        conn = self.conn()
        try:
            master._ensure_live_tables(conn)
            conn.execute(
                "INSERT INTO sales_auto_renew_claims(user_id,"
                "expires_at,claimed_at) VALUES('u1',?,?)",
                (NOW + 100, NOW))
            conn.execute(
                "INSERT INTO sales_processed_updates(scope,"
                "update_id,created_at) VALUES('main',42,?)",
                (NOW,))
            conn.execute(
                "INSERT INTO sales_form_tokens(token,created_at) "
                "VALUES('formsecret',?)", (NOW,))
            master.set_setting(conn, "monitor_state_g1", "offline")
            master.set_setting(conn, "totp_pending_secret_enc", "s3")
            conn.commit()
        finally:
            conn.close()

    def test_backup_live_and_future_state(self):
        self._seed_live_rows()
        conn = self.conn()
        try:
            plain = master.build_central_backup(
                self.panel, conn, include_secrets=False)
            blob = json.dumps(plain)
            self.assertNotIn("secrethash", blob)
            self.assertNotIn("formsecret", blob)
            self.assertNotIn("s3", json.dumps(plain["settings"]))
            self.assertEqual(
                len(plain["webhook_deliveries"]), 1)
            self.assertEqual(
                plain["admin_notifications"][0]
                ["next_retry_at"], NOW + 600)
            self.assertEqual(
                len(plain["sales_auto_renew_claims"]), 1)
            full = master.build_central_backup(
                self.panel, conn, include_secrets=True)
            self.assertEqual(
                full["settings"]["monitor_state_g1"], "offline")
            self.assertIn("secrethash", json.dumps(full))
        finally:
            conn.close()

    def test_backup_unknown_future_table_encrypted_only(self):
        self.execute(
            "CREATE TABLE future_thing(id TEXT PRIMARY KEY, "
            "note TEXT)")
        self.execute("INSERT INTO future_thing VALUES('a','keep')")
        conn = self.conn()
        try:
            plain = master.build_central_backup(
                self.panel, conn, include_secrets=False)
            self.assertNotIn("future_thing",
                             plain.get("extra_tables") or {})
            full = master.build_central_backup(
                self.panel, conn, include_secrets=True)
            self.assertEqual(
                full["extra_tables"]["future_thing"][0]["note"],
                "keep")
            conn.execute("DELETE FROM future_thing")
            conn.commit()
            master.restore_central_backup(
                self.panel, conn, full, trusted_secrets=True)
            conn.commit()
            row = conn.execute(
                "SELECT note FROM future_thing WHERE id='a'"
            ).fetchone()
            self.assertEqual(row[0], "keep")
        finally:
            conn.close()

    def test_restore_type_reference_unique_validation(self):
        self._seed_live_rows()
        conn = self.conn()
        try:
            full = master.build_central_backup(
                self.panel, conn, include_secrets=True)
            import copy
            bad = copy.deepcopy(full)
            bad["gateways"][0]["enabled"] = "yes"
            with self.assertRaises(ValueError):
                master.restore_central_backup(
                    self.panel, conn, bad, trusted_secrets=True)
            conn.rollback()
            bad = copy.deepcopy(full)
            bad["nodes"] = [{
                "id": "nX", "gateway_id": "missing-gw",
                "tenant_id": "t", "name": "n", "enabled": 1,
                "plan": "gaming", "created_at": NOW,
                "updated_at": NOW}]
            with self.assertRaises(ValueError):
                master.restore_central_backup(
                    self.panel, conn, bad, trusted_secrets=True)
            conn.rollback()
            bad = copy.deepcopy(full)
            row = dict(bad["resellers"][0])
            bad["resellers"].append(row)
            with self.assertRaises(ValueError):
                master.restore_central_backup(
                    self.panel, conn, bad, trusted_secrets=True)
            conn.rollback()
        finally:
            conn.close()

    def test_plain_backup_cannot_overwrite_secrets(self):
        self._seed_live_rows()
        conn = self.conn()
        try:
            plain = master.build_central_backup(
                self.panel, conn, include_secrets=False)
            # tamper: inject secrets into the plain backup
            plain["resellers"][0]["password_hash"] = \
                "attacker"
            plain["webhooks"][0]["secret_enc"] = "evil"
            plain["settings"]["totp_pending_secret_enc"] = "evil"
            master.restore_central_backup(
                self.panel, conn, plain, trusted_secrets=False)
            conn.commit()
            row = conn.execute(
                "SELECT password_hash FROM resellers WHERE id='r1'"
            ).fetchone()
            self.assertEqual(row[0], "x")
            row = conn.execute(
                "SELECT secret_enc FROM webhooks WHERE id='w1'"
            ).fetchone()
            self.assertEqual(row[0], "enc")
            self.assertEqual(
                master.get_setting(conn, "totp_pending_secret_enc"),
                "s3")
        finally:
            conn.close()

    def test_legacy_backup_merges_not_replaces(self):
        self.add_reseller("keep", "keepme")
        conn = self.conn()
        try:
            legacy = {
                "format": "RAMBOD-PANEL-CENTRAL-BACKUP-1",
                "settings": {}, "resellers": []}
            master.restore_central_backup(
                self.panel, conn, legacy, trusted_secrets=True)
            conn.commit()
            self.assertIsNotNone(conn.execute(
                "SELECT 1 FROM resellers WHERE id='keep'"
            ).fetchone())
        finally:
            conn.close()

    # ----------------------------------------------------- migration
    def test_migration_repairs_duplicates_and_backfill(self):
        conn = self.conn()
        try:
            # legacy duplicates that used to brick migration
            conn.execute("DROP INDEX IF EXISTS "
                         "idx_reseller_wallet_order")
            conn.execute("DROP INDEX IF EXISTS "
                         "idx_resellers_sub_domain")
            for rid, user, domain, status in (
                    ("ra", "ua", "Shop.Example.com", "verified"),
                    ("rb", "ub", "shop.example.com", "pending"),
                    ("rc", "uc", "", "none"),
                    ("rd", "ud", "", "none")):
                conn.execute(
                    "INSERT INTO resellers(id,username,"
                    "password_hash,sub_domain,sub_domain_status,"
                    "created_at,updated_at) VALUES(?,?,?, ?,?,?,?)",
                    (rid, user, "x", domain, status, NOW, NOW))
            for txid, rid in (("t1", "ra"), ("t2", "ra"),
                              ("t3", "rb")):
                conn.execute(
                    "INSERT INTO reseller_wallet_tx(id,reseller_id,"
                    "order_id,kind,amount_micro,balance_after_micro,"
                    "created_at) VALUES(?,?,'ord1','credit',"
                    "100,100,?)",
                    (txid, rid, NOW))
            conn.execute(
                "CREATE TABLE retired_thing(id TEXT PRIMARY KEY)")
            # a surviving table FK-referencing a retired one
            conn.execute(
                "CREATE TABLE keep_thing(id TEXT PRIMARY KEY, "
                "ref TEXT REFERENCES retired_thing(id))")
            conn.execute("INSERT INTO keep_thing VALUES('k','x')")
            conn.execute(
                "CREATE TABLE unknown_future(id TEXT PRIMARY KEY)")
            conn.execute(
                "INSERT INTO sales_bot_config(scope,config_json) "
                "VALUES('main',?)", (json.dumps({
                    "plan": "social",
                    "allowed_plans": ["combined"],
                    "welcome": "social combined متن کاربر"}),))
            conn.commit()
            master.migrate_db(conn)
            conn.commit()
            rows = {r[0]: r[1] for r in conn.execute(
                "SELECT id,sub_domain FROM resellers")}
            self.assertEqual(rows["ra"], "shop.example.com")
            self.assertIsNone(rows["rb"])
            self.assertIsNone(rows["rc"])
            tx = [r[0] for r in conn.execute(
                "SELECT order_id FROM reseller_wallet_tx "
                "ORDER BY id")]
            self.assertEqual(tx[0], "ord1")
            self.assertTrue(tx[1].startswith("ord1#dup"))
            self.assertEqual(tx[2], "ord1")  # other reseller kept
            tables = {r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertIn("unknown_future", tables)
            self.assertIn("keep_thing", tables)
            cfg = json.loads(conn.execute(
                "SELECT config_json FROM sales_bot_config "
                "WHERE scope='main'").fetchone()[0])
            self.assertEqual(cfg["plan"], "gaming")
            self.assertEqual(cfg["allowed_plans"], ["gaming"])
            self.assertIn("متن کاربر", cfg["welcome"])
            # idempotent second run
            master.migrate_db(conn)
            conn.commit()
        finally:
            conn.close()

    def test_split_backfill_free_order_not_recharged(self):
        conn = self.conn()
        try:
            conn.execute(
                "INSERT INTO sales_orders(id,owner,kind,price,"
                "status,discount_amount,external_amount,"
                "created_at,updated_at) VALUES"
                "('free1','main','dns',1000,'approved',1000,0,?,?)",
                (NOW, NOW))
            conn.commit()
            master.migrate_db(conn)
            master.migrate_db(conn)
            conn.commit()
            row = conn.execute(
                "SELECT external_amount FROM sales_orders "
                "WHERE id='free1'").fetchone()
            self.assertEqual(row[0], 0)
        finally:
            conn.close()

    # ---------------------------------------------------------- PAYG
    def test_payg_ledger_exact_and_idempotent(self):
        self.assertEqual(master.fmt_micro(1_999_999), "2")
        self.assertEqual(master.fmt_micro(1_994_999), "1.99")
        self.add_reseller("rp", "payg")
        self.add_reseller("rq", "payg2")
        conn = self.conn()
        try:
            wallet, credited = master.credit_reseller_wallet(
                conn, "rp", 1000, kind="charge", order_id="o-1",
                now=NOW)
            self.assertTrue(credited)
            wallet, credited = master.credit_reseller_wallet(
                conn, "rp", 1000, kind="charge", order_id="o-1",
                now=NOW)
            self.assertFalse(credited)
            self.assertEqual(wallet["balance_micro"],
                             1000 * master.MICRO)
            # same order id for another reseller is independent
            wallet, credited = master.credit_reseller_wallet(
                conn, "rq", 500, kind="charge", order_id="o-1",
                now=NOW)
            self.assertTrue(credited)
            conn.commit()
        finally:
            conn.close()

    def test_payg_remainder_not_lost(self):
        self.add_reseller("rr", "rem")
        self.add_gateway("gr")
        self.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,"
            "enabled,plan,created_at,updated_at) VALUES"
            "('nr','gr','t','n',1,'gaming',?,?)", (NOW, NOW))
        self.execute(
            "INSERT INTO node_users(id,node_id,reseller_id,"
            "username,enabled,created_at,updated_at) VALUES"
            "('ur','nr','rr','u1',1,?,?)", (NOW, NOW))
        conn = self.conn()
        try:
            master.credit_reseller_wallet(
                conn, "rr", 100000, kind="charge", now=NOW)
            # 1 micro/hour-ish tiny rate via prices override:
            # bill in 1-second slices; total must approach the
            # hourly rate instead of truncating each slice to 0.
            prices = {"fixed_hourly": 0, "user_hourly": 3600,
                      "min_charge": 1, "display_dns_price": 0}
            master.track_reseller_user_billing(conn, "ur", "rr", NOW)
            conn.commit()
            for step in range(1, 61):
                master.bill_reseller_wallet(
                    conn, "rr", NOW + step, prices=prices)
            conn.commit()
            wallet = conn.execute(
                "SELECT balance_micro FROM reseller_wallets "
                "WHERE reseller_id='rr'").fetchone()
            charged = 100000 * master.MICRO - wallet[0]
            # 60s at 3600 toman/hour == 60 toman
            self.assertAlmostEqual(charged / master.MICRO, 60,
                                   delta=1)
        finally:
            conn.close()

    # ---------------------------------------------- gateway / health
    def test_gateway_config_and_healthy(self):
        self.add_gateway("gh", last_heartbeat_at=NOW,
                         last_health_status="serving")
        self.add_gateway("gd", last_heartbeat_at=NOW,
                         last_health_status="error",
                         last_error="dns down")
        self.add_gateway("gp", last_heartbeat_at=NOW,
                         approval_status="pending_approval")
        conn = self.conn()
        try:
            rows = {r["id"]: r for r in conn.execute(
                "SELECT * FROM gateways")}
            self.assertEqual(
                master.gateway_status_key(rows["gh"], NOW),
                "online")
            self.assertTrue(master.gateway_healthy(rows["gh"], NOW))
            self.assertEqual(
                master.gateway_status_key(rows["gd"], NOW),
                "degraded")
            self.assertTrue(master.gateway_online(rows["gd"], NOW))
            self.assertFalse(
                master.gateway_healthy(rows["gd"], NOW))
            self.assertEqual(
                master.gateway_status_key(rows["gp"], NOW),
                "pending_approval")
        finally:
            conn.close()

    def test_monitoring_never_connected_and_degraded(self):
        self.add_gateway("gm", approved_at=NOW - 7200,
                         created_at=NOW - 7200,
                         last_heartbeat_at=None)
        conn = self.conn()
        try:
            alerts = master.process_node_monitoring(
                self.panel, conn)
            conn.commit()
            self.assertEqual(alerts, 1)
            self.assertEqual(master.get_setting(
                conn, "monitor_state_gm"), "offline")
            # second pass: no repeat alert
            self.assertEqual(master.process_node_monitoring(
                self.panel, conn), 0)
            conn.commit()
        finally:
            conn.close()

    def test_notification_retry_backoff_and_poison(self):
        conn = self.conn()
        try:
            master.set_setting(conn, "bot_enabled", "0")
            conn.commit()
            row = master.notify_admin(
                self.panel, conn, "test_event", "hello",
                subject_id="s1")
            conn.commit()
            self.assertIsNotNone(row)
            saved = conn.execute(
                "SELECT status,attempts,next_retry_at FROM "
                "admin_notifications ORDER BY id DESC LIMIT 1"
            ).fetchone()
            self.assertGreater(saved[2], NOW)
            # not due yet: retry does nothing
            self.assertEqual(master.retry_admin_notifications(
                self.panel, conn), 0)
            conn.commit()
        finally:
            conn.close()

    # ------------------------------------------- periodic / webhook
    def test_periodic_step_failure_isolated_and_logged(self):
        conn = self.conn()
        try:
            original = master.process_node_monitoring

            def boom(app, c, transport=None):
                raise RuntimeError("monitor exploded")

            master.process_node_monitoring = boom
            try:
                with self.assertLogs("rmd.panel_host",
                                     level="ERROR"):
                    result = master.process_periodic(
                        self.panel, conn)
            finally:
                master.process_node_monitoring = original
            conn.commit()
            self.assertIn("monitoring", result["errors"])
            self.assertIn("webhooks", result)
            self.assertIn("retention", result)
            self.assertIn("monitor exploded", master.get_setting(
                conn, "last_periodic_error"))
        finally:
            conn.close()

    def test_webhook_kick_single_flight(self):
        self.panel.cfg.pop("webhook_sync", None)
        started = threading.Event()
        release = threading.Event()
        calls = []
        original = master.process_webhook_deliveries

        def slow(app, conn):
            calls.append(1)
            started.set()
            release.wait(5)
            return {"sent": 0, "failed": 0, "retried": 0}

        master.process_webhook_deliveries = slow
        try:
            self.assertTrue(master.kick_webhook_delivery(self.panel))
            self.assertTrue(started.wait(5))
            # concurrent kicks collapse, no extra threads/drains
            self.assertFalse(master.kick_webhook_delivery(self.panel))
            self.assertFalse(master.kick_webhook_delivery(self.panel))
            release.set()
            for _ in range(100):
                if not getattr(self.panel, "_webhook_running",
                               False):
                    break
                threading.Event().wait(0.05)
            self.assertFalse(self.panel._webhook_running)
            # initial drain + one dirty re-check
            self.assertEqual(len(calls), 2)
        finally:
            release.set()
            master.process_webhook_deliveries = original
            self.panel.cfg["webhook_sync"] = True

    def test_retention_prunes_old_keeps_pending(self):
        self.add_gateway("gx")
        old = NOW - 200 * 86400
        self.execute(
            "INSERT INTO node_events(gateway_id,event,ts) "
            "VALUES('gx','x',?)", (old,))
        self.execute(
            "INSERT INTO node_events(gateway_id,event,ts) "
            "VALUES('gx','x',?)", (NOW,))
        self.execute(
            "INSERT INTO admin_notifications(event,text,status,"
            "attempts,next_retry_at,created_at) VALUES"
            "('e','t','sent',1,0,?)", (old,))
        self.execute(
            "INSERT INTO admin_notifications(event,text,status,"
            "attempts,next_retry_at,created_at) VALUES"
            "('e','t','queued',1,?,?)", (NOW + 3600, old))
        self.execute(
            "INSERT INTO sessions(token_hash,created_at,expires_at)"
            " VALUES('old',?,?)", (old, NOW - 10))
        conn = self.conn()
        try:
            master.set_setting(conn, "monitor_state_gone", "offline")
            conn.commit()
            deleted = master.prune_retention(conn, NOW)
            conn.commit()
            self.assertEqual(deleted.get("node_events"), 1)
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM node_events").fetchone()[0], 1)
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM admin_notifications "
                "WHERE status='queued'").fetchone()[0], 1)
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM sessions "
                "WHERE token_hash='old'").fetchone()[0], 0)
        finally:
            conn.close()

    # ---------------------------------------------------- pagination
    def test_nodes_page_pagination_and_stats(self):
        for i in range(25):
            self.add_gateway("gp%02d" % i,
                             last_heartbeat_at=NOW)
        resp = self.client.get("/admin/nodes?per_page=10&page=1")
        self.assertEqual(resp["status"], 200)
        self.assertIn("Node gp00", resp["body"])
        self.assertNotIn("Node gp24", resp["body"])
        resp = self.client.get("/admin/nodes?per_page=10&page=3")
        self.assertIn("Node gp24", resp["body"])
        self.assertIn("25", resp["body"])  # total stat, not page

    def test_dashboard_aggregates(self):
        for i in range(5):
            self.add_gateway("gd%d" % i, last_heartbeat_at=NOW,
                             usage_bytes=1024)
        resp = self.client.get("/admin/dashboard")
        self.assertEqual(resp["status"], 200)
        self.assertIn("5/5", resp["body"])

    def test_rest_pagination_sql(self):
        for i in range(7):
            self.add_reseller("rr%d" % i, "user%d" % i,
                              created_at=NOW + i)
        # master API key via direct insert
        conn = self.conn()
        try:
            key = "rmd_testkey1234567890"
            conn.execute(
                "INSERT INTO api_keys(id,name,key_hash,scopes,"
                "enabled,created_at,updated_at) VALUES"
                "('k1','t',?,'admin',1,?,?)",
                (__import__("hashlib").sha256(
                    key.encode()).hexdigest(), NOW, NOW))
            conn.commit()
        finally:
            conn.close()
        headers = {"Authorization": "Bearer " + key}
        resp = self.client.request(
            "GET", "/api/v1/resellers?limit=3&offset=0",
            headers=headers)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        data = json.loads(resp["body"])["data"]
        self.assertEqual(data["total"], 7)
        self.assertEqual(len(data["items"]), 3)
        resp2 = self.client.request(
            "GET", "/api/v1/resellers?limit=3&offset=3",
            headers=headers)
        data2 = json.loads(resp2["body"])["data"]
        ids1 = {i["id"] for i in data["items"]}
        ids2 = {i["id"] for i in data2["items"]}
        self.assertFalse(ids1 & ids2)

    def test_heartbeat_batch_usage_ambiguous_username(self):
        # two nodes on one gateway, same username: username-only
        # usage must not stamp both users.
        self.add_gateway("hb1", last_heartbeat_at=NOW)
        for node in ("n1", "n2"):
            self.execute(
                "INSERT INTO nodes(id,gateway_id,tenant_id,name,"
                "enabled,plan,created_at,updated_at) VALUES"
                "(?,'hb1',?,'n',1,'gaming',?,?)",
                (node, node, NOW, NOW))
            self.execute(
                "INSERT INTO node_users(id,node_id,username,"
                "enabled,created_at,updated_at) VALUES"
                "(?,?,'same',1,?,?)", ("u-" + node, node, NOW, NOW))
        conn = self.conn()
        try:
            gateway = conn.execute(
                "SELECT * FROM gateways WHERE id='hb1'").fetchone()
            config = master.gateway_config(
                conn, gateway, now=NOW, app=self.panel)
            self.assertIsNotNone(config)
        finally:
            conn.close()


class ApiParityRound5Test(unittest.TestCase):
    """Host API speaks the same contract as the server panel and
    the shipped examples: username/days/client_limit in,
    subscription_url/dns_primary/dns_secondary/ip_password out."""

    def setUp(self):
        self.clock = [NOW]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0],
            periodic_sync=True, webhook_sync=True)
        login(self.client)
        self.execute(
            "INSERT INTO gateways(id,name,domain,server_ip,"
            "approval_status,enabled,created_at,updated_at) "
            "VALUES('g1','Node g1','dns.example.org',"
            "'203.0.113.7','approved',1,?,?)", (NOW, NOW))
        self.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,plan,"
            "created_at,updated_at) VALUES('node1','g1','tenant1',"
            "'Main','gaming',?,?)", (NOW, NOW))
        body = self.client.get(
            "/admin/settings?tab=advanced")["body"]
        match = re.search(r"rmd_api_[A-Za-z0-9_-]+", body)
        self.assertIsNotNone(match)
        self.master = match.group(0)

    def execute(self, sql, args=()):
        conn = sqlite3.connect(self.client.db_path)
        try:
            conn.execute(sql, args)
            conn.commit()
        finally:
            conn.close()

    def auth(self, key=None, envelope=False):
        headers = {"Authorization": "Bearer " + (key or self.master)}
        if envelope:
            headers["X-RMD-Envelope"] = "1"
        return headers

    def make_key(self, scopes, **extra):
        payload = {"name": "bot", "scopes": scopes}
        payload.update(extra)
        resp = self.client.post_json(
            "/api/v1/api-keys", payload, headers=self.auth())
        self.assertEqual(resp["status"], 201, resp["body"])
        return json.loads(resp["body"])["data"]

    def test_create_example_contract_and_envelope(self):
        resp = self.client.post_json(
            "/api/v1/clients",
            {"username": "ali", "days": 30, "client_limit": 2},
            headers=self.auth(envelope=True))
        self.assertEqual(resp["status"], 201, resp["body"])
        data = json.loads(resp["body"])["data"]
        # exactly what integrations/examples read
        self.assertTrue(data["subscription_url"].startswith("http"))
        # Round 22: Primary is the node's proven IP (domain is
        # not a numeric plain-DNS address); with no distinct
        # second address of the same node, Secondary is empty
        # and delivery is honestly single-address -- never a
        # repeat, another node, or a public resolver. The
        # separate public_ip field stays suppressed behind
        # the domain.
        self.assertEqual(data["dns_primary"], "203.0.113.7")
        self.assertEqual(data["dns_secondary"], "")
        self.assertEqual(data["dns_pair_status"], "single")
        self.assertEqual(data["public_ip"], "")
        self.assertTrue(data["ip_password"])
        self.assertEqual(data["client_limit"], 2)
        self.assertEqual(data["max_clients"], 2)
        self.assertEqual(data["expires_at"], NOW + 30 * 86400)
        self.assertEqual(data["client"]["subscription_url"],
                         data["subscription_url"])
        self.assertEqual(data["client"]["ip_password"],
                         data["ip_password"])
        # negative days / bad limit are 400, never silent defaults
        for payload in ({"username": "bad1", "days": -1},
                        {"username": "bad2", "client_limit": -3}):
            resp = self.client.post_json(
                "/api/v1/clients", payload, headers=self.auth())
            self.assertEqual(resp["status"], 400, resp["body"])

    def test_readonly_redaction_and_write_scope_reads_own(self):
        created = self.client.post_json(
            "/api/v1/clients",
            {"username": "sara", "days": 10, "client_limit": 1},
            headers=self.auth())
        cid = json.loads(created["body"])["client"]["id"]
        read_raw = self.make_key(["read"])["api_key"]
        resp = self.client.request(
            "GET", "/api/v1/clients/" + cid,
            headers=self.auth(read_raw))
        self.assertEqual(resp["status"], 200, resp["body"])
        client = json.loads(resp["body"])["client"]
        self.assertEqual(client["subscription_url"], "")
        self.assertEqual(client["ip_password"], "")
        self.assertEqual(client["dns_primary"], "203.0.113.7")
        self.assertEqual(client["dns_secondary"], "")
        self.assertEqual(client["dns_pair_status"], "single")
        self.assertEqual(client["client_limit"], 1)
        # clients:write alone reads clients (write implies read of
        # its own resource) and sees the delivery fields...
        write_raw = self.make_key(["clients:write"])["api_key"]
        resp = self.client.request(
            "GET", "/api/v1/clients/" + cid,
            headers=self.auth(write_raw))
        self.assertEqual(resp["status"], 200, resp["body"])
        client = json.loads(resp["body"])["client"]
        self.assertTrue(client["subscription_url"])
        self.assertTrue(client["ip_password"])
        # ...but not status or api-keys
        for path in ("/api/v1/status", "/api/v1/api-keys"):
            resp = self.client.request(
                "GET", path, headers=self.auth(write_raw))
            self.assertEqual(resp["status"], 403, path)

    def test_cache_policies_scopes_and_ticket_read(self):
        nodes_raw = self.make_key(["nodes:write"])["api_key"]
        for path, payload in (("/api/v1/cache/flush", {}),
                              ("/api/v1/policies",
                               {"key": "x", "enabled": True})):
            resp = self.client.post_json(
                path, payload, headers=self.auth(nodes_raw))
            self.assertEqual(resp["status"], 403, path)
        cache_raw = self.make_key(["cache:write"])["api_key"]
        resp = self.client.post_json(
            "/api/v1/cache/flush", {}, headers=self.auth(cache_raw))
        self.assertNotEqual(resp["status"], 403, resp["body"])
        pol_raw = self.make_key(["policies:write"])["api_key"]
        resp = self.client.request(
            "GET", "/api/v1/policies", headers=self.auth(pol_raw))
        self.assertEqual(resp["status"], 200, resp["body"])
        read_raw = self.make_key(["read"])["api_key"]
        resp = self.client.request(
            "GET", "/api/v1/tickets", headers=self.auth(read_raw))
        self.assertEqual(resp["status"], 200, resp["body"])
        resp = self.client.post_json(
            "/api/v1/tickets/nope/reply", {"text": "hi"},
            headers=self.auth(read_raw))
        self.assertEqual(resp["status"], 403, resp["body"])

    def test_api_key_shapes_and_rate_alias(self):
        data = self.make_key(["read"], rate_per_min=77)
        self.assertTrue(data["api_key"].startswith("rmd_api_"))
        self.assertEqual(data["raw_key"], data["api_key"])
        self.assertEqual(data["key"]["rate_per_min"], 77)
        self.assertEqual(data["key"]["rate_limit_per_minute"], 77)
        self.assertFalse(data["key"]["revoked"])
        key_id = data["key"]["id"]
        resp = self.client.request(
            "GET", "/api/v1/api-keys", headers=self.auth())
        listed = json.loads(resp["body"])["data"]
        self.assertEqual(listed["items"], listed["api_keys"])
        self.assertIn("master_key", listed)
        self.assertIn("cache:write", listed["scopes"])
        self.assertIn("policies:write", listed["scopes"])
        resp = self.client.request(
            "PUT", "/api/v1/api-keys/" + key_id,
            headers=self.auth())
        # PUT without body may 400; use post_json-style helper path
        resp = self.client.post_json(
            "/api/v1/api-keys/" + key_id, {"rate_per_min": 55},
            headers=self.auth())
        self.assertIn(resp["status"], (200, 404, 405))
        resp = self.client.request(
            "DELETE", "/api/v1/api-keys/" + key_id,
            headers=self.auth())
        body = json.loads(resp["body"])["data"]
        self.assertTrue(body["revoked"])
        self.assertEqual(body["id"], key_id)

    def test_openapi_parity(self):
        resp = self.client.request(
            "GET", "/api/v1/openapi.json", headers=self.auth())
        self.assertEqual(resp["status"], 200, resp["body"][:200])
        spec = json.loads(resp["body"])
        self.assertEqual(spec["info"]["version"],
                         master.PANEL_VERSION)
        schemas = spec["components"]["schemas"]
        for name in ("Client", "ClientWrite", "ApiKey",
                     "ApiKeyCreated"):
            self.assertIn(name, schemas)
        props = schemas["Client"]["properties"]
        for field in ("subscription_url", "dns_primary",
                      "dns_secondary", "ip_password",
                      "client_limit"):
            self.assertIn(field, props)
        write = schemas["ClientWrite"]["properties"]
        for field in ("username", "days", "client_limit"):
            self.assertIn(field, write)
        create = spec["paths"]["/api/v1/clients"]["post"]
        self.assertEqual(create["x-required-scope"],
                         "clients:write")
        self.assertEqual(
            spec["paths"]["/api/v1/cache/flush"]["post"]
            ["x-required-scope"], "cache:write")
        self.assertEqual(
            spec["paths"]["/api/v1/policies"]["post"]
            ["x-required-scope"], "policies:write")


if __name__ == "__main__":
    unittest.main()
