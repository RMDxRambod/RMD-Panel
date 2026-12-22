# -*- coding: utf-8 -*-
"""Gaming-only: one plan, 17 gaming categories, legacy migration.

Retired social/combined data in every table/setting/offer must
migrate to gaming; fresh input naming a retired plan normalises to
gaming (or is rejected when the reseller may sell nothing), and no
UI surface offers a social/combined plan or category again.
"""
import json
import os
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
from test_license_server import login, make_client  # noqa: E402

NOW = 1_800_000_000


class GamingOnlyUnitTest(unittest.TestCase):
    def test_single_plan_and_17_gaming_categories(self):
        self.assertEqual(master.PLANS, ("gaming",))
        self.assertEqual(len(master.PLAN_POLICY_CATALOG), 17)
        self.assertEqual(len(master.PLAN_POLICY_KEYS), 17)
        self.assertTrue(set(master.PLAN_POLICY_KEYS).isdisjoint(
            master.LEGACY_POLICY_KEYS))
        self.assertEqual(master.DEFAULT_PLAN_DEFINITIONS,
                         {"gaming": list(master.PLAN_POLICY_KEYS)})

    def test_normalize_plan_and_allowed(self):
        self.assertEqual(master.normalize_plan("gaming"), "gaming")
        self.assertEqual(master.normalize_plan("social"), "gaming")
        self.assertEqual(master.normalize_plan("combined"), "gaming")
        self.assertIsNone(master.normalize_plan("bogus"))
        self.assertIsNone(master.normalize_plan(""))
        self.assertEqual(
            master.normalize_allowed_plans(["social"]), ["gaming"])
        self.assertEqual(
            master.normalize_allowed_plans('["combined"]'), ["gaming"])
        self.assertEqual(
            master.normalize_allowed_plans("social,combined"),
            ["gaming"])
        self.assertEqual(
            master.normalize_allowed_plans([], allow_empty=True), [])
        self.assertEqual(
            master.normalize_allowed_plans(["bogus"], allow_empty=True),
            [])
        self.assertEqual(master.normalize_allowed_plans(None),
                         ["gaming"])
        self.assertEqual(master.plan_label("social"), "گیمینگ")
        self.assertEqual(master.plan_label("combined", "en"), "Gaming")

    def test_plan_definitions_drop_social(self):
        defs = master.normalize_plan_definitions({
            "combined": ["enable_riot", "enable_discord",
                         "enable_social", "enable_steam"],
            "social": ["enable_twitch", "enable_spotify"],
        })
        self.assertEqual(defs, {"gaming": ["enable_riot",
                                           "enable_steam"]})
        # Social-only definition: gaming keeps all 17 categories.
        defs = master.normalize_plan_definitions(
            {"social": ["enable_twitch"]})
        self.assertEqual(defs["gaming"],
                         list(master.PLAN_POLICY_KEYS))
        # Explicit gaming toggles win over a legacy combined copy.
        defs = master.normalize_plan_definitions({
            "gaming": ["enable_pubg"],
            "combined": ["enable_riot", "enable_discord"]})
        self.assertEqual(defs, {"gaming": ["enable_pubg"]})
        with self.assertRaises(ValueError):
            master.normalize_plan_definitions(
                {"gaming": ["enable_ai"]})
        with self.assertRaises(ValueError):
            master.normalize_plan_definitions({"bogus": []})

    def test_bot_plans_and_offers_migrate(self):
        plans = master.validate_bot_plans([
            {"plan": "social", "price": 50, "duration_months": 1},
            {"plan": "combined", "price": 100, "duration_months": 1},
            {"plan": "gaming", "price": 60, "duration_months": 1},
        ])
        self.assertEqual(len(plans), 1)
        self.assertEqual(plans[0]["plan"], "gaming")
        self.assertEqual(plans[0]["price"], 60)  # gaming price wins
        plans = master.validate_bot_plans([
            {"plan": "social", "price": 50, "duration_months": 1},
            {"plan": "combined", "price": 100, "duration_months": 1},
        ])
        self.assertEqual(plans[0]["price"], 100)  # then combined
        with self.assertRaises(ValueError):
            master.validate_bot_plans([
                {"plan": "bogus", "price": 1, "duration_months": 1}])

        offers = master.validate_bot_offers([
            {"id": "a", "plans": ["social"], "price": 10,
             "duration_months": 1},
            {"id": "b", "plans": ["gaming", "combined"], "price": 20,
             "duration_months": 1},
        ])
        self.assertEqual([o["plans"] for o in offers],
                         [["gaming"], ["gaming"]])
        with self.assertRaises(ValueError):
            master.validate_bot_offers([
                {"id": "c", "plans": ["bogus"], "price": 10,
                 "duration_months": 1}])

    def test_ui_helpers_only_gaming(self):
        for html in (master.plan_options("social"),
                     master.allowed_plans_checkboxes(["social"]),
                     master.offers_editor_html([{
                         "id": "x", "plans": ["gaming"], "price": 1000,
                         "duration_months": 1, "duration_days": 0,
                         "max_clients": 0, "volume_gb": 0,
                         "enabled": True, "label_fa": "",
                         "label_en": ""}]),
                     dns_sales._offer_fields(
                         "fa", {"plan": "combined",
                                "allowed_plans": '["social"]'},
                         kind="reseller")):
            self.assertIn("gaming", html)
            self.assertNotIn('value="social"', html)
            self.assertNotIn('value="combined"', html)
            self.assertNotIn("enable_social", html)
            self.assertNotIn("enable_discord", html)


class GamingOnlyMigrationTest(unittest.TestCase):
    def legacy_db(self):
        tmp = tempfile.mkdtemp(prefix="wpd-gaming-only-")
        path = os.path.join(tmp, "legacy.db")
        conn = sqlite3.connect(path)
        conn.row_factory = sqlite3.Row
        master.migrate_db(conn)
        conn.executescript("""
        INSERT INTO licenses(id,customer,activation_key_hash,plan,
            allowed_plans,issued_at,created_at,updated_at)
            VALUES('lic1','C','h1','social','["social"]',1,1,1);
        INSERT INTO orders(id,plan,allowed_plans,created_at,updated_at)
            VALUES('ord1','combined','["gaming","social"]',1,1);
        INSERT INTO gateways(id,name,created_at,updated_at)
            VALUES('gw1','GW',1,1);
        INSERT INTO nodes(id,gateway_id,tenant_id,name,plan,
            created_at,updated_at)
            VALUES('node1','gw1','tenant-a','Node','social',1,1);
        INSERT INTO node_users(id,node_id,username,plan,created_at,
            updated_at) VALUES('user1','node1','alice','combined',1,1);
        INSERT INTO resellers(id,username,password_hash,allowed_plans,
            bot_trial_plan,created_at,updated_at)
            VALUES('res1','seller','x','["social"]','combined',1,1);
        INSERT INTO resellers(id,username,password_hash,allowed_plans,
            bot_trial_plan,created_at,updated_at)
            VALUES('res2','noplan','x','[]','social',1,1);
        INSERT INTO sales_offers(id,owner,kind,plan,allowed_plans,
            duration_months,price,created_at,updated_at)
            VALUES('offer1','main','dns','combined','["combined"]',
                   1,1000,1,1);
        """)
        snapshot = json.dumps({
            "id": "offer1", "kind": "dns", "plan": "social",
            "allowed_plans": '["social"]', "duration_months": 1,
            "duration_days": 0, "traffic_cap_bytes": 0,
            "max_clients": 1, "price": 1000})
        conn.execute(
            "INSERT INTO sales_orders(id,owner,kind,offer_id,"
            "offer_title,offer_snapshot,price,created_at,updated_at) "
            "VALUES('sord1','main','dns','offer1',"
            "'ترکیبی · ۱ ماه',?,1000,1,1)", (snapshot,))
        settings = {
            "dns_sales_trial_plan": "social",
            "bot_trial_allowed_plans": '["social","combined"]',
            "plan_rules_json": json.dumps({
                "combined": ["enable_riot", "enable_discord",
                             "enable_social"],
                "social": ["enable_twitch"]}),
            "bot_offers_json": json.dumps([
                {"id": "card1", "plans": ["social"], "price": 10,
                 "duration_months": 1, "duration_days": 0,
                 "max_clients": 0, "volume_gb": 0, "enabled": True,
                 "label_fa": "", "label_en": ""}]),
            "bot_plans_json": json.dumps([
                {"plan": "social", "price": 50, "duration_months": 1},
                {"plan": "combined", "price": 100,
                 "duration_months": 1}]),
        }
        for key, value in settings.items():
            master.set_setting(conn, key, value)
        conn.commit()
        return conn

    def test_legacy_database_migrates_to_gaming(self):
        conn = self.legacy_db()
        master.migrate_db(conn)
        # Idempotent: a second run changes nothing further.
        master.migrate_db(conn)

        def one(sql):
            return conn.execute(sql).fetchone()[0]

        self.assertEqual(one("SELECT plan FROM licenses"), "gaming")
        self.assertEqual(
            json.loads(one("SELECT allowed_plans FROM licenses")),
            ["gaming"])
        self.assertEqual(one("SELECT plan FROM orders"), "gaming")
        self.assertEqual(
            json.loads(one("SELECT allowed_plans FROM orders")),
            ["gaming"])
        self.assertEqual(one("SELECT plan FROM nodes"), "gaming")
        self.assertEqual(one("SELECT plan FROM node_users"), "gaming")
        self.assertEqual(
            json.loads(one(
                "SELECT allowed_plans FROM resellers "
                "WHERE id='res1'")), ["gaming"])
        self.assertEqual(
            one("SELECT bot_trial_plan FROM resellers "
                "WHERE id='res1'"), "gaming")
        # Explicit empty allowance is preserved, trial still gaming.
        self.assertEqual(
            json.loads(one(
                "SELECT allowed_plans FROM resellers "
                "WHERE id='res2'")), [])
        self.assertEqual(
            one("SELECT bot_trial_plan FROM resellers "
                "WHERE id='res2'"), "gaming")
        self.assertEqual(
            one("SELECT plan FROM sales_offers"), "gaming")
        self.assertEqual(
            json.loads(one(
                "SELECT allowed_plans FROM sales_offers")),
            ["gaming"])
        order = conn.execute(
            "SELECT offer_title, offer_snapshot FROM sales_orders"
        ).fetchone()
        self.assertTrue(order[0].startswith("گیمینگ"))
        snap = json.loads(order[1])
        self.assertEqual(snap["plan"], "gaming")
        self.assertEqual(json.loads(snap["allowed_plans"]),
                         ["gaming"])

        self.assertEqual(
            master.get_setting(conn, "dns_sales_trial_plan"),
            "gaming")
        self.assertEqual(
            json.loads(master.get_setting(
                conn, "bot_trial_allowed_plans")), ["gaming"])
        self.assertEqual(
            json.loads(master.get_setting(conn, "plan_rules_json")),
            {"gaming": ["enable_riot"]})
        offers = json.loads(master.get_setting(conn, "bot_offers_json"))
        self.assertEqual(offers[0]["plans"], ["gaming"])
        plans = json.loads(master.get_setting(conn, "bot_plans_json"))
        self.assertEqual([(p["plan"], p["price"]) for p in plans],
                         [("gaming", 100)])
        # No retired plan value survives anywhere checked above.
        for table in ("licenses", "orders", "nodes", "node_users",
                      "sales_offers"):
            self.assertEqual(
                one("SELECT COUNT(*) FROM %s WHERE plan<>'gaming'"
                    % table), 0, table)
        conn.close()

    def test_legacy_backup_restore_migrates(self):
        tmp = tempfile.mkdtemp(prefix="wpd-gaming-restore-")
        conn = sqlite3.connect(os.path.join(tmp, "fresh.db"))
        conn.row_factory = sqlite3.Row
        master.migrate_db(conn)
        data = {
            "format": "RMD-PANEL-CENTRAL-BACKUP-2",
            "settings": {
                "dns_sales_trial_plan": "combined",
                "bot_trial_allowed_plans": '["social"]',
                "plan_rules_json": json.dumps(
                    {"social": ["enable_twitch"],
                     "combined": ["enable_steam", "enable_kick"]}),
            },
            "gateways": [{"id": "gw1", "name": "GW",
                          "created_at": 1, "updated_at": 1}],
            "nodes": [{"id": "node1", "gateway_id": "gw1",
                       "tenant_id": "tenant-a", "name": "Node",
                       "plan": "social", "created_at": 1,
                       "updated_at": 1}],
            "node_users": [{"id": "user1", "node_id": "node1",
                            "username": "alice", "plan": "combined",
                            "created_at": 1, "updated_at": 1}],
            "resellers": [{"id": "res1", "username": "seller",
                           "password_hash": "x",
                           "allowed_plans": '["combined"]',
                           "bot_trial_plan": "social",
                           "created_at": 1, "updated_at": 1}],
            "sales_offers": [{"id": "offer1", "owner": "main",
                              "kind": "dns", "plan": "social",
                              "allowed_plans": '["social"]',
                              "duration_months": 1, "price": 1000,
                              "created_at": 1, "updated_at": 1}],
        }
        master.restore_central_backup(None, conn, data)
        conn.commit()
        for sql in ("SELECT plan FROM nodes",
                    "SELECT plan FROM node_users",
                    "SELECT plan FROM sales_offers",
                    "SELECT bot_trial_plan FROM resellers"):
            self.assertEqual(conn.execute(sql).fetchone()[0],
                             "gaming", sql)
        self.assertEqual(
            json.loads(conn.execute(
                "SELECT allowed_plans FROM resellers").fetchone()[0]),
            ["gaming"])
        self.assertEqual(
            master.get_setting(conn, "dns_sales_trial_plan"),
            "gaming")
        self.assertEqual(
            json.loads(master.get_setting(conn, "plan_rules_json")),
            {"gaming": ["enable_steam"]})
        conn.close()


class GamingOnlyUiTest(unittest.TestCase):
    def test_admin_pages_only_gaming(self):
        client = make_client(self, now_fn=lambda: NOW)
        login(client)
        for path in ("/admin/nodes", "/admin/users",
                     "/admin/resellers", "/admin/sales",
                     "/admin/settings", "/admin/settings?tab=bot"):
            body = client.get(path)["body"]
            self.assertNotIn('value="social"', body, path)
            self.assertNotIn('value="combined"', body, path)
            self.assertNotIn("enable_social", body, path)
            self.assertNotIn("enable_discord", body, path)
            self.assertNotIn("enable_twitch", body, path)
        settings = client.get("/admin/settings")["body"]
        # The 17 gaming categories are the plan-rule checkboxes.
        self.assertIn('value="enable_riot"', settings)
        self.assertIn('value="enable_playstation"', settings)
        self.assertEqual(settings.count('name="plan_rule_gaming"'),
                         17)
        self.assertNotIn('name="plan_rule_social"', settings)
        self.assertNotIn('name="plan_rule_combined"', settings)


if __name__ == "__main__":
    unittest.main()
