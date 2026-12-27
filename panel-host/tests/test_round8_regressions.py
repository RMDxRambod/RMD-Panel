# -*- coding: utf-8 -*-
"""Round-8 regressions (14 bugs): gateway order expiry without
reservation + late-payment wallet credit, disabled-gateway
settlement, shared reseller-domain /status neutrality, pre-auth
body caps/deferral, periodic Telegram write-lock (reminder
claim+commit, budget, SQL window), heartbeat config_hash
contract + dedupe + no decrypt when unchanged, snapshot caps +
disk report, telegram dedupe retention off the webhook path,
streaming backup without indent/copies, miniapp effective
status, degraded/disabled-node server status, focus identity,
copy-fallback focus, narrow bottom-nav labels."""

import io
import json
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import miniapp  # noqa: E402
from test_dns_sales import DnsSalesTest, cb, msg  # noqa: E402
from test_gateways import FakeHttp  # noqa: E402
from test_panel_host import make_client  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AMOUNT = 100000


def source(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as fh:
        return fh.read()


class Round8Base(unittest.TestCase):
    def setUp(self):
        self.clock = [1_800_000_000]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0])
        self.db_path = self.client.db_path
        self.tmp = os.path.dirname(self.db_path)
        self.panel_app = master.PanelApp(master.load_config({
            "db_path": self.db_path,
            "now_fn": lambda: self.clock[0]}))

    def conn(self):
        return self.panel_app.db()


class GatewayExpiryTest(DnsSalesTest):
    def enable_zarinpal(self, enabled=True, merchant="m1"):
        self.enable_main_sales()
        conn = self.conn()
        config = {"zarinpal": {"enabled": enabled,
                               "merchant_id": merchant}}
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

    def buy_order(self):
        offer_id = self.add_offer("main", price=AMOUNT)
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        bot.process_update(msg(111, "/start"))
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        bot.process_update(cb(111, "ds:pay:gw:zarinpal"))
        return self.db("SELECT * FROM sales_orders")[0]

    def callback(self, order_id):
        environ = {
            "REQUEST_METHOD": "GET",
            "PATH_INFO": "/pay/callback/zarinpal/x",
            "QUERY_STRING": "Authority=A999&Status=OK",
            "CONTENT_LENGTH": "0", "CONTENT_TYPE": "",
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

    def test_plain_gateway_order_expires_and_late_payment_credits(self):
        self.enable_zarinpal()
        order = self.buy_order()
        self.assertEqual(order["discount_reserved"], 0)
        self.assertEqual(order["wallet_reserved"], 0)
        conn = self.conn()
        later = self.clock[0] + dns_sales.GATEWAY_ORDER_TTL + 1
        self.assertEqual(
            dns_sales.release_expired_discount_reservations(
                conn, now=later), 1)
        conn.commit()
        conn.close()
        expired = self.db("SELECT * FROM sales_orders")[0]
        self.assertEqual(expired["status"], "rejected")
        self.assertEqual(expired["decided_by"], "expired")
        # Late verified payment credits the buyer wallet once.
        self.callback(order["id"])
        self.callback(order["id"])
        rows = self.db(
            "SELECT * FROM sales_wallet_tx "
            "WHERE kind='late_payment'")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["amount"], AMOUNT)
        balance = self.db(
            "SELECT balance FROM sales_bot_users WHERE "
            "scope='main' AND telegram_user_id='111'")[0]
        self.assertEqual(balance["balance"], AMOUNT)

    def test_disabled_gateway_still_settles_existing_order(self):
        self.enable_zarinpal()
        order = self.buy_order()
        # Gateway disabled after the order was created: the paid
        # callback must still verify and deliver.
        self.enable_zarinpal(enabled=False)
        self.callback(order["id"])
        row = self.db("SELECT * FROM sales_orders")[0]
        self.assertEqual(row["status"], "approved")
        self.assertEqual(row["gateway_txn"], "777")

    def test_removed_credentials_record_tx_and_alert(self):
        self.enable_zarinpal()
        order = self.buy_order()
        self.enable_zarinpal(enabled=False, merchant="")
        self.callback(order["id"])
        row = self.db("SELECT * FROM sales_orders")[0]
        self.assertEqual(row["status"], "pending")
        self.assertEqual(row["gateway_txn"], "A999")
        logs = self.db(
            "SELECT * FROM sales_admin_log WHERE "
            "action='gateway_callback_unverifiable'")
        self.assertEqual(len(logs), 1)


class StatusNeutralityTest(Round8Base):
    def seed_gateway(self, conn, health="", node_enabled=1):
        now = self.clock[0]
        conn.execute(
            "INSERT INTO gateways(id,name,approval_status,enabled,"
            "last_heartbeat_at,last_health_status,created_at,"
            "updated_at) VALUES('gw1','secret','approved',1,?,?,?,?)",
            (now, health, now, now))
        conn.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,plan,"
            "enabled,created_at,updated_at) VALUES('n1','gw1','t1',"
            "'secret','gaming',?,?,?)", (node_enabled, now, now))
        conn.commit()

    def test_shared_reseller_domain_status_is_neutral(self):
        conn = self.conn()
        self.seed_gateway(conn)
        conn.close()
        self.client.cookies["wpd_lang"] = "fa"
        resp = self.client.request(
            "GET", "/status",
            headers={"Host": "reseller.example.com"})
        self.assertEqual(resp["status"], 200)
        self.assertNotIn("RMD PANEL", resp["body"])
        self.assertNotIn("آنلاین", resp["body"])
        # Round 22: no false offline on the shared domain.
        self.assertNotIn("آفلاین", resp["body"])
        self.assertIn("لینک فروشنده", resp["body"])

    def test_degraded_or_disabled_node_reads_offline(self):
        conn = self.conn()
        self.seed_gateway(conn, health="degraded")
        gw = master.get_gateway(conn, "gw1")
        self.assertTrue(master.gateway_online(gw, self.clock[0]))
        self.assertFalse(master.gateway_serving(
            conn, gw, self.clock[0]))
        conn.execute(
            "UPDATE gateways SET last_health_status=''")
        conn.execute("UPDATE nodes SET enabled=0")
        conn.commit()
        gw = master.get_gateway(conn, "gw1")
        self.assertFalse(master.gateway_serving(
            conn, gw, self.clock[0]))
        conn.execute("UPDATE nodes SET enabled=1")
        conn.commit()
        self.assertTrue(master.gateway_serving(
            conn, gw, self.clock[0]))
        conn.close()


class BodyCapTest(Round8Base):
    def request(self, path, length):
        environ = {
            "REQUEST_METHOD": "POST", "PATH_INFO": path,
            "QUERY_STRING": "", "CONTENT_LENGTH": str(length),
            "CONTENT_TYPE": "application/json",
            "wsgi.input": io.BytesIO(b"x" * min(length, 100)),
            "REMOTE_ADDR": "203.0.113.9",
            "HTTP_HOST": "panel.example.com",
        }
        return master.Request(self.panel_app, environ)

    def test_protocol_caps_and_deferral(self):
        req = self.request("/telegram/webhook", 2 * 1024 * 1024)
        self.assertTrue(req.body_too_large)
        req = self.request("/telegram/webhook", 512 * 1024)
        self.assertTrue(req.body_deferred)
        self.assertEqual(req.raw_body, b"")
        req = self.request("/api/node/join", 128 * 1024)
        self.assertTrue(req.body_too_large)
        req = self.request("/api/node/heartbeat", 16 * 1024 * 1024)
        self.assertTrue(req.body_too_large)
        req = self.request("/api/node/heartbeat", 1024 * 1024)
        self.assertTrue(req.body_deferred)
        self.assertEqual(req.raw_body, b"")

    def test_load_body_deadline_drops_partial(self):
        self.panel_app.cfg["body_read_deadline_seconds"] = 0.1

        class Slow:
            def read(self, n=-1):
                time.sleep(0.2)
                return b"x" * 10

        environ = {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/telegram/webhook",
            "QUERY_STRING": "", "CONTENT_LENGTH": "100000",
            "CONTENT_TYPE": "application/json",
            "wsgi.input": Slow(),
            "REMOTE_ADDR": "203.0.113.9",
            "HTTP_HOST": "panel.example.com",
        }
        req = master.Request(self.panel_app, environ)
        self.assertTrue(req.body_deferred)
        req.load_body()
        self.assertTrue(req.body_too_large)
        self.assertEqual(req.raw_body, b"")


class ReminderTest(DnsSalesTest):
    def test_reminder_claim_commit_budget_and_window(self):
        self.enable_main_sales()
        conn = self.conn()
        now = self.clock[0]
        # One user inside the 1-day window, one far outside the
        # 60-day SQL horizon (must not even be scanned/sent).
        for uid, expires in (("u1", now + 3600),
                             ("u2", now + 90 * 86400)):
            conn.execute(
                "INSERT INTO node_users(id,node_id,username,plan,"
                "enabled,expires_at,telegram_user_id,created_at,"
                "updated_at) VALUES(?,'node1',?,'gaming',1,?,"
                "'111',?,?)", (uid, uid, expires, now, now))
        conn.commit()
        sent = dns_sales.process_sales_reminders(
            self.panel_app, conn, transport=self.transport)
        conn.close()
        self.assertEqual(sent, 1)
        rows = self.db("SELECT * FROM sales_reminders")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["subject_id"], "u1")
        # Second run: dedupe claim already committed, no resend.
        conn = self.conn()
        self.assertEqual(dns_sales.process_sales_reminders(
            self.panel_app, conn, transport=self.transport), 0)
        conn.close()
        src = source("dns_sales.py")
        self.assertIn("reminder_budget_seconds", src)
        self.assertIn("reminder_max_per_run", src)
        self.assertIn("expires_at<=?", src)


class ConfigHashTest(DnsSalesTest):
    def test_unchanged_heartbeat_omits_config_and_secrets(self):
        conn = self.conn()
        now = self.clock[0]
        conn.execute(
            "INSERT INTO node_users(id,node_id,username,plan,"
            "enabled,expires_at,created_at,updated_at) VALUES"
            "('u1','node1','buyer1','gaming',1,?,?,?)",
            (now + 86400, now, now))
        conn.commit()
        gateway = master.get_gateway(conn, "gw1")
        config = master.gateway_config(
            conn, gateway, now, app=self.panel_app)
        self.assertTrue(config["config_hash"])
        self.assertFalse(config["config_unchanged"])
        # No third copy of the users.
        self.assertNotIn("users", config["nodes"][0])
        client = config["tenants"][0]["clients"][0]
        self.assertTrue(client["token"])
        self.assertNotIn("enc:", client["token"])
        # Usage movement alone must not flip the hash.
        conn.execute(
            "UPDATE node_users SET usage_bytes=999999 WHERE id='u1'")
        conn.commit()
        again = master.gateway_config(
            conn, gateway, now, app=self.panel_app,
            known_hash=config["config_hash"])
        self.assertTrue(again["config_unchanged"])
        self.assertEqual(again["tenants"], [])
        # A real change flips it and the full config returns.
        conn.execute(
            "UPDATE node_users SET enabled=0 WHERE id='u1'")
        conn.commit()
        changed = master.gateway_config(
            conn, gateway, now, app=self.panel_app,
            known_hash=config["config_hash"])
        self.assertFalse(changed["config_unchanged"])
        self.assertNotEqual(changed["config_hash"],
                            config["config_hash"])
        conn.close()


class SnapshotBackupTest(Round8Base):
    def test_unconfirmed_snapshot_cap_and_disk_report(self):
        conn = self.conn()
        paths = []
        for _ in range(master.SNAPSHOT_MAX_UNCONFIRMED + 3):
            self.clock[0] += 1
            paths.append(master._snapshot_before_restore(
                self.panel_app, conn))
        conn.close()
        snaps = master._list_pre_restore_snapshots(self.panel_app)
        unconfirmed = [s for s in snaps if not s["confirmed"]]
        self.assertLessEqual(
            len(unconfirmed), master.SNAPSHOT_MAX_UNCONFIRMED)
        self.assertTrue(os.path.exists(paths[-1]))
        report = master._snapshot_disk_report(self.panel_app)
        self.assertEqual(report["unconfirmed_count"],
                         len(unconfirmed))
        self.assertIsNotNone(report["prune_warning"])

    def test_streaming_backup_no_indent_and_cap_abort(self):
        conn = self.conn()
        payload, rows = master.build_central_backup_bytes(
            self.panel_app, conn, include_secrets=True)
        self.assertNotIn(b"\n", payload)
        data = json.loads(payload.decode("utf-8"))
        self.assertEqual(data["format"],
                         "RMD-PANEL-CENTRAL-BACKUP-2")
        encrypted = master.encrypt_backup(self.panel_app, payload)
        self.assertNotIn(b"\n", encrypted)
        self.assertEqual(
            master.decrypt_backup(self.panel_app, encrypted),
            payload)
        counts = master.verify_backup_restore(
            self.panel_app, conn, payload=payload,
            encrypted=encrypted)
        self.assertIn("settings", counts)
        with self.assertRaises(ValueError):
            master.build_central_backup_bytes(
                self.panel_app, conn, include_secrets=True,
                max_bytes=64)
        conn.close()


class DedupeRetentionTest(Round8Base):
    def test_webhook_does_not_delete_dedupe_rows(self):
        src = source("app.py")
        self.assertNotIn(
            '"DELETE FROM telegram_updates WHERE processed_at<?",\n'
            '            (app.now() - 30 * 86400,))', src)
        self.assertIn("idx_telegram_updates_processed", src)
        conn = self.conn()
        indexes = {row[1] for row in conn.execute(
            "PRAGMA index_list(telegram_updates)").fetchall()}
        self.assertIn("idx_telegram_updates_processed", indexes)
        conn.close()


class EffectiveStatusTest(DnsSalesTest):
    def test_quota_and_reseller_wallet_hide_cause(self):
        rid = self.make_reseller()
        conn = self.conn()
        now = self.clock[0]
        conn.execute(
            "INSERT INTO node_users(id,node_id,reseller_id,"
            "username,plan,enabled,expires_at,traffic_cap_bytes,"
            "usage_bytes,created_at,updated_at) VALUES"
            "('u1','node1',?,'buyer1','gaming',1,?,100,100,?,?)",
            (rid, now + 86400, now, now))
        conn.commit()
        user = master.get_node_user(conn, "u1")
        # Quota exhausted: not active, generic disabled.
        self.assertEqual(
            master.effective_user_status_key(conn, user, now),
            "disabled")
        conn.execute(
            "UPDATE node_users SET usage_bytes=0 WHERE id='u1'")
        conn.commit()
        user = master.get_node_user(conn, "u1")
        self.assertEqual(
            master.effective_user_status_key(conn, user, now),
            "active")
        # Reseller wallet suspended/empty: same generic disabled,
        # the cause (reseller wallet) is not disclosed.
        master.ensure_reseller_wallet(conn, rid, now=now)
        conn.execute(
            "UPDATE reseller_wallets SET billing_mode='payg',"
            "balance_micro=0,suspended=1 WHERE reseller_id=?",
            (rid,))
        conn.commit()
        self.assertEqual(
            master.effective_user_status_key(conn, user, now),
            "disabled")
        conn.close()
        self.assertIn("effective_user_status_key",
                      source("miniapp.py"))


class FrontendContractTest(unittest.TestCase):
    def test_focus_copy_and_nav_contracts(self):
        mini = miniapp.page_html("main")
        self.assertIn("captureFocus", mini)
        self.assertIn("restoreFocus(savedFocus)", mini)
        self.assertIn("alreadyOpen", mini)
        self.assertIn('data-nav="', mini)
        self.assertIn('aria-label="', mini)
        self.assertIn('"اشتراک من"', mini)
        self.assertIn('"🎮 اشتراک"', mini)
        self.assertNotIn('"🎮 اشتراک من"', mini)
        app_src = source("app.py")
        self.assertIn("prev.focus({preventScroll:true})", app_src)
        self.assertIn("bottom_links", app_src)
        self.assertIn('aria-label="%s">IP</a>', app_src)


if __name__ == "__main__":
    unittest.main()
