# -*- coding: utf-8 -*-
"""Host/server parity regressions (11 audit items).

Sidebar pages, node benchmark, auto-update default, PAYG cap
grandfathering, trial without end, buyer-text scrub, webhook
cap + API-key rotation, disabled-node reinstall/update,
portable passphrase backup, 15-gateway settings tree, and
limit=0 pagination.
"""

import json
import os
import sqlite3
import sys
import tempfile
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import gateways as gw  # noqa: E402
import test_dns_sales as _ds  # noqa: E402

NOW = 1_800_000_000


class ParityTest(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "enable_main_sales"):
            setattr(self, name,
                    getattr(_ds.DnsSalesTest, name).__get__(self))
        _ds.DnsSalesTest.setUp(self)

    def sql(self, statement, params=()):
        conn = self.conn()
        conn.execute(statement, params)
        conn.commit()
        conn.close()

    # 1: standalone sidebar pages; Advanced keeps everything --
    def test_sidebar_pages(self):
        for path in ("/admin/policies", "/admin/logs",
                     "/admin/guide", "/admin/api"):
            resp = self.client.get(path)
            self.assertEqual(resp["status"], 200, path)
            self.assertIn('href="%s"' % path, resp["body"])
        policies = self.client.get("/admin/policies")["body"]
        self.assertIn("/admin/settings/plan-rules", policies)
        logs = self.client.get("/admin/logs")["body"]
        self.assertIn('action="/admin/logs"', logs)
        api = self.client.get("/admin/api")["body"]
        self.assertIn("/admin/advanced/api-keys", api)
        self.assertIn("/admin/advanced/webhooks", api)
        advanced = self.client.get(
            "/admin/settings?tab=advanced")["body"]
        # Nothing was removed from Advanced.
        self.assertIn("/admin/settings/plan-rules", advanced)
        self.assertIn("/admin/advanced/api-keys", advanced)
        self.assertIn("/admin/advanced/webhooks", advanced)
        # Operator: Policies/Guide open, Logs/API refused.
        self.assertFalse(master.admin_role_forbidden(
            "operator", "/admin/policies", "GET"))
        self.assertFalse(master.admin_role_forbidden(
            "operator", "/admin/guide", "GET"))
        self.assertTrue(master.admin_role_forbidden(
            "operator", "/admin/logs", "GET"))
        self.assertTrue(master.admin_role_forbidden(
            "operator", "/admin/api", "GET"))

    # 2: upstream benchmark via heartbeat ---------------------
    def test_benchmark_flow(self):
        conn = self.conn()
        gateway = master.get_gateway(conn, "gw1")
        # Offline node: honest refusal, no fake pending.
        self.assertEqual(
            master._start_node_benchmark(
                conn, gateway, NOW, "", actor="admin"),
            "offline")
        conn.rollback()
        self.sql("UPDATE gateways SET last_heartbeat_at=? "
                 "WHERE id='gw1'", (NOW,))
        gateway = master.get_gateway(conn, "gw1")
        self.assertIsNone(master._start_node_benchmark(
            conn, gateway, NOW, "", actor="admin"))
        conn.commit()
        gateway = master.get_gateway(conn, "gw1")
        directive = master._benchmark_directive(gateway, NOW)
        self.assertEqual(set(directive),
                         {"id", "requested_at", "expires_at"})
        # Duplicate while pending.
        self.assertEqual(
            master._start_node_benchmark(
                conn, gateway, NOW, "", actor="admin"),
            "duplicate")
        conn.rollback()
        # Node reports a result through the heartbeat parser.
        fields = master.parse_node_fields(types.SimpleNamespace(
            json_body={"benchmark_result": {
                "id": directive["id"], "state": "succeeded",
                "message": "ok", "updated_at": NOW + 5,
                "upstreams": [
                    {"address": "1.1.1.1", "latency_ms": 12.5,
                     "hits": 3, "errors": 0}]}}))
        self.assertIsNotNone(fields)
        master._record_benchmark_result(
            conn, gateway, fields, NOW + 5)
        conn.commit()
        gateway = master.get_gateway(conn, "gw1")
        self.assertEqual(
            master._benchmark_effective_state(gateway, NOW + 6),
            "succeeded")
        html = master._benchmark_panel_html(
            "en", gateway, NOW + 6, "csrf",
            "/admin/nodes/gateways/gw1/benchmark")
        self.assertIn("1.1.1.1", html)
        self.assertIn("12.5 ms", html)
        # Round 31: a malformed report field no longer
        # rejects the whole heartbeat (that 400 closed the
        # node as unknown_status); it is clamped/ignored.
        fields = master.parse_node_fields(
            types.SimpleNamespace(json_body={
                "benchmark_result": {
                    "id": directive["id"], "state": "succeeded",
                    "upstreams": [{"address": "x",
                                   "latency_ms": -1}]}}))
        self.assertIsNotNone(fields)
        self.assertEqual(
            fields["benchmark_result"]["upstreams"][0]
            ["latency_ms"], 0.0)
        conn.close()

    def test_benchmark_old_node_expires_honestly(self):
        self.sql("UPDATE gateways SET last_heartbeat_at=? "
                 "WHERE id='gw1'", (NOW,))
        conn = self.conn()
        gateway = master.get_gateway(conn, "gw1")
        self.assertIsNone(master._start_node_benchmark(
            conn, gateway, NOW, "", actor="admin"))
        conn.commit()
        gateway = master.get_gateway(conn, "gw1")
        later = NOW + master.NODE_BENCHMARK_TTL_SECONDS + 1
        self.assertEqual(
            master._benchmark_effective_state(gateway, later),
            "expired")
        self.assertIsNone(
            master._benchmark_directive(gateway, later))
        html = master._benchmark_panel_html(
            "en", gateway, later, "csrf", "/x")
        self.assertIn("older", html)
        self.assertIn("node update", html)
        # Disabled node: refused, no directive.
        self.sql("UPDATE gateways SET enabled=0 WHERE id='gw1'")
        gateway = master.get_gateway(conn, "gw1")
        self.assertEqual(
            master._start_node_benchmark(
                conn, gateway, later, "", actor="admin"),
            "disabled")
        conn.rollback()
        self.assertIsNone(
            master._benchmark_directive(gateway, NOW))
        conn.close()

    # 3: auto-update default on for fresh installs only -------
    def test_auto_update_default(self):
        # This test DB was created fresh by make_client.
        rows = self.db(
            "SELECT value FROM settings WHERE "
            "key='auto_update_enabled'")
        self.assertEqual(rows[0]["value"], "1")
        # Existing install without the key stays untouched:
        # simulate by deleting the key and re-migrating.
        self.sql("DELETE FROM settings WHERE "
                 "key='auto_update_enabled'")
        conn = self.conn()
        master._migrate_db_inner(conn)
        conn.commit()
        conn.close()
        self.assertEqual(self.db(
            "SELECT value FROM settings WHERE "
            "key='auto_update_enabled'"), [])
        # Explicit off is preserved across migration.
        self.sql("INSERT INTO settings(key,value) VALUES"
                 "('auto_update_enabled','0')")
        conn = self.conn()
        master._migrate_db_inner(conn)
        conn.commit()
        conn.close()
        self.assertEqual(self.db(
            "SELECT value FROM settings WHERE "
            "key='auto_update_enabled'")[0]["value"], "0")

    # 4: PAYG cap grandfathering ------------------------------
    def test_payg_cap_grandfather(self):
        rid = self.make_reseller(max_users=1)
        conn = self.conn()
        master.ensure_reseller_wallet(
            conn, rid, mode="payg", now=NOW)
        conn.execute(
            "UPDATE reseller_wallets SET balance_micro=? "
            "WHERE reseller_id=?", (10 ** 12, rid))
        conn.commit()
        reseller = master.get_reseller(conn, rid)
        # Legacy PAYG (flag 0): cap does not bind.
        self.assertFalse(
            master.user_cap_binds(reseller, "payg"))
        self.assertTrue(
            master.user_cap_binds(reseller, "legacy"))
        self.assertTrue(
            master.user_cap_binds(reseller, "trial"))
        # Explicit product cap (flag 1): binds in PAYG too.
        conn.execute(
            "UPDATE resellers SET user_cap_enforced=1 "
            "WHERE id=?", (rid,))
        conn.commit()
        reseller = master.get_reseller(conn, rid)
        self.assertTrue(master.user_cap_binds(reseller, "payg"))
        conn.close()

    # 5: trial without end is not unlimited free --------------
    def test_trial_no_end_converts(self):
        rid = self.make_reseller()
        conn = self.conn()
        master.ensure_reseller_wallet(
            conn, rid, mode="trial", now=NOW, trial_ends_at=None)
        conn.execute(
            "UPDATE reseller_wallets SET billing_mode='trial',"
            "trial_ends_at=NULL,balance_micro=0,suspended=0,"
            "last_billed_at=? WHERE reseller_id=?",
            (NOW - 30 * 86400, rid))
        conn.commit()
        wallet = master.bill_reseller_wallet(conn, rid, NOW)
        conn.commit()
        self.assertEqual(wallet["billing_mode"], "payg")
        self.assertEqual(wallet["balance_micro"], 0)
        # No back-billing of the free past.
        self.assertEqual(wallet["last_billed_at"], NOW)
        conn.close()

    def test_trial_form_requires_end(self):
        rid = self.make_reseller()
        req = types.SimpleNamespace(
            lang="en",
            form={"username": "trialx", "password": "secret123",
                  "name": "t", "brand_name": "t",
                  "max_users": "5", "traffic_cap_gb": "10",
                  "expires_at_input": "",
                  "billing_mode": "trial", "node_mode": "own"},
            form_multi={})
        conn = self.conn()
        existing = master.get_reseller(conn, rid)
        values, error = master.parse_reseller_form(
            self.panel_app, req, conn, existing)
        conn.close()
        self.assertIsNone(values)
        self.assertIn("trial", error.lower())

    # 6: buyer-text scrub --------------------------------------
    def test_scrub_buyer_text(self):
        ordinary = "سلام! اشتراک شما فعال شد، ممنون از خریدتون 🌹"
        self.assertEqual(
            dns_sales.scrub_buyer_text(ordinary), ordinary)
        self.assertEqual(
            dns_sales.scrub_buyer_text(
                "لینک: panel.example.com/sub"),
            "لینک: اشتراک/sub")
        # A forbidden reference (built from the obfuscated
        # pattern itself, never written plain) is replaced.
        pattern = dns_sales._FORBIDDEN_BUYER_REFS[0][0]
        sample = pattern.pattern
        # The pattern may contain regex syntax; only assert
        # when it is a plain literal.
        if all(ch.isalnum() or ch in " -_." for ch in sample):
            scrubbed = dns_sales.scrub_buyer_text(
                "x %s y" % sample)
            self.assertNotIn(sample, scrubbed)
        markup = {"inline_keyboard": [[
            {"text": "panel.example.com", "callback_data": "a"}]]}
        scrubbed_markup = dns_sales._scrub_markup(markup)
        self.assertEqual(
            scrubbed_markup["inline_keyboard"][0][0]["text"],
            "اشتراک")
        self.assertEqual(
            markup["inline_keyboard"][0][0]["text"],
            "panel.example.com")

    # 7: webhook cap + key rotation never resurrects ----------
    def test_webhook_cap(self):
        conn = self.conn()
        for i in range(master.MAX_WEBHOOKS):
            master.create_webhook(
                self.panel_app, conn, "w%d" % i,
                "https://example.org/hook", ["reseller.created"],
                now=NOW)
        conn.commit()
        with self.assertRaises(ValueError):
            master.create_webhook(
                self.panel_app, conn, "one-too-many",
                "https://example.org/hook", ["reseller.created"],
                now=NOW)
        conn.rollback()
        count = conn.execute(
            "SELECT COUNT(*) c FROM webhooks").fetchone()["c"]
        self.assertEqual(count, master.MAX_WEBHOOKS)
        conn.close()

    def test_rotate_revoked_or_expired_key(self):
        conn = self.conn()
        row, _raw = master.create_api_key(
            conn, "k1", ["read"], now=NOW)
        conn.commit()
        conn.execute(
            "UPDATE api_keys SET revoked_at=?,enabled=0 "
            "WHERE id=?", (NOW, row["id"]))
        conn.commit()
        rotated, raw = master.rotate_api_key(
            conn, row["id"], now=NOW + 1)
        self.assertIsNone(rotated)
        self.assertEqual(raw, "")
        conn.rollback()
        row2, _raw2 = master.create_api_key(
            conn, "k2", ["read"], expires_at=NOW + 100, now=NOW)
        conn.commit()
        rotated2, raw2 = master.rotate_api_key(
            conn, row2["id"], now=NOW + 200)
        conn.commit()
        self.assertTrue(raw2)
        # Expiry untouched: the fresh secret is still expired.
        self.assertEqual(rotated2["expires_at"], NOW + 100)
        conn.close()

    # 8: disabled node reinstall/update + deadlines -----------
    def test_disabled_node_reinstall(self):
        self.sql("UPDATE gateways SET enabled=0 WHERE id='gw1'")
        conn = self.conn()
        gateway = master.get_gateway(conn, "gw1")
        self.assertEqual(
            master._start_node_reinstall(
                conn, gateway, NOW, False, "", actor="admin"),
            "disabled")
        conn.rollback()
        conn.close()
        resp = self.client.post_form(
            "/admin/nodes/gateways/gw1/update-latest", {})
        self.assertIn(resp["status"], (400, 403))
        resp = self.client.post_form(
            "/admin/nodes/gateways/gw1/update-directive",
            {"update_version": "9.9.9",
             "update_url": "https://x/y.zip",
             "update_sha256": "a" * 64})
        self.assertIn(resp["status"], (400, 403))

    def test_reinstall_deadlines(self):
        self.sql(
            "UPDATE gateways SET reinstall_id='rid-1',"
            "reinstall_state='pending',reinstall_requested_at=?,"
            "reinstall_expires_at=? WHERE id='gw1'",
            (NOW, NOW + 30 * 60))
        conn = self.conn()
        gateway = master.get_gateway(conn, "gw1")
        self.assertEqual(
            master._reinstall_effective_state(
                gateway, NOW + 30 * 60 + 1), "expired")
        self.sql(
            "UPDATE gateways SET reinstall_state='running',"
            "reinstall_status_updated_at=? WHERE id='gw1'",
            (NOW,))
        gateway = master.get_gateway(conn, "gw1")
        self.assertEqual(
            master._reinstall_effective_state(
                gateway, NOW + 45 * 60 + 1), "unknown")
        self.assertEqual(
            master._reinstall_effective_state(
                gateway, NOW + 44 * 60), "running")
        conn.close()

    # 9: portable passphrase backup ---------------------------
    FIXTURE_PLAIN = (
        '{"schema":2,"version":"1.0.47","clients":[],'
        '"policies":[],"settings":{},"resellers":[],'
        '"reseller_wallets":[],"reseller_wallet_tx":[],'
        '"reseller_user_billing":[],"gateways":[],'
        '"logical_nodes":[],"join_codes":[]}')
    FIXTURE_ARCHIVE = (
        '{"format":"rmd-panel-backup-v1","kdf":"argon2id",'
        '"kdf_params":{"time":3,"memory_kib":65536,'
        '"threads":4,"key_len":32},"cipher":"aes-256-gcm",'
        '"aad":"rmd-panel-backup-v1",'
        '"salt":"AAECAwQFBgcICQoLDA0ODw==",'
        '"nonce":"EBESExQVFhcYGRob",'
        '"ciphertext":"c6Fz9mfehBLVn+xndCKLtD1+ZkF7aaht1lu3'
        'AfoxtjpaiN/ICRRYhgLxU9swoU2r2AGXhu2qdj8CtUyKEYzAEh'
        'YpP5jevP6wZH+Db2V1Ig6U7LkmH6B4PoDe4mqK7bVizXdh++kH'
        'pi99lSHkFPY7nfhLp73lt/glz9e8g2L4i6l3PVlmpRB0SWnXPy'
        'OG29Q0iQJNPxa668XrMCM3siZcx/oISBomz9OuJ9QOHRtuOxHR'
        'umZ8gEtcnikFDP8jPeqelFDavj7HeWsYDKiRRCZOsK5fmRdCXLT'
        'jukkrgqlXzhWr","created_at":0,"version":"1.0.47"}')

    def test_portable_fixture(self):
        if not master.portable_backup_available():
            self.skipTest("no Argon2id/AES-GCM backend")
        plain = master.decrypt_portable_backup(
            self.FIXTURE_ARCHIVE.encode(),
            "portable-passphrase")
        self.assertEqual(plain.decode(), self.FIXTURE_PLAIN)
        archive = master.encrypt_portable_backup(
            self.FIXTURE_PLAIN.encode(), "portable-passphrase",
            salt=bytes(range(16)),
            nonce=bytes(range(16, 28)),
            created_at=0, version="1.0.47")
        self.assertEqual(
            json.loads(archive)["ciphertext"],
            json.loads(self.FIXTURE_ARCHIVE)["ciphertext"])
        with self.assertRaises(ValueError):
            master.decrypt_portable_backup(
                self.FIXTURE_ARCHIVE.encode(), "wrong-passphrase")
        with self.assertRaises(ValueError):
            master.encrypt_portable_backup(
                b"{}", "short")

    def test_portable_round_trip_and_server_import(self):
        if not master.portable_backup_available():
            self.skipTest("no Argon2id/AES-GCM backend")
        rid = self.make_reseller(max_users=7)
        self.sql("UPDATE resellers SET user_cap_enforced=1 "
                 "WHERE id=?", (rid,))
        conn = self.conn()
        archive, _skipped = master.build_portable_backup_archive(
            self.panel_app, conn, "portable-passphrase")
        payload = json.loads(master.decrypt_portable_backup(
            archive, "portable-passphrase"))
        conn.close()
        self.assertEqual(payload["schema"], 2)
        for section in ("clients", "policies", "settings",
                        "resellers", "reseller_wallets",
                        "reseller_wallet_tx",
                        "reseller_user_billing", "gateways",
                        "logical_nodes", "join_codes",
                        "host_backup"):
            self.assertIn(section, payload)
        self.assertTrue(
            payload["resellers"][0]["user_cap_enforced"])
        # Server-shaped archive (no host_backup) imports with
        # mapping; internal gateway/node are skipped and its
        # client lands on the placeholder node, not dropped.
        server_payload = {
            "schema": 2, "version": master.PANEL_VERSION,
            "clients": [{
                "id": "c1", "uuid": "", "name": "buyer1",
                "token": "tok-123", "allowed_ips": ["203.0.113.9"],
                "traffic_limit_gb": 10, "max_clients": 2,
                "traffic_used_bytes": 123,
                "expires_at": "2030-01-01T00:00:00Z",
                "created_at": "2026-01-01T00:00:00Z",
                "last_seen": "0001-01-01T00:00:00Z",
                "enabled": True, "note": "",
                "custom_policies": [], "profile_plan": "gaming",
                "register_secret": "reg-123",
                "traffic_reset_cycle": "",
                "owner_reseller_id": "",
                "node_id": "default-internal-node"}],
            "policies": [{
                "key": "enable_steam", "name": "Steam",
                "category": "gaming", "enabled": True,
                "custom_domains": []}],
            "settings": {"allow_all": True},
            "resellers": [], "reseller_wallets": [],
            "reseller_wallet_tx": [], "reseller_user_billing": [],
            "gateways": [{
                "id": "default-internal", "name": "internal",
                "enabled": True, "is_internal": True,
                "approval_status": "approved",
                "config_version": 1}],
            "logical_nodes": [{
                "id": "default-internal-node",
                "gateway_id": "default-internal",
                "tenant_id": "default-internal", "name": "n",
                "enabled": True, "is_internal": True,
                "plan": "gaming"}],
            "join_codes": []}
        archive2 = master.encrypt_portable_backup(
            json.dumps(server_payload).encode(),
            "portable-passphrase", created_at=NOW,
            version=master.PANEL_VERSION)
        conn = self.conn()
        counts = master.restore_portable_backup_archive(
            self.panel_app, conn, archive2,
            "portable-passphrase")
        conn.commit()
        conn.close()
        self.assertEqual(counts["clients"], 1)
        self.assertEqual(counts["clients_on_placeholder_node"], 1)
        user = self.db(
            "SELECT * FROM node_users WHERE id='c1'")[0]
        self.assertEqual(user["username"], "buyer1")
        self.assertEqual(user["registered_ip"], "203.0.113.9")
        self.assertEqual(
            master.decrypt_secret(
                self.panel_app, user["sub_token_enc"]),
            "tok-123")
        self.assertEqual(self.db(
            "SELECT value FROM settings WHERE "
            "key='access_allow_all'")[0]["value"], "1")
        # Wrong passphrase changes nothing.
        conn = self.conn()
        with self.assertRaises(ValueError):
            master.restore_portable_backup_archive(
                self.panel_app, conn, archive2,
                "wrong-passphrase")
        conn.rollback()
        conn.close()

    # 10: every gateway separate in the bot settings tree -----
    def test_gateway_settings_tree(self):
        self.assertEqual(len(gw.GATEWAYS), 15)
        tree_keys = [entry[1] for entry in
                     dns_sales.SALES_SETTINGS_TREE
                     if entry[0] == "pay"]
        for gateway_id in gw.GATEWAYS:
            self.assertIn(gateway_id, tree_keys)

    # 11: limit=0 means the default page size -----------------
    def test_pagination_limit_zero(self):
        for raw, expected in (("0", 100), ("-5", 100),
                              ("abc", 100), ("", 100),
                              ("10", 10), ("9999", 500)):
            req = types.SimpleNamespace(
                query={"limit": raw, "offset": "0"})
            limit, _offset = master._rest_pagination(req)
            self.assertEqual(limit, expected, raw)


if __name__ == "__main__":
    unittest.main()
