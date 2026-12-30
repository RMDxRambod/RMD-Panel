# -*- coding: utf-8 -*-
"""Panel <-> Go node-agent contract + central backup/restore.

The payloads below are shaped exactly like internal/nodeagent
(JoinRequest/HeartbeatRequest) and the assertions mirror what the
agent parses (JoinResponse/HeartbeatResponse/RemoteConfig), so a
field rename on either side fails here instead of on a live node.

Run from panel-host/:
    python3 -m unittest tests.test_panel_agent_contract -v
"""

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
from test_panel_host import login, make_client  # noqa: E402

CONNECT = {"Host": "connect.example.com"}
JOIN_CODE_RE = re.compile(r"(rmd_join_[A-Za-z0-9_-]+)")


def agent_join_payload(code, instance="inst-agent-1"):
    """internal/nodeagent.JoinRequest, gateway mode."""
    return {
        "join_code": code, "instance_id": instance, "mode": "gateway",
        "name": "gw-agent", "version": "2.2.0",
        "bind_ip": "203.0.113.5", "public_ip": "203.0.113.5",
        "domain": "gw.example.com", "hostname": "node1",
        "key_fingerprint": "ab" * 32,
        "ports": {"dns": 53, "http": 80, "https": 443},
    }


def agent_heartbeat_payload(node_id, instance="inst-agent-1",
                            applied=0):
    """internal/nodeagent.HeartbeatRequest."""
    return {
        "node_id": node_id, "instance_id": instance, "mode": "gateway",
        "name": "gw-agent", "version": "2.2.0",
        "bind_ip": "203.0.113.5", "public_ip": "203.0.113.5",
        "domain": "gw.example.com", "hostname": "node1",
        "key_fingerprint": "ab" * 32,
        "ports": {"dns": 53, "http": 80, "https": 443},
        "state": "serving", "enabled": True, "serving": True,
        "config_version": applied,
        "health": {"state": "serving", "serving": True,
                   "enabled": True, "config_version": applied,
                   "uptime_sec": 3600},
        "usage": {"boot_id": "boot-1", "uptime_sec": 3600,
                  "dns_queries": 10, "bytes_sent": 1000,
                  "bytes_recv": 2000, "cpu_percent": 12.5,
                  "mem_percent": 40.0, "active_relays": 2},
        "tenants": [{
            "tenant_id": "tenant-a", "enabled": True, "clients": 1,
            "traffic_used_bytes": 3000, "dns_queries": 10,
            "client_usage": [{"id": "USERID-PLACEHOLDER",
                              "traffic_used_bytes": 2500,
                              "enabled": True}],
        }],
    }


class PanelAgentContractTest(unittest.TestCase):
    def setUp(self):
        self.clock = [1_800_000_000]
        self.client = make_client(self, now_fn=lambda: self.clock[0])
        login(self.client)

    def db(self, sql, params=()):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        try:
            return [dict(r) for r in conn.execute(sql, params).fetchall()]
        finally:
            conn.close()

    def create_gateway_with_user(self):
        resp = self.client.post_form("/admin/nodes/gateways/new",
                                     {"name": "gw-agent"})
        code = JOIN_CODE_RE.search(resp["body"]).group(1)
        gateway_id = self.db("SELECT id FROM gateways")[0]["id"]
        resp = self.client.post_form("/admin/nodes/logical/new", {
            "gateway_id": gateway_id, "name": "Tenant A",
            "tenant_id": "tenant-a", "plan": "gaming",
            "sni_domains": "a.example.com\ncdn.example.com",
            "registered_user_ips": "203.0.113.10"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        node_id = self.db("SELECT id FROM nodes")[0]["id"]
        resp = self.client.post_form("/admin/nodes/users/new", {
            "node_id": node_id, "customer": "Cust", "username": "alice",
            "plan": "combined",
            "traffic_cap_gb": "10", "max_clients": "3",
            "expires_at_input": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        user_id = self.db("SELECT id FROM node_users")[0]["id"]
        # Simulate the IP registered by the user from the sub link.
        conn = sqlite3.connect(self.client.db_path)
        conn.execute(
            "UPDATE node_users SET registered_ip='203.0.113.10' "
            "WHERE id=?", (user_id,))
        conn.commit()
        conn.close()
        return gateway_id, node_id, user_id, code

    def join(self, code, instance="inst-agent-1"):
        return self.client.request(
            "POST", "/api/node/join",
            json_body=agent_join_payload(code, instance),
            headers=CONNECT)

    def heartbeat(self, credential, payload):
        return self.client.request(
            "POST", "/api/node/heartbeat", json_body=payload,
            headers=dict(CONNECT, Authorization="Bearer " + credential))

    def approved(self):
        gateway_id, node_id, user_id, code = \
            self.create_gateway_with_user()
        data = json.loads(self.join(code)["body"])
        provisional = data["credential"]
        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/approve" % gateway_id, {})
        self.assertEqual(resp["status"], 302)
        payload = agent_heartbeat_payload(gateway_id)
        payload["tenants"][0]["client_usage"][0]["id"] = user_id
        resp = self.heartbeat(provisional, payload)
        self.assertEqual(resp["status"], 200, resp["body"])
        data = json.loads(resp["body"])
        final = data["credential"]
        resp = self.heartbeat(final, payload)
        self.assertEqual(resp["status"], 200, resp["body"])
        return gateway_id, node_id, user_id, final, data

    def test_agent_join_pending_no_config_and_idempotent_retry(self):
        gateway_id, _node, _user, code = self.create_gateway_with_user()
        resp = self.join(code)
        self.assertEqual(resp["status"], 200, resp["body"])
        data = json.loads(resp["body"])
        # Fields the Go agent requires/parses.
        self.assertEqual(data["node_id"], gateway_id)
        self.assertEqual(data["gateway_id"], gateway_id)
        self.assertEqual(data["heartbeat_interval_sec"], 30)
        self.assertEqual(data["status"], "pending_approval")
        self.assertFalse(data["enabled"])
        config = data["config"]
        self.assertEqual(config["tenants"], [])
        self.assertEqual(config["nodes"], [])
        self.assertEqual(config["users"], [])
        # Agent-reported public_ip is recorded for approval.
        row = self.db("SELECT * FROM gateways WHERE id=?",
                      (gateway_id,))[0]
        self.assertEqual(row["server_ip"], "203.0.113.5")
        self.assertEqual(row["last_reported_ip"], "203.0.113.5")
        # Lost response: same code + same instance retries safely and
        # returns the same provisional credential.
        resp = self.join(code)
        self.assertEqual(resp["status"], 200, resp["body"])
        retry = json.loads(resp["body"])
        self.assertEqual(retry["credential"], data["credential"])
        self.assertEqual(retry["node_id"], gateway_id)
        # Same code from a different instance is a duplicate.
        resp = self.join(code, instance="inst-other")
        self.assertEqual(resp["status"], 409, resp["body"])
        self.assertEqual(json.loads(resp["body"])["code"],
                         "join_code_used")

    def test_approved_config_tenants_clients_and_agent_usage(self):
        gateway_id, node_id, user_id, final, data = self.approved()
        self.assertEqual(data["node_id"], gateway_id)
        self.assertEqual(data["heartbeat_interval_sec"], 5)  # round 63 fast poll, config pending
        config = data["config"]
        self.assertTrue(config["enabled"])
        # Canonical agent shape: tenants[]/clients[].
        self.assertEqual(len(config["tenants"]), 1)
        tenant = config["tenants"][0]
        self.assertEqual(tenant["tenant_id"], "tenant-a")
        self.assertTrue(tenant["enabled"])
        self.assertEqual(tenant["domain"], "a.example.com")
        self.assertEqual(tenant["sni_domains"],
                         ["a.example.com", "cdn.example.com"])
        # Gaming-only: the user submitted as "combined" is gaming.
        self.assertEqual(tenant["allowed_plans"], ["gaming"])
        self.assertFalse(tenant["allow_all"])
        self.assertEqual(len(tenant["clients"]), 1)
        client = tenant["clients"][0]
        self.assertEqual(client["id"], user_id)
        self.assertEqual(client["name"], "alice")
        self.assertEqual(client["allowed_ips"], ["203.0.113.10"])
        self.assertEqual(client["profile_plan"], "gaming")
        # 17 gaming categories + the per-user download policy
        # (download setting defaults open; it is not a plan rule).
        self.assertEqual(len(client["custom_policies"]), 18)
        self.assertIn("enable_downloads", client["custom_policies"])
        self.assertIs(client["download_enabled"], True)
        self.assertNotIn(
            "enable_downloads",
            config["plan_definitions"]["gaming"])
        self.assertEqual(client["traffic_limit_gb"], 10.0)
        self.assertTrue(client["enabled"])
        # Plan catalog and editable rule definitions are synced.
        self.assertEqual([p["id"] for p in config["plans"]],
                         ["gaming"])
        self.assertEqual(list(config["plan_definitions"]), ["gaming"])
        self.assertTrue(config["sync"]["plan_catalog_included"])
        self.assertTrue(config["sync"]["plan_definitions_synced"])
        # Agent-shaped usage/health was recorded, not dropped.
        row = self.db("SELECT * FROM gateways WHERE id=?",
                      (gateway_id,))[0]
        self.assertEqual(row["usage_bytes"], 3000)
        self.assertEqual(row["cpu_percent"], 12.5)
        self.assertEqual(row["memory_percent"], 40.0)
        self.assertEqual(row["uptime_seconds"], 3600)
        node = self.db("SELECT * FROM nodes WHERE id=?", (node_id,))[0]
        self.assertEqual(node["usage_bytes"], 3000)
        self.assertEqual(node["last_client_count"], 1)
        user = self.db("SELECT * FROM node_users WHERE id=?",
                       (user_id,))[0]
        self.assertEqual(user["usage_bytes"], 2500)

    def test_portal_ips_persist_but_stale_heartbeat_cannot_overwrite(self):
        gateway_id, node_id, user_id, final, data = self.approved()
        version = data["config_version"]

        def beat(applied, ips):
            payload = agent_heartbeat_payload(gateway_id,
                                              applied=applied)
            usage = payload["tenants"][0]["client_usage"][0]
            usage["id"] = user_id
            usage["allowed_ips"] = ips
            usage["max_clients"] = 3
            resp = self.heartbeat(final, payload)
            self.assertEqual(resp["status"], 200, resp["body"])
            return json.loads(resp["body"])

        # Portal registration on a current node persists (cap 3).
        beat(version, ["203.0.113.10", "198.51.100.7"])
        row = self.db("SELECT registered_ip FROM node_users WHERE id=?",
                      (user_id,))[0]
        self.assertEqual(row["registered_ip"],
                         "203.0.113.10,198.51.100.7")
        # Admin removes the second IP (config version bumps); a stale
        # heartbeat still reporting it must not resurrect it.
        conn = sqlite3.connect(self.client.db_path)
        conn.execute("UPDATE node_users SET registered_ip=? WHERE id=?",
                     ("203.0.113.10", user_id))
        conn.execute("UPDATE gateways SET config_version="
                     "config_version+1 WHERE id=?", (gateway_id,))
        conn.commit()
        conn.close()
        beat(version, ["203.0.113.10", "198.51.100.7"])
        row = self.db("SELECT registered_ip FROM node_users WHERE id=?",
                      (user_id,))[0]
        self.assertEqual(row["registered_ip"], "203.0.113.10")

    def test_disable_expire_delete_and_stale_config(self):
        gateway_id, node_id, user_id, final, data = self.approved()
        version = data["config_version"]

        def beat(applied=0):
            payload = agent_heartbeat_payload(gateway_id,
                                              applied=applied)
            resp = self.heartbeat(final, payload)
            self.assertEqual(resp["status"], 200, resp["body"])
            return json.loads(resp["body"])

        # Disable user -> client disabled in next snapshot.
        self.client.post_form(
            "/admin/nodes/users/%s/disable" % user_id, {})
        beat_data = beat()
        self.assertGreater(beat_data["config_version"], version)
        client = beat_data["config"]["tenants"][0]["clients"][0]
        self.assertFalse(client["enabled"])
        # Expire user (enable + past expiry in DB) -> still disabled.
        conn = sqlite3.connect(self.client.db_path)
        conn.execute("UPDATE node_users SET enabled=1, expires_at=? "
                     "WHERE id=?", (self.clock[0] - 10, user_id))
        conn.commit()
        conn.close()
        client = beat()["config"]["tenants"][0]["clients"][0]
        self.assertFalse(client["enabled"])
        # Delete user -> absent from snapshot (agent removes locally).
        self.client.post_form(
            "/admin/nodes/users/%s/delete" % user_id, {})
        self.assertEqual(
            beat()["config"]["tenants"][0]["clients"], [])
        # Disable logical node -> tenant disabled.
        self.client.post_form(
            "/admin/nodes/logical/%s/disable" % node_id, {})
        tenant = beat()["config"]["tenants"][0]
        self.assertFalse(tenant["enabled"])
        self.client.post_form(
            "/admin/nodes/logical/%s/enable" % node_id, {})
        # Disable gateway -> global enabled false, status disabled.
        self.client.post_form(
            "/admin/nodes/gateways/%s/disable" % gateway_id, {})
        beat_data = beat()
        self.assertEqual(beat_data["status"], "disabled")
        self.assertFalse(beat_data["enabled"])
        self.assertFalse(beat_data["config"]["enabled"])
        self.client.post_form(
            "/admin/nodes/gateways/%s/enable" % gateway_id, {})
        self.assertEqual(beat()["status"], "ok")
        # Agent applied a version from the future (panel restored
        # from an older backup): panel must move past it, otherwise
        # the agent ignores every snapshot as stale forever.
        future = beat(applied=9999)
        self.assertGreater(future["config_version"], 9999)
        self.assertEqual(future["config"]["config_version"],
                         future["config_version"])
        # Wrong / duplicate-instance credentials fail closed with a
        # code the agent recognises.
        resp = self.heartbeat("rmd_node_wrong",
                              agent_heartbeat_payload(gateway_id))
        self.assertEqual(resp["status"], 401)
        self.assertEqual(json.loads(resp["body"])["code"],
                         "invalid_gateway_credential")
        resp = self.heartbeat(
            final, agent_heartbeat_payload(gateway_id,
                                           instance="inst-other"))
        self.assertEqual(resp["status"], 403)
        self.assertEqual(json.loads(resp["body"])["code"],
                         "instance_mismatch")
        # Delete logical node: no orphan reseller assignment remains.
        self.client.post_form(
            "/admin/nodes/logical/%s/delete" % node_id, {})
        self.assertEqual(self.db("SELECT * FROM nodes"), [])
        self.assertEqual(
            beat()["config"]["tenants"], [])


class CentralBackupRestoreTest(unittest.TestCase):
    def setUp(self):
        self.clock = [1_800_000_000]
        self.client = make_client(self, now_fn=lambda: self.clock[0])
        login(self.client)

    def test_backup_includes_nodes_resellers_users_themes_restore(self):
        contract = PanelAgentContractTest(methodName="setUp")
        contract.clock = self.clock
        contract.client = self.client
        gateway_id, node_id, user_id, final, _ = contract.approved()
        # Reseller + assignment + theme, straight in the DB.
        conn = sqlite3.connect(self.client.db_path)
        conn.execute(
            "INSERT INTO resellers(id,username,password_hash,name,"
            "allowed_plans,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
            ("res-1", "reseller1", "hash-placeholder", "Res One",
             '["gaming"]', self.clock[0], self.clock[0]))
        conn.execute(
            "INSERT INTO reseller_nodes(reseller_id,node_id) "
            "VALUES(?,?)", ("res-1", node_id))
        conn.execute(
            "INSERT INTO sub_themes(id,owner_type,reseller_id,name,html,"
            "created_at) VALUES(?,?,?,?,?,?)",
            ("theme-1", "reseller", "res-1", "Mine",
             "<p>{{username}}</p>", self.clock[0]))
        conn.execute(
            "UPDATE node_users SET reseller_id='res-1' WHERE id=?",
            (user_id,))
        conn.commit()
        conn.close()

        app = self.client.app.__self__ \
            if hasattr(self.client.app, "__self__") else None
        # Reach the PanelApp through a fresh create on same DB.
        panel_app = master.PanelApp(master.load_config(
            {"db_path": self.client.db_path,
             "now_fn": lambda: self.clock[0]}))
        conn = panel_app.db()
        try:
            plain = master.build_central_backup(panel_app, conn)
            encrypted_payload = master.build_central_backup(
                panel_app, conn, include_secrets=True)
        finally:
            conn.close()
        for key in ("gateways", "nodes", "node_users", "resellers",
                    "reseller_nodes", "sub_themes"):
            self.assertIn(key, plain, key)
            self.assertTrue(plain[key], key)
        # Plain export carries no credential/password hashes.
        plain_text = json.dumps(plain)
        self.assertNotIn("credential_hash", plain_text)
        self.assertNotIn("password_hash", plain_text)
        self.assertNotIn(final, plain_text)
        # Encrypted backup round-trip + restore into a fresh DB.
        blob = master.encrypt_backup(
            panel_app,
            json.dumps(encrypted_payload).encode("utf-8"))
        restored_data = json.loads(
            master.decrypt_backup(panel_app, blob).decode("utf-8"))
        fresh = make_client(self, now_fn=lambda: self.clock[0])
        fresh_app = master.PanelApp(master.load_config(
            {"db_path": fresh.db_path,
             "now_fn": lambda: self.clock[0]}))
        conn = fresh_app.db()
        try:
            counts = master.restore_central_backup(
                fresh_app, conn, restored_data,
                trusted_secrets=True)
            conn.commit()
            self.assertEqual(counts["gateways"], 1)
            self.assertEqual(counts["nodes"], 1)
            self.assertEqual(counts["node_users"], 1)
            self.assertEqual(counts["resellers"], 1)
            self.assertEqual(counts["sub_themes"], 1)
            gateway = master.get_gateway(conn, gateway_id)
            self.assertIsNotNone(gateway)
            # Credential hash restored: the node stays connected.
            self.assertEqual(
                gateway["credential_hash"],
                master.node_secret_hash(final))
            user = master.get_node_user(conn, user_id)
            self.assertEqual(user["reseller_id"], "res-1")
            theme = conn.execute(
                "SELECT * FROM sub_themes WHERE id='theme-1'"
            ).fetchone()
            self.assertEqual(theme["html"], "<p>{{username}}</p>")
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
