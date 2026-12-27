# -*- coding: utf-8 -*-
"""Round-9 regressions (10 bugs): themed-portal CSP form/popup/
font, gateway ownership-transfer race, per-order gateway
callback cap, miniapp idempotency bounds + sensitive-response
removal, trial button after claim, empty-copy toast, miniapp
focus-visible/aria-current, mobile tab label clipping,
attempts prune index/throttle/batch, body-read deadline vs a
blocking stream."""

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
from test_dns_sales import DnsSalesTest as _DnsSalesTest  # noqa: E402
from test_gateways import FakeHttp  # noqa: E402
from test_miniapp import init_data  # noqa: E402
from test_panel_host import make_client  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def source(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as fh:
        return fh.read()


class Round9Base(unittest.TestCase):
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

    def request(self, path="/", method="GET", body=b"",
                host="panel.example.com", ctype=""):
        environ = {
            "REQUEST_METHOD": method, "PATH_INFO": path,
            "QUERY_STRING": "", "CONTENT_LENGTH": str(len(body)),
            "CONTENT_TYPE": ctype, "wsgi.input": io.BytesIO(body),
            "REMOTE_ADDR": "203.0.113.9", "HTTP_HOST": host,
            "wsgi.url_scheme": "https",
        }
        return master.Request(self.panel_app, environ)


class ThemedPortalCspTest(Round9Base):
    def test_interactive_csp_allows_form_popup_font_only(self):
        req = self.request("/sub/x", host="shop.example.com")
        csp = master.themed_portal_csp(req, interactive=True)
        # Our injected form + target=_blank links work...
        self.assertIn("allow-forms", csp)
        self.assertIn("allow-popups", csp)
        # ...without opening theme XSS.
        self.assertNotIn("allow-scripts", csp)
        self.assertNotIn("allow-same-origin", csp)
        self.assertNotIn("allow-popups-to-escape-sandbox", csp)
        self.assertNotIn("allow-top-navigation", csp)
        self.assertIn("script-src 'none'", csp)
        self.assertIn("default-src 'none'", csp)
        # Opaque origin: 'self' matches nothing, host is pinned.
        self.assertIn("font-src data: https://shop.example.com",
                      csp)
        self.assertIn("form-action https://shop.example.com", csp)
        # Preview (non-interactive) cannot submit forms at all.
        preview = master.themed_portal_csp(req)
        self.assertNotIn("allow-forms", preview)
        self.assertIn("form-action 'none'", preview)
        # The portal page uses the interactive variant.
        self.assertIn("themed_portal_csp(req,\n"
                      "                                              "
                      "interactive=True)", source("app.py"))

    def test_respond_does_not_stack_two_csp_headers(self):
        req = self.request()
        _status, headers, _body = master.respond(
            req, 200, b"x", extra_headers=[(
                "Content-Security-Policy",
                master.themed_portal_csp(req, interactive=True))])
        csps = [v for k, v in headers
                if k.lower() == "content-security-policy"]
        self.assertEqual(len(csps), 1)
        self.assertIn("allow-forms", csps[0])
        # Default policy still applies when caller sends none.
        _s, headers, _b = master.respond(req, 200, b"x")
        csps = [v for k, v in headers
                if k.lower() == "content-security-policy"]
        self.assertEqual(len(csps), 1)
        self.assertIn("default-src 'self'", csps[0])

    def test_font_is_cors_readable_from_opaque_origin(self):
        req = self.request("/assets/vazirmatn-var.woff2")
        status, headers, body = master.handle_font(
            self.panel_app, req)
        self.assertTrue(status.startswith("200"))
        self.assertTrue(body)
        self.assertIn(("Access-Control-Allow-Origin", "*"),
                      headers)


class GatewayOwnershipRaceTest(Round9Base):
    def setUp(self):
        super().setUp()
        conn = self.conn()
        now = self.clock[0]
        for rid, username in (("r1", "owner1"), ("r2", "owner2")):
            conn.execute(
                "INSERT INTO resellers(id,username,password_hash,"
                "name,brand_name,node_mode,allowed_plans,"
                "created_at,updated_at) VALUES(?,?,?,?,?,'own',"
                "'[\"gaming\"]',?,?)",
                (rid, username, "x", username, username, now, now))
        conn.execute(
            "INSERT INTO gateways(id,name,owner_reseller_id,"
            "approval_status,enabled,created_at,updated_at) "
            "VALUES('gw1','gw','r1','pending_approval',1,?,?)",
            (now, now))
        conn.commit()
        self.reseller = conn.execute(
            "SELECT * FROM resellers WHERE id='r1'").fetchone()
        self.stale_gateway = conn.execute(
            "SELECT * FROM gateways WHERE id='gw1'").fetchone()
        conn.close()

    def act(self, action):
        """Call the handler with a stale pre-transfer read."""
        original = master._own_gateway_or_none
        master._own_gateway_or_none = (
            lambda conn, reseller, gid: self.stale_gateway)
        try:
            req = self.request(
                "/reseller/nodes/gateways/gw1/" + action,
                method="POST", host="reseller.example.com")
            req.lang = "en"
            conn = self.conn()
            try:
                return master.handle_reseller_gateway_action(
                    self.panel_app, req, conn, self.reseller,
                    "gw1", action)
            finally:
                conn.close()
        finally:
            master._own_gateway_or_none = original

    def transfer_away(self):
        conn = self.conn()
        conn.execute(
            "UPDATE gateways SET owner_reseller_id='r2' "
            "WHERE id='gw1'")
        conn.commit()
        conn.close()

    def gateway(self):
        conn = self.conn()
        row = conn.execute(
            "SELECT * FROM gateways WHERE id='gw1'").fetchone()
        conn.close()
        return row

    def test_stale_owner_cannot_approve_or_disable(self):
        self.transfer_away()
        status, _h, _b = self.act("approve")
        self.assertTrue(status.startswith("404"), status)
        self.assertEqual(self.gateway()["approval_status"],
                         "pending_approval")
        status, _h, _b = self.act("disable")
        self.assertTrue(status.startswith("404"), status)
        self.assertEqual(self.gateway()["enabled"], 1)

    def test_stale_owner_cannot_mint_join_code(self):
        self.transfer_away()
        status, _h, _b = self.act("join-code")
        self.assertTrue(status.startswith("404"), status)
        conn = self.conn()
        count = conn.execute(
            "SELECT COUNT(*) AS c FROM gateway_join_codes "
            "WHERE gateway_id='gw1'").fetchone()["c"]
        conn.close()
        self.assertEqual(count, 0)

    def test_current_owner_still_approves(self):
        status, _h, _b = self.act("approve")
        self.assertTrue(status.startswith("302"), status)
        self.assertEqual(self.gateway()["approval_status"],
                         "approved")


class GatewayCallbackCapTest(Round9Base):
    def setUp(self):
        super().setUp()
        conn = self.conn()
        now = self.clock[0]
        conn.execute(
            "INSERT INTO sales_orders(id,owner,kind,"
            "telegram_user_id,price,status,payment_method,"
            "created_at,updated_at) VALUES('ord1','main','dns',"
            "'111',100000,'pending','gateway:zarinpal',?,?)",
            (now, now))
        conn.commit()
        conn.close()

    def order(self):
        conn = self.conn()
        row = dns_sales.get_order(conn, "ord1")
        conn.close()
        return row

    def test_claim_counts_caps_and_window_resets(self):
        conn = self.conn()
        now = self.clock[0]
        for _ in range(dns_sales.GATEWAY_CALLBACK_MAX_ATTEMPTS):
            self.assertTrue(
                dns_sales.claim_gateway_callback_attempt(
                    conn, self.order(), now))
        self.assertFalse(
            dns_sales.claim_gateway_callback_attempt(
                conn, self.order(), now))
        self.assertEqual(
            self.order()["gateway_callback_attempts"],
            dns_sales.GATEWAY_CALLBACK_MAX_ATTEMPTS)
        # After the window the genuine callback is not blocked
        # forever by an earlier flood.
        later = now + dns_sales.GATEWAY_CALLBACK_WINDOW_SECONDS + 1
        self.assertTrue(
            dns_sales.claim_gateway_callback_attempt(
                conn, self.order(), later))
        self.assertEqual(
            self.order()["gateway_callback_attempts"], 1)
        conn.close()

    def test_callback_over_cap_never_reaches_verify(self):
        conn = self.conn()
        conn.execute(
            "UPDATE sales_orders SET "
            "gateway_callback_attempts=?,"
            "gateway_callback_window_at=? WHERE id='ord1'",
            (dns_sales.GATEWAY_CALLBACK_MAX_ATTEMPTS,
             self.clock[0]))
        conn.commit()
        http = FakeHttp([])
        self.panel_app.cfg["gateway_http"] = http
        req = self.request("/pay/callback/zarinpal/ord1")
        req.query = {"Authority": "A999", "Status": "OK"}
        status, _h, _b = dns_sales.handle_gateway_callback(
            self.panel_app, req, conn, "zarinpal", "ord1")
        conn.close()
        self.assertTrue(status.startswith("429"), status)
        self.assertEqual(http.calls, [])


class MiniAppIdempotencyBoundsTest(Round9Base):
    def setUp(self):
        super().setUp()
        self.mini = miniapp.MiniApp(self.panel_app, "main")
        conn = self.conn()
        miniapp.ensure_tables(conn)
        conn.commit()
        conn.close()

    def rows(self, user="111"):
        conn = self.conn()
        out = conn.execute(
            "SELECT * FROM miniapp_idempotency WHERE scope='main' "
            "AND telegram_user_id=? ORDER BY created_at, rowid",
            (user,)).fetchall()
        conn.close()
        return out

    def test_sensitive_response_not_stored_or_replayed(self):
        conn = self.conn()
        cached, claim = self.mini._idem_reserve(
            conn, "111", "k1", "trial", "fp")
        self.assertIsNone(cached)
        result = {"message": "ok", "order_code": "ABC",
                  "delivery": "secret delivery",
                  "payment_url": "https://pay.example/x",
                  "nested": {"reg_password": "pw"}}
        self.mini._idem_complete(conn, "111", "k1", result, claim)
        stored = self.rows()[0]["response_json"]
        self.assertNotIn("secret delivery", stored)
        self.assertNotIn("pay.example", stored)
        self.assertNotIn("pw", stored)
        replay, claim2 = self.mini._idem_reserve(
            conn, "111", "k1", "trial", "fp")
        self.assertIsNone(claim2)
        self.assertEqual(replay["message"], "ok")
        self.assertNotIn("delivery", replay)
        # Round 21: the payment link IS replayed to the same buyer
        # with the same key (a client timeout must not strand the
        # order without its link), but only from the encrypted
        # column -- the plaintext URL is nowhere in the stored row.
        self.assertEqual(replay["payment_url"],
                         "https://pay.example/x")
        row = self.rows()[0]
        self.assertNotIn("pay.example",
                         row["payment_url_enc"] or "")
        conn.close()

    def test_legacy_sensitive_row_not_replayed(self):
        conn = self.conn()
        conn.execute(
            "INSERT INTO miniapp_idempotency(scope,"
            "telegram_user_id,idem_key,response_json,created_at,"
            "state,action,body_hash,claim_token) VALUES('main',"
            "'111','old',?,?,'done','trial','fp','')",
            (json.dumps({"message": "ok",
                         "delivery": "legacy secret"}),
             self.clock[0]))
        conn.commit()
        replay, _claim = self.mini._idem_reserve(
            conn, "111", "old", "trial", "fp")
        self.assertNotIn("delivery", replay)
        conn.close()

    def test_per_user_cap_and_retention_prune(self):
        old_cap = miniapp.IDEM_MAX_ROWS_PER_USER
        miniapp.IDEM_MAX_ROWS_PER_USER = 5
        try:
            conn = self.conn()
            now = self.clock[0]
            for i in range(8):
                conn.execute(
                    "INSERT INTO miniapp_idempotency(scope,"
                    "telegram_user_id,idem_key,response_json,"
                    "created_at,state,action,body_hash,"
                    "claim_token) VALUES('main','111',?,'{}',?,"
                    "'done','ticket','fp','')",
                    ("k%d" % i, now - 100 + i))
            # One row past retention, another user untouched by
            # the per-user cap but pruned by retention.
            conn.execute(
                "INSERT INTO miniapp_idempotency(scope,"
                "telegram_user_id,idem_key,response_json,"
                "created_at,state,action,body_hash,claim_token) "
                "VALUES('main','222','ancient','{}',?,'done',"
                "'buy','fp','')",
                (now - miniapp.IDEM_RETENTION_SECONDS - 10,))
            conn.commit()
            # Non-financial rows: financial rows are cap-exempt
            # since round 10 (only retention removes them).
            _cached, claim = self.mini._idem_reserve(
                conn, "111", "fresh", "ticket", "fp")
            self.assertTrue(claim)
            keys = [r["idem_key"] for r in self.rows()]
            self.assertLessEqual(len(keys), 5)
            self.assertIn("fresh", keys)
            self.assertNotIn("k0", keys)
            self.assertEqual(self.rows("222"), [])
            conn.close()
        finally:
            miniapp.IDEM_MAX_ROWS_PER_USER = old_cap


class MiniAppTrialVisibilityTest(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "add_offer",
                     "enable_main_sales"):
            setattr(self, name,
                    getattr(_DnsSalesTest, name).__get__(self))
        _DnsSalesTest.setUp(self)
        self.enable_main_sales()
        self.add_offer("main", price=100000)

    _auth_seq = 0

    def bootstrap(self):
        MiniAppTrialVisibilityTest._auth_seq += 1
        resp = self.client.post_json("/miniapp/api/auth", {
            "scope": "main",
            "init_data": init_data(
                "123:main-token", 111,
                username="buyer%d" % self._auth_seq,
                clock=self.clock[0])})
        self.assertEqual(resp["status"], 200, resp["body"])
        body = json.loads(resp["body"])
        headers = {"Authorization": "Bearer " + body["session"],
                   "X-CSRF-Token": body["csrf"]}
        self.client.post_json(
            "/miniapp/api/rules/accept?scope=main", {},
            headers=headers)
        resp = self.client.request(
            "GET", "/miniapp/api/bootstrap?scope=main",
            headers=headers)
        self.assertEqual(resp["status"], 200, resp["body"])
        return json.loads(resp["body"])

    def test_trial_buttons_hide_after_claim(self):
        conn = self.conn()
        master.set_setting(conn, "dns_sales_trial_days", "3")
        master.set_setting(
            conn, "dns_sales_panel_trial_days", "2")
        conn.commit()
        conn.close()
        data = self.bootstrap()
        self.assertEqual(data["trial_days"], 3)
        self.assertIsNotNone(data.get("panel"))
        self.assertEqual(data["panel"]["trial_days"], 2)
        conn = self.conn()
        for scope in ("main", "main-panel"):
            conn.execute(
                "INSERT INTO dns_trial_claims(scope,"
                "telegram_user_id,user_id,created_at) "
                "VALUES(?,'111','',?)", (scope, self.clock[0]))
        conn.commit()
        conn.close()
        data = self.bootstrap()
        self.assertEqual(data["trial_days"], 0)
        self.assertEqual(data["panel"]["trial_days"], 0)


class MiniAppPageA11yCopyTest(unittest.TestCase):
    def test_empty_copy_and_nav_a11y(self):
        page = miniapp.page_html("main")
        self.assertIn("متنی برای کپی نیست", page)
        self.assertIn('if(!text){toast(t("copyNone")', page)
        self.assertIn(":focus-visible", page)
        self.assertIn('aria-current="page"', page)


class MobileTabsCssTest(unittest.TestCase):
    def test_tab_labels_wrap_instead_of_clipping(self):
        self.assertIn(
            ".tabs a{flex:1 1 40%;min-width:0;text-align:center;"
            "padding:7px 6px;white-space:normal;"
            "overflow-wrap:anywhere", master.CSS)
        self.assertNotIn(
            ".tabs a{flex:1 1 40%;text-align:center;"
            "padding:7px 6px;white-space:nowrap}", master.CSS)


class AttemptsPruneTest(Round9Base):
    def setUp(self):
        super().setUp()
        master._ATTEMPTS_PRUNE_LAST.clear()
        self.addCleanup(master._ATTEMPTS_PRUNE_LAST.clear)

    def insert_old(self, count, age=8 * 86400):
        conn = self.conn()
        conn.executemany(
            "INSERT INTO attempts(kind,ip,ts,success,subject) "
            "VALUES('login','1.2.3.4',?,0,'')",
            [(self.clock[0] - age,)] * count)
        conn.commit()
        conn.close()

    def old_count(self):
        conn = self.conn()
        count = conn.execute(
            "SELECT COUNT(*) AS c FROM attempts WHERE ts<?",
            (self.clock[0] - 7 * 86400,)).fetchone()["c"]
        conn.close()
        return count

    def record(self):
        conn = self.conn()
        self.panel_app.record_attempt(
            conn, "login", "5.6.7.8", False)
        conn.commit()
        conn.close()

    def test_ts_index_exists(self):
        conn = self.conn()
        indexes = {r[1] for r in conn.execute(
            "PRAGMA index_list(attempts)").fetchall()}
        conn.close()
        self.assertIn("idx_attempts_ts", indexes)

    def test_prune_throttled_and_batched(self):
        self.insert_old(3)
        self.record()
        self.assertEqual(self.old_count(), 0)
        # Immediate next attempt does not prune again (no
        # delete + write lock on every attempt).
        self.insert_old(2)
        self.record()
        self.assertEqual(self.old_count(), 2)
        # After the interval it prunes, one bounded batch.
        self.clock[0] += master._ATTEMPTS_PRUNE_INTERVAL + 1
        self.insert_old(master._ATTEMPTS_PRUNE_BATCH + 5)
        self.record()
        self.assertEqual(self.old_count(), 7)


class BodyDeadlineTest(Round9Base):
    def test_blocking_read_cannot_hold_worker(self):
        self.panel_app.cfg["body_read_deadline_seconds"] = 0.1

        class Blocking:
            def read(self, n=-1):
                time.sleep(2)
                return b"x" * 10

        environ = {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/telegram/webhook",
            "QUERY_STRING": "", "CONTENT_LENGTH": "100000",
            "CONTENT_TYPE": "application/json",
            "wsgi.input": Blocking(),
            "REMOTE_ADDR": "203.0.113.9",
            "HTTP_HOST": "panel.example.com",
        }
        req = master.Request(self.panel_app, environ)
        self.assertTrue(req.body_deferred)
        started = time.monotonic()
        req.load_body()
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 1.0)
        self.assertTrue(req.body_too_large)
        self.assertEqual(req.raw_body, b"")

    def test_normal_body_still_parsed(self):
        body = b'{"a": 1}'
        req = self.request("/telegram/webhook", method="POST",
                           body=body, ctype="application/json")
        self.assertEqual(req.json_body, {"a": 1})
        self.assertFalse(req.body_too_large)


if __name__ == "__main__":
    unittest.main()
