# -*- coding: utf-8 -*-
"""Round-22 host bugs: mini-app gateway idempotency checkpoint,
session survival on transient errors, neutral shared-domain
status, custom-theme viewport/title, bot gateway-failure
dead end, gateway return page viewport/language, Persian-digit
manual IPs + IPv6 keyboard, dead sample IP form."""
import io
import json
import os
import sys
import threading
import time
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import miniapp  # noqa: E402
import test_dns_sales as _ds  # noqa: E402
import test_split_payment as _split  # noqa: E402
from test_gateways import FakeHttp  # noqa: E402

cb = _ds.cb

PRICE = 100000
WALLET_SHARE = 40000


class Round22Base(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name,
                    getattr(_ds.DnsSalesTest, name).__get__(self))
        for name in ("main_bot", "set_balance", "balance",
                     "enable_zarinpal", "callback_req", "buttons",
                     "callback_datas"):
            setattr(self, name,
                    getattr(_split.SplitPaymentTest, name).__get__(self))
        _ds.DnsSalesTest.setUp(self)

    def accept_rules(self, user_id=111):
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        conn = self.conn()
        settings = dns_sales.settings_for(
            self.panel_app, conn, "main")
        bot.get_user(conn, user_id, "buyer")
        bot.accept_rules(conn, settings, user_id, "buyer")
        conn.commit()
        conn.close()
        return bot


class MiniAppGatewayCheckpointTest(Round22Base):
    def test_concurrent_retry_waits_and_gets_same_link(self):
        # Gateway mint is slow (the 16-20s case, scaled down):
        # the retry with the same idempotency key must wait for
        # the owner and return the SAME payment_url, with one
        # order and one split wallet deduction.
        self.main_bot()
        calls = []

        def slow_http(method, url, json_body=None, form=None,
                      headers=None):
            calls.append(url)
            time.sleep(0.8)
            return (200, {"data": {"authority": "A999",
                                   "code": 100}})
        self.enable_zarinpal(slow_http)
        offer_id = self.add_offer("main", price=PRICE)
        self.set_balance(111, WALLET_SHARE)
        self.accept_rules()
        body = {"offer_id": offer_id,
                "method": "split:gateway:zarinpal",
                "idempotency_key": "r22-slow-1"}
        user = {"id": "111", "username": "buyer"}
        req = types.SimpleNamespace(ip="198.51.100.7")
        results, errors = {}, {}

        def run(name):
            engine = miniapp.MiniApp(
                self.panel_app, "main",
                transport=self.transport)
            conn = self.conn()
            try:
                results[name] = engine.action(
                    conn, req, user, "buy", dict(body))
            except Exception as exc:  # noqa: BLE001
                errors[name] = exc
            finally:
                conn.close()
        first = threading.Thread(target=run, args=("first",))
        first.start()
        time.sleep(0.2)  # checkpoint committed, link minting
        second = threading.Thread(target=run, args=("second",))
        second.start()
        first.join(10)
        second.join(10)
        self.assertEqual(errors, {})
        self.assertTrue(results["first"]["payment_url"])
        self.assertEqual(results["second"]["payment_url"],
                         results["first"]["payment_url"])
        self.assertEqual(
            len(self.db("SELECT * FROM sales_orders")), 1)
        self.assertEqual(self.balance(111), 0)
        self.assertEqual(
            len([c for c in calls if "request.json" in c]), 1)
        # A later retry replays the same link, still one order.
        engine = miniapp.MiniApp(self.panel_app, "main",
                                 transport=self.transport)
        conn = self.conn()
        replay = engine.action(conn, req, user, "buy", dict(body))
        conn.close()
        self.assertEqual(replay["payment_url"],
                         results["first"]["payment_url"])
        self.assertEqual(
            len(self.db("SELECT * FROM sales_orders")), 1)
        self.assertEqual(
            len([c for c in calls if "request.json" in c]), 1)

    def _stale_checkpoint(self, legacy=False):
        self.main_bot()
        self.enable_zarinpal()
        offer_id = self.add_offer("main", price=PRICE)
        self.set_balance(111, WALLET_SHARE)
        self.accept_rules()
        conn = self.conn()
        offer = dns_sales.get_offer(conn, offer_id)
        order = dns_sales.create_order(
            conn, "main", offer, 111, "buyer",
            now=self.clock[0], price=PRICE,
            payment_method="split:gateway:zarinpal")
        body = {"offer_id": offer_id,
                "method": "split:gateway:zarinpal",
                "idempotency_key": "r22-stale-1"}
        engine = miniapp.MiniApp(self.panel_app, "main",
                                 transport=self.transport)
        fingerprint = engine._idem_fingerprint("buy", body)
        miniapp.ensure_tables(conn)
        stored = {"status": "pending",
                  "order_code": dns_sales.order_code(order["id"]),
                  "message": "سفارش ساخته شد",
                  "wallet_amount": WALLET_SHARE,
                  "external_amount": PRICE - WALLET_SHARE}
        if not legacy:
            stored["order_id"] = order["id"]
            stored["_idem_checkpoint"] = 1
        conn.execute(
            "INSERT INTO miniapp_idempotency(scope,"
            "telegram_user_id,idem_key,response_json,created_at,"
            "state,action,body_hash,claim_token) VALUES("
            "'main','111','r22-stale-1',?,?,'done','buy',?,'tok')",
            (json.dumps(stored, ensure_ascii=False),
             self.clock[0] - 1000, fingerprint))
        conn.commit()
        conn.close()
        return engine, body, order

    def test_stale_checkpoint_recovers_link_same_order(self):
        engine, body, order = self._stale_checkpoint()
        self.assertEqual(self.balance(111), 0)
        req = types.SimpleNamespace(ip="198.51.100.7")
        user = {"id": "111", "username": "buyer"}
        conn = self.conn()
        result = engine.action(conn, req, user, "buy", dict(body))
        conn.close()
        self.assertTrue(result["payment_url"])
        self.assertEqual(result["wallet_amount"], WALLET_SHARE)
        orders = self.db("SELECT * FROM sales_orders")
        self.assertEqual(len(orders), 1)
        self.assertEqual(orders[0]["id"], order["id"])
        # No second split deduction.
        self.assertEqual(self.balance(111), 0)
        # Retry replays the same link without re-minting.
        create_calls = [c for c in self.http.calls
                        if "request.json" in c[1]]
        conn = self.conn()
        replay = engine.action(conn, req, user, "buy", dict(body))
        conn.close()
        self.assertEqual(replay["payment_url"],
                         result["payment_url"])
        self.assertEqual(
            len([c for c in self.http.calls
                 if "request.json" in c[1]]),
            len(create_calls))
        self.assertEqual(
            len(self.db("SELECT * FROM sales_orders")), 1)

    def test_legacy_linkless_checkpoint_recovers_by_code(self):
        engine, body, order = self._stale_checkpoint(legacy=True)
        req = types.SimpleNamespace(ip="198.51.100.7")
        user = {"id": "111", "username": "buyer"}
        conn = self.conn()
        result = engine.action(conn, req, user, "buy", dict(body))
        conn.close()
        self.assertTrue(result["payment_url"])
        self.assertEqual(
            len(self.db("SELECT * FROM sales_orders")), 1)
        self.assertEqual(self.balance(111), 0)

    def test_client_abort_waits_past_gateway_timeout(self):
        html = miniapp.page_html("main")
        self.assertIn("body===undefined?15000:45000", html)


class MiniAppSessionSurvivalTest(Round22Base):
    def test_auth_only_clears_session_on_real_401(self):
        html = miniapp.page_html("main")
        auth_block = html[html.index("async function auth()"):]
        auth_block = auth_block[:auth_block.index(
            "async function exchangeAuth()")]
        # Transient failure rethrows BEFORE any clearing.
        self.assertIn("e.status!==401", auth_block)
        self.assertLess(auth_block.index("e.status!==401"),
                        auth_block.index('store.del'))
        retry_block = html[html.index("window.retryAuth"):]
        retry_block = retry_block[:retry_block.index(
            "async function loadStatus()")]
        self.assertNotIn('session=""', retry_block)
        self.assertNotIn("store.del", retry_block)


class NeutralStatusTest(Round22Base):
    def _req(self, lang="fa"):
        req = master.Request(self.panel_app, {
            "REQUEST_METHOD": "GET", "PATH_INFO": "/status",
            "QUERY_STRING": "", "CONTENT_LENGTH": "0",
            "wsgi.input": io.BytesIO(b""),
            "REMOTE_ADDR": "203.0.113.9",
            "HTTP_HOST": "reseller.example.com",
            "wsgi.url_scheme": "https"})
        req.lang = lang
        return req

    def test_shared_domain_status_not_false_offline(self):
        conn = self.conn()
        page = master.public_server_status_page(
            self.panel_app, self._req(), conn, neutral=True)
        conn.close()
        body = page[2].decode("utf-8")
        self.assertNotIn("آفلاین", body)
        self.assertNotIn("آنلاین", body)
        self.assertNotIn("RMD", body)
        self.assertIn("لینک فروشنده", body)

    def test_own_domain_status_still_online_offline(self):
        conn = self.conn()
        page = master.public_server_status_page(
            self.panel_app, self._req(), conn)
        conn.close()
        body = page[2].decode("utf-8")
        # Seeded gateway never heartbeated: honest offline.
        self.assertIn("سرورها", body)
        self.assertIn("آفلاین", body)


class CustomThemeHeadTest(Round22Base):
    def test_exactly_one_viewport_and_title_no_refresh(self):
        raw = ('<!DOCTYPE html><html><head>'
               '<meta http-equiv="refresh" content="0;url=https://evil.example">'
               '<meta name="viewport" content="width=999">'
               '<title>Evil</title><style>body{}</style></head>'
               '<body><h1>{{brand_name}}</h1></body></html>')
        clean, _removed = master.sanitize_theme_html(raw)
        out = master.ensure_theme_document_head(
            master.render_theme_tokens(
                clean, {"brand_name": "Brand"}), "Brand")
        self.assertEqual(out.count('name="viewport"'), 1)
        self.assertIn("width=device-width,initial-scale=1", out)
        self.assertEqual(out.count("<title>"), 1)
        self.assertIn("<title>Brand</title>", out)
        self.assertNotIn("refresh", out)
        self.assertNotIn("Evil", out)

    def test_fragment_theme_gets_document_head(self):
        out = master.ensure_theme_document_head(
            "<div>hi</div>", "")
        self.assertEqual(out.count('name="viewport"'), 1)
        self.assertEqual(out.count("<title>"), 1)

    def test_admin_theme_preview_has_viewport_and_title(self):
        conn = self.conn()
        conn.execute(
            "INSERT INTO sub_themes(id,owner_type,reseller_id,"
            "name,html,created_at) VALUES('theme-r22','admin',"
            "'','t',?,?)",
            ('<html><head><meta http-equiv="refresh" '
             'content="0"><title>X</title></head>'
             '<body>hi</body></html>', self.clock[0]))
        conn.commit()
        conn.close()
        resp = self.client.get(
            "/admin/themes/theme-r22/preview")
        self.assertEqual(resp["status"], 200, resp["body"][:200])
        self.assertEqual(resp["body"].count('name="viewport"'), 1)
        self.assertEqual(resp["body"].count("<title>"), 1)
        self.assertNotIn("refresh", resp["body"])


class BotGatewayFailureTest(Round22Base):
    def test_failure_offers_paymethods_and_keeps_session(self):
        bot = self.main_bot()
        self.enable_zarinpal(FakeHttp([
            ("request.json", (500, {"errors": {"code": -1}})),
        ]))
        offer_id = self.add_offer("main", price=PRICE)
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        bot.process_update(cb(111, "ds:pay:gw:zarinpal"))
        self.assertIn("ds:paymethods", self.callback_datas())
        conn = self.conn()
        state, _data = bot.get_session(conn, 111)
        conn.close()
        self.assertEqual(state, "choosing_payment")
        # The button really continues the same purchase.
        mark = len(self.transport.calls)
        bot.process_update(cb(111, "ds:paymethods"))
        new_datas = []
        for _m, payload in self.transport.calls[mark:]:
            markup = payload.get("reply_markup") or {}
            for row in markup.get("inline_keyboard", []):
                new_datas.extend(
                    b.get("callback_data", "") for b in row)
        self.assertTrue(any(
            d.startswith("ds:pay:") for d in new_datas),
            new_datas)


class GatewayReturnPageTest(Round22Base):
    def _paid_order(self, lang):
        self.main_bot()
        self.enable_zarinpal()
        offer_id = self.add_offer("main", price=PRICE)
        conn = self.conn()
        bot = dns_sales.DnsSalesBot(self.panel_app, "main")
        bot.get_user(conn, 111, "buyer")
        conn.execute(
            "UPDATE sales_bot_users SET lang=? WHERE scope='main' "
            "AND telegram_user_id='111'", (lang,))
        offer = dns_sales.get_offer(conn, offer_id)
        order = dns_sales.create_order(
            conn, "main", offer, 111, "buyer",
            now=self.clock[0], price=PRICE,
            payment_method="gateway:zarinpal")
        conn.execute(
            "UPDATE sales_orders SET gateway_ref='A999' "
            "WHERE id=?", (order["id"],))
        conn.commit()
        result = dns_sales.handle_gateway_callback(
            self.panel_app,
            self.callback_req("Authority=A999&Status=OK"),
            conn, "zarinpal", order["id"])
        conn.close()
        body = result[2]
        return body.decode("utf-8") if isinstance(
            body, bytes) else body

    def test_return_page_english_viewport_neutral(self):
        body = self._paid_order("en")
        self.assertIn('name="viewport"', body)
        self.assertIn('lang="en"', body)
        self.assertIn('dir="ltr"', body)
        self.assertIn("Payment successful", body)
        self.assertIn("bot or mini app", body)
        self.assertNotIn("در ربات", body)

    def test_return_page_persian_viewport_neutral(self):
        body = self._paid_order("fa")
        self.assertIn('name="viewport"', body)
        self.assertIn('lang="fa"', body)
        self.assertIn("پرداخت موفق بود", body)
        self.assertIn("مینی‌اپ", body)
        self.assertNotIn("تحویل در ربات", body)
        self.assertNotIn("به ربات برگردید", body)


class ManualIpDigitsTest(Round22Base):
    def test_digit_normalization_units(self):
        self.assertEqual(master.normalize_digits("۸.۸.۸.۸"),
                         "8.8.8.8")
        self.assertEqual(master.normalize_digits("٨.٨.٤.٤"),
                         "8.8.4.4")
        self.assertTrue(master.valid_ip("۸.۸.۸.۸"))
        self.assertEqual(master.normalize_ip("۲۰۰۱:db8::۱"),
                         "2001:db8::1")

    def test_portal_persian_digits_and_private_rejected(self):
        conn = self.conn()
        conn.execute(
            "INSERT INTO node_users(id,node_id,username,plan,"
            "max_clients,expires_at,sub_token_hash,"
            "reg_password_hash,created_at,updated_at) VALUES("
            "'u-r22','node1','henry','gaming',2,?,?,?, ?,?)",
            (self.clock[0] + 86400,
             master.node_secret_hash("tok-r22"),
             master.node_secret_hash("pw-r22"),
             self.clock[0], self.clock[0]))
        conn.commit()
        conn.close()
        resp = self.client.post_form(
            "/sub/tok-r22/register-ip",
            {"reg_password": "pw-r22",
             "manual_ip": "۸.۸.۸.۸"}, csrf=False)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        row = self.db(
            "SELECT registered_ip FROM node_users "
            "WHERE id='u-r22'")[0]
        self.assertEqual(row["registered_ip"], "8.8.8.8")
        # Persian-digit private IP is still rejected.
        resp = self.client.post_form(
            "/sub/tok-r22/register-ip",
            {"reg_password": "pw-r22",
             "manual_ip": "۱۹۲.۱۶۸.۱.۵"}, csrf=False)
        self.assertTrue(
            "معتبر و عمومی نیست" in resp["body"]
            or "not a valid public IP" in resp["body"],
            resp["body"][:300])
        row = self.db(
            "SELECT registered_ip FROM node_users "
            "WHERE id='u-r22'")[0]
        self.assertEqual(row["registered_ip"], "8.8.8.8")

    def test_ip_inputs_allow_ipv6_keyboard(self):
        req = types.SimpleNamespace(lang="fa", ip="198.51.100.7")
        form = master.register_ip_form_html(
            req, "real-token", "198.51.100.7", no_password=True)
        self.assertIn('inputmode="text"', form)
        self.assertNotIn('inputmode="decimal"', form)
        html = miniapp.page_html("main")
        manual = html[html.index("manual-ip-"):]
        self.assertIn('inputmode="text"', manual[:400])
        self.assertNotIn('inputmode="decimal"', manual[:400])


class SampleIpFormTest(Round22Base):
    def test_sample_form_disabled_no_real_action(self):
        req = types.SimpleNamespace(lang="fa", ip="198.51.100.7")
        form = master.register_ip_form_html(
            req, "sample", "198.51.100.7", no_password=True)
        self.assertNotIn("/sub/sample/register-ip", form)
        self.assertIn('action="#"', form)
        self.assertIn("<button disabled", form)
        self.assertIn("<input disabled", form)
        self.assertIn("پیش‌نمایش نمونه", form)

    def test_real_form_still_posts(self):
        req = types.SimpleNamespace(lang="fa", ip="198.51.100.7")
        form = master.register_ip_form_html(
            req, "real-token", "198.51.100.7", no_password=True)
        self.assertIn('action="/sub/real-token/register-ip"', form)
        self.assertNotIn("<button disabled", form)

    def test_builtin_preview_has_no_dead_sample_form(self):
        resp = self.client.get(
            "/admin/themes/builtin/liquid-glass-dark/preview")
        self.assertEqual(resp["status"], 200, resp["body"][:200])
        self.assertNotIn("/sub/sample/register-ip", resp["body"])
        self.assertTrue(
            "پیش‌نمایش نمونه" in resp["body"]
            or "Sample preview" in resp["body"])


if __name__ == "__main__":
    unittest.main()
