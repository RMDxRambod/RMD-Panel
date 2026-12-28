# -*- coding: utf-8 -*-
"""Round-19 audit regressions (host / bot / mini-app only).

Callback tenant ambiguity + LIKE wildcards, secret-key file
never overwritten, viewer/operator receipt photo, Residesh
web-charge note + note escaping, false delivery success
(panel / gateway callback / auto-receipt / mini-app), reject
announcement failure, AtlasPay URL validation, IPv6 host
parsing, and the panel reject race.
"""

import io
import json
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import gateways as gw  # noqa: E402
import miniapp  # noqa: E402
import test_dns_sales as _ds  # noqa: E402
import test_miniapp as _ma  # noqa: E402
from test_panel_host import Client, FakeTelegramTransport  # noqa: E402

PNG = ("data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB"
       "CAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5"
       "CYII=")


class FailChatTransport(FakeTelegramTransport):
    """Telegram double that refuses one chat (the buyer)."""

    def __init__(self, fail_chat):
        super().__init__()
        self.fail_chat = str(fail_chat)

    def __call__(self, url, payload, timeout):
        if str((payload or {}).get("chat_id")) == self.fail_chat:
            self.calls.append(
                (url.rsplit("/", 1)[-1], dict(payload or {})))
            return {"ok": False,
                    "description": "Bad Request: chat not found"}
        return super().__call__(url, payload, timeout)


class Round19Test(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name,
                    getattr(_ds.DnsSalesTest, name).__get__(self))
        for name in ("auth", "session", "api", "accept"):
            setattr(self, name,
                    getattr(_ma.MiniAppTest, name).__get__(self))
        _ds.DnsSalesTest.setUp(self)
        self.enable_main_sales()
        self.offer_id = self.add_offer("main", price=100000)

    # helpers ------------------------------------------------------
    def make_order(self, owner="main", buyer=111, method="card",
                   receipt_text=None, offer_id=None):
        if receipt_text is None:
            receipt_text = "receipt %s %s" % (
                buyer, id(self)) + str(
                len(self.db("SELECT id FROM sales_orders")))
        conn = self.conn()
        offer = dns_sales.get_offer(
            conn, offer_id or self.offer_id)
        order = dns_sales.create_order(
            conn, owner, offer, buyer, "buyer",
            receipt_kind="text" if receipt_text else "",
            receipt_text=receipt_text or "",
            now=self.clock[0], payment_method=method)
        conn.commit()
        conn.close()
        return order["id"]

    def sql(self, statement, params=()):
        conn = self.conn()
        conn.execute(statement, params)
        conn.commit()
        conn.close()

    def order_row(self, oid):
        return self.db("SELECT * FROM sales_orders WHERE id=?",
                       (oid,))[0]

    def req(self, path="/admin/sales", form=None, lang="fa"):
        environ = {
            "REQUEST_METHOD": "POST" if form is not None else "GET",
            "PATH_INFO": path, "QUERY_STRING": "",
            "CONTENT_LENGTH": "0", "CONTENT_TYPE": "",
            "wsgi.input": io.BytesIO(b""),
            "REMOTE_ADDR": "203.0.113.9",
            "HTTP_HOST": "panel.example.com",
        }
        req = master.Request(self.panel_app, environ)
        req.form = dict(form or {})
        req.lang = lang
        return req

    def location(self, resp):
        return dict(resp[1]).get("Location", "")

    def fail_buyer_transport(self, buyer=111):
        transport = FailChatTransport(buyer)
        self.transport = transport
        self.panel_app.cfg["telegram_transport"] = transport
        self.client.app.panel_app.cfg["telegram_transport"] = \
            transport
        return transport

    def gateway_callback(self, order_id, query):
        environ = {
            "REQUEST_METHOD": "GET",
            "PATH_INFO": "/pay/callback/zarinpal",
            "QUERY_STRING": query,
            "CONTENT_LENGTH": "0", "CONTENT_TYPE": "",
            "wsgi.input": io.BytesIO(b""),
            "REMOTE_ADDR": "203.0.113.9",
            "HTTP_HOST": "panel.example.com",
        }
        req = master.Request(self.panel_app, environ)
        conn = self.conn()
        try:
            return dns_sales.handle_gateway_callback(
                self.panel_app, req, conn, "zarinpal", order_id)
        finally:
            conn.close()

    def patch_gateway_verify(self, ok=True):
        orig_ready, orig_verify = gw.gateway_ready, gw.verify_payment
        gw.gateway_ready = lambda gid, cfg: True
        calls = []

        def verify(gid, cfg, amount, order, params, http=None):
            calls.append(order["id"])
            return ok, "txn-r19-" + order["id"][:8]

        gw.verify_payment = verify
        self.addCleanup(
            setattr, gw, "gateway_ready", orig_ready)
        self.addCleanup(
            setattr, gw, "verify_payment", orig_verify)
        return calls

    # 16: callback without order id -------------------------------
    def test_callback_ambiguous_tenant_and_wildcards(self):
        calls = self.patch_gateway_verify()
        main_oid = self.make_order(
            method="gateway:zarinpal", receipt_text="")
        rid = self.make_reseller(username="tenant2")
        res_offer = self.add_offer(rid)
        other_oid = self.make_order(
            owner=rid, buyer=222, method="gateway:zarinpal",
            receipt_text="", offer_id=res_offer)
        # Same gateway reference under two tenants: a callback
        # with no order id must select NEITHER, not the newest.
        self.sql("UPDATE sales_orders SET gateway_ref='shared1'")
        resp = self.gateway_callback("", "invoice_id=shared1")
        self.assertTrue(resp[0].startswith("404"), resp[0])
        self.assertEqual(calls, [])
        self.assertEqual(self.order_row(main_oid)["status"],
                         "pending")
        self.assertEqual(self.order_row(other_oid)["status"],
                         "pending")
        # LIKE wildcards in the candidate match nothing literal.
        self.sql("UPDATE sales_orders SET gateway_ref='abc:123' "
                 "WHERE id=?", (main_oid,))
        self.sql("DELETE FROM sales_orders WHERE id=?",
                 (other_oid,))
        for candidate in ("%25", "_", "a_c", "abc%25"):
            resp = self.gateway_callback(
                "", "invoice_id=" + candidate)
            self.assertTrue(resp[0].startswith("404"),
                            (candidate, resp[0]))
        self.assertEqual(calls, [])
        self.assertEqual(self.order_row(main_oid)["status"],
                         "pending")
        # A unique literal prefix ref still resolves + delivers.
        resp = self.gateway_callback("", "invoice_id=abc")
        self.assertTrue(resp[0].startswith("200"), resp[0])
        body = resp[2].decode("utf-8") \
            if isinstance(resp[2], bytes) else resp[2]
        self.assertIn("فعال شد", body)  # round22 neutral
        self.assertEqual(calls, [main_oid])
        row = self.order_row(main_oid)
        self.assertEqual(row["status"], "approved")
        self.assertIsNotNone(row["delivered_at"])

    # 17: secret key file is never overwritten ---------------------
    def test_secret_file_never_overwritten(self):
        class FakeApp:
            def __init__(self, path):
                self.cfg = {"bot_secret_key": "",
                            "bot_secret_key_file": path,
                            "db_path": path + ".db"}

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bot-secret.key")
            valid = b"K" * 64
            with open(path, "wb") as fh:
                fh.write(valid)
            # Unreadable (permissions/owner): simulate the
            # PermissionError a 0000 file gives a non-root
            # worker; the valid bytes must survive untouched.
            with mock.patch(
                    "app.open",
                    side_effect=PermissionError(
                        13, "Permission denied")):
                with self.assertRaises(master.SecretError) as ctx:
                    master._secret_material(
                        FakeApp(path), create=True)
            self.assertIn("refusing to overwrite",
                          str(ctx.exception))
            with open(path, "rb") as fh:
                self.assertEqual(fh.read(), valid)
            # Short/corrupt and broken-link files: same refusal.
            with open(path, "wb") as fh:
                fh.write(b"short")
            with self.assertRaises(master.SecretError):
                master._secret_material(FakeApp(path), create=True)
            with open(path, "rb") as fh:
                self.assertEqual(fh.read(), b"short")
            os.remove(path)
            os.symlink(os.path.join(tmp, "gone"), path)
            with self.assertRaises(master.SecretError):
                master._secret_material(FakeApp(path), create=True)
            self.assertTrue(os.path.islink(path))
            # A genuinely missing file is still created.
            os.remove(path)
            material = master._secret_material(
                FakeApp(path), create=True)
            self.assertEqual(len(material), 32)
            self.assertTrue(os.path.exists(path))

    # 18: viewer/operator never get the receipt photo --------------
    def test_receipt_photo_admin_only(self):
        oid = self.make_order()
        self.sql("UPDATE sales_orders SET receipt_file_id=? "
                 "WHERE id=?", (PNG, oid))
        path = "/admin/sales/orders/%s/receipt" % oid
        for role in ("viewer", "operator"):
            self.assertTrue(master.admin_role_forbidden(
                role, path, "GET"), role)
            req = self.req(path)
            req.admin_role = role
            conn = self.conn()
            resp = dns_sales.handle_order_receipt_image(
                self.panel_app, req, conn, "main", oid)
            conn.close()
            self.assertTrue(resp[0].startswith("403"),
                            (role, resp[0]))
        self.assertFalse(master.admin_role_forbidden(
            "admin", path, "GET"))
        req = self.req(path)
        req.admin_role = "admin"
        conn = self.conn()
        resp = dns_sales.handle_order_receipt_image(
            self.panel_app, req, conn, "main", oid)
        conn.close()
        self.assertTrue(resp[0].startswith("200"), resp[0])

    # 19+20: Residesh note escaped and shown on web charge ---------
    def test_residesh_note_escaped(self):
        def http(method, url, json_body=None, headers=None):
            return 200, {
                "order_id": 31, "ref": json_body["ref"],
                "card_number": "6037 9912 3456 7890",
                "card_holder": '<a href="https://evil.example">H</a>',
                "bank": "B & <b>Co</b>", "pay_toman": 50077}

        url, ref, note = gw.create_payment(
            "residesh",
            {"base_url": "https://93.184.216.34", "api_key": "k"},
            50000, "ord-r19", "https://panel.example/pay/callback",
            http=http)
        self.assertEqual((url, ref), ("", "31"))
        self.assertIn("<code>6037991234567890</code>", note)
        self.assertNotIn('<a href=', note)
        self.assertIn("&lt;a href=", note)
        self.assertIn("B &amp; &lt;b&gt;Co&lt;/b&gt;", note)

    def test_residesh_web_wallet_charge_shows_note(self):
        rid = self.make_reseller(username="webres")
        conn = self.conn()
        master.ensure_reseller_wallet(
            conn, rid, mode="payg", now=self.clock[0])
        conn.execute(
            "UPDATE reseller_wallets SET billing_mode='payg',"
            "balance_micro=?,last_billed_at=? WHERE reseller_id=?",
            (20000 * master.MICRO, self.clock[0], rid))
        config = {"residesh": {
            "enabled": True,
            "base_url": "https://93.184.216.34",
            "api_key": "k"}}
        master.set_setting(
            conn, "dns_sales_gateways_enc",
            dns_sales.dump_gateway_config(self.panel_app, config))
        conn.commit()
        conn.close()

        def http(method, url, json_body=None, headers=None):
            return 200, {
                "order_id": 31, "ref": json_body["ref"],
                "card_number": "6037991234567890",
                "card_holder": "<b>Holder</b>",
                "bank": "Bank", "pay_toman": 50077}

        self.panel_app.cfg["gateway_http"] = http
        self.client.app.panel_app.cfg["gateway_http"] = http
        rc = Client(self.client.app)
        rc.get("/reseller/login")
        resp = rc.post_form("/reseller/login", {
            "username": "webres", "password": "password123"})
        self.assertEqual(resp["status"], 302)
        rc.cookies["wpd_lang"] = "fa"
        resp = rc.post_form("/reseller/wallet", {
            "amount": "50000", "method": "gateway:residesh"})
        self.assertEqual(resp["status"], 200, resp["body"][:400])
        # Exact amount + card reach the reseller (the note was
        # dropped before); holder markup stays escaped.
        self.assertIn("50,077", resp["body"])
        self.assertIn("6037991234567890", resp["body"])
        self.assertIn("&lt;b&gt;Holder&lt;/b&gt;", resp["body"])
        self.assertNotIn("<b>Holder</b>", resp["body"])
        orders = self.db("SELECT * FROM sales_orders "
                         "WHERE kind='panel_wallet'")
        self.assertEqual(len(orders), 1)
        self.assertEqual(orders[0]["gateway_ref"], "31")

    # 21: false delivery success ------------------------------------
    def test_panel_approve_undelivered_flash(self):
        self.fail_buyer_transport(111)
        oid = self.make_order()
        conn = self.conn()
        resp = dns_sales.handle_order_action(
            self.panel_app, self.req(form={}), conn, "main",
            "/admin/sales", oid, "approve")
        conn.close()
        self.assertIn("msg=sales_approved_undelivered",
                      self.location(resp))
        row = self.order_row(oid)
        self.assertEqual(row["status"], "approved")
        self.assertIsNone(row["delivered_at"])
        self.assertTrue(row["delivery_error"])
        # The flash copy itself says undelivered, as an error.
        req = self.req()
        req.query = {"msg": "sales_approved_undelivered"}
        flash = dns_sales._sales_flash(req, "fa")
        self.assertIn("ناموفق", flash)
        self.assertIn("alert err", flash)

    def test_gateway_callback_undelivered_page(self):
        self.patch_gateway_verify()
        self.fail_buyer_transport(111)
        oid = self.make_order(method="gateway:zarinpal",
                              receipt_text="")
        resp = self.gateway_callback(oid, "Authority=A1&Status=OK")
        self.assertTrue(resp[0].startswith("200"), resp[0])
        body = resp[2].decode("utf-8") \
            if isinstance(resp[2], bytes) else resp[2]
        self.assertIn("پرداخت موفق بود", body)
        # Round 22: channel-neutral delivery wording.
        self.assertIn("تحویل خودکار انجام نشد", body)
        self.assertIn('name="viewport"', body)
        self.assertNotIn("اشتراک در ربات تحویل شد", body)
        row = self.order_row(oid)
        self.assertEqual(row["status"], "approved")
        self.assertIsNone(row["delivered_at"])
        self.assertTrue(row["delivery_error"])

    def test_auto_receipt_and_miniapp_undelivered(self):
        conn = self.conn()
        dns_sales.update_bot_config(
            conn, "main", {"card_review_mode": "none"},
            now=self.clock[0])
        conn.commit()
        conn.close()
        self.fail_buyer_transport(111)
        oid = self.make_order()
        conn = self.conn()
        done = dns_sales.process_auto_receipts(
            self.panel_app, conn, transport=self.transport)
        conn.close()
        self.assertEqual(done, 1)
        row = self.order_row(oid)
        self.assertEqual(row["status"], "approved")
        self.assertIsNone(row["delivered_at"])
        self.assertTrue(row["delivery_error"])
        # Mini-app: same failure must not claim bot delivery.
        headers = self.session(222)
        self.accept(headers)
        resp = self.api(headers, "buy", {
            "offer_id": self.offer_id, "method": "card",
            "receipt_text": "receipt miniapp",
            "idempotency_key": "r19-miniapp-1"})
        self.assertEqual(resp["status"], 200, resp["body"])
        data = json.loads(resp["body"])
        self.assertEqual(data["status"], "approved")
        self.assertIn("ناموفق بود", data["message"])
        self.assertNotIn("ارسال شد", data["message"])
        # Positive control: a landed send records delivered_at
        # and earns the delivered copy.
        self.transport = FakeTelegramTransport()
        self.panel_app.cfg["telegram_transport"] = self.transport
        self.client.app.panel_app.cfg["telegram_transport"] = \
            self.transport
        oid2 = self.make_order(buyer=333)
        conn = self.conn()
        self.assertEqual(dns_sales.process_auto_receipts(
            self.panel_app, conn, transport=self.transport), 1)
        conn.close()
        row = self.order_row(oid2)
        self.assertIsNotNone(row["delivered_at"])
        self.assertEqual(row["delivery_error"], "")

    # 22: reject announcement failure -------------------------------
    def test_bot_reject_announcement_failure(self):
        transport = self.fail_buyer_transport(111)
        oid = self.make_order()
        conn = self.conn()
        settings = dns_sales.settings_for(
            self.panel_app, conn, "main")
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=transport)
        bot.admin_reject(conn, settings, settings["token"], 999,
                         "fa", 999, oid, "other", message_id=5)
        conn.close()
        self.assertEqual(self.order_row(oid)["status"], "rejected")
        texts = self.sent_texts()
        self.assertTrue(any("اعلام به خریدار ناموفق بود" in t
                            for t in texts), texts)
        self.assertFalse(any("به خریدار اعلام شد" in t
                             for t in texts), texts)

    def test_panel_reject_unnotified_flash(self):
        self.fail_buyer_transport(111)
        oid = self.make_order()
        conn = self.conn()
        resp = dns_sales.handle_order_action(
            self.panel_app, self.req(form={"reason": "other"}),
            conn, "main", "/admin/sales", oid, "reject")
        conn.close()
        self.assertIn("msg=sales_rejected_unnotified",
                      self.location(resp))
        self.assertEqual(self.order_row(oid)["status"], "rejected")

    # 23: AtlasPay URL validation -----------------------------------
    def test_atlaspay_url_validation(self):
        def create(link):
            def http(method, url, json_body=None, headers=None):
                return 200, {
                    "customerStartLink": link, "orderId": 12,
                    "baseAmountToman": 100000,
                    "totalAmountToman": 100000}
            return gw.create_payment(
                "atlaspay", {"api_key": "k"}, 100000, "ord-r19",
                "https://panel.example/pay/callback/atlaspay",
                http=http)

        url, ref, _note = create("https://t.me/atlas?start=1")
        self.assertEqual(url, "https://t.me/atlas?start=1")
        for bad in ("https://t.me@evil.example/x",
                    "https://user:pass@evil.example/x",
                    "https://evil.example:bad/x",
                    "https:///x",
                    "https://exa mple.example/x",
                    "https://evil.example\\@t.me/x",
                    "http://t.me/atlas",
                    "javascript:alert(1)",
                    "//t.me/atlas"):
            with self.assertRaises(gw.GatewayError, msg=bad):
                create(bad)

    # 24: IPv6 local host parsing -----------------------------------
    def test_ipv6_host_parsing(self):
        cases = {
            "[::1]:8080": "::1",
            "[::1]": "::1",
            "[FE80::1%25eth0]:443": "fe80::1",
            "Example.COM.:8443": "example.com",
            "panel.example.com": "panel.example.com",
            "127.0.0.1:8000": "127.0.0.1",
        }
        for raw, expected in cases.items():
            self.assertEqual(master.parse_host_header(raw),
                             expected, raw)
        environ = {
            "REQUEST_METHOD": "GET", "PATH_INFO": "/",
            "QUERY_STRING": "", "CONTENT_LENGTH": "0",
            "CONTENT_TYPE": "", "wsgi.input": io.BytesIO(b""),
            "REMOTE_ADDR": "::1", "HTTP_HOST": "[::1]:8080",
        }
        req = master.Request(self.panel_app, environ)
        self.assertEqual(req.host, "::1")

    # 25: panel reject race ------------------------------------------
    def test_panel_reject_race_no_success_flash(self):
        oid = self.make_order()
        orig_reject = dns_sales.reject_order

        def racing_reject(conn, order_id, decided_by,
                          reason="other", now=None):
            # A concurrent approve lands between the entry
            # fetch and the reject claim.
            conn.execute(
                "UPDATE sales_orders SET status='approved' "
                "WHERE id=?", (order_id,))
            conn.commit()
            return orig_reject(conn, order_id, decided_by,
                               reason, now=now)

        dns_sales.reject_order = racing_reject
        self.addCleanup(setattr, dns_sales, "reject_order",
                        orig_reject)
        conn = self.conn()
        resp = dns_sales.handle_order_action(
            self.panel_app, self.req(form={"reason": "other"}),
            conn, "main", "/admin/sales", oid, "reject")
        conn.close()
        location = self.location(resp)
        self.assertNotIn("msg=sales_rejected", location)
        self.assertIn("err=", location)
        self.assertEqual(self.order_row(oid)["status"], "approved")
        logs = self.db(
            "SELECT * FROM sales_admin_log WHERE action=?",
            ("order_reject",)) \
            if self.db("SELECT name FROM sqlite_master WHERE "
                       "type='table' AND name='sales_admin_log'") \
            else []
        self.assertEqual(logs, [])



# --- Round 19 front/theme/portal (items 28, 32-37) -------------------

def _r19_lum(rgb):
    def lin(v):
        c = v / 255
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = rgb
    return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)


def _r19_contrast(a, b):
    def rgb(h):
        return tuple(int(h[i:i + 2], 16) for i in (1, 3, 5))
    hi, lo = sorted((_r19_lum(rgb(a)), _r19_lum(rgb(b))), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def _r19_src():
    return open(os.path.join(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__))),
        "app.py"), encoding="utf-8").read()


class Round19HostFrontTest(unittest.TestCase):
    def test_closed_drawer_leaves_tab_order(self):
        self.assertIn(".sidebar{visibility:hidden", master.CSS)
        self.assertIn(
            ".nav-toggle:checked~.sidebar{transform:none;"
            "visibility:visible", master.CSS)

    def test_switch_active_uses_on_neon(self):
        self.assertIn(
            ".switch input:checked+span{border-color:"
            "var(--neon-text,var(--neon));"
            "color:var(--on-neon,#02141a)", master.CSS)

    def test_brand_text_span_not_nth_child(self):
        self.assertIn(".side-brand>.brand-text{flex:1;min-width:0",
                      master.CSS)
        self.assertNotIn("side-brand>span:nth-child(2)", master.CSS)
        # Admin shell + reseller shell both tag the text span, so a
        # logo-less reseller brand still truncates.
        self.assertEqual(_r19_src().count(
            '\'<span class="brand-text"><span class="name"'), 2)

    def test_dots_menu_language(self):
        self.assertIn('aria-label="Actions for row1"',
                      master.dots_menu(["x"], "row1", "en"))
        self.assertIn('aria-label="Actions"',
                      master.dots_menu(["x"], "", "en"))
        self.assertIn("اقدام‌های row1",
                      master.dots_menu(["x"], "row1", "fa"))
        self.assertIn("اقدام‌های row1",
                      master.dots_menu(["x"], "row1"))

    def test_bottom_nav_short_guide_label(self):
        src = _r19_src()
        self.assertIn('"Guide" if en else "راهنما"', src)
        self.assertIn(
            '\'<a href="#guide" aria-label="%s">%s</a>\'', src)

    def test_register_ip_theme_colours(self):
        class Req:
            lang = "fa"
            ip = "203.0.113.9"
        user = {"registered_ip": "", "max_clients": 1,
                "reg_password_hash": "x"}
        html = master.register_ip_form_html(
            Req(), "tok", "203.0.113.9", "خطا", ok=False, user=user,
            accent="#2563eb", bg="#e8eef7")
        self.assertIn("background:#2563eb", html)
        self.assertIn("color:%s" % master.on_accent_color("#2563eb"),
                      html)
        # Round 32: the notice is a real fixed popup; the inline
        # copy kept for after dismissal carries the clamped
        # error colour in its style.
        self.assertIn('id="ip-register-notice" role="alertdialog"',
                      html)
        m = re.search(
            r'id="ip-register-notice-inline" role="alert" '
            r'style="color:(#[0-9a-f]{6});[^"]*'
            r'border:2px solid #[0-9a-f]{6}',
            html)
        self.assertIsNotNone(m, html[:400])
        self.assertGreaterEqual(
            _r19_contrast(m.group(1), "#e8eef7"), 4.5)
        html = master.register_ip_form_html(
            Req(), "tok", "203.0.113.9", user=user,
            accent="#111111", bg="#070b14")
        self.assertIn("background:#111111", html)
        self.assertIn("color:#ffffff", html)
        # Custom theme (bg unknown): inherit + status border.
        html = master.register_ip_form_html(
            Req(), "tok", "203.0.113.9", "ok", ok=True, user=user,
            accent="#a855f7")
        self.assertIn("color:inherit", html)
        self.assertIn("border-inline-start:3px solid #22c55e", html)
        self.assertIn("background:#a855f7", html)

    def test_pill_off_and_light_muted_contrast(self):
        for _key, _fa, _en, style in master.BUILTIN_THEMES:
            css = master._sub_rich_css(style, style["accent"], False)
            self.assertNotIn("__PILL_OFF__", css)
            m = re.search(r"\.pill\.off\{[^}]*color:(#[0-9a-f]{6})",
                          css)
            self.assertIsNotNone(m)
            self.assertGreaterEqual(
                _r19_contrast(m.group(1), style["bg"]), 4.5,
                (style, m.group(1)))
            self.assertGreaterEqual(
                _r19_contrast(style["muted"], style["bg"]), 4.5,
                style)

    def test_portal_labels_and_copy_live(self):
        src = _r19_src()
        self.assertIn('"Primary" if en else "DNS اصلی"', src)
        self.assertIn('"Secondary" if en else "DNS فرعی"', src)
        self.assertIn('"DoH URL" if en else "آدرس DoH"', src)
        self.assertIn('id="copy-live"', src)
        self.assertIn('role="status" aria-live="polite"', src)
        self.assertIn('getElementById("copy-live")', src)

    def test_unified_wording(self):
        src = _r19_src()
        self.assertNotIn('"Import template"', src)
        self.assertEqual(src.count(
            '"Import theme" if en else "وارد کردن تم"'), 2)
        self.assertNotIn("Live query log", src)
        self.assertNotIn("لاگ زندهٔ کوئری", src)
        self.assertIn('"Live queries" if en else "کوئری‌های زنده"',
                      src)


if __name__ == "__main__":
    unittest.main()
