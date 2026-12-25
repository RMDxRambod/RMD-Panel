# -*- coding: utf-8 -*-
"""Payment gateway adapters + bot/callback integration (simulated).

No real payment is made: every gateway HTTP call is a fake.
"""

import hashlib
import hmac
import io
import json
import os
import sys
import unittest
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import gateways as gw  # noqa: E402
from test_dns_sales import DnsSalesTest, cb, msg  # noqa: E402

AMOUNT = 100000
ORDER = "ord1"
CALLBACK = "https://panel.example/pay/callback/x/" + ORDER


class FakeHttp:
    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def __call__(self, method, url, json_body=None, form=None,
                 headers=None):
        self.calls.append((method, url, json_body, headers or {}))
        for needle, response in self.routes:
            if needle in url:
                return response
        raise AssertionError("unexpected url " + url)


def order_row(ref):
    return {"id": ORDER, "gateway_ref": ref, "price": AMOUNT,
            "telegram_user_id": "111"}


class GatewayUnitTest(unittest.TestCase):
    def create(self, gid, config, routes):
        http = FakeHttp(routes)
        result = gw.create_payment(gid, config, AMOUNT, ORDER,
                                   CALLBACK, http=http)
        return result, http

    def verify(self, gid, config, ref, params, routes):
        return gw.verify_payment(gid, config, AMOUNT,
                                 order_row(ref), params,
                                 http=FakeHttp(routes))

    def test_registry_complete(self):
        self.assertEqual(set(gw.GATEWAYS), set(gw._CREATE))
        self.assertEqual(set(gw.GATEWAYS), set(gw._VERIFY))
        self.assertEqual(len(gw.GATEWAYS), 15)

    def test_zarinpal(self):
        cfg = {"merchant_id": "m1"}
        (url, ref), _ = self.create("zarinpal", cfg, [
            ("request.json", (200, {"data": {
                "authority": "A123", "code": 100}}))])
        self.assertIn("StartPay/A123", url)
        self.assertEqual(ref, "A123")
        ok, txn = self.verify(
            "zarinpal", cfg, ref,
            {"Authority": "A123", "Status": "OK"},
            [("verify.json", (200, {"data": {
                "message": "Verified", "ref_id": 42}}))])
        self.assertTrue(ok)
        self.assertEqual(txn, "42")
        ok, _ = self.verify(
            "zarinpal", cfg, ref,
            {"Authority": "A123", "Status": "NOK"}, [])
        self.assertFalse(ok)
        ok, _ = self.verify(
            "zarinpal", cfg, ref,
            {"Authority": "OTHER", "Status": "OK"}, [])
        self.assertFalse(ok)

    def test_tronado(self):
        cfg = {"api_key": "k", "wallet_address": "T" + "x" * 33,
               "ipn_secret": "s3cret"}
        (url, ref), _ = self.create("tronado", cfg, [
            ("GetPriceToToman", (200, {"TronPriceToman": 10000})),
            ("GetOrderToken", (200, {"Token": "tok9"}))])
        self.assertIn("startapp=tok9", url)
        body = {"PaymentId": ORDER, "OrderStatusID": 30,
                "IsPaid": True, "UserPaidTomanAmount": AMOUNT,
                "TomanAmountWithoutWage": AMOUNT}
        raw = json.dumps(body).encode()
        sig = hmac.new(b"s3cret", raw, hashlib.sha512).hexdigest()
        params = dict(body, _raw_body=raw,
                      _headers={"x-tronado-sig": sig})
        ok, _ = self.verify("tronado", cfg, ref, params, [])
        self.assertTrue(ok)
        bad = dict(params, _headers={"x-tronado-sig": "00"})
        ok, _ = self.verify("tronado", cfg, ref, bad, [])
        self.assertFalse(ok)
        low = dict(body, UserPaidTomanAmount=10,
                   TomanAmountWithoutWage=10)
        raw2 = json.dumps(low).encode()
        params2 = dict(low, _raw_body=raw2, _headers={
            "x-tronado-sig": hmac.new(
                b"s3cret", raw2, hashlib.sha512).hexdigest()})
        ok, _ = self.verify("tronado", cfg, ref, params2, [])
        self.assertFalse(ok)

    def test_tonpay(self):
        cfg = {"api_key": "k"}
        (url, ref), _ = self.create("tonpay", cfg, [
            ("invoices/create", (200, {
                "invoice_id": 7,
                "invoice_url": "https://tonpays.online/i/7"}))])
        self.assertEqual(ref, "7")
        ok, _ = self.verify("tonpay", cfg, ref, {"invoice_id": 7}, [
            ("invoices/check/7", (200, {
                "order_id": ORDER, "paid": True,
                "status": "completed", "request_amount": AMOUNT,
                "final_amount": AMOUNT}))])
        self.assertTrue(ok)
        ok, _ = self.verify("tonpay", cfg, ref, {"invoice_id": 7}, [
            ("invoices/check/7", (200, {
                "order_id": ORDER, "paid": True,
                "status": "completed", "request_amount": 5,
                "final_amount": 5}))])
        self.assertFalse(ok)

    def test_cubepay(self):
        cfg = {"api_key": "k"}
        (url, ref, note), _ = self.create("cubepay", cfg, [
            ("create-order", (200, {
                "success": True, "authority": "au1",
                "pay_page_url": "https://cubevps.ir/pay/au1",
                "pay_amount_toman": AMOUNT + 137}))])
        self.assertIn("137", note)
        ok, _ = self.verify("cubepay", cfg, ref,
                            {"authority": "au1"}, [
            ("verify-payment", (200, {
                "success": True, "order_id": ORDER,
                "amount": AMOUNT + 137}))])
        self.assertTrue(ok)
        ok, _ = self.verify("cubepay", cfg, ref,
                            {"authority": "au1"}, [
            ("verify-payment", (200, {
                "success": True, "order_id": ORDER,
                "amount": 5}))])
        self.assertFalse(ok)

    def test_blupal(self):
        cfg = {"api_key": "k"}
        (url, ref), http = self.create("blupal", cfg, [
            ("invoices/create", (200, {
                "success": True, "invoice_id": "inv1",
                "payment_link": "https://blupal.net/p/inv1"}))])
        self.assertEqual(http.calls[0][2]["amount"], AMOUNT * 10)
        ok, _ = self.verify(
            "blupal", cfg, ref,
            {"event": "payment.completed", "invoice_id": "inv1"},
            [("invoices/inv1", (200, {
                "success": True, "invoice_id": "inv1",
                "status": "PAID", "amount": AMOUNT * 10,
                "final_amount": AMOUNT * 10}))])
        self.assertTrue(ok)
        ok, _ = self.verify(
            "blupal", cfg, ref, {"invoice_id": "inv1"},
            [("invoices/inv1", (200, {
                "success": True, "invoice_id": "inv1",
                "status": "PAID", "amount": 10,
                "final_amount": 10}))])
        self.assertFalse(ok)

    def test_variza(self):
        cfg = {"api_key": "k", "webhook_secret": "wh"}
        (url, ref), _ = self.create("variza", cfg, [
            ("variza.ir/api/v1/pay", (200, {
                "slug": "sl1",
                "pay_url": "https://variza.ir/p/sl1"}))])
        body = {"event": "payment.paid", "slug": "sl1",
                "amount": AMOUNT + 55}
        raw = json.dumps(body).encode()
        sig = hmac.new(b"wh", raw, hashlib.sha256).hexdigest()
        ok, _ = self.verify("variza", cfg, ref, dict(
            body, _raw_body=raw,
            _headers={"x-webhook-signature": sig}), [])
        self.assertTrue(ok)
        # Browser return alone (no signature) never verifies.
        ok, _ = self.verify("variza", cfg, ref,
                            {"order": ORDER}, [])
        self.assertFalse(ok)

    def test_abangateway(self):
        cfg = {"base_url": "https://aban.example/api",
               "api_key": "k",
               "_resolver": lambda host: ["93.184.216.34"]}
        (url, ref, note), _ = self.create("abangateway", cfg, [
            ("/create", (200, {
                "success": True, "authority": "abn_x1",
                "payment_link": "https://aban.example/pay/x1",
                "payable_toman": AMOUNT + 21}))])
        ok, _ = self.verify("abangateway", cfg, ref, {}, [
            ("/verify", (200, {
                "success": True, "order_id": ORDER,
                "amount": (AMOUNT + 21) * 10}))])
        self.assertTrue(ok)
        ok, _ = self.verify("abangateway", cfg, ref, {}, [
            ("/verify", (200, {
                "success": True, "order_id": ORDER,
                "amount": 100}))])
        self.assertFalse(ok)

    def test_nowpayments(self):
        cfg = {"api_key": "k", "ipn_secret": "ipn",
               "toman_per_usd": "50000"}
        (url, ref), http = self.create("nowpayments", cfg, [
            ("/v1/invoice", (200, {
                "id": 99,
                "invoice_url": "https://nowpayments.io/i/99"}))])
        self.assertEqual(http.calls[0][2]["price_amount"], 2.0)
        body = {"payment_id": 5, "payment_status": "finished",
                "order_id": ORDER, "invoice_id": 99,
                "price_amount": 2.0, "pay_amount": 2.0,
                "actually_paid": 2.0}
        canonical = json.dumps(body, sort_keys=True,
                               separators=(",", ":")).encode()
        sig = hmac.new(b"ipn", canonical,
                       hashlib.sha512).hexdigest()
        ok, txn = self.verify("nowpayments", cfg, ref, dict(
            body, _headers={"x-nowpayments-sig": sig}), [])
        self.assertTrue(ok)
        self.assertEqual(txn, "5")
        body2 = dict(body, payment_status="waiting")
        canonical2 = json.dumps(body2, sort_keys=True,
                                separators=(",", ":")).encode()
        sig2 = hmac.new(b"ipn", canonical2,
                        hashlib.sha512).hexdigest()
        ok, _ = self.verify("nowpayments", cfg, ref, dict(
            body2, _headers={"x-nowpayments-sig": sig2}), [])
        self.assertFalse(ok)

    def test_plisio(self):
        cfg = {"api_key": "k", "toman_per_trx": "10000"}
        (url, ref), _ = self.create("plisio", cfg, [
            ("invoices/new", (200, {"data": {
                "txn_id": "tx1",
                "invoice_url": "https://plisio.net/i/tx1"}}))])
        body = {"status": "completed", "order_number": ORDER,
                "txn_id": "tx1", "amount": "10.000000",
                "currency": "TRX", "source_amount": "10.000000",
                "source_currency": "TRX"}
        ordered = {k: body[k] for k in sorted(body)}
        sig = hmac.new(b"k", gw._php_serialize(ordered).encode(),
                       hashlib.md5).hexdigest()
        ok, _ = self.verify("plisio", cfg, ref,
                            dict(body, verify_hash=sig), [])
        self.assertTrue(ok)
        ok, _ = self.verify("plisio", cfg, ref,
                            dict(body, verify_hash="00"), [])
        self.assertFalse(ok)

    def test_atlaspay(self):
        cfg = {"api_key": "k"}
        (url, ref, note), _ = self.create("atlaspay", cfg, [
            ("/orders", (200, {
                "orderId": 12,
                "customerStartLink": "https://t.me/atlas?start=1",
                "baseAmountToman": AMOUNT,
                "totalAmountToman": AMOUNT + 300}))])
        self.assertEqual(ref, "12:%d" % (AMOUNT + 300))
        ok, _ = self.verify(
            "atlaspay", cfg, ref,
            {"orderId": 12, "merchantOrderRef": ORDER},
            [("/orders/12", (200, {
                "status": "confirmed", "paid": True,
                "merchantOrderRef": ORDER,
                "baseAmountToman": AMOUNT,
                "totalAmountToman": AMOUNT + 300,
                "actualReceivedAmountToman": AMOUNT + 300}))])
        self.assertTrue(ok)
        ok, _ = self.verify(
            "atlaspay", cfg, ref, {"orderId": 12},
            [("/orders/12", (200, {
                "status": "confirmed",
                "merchantOrderRef": ORDER,
                "baseAmountToman": AMOUNT,
                "totalAmountToman": AMOUNT + 300,
                "actualReceivedAmountToman": 10}))])
        self.assertFalse(ok)

    def test_rialit(self):
        cfg = {"api_key": "k"}
        (url, ref), _ = self.create("rialit", cfg, [
            ("/send", (200, {"token": "tk1", "amount": AMOUNT,
                             "status": "pending"}))])
        self.assertEqual(url, "https://pay.rialit.io/v1/tk1")
        ok, _ = self.verify(
            "rialit", cfg, ref,
            {"type": "payment.paid",
             "data": {"id": "tk1", "order_id": ORDER}},
            [("/status/tk1", (200, {
                "status": "paid", "token": "tk1",
                "order_id": ORDER, "amount": AMOUNT,
                "reference": "r1"}))])
        self.assertTrue(ok)
        ok, _ = self.verify(
            "rialit", cfg, ref, {"type": "payment.paid",
                                 "data": {"id": "tk1"}},
            [("/status/tk1", (200, {
                "status": "pending", "token": "tk1",
                "order_id": ORDER, "amount": AMOUNT}))])
        self.assertFalse(ok)

    def test_tetraminator(self):
        cfg = {"api_key": "k"}
        (url, ref), http = self.create("tetraminator", cfg, [
            ("invoice/create", (200, {
                "status": True, "pay_id": "p1",
                "url": "https://tetraminator.com/p/p1"}))])
        cb_token = ref.split(":", 1)[1]
        self.assertIn("cb=" + cb_token,
                      http.calls[0][2]["callback_url"])
        ok, _ = self.verify("tetraminator", cfg, ref,
                            {"cb": cb_token}, [
            ("payment/inquiry/p1", (200, {
                "pay_id": "p1", "status": True,
                "payment_status": "paid", "amount": AMOUNT}))])
        self.assertTrue(ok)
        ok, _ = self.verify("tetraminator", cfg, ref,
                            {"cb": "wrong"}, [])
        self.assertFalse(ok)

    def test_residesh(self):
        cfg = {"base_url": "https://res.example",
               "api_key": "k",
               "_resolver": lambda host: ["93.184.216.34"]}
        (url, ref, note), _ = self.create("residesh", cfg, [
            ("/api/v1/orders", (200, {
                "order_id": 31, "ref": ORDER,
                "card_number": "6037991234567890",
                "card_holder": "Holder", "bank": "Bank",
                "pay_toman": AMOUNT + 77}))])
        self.assertEqual(url, "")
        self.assertIn("6037991234567890", note)
        body = {"event": "order.paid", "order_id": 31,
                "ref": ORDER}
        raw = json.dumps(body).encode()
        sig = hmac.new(b"k", raw, hashlib.sha256).hexdigest()
        ok, _ = self.verify("residesh", cfg, ref, dict(
            body, _raw_body=raw,
            _headers={"x-residesh-signature": sig}),
            [("/api/v1/orders/31", (200, {
                "status": "paid", "ref": ORDER,
                "amount_toman": AMOUNT}))])
        self.assertTrue(ok)


    def test_fail_closed_empty_keys_and_amounts(self):
        # Empty API key: signed callbacks are forgeable, so both
        # create and verify refuse before any HTTP/signature use.
        body = {"status": "paid", "order_id": ORDER,
                "amount": AMOUNT, "payment_id": "p1",
                "authority": "other"}
        sig = hmac.new(b"", ("%s|%s|%s" % (
            ORDER, "paid", AMOUNT)).encode(),
            hashlib.sha256).hexdigest()
        ok, _ = self.verify("cubepay", {"api_key": ""}, "au1",
                            dict(body, sig=sig), [])
        self.assertFalse(ok)
        with self.assertRaises(gw.GatewayError):
            gw.create_payment("plisio", {"api_key": "",
                                         "toman_per_trx": "10000"},
                              AMOUNT, ORDER, CALLBACK,
                              http=FakeHttp([]))
        # TonPay/BluPal final_amount=0 is not a payment.
        ok, _ = self.verify("tonpay", {"api_key": "k"}, "7",
                            {"invoice_id": 7},
                            [("invoices/check/7", (200, {
                                "order_id": ORDER, "paid": True,
                                "status": "completed",
                                "request_amount": AMOUNT,
                                "final_amount": 0}))])
        self.assertFalse(ok)
        ok, _ = self.verify(
            "blupal", {"api_key": "k"}, "inv1",
            {"invoice_id": "inv1"},
            [("invoices/inv1", (200, {
                "success": True, "invoice_id": "inv1",
                "status": "PAID", "amount": AMOUNT * 10,
                "final_amount": 0}))])
        self.assertFalse(ok)
        # AtlasPay missing paid/base/total/received never passes.
        for data in (
                {"status": "confirmed",
                 "merchantOrderRef": ORDER},
                {"status": "confirmed", "paid": True,
                 "merchantOrderRef": ORDER,
                 "baseAmountToman": AMOUNT,
                 "totalAmountToman": AMOUNT},
                {"status": "confirmed", "paid": True,
                 "baseAmountToman": AMOUNT,
                 "totalAmountToman": AMOUNT,
                 "actualReceivedAmountToman": AMOUNT}):
            ok, _ = self.verify(
                "atlaspay", {"api_key": "k"}, "12:%d" % AMOUNT,
                {"orderId": 12},
                [("/orders/12", (200, data))])
            self.assertFalse(ok, data)
        # NOWPayments "sending" is not settled.
        cfg = {"api_key": "k", "ipn_secret": "ipn",
               "toman_per_usd": "50000"}
        body = {"payment_id": 5, "payment_status": "sending",
                "order_id": ORDER, "invoice_id": 99,
                "price_amount": 2.0, "pay_amount": 2.0,
                "actually_paid": 2.0}
        canonical = json.dumps(body, sort_keys=True,
                               separators=(",", ":")).encode()
        sig = hmac.new(b"ipn", canonical,
                       hashlib.sha512).hexdigest()
        ok, _ = self.verify("nowpayments", cfg, "99", dict(
            body, _headers={"x-nowpayments-sig": sig}), [])
        self.assertFalse(ok)
        # Residesh inquiry must echo the exact ref and amount.
        ok, _ = self.verify(
            "residesh",
            {"base_url": "https://res.example", "api_key": "k",
             "_resolver": lambda host: ["93.184.216.34"]},
            "31", {"event": "order.paid", "order_id": 31,
                   "ref": ORDER},
            [("/api/v1/orders/31", (200, {
                "status": "paid", "amount_toman": AMOUNT}))])
        self.assertFalse(ok)


class GatewayFlowTest(DnsSalesTest):
    def fake_http(self):
        return FakeHttp([
            ("request.json", (200, {"data": {
                "authority": "A999", "code": 100}})),
            ("verify.json", (200, {"data": {
                "message": "Verified", "ref_id": 777}})),
        ])

    def enable_zarinpal(self):
        self.enable_main_sales()
        conn = self.conn()
        config = {"zarinpal": {"enabled": True,
                               "merchant_id": "m1"}}
        master.set_setting(
            conn, "dns_sales_gateways_enc",
            dns_sales.dump_gateway_config(self.panel_app, config))
        conn.commit()
        conn.close()
        self.panel_app.cfg["gateway_http"] = self.fake_http()

    def callback_req(self, query, body=b"", headers=None):
        environ = {
            "REQUEST_METHOD": "POST" if body else "GET",
            "PATH_INFO": "/pay/callback/zarinpal/x",
            "QUERY_STRING": query,
            "CONTENT_LENGTH": str(len(body)),
            "CONTENT_TYPE": "application/json" if body else "",
            "wsgi.input": io.BytesIO(body),
            "REMOTE_ADDR": "203.0.113.9",
            "HTTP_HOST": "panel.example",
        }
        for key, value in (headers or {}).items():
            environ["HTTP_" + key.upper().replace("-", "_")] = value
        return master.Request(self.panel_app, environ)

    def test_gateway_buy_callback_delivers_once(self):
        self.enable_zarinpal()
        offer_id = self.add_offer("main", price=AMOUNT)
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        bot.process_update(msg(111, "/start"))
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        bot.process_update(cb(111, "ds:pay:gw:zarinpal"))
        orders = self.db("SELECT * FROM sales_orders")
        self.assertEqual(len(orders), 1)
        order = orders[0]
        self.assertEqual(order["payment_method"], "gateway:zarinpal")
        self.assertEqual(order["gateway_ref"], "A999")
        self.assertEqual(order["status"], "pending")
        # Payment button reached the buyer.
        markups = [p.get("reply_markup") or {}
                   for _m, p in self.transport.calls]
        urls = [b.get("url") for mk in markups
                for row in mk.get("inline_keyboard", [])
                for b in row]
        self.assertTrue(any("StartPay/A999" in (u or "")
                            for u in urls))
        conn = self.conn()
        req = self.callback_req("Authority=A999&Status=OK")
        dns_sales.handle_gateway_callback(
            self.panel_app, req, conn, "zarinpal", order["id"])
        conn.close()
        orders = self.db("SELECT * FROM sales_orders")
        self.assertEqual(orders[0]["status"], "approved")
        self.assertEqual(orders[0]["gateway_txn"], "777")
        self.assertEqual(len(self.db("SELECT * FROM node_users")), 1)
        # Duplicate callback: no second delivery/user.
        conn = self.conn()
        req = self.callback_req("Authority=A999&Status=OK")
        dns_sales.handle_gateway_callback(
            self.panel_app, req, conn, "zarinpal", order["id"])
        conn.close()
        self.assertEqual(len(self.db("SELECT * FROM node_users")), 1)

    def test_failed_callback_creates_no_user(self):
        self.enable_zarinpal()
        self.panel_app.cfg["gateway_http"] = FakeHttp([
            ("request.json", (200, {"data": {
                "authority": "A555", "code": 100}})),
            ("verify.json", (200, {"errors": {"code": -51}})),
        ])
        offer_id = self.add_offer("main", price=AMOUNT)
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        bot.process_update(msg(111, "/start"))
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        bot.process_update(cb(111, "ds:pay:gw:zarinpal"))
        order = self.db("SELECT * FROM sales_orders")[0]
        conn = self.conn()
        req = self.callback_req("Authority=A555&Status=OK")
        dns_sales.handle_gateway_callback(
            self.panel_app, req, conn, "zarinpal", order["id"])
        conn.close()
        self.assertEqual(
            self.db("SELECT * FROM sales_orders")[0]["status"],
            "pending")
        self.assertEqual(len(self.db("SELECT * FROM node_users")), 0)

    def test_wallet_charge_via_gateway(self):
        self.enable_zarinpal()
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        bot.process_update(msg(111, "/start"))
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:wallet"))
        bot.process_update(cb(111, "ds:charge:100000"))
        bot.process_update(cb(111, "ds:pay:gw:zarinpal"))
        order = self.db("SELECT * FROM sales_orders")[0]
        self.assertEqual(order["kind"], "wallet")
        conn = self.conn()
        req = self.callback_req("Authority=A999&Status=OK")
        dns_sales.handle_gateway_callback(
            self.panel_app, req, conn, "zarinpal", order["id"])
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 111), AMOUNT)
        conn.close()

    def test_panel_webhook_resolves_order_by_ref(self):
        # BluPal-style: webhook URL has no order id; invoice_id in
        # the JSON body resolves the pending order.
        self.enable_main_sales()
        conn = self.conn()
        config = {"blupal": {"enabled": True, "api_key": "k"}}
        master.set_setting(
            conn, "dns_sales_gateways_enc",
            dns_sales.dump_gateway_config(self.panel_app, config))
        conn.commit()
        conn.close()
        self.panel_app.cfg["gateway_http"] = FakeHttp([
            ("invoices/create", (200, {
                "success": True, "invoice_id": "inv9",
                "payment_link": "https://blupal.net/p/inv9"})),
            ("invoices/inv9", (200, {
                "success": True, "invoice_id": "inv9",
                "status": "PAID", "amount": AMOUNT * 10,
                "final_amount": AMOUNT * 10})),
        ])
        offer_id = self.add_offer("main", price=AMOUNT)
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        bot.process_update(msg(111, "/start"))
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:offer:" + offer_id))
        bot.process_update(cb(111, "ds:pay:gw:blupal"))
        body = json.dumps({"event": "payment.completed",
                           "invoice_id": "inv9"}).encode()
        conn = self.conn()
        req = self.callback_req("", body=body)
        dns_sales.handle_gateway_callback(
            self.panel_app, req, conn, "blupal", "")
        conn.close()
        self.assertEqual(
            self.db("SELECT * FROM sales_orders")[0]["status"],
            "approved")
        self.assertEqual(len(self.db("SELECT * FROM node_users")), 1)

    def test_ticket_stored_and_wallet_adjust(self):
        self.enable_main_sales()
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        bot.process_update(msg(111, "/start"))
        bot.process_update(cb(111, "ds:rules:accept"))
        bot.process_update(cb(111, "ds:support"))
        bot.process_update(msg(111, "اتصال قطع می‌شود"))
        tickets = self.db("SELECT * FROM sales_tickets")
        self.assertEqual(len(tickets), 1)
        self.assertEqual(tickets[0]["status"], "open")
        conn = self.conn()
        self.assertTrue(dns_sales.handle_wallet_adjust(
            self.panel_app, conn, "main",
            {"wallet_user_id": "111", "wallet_amount": "50000"}))
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 111), 50000)
        self.assertFalse(dns_sales.handle_wallet_adjust(
            self.panel_app, conn, "main",
            {"wallet_user_id": "111", "wallet_amount": "-999999"}))
        self.assertEqual(
            dns_sales.wallet_balance(conn, "main", 111), 50000)
        conn.close()
        # Panel sections render inside the existing sales page.
        conn = self.conn()
        html = dns_sales._wallet_html(conn, "fa", "main",
                                      "/admin/sales", "csrf")
        html += dns_sales._tickets_html(conn, "fa", "main")
        conn.close()
        self.assertIn("کیف پول خریداران", html)
        self.assertIn("اتصال قطع می‌شود", html)


if __name__ == "__main__":
    unittest.main()
