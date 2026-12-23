# -*- coding: utf-8 -*-
"""Custom secure-API gateway + payment connector (simulated).

No real network: HTTP is injected and DNS is an injected /
monkeypatched resolver returning documentation-safe addresses.
"""

import hashlib
import hmac
import json
import os
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import gateways as gw  # noqa: E402

AMOUNT = 100000
ORDER = "ord-1"
CALLBACK = "https://panel.example.com/pay/callback/custom_api/" \
    + ORDER
PUBLIC_IP = "93.184.216.34"


def public_resolver(hostname):
    return [PUBLIC_IP]


class FakeHttp:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, method, url, json_body=None, form=None,
                 headers=None, **kwargs):
        self.calls.append({
            "method": method, "url": url, "json_body": json_body,
            "headers": headers or {}, "kwargs": kwargs})
        if not self.responses:
            raise AssertionError("unexpected http call " + url)
        return self.responses.pop(0)


def make_config(gateway_id="custom_api", **overrides):
    config = {
        "enabled": True,
        "label_optional": "",
        "base_url": "https://pay.example.com/api",
        "api_key": "api-key",
        "signing_secret": "sign-secret",
        "webhook_secret": "hook-secret",
        "_resolver": public_resolver,
    }
    if gateway_id == "payment_connector":
        config["merchant_id"] = "merchant-1"
    config.update(overrides)
    return config


def pending(**overrides):
    data = {"order_id": ORDER, "amount_toman": AMOUNT,
            "status": "pending", "ref": "ref-1",
            "payment_url": "https://pay.example.com/p/ref-1"}
    data.update(overrides)
    return 200, data


def paid(**overrides):
    data = {"order_id": ORDER, "amount_toman": AMOUNT,
            "status": "paid", "ref": "ref-1",
            "transaction_id": "txn-1"}
    data.update(overrides)
    return 200, data


def order_row(ref="ref-1"):
    return {"id": ORDER, "gateway_ref": ref}


def request_signature(gateway_id, call, path):
    canonical = "\n".join([
        gateway_id, call["headers"]["X-RMD-Timestamp"], "POST",
        path,
        json.dumps(call["json_body"], sort_keys=True,
                   separators=(",", ":"), ensure_ascii=False)])
    return "sha256=" + hmac.new(
        b"sign-secret", canonical.encode("utf-8"),
        hashlib.sha256).hexdigest()


def webhook_params(gateway_id="custom_api", secret=b"hook-secret",
                   timestamp=None, **overrides):
    payload = {"order_id": ORDER, "amount_toman": AMOUNT,
               "status": "paid", "ref": "ref-1",
               "transaction_id": "txn-1"}
    payload.update(overrides)
    raw = json.dumps(payload).encode("utf-8")
    timestamp = str(int(time.time()) if timestamp is None
                    else timestamp)
    signature = hmac.new(
        secret,
        ("%s.%s." % (gateway_id, timestamp)).encode("utf-8")
        + raw, hashlib.sha256).hexdigest()
    return dict(payload, _raw_body=raw, _headers={
        "x-rmd-webhook-timestamp": timestamp,
        "x-rmd-webhook-signature": "sha256=" + signature})


class RegistryAndLabelTest(unittest.TestCase):
    def test_both_registered_with_required_fields(self):
        for gateway_id in gw.CUSTOM_GATEWAYS:
            self.assertIn(gateway_id, gw.GATEWAYS)
            self.assertIn(gateway_id, gw._CREATE)
            self.assertIn(gateway_id, gw._VERIFY)
            fields = {field: secret for field, _fa, _en, secret
                      in gw.GATEWAYS[gateway_id][2]}
            self.assertIn("label_optional", fields)
            self.assertIn("base_url", fields)
            self.assertTrue(fields["api_key"])
            self.assertTrue(fields["signing_secret"])
            self.assertTrue(fields["webhook_secret"])
        connector = {f for f, _fa, _en, _s
                     in gw.GATEWAYS["payment_connector"][2]}
        self.assertIn("merchant_id", connector)

    def test_custom_label_optional_and_sanitized(self):
        config = {"custom_api": make_config(
            label_optional="  پرداخت   امن  ")}
        self.assertEqual(gw.enabled_gateways(config),
                         [("custom_api", "پرداخت امن")])
        config["custom_api"]["label_optional"] = "x" * 80
        label = gw.enabled_gateways(config)[0][1]
        self.assertEqual(len(label), 48)
        config["custom_api"]["label_optional"] = "   "
        self.assertEqual(
            gw.enabled_gateways(config)[0][1],
            gw.GATEWAYS["custom_api"][0])
        # ZWNJ survives; bidi overrides do not.
        config["custom_api"]["label_optional"] = \
            "پرداخت\u200cامن\u202e"
        self.assertEqual(gw.enabled_gateways(config)[0][1],
                         "پرداخت\u200cامن")

    def test_enabled_requires_fields_and_public_base(self):
        config = {"custom_api": make_config()}
        del config["custom_api"]["webhook_secret"]
        self.assertEqual(gw.enabled_gateways(config), [])
        config = {"custom_api": make_config(
            base_url="https://127.0.0.1/api")}
        self.assertEqual(gw.enabled_gateways(config), [])
        config = {"payment_connector": make_config(
            "payment_connector")}
        del config["payment_connector"]["merchant_id"]
        self.assertEqual(gw.enabled_gateways(config), [])


class CreateTest(unittest.TestCase):
    def test_custom_api_create_signed_and_idempotent(self):
        http = FakeHttp([pending(), pending()])
        config = make_config()
        first = gw.create_payment(
            "custom_api", config, AMOUNT, ORDER, CALLBACK,
            http=http)
        second = gw.create_payment(
            "custom_api", config, AMOUNT, ORDER, CALLBACK,
            http=http)
        self.assertEqual(
            first, ("https://pay.example.com/p/ref-1", "ref-1"))
        self.assertEqual(first, second)
        call = http.calls[0]
        self.assertEqual(
            call["url"], "https://pay.example.com/api/payments")
        body = call["json_body"]
        self.assertEqual(body["order_id"], ORDER)
        self.assertEqual(body["amount_toman"], AMOUNT)
        self.assertEqual(body["callback_url"], CALLBACK)
        self.assertEqual(body["return_url"], CALLBACK)
        expected_key = hashlib.sha256(
            ("rmd-panel:v1:custom_api:" + ORDER)
            .encode("utf-8")).hexdigest()
        self.assertEqual(body["idempotency_key"], expected_key)
        # Stable across retries: same key header and body field.
        self.assertEqual(
            http.calls[1]["json_body"]["idempotency_key"],
            expected_key)
        self.assertEqual(call["headers"]["Idempotency-Key"],
                         expected_key)
        self.assertEqual(call["headers"]["Authorization"],
                         "Bearer api-key")
        self.assertEqual(
            call["headers"]["X-RMD-Signature"],
            request_signature("custom_api", call, "/api/payments"))
        # Cap / no-redirect / SSRF restrictions are requested
        # from transports that support them.
        self.assertTrue(call["kwargs"]["public_https_only"])
        self.assertEqual(call["kwargs"]["max_response_bytes"],
                         gw.CUSTOM_MAX_RESPONSE_BYTES)
        self.assertIs(call["kwargs"]["resolver"], public_resolver)

    def test_connector_sends_merchant_and_own_namespace(self):
        http = FakeHttp([pending()])
        gw.create_payment(
            "payment_connector", make_config("payment_connector"),
            AMOUNT, ORDER, CALLBACK, http=http)
        body = http.calls[0]["json_body"]
        self.assertEqual(body["merchant_id"], "merchant-1")
        self.assertEqual(body["idempotency_key"], hashlib.sha256(
            ("rmd-panel:v1:payment_connector:" + ORDER)
            .encode("utf-8")).hexdigest())
        self.assertEqual(
            http.calls[0]["headers"]["X-RMD-Signature"],
            request_signature("payment_connector", http.calls[0],
                              "/api/payments"))

    def test_create_response_mismatches_rejected(self):
        bad = [
            pending(order_id="other"),
            pending(amount_toman=AMOUNT - 1),
            pending(amount_toman=str(AMOUNT - 1)),
            pending(status="paid"),
            pending(ref=""),
            pending(ref="x" * 129),
            pending(payment_url="http://pay.example.com/p/1"),
            pending(payment_url="https://user:pass@"
                    "pay.example.com/p/1"),
            pending(payment_url="https://pay.example.com:8443/p/1"),
            pending(payment_url="https://127.0.0.1/p/1"),
            (302, {"order_id": ORDER}),
            (500, {"error": "boom"}),
            (200, "not-json"),
        ]
        for response in bad:
            with self.subTest(response=response):
                with self.assertRaises(gw.GatewayError):
                    gw.create_payment(
                        "custom_api", make_config(), AMOUNT, ORDER,
                        CALLBACK, http=FakeHttp([response]))

    def test_payment_url_query_and_fragment_kept(self):
        http = FakeHttp([pending(
            payment_url="https://pay.example.com/p?x=1#/pay")])
        url, _ref = gw.create_payment(
            "custom_api", make_config(), AMOUNT, ORDER, CALLBACK,
            http=http)
        self.assertEqual(url, "https://pay.example.com/p?x=1#/pay")

    def test_create_rejects_http_callback_and_bad_amount(self):
        for amount, callback in [
                (0, CALLBACK), (-5, CALLBACK),
                (AMOUNT, "http://panel.example.com/cb")]:
            with self.assertRaises(gw.GatewayError):
                gw.create_payment(
                    "custom_api", make_config(), amount, ORDER,
                    callback, http=FakeHttp([pending()]))


class SsrfTest(unittest.TestCase):
    def assert_blocked(self, config):
        http = FakeHttp([pending()])
        with self.assertRaises(gw.GatewayError):
            gw.create_payment(
                "custom_api", config, AMOUNT, ORDER, CALLBACK,
                http=http)
        self.assertEqual(http.calls, [])

    def test_bad_base_urls_blocked_before_http(self):
        for base_url in [
                "http://pay.example.com/api",
                "https://user:pass@pay.example.com/api",
                "https://user@pay.example.com/api",
                "https://pay.example.com:8443/api",
                "https://pay.example.com:0/api",
                "https://localhost/api",
                "https://sub.localhost/api",
                "https://pay.local/api",
                "https://pay.internal/api",
                "https://intranet/api",
                "https://127.1/api",
                "https://0x7f.1/api",
                "https://127.0.0.1/api",
                "https://10.0.0.5/api",
                "https://172.16.0.5/api",
                "https://192.168.1.5/api",
                "https://169.254.169.254/latest",
                "https://100.64.1.1/api",
                "https://192.0.2.1/api",
                "https://224.0.0.1/api",
                "https://0.0.0.0/api",
                "https://[::1]/api",
                "https://[fe80::1]/api",
                "https://[::ffff:127.0.0.1]/api",
                "https://pay.example.com/api?next=1",
                "https://pay.example.com/api#frag",
                "https://pay_example.com/api",
                "pay.example.com/api",
                "",
        ]:
            with self.subTest(base_url=base_url):
                self.assert_blocked(
                    make_config(base_url=base_url))

    def test_dns_answers_must_all_be_global(self):
        for answers in [
                ["10.0.0.5"], [PUBLIC_IP, "192.168.1.5"],
                ["169.254.1.1"], ["240.0.0.1"], ["::1"],
                ["::ffff:10.0.0.5"], [], ["not-an-ip"], [None]]:
            with self.subTest(answers=answers):
                self.assert_blocked(make_config(
                    _resolver=lambda host, a=answers: a))

    def test_resolver_failure_blocked(self):
        def boom(hostname):
            raise OSError("dns down")
        self.assert_blocked(make_config(_resolver=boom))

    def test_public_ip_literal_and_443_allowed(self):
        http = FakeHttp([pending()])
        config = make_config(
            base_url="https://%s:443/api/" % PUBLIC_IP)
        url, ref = gw.create_payment(
            "custom_api", config, AMOUNT, ORDER, CALLBACK,
            http=http)
        self.assertEqual(ref, "ref-1")
        self.assertEqual(
            http.calls[0]["url"],
            "https://%s/api/payments" % PUBLIC_IP)

    def test_module_resolver_monkeypatch(self):
        config = make_config()
        del config["_resolver"]
        seen = []

        def resolver(hostname):
            seen.append(hostname)
            return [PUBLIC_IP]
        with mock.patch.object(gw, "CUSTOM_GATEWAY_RESOLVER",
                               resolver):
            gw.create_payment(
                "custom_api", config, AMOUNT, ORDER, CALLBACK,
                http=FakeHttp([pending()]))
        self.assertEqual(seen, ["pay.example.com"])

    def test_getaddrinfo_shaped_answers_accepted(self):
        config = make_config(_resolver=lambda host: [
            (2, 1, 6, "", (PUBLIC_IP, 443))])
        gw.create_payment(
            "custom_api", config, AMOUNT, ORDER, CALLBACK,
            http=FakeHttp([pending()]))


class VerifyTest(unittest.TestCase):
    def verify(self, params, responses, gateway_id="custom_api",
               config=None, ref="ref-1"):
        http = FakeHttp(responses)
        result = gw.verify_payment(
            gateway_id, config or make_config(gateway_id), AMOUNT,
            order_row(ref), params, http=http)
        return result, http

    def test_signed_webhook_plus_inquiry(self):
        (ok, txn), http = self.verify(
            webhook_params(), [paid()])
        self.assertTrue(ok)
        self.assertEqual(txn, "txn-1")
        call = http.calls[0]
        self.assertEqual(
            call["url"],
            "https://pay.example.com/api/payments/verify")
        self.assertEqual(call["json_body"], {
            "order_id": ORDER, "ref": "ref-1",
            "amount_toman": AMOUNT})
        self.assertEqual(
            call["headers"]["X-RMD-Signature"],
            request_signature("custom_api", call,
                              "/api/payments/verify"))

    def test_unsigned_return_only_triggers_inquiry(self):
        (ok, _txn), http = self.verify({}, [paid()])
        self.assertTrue(ok)
        self.assertEqual(len(http.calls), 1)
        # ...and proves nothing when the inquiry says unpaid.
        (ok, _txn), _http = self.verify(
            {"status": "paid", "amount_toman": AMOUNT},
            [paid(status="pending")])
        self.assertFalse(ok)

    def test_bad_webhook_never_reaches_inquiry(self):
        cases = [
            webhook_params(secret=b"wrong-secret"),
            webhook_params(timestamp=int(time.time()) - 10000),
            webhook_params(timestamp=int(time.time()) + 10000),
            webhook_params(order_id="other"),
            webhook_params(amount_toman=AMOUNT - 1),
            webhook_params(ref="other-ref"),
            webhook_params(status="pending"),
            # Body without any signature headers.
            {"_raw_body": b'{"status": "paid"}', "_headers": {}},
            # Signature header without a body.
            {"_raw_body": b"", "_headers": {
                "x-rmd-webhook-signature": "sha256=00",
                "x-rmd-webhook-timestamp": str(int(time.time()))}},
        ]
        for params in cases:
            with self.subTest(params=params):
                (ok, _txn), http = self.verify(params, [paid()])
                self.assertFalse(ok)
                self.assertEqual(http.calls, [])

    def test_signed_raw_body_wins_over_spoofed_params(self):
        params = webhook_params()
        params.update({"order_id": "spoofed", "amount_toman": 1,
                       "ref": "spoofed", "status": "pending"})
        (ok, _txn), _http = self.verify(params, [paid()])
        self.assertTrue(ok)

    def test_inquiry_mismatches_rejected(self):
        for response in [
                paid(order_id="other"),
                paid(amount_toman=AMOUNT + 1),
                paid(ref="other-ref"),
                paid(status="pending"),
                paid(status="failed"),
                (302, {"status": "paid"}),
                (404, {"error": "nope"}),
                (200, "paid")]:
            with self.subTest(response=response):
                (ok, _txn), _http = self.verify(
                    webhook_params(), [response])
                self.assertFalse(ok)

    def test_connector_verify_sends_merchant(self):
        (ok, txn), http = self.verify(
            webhook_params("payment_connector"), [paid()],
            gateway_id="payment_connector")
        self.assertTrue(ok)
        self.assertEqual(
            http.calls[0]["json_body"]["merchant_id"],
            "merchant-1")
        # A webhook signed for the other gateway id is invalid.
        (ok, _txn), http = self.verify(
            webhook_params("custom_api"), [paid()],
            gateway_id="payment_connector")
        self.assertFalse(ok)
        self.assertEqual(http.calls, [])

    def test_missing_ref_or_order_rejected(self):
        (ok, _txn), http = self.verify({}, [paid()], ref="")
        self.assertFalse(ok)
        self.assertEqual(http.calls, [])


class DefaultHttpTest(unittest.TestCase):
    """Restricted default transport: no real network anywhere."""

    def test_redirect_returned_not_followed_and_cap_enforced(self):
        calls = []

        def transport(method, url, data, headers, timeout,
                      resolver, max_response_bytes):
            calls.append((method, url, max_response_bytes))
            return 302, b'{"redirect": true}'
        with mock.patch.object(gw, "_pinned_https_request",
                               transport):
            status, data = gw.default_http(
                "POST", "https://pay.example.com/api/payments",
                json_body={"x": 1}, public_https_only=True,
                resolver=public_resolver)
        self.assertEqual(status, 302)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][2],
                         gw.CUSTOM_MAX_RESPONSE_BYTES)

        def oversized(*args):
            return 200, b"x" * 100
        with mock.patch.object(gw, "_pinned_https_request",
                               oversized):
            with self.assertRaises(gw.GatewayError):
                gw.default_http(
                    "POST", "https://pay.example.com/api/payments",
                    json_body={"x": 1}, public_https_only=True,
                    max_response_bytes=10,
                    resolver=public_resolver)

    def test_default_http_ssrf_blocked_before_transport(self):
        calls = []

        def transport(*args):
            calls.append(args)
            return 200, b"{}"
        with mock.patch.object(gw, "_pinned_https_request",
                               transport):
            for url, resolver in [
                    ("http://pay.example.com/api",
                     public_resolver),
                    ("https://pay.example.com:8443/api",
                     public_resolver),
                    ("https://user@pay.example.com/api",
                     public_resolver),
                    ("https://pay.example.com/api",
                     lambda host: ["10.0.0.5"])]:
                with self.subTest(url=url):
                    with self.assertRaises(gw.GatewayError):
                        gw.default_http(
                            "POST", url, json_body={},
                            public_https_only=True,
                            resolver=resolver)
        self.assertEqual(calls, [])

    def test_pinned_transport_connects_to_validated_ip(self):
        captured = {}

        class FakeResponse:
            status = 302

            def getheader(self, name):
                return None

            def read(self, amount):
                captured["read_amount"] = amount
                return b"{}"

        class FakeConnection:
            def __init__(self, host, port, timeout=None,
                         context=None):
                captured["conn_host"] = host
                captured["conn_port"] = port
                self.sock = None

            def request(self, method, path, body=None,
                        headers=None):
                captured["request"] = (method, path, body,
                                       headers)

            def getresponse(self):
                return FakeResponse()

            def close(self):
                captured["closed"] = True

        class FakeContext:
            def set_alpn_protocols(self, protocols):
                captured["alpn"] = protocols

            def wrap_socket(self, raw, server_hostname=None):
                captured["server_hostname"] = server_hostname
                return mock.Mock()

        raw_socket = mock.Mock()
        with mock.patch.object(
                gw.socket, "create_connection",
                return_value=raw_socket) as connect, \
                mock.patch.object(
                    gw.ssl, "create_default_context",
                    return_value=FakeContext()), \
                mock.patch.object(
                    gw.http.client, "HTTPSConnection",
                    FakeConnection):
            status, body = gw._pinned_https_request(
                "POST", "https://pay.example.com/api/payments",
                b"{}", {"Content-Type": "application/json"}, 5,
                public_resolver, 1024)
        self.assertEqual((status, body), (302, b"{}"))
        # Socket pinned to the validated IP; TLS + Host still
        # use the hostname; body read capped at cap+1.
        connect.assert_called_once_with((PUBLIC_IP, 443),
                                        timeout=5)
        self.assertEqual(captured["server_hostname"],
                         "pay.example.com")
        self.assertEqual(captured["conn_host"],
                         "pay.example.com")
        self.assertEqual(captured["request"][1],
                         "/api/payments")
        self.assertEqual(captured["read_amount"], 1025)
        self.assertTrue(captured["closed"])


if __name__ == "__main__":
    unittest.main()
