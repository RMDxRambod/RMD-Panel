# -*- coding: utf-8 -*-
"""Optional payment gateways for the RMD PANEL sales bots.

Card-to-card stays the default; a gateway is offered only when the
seller configured and enabled it with their own merchant
credentials (stored encrypted by the panel). Amounts in the panel
are Toman; every adapter converts to its gateway's unit. No buyer
name/phone is ever sent to a gateway.

Adapters are independent implementations of each gateway's public
API contract. ``http`` is injectable for tests:
http(method, url, json_body=..., form=..., headers=...)
    -> (status, data)
where data is a dict for JSON responses, else text.

create_payment returns (redirect_url, gateway_ref[, note_fa]);
redirect_url may be "" for card-based gateways (Residesh), where
the note carries the card + exact amount for the buyer.
verify_payment returns (ok, transaction_id). Callback params may
carry _headers (lower-cased), _raw_body and _client_ip.
"""

import hashlib
import hmac
import json
import secrets
import urllib.error
import urllib.parse
import urllib.request


class GatewayError(Exception):
    pass


# id -> (label_fa, label_en, [(field, label_fa, label_en, secret)])
# Fields ending in _optional are not required to enable the gateway.
GATEWAYS = {
    "zarinpal": ("زرین‌پال", "Zarinpal", [
        ("merchant_id", "مرچنت آیدی", "Merchant ID", True)]),
    "tronado": ("ترونادو (ترون)", "Tronado (TRX)", [
        ("api_key", "کلید API", "API key", True),
        ("wallet_address", "آدرس کیف پول TRX", "TRX wallet", False),
        ("ipn_secret", "کلید امضای IPN", "IPN signing key", True),
        ("wage_percent_optional", "درصد کارمزد از فروشنده (اختیاری)",
         "Fee % from seller (optional)", False)]),
    "tonpay": ("تون‌پی", "TonPay", [
        ("api_key", "کلید API", "API key", True)]),
    "cubepay": ("کیوب‌پی", "CubePay", [
        ("api_key", "کلید API", "API key", True),
        ("fee_optional", "کارمزد (٪ تا ۱۰۰، بالاتر مبلغ ثابت؛ اختیاری)",
         "Fee (% up to 100, else fixed Toman; optional)", False)]),
    "blupal": ("بلوپال", "BluPal", [
        ("api_key", "کلید API", "API key", True)]),
    "variza": ("واریزا", "Variza", [
        ("api_key", "کلید API", "API key", True),
        ("webhook_secret", "سیکرت وب‌هوک", "Webhook secret", True)]),
    "abangateway": ("آبان گیت‌وی", "AbanGateway", [
        ("base_url", "آدرس پایه درگاه (https)", "Gateway base URL",
         False),
        ("api_key", "کلید API", "API key", True)]),
    "nowpayments": ("ناوپیمنتس (کریپتو)", "NOWPayments", [
        ("api_key", "کلید API", "API key", True),
        ("ipn_secret", "سیکرت IPN", "IPN secret", True),
        ("toman_per_usd", "نرخ هر دلار به تومان", "Toman per USD",
         False)]),
    "plisio": ("پلیسیو (ترون)", "Plisio (TRX)", [
        ("api_key", "کلید API", "API key", True),
        ("toman_per_trx", "نرخ هر ترون به تومان", "Toman per TRX",
         False)]),
    "atlaspay": ("اطلس‌پی", "AtlasPay", [
        ("api_key", "کلید API", "API key", True),
        ("webhook_secret_optional", "سیکرت وب‌هوک (اختیاری)",
         "Webhook secret (optional)", True)]),
    "rialit": ("ریالیت", "Rialit", [
        ("api_key", "کلید API", "API key", True),
        ("trusted_ips_optional", "IPهای مجاز وب‌هوک (اختیاری)",
         "Trusted webhook IPs (optional)", False)]),
    "tetraminator": ("تترامیناتور", "Tetraminator", [
        ("api_key", "کلید API", "API key", True)]),
    "residesh": ("رسیدش (کارت دقیق)", "Residesh", [
        ("base_url", "آدرس پایه درگاه (https)", "Gateway base URL",
         False),
        ("api_key", "کلید API", "API key", True)]),
}

# Gateways whose webhook URL the seller registers in the gateway
# panel (no per-order callback): point it at
# https://<panel-domain>/pay/callback/<gateway-id>
PANEL_WEBHOOK_GATEWAYS = ("blupal", "variza", "atlaspay", "rialit")


def gateway_label(gateway_id, lang="fa"):
    info = GATEWAYS.get(gateway_id)
    if not info:
        return gateway_id
    return info[0] if lang == "fa" else info[1]


def enabled_gateways(config, lang="fa"):
    out = []
    for gateway_id in GATEWAYS:
        cfg = (config or {}).get(gateway_id) or {}
        if cfg.get("enabled") and _configured(gateway_id, cfg):
            out.append((gateway_id, gateway_label(gateway_id, lang)))
    return out


def _configured(gateway_id, cfg):
    fields = GATEWAYS[gateway_id][2]
    return all(str(cfg.get(field) or "").strip()
               for field, _fa, _en, _secret in fields
               if not field.endswith("_optional"))


def default_http(method, url, json_body=None, form=None,
                 headers=None, timeout=20):
    data = None
    hdrs = {"User-Agent": "RMD-PANEL/1.0"}
    if headers:
        hdrs.update(headers)
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif form is not None:
        data = urllib.parse.urlencode(form).encode("utf-8")
        hdrs.setdefault(
            "Content-Type", "application/x-www-form-urlencoded")
    request = urllib.request.Request(
        url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
            status = resp.status
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        status = exc.code
    except (urllib.error.URLError, OSError) as exc:
        raise GatewayError("gateway unreachable: %s" % exc)
    try:
        return status, json.loads(body)
    except ValueError:
        return status, body


def _http(http):
    return http or default_http


def create_payment(gateway_id, config, amount_toman, order_id,
                   callback_url, http=None):
    """Return (redirect_url, gateway_ref[, note_fa])."""
    fn = _CREATE.get(gateway_id)
    if fn is None:
        raise GatewayError("unknown gateway")
    return fn(config or {}, int(amount_toman), str(order_id),
              callback_url, _http(http))


def verify_payment(gateway_id, config, amount_toman, order,
                   params, http=None):
    """Return (ok, transaction_id)."""
    fn = _VERIFY.get(gateway_id)
    if fn is None:
        raise GatewayError("unknown gateway")
    return fn(config or {}, int(amount_toman), order or {},
              params or {}, _http(http))


# -- helpers -------------------------------------------------------

def _cfg(config, field):
    return str(config.get(field) or "").strip()


def _num(value, default=None):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _int(value, default=None):
    number = _num(value)
    return default if number is None else int(number)


def _dig(data, *keys):
    cur = data
    for key in keys:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur


def _headers(params):
    raw = params.get("_headers") or {}
    return {str(k).lower(): str(v) for k, v in raw.items()}


def _raw_body(params):
    raw = params.get("_raw_body") or b""
    if isinstance(raw, str):
        return raw.encode("utf-8")
    return raw


def _hmac_ok(algo, secret, body_bytes, given):
    given = str(given or "").strip().lower()
    if given.startswith("sha256=") or given.startswith("sha512="):
        given = given.split("=", 1)[1]
    if not secret or not given:
        return False
    expected = hmac.new(str(secret).encode("utf-8"), body_bytes,
                        algo).hexdigest()
    return hmac.compare_digest(expected, given)


def _https_url(value):
    value = str(value or "").strip()
    return value if value.startswith("https://") else ""


def _base_url(config):
    base = _cfg(config, "base_url").rstrip("/")
    if not base.startswith("https://"):
        raise GatewayError("gateway base_url must be https")
    return base


def _fail(message="gateway error"):
    raise GatewayError(message)


# -- Zarinpal ------------------------------------------------------

def _zarinpal_create(config, amount, order_id, callback, http):
    status, data = http(
        "POST", "https://api.zarinpal.com/pg/v4/payment/request.json",
        json_body={"merchant_id": _cfg(config, "merchant_id"),
                   "currency": "IRT", "amount": amount,
                   "callback_url": callback,
                   "description": "order " + order_id,
                   "metadata": {"order_id": order_id}})
    authority = _dig(data, "data", "authority")
    if not authority:
        _fail("zarinpal request failed")
    return ("https://www.zarinpal.com/pg/StartPay/" + str(authority),
            str(authority))


def _zarinpal_verify(config, amount, order, params, http):
    authority = str(params.get("Authority") or
                    order.get("gateway_ref") or "")
    if params.get("Status") not in (None, "OK") or not authority:
        return False, ""
    if order.get("gateway_ref") and \
            authority != str(order["gateway_ref"]):
        return False, ""
    _status, data = http(
        "POST", "https://api.zarinpal.com/pg/v4/payment/verify.json",
        json_body={"merchant_id": _cfg(config, "merchant_id"),
                   "amount": amount, "authority": authority})
    message = _dig(data, "data", "message")
    if message in ("Verified", "Paid"):
        return True, str(_dig(data, "data", "ref_id") or authority)
    return False, ""


# -- Tronado -------------------------------------------------------

def _tronado_create(config, amount, order_id, callback, http):
    _status, price = http(
        "POST", "https://bot.tronado.cloud/Tron/GetPriceToToman",
        json_body={})
    tron_price = _num(_dig(price, "TronPriceToman") or
                      _dig(price, "Data", "TronPriceToman"))
    if not tron_price:
        _fail("tronado price unavailable")
    tron_amount = round(amount / tron_price, 6)
    wage = _int(config.get("wage_percent_optional"), 0) or 0
    wage = max(0, min(100, wage))
    _status, data = http(
        "POST",
        "https://bot.tronado.cloud/api/v5/GetOrderToken"
        "?wageFromBusinessPercentage=%d" % wage,
        json_body={"PaymentID": order_id,
                   "WalletAddress": _cfg(config, "wallet_address"),
                   "TronAmount": tron_amount,
                   "CallbackUrl": callback},
        headers={"x-api-key": _cfg(config, "api_key")})
    token = _dig(data, "Token") or _dig(data, "Data", "Token")
    if not token:
        _fail("tronado order failed")
    return ("https://t.me/tronado_robot/customerpayment?startapp="
            + urllib.parse.quote(str(token)), order_id)


def _tronado_verify(config, amount, order, params, http):
    sig = _headers(params).get("x-tronado-sig", "")
    if not _hmac_ok(hashlib.sha512, _cfg(config, "ipn_secret"),
                    _raw_body(params), sig):
        return False, ""
    payment_id = str(params.get("PaymentId") or
                     params.get("PaymentID") or "")
    if payment_id != str(order.get("id") or ""):
        return False, ""
    paid = _int(params.get("OrderStatusID")) == 30 or \
        params.get("IsPaid") in (True, "true", 1)
    if not paid:
        return False, ""
    # Both Toman fields are mandatory in v5; credited amount must
    # cover the order (fee may be taken from either side).
    user_paid = _num(params.get("UserPaidTomanAmount"))
    without_wage = _num(params.get("TomanAmountWithoutWage"))
    if user_paid is None or without_wage is None:
        return False, ""
    if max(user_paid, without_wage) < amount:
        return False, ""
    return True, "tronado:" + payment_id


# -- TonPay --------------------------------------------------------

def _tonpay_create(config, amount, order_id, callback, http):
    _status, data = http(
        "POST", "https://tonpays.online/api/v1/invoices/create",
        json_body={"amount": amount, "order_id": order_id,
                   "callback_url": callback},
        headers={"X-API-Key": _cfg(config, "api_key")})
    url = _https_url(_dig(data, "invoice_url") or
                     _dig(data, "web_invoice_url"))
    invoice_id = _dig(data, "invoice_id")
    if not url or invoice_id is None:
        _fail("tonpay invoice failed")
    return url, str(invoice_id)


def _tonpay_verify(config, amount, order, params, http):
    invoice_id = str(order.get("gateway_ref") or
                     params.get("invoice_id") or "")
    if not invoice_id:
        return False, ""
    if params.get("invoice_id") is not None and \
            str(params["invoice_id"]) != invoice_id:
        return False, ""
    _status, data = http(
        "GET", "https://tonpays.online/api/v1/invoices/check/"
        + urllib.parse.quote(invoice_id),
        headers={"X-API-Key": _cfg(config, "api_key")})
    if not isinstance(data, dict):
        return False, ""
    if str(data.get("order_id") or "") != str(order.get("id")):
        return False, ""
    if data.get("paid") not in (True, "true", 1) or \
            data.get("status") != "completed":
        return False, ""
    if _num(data.get("request_amount")) != amount or \
            data.get("final_amount") is None:
        return False, ""
    return True, "tonpay:" + invoice_id


# -- CubePay -------------------------------------------------------

def _cubepay_create(config, amount, order_id, callback, http):
    fee = _num(config.get("fee_optional"), 0) or 0
    if fee <= 0:
        price = amount
    elif fee <= 100:
        import math
        price = int(math.ceil(amount * (1 + fee / 100.0)))
    else:
        price = amount + int(fee)
    _status, data = http(
        "POST", "https://cubevps.ir/pay/create-order.php",
        json_body={"order_id": order_id, "price_amount": price,
                   "callback_url": callback,
                   "redirect_after_payment": False},
        headers={"Authorization": "Bearer " + _cfg(config, "api_key")})
    url = _https_url(_dig(data, "pay_page_url"))
    authority = _dig(data, "authority")
    if not _dig(data, "success") or not url or not authority:
        _fail("cubepay order failed")
    note = ""
    payable = _int(_dig(data, "pay_amount_toman"))
    if payable and payable != amount:
        note = "مبلغ دقیق قابل پرداخت: {:,} تومان".format(payable)
    return url, str(authority), note


def _cubepay_verify(config, amount, order, params, http):
    authority = str(order.get("gateway_ref") or
                    params.get("authority") or "")
    if not authority:
        return False, ""
    if params.get("authority") and \
            str(params["authority"]) != authority:
        # Crypto callback carries a signature instead of authority.
        sig = str(params.get("sig") or "")
        expected = hmac.new(
            _cfg(config, "api_key").encode("utf-8"),
            ("%s|%s|%s" % (params.get("order_id"),
                            params.get("status"),
                            params.get("amount"))).encode("utf-8"),
            hashlib.sha256).hexdigest()
        if not sig or not hmac.compare_digest(expected, sig.lower()):
            return False, ""
        if params.get("status") != "paid" or \
                str(params.get("order_id")) != str(order.get("id")):
            return False, ""
        return True, str(params.get("payment_id") or
                         "cubepay:" + authority)
    _status, data = http(
        "POST", "https://cubevps.ir/smspay/api/verify-payment.php",
        json_body={"authority": authority},
        headers={"Authorization": "Bearer " + _cfg(config, "api_key")})
    if not isinstance(data, dict) or not data.get("success"):
        return False, ""
    if str(data.get("order_id") or "") != str(order.get("id")):
        return False, ""
    if (_num(data.get("amount")) or 0) < amount:
        return False, ""
    return True, "cubepay:" + authority


# -- BluPal --------------------------------------------------------

def _blupal_create(config, amount, order_id, callback, http):
    _status, data = http(
        "POST", "https://blupal.net/api/v1/invoices/create",
        json_body={"amount": amount * 10},
        headers={"X-API-Key": _cfg(config, "api_key")})
    url = _https_url(_dig(data, "payment_link"))
    invoice_id = _dig(data, "invoice_id")
    if not _dig(data, "success") or not url or invoice_id is None:
        _fail("blupal invoice failed")
    return url, str(invoice_id)


def _blupal_verify(config, amount, order, params, http):
    invoice_id = str(order.get("gateway_ref") or
                     params.get("invoice_id") or "")
    if not invoice_id:
        return False, ""
    if params.get("event") not in (None, "payment.completed"):
        return False, ""
    _status, data = http(
        "GET", "https://blupal.net/api/v1/invoices/"
        + urllib.parse.quote(invoice_id),
        headers={"X-API-Key": _cfg(config, "api_key")})
    if not isinstance(data, dict) or not data.get("success"):
        return False, ""
    if str(data.get("invoice_id")) != invoice_id or \
            data.get("status") != "PAID":
        return False, ""
    if _num(data.get("amount")) != amount * 10 or \
            data.get("final_amount") is None:
        return False, ""
    return True, "blupal:" + invoice_id


# -- Variza ----------------------------------------------------------

def _variza_create(config, amount, order_id, callback, http):
    _status, data = http(
        "POST", "https://variza.ir/api/v1/pay",
        json_body={"amount": amount, "return_url": callback,
                   "title": "order " + order_id,
                   "expires_in": "1h"},
        headers={"Authorization": "Bearer " + _cfg(config, "api_key")})
    url = _https_url(_dig(data, "pay_url"))
    slug = _dig(data, "slug")
    if not url or not slug:
        _fail("variza payment failed")
    return url, str(slug)


def _variza_verify(config, amount, order, params, http):
    # Return URL alone proves nothing; only the signed webhook does.
    sig = _headers(params).get("x-webhook-signature", "")
    if not _hmac_ok(hashlib.sha256, _cfg(config, "webhook_secret"),
                    _raw_body(params), sig):
        return False, ""
    if params.get("event") != "payment.paid":
        return False, ""
    if str(params.get("slug") or "") != \
            str(order.get("gateway_ref") or ""):
        return False, ""
    paid = _num(params.get("amount"))
    if paid is None or paid < amount:
        return False, ""
    return True, "variza:" + str(params["slug"])


# -- AbanGateway ---------------------------------------------------

def _aban_create(config, amount, order_id, callback, http):
    base = _base_url(config)
    _status, data = http(
        "POST", base + "/create",
        json_body={"amount": amount, "order_id": order_id,
                   "callback_url": callback},
        headers={"Authorization": "Bearer " + _cfg(config, "api_key")})
    authority = _dig(data, "authority")
    url = _https_url(_dig(data, "payment_link"))
    if not url and authority:
        origin = base.split("/")[0] + "//" + base.split("/")[2]
        url = origin + "/pay/" + str(authority).replace("abn_", "", 1)
    if not _dig(data, "success") or not authority or not url:
        _fail("abangateway order failed")
    note = ""
    payable = _int(_dig(data, "payable_toman"))
    if payable and payable != amount:
        note = "مبلغ دقیق قابل پرداخت: {:,} تومان".format(payable)
    return url, str(authority), note


def _aban_verify(config, amount, order, params, http):
    authority = str(order.get("gateway_ref") or "")
    if not authority:
        return False, ""
    status, data = http(
        "POST", _base_url(config) + "/verify",
        json_body={"authority": authority,
                   "order_id": str(order.get("id"))},
        headers={"Authorization": "Bearer " + _cfg(config, "api_key")})
    if status < 200 or status >= 300 or \
            not isinstance(data, dict) or not data.get("success"):
        return False, ""
    if str(data.get("order_id") or "") != str(order.get("id")):
        return False, ""
    if (_num(data.get("amount")) or 0) < amount * 10:
        return False, ""
    return True, "aban:" + authority


# -- NOWPayments ---------------------------------------------------

def _nowpayments_create(config, amount, order_id, callback, http):
    rate = _num(config.get("toman_per_usd"))
    if not rate:
        _fail("nowpayments rate missing")
    usd = round(amount / rate, 2)
    if usd <= 0:
        _fail("nowpayments amount too small")
    _status, data = http(
        "POST", "https://api.nowpayments.io/v1/invoice",
        json_body={"price_amount": usd, "price_currency": "usd",
                   "order_id": order_id,
                   "order_description": "order " + order_id,
                   "ipn_callback_url": callback},
        headers={"x-api-key": _cfg(config, "api_key")})
    url = _https_url(_dig(data, "invoice_url"))
    invoice_id = _dig(data, "id")
    if not url or invoice_id is None:
        _fail("nowpayments invoice failed")
    return url, str(invoice_id)


def _nowpayments_verify(config, amount, order, params, http):
    if str(params.get("order_id") or "") != str(order.get("id")):
        return False, ""
    if str(params.get("invoice_id") or "") != \
            str(order.get("gateway_ref") or ""):
        return False, ""
    sig = _headers(params).get("x-nowpayments-sig", "")
    secret = _cfg(config, "ipn_secret")
    body = {k: v for k, v in params.items()
            if not k.startswith("_")}
    canonical = json.dumps(body, sort_keys=True,
                           separators=(",", ":")).encode("utf-8")
    if not _hmac_ok(hashlib.sha512, secret, canonical, sig):
        return False, ""
    status = str(params.get("payment_status") or "")
    if status in ("finished", "confirmed", "sending"):
        pass
    elif status == "partially_paid":
        actually = _num(params.get("actually_paid")) or 0
        expected = _num(params.get("pay_amount")) or 0
        if actually < expected - 0.000001:
            return False, ""
    else:
        return False, ""
    rate = _num(config.get("toman_per_usd")) or 0
    price_usd = _num(params.get("price_amount"))
    if price_usd is not None and rate and \
            price_usd * rate < amount * 0.98:
        return False, ""
    return True, str(params.get("payment_id") or
                     "nowpayments:" + str(params.get("invoice_id")))


# -- Plisio ----------------------------------------------------------

def _php_serialize(value):
    """PHP serialize() for the scalar/dict shapes Plisio signs."""
    if isinstance(value, dict):
        items = "".join(
            _php_serialize(str(k)) + _php_serialize(v)
            for k, v in value.items())
        return "a:%d:{%s}" % (len(value), items)
    if isinstance(value, list):
        items = "".join(_php_serialize(str(i)) + _php_serialize(v)
                        for i, v in enumerate(value))
        return "a:%d:{%s}" % (len(value), items)
    if value is True:
        text = "1"
    elif value is False or value is None:
        text = ""
    else:
        text = str(value)
    return 's:%d:"%s";' % (len(text.encode("utf-8")), text)


def _plisio_create(config, amount, order_id, callback, http):
    rate = _num(config.get("toman_per_trx"))
    if not rate:
        _fail("plisio rate missing")
    trx = round(amount / rate, 6)
    query = urllib.parse.urlencode({
        "currency": "TRX", "amount": trx,
        "order_number": order_id, "email": "customer@plisio.net",
        "order_name": "order " + order_id, "language": "fa",
        "callback_url": callback + "?json=true",
        "success_callback_url": callback,
        "success_invoice_url": callback,
        "fail_callback_url": callback,
        "fail_invoice_url": callback,
        "api_key": _cfg(config, "api_key")})
    _status, data = http(
        "GET", "https://api.plisio.net/api/v1/invoices/new?" + query)
    url = _https_url(_dig(data, "data", "invoice_url"))
    txn_id = _dig(data, "data", "txn_id")
    if not url or not txn_id:
        _fail("plisio invoice failed")
    return url, str(txn_id)


def _plisio_verify(config, amount, order, params, http):
    if str(params.get("order_number") or "") != str(order.get("id")):
        return False, ""
    if str(params.get("txn_id") or "") != \
            str(order.get("gateway_ref") or ""):
        return False, ""
    given = str(params.get("verify_hash") or "").lower()
    body = {k: v for k, v in params.items()
            if k != "verify_hash" and not k.startswith("_")}
    ordered = {k: body[k] for k in sorted(body)}
    key = _cfg(config, "api_key").encode("utf-8")
    candidates = [
        hmac.new(key, _php_serialize(ordered).encode("utf-8"),
                 hashlib.md5).hexdigest(),
        hmac.new(key, _php_serialize(ordered).encode("utf-8"),
                 hashlib.sha1).hexdigest(),
        hmac.new(key, urllib.parse.urlencode(ordered).encode(),
                 hashlib.md5).hexdigest(),
    ]
    if not given or not any(hmac.compare_digest(c, given)
                            for c in candidates):
        return False, ""
    if params.get("status") != "completed":
        return False, ""
    return True, "plisio:" + str(params["txn_id"])


# -- AtlasPay ------------------------------------------------------

def _atlaspay_create(config, amount, order_id, callback, http):
    _status, data = http(
        "POST", "https://api.atlaspay.space/api/v1/orders",
        json_body={"merchantOrderRef": order_id,
                   "baseAmountToman": amount},
        headers={"X-API-Key": _cfg(config, "api_key")})
    url = _https_url(_dig(data, "customerStartLink")) or \
        str(_dig(data, "customerStartLink") or "")
    if url and not (url.startswith("https://t.me/") or
                    url.startswith("https://")):
        url = ""
    gateway_order = _dig(data, "orderId")
    if not url or gateway_order is None:
        _fail("atlaspay order failed")
    total = _int(_dig(data, "totalAmountToman"))
    note = ""
    if total and total != amount:
        note = "مبلغ دقیق قابل پرداخت: {:,} تومان".format(total)
    # Keep the expected total for strict verification.
    ref = "%s:%s" % (gateway_order, total or amount)
    return url, ref, note


def _atlaspay_verify(config, amount, order, params, http):
    secret = _cfg(config, "webhook_secret_optional")
    if secret:
        sig = _headers(params).get("x-webhook-signature", "")
        if not _hmac_ok(hashlib.sha256, secret,
                        _raw_body(params), sig):
            return False, ""
    ref = str(order.get("gateway_ref") or "")
    gateway_order, _, expected_total = ref.partition(":")
    if not gateway_order:
        gateway_order = str(params.get("orderId") or "")
    if not gateway_order:
        return False, ""
    if params.get("merchantOrderRef") is not None and \
            str(params["merchantOrderRef"]) != str(order.get("id")):
        return False, ""
    _status, data = http(
        "GET", "https://api.atlaspay.space/api/v1/orders/"
        + urllib.parse.quote(gateway_order),
        headers={"X-API-Key": _cfg(config, "api_key")})
    if not isinstance(data, dict):
        return False, ""
    if data.get("status") not in ("confirmed", "settled"):
        return False, ""
    if data.get("paid") is False:
        return False, ""
    if str(data.get("merchantOrderRef") or order.get("id")) != \
            str(order.get("id")):
        return False, ""
    base = _num(data.get("baseAmountToman"))
    if base is not None and base != amount:
        return False, ""
    total = _num(data.get("totalAmountToman"))
    if total is not None and expected_total and \
            total != _num(expected_total):
        return False, ""
    if data.get("requiresManualDelivery"):
        return False, ""
    received = _num(data.get("actualReceivedAmountToman"))
    if received is not None and total is not None and \
            received < total:
        return False, ""
    return True, "atlaspay:" + gateway_order


# -- Rialit --------------------------------------------------------

def _rialit_create(config, amount, order_id, callback, http):
    if amount < 50000 or amount > 10000000:
        _fail("rialit amount out of range")
    _status, data = http(
        "POST", "https://api.rialit.io/api/v1/send",
        json_body={"amount": amount, "order_id": order_id},
        headers={"Authorization": "Bearer " + _cfg(config, "api_key")})
    token = _dig(data, "token")
    if not token or _num(_dig(data, "amount")) != amount:
        _fail("rialit payment failed")
    return "https://pay.rialit.io/v1/" + str(token), str(token)


def _rialit_verify(config, amount, order, params, http):
    trusted = _cfg(config, "trusted_ips_optional")
    if trusted:
        allowed = {part.strip() for part in
                   trusted.replace(";", ",").split(",") if part.strip()}
        if str(params.get("_client_ip") or "") not in allowed:
            return False, ""
    if params.get("type") not in (None, "payment.paid"):
        return False, ""
    data = params.get("data") if isinstance(
        params.get("data"), dict) else {}
    token = str(order.get("gateway_ref") or data.get("id") or "")
    if not token:
        return False, ""
    if data.get("id") is not None and str(data["id"]) != token:
        return False, ""
    if data.get("order_id") is not None and \
            str(data["order_id"]) != str(order.get("id")):
        return False, ""
    _status, check = http(
        "GET", "https://api.rialit.io/api/v1/status/"
        + urllib.parse.quote(token),
        headers={"Authorization": "Bearer " + _cfg(config, "api_key")})
    if not isinstance(check, dict) or check.get("status") != "paid":
        return False, ""
    if str(check.get("token") or token) != token or \
            str(check.get("order_id") or order.get("id")) != \
            str(order.get("id")) or \
            _num(check.get("amount")) != amount:
        return False, ""
    return True, str(check.get("reference") or "rialit:" + token)


# -- Tetraminator --------------------------------------------------

def _tetraminator_create(config, amount, order_id, callback, http):
    cb_token = secrets.token_hex(20)
    sep = "&" if "?" in callback else "?"
    _status, data = http(
        "POST", "https://api.tetraminator.com/v1/invoice/create",
        json_body={"price": amount,
                   "callback_url": callback + sep + "cb=" + cb_token},
        headers={"X-API-KEY": _cfg(config, "api_key")})
    if not isinstance(data, dict) or data.get("status") is not True:
        _fail("tetraminator invoice failed")
    pay_id = data.get("pay_id")
    url = ""
    for field in ("url", "gateway_link", "mini_app_link",
                  "payment_link"):
        url = _https_url(data.get(field))
        if url:
            break
    if not pay_id or not url:
        _fail("tetraminator invoice failed")
    return url, "%s:%s" % (pay_id, cb_token)


def _tetraminator_verify(config, amount, order, params, http):
    ref = str(order.get("gateway_ref") or "")
    pay_id, _, cb_token = ref.partition(":")
    if not pay_id or not cb_token:
        return False, ""
    if str(params.get("cb") or "") != cb_token:
        return False, ""
    status, data = http(
        "GET", "https://api.tetraminator.com/v1/payment/inquiry/"
        + urllib.parse.quote(pay_id),
        headers={"X-API-KEY": _cfg(config, "api_key")})
    if status != 200 or not isinstance(data, dict):
        return False, ""
    if str(data.get("pay_id")) != pay_id or \
            data.get("status") is not True or \
            data.get("payment_status") != "paid" or \
            _num(data.get("amount")) != amount:
        return False, ""
    return True, "tetraminator:" + pay_id


# -- Residesh (exact-amount card, no payment page) -----------------

def _residesh_create(config, amount, order_id, callback, http):
    base = _base_url(config)
    _status, data = http(
        "POST", base + "/api/v1/orders",
        json_body={"amount_toman": amount, "ref": order_id},
        headers={"Authorization": "Bearer " + _cfg(config, "api_key")})
    gateway_order = _dig(data, "order_id")
    if not gateway_order or \
            str(_dig(data, "ref") or order_id) != order_id:
        _fail("residesh order failed")
    pay_toman = _int(_dig(data, "pay_toman")) or amount
    note = ("💳 مبلغ دقیق {:,} تومان را به این کارت واریز کنید:\n"
            "<code>{}</code>\n{} · {}\n"
            "بعد از واریز، تحویل خودکار انجام می‌شود.").format(
                pay_toman, _dig(data, "card_number") or "",
                _dig(data, "card_holder") or "",
                _dig(data, "bank") or "")
    return "", str(gateway_order), note


def _residesh_verify(config, amount, order, params, http):
    secret = _cfg(config, "api_key")
    sig = _headers(params).get("x-residesh-signature", "")
    if sig and not _hmac_ok(hashlib.sha256, secret,
                            _raw_body(params), sig):
        return False, ""
    if params.get("event") not in (None, "order.paid"):
        return False, ""
    gateway_order = str(order.get("gateway_ref") or
                        params.get("order_id") or "")
    if not gateway_order:
        return False, ""
    if params.get("ref") is not None and \
            str(params["ref"]) != str(order.get("id")):
        return False, ""
    _status, data = http(
        "GET", _base_url(config) + "/api/v1/orders/"
        + urllib.parse.quote(gateway_order),
        headers={"Authorization": "Bearer " + secret})
    if not isinstance(data, dict) or data.get("status") != "paid":
        return False, ""
    if str(data.get("ref") or order.get("id")) != \
            str(order.get("id")):
        return False, ""
    if (_num(data.get("amount_toman")) or 0) < amount:
        return False, ""
    return True, "residesh:" + gateway_order


_CREATE = {
    "zarinpal": _zarinpal_create,
    "tronado": _tronado_create,
    "tonpay": _tonpay_create,
    "cubepay": _cubepay_create,
    "blupal": _blupal_create,
    "variza": _variza_create,
    "abangateway": _aban_create,
    "nowpayments": _nowpayments_create,
    "plisio": _plisio_create,
    "atlaspay": _atlaspay_create,
    "rialit": _rialit_create,
    "tetraminator": _tetraminator_create,
    "residesh": _residesh_create,
}
_VERIFY = {
    "zarinpal": _zarinpal_verify,
    "tronado": _tronado_verify,
    "tonpay": _tonpay_verify,
    "cubepay": _cubepay_verify,
    "blupal": _blupal_verify,
    "variza": _variza_verify,
    "abangateway": _aban_verify,
    "nowpayments": _nowpayments_verify,
    "plisio": _plisio_verify,
    "atlaspay": _atlaspay_verify,
    "rialit": _rialit_verify,
    "tetraminator": _tetraminator_verify,
    "residesh": _residesh_verify,
}
