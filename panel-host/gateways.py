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

create_payment returns (redirect_url, gateway_ref[, note]);
redirect_url may be "" for card-based gateways (Residesh), where
the note carries the card + exact amount for the buyer.
verify_payment returns (ok, transaction_id). Callback params may
carry _headers (lower-cased), _raw_body and _client_ip.

Custom gateways (``custom_api`` and ``payment_connector``)
----------------------------------------------------------
Both speak the same seller/connector-implemented protocol; the
connector additionally sends its configured ``merchant_id`` in
every request body. ``label_optional`` only renames the method
shown to buyers. Amounts are exact integer Toman
(``amount_toman``); no buyer name/phone is sent.

``base_url`` must be a public HTTPS origin (optionally with a
path prefix): no userinfo, no query/fragment, port 443 or
omitted, no localhost/single-label/private/reserved/link-local
host, and *every* DNS answer must be a global IP. The default
HTTP transport re-validates, pins the TLS connection to a
validated IP (certificate/SNI still checked against the
hostname), never follows redirects, and caps responses at
64 KiB. A 3xx is therefore a failed create/verify, not a hop.

Create: ``POST {base_url}/payments`` with JSON
``{order_id, amount_toman, currency: "IRT", callback_url,
return_url, idempotency_key[, merchant_id]}``.
``idempotency_key`` is the stable SHA-256 hex of
``rmd-panel:v1:{gateway_id}:{order_id}`` (also sent as the
``Idempotency-Key`` header), so a retried create for the same
order must return the original payment; the same key with a
different payload must be rejected (409) by the gateway.
A 2xx JSON reply must echo ``order_id`` and ``amount_toman``
exactly and carry ``status: "pending"``, a non-empty ``ref``
(the gateway reference, <=128 chars) and an HTTPS
``payment_url`` (no userinfo, port 443 or omitted) where the
buyer pays; afterwards the gateway redirects the buyer (GET)
to ``return_url``.

Request signing: every panel->gateway request carries
``Authorization: Bearer <api_key>``, ``X-RMD-Timestamp``
(unix seconds; gateways reject skew over 300s) and
``X-RMD-Signature: sha256=<hex>``, the HMAC-SHA256 (key:
``signing_secret``) of
``{gateway_id}\\n{timestamp}\\n{method}\\n{path}\\n{canonical_json}``
where canonical_json is the body dumped with sorted keys,
``(",", ":")`` separators and no ASCII escaping, and path is
the full URL path (base prefix included).

Webhook: on payment the gateway POSTs JSON
``{order_id, amount_toman, ref, status: "paid"
[, transaction_id]}`` to ``callback_url`` with headers
``X-RMD-Webhook-Timestamp`` and
``X-RMD-Webhook-Signature: sha256=<hex>``, the HMAC-SHA256
(key: ``webhook_secret``, distinct from ``signing_secret``) of
``{gateway_id}.{timestamp}.`` followed by the exact raw body.
Timestamps outside +/-300s are rejected; the gateway retries
until it gets a 2xx, and duplicate webhooks are harmless. An
unsigned callback (the buyer's GET return) is never proof of
payment by itself -- it only triggers the inquiry below. A
callback carrying a body or either webhook header must carry
a valid signature over that exact body or it is rejected
without any inquiry.

Verify: the panel always confirms server-to-server with a
signed ``POST {base_url}/payments/verify`` JSON
``{order_id, ref, amount_toman[, merchant_id]}``. Payment is
accepted only when the webhook (if signed) and the 2xx inquiry
reply both echo the exact ``order_id``, ``amount_toman`` and
stored ``ref`` with ``status: "paid"``; any other status,
mismatch, redirect or non-2xx leaves the order unpaid.
"""

import hashlib
import hmac
import html
import http.client
import inspect
import ipaddress
import json
import math
import secrets
import socket
import ssl
import threading
import time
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
    "custom_api": ("درگاه سفارشی API امن",
                   "Custom gateway (secure API)", [
        ("label_optional", "برچسب نمایشی برای خریدار (اختیاری)",
         "Buyer-facing label (optional)", False),
        ("base_url", "آدرس پایه درگاه (https عمومی)",
         "Gateway base URL (public https)", False),
        ("api_key", "کلید API", "API key", True),
        ("signing_secret", "سیکرت امضای درخواست",
         "Request signing secret", True),
        ("webhook_secret", "سیکرت امضای وب‌هوک",
         "Webhook signing secret", True)]),
    "payment_connector": ("کانکتور پرداخت", "Payment connector", [
        ("label_optional", "برچسب نمایشی برای خریدار (اختیاری)",
         "Buyer-facing label (optional)", False),
        ("base_url", "آدرس پایه کانکتور (https عمومی)",
         "Connector base URL (public https)", False),
        ("merchant_id", "شناسه پذیرنده", "Merchant ID", False),
        ("api_key", "کلید API", "API key", True),
        ("signing_secret", "سیکرت امضای درخواست",
         "Request signing secret", True),
        ("webhook_secret", "سیکرت امضای وب‌هوک",
         "Webhook signing secret", True)]),
}

CUSTOM_GATEWAYS = ("custom_api", "payment_connector")
# Gateways whose base_url is seller-supplied: all of them get
# the custom gateways' SSRF treatment (public HTTPS only, port
# 443, DNS answers validated + IP pinned, no redirects, capped
# response), not just the custom pair.
USER_BASE_URL_GATEWAYS = CUSTOM_GATEWAYS + ("abangateway",
                                           "residesh")
# Response cap for the custom gateways' default HTTP transport.
CUSTOM_MAX_RESPONSE_BYTES = 64 * 1024
# Injectable DNS resolver for the custom gateways (tests): a
# callable hostname -> iterable of IP strings (or getaddrinfo
# tuples). None means real DNS. A callable "_resolver" in the
# gateway config takes precedence over this module-level hook.
CUSTOM_GATEWAY_RESOLVER = None

# Gateways whose webhook URL the seller registers in the gateway
# panel (no per-order callback): point it at
# https://<panel-domain>/pay/callback/<gateway-id>
PANEL_WEBHOOK_GATEWAYS = ("blupal", "variza", "atlaspay", "rialit")


def _custom_label(cfg):
    label = " ".join(str((cfg or {}).get("label_optional") or "")
                     .split())
    # Drop control / bidi-override characters (label spoofing),
    # but keep ZWNJ/ZWJ so Persian labels render correctly.
    label = "".join(
        ch for ch in label
        if ord(ch) >= 32 and not 127 <= ord(ch) < 160
        and ch not in "\u202a\u202b\u202c\u202d\u202e"
                      "\u2066\u2067\u2068\u2069\ufeff").strip()
    return label[:48].strip()


def gateway_label(gateway_id, lang="fa", config=None):
    info = GATEWAYS.get(gateway_id)
    if not info:
        return gateway_id
    if gateway_id in CUSTOM_GATEWAYS:
        label = _custom_label(config)
        if label:
            return label
    return info[0] if lang == "fa" else info[1]


def enabled_gateways(config, lang="fa"):
    out = []
    for gateway_id in GATEWAYS:
        cfg = (config or {}).get(gateway_id) or {}
        if not (cfg.get("enabled")
                and _configured(gateway_id, cfg)):
            continue
        # A custom gateway with a non-public / non-HTTPS base
        # is never offered (syntax only here; DNS answers are
        # validated again on every request).
        if gateway_id in USER_BASE_URL_GATEWAYS and \
                _public_https_syntax(cfg.get("base_url")) is None:
            continue
        out.append((gateway_id,
                    gateway_label(gateway_id, lang, cfg)))
    return out


def base_url_syntax_ok(gateway_id, value):
    """Form-save check: a seller-supplied base_url must be
    public HTTPS (syntax; DNS is re-validated per request).
    Empty is allowed here (gateway simply stays unconfigured);
    fixed-host gateways have no base_url to check."""
    if gateway_id not in USER_BASE_URL_GATEWAYS:
        return True
    if not str(value or "").strip():
        return True
    return _public_https_syntax(value) is not None


def gateway_ready(gateway_id, cfg):
    """True when every required field is present (fail closed
    for callbacks with incomplete/disabled config)."""
    if gateway_id not in GATEWAYS or not isinstance(cfg, dict):
        return False
    return _configured(gateway_id, cfg)


def _configured(gateway_id, cfg):
    fields = GATEWAYS[gateway_id][2]
    return all(str(cfg.get(field) or "").strip()
               for field, _fa, _en, _secret in fields
               if not field.endswith("_optional"))


def _is_global_ip(ip):
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    return bool(ip.is_global and not (
        ip.is_private or ip.is_loopback or ip.is_link_local
        or ip.is_multicast or ip.is_reserved or ip.is_unspecified
        or getattr(ip, "is_site_local", False)))


def _public_https_syntax(value, allow_query=False,
                         normalize_path=True,
                         allow_fragment=False):
    """(normalized_url, ascii_host, is_ip) or None.

    Syntax only, no DNS: HTTPS, no userinfo, port 443/omitted,
    no fragment, and a host that is either a global IP literal
    or a public-looking FQDN (never localhost, a single label,
    a numeric/hex inet_aton form, or a .local/.internal name).
    """
    value = str(value or "").strip()
    if not value or len(value) > 2048:
        return None
    if any(ord(ch) <= 32 or ord(ch) == 127 or ch == "\\"
           for ch in value):
        return None
    try:
        parsed = urllib.parse.urlsplit(value)
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        return None
    if parsed.username is not None or \
            parsed.password is not None or "@" in parsed.netloc:
        return None
    if port not in (None, 443) or \
            (parsed.fragment and not allow_fragment):
        return None
    if parsed.query and not allow_query:
        return None
    host = (parsed.hostname or "").lower()
    if not host:
        return None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if not _is_global_ip(ip):
            return None
        host_ascii = str(ip)
        netloc = "[%s]" % host_ascii if ip.version == 6 \
            else host_ascii
        is_ip = True
    else:
        host = host[:-1] if host.endswith(".") else host
        if host == "localhost" or host.endswith(
                (".localhost", ".local", ".internal")):
            return None
        labels = host.split(".")
        if len(labels) < 2 or len(host) > 253:
            return None
        for label in labels:
            if not label or len(label) > 63 or \
                    label.startswith("-") or label.endswith("-") or \
                    not all(ch.isalnum() or ch == "-"
                            for ch in label):
                return None
        # Reject 127.1 / 0x7f.1 style forms a resolver might
        # still interpret as an address.
        if labels[-1].isdigit() or \
                labels[-1].lower().startswith("0x"):
            return None
        try:
            host_ascii = host.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            return None
        netloc = host_ascii
        is_ip = False
    path = parsed.path or ""
    if normalize_path:
        path = path.rstrip("/")
    normalized = "https://" + netloc + path
    if allow_query and parsed.query:
        normalized += "?" + parsed.query
    if allow_fragment and parsed.fragment:
        normalized += "#" + parsed.fragment
    return normalized, host_ascii, is_ip


_GATEWAY_RESOLVE_SLOTS = threading.BoundedSemaphore(8)


def _default_resolver(hostname):
    """Bounded resolve (round 58): getaddrinfo has no timeout,
    so a seller-configured gateway host with a hung
    authoritative server pinned the payment worker (and its
    order lease) indefinitely. Own pool, 5s budget; a hung
    lookup keeps its slot until it finally returns."""
    if not _GATEWAY_RESOLVE_SLOTS.acquire(blocking=False):
        raise TimeoutError("gateway DNS resolution busy")
    result = {}

    def _run():
        try:
            result["ips"] = [
                sockaddr[0]
                for _family, _type, _proto, _canon, sockaddr
                in socket.getaddrinfo(
                    hostname, 443, type=socket.SOCK_STREAM)]
        except BaseException as exc:  # noqa: BLE001
            result["error"] = exc
        finally:
            _GATEWAY_RESOLVE_SLOTS.release()

    worker = threading.Thread(target=_run, daemon=True)
    worker.start()
    worker.join(5)
    if worker.is_alive():
        raise TimeoutError("gateway DNS resolution timed out")
    if "error" in result:
        raise result["error"]
    return result.get("ips") or []


def _config_resolver(config):
    resolver = (config or {}).get("_resolver")
    return resolver if callable(resolver) else None


def _resolver_ips(hostname, resolver=None):
    """All DNS answers for hostname, each a global IP string."""
    effective = resolver if callable(resolver) else \
        CUSTOM_GATEWAY_RESOLVER
    if not callable(effective):
        effective = _default_resolver
    try:
        answers = effective(hostname)
    except Exception:
        raise GatewayError(
            "آدرس درگاه قابل دسترسی نیست؛ دامنهٔ درگاه را بررسی کنید.")
    if isinstance(answers, str):
        answers = [answers]
    ips = []
    for answer in answers or []:
        candidate = answer
        if isinstance(answer, (tuple, list)):
            if len(answer) >= 5 and \
                    isinstance(answer[4], (tuple, list)) and \
                    answer[4]:
                candidate = answer[4][0]
            elif answer and isinstance(answer[0], str):
                candidate = answer[0]
            else:
                candidate = None
        try:
            ip = ipaddress.ip_address(str(candidate).strip())
        except ValueError:
            raise GatewayError(
                "آدرس درگاه قابل دسترسی نیست؛ دامنهٔ درگاه را بررسی کنید.")
        if not _is_global_ip(ip):
            raise GatewayError(
                "آدرس درگاه باید HTTPS عمومی باشد.")
        if str(ip) not in ips:
            ips.append(str(ip))
    if not ips:
        raise GatewayError(
            "آدرس درگاه قابل دسترسی نیست؛ دامنهٔ درگاه را بررسی کنید.")
    return ips


def _validated_public_https(value, resolver=None,
                            allow_query=False,
                            normalize_path=True):
    """(normalized_url, ascii_host, [global IP, ...])."""
    syntax = _public_https_syntax(
        value, allow_query=allow_query,
        normalize_path=normalize_path)
    if syntax is None:
        raise GatewayError(
            "آدرس درگاه باید HTTPS عمومی باشد.")
    normalized, host, is_ip = syntax
    ips = [host] if is_ip else _resolver_ips(host, resolver)
    return normalized, host, ips


def _pinned_https_request(method, url, data, headers, timeout,
                          resolver, max_response_bytes):
    """One HTTPS request to a validated public IP; no redirects.

    The socket goes to a DNS answer that passed the SSRF check
    while TLS SNI/certificate verification still use the
    hostname, so a rebinding answer between check and connect
    cannot redirect the request to a private address.
    Returns (status, body_bytes); reads at most cap+1 bytes.
    """
    normalized, host, ips = _validated_public_https(
        url, resolver, allow_query=True, normalize_path=False)
    parsed = urllib.parse.urlsplit(normalized)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    hdrs = dict(headers or {})
    hdrs.setdefault("Accept-Encoding", "identity")
    hdrs.setdefault("Connection", "close")
    last_error = None
    for ip in ips:
        raw = None
        conn = None
        sent = False
        try:
            raw = socket.create_connection((ip, 443),
                                           timeout=timeout)
            context = ssl.create_default_context()
            try:
                context.set_alpn_protocols(["http/1.1"])
            except (NotImplementedError, ssl.SSLError):
                pass
            tls = context.wrap_socket(raw, server_hostname=host)
            raw = None
            conn = http.client.HTTPSConnection(
                host, 443, timeout=timeout, context=context)
            conn.sock = tls
            sent = True
            conn.request(method, path, body=data, headers=hdrs)
            resp = conn.getresponse()
            try:
                length = int(resp.getheader("Content-Length"))
            except (TypeError, ValueError):
                length = None
            if length is not None and \
                    length > max_response_bytes:
                raise GatewayError("پاسخ درگاه بیش از حد بزرگ بود.")
            body = resp.read(max_response_bytes + 1)
            if len(body) > max_response_bytes:
                raise GatewayError("پاسخ درگاه بیش از حد بزرگ بود.")
            return resp.status, body
        except GatewayError:
            raise
        except (OSError, http.client.HTTPException) as exc:
            last_error = exc
            if sent:
                break
        finally:
            if conn is not None:
                conn.close()
            if raw is not None:
                raw.close()
    raise GatewayError("اتصال به درگاه برقرار نشد.")


def default_http(method, url, json_body=None, form=None,
                 headers=None, timeout=20, *,
                 public_https_only=False,
                 max_response_bytes=None, resolver=None):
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
    if public_https_only:
        # Custom gateways: SSRF-validated, IP-pinned, redirects
        # never followed, response capped (see module docstring).
        cap = max_response_bytes or CUSTOM_MAX_RESPONSE_BYTES
        _validated_public_https(url, resolver, allow_query=True,
                                normalize_path=False)
        status, body_bytes = _pinned_https_request(
            method, url, data, hdrs, timeout, resolver, cap)
        if len(body_bytes) > cap:
            raise GatewayError("پاسخ درگاه بیش از حد بزرگ بود.")
        body = body_bytes.decode("utf-8", "replace")
    else:
        # Fixed-host gateways too: redirects are never followed
        # (a compromised/misconfigured endpoint must not bounce
        # the panel, credentials attached, to another host) and
        # the response is always capped.
        cap = max_response_bytes or CUSTOM_MAX_RESPONSE_BYTES
        request = urllib.request.Request(
            url, data=data, headers=hdrs, method=method)

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg,
                                 headers, newurl):
                return None

        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(request, timeout=timeout) as resp:
                body_bytes = resp.read(cap + 1)
                if len(body_bytes) > cap:
                    raise GatewayError(
                        "پاسخ درگاه بیش از حد بزرگ بود.")
                body = body_bytes.decode("utf-8", "replace")
                status = resp.status
        except urllib.error.HTTPError as exc:
            body_bytes = exc.read(cap + 1)
            if len(body_bytes) > cap:
                raise GatewayError(
                    "پاسخ درگاه بیش از حد بزرگ بود.")
            body = body_bytes.decode("utf-8", "replace")
            status = exc.code
        except (urllib.error.URLError, OSError) as exc:
            raise GatewayError("اتصال به درگاه برقرار نشد.")
    try:
        return status, json.loads(body)
    except ValueError:
        return status, body


def _http(http):
    return http or default_http


_ERRORS_EN = {
    "آدرس درگاه قابل دسترسی نیست؛ دامنهٔ درگاه را بررسی کنید.":
        "Gateway address is unreachable; check its domain.",
    "آدرس درگاه باید HTTPS عمومی باشد.":
        "Gateway address must be public HTTPS.",
    "پاسخ درگاه بیش از حد بزرگ بود.":
        "Gateway response was too large.",
    "اتصال به درگاه برقرار نشد.":
        "Could not connect to the gateway.",
    "درگاه پرداخت شناخته‌شده نیست.": "Unknown payment gateway.",
    "تنظیمات درگاه پرداخت کامل نیست.":
        "Payment gateway settings are incomplete.",
    "سفارش پرداخت نامعتبر است.": "Invalid payment order.",
    "آدرس درگاه باید HTTPS باشد.": "Gateway address must use HTTPS.",
    "خطای درگاه پرداخت.": "Payment gateway error.",
}


def _error_text(message, lang="fa"):
    text = str(message or "")
    if lang == "fa":
        return text
    if text in _ERRORS_EN:
        return _ERRORS_EN[text]
    if any("\u0600" <= ch <= "\u06ff" for ch in text):
        return "Payment gateway error."
    return text


def _exact_note(config, amount):
    if (config or {}).get("_lang") == "en":
        return "Exact amount payable: {:,} Toman".format(amount)
    return "مبلغ دقیق قابل پرداخت: {:,} تومان".format(amount)


def test_amount(gateway_id):
    """Panel gateway-test invoice amount (round 48): 1,000
    Toman normally, but Rialit refuses anything under its
    50,000 minimum, so its test invoice is exactly that
    minimum -- the old flat 1,000 test could never succeed
    for Rialit and read as a broken gateway."""
    return 50000 if gateway_id == "rialit" else 1000


_RATE_FIELDS = {"nowpayments": "toman_per_usd",
                "plisio": "toman_per_trx"}


def configured_rate(gateway_id, config):
    """Currently configured conversion rate for a rate-based
    gateway (NOWPayments/Plisio), or 0. Callers snapshot this
    on the order at payment creation (round 48, server
    parity): verify must judge the paid crypto amount against
    the rate the invoice was priced with, so an admin rate
    edit between create and callback can neither reject a
    correctly paid invoice nor accept an underpaid one."""
    field = _RATE_FIELDS.get(gateway_id)
    if not field:
        return 0.0
    rate = _num((config or {}).get(field))
    if rate is None or rate <= 0 or not math.isfinite(rate):
        return 0.0
    return rate


def _order_rate(gateway_id, config, order):
    """Rate verify judges against: the order's creation
    snapshot (gateway_rate) when present and sane, else the
    configured rate (legacy orders created before the
    snapshot existed)."""
    snapshot = _num((order or {}).get("gateway_rate"))
    if snapshot is not None and snapshot > 0 and \
            math.isfinite(snapshot):
        return snapshot
    return configured_rate(gateway_id, config)


def _amount_toman(value):
    """Exact Toman amount or None (round 77).

    int() silently truncated 999.9 to 999, turned True into a
    1-Toman invoice, and raised a bare ValueError on NaN --
    an invoice/verify amount is exact money, never coerced.
    Integral floats and decimal strings keep working."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if math.isfinite(value) and \
            value.is_integer() else None
    if isinstance(value, str):
        text = value.strip()
        return int(text) if text.isdecimal() else None
    return None


def create_payment(gateway_id, config, amount_toman, order_id,
                   callback_url, http=None, lang="fa"):
    """Return (redirect_url, gateway_ref[, note])."""
    fn = _CREATE.get(gateway_id)
    if fn is None:
        raise GatewayError(_error_text(
            "درگاه پرداخت شناخته‌شده نیست.", lang))
    config = dict(config or {})
    config["_lang"] = "en" if lang == "en" else "fa"
    # Fail closed: a gateway with missing merchant credentials
    # (e.g. an empty API key, which would also make webhook
    # signatures forgeable) is never used, even if a stale
    # enabled flag or a hand-built config reaches here.
    if not _configured(gateway_id, config):
        raise GatewayError(_error_text(
            "تنظیمات درگاه پرداخت کامل نیست.", lang))
    amount = _amount_toman(amount_toman)
    if amount is None or amount <= 0 or not str(order_id or ""):
        raise GatewayError(_error_text(
            "سفارش پرداخت نامعتبر است.", lang))
    try:
        return fn(config, amount, str(order_id),
                  callback_url, _http(http))
    except GatewayError as exc:
        raise GatewayError(_error_text(str(exc), lang)) from exc


def verify_payment(gateway_id, config, amount_toman, order,
                   params, http=None):
    """Return (ok, transaction_id)."""
    fn = _VERIFY.get(gateway_id)
    if fn is None:
        raise GatewayError("درگاه پرداخت شناخته‌شده نیست.")
    config = config or {}
    if not _configured(gateway_id, config):
        return False, ""
    amount = _amount_toman(amount_toman)
    if amount is None or amount <= 0:
        return False, ""
    return fn(config, amount, order or {},
              params or {}, _http(http))


# -- helpers -------------------------------------------------------

def _cfg(config, field):
    return str(config.get(field) or "").strip()


def _num(value, default=None):
    # Round 58: NaN/inf/bool amounts passed every
    # "paid < amount" cover check (NaN comparisons are
    # False), so a signed payload with a non-numeric amount
    # approved instead of failing closed.
    if isinstance(value, bool):
        return default
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return number if math.isfinite(number) else default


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
    """A gateway-supplied payment URL, or "" when not clean HTTPS.

    No whitespace/control/backslash anywhere (they smuggle a
    different host past a startswith check and break Telegram
    buttons / redirect headers), no userinfo, a real hostname
    and a parseable port.
    """
    value = str(value or "").strip()
    if not value.startswith("https://") or len(value) > 2048:
        return ""
    if any(ord(ch) <= 32 or ord(ch) == 127 or ch == "\\"
           for ch in value):
        return ""
    try:
        parsed = urllib.parse.urlsplit(value)
        port = parsed.port
    except ValueError:
        return ""
    if not parsed.hostname or parsed.username is not None or \
            parsed.password is not None:
        return ""
    if port is not None and not 1 <= port <= 65535:
        return ""
    return value


def _base_url(config):
    """Seller-supplied base_url, SSRF-validated exactly like the
    custom gateways: public HTTPS, port 443, every DNS answer
    global. Returns the normalized base."""
    base, _host, _ips = _validated_public_https(
        _cfg(config, "base_url"), _config_resolver(config))
    return base


def _user_base_http(http, config, method, url, body=None,
                    headers=None):
    """Call http for a seller-base_url gateway, asking capable
    transports for the pinned/no-redirect/capped treatment.
    Legacy injected fakes are called as before (the base_url
    was already DNS-validated by _base_url)."""
    kwargs = {}
    try:
        params = inspect.signature(http).parameters
    except (TypeError, ValueError):
        params = {}
    if "public_https_only" in params or any(
            param.kind == inspect.Parameter.VAR_KEYWORD
            for param in params.values()):
        kwargs = {
            "public_https_only": True,
            "max_response_bytes": CUSTOM_MAX_RESPONSE_BYTES,
            "resolver": _config_resolver(config),
        }
    return http(method, url, json_body=body, headers=headers,
                **kwargs)


def _fail(message="خطای درگاه پرداخت."):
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
    code = _dig(data, "data", "code")
    if not authority or (code is not None and
                         _int(code) not in (100, 101)):
        _fail("zarinpal request failed")
    return ("https://www.zarinpal.com/pg/StartPay/" + str(authority),
            str(authority))


def _zarinpal_verify(config, amount, order, params, http):
    authority = str(order.get("gateway_ref") or "")
    if params.get("Status") != "OK" or not authority:
        return False, ""
    if params.get("Authority") is not None and \
            str(params["Authority"]) != authority:
        return False, ""
    _status, data = http(
        "POST", "https://api.zarinpal.com/pg/v4/payment/verify.json",
        json_body={"merchant_id": _cfg(config, "merchant_id"),
                   "amount": amount, "authority": authority})
    message = _dig(data, "data", "message")
    code = _dig(data, "data", "code")
    if message in ("Verified", "Paid") and \
            (code is None or _int(code) in (100, 101)):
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
    import math
    tron_amount = math.ceil(amount / tron_price * 10 ** 6) / 10 ** 6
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
    paid = _int(params.get("OrderStatusID")) == 30 and \
        params.get("IsPaid") in (True, "true", 1)
    if not paid:
        return False, ""
    # Both Toman fields are mandatory in v5; credited amount must
    # cover the order (fee may be taken from either side).
    user_paid = _num(params.get("UserPaidTomanAmount"))
    without_wage = _num(params.get("TomanAmountWithoutWage"))
    if user_paid is None or without_wage is None:
        return False, ""
    if user_paid < amount or without_wage <= 0:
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
    invoice_id = str(order.get("gateway_ref") or "")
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
    if data.get("invoice_id") is not None and \
            str(data["invoice_id"]) != invoice_id:
        return False, ""
    final = _num(data.get("final_amount"))
    if _num(data.get("request_amount")) != amount or \
            final is None or final <= 0:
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
        note = _exact_note(config, payable)
    return url, str(authority), note


def _cubepay_verify(config, amount, order, params, http):
    authority = str(order.get("gateway_ref") or "")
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
        # The signed amount must cover the order, exactly like
        # the server-to-server branch below: a signed callback
        # for a smaller/partial payment never approves the order.
        if (_num(params.get("amount")) or 0) < amount:
            return False, ""
        # payment_id is NOT covered by the signature: never use
        # the caller-supplied value as the transaction id (it
        # could collide with / impersonate another payment).
        # The deterministic internal id binds to this order's
        # stored authority, exactly like the server-to-server
        # branch below.
        return True, "cubepay:" + authority
    _status, data = http(
        "POST", "https://cubevps.ir/smspay/api/verify-payment.php",
        json_body={"authority": authority},
        headers={"Authorization": "Bearer " + _cfg(config, "api_key")})
    if not isinstance(data, dict) or not data.get("success"):
        return False, ""
    if str(data.get("order_id") or "") != str(order.get("id")):
        return False, ""
    if data.get("status") is not None and \
            str(data["status"]).lower() not in (
                "paid", "completed", "success"):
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
    invoice_id = str(order.get("gateway_ref") or "")
    if not invoice_id:
        return False, ""
    if params.get("invoice_id") is not None and \
            str(params["invoice_id"]) != invoice_id:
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
    final = _num(data.get("final_amount"))
    if _num(data.get("amount")) != amount * 10 or \
            final is None or final <= 0:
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
    if not order.get("gateway_ref") or \
            str(params.get("slug") or "") != \
            str(order["gateway_ref"]):
        return False, ""
    paid = _num(params.get("amount"))
    if paid is None or paid < amount:
        return False, ""
    return True, "variza:" + str(params["slug"])


# -- AbanGateway ---------------------------------------------------

def _aban_create(config, amount, order_id, callback, http):
    base = _base_url(config)
    _status, data = _user_base_http(
        http, config, "POST", base + "/create",
        body={"amount": amount, "order_id": order_id,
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
        note = _exact_note(config, payable)
    return url, str(authority), note


def _aban_verify(config, amount, order, params, http):
    authority = str(order.get("gateway_ref") or "")
    if not authority:
        return False, ""
    status, data = _user_base_http(
        http, config, "POST", _base_url(config) + "/verify",
        body={"authority": authority,
              "order_id": str(order.get("id"))},
        headers={"Authorization": "Bearer " + _cfg(config, "api_key")})
    if status < 200 or status >= 300 or \
            not isinstance(data, dict) or not data.get("success"):
        return False, ""
    if str(data.get("order_id") or "") != str(order.get("id")):
        return False, ""
    if data.get("authority") is not None and \
            str(data["authority"]) != authority:
        return False, ""
    if (_num(data.get("amount")) or 0) < amount * 10:
        return False, ""
    return True, "aban:" + authority


# -- NOWPayments ---------------------------------------------------

def _nowpayments_create(config, amount, order_id, callback, http):
    rate = _num(config.get("toman_per_usd"))
    if not rate:
        _fail("nowpayments rate missing")
    import math
    usd = math.ceil(amount / rate * 100) / 100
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
    if not order.get("gateway_ref"):
        return False, ""
    status = str(params.get("payment_status") or "")
    # "sending" is not settled: only finished/confirmed (or a
    # partially_paid whose actually_paid covers pay_amount).
    if status not in ("finished", "confirmed",
                      "partially_paid"):
        return False, ""
    actually = _num(params.get("actually_paid"))
    expected = _num(params.get("pay_amount"))
    if actually is None or expected is None or expected <= 0 or \
            actually < expected - 0.000001:
        return False, ""
    rate = _order_rate("nowpayments", config, order)
    price_usd = _num(params.get("price_amount"))
    if not rate or price_usd is None or \
            price_usd * rate < amount * 0.98:
        return False, ""
    if params.get("price_currency") is not None and \
            str(params["price_currency"]).lower() != "usd":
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
    import math
    trx = math.ceil(amount / rate * 10 ** 6) / 10 ** 6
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
    if not order.get("gateway_ref"):
        return False, ""
    rate = _order_rate("plisio", config, order)
    paid_trx = _num(params.get("source_amount"))
    if paid_trx is None:
        paid_trx = _num(params.get("amount"))
    if not rate or paid_trx is None or \
            paid_trx * rate < amount * 0.98:
        return False, ""
    currency = params.get("source_currency") or \
        params.get("currency")
    if currency is not None and \
            str(currency).upper() != "TRX":
        return False, ""
    return True, "plisio:" + str(params["txn_id"])


# -- AtlasPay ------------------------------------------------------

def _atlaspay_create(config, amount, order_id, callback, http):
    _status, data = http(
        "POST", "https://api.atlaspay.space/api/v1/orders",
        json_body={"merchantOrderRef": order_id,
                   "baseAmountToman": amount},
        headers={"X-API-Key": _cfg(config, "api_key")})
    # No raw fallback: a customerStartLink that fails HTTPS
    # validation (userinfo, whitespace/control, bad port,
    # non-HTTPS scheme) must fail the create, not ride through
    # on a startswith("https://") check into the buyer's
    # payment button / web redirect.
    url = _https_url(_dig(data, "customerStartLink"))
    gateway_order = _dig(data, "orderId")
    if not url or gateway_order is None:
        _fail("atlaspay order failed")
    if _num(_dig(data, "baseAmountToman")) != amount:
        _fail("atlaspay order failed")
    total = _int(_dig(data, "totalAmountToman"))
    if not total or total < amount:
        _fail("atlaspay order failed")
    note = ""
    if total and total != amount:
        note = _exact_note(config, total)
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
    if not gateway_order or not expected_total:
        return False, ""
    if params.get("orderId") is not None and \
            str(params["orderId"]) != gateway_order:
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
    if data.get("paid") is not True:
        return False, ""
    if str(data.get("merchantOrderRef") or "") != \
            str(order.get("id")):
        return False, ""
    if data.get("orderId") is not None and \
            str(data["orderId"]) != gateway_order:
        return False, ""
    base = _num(data.get("baseAmountToman"))
    if base is None or base != amount:
        return False, ""
    total = _num(data.get("totalAmountToman"))
    if total is None or total != _num(expected_total):
        return False, ""
    if data.get("requiresManualDelivery"):
        return False, ""
    received = _num(data.get("actualReceivedAmountToman"))
    if received is None or received < total:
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
    token = str(order.get("gateway_ref") or "")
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
    if str(check.get("token") or "") != token or \
            str(check.get("order_id") or "") != \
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
    if not hmac.compare_digest(str(params.get("cb") or ""), cb_token):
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
    _status, data = _user_base_http(
        http, config, "POST", base + "/api/v1/orders",
        body={"amount_toman": amount, "ref": order_id},
        headers={"Authorization": "Bearer " + _cfg(config, "api_key")})
    gateway_order = _dig(data, "order_id")
    if not gateway_order or \
            str(_dig(data, "ref") or "") != order_id:
        _fail("residesh order failed")
    card_digits = "".join(
        ch for ch in str(_dig(data, "card_number") or "")
        if "0" <= ch <= "9")
    if len(card_digits) != 16:
        _fail("residesh order failed")
    pay_toman = _int(_dig(data, "pay_toman"))
    if not pay_toman or pay_toman < amount:
        # Round 63: server parity; exact-pay below the order
        # amount settles cheap or strands a paid buyer.
        _fail("residesh order failed")
    # The note is appended to an HTML-parse-mode bot message:
    # gateway-supplied holder/bank text is escaped here (the
    # only markup is our own <code> around the validated card
    # digits), so a holder named e.g. "<a href=...>x</a>" can
    # never inject a link into the buyer's payment message.
    holder = html.escape(str(_dig(data, "card_holder") or ""))
    bank = html.escape(str(_dig(data, "bank") or ""))
    if config.get("_lang") == "en":
        note = ("💳 Transfer the exact amount of {:,} Toman "
                "to this card:\n<code>{}</code>\n{} · {}\n"
                "Delivery is automatic after payment.").format(
                    pay_toman, card_digits, holder, bank)
    else:
        note = ("💳 مبلغ دقیق {:,} تومان را به این کارت واریز کنید:\n"
                "<code>{}</code>\n{} · {}\n"
                "بعد از واریز، تحویل خودکار انجام می‌شود.").format(
                    pay_toman, card_digits, holder, bank)
    return "", str(gateway_order), note


def _residesh_verify(config, amount, order, params, http):
    secret = _cfg(config, "api_key")
    sig = _headers(params).get("x-residesh-signature", "")
    if _raw_body(params) and not _hmac_ok(
            hashlib.sha256, secret, _raw_body(params), sig):
        return False, ""
    if params.get("event") not in (None, "order.paid"):
        return False, ""
    gateway_order = str(order.get("gateway_ref") or "")
    if not gateway_order:
        return False, ""
    if params.get("order_id") is not None and \
            str(params["order_id"]) != gateway_order:
        return False, ""
    if params.get("ref") is not None and \
            str(params["ref"]) != str(order.get("id")):
        return False, ""
    _status, data = _user_base_http(
        http, config, "GET", _base_url(config) + "/api/v1/orders/"
        + urllib.parse.quote(gateway_order),
        headers={"Authorization": "Bearer " + secret})
    if not isinstance(data, dict) or data.get("status") != "paid":
        return False, ""
    if str(data.get("ref") or "") != str(order.get("id")):
        return False, ""
    if data.get("order_id") is not None and \
            str(data["order_id"]) != gateway_order:
        return False, ""
    if _num(data.get("amount_toman")) != amount:
        return False, ""
    return True, "residesh:" + gateway_order


# -- Custom secure API / payment connector -------------------------
# Protocol: see the module docstring. Both ids share this code;
# the connector additionally requires and sends merchant_id.

def _custom_base(config):
    base, _host, _ips = _validated_public_https(
        _cfg(config, "base_url"), _config_resolver(config))
    return base


def _custom_required(gateway_id, config):
    fields = ["base_url", "api_key", "signing_secret",
              "webhook_secret"]
    if gateway_id == "payment_connector":
        fields.append("merchant_id")
    if any(not _cfg(config, field) for field in fields):
        _fail("custom gateway config incomplete")


def _clean_ref(value):
    if isinstance(value, bool) or \
            not isinstance(value, (str, int)):
        return ""
    ref = str(value).strip()
    if not ref or len(ref) > 128 or \
            any(ch.isspace() or not ch.isprintable()
                for ch in ref):
        return ""
    return ref


def _exact_amount(value, amount):
    if isinstance(value, bool):
        return False
    if isinstance(value, float):
        return value.is_integer() and int(value) == amount
    if isinstance(value, str):
        value = value.strip()
        # isdecimal, not isdigit: "²" passes isdigit but
        # int() rejects it (round 53).
        return value.isdecimal() and int(value) == amount
    return isinstance(value, int) and value == amount


def _custom_echo_ok(data, order_id, amount, status, ref=None):
    if not isinstance(data, dict):
        return False
    echoed_order = data.get("order_id")
    if isinstance(echoed_order, bool) or \
            not isinstance(echoed_order, (str, int)) or \
            str(echoed_order) != order_id:
        return False
    if not _exact_amount(data.get("amount_toman"), amount):
        return False
    if data.get("status") != status:
        return False
    if ref is not None and _clean_ref(data.get("ref")) != ref:
        return False
    return True


def _custom_idempotency_key(gateway_id, order_id):
    return hashlib.sha256(
        ("rmd-panel:v1:%s:%s" % (gateway_id, order_id))
        .encode("utf-8")).hexdigest()


def _custom_signed_headers(gateway_id, config, url, body,
                           extra=None):
    timestamp = str(int(time.time()))
    path = urllib.parse.urlsplit(url).path or "/"
    canonical_json = json.dumps(
        body, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False)
    canonical = "\n".join(
        [gateway_id, timestamp, "POST", path, canonical_json])
    signature = hmac.new(
        _cfg(config, "signing_secret").encode("utf-8"),
        canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    headers = {
        "Authorization": "Bearer " + _cfg(config, "api_key"),
        "X-RMD-Timestamp": timestamp,
        "X-RMD-Signature": "sha256=" + signature,
    }
    if extra:
        headers.update(extra)
    return headers


def _custom_http(http, url, body, headers, resolver):
    """POST via http, asking capable transports for the SSRF /
    no-redirect / response-cap restrictions. Plain injected
    fakes with the legacy signature are called as before (the
    base_url was already validated by the adapter)."""
    kwargs = {}
    try:
        params = inspect.signature(http).parameters
    except (TypeError, ValueError):
        params = {}
    if "public_https_only" in params or any(
            param.kind == inspect.Parameter.VAR_KEYWORD
            for param in params.values()):
        kwargs = {
            "public_https_only": True,
            "max_response_bytes": CUSTOM_MAX_RESPONSE_BYTES,
            "resolver": resolver,
        }
    return http("POST", url, json_body=body, headers=headers,
                **kwargs)


def _custom_create(gateway_id, config, amount, order_id,
                   callback, http):
    if amount <= 0 or not order_id:
        _fail("custom gateway order invalid")
    _custom_required(gateway_id, config)
    try:
        callback_parts = urllib.parse.urlsplit(
            str(callback or ""))
    except ValueError:
        callback_parts = None
    if callback_parts is None or \
            callback_parts.scheme.lower() != "https" or \
            not callback_parts.hostname or \
            callback_parts.username is not None or \
            callback_parts.password is not None:
        _fail("custom gateway callback_url must be https")
    base = _custom_base(config)
    idempotency_key = _custom_idempotency_key(
        gateway_id, order_id)
    body = {
        "order_id": order_id,
        "amount_toman": amount,
        "currency": "IRT",
        "callback_url": callback,
        "return_url": callback,
        "idempotency_key": idempotency_key,
    }
    if gateway_id == "payment_connector":
        body["merchant_id"] = _cfg(config, "merchant_id")
    url = base + "/payments"
    headers = _custom_signed_headers(
        gateway_id, config, url, body,
        extra={"Idempotency-Key": idempotency_key})
    status, data = _custom_http(
        http, url, body, headers, _config_resolver(config))
    if not 200 <= status < 300 or not _custom_echo_ok(
            data, order_id, amount, "pending"):
        _fail("custom gateway order failed")
    ref = _clean_ref(data.get("ref"))
    payment = _public_https_syntax(
        data.get("payment_url"), allow_query=True,
        normalize_path=False, allow_fragment=True)
    if not ref or payment is None:
        _fail("custom gateway order failed")
    return payment[0], ref


def _custom_verify(gateway_id, config, amount, order, params,
                   http):
    order_id = str(order.get("id") or "")
    ref = _clean_ref(order.get("gateway_ref"))
    if amount <= 0 or not order_id or not ref:
        return False, ""
    _custom_required(gateway_id, config)
    headers = _headers(params)
    raw = _raw_body(params)
    signature = headers.get("x-rmd-webhook-signature", "")
    timestamp = headers.get("x-rmd-webhook-timestamp", "")
    if raw or signature or timestamp:
        # A signed webhook: signature over the exact raw body
        # is mandatory, and only the signed JSON is trusted --
        # query/form params can never override it.
        if not raw or not signature or not timestamp:
            return False, ""
        try:
            sent_at = int(timestamp)
        except ValueError:
            return False, ""
        if abs(time.time() - sent_at) > 300:
            return False, ""
        canonical = ("%s.%s." % (gateway_id, timestamp)) \
            .encode("utf-8") + raw
        if not _hmac_ok(hashlib.sha256,
                        _cfg(config, "webhook_secret"),
                        canonical, signature):
            return False, ""
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return False, ""
        if not _custom_echo_ok(payload, order_id, amount,
                               "paid", ref=ref):
            return False, ""
    # Always confirm server-to-server; an unsigned buyer return
    # only reaches this inquiry and proves nothing by itself.
    base = _custom_base(config)
    body = {"order_id": order_id, "ref": ref,
            "amount_toman": amount}
    if gateway_id == "payment_connector":
        body["merchant_id"] = _cfg(config, "merchant_id")
    url = base + "/payments/verify"
    status, data = _custom_http(
        http, url, body,
        _custom_signed_headers(gateway_id, config, url, body),
        _config_resolver(config))
    if not 200 <= status < 300 or not _custom_echo_ok(
            data, order_id, amount, "paid", ref=ref):
        return False, ""
    transaction_id = _clean_ref(data.get("transaction_id"))
    return True, transaction_id or "%s:%s" % (gateway_id, ref)


def _custom_api_create(config, amount, order_id, callback, http):
    return _custom_create("custom_api", config, amount, order_id,
                          callback, http)


def _custom_api_verify(config, amount, order, params, http):
    return _custom_verify("custom_api", config, amount, order,
                          params, http)


def _connector_create(config, amount, order_id, callback, http):
    return _custom_create("payment_connector", config, amount,
                          order_id, callback, http)


def _connector_verify(config, amount, order, params, http):
    return _custom_verify("payment_connector", config, amount,
                          order, params, http)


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
    "custom_api": _custom_api_create,
    "payment_connector": _connector_create,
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
    "custom_api": _custom_api_verify,
    "payment_connector": _connector_verify,
}
