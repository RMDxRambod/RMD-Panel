# -*- coding: utf-8 -*-
"""RMD PANEL — Telegram Mini App for the DNS sales bots.

One engine, two scopes (main bot / a reseller bot), exactly like
dns_sales: a reseller mini app only ever sells that reseller's DNS
subscriptions and can never sell a panel (enforced server-side, not
just hidden in the UI).

Security model:
  * Telegram initData is validated server-side with the bot token
    (HMAC-SHA256, "WebAppData" secret). The client-sent user id is
    never trusted; identity comes only from the signed payload.
  * auth_date must be fresh (<= 1h, small clock skew allowed) and
    each initData hash may be exchanged exactly once (replay-safe).
  * A successful exchange returns a short-lived (30 min) opaque
    session token + CSRF token; only their SHA-256 hashes are
    stored. API calls need both headers, so a cross-site form can
    never drive the API (no cookies are used at all).
  * Mutating purchase/charge calls accept an idempotency key; the
    key is claimed atomically (BEGIN IMMEDIATE + a pending
    reservation row) before the action runs, so concurrent calls
    with the same key execute exactly once: the others wait and
    then return the original response instead of creating a second
    order/charge. A failed action releases its claim so the buyer
    can fix the input and retry with the same key.
"""

import hashlib
import hmac
import html
import ipaddress
import json
import re
import secrets
import sqlite3
import threading
import time
import uuid
from urllib.parse import parse_qsl

import app as master
import dns_sales

MAIN = dns_sales.MAIN


def _scrub(text):
    """Buyer-copy scrub for every seller/buyer text the mini
    app renders (brand, offer/order/ticket/education/texts):
    the bot send path already scrubs, bootstrap must too.
    Identifiers, URLs, card numbers and credentials are
    never passed through here."""
    return dns_sales.scrub_buyer_text(text)


def _safe_img(value):
    """Banner/logo for buyer <img src>: uploaded data URL or
    https only (round 58: bootstrap passed stored values raw,
    so a legacy/imported javascript:/http: value reached the
    mini-app origin; save-path already enforced this)."""
    value = str(value or "").strip()
    if value.startswith("https://") and len(value) <= 500:
        return value
    if re.fullmatch(
            r"data:image/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+",
            value) and len(value) <= 900000:
        return value
    return ""


def _scrub_trust(trust):
    if not isinstance(trust, dict) or not trust:
        return trust
    trust = dict(trust)
    if isinstance(trust.get("title"), str):
        trust["title"] = _scrub(trust["title"])
    # Round 58: link goes into href; esc() does not stop a
    # javascript: scheme. Trust links are t.me only.
    link = str(trust.get("link") or "").strip()
    trust["link"] = link if link.startswith(
        "https://t.me/") else ""
    return trust


def _scrub_appearance(appearance):
    if not isinstance(appearance, dict):
        return {}
    appearance = dict(appearance)
    for key in ("logo_url", "panel_logo_url"):
        if key in appearance:
            appearance[key] = _safe_img(appearance.get(key))
    return appearance


def _scrub_education(items):
    cleaned = []
    for item in items or []:
        if isinstance(item, dict):
            item = dict(item)
            for key in ("title", "body"):
                if isinstance(item.get(key), str):
                    item[key] = _scrub(item[key])
        cleaned.append(item)
    return cleaned


SESSION_TTL = 1800
SESSION_ABSOLUTE_TTL = 12 * 3600
INITDATA_MAX_AGE = 3600
# Actions whose result is claimed/replayed by idempotency key.
IDEMPOTENT_ACTIONS = frozenset((
    "buy", "wallet/charge", "panel/charge", "panel/create",
    "panel/buy",
    "panel/trial", "trial", "wallet/transfer", "gift", "ticket",
    "ticket/reply",
    "orders/resend", "orders/continue-payment",
    "sub/register-ip",
    "sub/auto-renew"))
# A pending claim older than this is treated as abandoned (the
# owner crashed mid-action) and may be taken over. It must exceed
# the slowest action (gateway link creation, ~20s HTTP timeout).
IDEM_PENDING_TTL = 180
# How long a concurrent duplicate waits for the owner to finish
# before answering 409 instead of executing a second time.
IDEM_WAIT_SECONDS = 30
# Stored idempotency rows are bounded, not just aged out: a
# buyer minting fresh keys must not grow the table without
# limit inside the retention window. Oldest completed rows are
# pruned past these caps (pending claims are never pruned by
# count; they expire via IDEM_PENDING_TTL takeover).
IDEM_MAX_ROWS_PER_USER = 200
IDEM_MAX_ROWS_TOTAL = 20000
# Money-moving actions: their completed rows are never
# cap-pruned. The global cap used to delete OTHER buyers'
# financial records (and a buyer minting fresh keys could
# evict their own), so a lost-response replay re-executed
# the charge. Financial rows leave only via retention age;
# the caps bound the non-financial rows.
IDEM_FINANCIAL_ACTIONS = frozenset((
    "buy", "wallet/charge", "panel/charge", "panel/create",
    "panel/buy",
    "panel/trial", "trial", "wallet/transfer", "gift",
    "sub/auto-renew"))
# Completed responses replay for this long, then the row is
# pruned: long enough for lost-response retries, short enough
# that stored results do not linger for a week.
IDEM_RETENTION_SECONDS = 2 * 86400
# Keys whose values are credentials / one-time links. They are
# returned to the buyer in the live response but never stored
# in (or replayed from) the idempotency table: a replay gets
# the status/order code/message and the buyer re-reads the
# subscription/panel from bootstrap instead of a week-old
# plaintext copy sitting in the DB.
IDEM_SENSITIVE_KEYS = frozenset((
    "delivery", "payment_url", "reg_password",
    "subscription_url", "password", "token", "login_url"))
IDEM_STORED_TEXT_MAX = 500
# A minted continue-payment link is reused (not re-minted) for
# this long: concurrent/duplicate requests for one order get
# the SAME link instead of two live gateway links.
CONTINUE_PAYMENT_LINK_TTL = 120


def _idem_stored_response(response):
    """The copy of a result that may be persisted/replayed."""
    if isinstance(response, dict):
        out = {}
        for key, value in response.items():
            if key in IDEM_SENSITIVE_KEYS:
                continue
            out[key] = _idem_stored_response(value)
        return out
    if isinstance(response, (list, tuple)):
        return [_idem_stored_response(v) for v in response]
    if isinstance(response, str) and \
            len(response) > IDEM_STORED_TEXT_MAX:
        return response[:IDEM_STORED_TEXT_MAX]
    return response


def esc(value):
    return html.escape("" if value is None else str(value), quote=True)


def _receipt_approved_message(order):
    """Approved-receipt copy keyed off the recorded delivery.

    status='approved' alone never means the buyer got the
    delivery in the bot (the auto-receipt send can fail or
    have no token); only delivered_at proves it landed.
    """
    if order is not None and "delivered_at" in order.keys() \
            and order["delivered_at"]:
        return ("✅ رسید تأیید و تحویل "
                "انجام شد؛ جزئیات در ربات "
                "ارسال شد.")
    return ("✅ رسید تأیید شد، ولی ارسال "
            "تحویل در ربات ناموفق بود؛ "
            "به پشتیبانی پیام دهید.")


def _sha(text):
    return hashlib.sha256(str(text).encode("utf-8")).hexdigest()


# Buyer-facing messages raised/returned by this module are written
# in Persian; an English buyer reads them through this map (exact
# strings, then the templated ones). Unknown Persian falls back to
# dns_sales.buyer_error_text, which never leaks Persian into an
# English chat. Delivery text is never passed through here.
_EN_MESSAGES = {
    "دسترسی شما محدود شده است.": "Your access is restricted.",
    "اول قوانین را قبول کنید.": "Accept the rules first.",
    "✅ قوانین قبول شد.": "✅ Rules accepted.",
    "مینی‌اپ فعلاً فعال نیست.": "The mini app is not available right now.",
    "مینی‌اپ فعلاً غیرفعال است.": "The mini app is currently disabled.",
    "ورود تلگرام معتبر نیست یا منقضی شده است؛ مینی‌اپ را دوباره باز کنید.":
        "Telegram sign-in is invalid or expired; reopen the mini app.",
    "این ورود قبلاً استفاده شده است؛ مینی‌اپ را دوباره باز کنید.":
        "This sign-in was already used; reopen the mini app.",
    "نشست معتبر نیست.": "Session is not valid.",
    "نشست منقضی شده است؛ مینی‌اپ را دوباره باز کنید.":
        "Session expired; reopen the mini app.",
    "درخواست شناخته‌شده نیست.": "Unknown request.",
    "درخواست نامعتبر است.": "Invalid request.",
    "کلید تکرار درخواست لازم است؛ مینی‌اپ را دوباره باز کنید.":
        "A request key is required; reopen the mini app.",
    "کلید تکرار درخواست با درخواست دیگری استفاده شده است؛ دوباره تلاش کنید.":
        "That request key was used for a different request; try again.",
    "درخواست قبلی هنوز در حال انجام است؛ کمی بعد دوباره تلاش کنید.":
        "The previous request is still running; try again shortly.",
    "این درخواست قبلاً انجام شده است؛ نتیجه را در سفارش‌ها ببینید.":
        "This request was already completed; see the result in your orders.",
    "پرداخت ترکیبی وقتی ممکن است که موجودی کیف پول بیشتر از صفر و کمتر از مبلغ سفارش باشد.":
        "Split payment needs a wallet balance above zero and below the order amount.",
    "کیف پول فعلاً غیرفعال است.": "The wallet is currently disabled.",
    "شارژ از خود کیف پول ممکن نیست.":
        "You cannot top up the wallet from the wallet itself.",
    "موجودی کیف پول کافی نیست.": "Wallet balance is not enough.",
    "✅ پرداخت و تحویل انجام شد.": "✅ Payment and delivery completed.",
    "🧾 رسید ثبت شد و در انتظار تأیید مدیر است.":
        "🧾 Receipt submitted; waiting for admin approval.",
    "✅ رسید تأیید و تحویل انجام شد؛ جزئیات در ربات ارسال شد.":
        "✅ Receipt approved and delivered; details were sent in the bot.",
    "✅ رسید تأیید شد، ولی ارسال تحویل در ربات ناموفق بود؛ به پشتیبانی پیام دهید.":
        "✅ Receipt approved, but sending the delivery in the bot failed; contact support.",
    "سفارش ساخته شد؛ وضعیت پرداخت را در سفارش‌ها ببینید.":
        "Order created; check its payment status in your orders.",
    "ساخت لینک پرداخت ناموفق بود؛ روش دیگری را انتخاب کنید.":
        "Creating the payment link failed; choose another method.",
    "برای پرداخت روی دکمه پرداخت بزنید؛ بعد از پرداخت موفق تحویل خودکار انجام می‌شود.":
        "Press the pay button; delivery is automatic after a successful payment.",
    "روش پرداخت معتبر نیست.": "Payment method is not valid.",
    "تلاش برای کد تخفیف زیاد شده؛ کمی بعد دوباره تلاش کنید.":
        "Too many discount-code attempts; try again shortly.",
    "کد تخفیف معتبر نیست.": "Discount code is not valid.",
    "این پلن فعال نیست.": "This plan is not active.",
    "اشتراک پیدا نشد.": "Subscription not found.",
    "رسید کارت‌به‌کارت را به‌صورت متن وارد کنید.":
        "Enter the card-to-card receipt as text.",
    "📷 فقط عکس رسید قبول می‌شود؛ عکس رسید را انتخاب کنید.":
        "📷 Only a receipt photo is accepted; choose the receipt photo.",
    "📷 فقط عکس رسید قبول می‌شود؛ از ربات عکس رسید را بفرستید.":
        "📷 Only a receipt photo is accepted; send it from the bot.",
    "مبلغ شارژ در بازه مجاز نیست.": "Top-up amount is outside the allowed range.",
    "برای انتقال، تأیید لازم است.": "Transfer confirmation is required.",
    "تست رایگان فعال نیست.": "The free trial is not active.",
    "تست رایگان قبلاً استفاده شده است.": "The free trial was already used.",
    "✅ تست رایگان فعال شد.": "✅ Free trial activated.",
    "پشتیبانی فعلاً غیرفعال است.": "Support is currently disabled.",
    "پشتیبانی فعلاً فعال نیست.": "Support is not active right now.",
    "متن تیکت را بنویسید.": "Write your ticket message.",
    "🎫 تیکت شما ثبت شد؛ پاسخ در ربات می‌آید.":
        "🎫 Ticket submitted; the reply will arrive in the bot.",
    "🎫 تیکت شما قبلاً ثبت شده است؛ پاسخ در ربات می‌آید.":
        "🎫 Your ticket was already submitted; the reply will arrive in the bot.",
    "سفارش پیدا نشد.": "Order not found.",
    "این سفارش قابل ارسال مجدد نیست.":
        "A new receipt cannot be sent for this order.",
    "این سفارش کارت‌به‌کارت نیست و رسید جدید نمی‌گیرد.":
        "This order is not card-to-card and does not take a new receipt.",
    "🧾 رسید جدید ثبت شد.": "🧾 New receipt submitted.",
    "این سفارش قابل ادامه پرداخت نیست.":
        "Payment for this order cannot be continued.",
    "مهلت پرداخت این سفارش تمام شده و سفارش منقضی شد؛ دوباره خرید کنید.":
        "This order's payment window has ended and it expired; please buy again.",
    "مبلغ پرداخت آنلاین این سفارش صفر است.":
        "The online amount for this order is zero.",
    "لینک پرداخت تازه ساخته شد؛ لینک قبلی دیگر معتبر نیست.":
        "A fresh payment link was created; the old link is no longer valid.",
    "ساخت لینک پرداخت ناموفق بود؛ سفارش شما سر جایش است، کمی بعد دوباره «ادامه پرداخت» را بزنید.":
        "Creating the payment link failed; your order is intact, press continue payment again shortly.",
    "سفارش در انتظار شما زیاد است.": "You have too many pending orders.",
    "وضعیت سفارش عوض شده است؛ صفحه را تازه کنید.":
        "The order status changed; refresh the page.",
    "مبلغ تمدید خودکار را تأیید کنید.": "Confirm the auto-renew amount.",
    "مبلغ تمدید خودکار مشخص نیست و فعلاً نمی‌شود روشنش کرد.":
        "The auto-renew amount is unknown and it cannot be enabled right now.",
    "رمز ثبت IP اشتباه است.": "IP registration password is wrong.",
    "این اشتراک فعال نیست.": "This subscription is not active.",
    "IP شما خوانده نشد.": "Your IP could not be read.",
    "این IP قبلاً برای اشتراک دیگری روی همین سرور ثبت شده است؛ اگر IP شماست با پشتیبانی در تماس باشید.":
        "This IP is already registered to another subscription on this server; contact support if it is yours.",
    "از اینجا IP حذف نمی‌شود؛ IP تازه‌ات را ثبت کن تا خودکار جایگزین قدیمی‌ترین IP شود.":
        "IPs are not deleted here; register your new IP and it will automatically replace the oldest one.",
    "خرید پنل در این ربات نیست.": "Panel purchase is not available in this bot.",
    "مبلغ ساخت پنل را تأیید کنید.": "Confirm the panel creation amount.",
    "شما پنل دارید؛ کیف پول پنل را شارژ کنید.":
        "You already have a panel; top up the panel wallet.",
    "سقف فروش پنل تکمیل شده است.": "Panel sales cap reached.",
    "تست رایگان پنل فعال نیست.": "The panel free trial is not active.",
    "تست رایگان پنل قبلاً استفاده شده است.":
        "The panel free trial was already used.",
    "🎁 تست رایگان پنل فعال شد.": "🎁 Panel free trial activated.",
    "اول پنل بسازید.": "Create a panel first.",
    "لینک پرداخت آماده است؛ فقط همین لینک را پرداخت کنید.":
        "The payment link is ready; press the pay button.",
    "لینک پرداخت تازه ساخته شد؛ فقط همین لینک را پرداخت کنید و لینک‌های قبلی را پرداخت نکنید.":
        "A fresh payment link was created; only this link is valid.",
    "✅ قوانین قبول شد.": "✅ Rules accepted.",
    "دسترسی شما محدود شده است.": "Your access is restricted.",
    "درخواست نامعتبر است.": "The request is not valid.",
    "کلید تکرار درخواست لازم است؛ مینی‌اپ را دوباره باز کنید.":
        "A request key is required; reopen the mini-app.",
    "✅ پرداخت و تحویل انجام شد.":
        "✅ Payment and delivery completed.",
    "لینک پرداخت این سفارش ساخته نشد؛ سفارش شما سر جایش است، از بخش سفارش‌ها «ادامه پرداخت» را بزنید.":
        "The payment link could not be created; your order is intact, press continue payment in orders.",
    "درخواست قبلی هنوز در حال انجام است؛ کمی بعد دوباره تلاش کنید.":
        "The previous request is still running; try again shortly.",
}
_EN_PATTERNS = (
    (r"برای خرید اول در کانال‌های ربات عضو شوید: (.+)",
     r"Join the bot channels before buying: \1"),
    (r"تحویل انجام نشد و مبلغ برگشت: (.+)",
     r"Delivery failed and the amount was refunded."),
    (r"تست فعلاً ممکن نیست: (.+)", r"The trial is not possible right now."),
    (r"حداقل شارژ کیف پول پنل (.+) تومان است\.",
     r"Minimum panel wallet charge is \1 Toman."),
    (r"✅ انتقال انجام شد؛ (.+) از کیف پول شما کم شد\.",
     r"✅ Transfer done; \1 was deducted from your wallet."),
    (r"🎁 کد هدیه اعمال شد؛ (.+) به کیف پول شما اضافه شد\.",
     r"🎁 Gift code applied; \1 was added to your wallet."),
    (r"✅ تمدید خودکار (روشن|خاموش) شد\.",
     None),  # handled below (on/off word)
    (r"👑 پنل شما ساخته شد؛ (.+) تومان از کیف پول ربات به کیف پول پنل منتقل شد\.",
     r"👑 Your panel was created; \1 Toman moved from the bot wallet to the panel wallet."),
    (r"✅ IP تازهٔ شما \((.+)\) ثبت شد و جایگزین قدیمی‌ترین IP شد\.",
     r"✅ Your new IP (\1) is registered and replaced your oldest IP."),
    (r"✅ IP شما \((.+)\) ثبت شد\.",
     r"✅ Your IP (\1) is registered."),
    (r"IP شما \((.+)\) از قبل ثبت شده است؛ تغییری نکرد\.",
     r"Your IP (\1) is already registered; nothing changed."),
)


def localize_buyer_text(text, lang):
    text = str(text or "")
    if lang != "en" or not text:
        return text
    if text in _EN_MESSAGES:
        return _EN_MESSAGES[text]
    # A receipt message may carry the split-shares line after \n;
    # localize the head and keep the (already localized) tail.
    if "\n" in text:
        head, tail = text.split("\n", 1)
        if head in _EN_MESSAGES:
            return _EN_MESSAGES[head] + "\n" + tail
    match = re.fullmatch(r"✅ تمدید خودکار (روشن|خاموش) شد\.", text)
    if match:
        return ("✅ Auto-renew turned %s."
                % ("on" if match.group(1) == "روشن" else "off"))
    for pattern, repl in _EN_PATTERNS:
        if repl and re.fullmatch(pattern, text, re.S):
            return re.sub(pattern, repl, text, flags=re.S)
    return dns_sales.buyer_error_text(text, "en")


def ensure_tables(conn):
    conn.execute(
        "CREATE TABLE IF NOT EXISTS miniapp_sessions ("
        "token_hash TEXT PRIMARY KEY, scope TEXT NOT NULL,"
        "telegram_user_id TEXT NOT NULL, username TEXT NOT NULL"
        " DEFAULT '', csrf_hash TEXT NOT NULL,"
        "init_hash TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL,"
        "expires_at INTEGER NOT NULL,"
        "bot_token_hash TEXT NOT NULL DEFAULT '')")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS miniapp_idempotency ("
        "scope TEXT NOT NULL, telegram_user_id TEXT NOT NULL,"
        "idem_key TEXT NOT NULL, response_json TEXT NOT NULL,"
        "created_at INTEGER NOT NULL,"
        "state TEXT NOT NULL DEFAULT 'done',"
        "PRIMARY KEY(scope, telegram_user_id, idem_key))")
    cols = {row[1] for row in conn.execute(
        "PRAGMA table_info(miniapp_idempotency)").fetchall()}
    for column in ("state", "action", "body_hash", "claim_token",
                   "payment_url_enc"):
        if cols and column not in cols:
            # Rows written before reservations existed are
            # completed responses, hence the 'done' default.
            default = "done" if column == "state" else ""
            try:
                conn.execute(
                    "ALTER TABLE miniapp_idempotency ADD COLUMN "
                    "%s TEXT NOT NULL DEFAULT '%s'"
                    % (column, default))
            except Exception:
                # A concurrent first request added it first.
                cols = {row[1] for row in conn.execute(
                    "PRAGMA table_info(miniapp_idempotency)"
                ).fetchall()}
                if column not in cols:
                    raise
    scols = {row[1] for row in conn.execute(
        "PRAGMA table_info(miniapp_sessions)").fetchall()}
    if scols and "bot_token_hash" not in scols:
        try:
            conn.execute(
                "ALTER TABLE miniapp_sessions ADD COLUMN "
                "bot_token_hash TEXT NOT NULL DEFAULT ''")
        except Exception:
            scols = {row[1] for row in conn.execute(
                "PRAGMA table_info(miniapp_sessions)").fetchall()}
            if "bot_token_hash" not in scols:
                raise
    # Retention/cap pruning deletes oldest-first by created_at;
    # without these it is a full scan on the claim path.
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_miniapp_idem_created "
        "ON miniapp_idempotency(created_at)")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_miniapp_idem_user_created "
        "ON miniapp_idempotency(scope, telegram_user_id, "
        "created_at)")
    # Per-order continue-payment claim: serializes link minting
    # across processes/keys. The link itself is stored only
    # encrypted and only until CONTINUE_PAYMENT_LINK_TTL.
    conn.execute(
        "CREATE TABLE IF NOT EXISTS "
        "miniapp_payment_link_claims ("
        "order_id TEXT PRIMARY KEY, scope TEXT NOT NULL,"
        "telegram_user_id TEXT NOT NULL,"
        "claim_token TEXT NOT NULL, state TEXT NOT NULL,"
        "payment_url_enc TEXT NOT NULL DEFAULT '',"
        "response_json TEXT NOT NULL DEFAULT '',"
        "created_at INTEGER NOT NULL,"
        "expires_at INTEGER NOT NULL DEFAULT 0)")


def miniapp_enabled(settings):
    cfg = (settings or {}).get("config") or {}
    return bool(cfg.get("miniapp_enabled", True))


def miniapp_button_text(settings, lang="fa"):
    cfg = (settings or {}).get("config") or {}
    text = str(cfg.get("miniapp_button_text") or "").strip()
    if lang != "fa" and text in ("", "🚀 ورود به مینی‌اپ"):
        return "🚀 Open Mini App"
    return (text or "🚀 ورود به مینی‌اپ")[:40]


def miniapp_url(app, conn, scope):
    """Mini app URL on the seller's own panel domain.

    Main bot: the configured central panel URL. Reseller bot: the
    shared reseller domain (never the admin domain), scoped by the
    reseller id. Returns '' when no usable https domain exists.
    """
    if scope == MAIN:
        base = master.public_base_url(app)
        if not base.startswith("https://"):
            return ""
        return base + "/miniapp?v=" + master.PANEL_VERSION
    domain = master.reseller_domain(app, conn)
    if not domain:
        return ""
    return "https://%s/miniapp/%s?v=%s" % (domain, scope, master.PANEL_VERSION)


def validate_init_data(init_data, bot_token, now=None):
    """Validate Telegram WebApp initData. Returns user dict or None."""
    if not init_data or not bot_token or len(init_data) > 8192:
        return None
    try:
        pairs = parse_qsl(init_data, keep_blank_values=True,
                          strict_parsing=True)
    except ValueError:
        return None
    data = {}
    for key, value in pairs:
        if key in data:
            return None
        data[key] = value
    received = data.pop("hash", "")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", received or ""):
        return None
    check = "\n".join("%s=%s" % (k, data[k]) for k in sorted(data))
    secret = hmac.new(b"WebAppData", bot_token.encode("utf-8"),
                      hashlib.sha256).digest()
    expected = hmac.new(secret, check.encode("utf-8"),
                        hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, received.lower()):
        return None
    now = int(now or time.time())
    try:
        auth_date = int(data.get("auth_date") or 0)
    except ValueError:
        return None
    if auth_date <= 0 or auth_date > now + 300 or \
            now - auth_date > INITDATA_MAX_AGE:
        return None
    try:
        user = json.loads(data.get("user") or "{}")
    except ValueError:
        return None
    if not isinstance(user, dict) or not str(user.get("id") or "") \
            .isdigit():
        return None
    return {"id": str(user["id"]),
            "username": str(user.get("username") or "")[:64],
            "first_name": str(user.get("first_name") or "")[:64],
            "language_code": str(
                user.get("language_code") or "")[:16],
            "hash": received.lower()}


class MiniAppError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


class MiniApp:
    def __init__(self, app, scope, transport=None):
        self.app = app
        self.scope = scope or MAIN
        self.transport = transport
        self.bot = dns_sales.DnsSalesBot(app, self.scope,
                                         transport=transport)

    # -- plumbing ------------------------------------------------------
    def settings(self, conn):
        settings = dns_sales.settings_for(self.app, conn, self.scope)
        if settings is None or not settings.get("enabled") or \
                not settings.get("token"):
            raise MiniAppError("مینی‌اپ فعلاً فعال نیست.", 404)
        if not miniapp_enabled(settings):
            raise MiniAppError("مینی‌اپ فعلاً غیرفعال است.", 404)
        return settings

    def auth(self, conn, init_data):
        settings = self.settings(conn)
        ensure_tables(conn)
        user = validate_init_data(init_data, settings["token"],
                                  now=self.app.now())
        if user is None:
            raise MiniAppError("ورود تلگرام معتبر نیست یا منقضی شده "
                               "است؛ مینی‌اپ را دوباره باز کنید.", 401)
        if self.bot.is_blocked(conn, user["id"], user["username"]) \
                and not self.bot.is_admin(
                    settings, user["id"], conn):
            raise MiniAppError("دسترسی شما محدود شده است.", 403)
        now = self.app.now()
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        # initData is single-use: a captured payload must never
        # mint a second session. The row stays as a tombstone
        # past session expiry until the initData itself is too
        # old to validate, and the claim is atomic so two
        # concurrent exchanges cannot both win. Re-opening the
        # mini app in Telegram produces fresh initData.
        if conn.in_transaction:
            conn.commit()
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                "DELETE FROM miniapp_sessions WHERE "
                "expires_at<? AND created_at<?",
                (now, now - INITDATA_MAX_AGE - 300))
            seen = conn.execute(
                "SELECT 1 FROM miniapp_sessions WHERE "
                "init_hash=?", (user["hash"],)).fetchone()
            if seen is not None:
                conn.rollback()
                raise MiniAppError(
                    "این ورود قبلاً استفاده شده است؛ مینی‌اپ را "
                    "دوباره باز کنید.", 401)
            conn.execute(
                "INSERT INTO miniapp_sessions(token_hash,scope,"
                "telegram_user_id,username,csrf_hash,init_hash,"
                "created_at,expires_at,bot_token_hash) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (_sha(token), self.scope, user["id"],
                 user["username"], _sha(csrf), user["hash"], now,
                 now + SESSION_TTL, _sha(settings["token"])))
            # Round 63: cap active sessions (host parity with
            # server miniapp). Expire, never delete: the row
            # is the initData tombstone.
            conn.execute(
                "UPDATE miniapp_sessions SET expires_at=? "
                "WHERE scope=? AND telegram_user_id=? "
                "AND expires_at>? AND token_hash NOT IN ("
                "SELECT token_hash FROM miniapp_sessions "
                "WHERE scope=? AND telegram_user_id=? "
                "AND expires_at>? ORDER BY created_at DESC, "
                "rowid DESC LIMIT 4)",
                (now, self.scope, user["id"], now,
                 self.scope, user["id"], now))
            conn.execute(
                "UPDATE miniapp_sessions SET expires_at=? "
                "WHERE expires_at>? AND token_hash NOT IN ("
                "SELECT token_hash FROM miniapp_sessions "
                "WHERE expires_at>? ORDER BY created_at DESC, "
                "rowid DESC LIMIT 4096)",
                (now, now, now))
            self.bot.get_user(conn, user["id"], user["username"])
            # Buyer language: a stored English choice wins, and an
            # English Telegram client seeds it (like the server
            # mini app) so the whole page + rules render in
            # English. Persian is never forced over a stored
            # English choice.
            if str(user.get("language_code") or "").lower(
            ).startswith("en"):
                self.bot.set_lang(conn, user["id"], "en")
            conn.commit()
        except MiniAppError:
            raise
        except Exception:
            conn.rollback()
            raise MiniAppError("این ورود قبلاً استفاده شده است؛ "
                               "مینی‌اپ را دوباره باز کنید.", 401)
        return {"session": token, "csrf": csrf,
                "expires_in": SESSION_TTL,
                "lang": dns_sales.buyer_lang(
                    conn, self.scope, user["id"])}

    def session_user(self, conn, req):
        ensure_tables(conn)
        auth = req.authorization or ""
        token = auth[7:].strip() if auth.lower().startswith(
            "bearer ") else ""
        csrf = (req.environ.get("HTTP_X_CSRF_TOKEN") or "").strip()
        if not token or not csrf:
            raise MiniAppError("نشست معتبر نیست.", 401)
        row = conn.execute(
            "SELECT * FROM miniapp_sessions WHERE token_hash=? "
            "AND scope=?", (_sha(token), self.scope)).fetchone()
        now = self.app.now()
        # Bind the session to the bot token that authenticated
        # its initData (parity with the server panel): rotating
        # or replacing the bot token must kill live sessions at
        # once, not after the 12h absolute cap. Legacy rows
        # without a fingerprint are rejected too.
        settings = self.settings(conn)
        bound = row["bot_token_hash"] if row is not None else ""
        if row is None or int(row["expires_at"]) <= now \
                or not bound \
                or not hmac.compare_digest(
                    bound, _sha(settings["token"])) \
                or not hmac.compare_digest(row["csrf_hash"],
                                           _sha(csrf)):
            raise MiniAppError("نشست منقضی شده است؛ مینی‌اپ را "
                               "دوباره باز کنید.", 401)
        # Sliding session: activity extends the idle window, but
        # never past the absolute cap from the original login.
        if int(row["expires_at"]) - now < SESSION_TTL // 2:
            hard_cap = int(row["created_at"]) + \
                SESSION_ABSOLUTE_TTL
            new_expiry = min(now + SESSION_TTL, hard_cap)
            if new_expiry > int(row["expires_at"]):
                conn.execute(
                    "UPDATE miniapp_sessions SET expires_at=? "
                    "WHERE token_hash=?",
                    (new_expiry, _sha(token)))
                conn.commit()
        return {"id": row["telegram_user_id"],
                "username": row["username"] or ""}

    def _idem_row(self, conn, user_id, key):
        return conn.execute(
            "SELECT response_json,created_at,state,action,"
            "body_hash,claim_token,payment_url_enc "
            "FROM miniapp_idempotency "
            "WHERE scope=? AND telegram_user_id=? AND idem_key=?",
            (self.scope, str(user_id), key)).fetchone()

    @staticmethod
    def _idem_fingerprint(action, body):
        payload = {k: v for k, v in (body or {}).items()
                   if k != "idempotency_key"}
        return _sha(json.dumps(
            {"action": action, "body": payload}, sort_keys=True,
            ensure_ascii=False, default=str))

    def _idem_bind_check(self, row, action, fingerprint):
        # A key is bound to one action+body: reusing it for a
        # different request must neither replay the first
        # response nor execute the second request.
        if row is None:
            return
        bound_action = row["action"] if "action" in row.keys() \
            else ""
        bound_hash = row["body_hash"] if "body_hash" in \
            row.keys() else ""
        if (bound_action and bound_action != action) or \
                (bound_hash and bound_hash != fingerprint):
            raise MiniAppError(
                "کلید تکرار درخواست با درخواست دیگری استفاده "
                "شده است؛ دوباره تلاش کنید.", 409)

    def _idem_prune(self, conn, user_id, now, reserve_room=0,
                    keep_key=None):
        """Bound stored rows: retention + per-user/global caps.

        Oldest completed rows go first. ``reserve_room`` leaves
        space for the row about to be claimed so the table
        lands at the cap, not one past it. Abandoned pending
        claims (no heartbeat for a day) are dropped too; live
        claims keep created_at fresh via the heartbeat.
        Caller owns the transaction/commit.
        """
        conn.execute(
            "DELETE FROM miniapp_idempotency WHERE state='done' "
            "AND created_at<?",
            (now - IDEM_RETENTION_SECONDS,))
        # Never prune the claim this caller is taking over.
        conn.execute(
            "DELETE FROM miniapp_idempotency WHERE "
            "state='pending' AND created_at<? AND NOT "
            "(scope=? AND telegram_user_id=? AND idem_key=?)",
            (now - 86400, self.scope, str(user_id),
             keep_key or ""))
        financial = tuple(sorted(IDEM_FINANCIAL_ACTIONS))
        placeholders = ",".join("?" * len(financial))
        # Caps count only prunable (non-financial) rows: a
        # financial record is never evicted to make room, by
        # its owner minting keys or by anyone else filling
        # the global table.
        user_cap = max(0, IDEM_MAX_ROWS_PER_USER - reserve_room)
        count = conn.execute(
            "SELECT COUNT(*) AS c FROM miniapp_idempotency "
            "WHERE scope=? AND telegram_user_id=? "
            "AND action NOT IN (%s)" % placeholders,
            (self.scope, str(user_id)) + financial
        ).fetchone()["c"]
        if count > user_cap:
            conn.execute(
                "DELETE FROM miniapp_idempotency WHERE rowid IN ("
                "SELECT rowid FROM miniapp_idempotency WHERE "
                "scope=? AND telegram_user_id=? AND state='done' "
                "AND action NOT IN (%s) "
                "ORDER BY created_at ASC, rowid ASC LIMIT ?)"
                % placeholders,
                (self.scope, str(user_id)) + financial
                + (count - user_cap,))
        total_cap = max(0, IDEM_MAX_ROWS_TOTAL - reserve_room)
        total = conn.execute(
            "SELECT COUNT(*) AS c FROM miniapp_idempotency "
            "WHERE action NOT IN (%s)" % placeholders,
            financial).fetchone()["c"]
        if total > total_cap:
            conn.execute(
                "DELETE FROM miniapp_idempotency WHERE rowid IN ("
                "SELECT rowid FROM miniapp_idempotency WHERE "
                "state='done' AND action NOT IN (%s) "
                "ORDER BY created_at ASC, rowid ASC "
                "LIMIT ?)" % placeholders,
                financial + (total - total_cap,))

    def _idem_replay(self, row):
        """(response, incomplete) for a done/checkpoint row.

        A checkpoint (money committed, final result not yet
        stored -- e.g. the gateway link is still being minted)
        is NOT a final success: incomplete=True tells the
        caller to wait for / recover the real result instead
        of replaying a success without its payment_url. The
        minted link itself is stored only encrypted and is
        returned on replay so a retry gets the SAME link.
        """
        try:
            cached = _idem_stored_response(
                json.loads(row["response_json"]))
        except ValueError:
            raise MiniAppError(
                "این درخواست قبلاً انجام شده است؛ نتیجه "
                "را در سفارش‌ها ببینید.", 409)
        incomplete = False
        if isinstance(cached, dict):
            incomplete = bool(cached.pop("_idem_checkpoint", 0))
            enc = ""
            try:
                enc = row["payment_url_enc"] or ""
            except (KeyError, IndexError):
                enc = ""
            if enc and not cached.get("payment_url"):
                url = master.decrypt_secret(self.app, enc)
                if url:
                    cached = dict(cached, payment_url=url)
                    incomplete = False
        return cached, incomplete

    def _idem_reserve(self, conn, user_id, key, action="",
                      fingerprint=""):
        """Claim an idempotency key atomically before executing.

        Returns (stored_response, None) when the key already
        completed (including when a concurrent owner finishes
        while we wait), or (None, claim_token) when this caller
        owns the claim and must execute, then call
        _idem_complete/_idem_release with that token. The claim
        is taken under BEGIN IMMEDIATE and committed before the
        action runs, so duplicates wait instead of executing a
        second time. A pending claim is only taken over after
        IDEM_PENDING_TTL without a heartbeat (owner crashed);
        the claim token stops a slow original owner from
        completing/releasing a claim that was taken over. A
        corrupt completed row is never re-executed.
        """
        ensure_tables(conn)
        if conn.in_transaction:
            conn.commit()
        deadline = time.monotonic() + IDEM_WAIT_SECONDS
        while True:
            row = self._idem_row(conn, user_id, key)
            self._idem_bind_check(row, action, fingerprint)
            now = self.app.now()
            if row is not None and row["state"] == "done":
                cached, incomplete = self._idem_replay(row)
                if not incomplete:
                    return cached, None
                # Checkpoint only: the owner committed the
                # order/money but has not stored the final
                # result (gateway link minting takes up to the
                # 20s gateway timeout). Wait for the owner
                # instead of replaying a link-less success
                # that strands the order awaiting_payment and
                # pushes the buyer into a second order. A
                # stale checkpoint (owner crashed, heartbeat
                # dead) returns incomplete for recovery.
                if now - int(row["created_at"]) >= \
                        IDEM_PENDING_TTL or \
                        time.monotonic() >= deadline:
                    if isinstance(cached, dict):
                        cached = dict(
                            cached, _idem_incomplete=True)
                    return cached, None
                time.sleep(0.05)
                continue
            if row is not None and row["state"] == "pending" and \
                    now - int(row["created_at"]) < \
                    IDEM_PENDING_TTL:
                if time.monotonic() >= deadline:
                    raise MiniAppError(
                        "درخواست قبلی هنوز در حال انجام است؛ کمی "
                        "بعد دوباره تلاش کنید.", 409)
                time.sleep(0.05)
                continue
            claim_token = uuid.uuid4().hex
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._idem_row(conn, user_id, key)
                self._idem_bind_check(row, action, fingerprint)
                now = self.app.now()
                if row is not None and row["state"] == "done":
                    try:
                        cached, incomplete = \
                            self._idem_replay(row)
                    except BaseException:
                        conn.rollback()
                        raise
                    conn.rollback()
                    if incomplete and now - int(
                            row["created_at"]) < \
                            IDEM_PENDING_TTL and \
                            time.monotonic() < deadline:
                        continue
                    if incomplete and isinstance(cached, dict):
                        cached = dict(
                            cached, _idem_incomplete=True)
                    return cached, None
                if row is not None and \
                        row["state"] == "pending" and \
                        now - int(row["created_at"]) < \
                        IDEM_PENDING_TTL:
                    conn.rollback()
                    continue
                self._idem_prune(conn, user_id, now,
                                 reserve_room=1 if row is None
                                 else 0, keep_key=key)
                if row is None:
                    conn.execute(
                        "INSERT INTO miniapp_idempotency(scope,"
                        "telegram_user_id,idem_key,response_json,"
                        "created_at,state,action,body_hash,"
                        "claim_token) VALUES(?,?,?,'',?,"
                        "'pending',?,?,?)",
                        (self.scope, str(user_id), key, now,
                         action, fingerprint, claim_token))
                else:
                    conn.execute(
                        "UPDATE miniapp_idempotency SET "
                        "response_json='',created_at=?,"
                        "state='pending',action=?,body_hash=?,"
                        "claim_token=?,payment_url_enc='' "
                        "WHERE scope=? AND "
                        "telegram_user_id=? AND idem_key=?",
                        (now, action, fingerprint, claim_token,
                         self.scope, str(user_id), key))
                conn.commit()
                return None, claim_token
            except BaseException:
                if conn.in_transaction:
                    conn.rollback()
                raise

    def _idem_heartbeat(self, user_id, key, claim_token, stop):
        """Keep a live owner's claim fresh so a slow action
        (gateway HTTP, admin notify) is never taken over."""
        while not stop.wait(20):
            try:
                # Background claim refresher: short writer
                # queue only (round 46 503 fix); a missed
                # refresh retries on the next 20s tick.
                conn = self.app.db(
                    busy_timeout_ms=(
                        master.BACKGROUND_BUSY_TIMEOUT_MS))
                try:
                    ensure_tables(conn)
                    conn.execute(
                        "UPDATE miniapp_idempotency SET "
                        "created_at=? WHERE scope=? AND "
                        "telegram_user_id=? AND idem_key=? AND "
                        "state IN ('pending','done') AND "
                        "claim_token=?",
                        (self.app.now(), self.scope, str(user_id),
                         key, claim_token))
                    conn.commit()
                finally:
                    conn.close()
            except Exception:
                pass

    def _idem_checkpoint(self, conn, response):
        """Record the result inside the money transaction.

        Called right before the commit that moves money /
        creates the order, so the idempotency record and the
        money land atomically: a crash after that commit can
        never be replayed into a second charge. The final
        _idem_complete may still enrich the response (payment
        URL, auto-approval); the checkpoint already carries
        the order code. No commit here; the caller's commit
        is the atomic point and a rollback undoes both.
        """
        ctx = getattr(self, "_idem_ctx", None)
        if not ctx:
            return
        user_id, key, claim_token = ctx
        stored = _idem_stored_response(response)
        if isinstance(stored, dict):
            # Marker: money/order committed, final result
            # (payment_url etc.) not stored yet. A retry must
            # wait/recover, never replay this as final success.
            stored = dict(stored, _idem_checkpoint=1)
        cur = conn.execute(
            "UPDATE miniapp_idempotency SET state='done',"
            "response_json=? WHERE scope=? AND "
            "telegram_user_id=? AND idem_key=? AND "
            "claim_token=?",
            (json.dumps(stored, ensure_ascii=False), self.scope,
             str(user_id), key, claim_token))
        if cur.rowcount == 0:
            # The claim was taken over (this owner looked
            # crashed): committing the money now would leave
            # no idempotency record, so the takeover/replay
            # would execute -- and charge -- a second time.
            # Fail inside the transaction; the caller rolls
            # the whole action back.
            raise MiniAppError(
                "درخواست قبلی هنوز در حال انجام است؛ کمی "
                "بعد دوباره تلاش کنید.", 409)

    def _idem_uncheckpoint(self, conn):
        """Undo a checkpoint in a transaction that undoes the
        money (dead gateway checkout rejected): back to
        pending so the failure releases the claim."""
        ctx = getattr(self, "_idem_ctx", None)
        if not ctx:
            return
        user_id, key, claim_token = ctx
        conn.execute(
            "UPDATE miniapp_idempotency SET state='pending',"
            "response_json='',payment_url_enc='' "
            "WHERE scope=? AND "
            "telegram_user_id=? AND idem_key=? AND "
            "claim_token=?",
            (self.scope, str(user_id), key, claim_token))

    def _idem_complete(self, conn, user_id, key, response,
                       claim_token=""):
        url = response.get("payment_url") \
            if isinstance(response, dict) else ""
        cur = conn.execute(
            "UPDATE miniapp_idempotency SET state='done',"
            "response_json=?,payment_url_enc=? WHERE scope=? AND "
            "telegram_user_id=? AND idem_key=? AND "
            "claim_token=?",
            (json.dumps(_idem_stored_response(response),
                        ensure_ascii=False),
             master.encrypt_secret(self.app, url) if url else "",
             self.scope, str(user_id), key, claim_token))
        self._idem_prune(conn, user_id, self.app.now())
        conn.commit()
        return cur.rowcount > 0

    def _idem_store_recovered(self, conn, user_id, key,
                              response):
        """Persist a recovered final result over a checkpoint
        row so the next retry replays it (with the same link,
        encrypted) instead of recovering again."""
        url = response.get("payment_url") \
            if isinstance(response, dict) else ""
        conn.execute(
            "UPDATE miniapp_idempotency SET state='done',"
            "response_json=?,payment_url_enc=? WHERE scope=? "
            "AND telegram_user_id=? AND idem_key=?",
            (json.dumps(_idem_stored_response(response),
                        ensure_ascii=False),
             master.encrypt_secret(self.app, url) if url else "",
             self.scope, str(user_id), key))
        conn.commit()

    def _idem_release(self, conn, user_id, key, claim_token=""):
        """Drop our pending claim after a failed action."""
        try:
            conn.execute(
                "DELETE FROM miniapp_idempotency WHERE scope=? "
                "AND telegram_user_id=? AND idem_key=? AND "
                "state='pending' AND claim_token=?",
                (self.scope, str(user_id), key, claim_token))
            conn.commit()
        except Exception:
            conn.rollback()

    # -- read model ------------------------------------------------------
    def _server_online(self, conn):
        # Only the health-check columns (g.* dragged stats_json
        # and encrypted credential copies along), one nodes
        # query for the fleet instead of one per gateway.
        cols = ("id,enabled,approval_status,last_heartbeat_at,"
                "last_health_status,last_error,owner_reseller_id")
        if self.scope == MAIN:
            rows = conn.execute(
                "SELECT %s FROM gateways WHERE enabled=1 AND "
                "approval_status='approved' AND "
                "owner_reseller_id=''" % cols).fetchall()
        else:
            rows = conn.execute(
                "SELECT DISTINCT %s FROM gateways g JOIN nodes n "
                "ON n.gateway_id=g.id JOIN reseller_nodes rn "
                "ON rn.node_id=n.id WHERE rn.reseller_id=? AND "
                "g.enabled=1 AND g.approval_status='approved'"
                % ",".join("g." + c for c in cols.split(",")),
                (self.scope,)).fetchall()
            own = conn.execute(
                "SELECT %s FROM gateways WHERE enabled=1 AND "
                "approval_status='approved' AND owner_reseller_id=?"
                % cols, (self.scope,)).fetchall()
            rows = list(rows) + [g for g in own
                                 if g["id"] not in
                                 {r["id"] for r in rows}]
        return master.gateways_any_serving(
            conn, rows, self.app.now(),
            "" if self.scope == MAIN else self.scope)

    def _sub_json(self, conn, user, lang="fa"):
        now = self.app.now()
        cap = int(user["traffic_cap_bytes"] or 0)
        url = dns_sales.subscription_url(self.app, conn, user,
                                         self.scope)
        no_password = master.ip_register_no_password(conn)
        password = ""
        if no_password:
            pass
        elif not user["reg_password_hash"] and \
                not user["reg_password_enc"]:
            # Authenticated owner of a legacy subscription: mint
            # the missing password here so they can see and use
            # it instead of dead-ending at IP registration.
            try:
                password = master.ensure_user_reg_password(
                    self.app, conn, user)
            except Exception:
                password = ""
        elif user["reg_password_enc"]:
            password = master.decrypt_secret(
                self.app, user["reg_password_enc"]) or ""
        _node = master.get_logical_node(conn, user["node_id"]) \
            if user["node_id"] else None
        _gateway = master.get_gateway(
            conn, _node["gateway_id"]) if _node else None
        # Round 22: Secondary is the distinct second address
        # of this same node, else empty + single-address note.
        dns_primary, dns_secondary = master.gateway_dns_pair(
            _gateway, conn=conn,
            reseller_id=(self.scope if self.scope != MAIN
                         else user["reseller_id"]))
        ips = master.parse_registered_ips(user["registered_ip"]) \
            if hasattr(master, "parse_registered_ips") else \
            [i for i in (user["registered_ip"] or "").split(",") if i]
        return {
            "id": user["id"], "username": user["username"],
            "status": master.effective_user_status_key(
                conn, user, now),
            "expires_at": user["expires_at"],
            "expires_text": dns_sales.fmt_jalali_ts(
                user["expires_at"], lang)
            if user["expires_at"] else (
                "Unlimited" if lang == "en" else "نامحدود"),
            "days_left": max(0, (int(user["expires_at"]) - now +
                                 86399) // 86400)
            if user["expires_at"] else None,
            "usage_text": master.human_bytes(
                int(user["usage_bytes"] or 0)),
            "cap_text": master.human_bytes(cap) if cap else (
                "Unlimited" if lang == "en" else "نامحدود"),
            "max_clients": max(1, min(16, int(
                user["max_clients"] or 1))),
            "registered_ips": ips,
            "subscription_url": url,
            "dns_primary": dns_primary,
            "dns_secondary": dns_secondary,
            "dns_pair_status": master.dns_pair_status(
                dns_primary, dns_secondary),
            "single_dns_note": (
                master.single_dns_note(lang == "en")
                if master.dns_pair_status(
                    dns_primary, dns_secondary) == "single"
                else ""),
            "reg_password": password,
            "ip_register_no_password": no_password,
            "auto_renew": bool(user["auto_renew"])
            if "auto_renew" in user.keys() else False,
            "auto_renew_price": self._auto_renew_price(conn, user),
            "auto_renew_max_amount": int(
                user["auto_renew_max_amount"] or 0)
            if "auto_renew_max_amount" in user.keys() else 0,
        }

    def _auto_renew_price(self, conn, user):
        """Price auto-renew will charge (the original offer),
        or None when it cannot be known in advance."""
        return dns_sales.auto_renew_price(conn, user)

    def _trial_claimed(self, conn, scope, user_id):
        try:
            return conn.execute(
                "SELECT 1 FROM dns_trial_claims WHERE scope=? "
                "AND telegram_user_id=?",
                (scope, str(user_id))).fetchone() is not None
        except Exception:
            return False

    def _panel_json(self, conn, user_id):
        if self.scope != MAIN:
            return None
        prices = master.payg_prices(conn)
        card = {
            "display_dns_price": prices["display_dns_price"],
            "fixed_hourly": prices["fixed_hourly"],
            "user_hourly": prices["user_hourly"],
            "monthly_per_user": prices["user_hourly"] * 24 * 30,
            "min_charge": prices["min_charge"],
            "charge_amounts": dns_sales.effective_charge_amounts(
                (self.settings_cache.get("config") or {}).get(
                    "charge_amounts") if hasattr(
                        self, "settings_cache") else None,
                prices["min_charge"]),
        }
        sellable = dns_sales.kind_allowed(conn, MAIN, "reseller")
        existing = self.bot._my_panel(conn, user_id)
        if not sellable and existing is None:
            return {"sellable": False, "card": card, "panel": None}
        panel = None
        if existing is not None:
            wallet, active = master.reseller_wallet_state(
                conn, existing, self.app.now())
            panel = {
                "username": existing["username"],
                "balance_text": master.fmt_micro(
                    wallet["balance_micro"]),
                "active": bool(active),
                "billing_mode": wallet["billing_mode"],
                "billing_label": master.panel_mode_label(
                    wallet["billing_mode"],
                    getattr(self, "lang", "fa")),
                "max_users": int(existing["max_users"] or 0),
                "traffic_cap_text": dns_sales.traffic_cap_text(
                    existing["traffic_cap_bytes"],
                    getattr(self, "lang", "fa")),
                "term_text": (
                    dns_sales.fmt_jalali_ts(
                        master._row_value(
                            existing, "panel_offer_expires_at")
                        or existing["expires_at"],
                        getattr(self, "lang", "fa"))
                    if (master._row_value(
                        existing, "panel_offer_expires_at")
                        or existing["expires_at"]) else ""),
                "users": conn.execute(
                    "SELECT COUNT(*) AS c FROM node_users "
                    "WHERE reseller_id=?",
                    (existing["id"],)).fetchone()["c"],
                "login_url": master.reseller_login_url(
                    self.app, conn),
            }
        return {
            "sellable": sellable, "card": card, "panel": panel,
            # Cap blocks only NEW panels: an existing owner
            # still sees/renews their own panel at a full shop.
            "cap_reached": dns_sales.panel_sales_cap_blocks(
                conn, user_id),
            "min_balance": dns_sales.panel_min_balance(conn),
            # Both limits of a new panel, shown before the
            # buyer confirms: PAYG duration is balance-based
            # and the user cap is this value (0 = unlimited).
            "max_users": dns_sales.panel_max_users(conn),
            "trial_max_users": master.get_int_setting(
                conn, "dns_sales_panel_trial_max_users", 5,
                1, 100000),
            # The trial button must disappear once used (or
            # when a panel already exists / panel sales are
            # off): the action would only reject it.
            # Panel products of both models, type+duration+caps
            # shown before buying (main bot only).
            "products": [{
                "id": o["id"],
                "billing_mode": dns_sales.offer_billing_mode(o),
                "title": _scrub(dns_sales.offer_title(
                    o, getattr(self, "lang", "fa"))),
                "summary": _scrub(dns_sales.offer_summary(
                    o, getattr(self, "lang", "fa"),
                    price=dns_sales.offer_price(conn, o))),
                "price": dns_sales.offer_price(conn, o),
                "price_per_user_month":
                    dns_sales.offer_price_per_user_month(o),
                "max_users": dns_sales._offer_max_users(o),
                "traffic_cap_bytes": int(
                    o["traffic_cap_bytes"] or 0),
            } for o in dns_sales.list_offers(
                conn, MAIN, "reseller", enabled_only=True)
                if sellable and dns_sales.offer_sellable(
                    conn, MAIN, o, telegram_user_id=user_id,
                    now=self.app.now())],
            "trial_days": int(self.settings_cache.get(
                "panel_trial_days") or 0) if (
                    hasattr(self, "settings_cache")
                    and sellable and existing is None
                    and not dns_sales.panel_sales_cap_reached(conn)
                    and not self._trial_claimed(
                        conn, "main-panel", user_id)) else 0,
        }

    def bootstrap(self, conn, user):
        settings = self.settings(conn)
        self.settings_cache = settings
        lang = dns_sales.buyer_lang(conn, self.scope, user["id"])
        self.lang = lang
        if self.bot.is_blocked(conn, user["id"],
                               user["username"]) \
                and not self.bot.is_admin(
                    settings, user["id"], conn):
            raise MiniAppError("دسترسی شما محدود شده است.", 403)
        if dns_sales.feature_on(settings, "rules") and \
                not self.bot.rules_ok(conn, settings, user["id"],
                                      user["username"]):
            # Nothing sellable/personal leaks before the rules
            # are accepted: no offers, card, subs, wallet or
            # panel data, only what the rules screen renders.
            cfg0 = settings.get("config") or {}
            return {
                "lang": lang,
                "brand": _scrub(settings.get("brand") or (
                    "Subscription shop" if lang == "en"
                    else "فروشگاه اشتراک")),
                "features": {name: dns_sales.feature_on(
                    settings, name) for name in (
                        "rules", "trial", "referral", "wallet",
                        "tickets", "miniapp", "support")},
                "education": [], "ticket_departments": [],
                "cashback": {"card_percent": 0},
                "profile": {"telegram_user_id": str(user["id"]),
                            "username": user["username"] or "",
                            "referral_code": "", "subs": 0,
                            "orders": 0, "invited": 0,
                            "balance": 0},
                "server_online": self._server_online(conn),
                "rules_accepted": False,
                "rules": dns_sales.scrub_buyer_text(
                    dns_sales.rules_text(settings, lang)),
                "faq": "", "welcome": "", "support": "",
                "offers": [], "subs": [], "orders": [],
                "wallet": {"balance": 0, "enabled": False,
                           "min_charge": 0, "max_charge": 0,
                           "charge_amounts": [], "txs": []},
                "methods": [], "charge_methods": [],
                "panel_methods": [], "card": None,
                "trial_days": 0,
                "referral": {"percent": 0, "invited": 0,
                             "earned": 0, "link": ""},
                "tickets": [],
                "appearance": _scrub_appearance(cfg0.get("appearance")),
                "section_banners": {}, "start_banner": "",
                "texts": {}, "profile_layout": {},
                "menu_layout": {}, "trust_channel": {},
                "misc": {}, "panel": None,
                "ip_register_no_password":
                    master.ip_register_no_password(conn),
                "is_main": self.scope == MAIN,
            }
        cfg = settings.get("config") or {}
        offers = []
        if dns_sales.kind_allowed(conn, self.scope, "dns"):
            for offer in dns_sales.list_offers(
                    conn, self.scope, "dns", enabled_only=True):
                if not dns_sales.offer_sellable(
                        conn, self.scope, offer,
                        now=self.app.now()):
                    continue
                offers.append({
                    "id": offer["id"],
                    "title": _scrub(
                        dns_sales.offer_title(offer, lang)),
                    "summary": _scrub(dns_sales.offer_summary(
                        offer, lang,
                        price=dns_sales.offer_price(
                            conn, offer))),
                    "price": dns_sales.offer_price(conn, offer),
                    "months": int(offer["duration_months"] or 0),
                    "days": int(offer["duration_days"] or 0),
                    "duration_text": master.duration_text(
                        offer["duration_months"],
                        offer["duration_days"], lang).translate(
                            str.maketrans(
                                "0123456789", "۰۱۲۳۴۵۶۷۸۹"))
                    if lang == "fa" else master.duration_text(
                        offer["duration_months"],
                        offer["duration_days"], lang),
                    "cap_text": dns_sales.format_traffic_cap(
                        offer["traffic_cap_bytes"], lang),
                    "max_clients": max(1, min(16, int(
                        offer["max_clients"] or 1))),
                    "category": _scrub(
                        dns_sales.offer_category(offer, lang)
                        or ("Gaming" if lang == "en"
                            else "گیمینگ")),
                })
        subs = [self._sub_json(conn, u, lang)
                for u in self.bot.my_subs(conn, user["id"])]
        _offer_titles = {
            row["id"]: dns_sales.offer_title(row, lang)
            for row in conn.execute(
                "SELECT * FROM sales_offers WHERE owner=?",
                (self.scope,)).fetchall()}
        orders = [{
            "code": dns_sales.order_code(o["id"]), "id": o["id"],
            "title": _scrub(_offer_titles.get(o["offer_id"]) or (
                o["offer_title"] if lang == "fa" else "Order")
                or o["kind"]),
            "price": int(o["price"] or 0), "status": o["status"],
            "payment_method": o["payment_method"],
            "wallet_amount": dns_sales.order_wallet_amount(o),
            "external_amount":
                dns_sales.order_external_amount(o),
            "status_text": master.order_status_label(
                o["status"], lang),
            "created_text": dns_sales.fmt_jalali_ts(
                o["created_at"], lang),
            "can_continue_payment": bool(
                o["status"] in ("pending", "awaiting_payment")
                and dns_sales.split_base_method(
                    o["payment_method"]).startswith("gateway:")
                and dns_sales.order_external_amount(o) > 0
                # Round 85: past the gateway-order lifetime
                # the order expires; no dead continue button.
                and int(o["created_at"] or 0) >
                self.app.now() - dns_sales.GATEWAY_ORDER_TTL),
            "reject_reason": (dns_sales.REJECT_REASONS.get(
                o["reject_reason"], ("", ""))[
                    1 if lang == "en" else 0]
                if o["status"] == "rejected" else ""),
        } for o in conn.execute(
            "SELECT * FROM sales_orders WHERE owner=? AND "
            "telegram_user_id=? ORDER BY created_at DESC LIMIT 10",
            (self.scope, str(user["id"]))).fetchall()]
        wallet_txs = [{
            "amount": int(t["amount"] or 0), "kind": t["kind"],
            "kind_label": dns_sales.wallet_tx_label(t["kind"], lang),
            "created_text": dns_sales.fmt_jalali_ts(
                t["created_at"], lang),
        } for t in conn.execute(
            "SELECT * FROM sales_wallet_tx WHERE scope=? AND "
            "telegram_user_id=? ORDER BY created_at DESC LIMIT 10",
            (self.scope, str(user["id"]))).fetchall()]
        tickets = [{
            "id": t["id"],
            "text": _scrub((t["text"] or "")[:300]),
            "status": t["status"],
            "status_text": dns_sales.ticket_status_text(
                t["status"], lang),
            "reply": _scrub((t["reply_text"] or "")[:3000]
                            if "reply_text" in t.keys()
                            else ""),
            "department": _scrub(dns_sales.department_label(
                (t["department"] if "department" in t.keys()
                 else "") or "", lang)),
            "created_text": dns_sales.fmt_jalali_ts(
                t["created_at"], lang),
            "answered_text": dns_sales.fmt_jalali_ts(
                t["answered_at"], lang)
            if t["answered_at"] else "",
        } for t in conn.execute(
            "SELECT * FROM sales_tickets WHERE scope=? AND "
            "telegram_user_id=? ORDER BY created_at DESC LIMIT 10",
            (self.scope, str(user["id"]))).fetchall()]
        invited = conn.execute(
            "SELECT COUNT(*) AS c FROM sales_bot_users WHERE "
            "scope=? AND referrer_id=?",
            (self.scope, str(user["id"]))).fetchone()["c"]
        earned = conn.execute(
            "SELECT COALESCE(SUM(amount),0) AS s FROM "
            "sales_wallet_tx WHERE scope=? AND telegram_user_id=? "
            "AND kind='referral'",
            (self.scope, str(user["id"]))).fetchone()["s"]
        bot_username = (settings.get("bot_username") or "").lstrip("@")
        methods = [{"id": m, "label": _scrub(label)}
                   for m, label in dns_sales.payment_methods(
                       settings, "dns", lang)]
        charge_methods = [{"id": m, "label": _scrub(label)}
                          for m, label in
                          dns_sales.payment_methods(
                              settings, "wallet", lang)]
        panel_methods = [{"id": m, "label": _scrub(label)}
                         for m, label in
                         dns_sales.payment_methods(
                             settings, "panel_wallet", lang)] \
            if self.scope == MAIN else []
        prior_paid = conn.execute(
            "SELECT 1 FROM sales_orders WHERE owner=? AND "
            "telegram_user_id=? AND status='approved' LIMIT 1",
            (self.scope, str(user["id"]))).fetchone()
        card_blocked = dns_sales.card_after_first_blocked(
            conn, settings, self.scope, user["id"])
        card_visible = dns_sales.payment_method_enabled(
            settings, "card") and not card_blocked
        profile_row = conn.execute(
            "SELECT * FROM sales_bot_users WHERE scope=? AND "
            "telegram_user_id=?", (self.scope, str(user["id"]))).fetchone()
        data = {
            "lang": lang,
            "brand": _scrub(settings.get("brand") or
                            ("RMD PANEL" if self.scope == MAIN
                             else ("Subscription shop"
                                   if lang == "en"
                                   else "فروشگاه اشتراک"))),
            "features": {name: dns_sales.feature_on(settings, name)
                         for name in ("rules", "trial", "referral",
                                      "wallet", "tickets", "miniapp",
                                      "support")},
            "education": _scrub_education(
                self.bot.education_items(settings, lang)),
            "ticket_departments": [_scrub(dept) for dept in
                                   list(cfg.get(
                                       "ticket_departments")
                                       or ["فروش"])],
            "cashback": {
                "card_percent": int(
                    cfg.get("card_cashback_percent") or 0)},
            "profile": {
                "telegram_user_id": str(user["id"]),
                "username": user["username"] or "",
                "referral_code": "ref_" + str(user["id"]),
                "subs": len(subs), "orders": len(orders),
                "invited": invited,
                "balance": dns_sales.wallet_balance(
                    conn, self.scope, user["id"]),
            },
            "server_online": self._server_online(conn),
            "rules_accepted": (not dns_sales.feature_on(
                settings, "rules")) or self.bot.rules_ok(
                conn, settings, user["id"], user["username"]),
            "rules": dns_sales.scrub_buyer_text(
                    dns_sales.rules_text(settings, lang)),
            "faq": dns_sales.scrub_buyer_text(
                dns_sales.faq_text(
                    settings, lang,
                    no_password=master.ip_register_no_password(
                        conn))),
            "welcome": dns_sales.scrub_buyer_text(
                dns_sales.welcome_text(settings, lang)),
            "support": dns_sales.scrub_buyer_text(
                settings.get("support") or ""),
            "offers": offers, "subs": subs, "orders": orders,
            "wallet": {
                "balance": dns_sales.wallet_balance(
                    conn, self.scope, user["id"]),
                "enabled": dns_sales.feature_on(settings, "wallet"),
                "min_charge": int(cfg.get("min_charge") or 1000),
                "max_charge": int(cfg.get("max_charge") or
                                  100000000),
                "charge_amounts": dns_sales.effective_charge_amounts(
                    cfg.get("charge_amounts"),
                    cfg.get("min_charge") or 1000,
                    cfg.get("max_charge")),
                "txs": wallet_txs,
            },
            "methods": methods, "charge_methods": charge_methods,
            "panel_methods": panel_methods,
            "card": {
                "number": dns_sales.grouped_card(
                    settings.get("card_number")),
                "holder": _scrub(
                    settings.get("card_holder") or ""),
            } if card_visible else None,
            "card_blocked_after_first": card_blocked,
            "trial_days": int(settings.get("trial_days") or 0)
            if dns_sales.kind_allowed(conn, self.scope, "dns")
            and dns_sales.feature_on(settings, "trial")
            and not self._trial_claimed(
                conn, self.scope, user["id"]) else 0,
            "referral": {
                "percent": int(settings.get("referral_percent") or 0)
                if dns_sales.feature_on(settings, "referral") else 0,
                "invited": invited, "earned": int(earned or 0),
                "link": ("https://t.me/%s?start=ref_%s" %
                         (bot_username, user["id"]))
                if bot_username and dns_sales.feature_on(
                    settings, "referral") else "",
            },
            "tickets": tickets,
            "appearance": _scrub_appearance(cfg.get("appearance")),
            "section_banners": {
                key: _safe_img(value) for key, value in
                (cfg.get("section_banners") or {}).items()
                if key in ("start", "buy", "wallet", "trust")
                and _safe_img(value)},
            "start_banner": _safe_img(
                dns_sales.section_banner(settings, "start")),
            "texts": {key: _scrub(dns_sales.custom_text(
                          settings, key, lang,
                          no_password=master
                          .ip_register_no_password(conn)))
                      for key in dns_sales.TEXT_CATALOG},
            "profile_layout": cfg.get("profile_layout") or {},
            "menu_layout": cfg.get("menu_layout") or {},
            "trust_channel": _scrub_trust(
                cfg.get("trust_channel") or {}
                if (cfg.get("trust_channel") or {}).get("enabled")
                and (cfg.get("trust_channel") or {}).get(
                    "show_button") else {}),
            "misc": cfg.get("misc") or {},
            "panel": self._panel_json(conn, user["id"]),
            "ip_register_no_password":
                master.ip_register_no_password(conn),
            "is_main": self.scope == MAIN,
        }
        conn.commit()
        return data

    # -- actions ---------------------------------------------------------
    def _gate(self, conn, settings, user):
        if self.bot.is_blocked(conn, user["id"], user["username"]) \
                and not self.bot.is_admin(
                    settings, user["id"], conn):
            raise MiniAppError("دسترسی شما محدود شده است.", 403)
        if dns_sales.feature_on(settings, "rules") and \
                not self.bot.rules_ok(conn, settings, user["id"],
                                      user["username"]):
            raise MiniAppError("اول قوانین را قبول کنید.", 403)

    def _join_gate(self, conn, settings, user):
        if self.bot.is_admin(settings, user["id"], conn):
            return
        missing, unverifiable = self.bot.join_check(
            settings, settings["token"], user["id"])
        if missing:
            raise MiniAppError(
                "برای خرید اول در کانال‌های ربات عضو شوید: " +
                "، ".join(c.get("title") or c.get("chat")
                          for c in missing) +
                "؛ بعد از عضویت دوباره تلاش کنید.", 403)
        # Unverifiable (bot not admin / wrong id / API error) is
        # the shop's misconfiguration: never lock the buyer out
        # of the mini-app for it. The bot gate explains the
        # reason; the panel validation fixes the setting.

    def _pay(self, conn, settings, user, kind, amount, method,
             create, discount_code="", discount_off=0):
        lang = getattr(self, "lang", "fa")
        """Create + settle one order.

        create(method, wallet_amount) -> order row; wallet_amount
        is the full price for a wallet order, None for a split
        order (create_order deducts min(balance, price) itself),
        and 0 otherwise. Split methods are 'split:card' and
        'split:gateway:<id>': wallet share deducted at creation,
        card/gateway collects only the external share. Split is
        never offered for a wallet/panel-wallet charge.
        """
        split = dns_sales.is_split_method(method)
        base = dns_sales.split_base_method(method)
        if split:
            if kind in ("wallet", "panel_wallet") or (
                    base != "card" and
                    not base.startswith("gateway:")):
                raise MiniAppError(
                    dns_sales.method_disabled_text(lang))
            if not dns_sales.payment_method_enabled(
                    settings, base, kind) or not \
                    dns_sales.payment_method_enabled(
                        settings, "wallet", kind):
                raise MiniAppError(
                    dns_sales.method_disabled_text(lang))
            balance = dns_sales.wallet_balance(
                conn, self.scope, user["id"])
            if not 0 < balance < amount:
                raise MiniAppError(
                    "پرداخت ترکیبی وقتی ممکن است که موجودی کیف "
                    "پول بیشتر از صفر و کمتر از مبلغ سفارش باشد.")
        elif not dns_sales.payment_method_enabled(
                settings, method, kind):
            raise MiniAppError(dns_sales.method_disabled_text(lang))

        def make(m, wallet_amount=0):
            # Order creation reserves the discount use and any
            # wallet share atomically; a code that filled up
            # since the price was shown is a buyer-facing error,
            # not a 500.
            try:
                return create(m, wallet_amount)
            except dns_sales.ProvisionError as exc:
                conn.rollback()
                raise MiniAppError(str(exc))
        if method == "wallet":
            if not dns_sales.feature_on(settings, "wallet"):
                raise MiniAppError("کیف پول فعلاً غیرفعال است.")
            if kind in ("wallet", "panel_wallet"):
                raise MiniAppError("شارژ از خود کیف پول ممکن نیست.")
            if dns_sales.wallet_balance(
                    conn, self.scope, user["id"]) < amount:
                raise MiniAppError("موجودی کیف پول کافی نیست.")
            order = make("wallet", amount)
            try:
                order, delivery = dns_sales.approve_order(
                    self.app, conn, order["id"], "wallet", lang=lang)
            except dns_sales.ProvisionError as exc:
                conn.rollback()
                raise MiniAppError(
                    "تحویل انجام نشد و مبلغ برگشت: %s" % exc)
            dns_sales.claim_order_delivery(
                conn, order["id"], self.app.now())
            self._idem_checkpoint(conn, {
                "status": "approved",
                "order_code": dns_sales.order_code(order["id"]),
                "message": "✅ پرداخت و تحویل انجام شد.",
                "delivery": _plain(delivery)})
            conn.commit()
            dns_sales.post_trust_purchase(self.app, conn, order)
            self.bot.notify_admin_order(
                conn, settings, settings["token"], order)
            return {"status": "approved",
                    "order_code": dns_sales.order_code(order["id"]),
                    "message": "✅ پرداخت و تحویل انجام شد.",
                    "delivery": _plain(delivery)}
        if base == "card":
            cfg = settings.get("config") or {}
            if cfg.get("card_show_after_first"):
                prior = conn.execute(
                    "SELECT 1 FROM sales_orders WHERE owner=? AND "
                    "telegram_user_id=? AND status='approved' "
                    "LIMIT 1", (self.scope, str(user["id"]))).fetchone()
                if not prior:
                    others = [m for m, _l in
                              dns_sales.payment_methods(
                                  settings, kind)
                              if m != "card" and (
                                  m != "wallet" or
                                  dns_sales.wallet_balance(
                                      conn, self.scope,
                                      user["id"]) >= amount > 0)]
                    raise MiniAppError(
                        dns_sales.card_after_first_text(
                            lang, has_other=bool(others)))
            order = make(method, None if split else 0)
            self._idem_checkpoint(conn, {
                "status": "pending",
                "order_code": dns_sales.order_code(order["id"]),
                "message": "🧾 رسید ثبت شد و در انتظار تأیید "
                           "مدیر است.",
                "wallet_amount":
                    dns_sales.order_wallet_amount(order),
                "external_amount":
                    dns_sales.order_external_amount(order)})
            conn.commit()
            notified = self.bot.notify_admin_order(
                conn, settings, settings["token"], order)
            shares = {
                "wallet_amount":
                    dns_sales.order_wallet_amount(order),
                "external_amount":
                    dns_sales.order_external_amount(order)}
            if (settings.get("config") or {}).get(
                    "card_review_mode") == "none":
                dns_sales.process_auto_receipts(self.app, conn)
                fresh = dns_sales.get_order(conn, order["id"])
                if fresh is not None and fresh["status"] == "approved":
                    return dict(
                        {"status": "approved",
                         "order_code": dns_sales.order_code(
                             order["id"]),
                         "message":
                             _receipt_approved_message(fresh)},
                        **shares)
            split_line = dns_sales.order_split_text(order, lang)
            return dict(
                {"status": "pending",
                 "order_code": dns_sales.order_code(order["id"]),
                 "message": (
                     "🧾 رسید ثبت شد و در انتظار تأیید مدیر است."
                     if notified else
                     "🧾 رسید در پنل مدیر ثبت شد، ولی اعلان "
                     "تلگرام مدیر ارسال نشد؛ اگر تأیید طول کشید "
                     "به پشتیبانی پیام دهید و کد سفارش را بگویید.")
                 + (("\n" + split_line)
                    if split_line else "")}, **shares)
        if base.startswith("gateway:"):
            gateway_id = base.split(":", 1)[1]
            import gateways as gw
            order = make(method, None if split else 0)
            self._idem_checkpoint(conn, {
                "status": "pending",
                "order_id": order["id"],
                "order_code": dns_sales.order_code(order["id"]),
                "message": "سفارش ساخته شد؛ وضعیت پرداخت را در "
                           "سفارش‌ها ببینید.",
                "wallet_amount":
                    dns_sales.order_wallet_amount(order),
                "external_amount":
                    dns_sales.order_external_amount(order)})
            conn.commit()
            external = dns_sales.order_external_amount(order)
            callback = dns_sales.gateway_callback_url(
                self.app, conn, self.scope, gateway_id, order["id"])
            config = (settings.get("gateways") or {}).get(
                gateway_id) or {}
            gateway_rate = gw.configured_rate(gateway_id, config)
            try:
                result = gw.create_payment(
                    gateway_id, config, external, order["id"],
                    callback, http=self.app.gateway_http())
                url, ref = result[0], result[1]
                note = result[2] if len(result) > 2 else ""
            except Exception:
                # Reject through reject_order so a reserved
                # discount use and a split wallet share are
                # released (custom gateways take this same path;
                # nothing gateway-specific changes).
                dns_sales.reject_order(
                    conn, order["id"], "gateway",
                    now=self.app.now())
                self._idem_uncheckpoint(conn)
                conn.commit()
                raise MiniAppError("ساخت لینک پرداخت ناموفق بود؛ "
                                   "روش دیگری را انتخاب کنید.")
            cur = conn.execute(
                "UPDATE sales_orders SET gateway_ref=?,"
                "gateway_rate=?,updated_at=? "
                "WHERE id=? AND status IN "
                "('pending','awaiting_payment')",
                (ref, gateway_rate, self.app.now(), order["id"]))
            if cur.rowcount != 1:
                # Rejected/cancelled/approved while the link
                # was being minted: never hand out a live
                # payment link for a dead order.
                conn.rollback()
                raise MiniAppError(
                    "وضعیت سفارش عوض شده است؛ صفحه را تازه کنید.")
            split_line = dns_sales.order_split_text(order, lang)
            response = {"status": "pending",
                    "order_id": order["id"],
                    "order_code": dns_sales.order_code(order["id"]),
                    "payment_url": url, "note": _plain(note),
                    "wallet_amount":
                        dns_sales.order_wallet_amount(order),
                    "external_amount": external,
                    "message": "برای پرداخت روی دکمه پرداخت بزنید؛ "
                               "بعد از پرداخت موفق تحویل خودکار "
                               "انجام می‌شود." +
                               (("\n" + split_line)
                                if split_line else "")}
            # Register the minted link in the per-order claim
            # (encrypted, short-lived) in the same commit, so
            # an idempotent retry / continue-payment reuses
            # THIS link instead of minting a second one. A
            # live claim from a concurrent recovery wins.
            try:
                ensure_tables(conn)
                conn.execute(
                    "INSERT INTO miniapp_payment_link_claims"
                    "(order_id,scope,telegram_user_id,"
                    "claim_token,state,payment_url_enc,"
                    "response_json,created_at,expires_at) "
                    "VALUES(?,?,?,?, 'done',?,?,?,?)",
                    (order["id"], self.scope, str(user["id"]),
                     secrets.token_urlsafe(18),
                     master.encrypt_secret(self.app, url),
                     json.dumps(_idem_stored_response(response),
                                ensure_ascii=False),
                     self.app.now(),
                     self.app.now()
                     + CONTINUE_PAYMENT_LINK_TTL))
            except Exception:
                pass
            conn.commit()
            return response
        raise MiniAppError("روش پرداخت معتبر نیست.")

    def _amount_off(self, conn, settings, user, offer, code):
        base = dns_sales.offer_price(conn, offer)
        off, used = 0, ""
        if code:
            if not dns_sales.code_attempt_allowed(
                    conn, self.scope, user["id"], "discount",
                    now=self.app.now()):
                raise MiniAppError(
                    "تلاش برای کد تخفیف زیاد شده؛ کمی بعد "
                    "دوباره تلاش کنید.", 429)
            discount = dns_sales.find_discount(
                conn, self.scope, code, now=self.app.now())
            if discount is None:
                dns_sales.record_code_failure(
                    conn, self.scope, user["id"], "discount",
                    now=self.app.now())
                # Persist the failed attempt: the caller's
                # rollback must not erase the rate limit.
                conn.commit()
                raise MiniAppError("کد تخفیف معتبر نیست.")
            off = dns_sales.discount_amount(discount, base)
            used = discount["code"]
        camp = dns_sales.campaign_off(settings, base,
                                      now=self.app.now())
        # Round 81: on a tie the campaign wins, so the
        # buyer's coupon is not consumed for the same discount.
        if camp >= off and camp > 0:
            off, used = camp, ""
        first = dns_sales.first_buy_off(conn, settings,
                                        user["id"], base)
        # Round 82: tie goes to first-buy, coupon not consumed.
        if first >= off and first > 0:
            off, used = first, dns_sales.FIRST_BUY_CODE
        # Round 85: PAYG panel discount floor (bot parity).
        off, used = dns_sales.cap_panel_discount(
            conn, offer, base, off, used)
        return max(0, base - off), off, used

    def action(self, conn, req, user, name, body):
        settings = self.settings(conn)
        self.settings_cache = settings
        self.lang = dns_sales.buyer_lang(
            conn, self.scope, user["id"])
        body = body if isinstance(body, dict) else {}
        if self.bot.is_blocked(conn, user["id"],
                               user["username"]) \
                and not self.bot.is_admin(
                    settings, user["id"], conn):
            raise MiniAppError("دسترسی شما محدود شده است.", 403)
        if name == "rules/accept":
            self.bot.accept_rules(conn, settings, user["id"],
                                  user["username"])
            conn.commit()
            return {"message": "✅ قوانین قبول شد."}
        self._gate(conn, settings, user)
        idem = str(body.get("idempotency_key") or "")[:80]
        if name not in IDEMPOTENT_ACTIONS:
            return self._action(conn, settings, req, user, name,
                                body)
        if not idem:
            # Money/ticket actions never run unkeyed: a lost
            # response retry would otherwise execute twice.
            raise MiniAppError(
                "کلید تکرار درخواست لازم است؛ مینی‌اپ را "
                "دوباره باز کنید.")
        fingerprint = self._idem_fingerprint(name, body)
        # Claim the key before executing: a concurrent duplicate
        # waits inside _idem_reserve and replays this result.
        cached, claim_token = self._idem_reserve(
            conn, user["id"], idem, name, fingerprint)
        if cached is not None:
            incomplete = bool(
                cached.pop("_idem_incomplete", False)) \
                if isinstance(cached, dict) else False
            _base = dns_sales.split_base_method(
                str(body.get("method") or ""))
            if isinstance(cached, dict) and \
                    _base.startswith("gateway:") and \
                    not cached.get("payment_url") and \
                    (incomplete or
                     cached.get("status") == "pending"):
                # Checkpoint without a link (owner crashed /
                # timed out mid-mint, or a legacy link-less
                # checkpoint): recover the link for the SAME
                # order via continue-payment -- never a second
                # order, never a second split wallet deduction,
                # and never a link-less "success".
                order_id = str(cached.get("order_id") or "")
                if not order_id:
                    code = str(cached.get("order_code") or "")
                    suffix = code[4:] if code.startswith(
                        "ORD-") else ""
                    if suffix:
                        rows = conn.execute(
                            "SELECT id FROM sales_orders WHERE "
                            "owner=? AND telegram_user_id=? AND "
                            "payment_method=? AND "
                            "upper(substr(id,1,8))=? "
                            "ORDER BY created_at DESC LIMIT 2",
                            (self.scope, str(user["id"]),
                             str(body.get("method") or ""),
                             suffix.upper())).fetchall()
                        if len(rows) == 1:
                            order_id = rows[0]["id"]
                if order_id:
                    order = dns_sales.get_order(conn, order_id)
                    if order is not None and \
                            order["status"] == "approved":
                        return {
                            "status": "approved",
                            "order_id": order_id,
                            "order_code":
                                dns_sales.order_code(order_id),
                            "message":
                                "✅ پرداخت و تحویل انجام شد."}
                    try:
                        recovered = self._action(
                            conn, settings, req, user,
                            "orders/continue-payment",
                            {"order_id": order_id})
                    except MiniAppError:
                        conn.rollback()
                        raise MiniAppError(
                            "لینک پرداخت این سفارش ساخته نشد؛ "
                            "سفارش شما سر جایش است، از بخش "
                            "سفارش‌ها «ادامه پرداخت» را بزنید.",
                            409)
                    merged = dict(cached, **recovered)
                    for _k in ("wallet_amount",
                               "external_amount"):
                        if _k in cached and _k not in recovered:
                            merged[_k] = cached[_k]
                    self._idem_store_recovered(
                        conn, user["id"], idem, merged)
                    return merged
                if incomplete:
                    raise MiniAppError(
                        "درخواست قبلی هنوز در حال انجام است؛ "
                        "کمی بعد دوباره تلاش کنید.", 409)
            if name == "orders/continue-payment" and \
                    isinstance(cached, dict) and \
                    not cached.get("payment_url"):
                # The stored replay strips the one-time link;
                # a concurrent duplicate still gets the SAME
                # link from the per-order claim (encrypted,
                # short-lived), never a second minted link.
                ensure_tables(conn)
                row = conn.execute(
                    "SELECT * FROM miniapp_payment_link_claims "
                    "WHERE order_id=? AND scope=? AND "
                    "telegram_user_id=? AND state='done' AND "
                    "expires_at>?",
                    (str(body.get("order_id") or ""), self.scope,
                     str(user["id"]), self.app.now())).fetchone()
                if row is not None:
                    url = master.decrypt_secret(
                        self.app, row["payment_url_enc"])
                    if url:
                        cached = dict(cached, payment_url=url)
            if incomplete and isinstance(cached, dict) and \
                    not cached.get("payment_url") and \
                    name == "orders/continue-payment":
                # Owner died after checkpointing continue-
                # payment: mint/reuse the link for the same
                # order instead of a link-less success.
                recovered = self._action(
                    conn, settings, req, user,
                    "orders/continue-payment",
                    {"order_id": str(body.get("order_id")
                                     or "")})
                merged = dict(cached, **recovered)
                self._idem_store_recovered(
                    conn, user["id"], idem, merged)
                return merged
            return cached
        stop = threading.Event()
        heartbeat = threading.Thread(
            target=self._idem_heartbeat,
            args=(user["id"], idem, claim_token, stop),
            daemon=True)
        heartbeat.start()
        self._idem_ctx = (user["id"], idem, claim_token)
        try:
            result = self._action(conn, settings, req, user, name,
                                  body)
        except BaseException:
            stop.set()
            self._idem_ctx = None
            conn.rollback()
            self._idem_release(conn, user["id"], idem,
                               claim_token)
            raise
        stop.set()
        self._idem_ctx = None
        self._idem_complete(conn, user["id"], idem, result,
                            claim_token)
        return result

    def _action(self, conn, settings, req, user, name, body):
        uid = user["id"]
        if name == "buy/quote":
            # Exact payable amount (code/campaign/first-buy)
            # so the sheet quotes the card/split shares the
            # server will actually charge, never the list price.
            offer = dns_sales.get_offer(
                conn, body.get("offer_id", ""))
            # Round 58: panel products quote too. The sheet
            # showed the discount box for panel/buy but quote
            # only ran for DNS buy, so the card instructions
            # told the buyer the full amount while panel/buy
            # charged the discounted total (overpay/mismatch).
            _kind = offer["kind"] if offer is not None else ""
            if offer is None or _kind not in ("dns", "reseller") \
                    or (_kind == "reseller" and (
                        self.scope != MAIN
                        or offer["owner"] != MAIN)) \
                    or not dns_sales.offer_sellable(
                        conn, self.scope, offer,
                        now=self.app.now()):
                raise MiniAppError("این پلن فعال نیست.", 404)
            amount, off, _code = self._amount_off(
                conn, settings, user, offer,
                str(body.get("discount_code") or "").strip())
            conn.commit()
            return {"amount": amount, "off": off,
                    "base": dns_sales.offer_price(conn, offer),
                    "balance": dns_sales.wallet_balance(
                        conn, self.scope, uid)}
        if name == "buy":
            self._join_gate(conn, settings, user)
            offer = dns_sales.get_offer(conn, body.get("offer_id", ""))
            if offer is None or offer["kind"] != "dns" or \
                    not dns_sales.offer_sellable(
                        conn, self.scope, offer,
                        now=self.app.now()):
                raise MiniAppError("این پلن فعال نیست.", 404)
            renew_id = str(body.get("renew_user_id") or "")
            if renew_id:
                sub = master.get_node_user(conn, renew_id)
                owner = "" if self.scope == MAIN else self.scope
                if sub is None or str(sub["telegram_user_id"]) != \
                        str(uid) or (sub["reseller_id"] or "") != owner:
                    raise MiniAppError("اشتراک پیدا نشد.", 404)
            amount, off, code = self._amount_off(
                conn, settings, user, offer,
                str(body.get("discount_code") or "").strip())
            method = str(body.get("method") or "")
            receipt = str(body.get("receipt_text") or "").strip()
            if method in ("card", "split:card") and \
                    len(receipt) < 4:
                raise MiniAppError("رسید کارت‌به‌کارت را به‌صورت "
                                   "متن وارد کنید.")
            pending_limit = int((settings.get("config") or {}).get(
                "pending_limit") or 0)
            if pending_limit and not self.bot.is_admin(
                    settings, uid, conn):
                pending = conn.execute(
                    "SELECT COUNT(*) AS c FROM sales_orders WHERE "
                    "owner=? AND telegram_user_id=? AND "
                    "status IN ('pending','awaiting_payment')",
                    (self.scope, str(uid))
                ).fetchone()["c"]
                if pending >= pending_limit:
                    raise MiniAppError(
                        "سفارش در انتظار شما زیاد است.")
            return self._pay(
                conn, settings, user, "dns", amount, method,
                lambda m, w=0: dns_sales.create_order(
                    conn, self.scope, offer, uid, user["username"],
                    receipt_text=receipt if m in (
                        "card", "split:card") else "",
                    receipt_kind="text" if m in (
                        "card", "split:card") else "",
                    renew_user_id=renew_id, now=self.app.now(),
                    price=amount, payment_method=m,
                    wallet_amount=w,
                    discount_code=code, discount_off=off))
        if name == "wallet/charge":
            self._join_gate(conn, settings, user)
            cfg = settings.get("config") or {}
            if not dns_sales.feature_on(settings, "wallet"):
                raise MiniAppError("کیف پول فعلاً غیرفعال است.")
            amount = _amount(body.get("amount"))
            if amount < int(cfg.get("min_charge") or 1000) or \
                    amount > int(cfg.get("max_charge") or 100000000):
                raise MiniAppError("مبلغ شارژ در بازه مجاز نیست.")
            method = str(body.get("method") or "")
            receipt = str(body.get("receipt_image") or "").strip()
            if method == "card" and not \
                    dns_sales.validate_image_data(receipt):
                raise MiniAppError(
                    "📷 فقط عکس رسید قبول می‌شود؛ عکس رسید را "
                    "انتخاب کنید.")
            return self._pay(
                conn, settings, user, "wallet", amount, method,
                lambda m, w=0: dns_sales.create_wallet_order(
                    conn, self.scope, amount, uid, user["username"],
                    receipt_file_id=receipt if m == "card" else "",
                    receipt_kind="photo" if m == "card" else "",
                    payment_method=m, now=self.app.now()))
        if name == "gift":
            if not dns_sales.feature_on(settings, "wallet"):
                raise MiniAppError("کیف پول فعلاً غیرفعال است.")
            try:
                amount = dns_sales.redeem_gift_code(
                    conn, self.scope,
                    str(body.get("code") or "").strip(), uid,
                    now=self.app.now())
            except dns_sales.ProvisionError as exc:
                conn.rollback()
                raise MiniAppError(str(exc))
            result = {"message": "🎁 کد هدیه اعمال شد؛ %s به کیف پول "
                               "شما اضافه شد." %
                    dns_sales.fmt_price(amount, getattr(self, "lang", "fa"))}
            self._idem_checkpoint(conn, result)
            conn.commit()
            return result
        if name == "wallet/transfer":
            if not dns_sales.feature_on(settings, "wallet"):
                raise MiniAppError("کیف پول فعلاً غیرفعال است.")
            if body.get("confirm") is not True:
                raise MiniAppError("برای انتقال، تأیید لازم است.")
            target = str(body.get("target_id") or "").strip()
            amount = _amount(body.get("amount"))
            try:
                dns_sales.transfer_wallet(
                    conn, self.scope, uid, target, amount,
                    now=self.app.now())
            except dns_sales.ProvisionError as exc:
                conn.rollback()
                raise MiniAppError(str(exc))
            result = {"message": "✅ انتقال انجام شد؛ %s از کیف پول "
                               "شما کم شد." %
                    dns_sales.fmt_price(amount, getattr(self, "lang", "fa"))}
            self._idem_checkpoint(conn, result)
            conn.commit()
            return result
        if name == "trial":
            self._join_gate(conn, settings, user)
            days = int(settings.get("trial_days") or 0)
            if days <= 0 or not dns_sales.kind_allowed(
                    conn, self.scope, "dns") or not \
                    dns_sales.feature_on(settings, "trial"):
                raise MiniAppError("تست رایگان فعال نیست.", 404)
            claimed = conn.execute(
                "SELECT 1 FROM dns_trial_claims WHERE scope=? AND "
                "telegram_user_id=?", (self.scope, str(uid))).fetchone()
            if claimed:
                raise MiniAppError("تست رایگان قبلاً استفاده شده است.")
            try:
                sub = dns_sales.provision_dns(
                    self.app, conn, self.scope, None, uid,
                    user["username"], trial_days=days)
            except dns_sales.ProvisionError as exc:
                conn.rollback()
                raise MiniAppError("تست فعلاً ممکن نیست: %s" % exc)
            try:
                conn.execute(
                    "INSERT INTO dns_trial_claims(scope,"
                    "telegram_user_id,user_id,created_at) "
                    "VALUES(?,?,?,?)",
                    (self.scope, str(uid), sub["id"],
                     self.app.now()))
            except sqlite3.IntegrityError:
                # Round 52: concurrent claim (bot + miniapp or
                # two keys) -- rollback the provision and answer
                # controlled, never a raw 500.
                conn.rollback()
                raise MiniAppError(
                    "تست رایگان قبلاً استفاده شده است.")
            delivery = dns_sales.dns_delivery_text(
                self.app, conn, sub, self.scope,
                getattr(self, "lang", "fa"))
            result = {"message": "✅ تست رایگان فعال شد.",
                      "delivery": _plain(delivery)}
            self._idem_checkpoint(conn, result)
            conn.commit()
            return result
        if name == "ticket":
            # Idempotency is claimed centrally in action().
            if not dns_sales.feature_on(settings, "support") or \
                    not dns_sales.feature_on(settings, "tickets"):
                raise MiniAppError("پشتیبانی فعلاً غیرفعال است.", 404)
            text = str(body.get("text") or "").strip()
            if len(text) < 3:
                raise MiniAppError("متن تیکت را بنویسید.")
            targets = dns_sales.admin_ids(conn, settings)
            if not targets:
                raise MiniAppError("پشتیبانی فعلاً فعال نیست.", 404)
            departments = list((settings.get("config") or {}).get(
                "ticket_departments") or ["فروش"])
            department = str(body.get("department") or "").strip()
            if department not in departments:
                # Bootstrap shows scrubbed department names;
                # accept the scrubbed form of a configured
                # department and store the configured value.
                department = next(
                    (dept for dept in departments
                     if _scrub(dept) == department),
                    departments[0])
            try:
                ticket_id, created = \
                    dns_sales.create_support_ticket(
                        conn, self.scope, uid, user["username"],
                        text, department=department,
                        now=self.app.now())
            except dns_sales.ProvisionError as exc:
                conn.rollback()
                raise MiniAppError(str(exc))
            if not created:
                result = {"message": "🎫 تیکت شما قبلاً ثبت شده "
                                     "است؛ پاسخ در ربات می‌آید."}
                self._idem_checkpoint(conn, result)
                conn.commit()
                return result
            result = {"message": "🎫 تیکت شما ثبت شد؛ پاسخ در ربات "
                                 "می‌آید."}
            self._idem_checkpoint(conn, result)
            conn.commit()
            master.kick_webhook_delivery(self.app)
            head = "🎫 تیکت پشتیبانی [%s] از %s (<code>%s</code>)" % (
                esc(department),
                esc("@" + user["username"] if user["username"]
                    else "—"), esc(uid))
            markup = dns_sales.kb([dns_sales.btn(
                "✉️ پاسخ",
                "ds:adm:reply:%s:%s" % (uid, ticket_id))])
            # Notify best-effort with a short timeout: the ticket
            # is already saved, so a slow Telegram API must not
            # hang the request past the client's abort window
            # (that showed as "connection failed" on the phone).
            for admin_id in targets:
                try:
                    self.bot.api(settings["token"], "sendMessage",
                                 {"chat_id": admin_id,
                                  "text": head + "\n\n" +
                                  esc(text[:3000]),
                                  "parse_mode": "HTML",
                                  "reply_markup": markup},
                                 timeout=3)
                except Exception:
                    continue
            try:
                self.bot.report_event(
                    conn, settings, settings["token"], "ticket",
                    head + "\n\n" + esc(text[:3000]), timeout=3)
            except Exception:
                pass
            return result
        if name == "ticket/reply":
            # Round 49 parity: server mini-app buyers can
            # follow up on their ticket; host buyers could
            # only open a new one. Append to the ticket text
            # (host model is text+reply_text), reopen, and
            # notify admins like a fresh ticket.
            if not dns_sales.feature_on(settings, "support") or \
                    not dns_sales.feature_on(settings, "tickets"):
                raise MiniAppError("پشتیبانی فعلاً غیرفعال است.", 404)
            text = str(body.get("text") or "").strip()
            if len(text) < 3:
                raise MiniAppError("متن تیکت را بنویسید.")
            try:
                ticket_id = int(body.get("ticket_id") or 0)
            except (TypeError, ValueError):
                ticket_id = 0
            if not 0 < ticket_id < 2 ** 63:
                # Round 54: huge JSON int overflowed SQLite
                # binding -> raw 500.
                raise MiniAppError("تیکت پیدا نشد.", 404)
            row = conn.execute(
                "SELECT * FROM sales_tickets WHERE id=? AND "
                "scope=? AND telegram_user_id=?",
                (ticket_id, self.scope, str(uid))).fetchone()
            if row is None or row["status"] == "closed":
                raise MiniAppError("تیکت پیدا نشد.", 404)
            merged = ((row["text"] or "") +
                      "\n— پاسخ خریدار:\n" + text[:2000])
            if len(merged) > 12000:
                raise MiniAppError(
                    "این تیکت خیلی طولانی شده؛ تیکت تازه بزنید.")
            conn.execute(
                "UPDATE sales_tickets SET text=?, status='open' "
                "WHERE id=?", (merged, ticket_id))
            result = {"message": "🎫 پاسخ شما ثبت شد."}
            self._idem_checkpoint(conn, result)
            conn.commit()
            markup = dns_sales.kb([dns_sales.btn(
                "✉️ پاسخ",
                "ds:adm:reply:%s:%s" % (uid, ticket_id))])
            for admin_id in dns_sales.admin_ids(conn, settings):
                try:
                    self.bot.api(
                        settings["token"], "sendMessage",
                        {"chat_id": admin_id,
                         "text": "🎫 پاسخ خریدار به تیکت:\n\n" +
                         esc(text[:3000]),
                         "parse_mode": "HTML",
                         "reply_markup": markup}, timeout=3)
                except Exception:
                    continue
            return result
        if name == "orders/continue-payment":
            # Minting is serialized per order (claim table) on
            # top of the idempotency key: concurrent requests
            # -- same key, different keys, different processes
            # -- get the SAME link instead of two live gateway
            # links. A fresh mint only happens after the short
            # reuse window; the message never claims an older
            # link is invalid at the gateway (it may still be
            # payable there, it just no longer matches the
            # order ref), it tells the buyer to pay only the
            # latest link.
            order = dns_sales.get_order(conn, body.get("order_id", ""))
            if order is None or order["owner"] != self.scope or \
                    str(order["telegram_user_id"]) != str(uid):
                raise MiniAppError("سفارش پیدا نشد.", 404)
            base = dns_sales.split_base_method(
                order["payment_method"])
            if order["status"] not in ("pending",
                                       "awaiting_payment") or \
                    not base.startswith("gateway:"):
                raise MiniAppError(
                    "این سفارش قابل ادامه پرداخت نیست.")
            if int(order["created_at"] or 0) <= \
                    self.app.now() - \
                    dns_sales.GATEWAY_ORDER_TTL:
                # Round 85: the order lifetime cap. Minting a
                # fresh link past the TTL promised a product
                # the expiry sweep was about to reject (the
                # payment would land as wallet credit, the
                # discount/stock already released). Expire it
                # now, releasing reservations exactly once.
                dns_sales.release_expired_discount_reservations(
                    conn, now=self.app.now())
                conn.commit()
                raise MiniAppError(
                    "مهلت پرداخت این سفارش تمام شده و سفارش "
                    "منقضی شد؛ دوباره خرید کنید.")
            gateway_id = base.split(":", 1)[1]
            kind = order["kind"] if order["kind"] in (
                "dns", "wallet", "panel_wallet") else "dns"
            if not dns_sales.payment_method_enabled(
                    settings, base, kind):
                raise MiniAppError(
                    dns_sales.method_disabled_text(lang))
            external = dns_sales.order_external_amount(order)
            if external <= 0:
                raise MiniAppError(
                    "مبلغ پرداخت آنلاین این سفارش صفر است.")
            ensure_tables(conn)
            if conn.in_transaction:
                conn.commit()
            claim_token = secrets.token_urlsafe(18)
            deadline = time.monotonic() + IDEM_WAIT_SECONDS
            while True:
                now = self.app.now()
                row = conn.execute(
                    "SELECT * FROM miniapp_payment_link_claims "
                    "WHERE order_id=?", (order["id"],)).fetchone()
                if row is not None and (
                        row["scope"] != self.scope or
                        str(row["telegram_user_id"]) != str(uid)):
                    raise MiniAppError("سفارش پیدا نشد.", 404)
                if row is not None and row["state"] == "done" \
                        and int(row["expires_at"]) > now:
                    url = master.decrypt_secret(
                        self.app, row["payment_url_enc"])
                    if url:
                        fresh = dns_sales.get_order(
                            conn, order["id"])
                        if fresh is None or fresh["status"] \
                                not in ("pending",
                                        "awaiting_payment"):
                            raise MiniAppError(
                                "وضعیت سفارش عوض شده است؛ "
                                "صفحه را تازه کنید.")
                        if fresh["status"] == "awaiting_payment":
                            # Round 86: a legacy awaiting_payment
                            # order paid through this link must
                            # be deliverable -- normalize it to
                            # pending atomically (the callback /
                            # approve / reject paths only settle
                            # pending orders).
                            conn.execute(
                                "UPDATE sales_orders SET "
                                "status='pending',updated_at=? "
                                "WHERE id=? AND "
                                "status='awaiting_payment'",
                                (self.app.now(), order["id"]))
                            fresh = dns_sales.get_order(
                                conn, order["id"])
                            if fresh is None or \
                                    fresh["status"] != "pending":
                                conn.rollback()
                                raise MiniAppError(
                                    "وضعیت سفارش عوض شده است؛ "
                                    "صفحه را تازه کنید.")
                        try:
                            cached = json.loads(
                                row["response_json"] or "{}")
                        except ValueError:
                            cached = {}
                        if not isinstance(cached, dict):
                            cached = {}
                        cached.update({
                            "status": fresh["status"],
                            "order_code": dns_sales.order_code(
                                order["id"]),
                            "payment_url": url,
                            "external_amount": external,
                            "message": "لینک پرداخت آماده است؛ "
                                       "فقط همین لینک را "
                                       "پرداخت کنید."})
                        self._idem_checkpoint(conn, cached)
                        conn.commit()
                        return cached
                if row is not None and row["state"] == "pending" \
                        and now - int(row["created_at"]) < \
                        IDEM_PENDING_TTL:
                    if time.monotonic() >= deadline:
                        raise MiniAppError(
                            "درخواست قبلی هنوز در حال انجام "
                            "است؛ کمی بعد دوباره تلاش کنید.", 409)
                    time.sleep(0.05)
                    continue
                # No claim, an expired done claim, or an
                # abandoned pending claim: take it atomically.
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    row = conn.execute(
                        "SELECT * FROM "
                        "miniapp_payment_link_claims "
                        "WHERE order_id=?",
                        (order["id"],)).fetchone()
                    now = self.app.now()
                    if row is not None and not (
                            (row["state"] == "done" and
                             int(row["expires_at"]) <= now) or
                            (row["state"] == "pending" and
                             now - int(row["created_at"]) >=
                             IDEM_PENDING_TTL)):
                        conn.rollback()
                        continue
                    conn.execute(
                        "DELETE FROM miniapp_payment_link_claims "
                        "WHERE order_id=?", (order["id"],))
                    conn.execute(
                        "INSERT INTO miniapp_payment_link_claims"
                        "(order_id,scope,telegram_user_id,"
                        "claim_token,state,created_at,expires_at) "
                        "VALUES(?,?,?,?, 'pending',?,0)",
                        (order["id"], self.scope, str(uid),
                         claim_token, now))
                    conn.commit()
                    break
                except Exception:
                    if conn.in_transaction:
                        conn.rollback()
                    if time.monotonic() >= deadline:
                        raise MiniAppError(
                            "درخواست قبلی هنوز در حال انجام "
                            "است؛ کمی بعد دوباره تلاش کنید.", 409)
                    time.sleep(0.05)
                    continue

            def _release_claim():
                conn.execute(
                    "DELETE FROM miniapp_payment_link_claims "
                    "WHERE order_id=? AND claim_token=?",
                    (order["id"], claim_token))
                conn.commit()
            import gateways as gw
            callback = dns_sales.gateway_callback_url(
                self.app, conn, self.scope, gateway_id, order["id"])
            config = (settings.get("gateways") or {}).get(
                gateway_id) or {}
            gateway_rate = gw.configured_rate(gateway_id, config)
            try:
                result = gw.create_payment(
                    gateway_id, config, external, order["id"],
                    callback, http=self.app.gateway_http())
                url, ref = result[0], result[1]
                note = result[2] if len(result) > 2 else ""
            except Exception:
                _release_claim()
                raise MiniAppError(
                    "ساخت لینک پرداخت ناموفق بود؛ سفارش شما "
                    "سر جایش است، کمی بعد دوباره «ادامه پرداخت» "
                    "را بزنید.")
            # Round 86: normalize a legacy awaiting_payment
            # order to pending in the same atomic UPDATE that
            # stores the fresh gateway ref, so a successful
            # callback can actually deliver it (it only
            # settles pending orders). The response status
            # below is then the real stored status.
            cur = conn.execute(
                "UPDATE sales_orders SET status='pending',"
                "gateway_ref=?,"
                "gateway_rate=?,updated_at=? WHERE id=? "
                "AND status IN ('pending','awaiting_payment')",
                (ref, gateway_rate, self.app.now(), order["id"]))
            if cur.rowcount != 1:
                conn.rollback()
                _release_claim()
                raise MiniAppError(
                    "وضعیت سفارش عوض شده است؛ صفحه را تازه کنید.")
            response = {
                "status": "pending",
                "order_code": dns_sales.order_code(order["id"]),
                "payment_url": url, "note": _plain(note),
                "external_amount": external,
                "message": "لینک پرداخت تازه ساخته شد؛ فقط "
                           "همین لینک را پرداخت کنید و لینک‌های "
                           "قبلی را پرداخت نکنید."}
            self._idem_checkpoint(conn, response)
            conn.execute(
                "UPDATE miniapp_payment_link_claims SET "
                "state='done',payment_url_enc=?,"
                "response_json=?,expires_at=? WHERE order_id=? "
                "AND claim_token=?",
                (master.encrypt_secret(self.app, url),
                 json.dumps(_idem_stored_response(response),
                            ensure_ascii=False),
                 self.app.now() + CONTINUE_PAYMENT_LINK_TTL,
                 order["id"], claim_token))
            conn.commit()
            return response
        if name == "orders/resend":
            order = dns_sales.get_order(conn, body.get("order_id", ""))
            receipt = str(body.get("receipt_text") or "").strip()
            if order is None or order["owner"] != self.scope or \
                    str(order["telegram_user_id"]) != str(uid):
                raise MiniAppError("سفارش پیدا نشد.", 404)
            if order["kind"] in ("wallet", "panel_wallet"):
                raise MiniAppError(
                    "📷 فقط عکس رسید قبول می‌شود؛ از ربات عکس "
                    "رسید را بفرستید.")
            if dns_sales.split_base_method(
                    order["payment_method"]) != "card":
                raise MiniAppError(
                    "این سفارش کارت‌به‌کارت نیست و رسید جدید "
                    "نمی‌گیرد.")
            if len(receipt) < 4 or not dns_sales.resubmit_receipt(
                    conn, order["id"], uid, "", "text", receipt,
                    now=self.app.now()):
                raise MiniAppError("این سفارش قابل ارسال مجدد نیست.")
            self._idem_checkpoint(conn, {
                "status": "pending",
                "order_code": dns_sales.order_code(order["id"]),
                "message": "🧾 رسید جدید ثبت شد."})
            conn.commit()
            self.bot.notify_admin_order(
                conn, settings, settings["token"],
                dns_sales.get_order(conn, order["id"]))
            # Parity with the bot receipt flow: in "none" review
            # mode a resubmitted receipt is approved immediately,
            # exactly like a first receipt. In "auto" mode the
            # timer runs from receipt_submitted_at (just reset by
            # resubmit_receipt), so it is not approved early.
            if (settings.get("config") or {}).get(
                    "card_review_mode") == "none":
                dns_sales.process_auto_receipts(self.app, conn)
                fresh = dns_sales.get_order(conn, order["id"])
                if fresh is not None and \
                        fresh["status"] == "approved":
                    return {"status": "approved",
                            "order_code": dns_sales.order_code(
                                order["id"]),
                            "message":
                                _receipt_approved_message(fresh)}
            return {"status": "pending",
                    "order_code": dns_sales.order_code(order["id"]),
                    "message": "🧾 رسید جدید ثبت شد."}
        if name in ("sub/register-ip",
                    "sub/auto-renew"):
            sub = master.get_node_user(conn, body.get("sub_id", ""))
            owner = "" if self.scope == MAIN else self.scope
            if sub is None or str(sub["telegram_user_id"]) != \
                    str(uid) or (sub["reseller_id"] or "") != owner:
                raise MiniAppError("اشتراک پیدا نشد.", 404)
            if name == "sub/auto-renew":
                if body.get("enabled") and not sub["expires_at"]:
                    raise MiniAppError(
                        "اشتراک مادام‌العمر تمدید خودکار ندارد.")
                if body.get("enabled"):
                    # Consent is to a specific amount: it is
                    # stored as the ceiling, and a later price
                    # rise stops auto-renew instead of charging
                    # more. Unknown price = cannot enable.
                    price = self._auto_renew_price(conn, sub)
                    if price is None:
                        raise MiniAppError(
                            "مبلغ تمدید خودکار مشخص نیست و "
                            "فعلاً نمی‌شود روشنش کرد.")
                    if _amount(body.get(
                            "confirm_amount")) != price:
                        raise MiniAppError(
                            "مبلغ تمدید خودکار را تأیید کنید.")
                    dns_sales.set_auto_renew(
                        conn, sub, True, self.app.now())
                else:
                    dns_sales.set_auto_renew(
                        conn, sub, False, self.app.now())
                result = {"message": "✅ تمدید خودکار %s شد." % (
                    "روشن" if body.get("enabled") else "خاموش")}
                self._idem_checkpoint(conn, result)
                conn.commit()
                return result
            password = str(body.get("password") or "")
            expected = sub["reg_password_hash"] or ""
            no_password = master.ip_register_no_password(conn)
            if not no_password:
                if not expected:
                    raise MiniAppError(
                        "برای این اشتراک هنوز رمز ثبت IP ساخته نشده "
                        "است؛ رمز را از فروشنده بگیرید. نیازی به ساخت "
                        "دوبارهٔ اشتراک نیست.", 403)
                if not password:
                    raise MiniAppError(
                        "رمز ثبت IP را که از فروشنده گرفته‌اید وارد "
                        "کنید.", 403)
                if not hmac.compare_digest(
                        master.node_secret_hash(password), expected):
                    raise MiniAppError("رمز ثبت IP اشتباه است.", 403)
            if master.user_status_key(sub, self.app.now()) != "active":
                raise MiniAppError("این اشتراک فعال نیست.")
            manual_ip = master.normalize_digits(
                body.get("manual_ip") or "").strip()
            try:
                # Round 42: canonicalise first (normalize_ip
                # unmaps ::ffff:a.b.c.d), so the mapped form
                # registers as the dotted address and the
                # public check judges the real address -- a
                # mapped CGNAT/private form used to read as
                # global in its IPv6 spelling.
                addr = ipaddress.ip_address(
                    master.normalize_ip(manual_ip or req.ip))
                if not master.registrable_client_ip(
                        addr, manual=bool(manual_ip)):
                    raise ValueError("not registrable")
                current_ip = master.normalize_ip(str(addr))
            except ValueError:
                raise MiniAppError(
                    "این IP معتبر و عمومی نیست؛ IP ایران خودت را "
                    "درست وارد کن." if manual_ip else
                    "IP شما خوانده نشد.")
            action = master.normalize_digits(
                body.get("ip_action") or "register")
            # Locked, fresh-row change (shared with the portal):
            # concurrent registrations no longer drop each
            # other's IP or share one IP between accounts.
            outcome, ips, _fresh = \
                master.apply_registered_ip_change(
                    conn, sub["id"], current_ip, action,
                    self.app.now())
            if outcome == "conflict":
                raise MiniAppError(
                    "این IP قبلاً برای اشتراک دیگری روی همین "
                    "سرور ثبت شده است؛ اگر IP شماست با پشتیبانی "
                    "در تماس باشید.")
            if outcome == "delete_disabled":
                raise MiniAppError(
                    "از اینجا IP حذف نمی‌شود؛ IP تازه‌ات را ثبت "
                    "کن تا خودکار جایگزین قدیمی‌ترین IP شود.")
            if outcome == "missing":
                raise MiniAppError("اشتراک پیدا نشد.", 404)
            message = {
                "already": "IP شما (%s) از قبل ثبت شده است؛ "
                           "تغییری نکرد." % current_ip,
                "replaced": "✅ IP تازهٔ شما (%s) ثبت شد و "
                            "جایگزین قدیمی‌ترین IP شد."
                            % current_ip,
            }.get(outcome,
                  "✅ IP شما (%s) ثبت شد." % current_ip)
            node = master.get_logical_node(conn, sub["node_id"])
            if node is not None:  # round 67: already bumps too
                master.bump_gateway_config(
                    conn, node["gateway_id"], self.app.now())
            result = {"message": message, "registered_ips": ips}
            self._idem_checkpoint(conn, result)
            conn.commit()
            return result
        # Panel (Pay as you go) — main bot only, server-side closed
        # for reseller scopes even if the client asks directly.
        if name.startswith("panel/"):
            if self.scope != MAIN or (
                    not dns_sales.kind_allowed(
                        conn, MAIN, "reseller") and not (
                        name == "panel/charge" and
                        self.bot._my_panel(conn, uid) is not None)):
                raise MiniAppError("خرید پنل در این ربات نیست.", 404)
            if name == "panel/create":
                # The exact amount that will move wallet->panel
                # must be confirmed by the buyer first.
                if _amount(body.get("confirm_amount")) != \
                        dns_sales.panel_min_balance(conn):
                    raise MiniAppError(
                        "مبلغ ساخت پنل را تأیید کنید.")
                _confirm_cap = body.get("confirm_max_users")
                if _confirm_cap is not None and not (
                        isinstance(_confirm_cap, int) and
                        not isinstance(_confirm_cap, bool) and
                        _confirm_cap ==
                        dns_sales.panel_max_users(conn)):
                    raise MiniAppError(
                        "سقف کاربر پنل تغییر کرده است؛ صفحه را "
                        "تازه کنید و دوباره بررسی کنید.")
                self._join_gate(conn, settings, user)
                if self.bot._my_panel(conn, uid) is not None:
                    raise MiniAppError("شما پنل دارید؛ کیف پول پنل "
                                       "را شارژ کنید.")
                if dns_sales.panel_sales_cap_reached(conn):
                    raise MiniAppError("سقف فروش پنل تکمیل شده است.")
                # Node mode is set by the master admin, never by
                # the buyer; any node_mode in the body is ignored.
                # Minimum balance moves bot wallet -> panel wallet
                # atomically; insufficient balance creates nothing.
                try:
                    reseller, username, password, moved = \
                        dns_sales.create_panel_with_min_balance(
                            self.app, conn, uid, user["username"])
                except dns_sales.ProvisionError as exc:
                    raise MiniAppError(str(exc))
                delivery = dns_sales.reseller_delivery_text(
                    self.app, conn, reseller, username, password,
                    getattr(self, "lang", "fa"))
                result = {"message": "👑 پنل شما ساخته شد؛ %s تومان "
                                     "از کیف پول ربات به کیف پول "
                                     "پنل منتقل شد." % format(
                                         moved, ","),
                          "delivery": _plain(delivery)}
                self._idem_checkpoint(conn, result)
                conn.commit()
                return result
            if name == "panel/trial":
                self._join_gate(conn, settings, user)
                days = int(settings.get("panel_trial_days") or 0)
                if days <= 0:
                    raise MiniAppError("تست رایگان پنل فعال نیست.",
                                       404)
                claimed = conn.execute(
                    "SELECT 1 FROM dns_trial_claims WHERE scope=? "
                    "AND telegram_user_id=?",
                    ("main-panel", str(uid))).fetchone()
                if claimed or self.bot._my_panel(conn, uid):
                    raise MiniAppError(
                        "تست رایگان پنل قبلاً استفاده شده است.")
                if dns_sales.panel_sales_cap_reached(conn):
                    raise MiniAppError(
                        "سقف فروش پنل تکمیل شده است؛ فعلاً پنل "
                        "جدید (حتی تستی) ساخته نمی‌شود.")
                offer = {"duration_months": 0, "duration_days": days,
                         "allowed_plans": '["gaming"]',
                         "plan": "gaming",
                         "max_users": int(settings.get(
                             "panel_trial_max_users") or 5),
                         "traffic_cap_bytes": 0,
                         "panel_trial": True}
                try:
                    reseller, username, password = \
                        dns_sales.provision_reseller(
                            self.app, conn, offer, uid,
                            user["username"])
                except dns_sales.ProvisionError as exc:
                    # Round 53: a concurrent claim that
                    # committed first lands here (existing
                    # panel + trial offer) -- controlled
                    # answer, not a raw 500.
                    conn.rollback()
                    raise MiniAppError(
                        "تست فعلاً ممکن نیست: %s" % exc)
                try:
                    conn.execute(
                        "INSERT INTO dns_trial_claims(scope,"
                        "telegram_user_id,user_id,created_at) "
                        "VALUES(?,?,?,?)",
                        ("main-panel", str(uid), reseller["id"],
                         self.app.now()))
                except sqlite3.IntegrityError:
                    conn.rollback()
                    raise MiniAppError(
                        "تست رایگان پنل قبلاً استفاده شده است.")
                delivery = dns_sales.reseller_delivery_text(
                    self.app, conn, reseller, username, password,
                    getattr(self, "lang", "fa"))
                result = {"message": "🎁 تست رایگان پنل فعال شد.",
                          "delivery": _plain(delivery)}
                self._idem_checkpoint(conn, result)
                conn.commit()
                return result
            if name == "panel/buy":
                self._join_gate(conn, settings, user)
                offer = dns_sales.get_offer(
                    conn, body.get("offer_id", ""))
                existing = self.bot._my_panel(conn, uid)
                if offer is None or offer["kind"] != "reseller" \
                        or offer["owner"] != MAIN or \
                        not dns_sales.offer_sellable(
                            conn, MAIN, offer,
                            telegram_user_id=uid,
                            renew_reseller_id=(
                                existing["id"] if existing
                                else ""),
                            now=self.app.now()):
                    raise MiniAppError(
                        "این محصول پنل فعال نیست.", 404)
                amount, off, code = self._amount_off(
                    conn, settings, user, offer,
                    str(body.get("discount_code") or "").strip())
                method = str(body.get("method") or "")
                receipt = str(body.get("receipt_text") or "").strip()
                if method in ("card", "split:card") and \
                        len(receipt) < 4:
                    raise MiniAppError(
                        "رسید کارت‌به‌کارت را به‌صورت متن وارد کنید.")
                return self._pay(
                    conn, settings, user, "reseller", amount,
                    method,
                    lambda m, w=0: dns_sales.create_order(
                        conn, MAIN, offer, uid, user["username"],
                        receipt_text=receipt if m in (
                            "card", "split:card") else "",
                        receipt_kind="text" if m in (
                            "card", "split:card") else "",
                        renew_reseller_id=(
                            existing["id"] if existing else ""),
                        now=self.app.now(), price=amount,
                        payment_method=m, wallet_amount=w,
                        discount_code=code, discount_off=off))
            if name == "panel/charge":
                # Forced-join parity with the bot (and with
                # panel/create, panel/buy, wallet/charge here):
                # charging the panel wallet was the one money
                # action that skipped the join gate.
                self._join_gate(conn, settings, user)
                reseller = self.bot._my_panel(conn, uid)
                if reseller is None:
                    raise MiniAppError("اول پنل بسازید.", 404)
                _w = master.get_reseller_wallet(
                    conn, reseller["id"])
                if _w is not None and \
                        _w["billing_mode"] == "manual":
                    raise MiniAppError(
                        "این پنل دستی است و کیف پول ندارد؛ برای "
                        "تمدید محصول دستی بخرید.")
                amount = _amount(body.get("amount"))
                prices = master.payg_prices(conn)
                if amount < prices["min_charge"]:
                    raise MiniAppError(
                        "حداقل شارژ کیف پول پنل %s تومان است." %
                        "{:,}".format(prices["min_charge"]))
                cfg = settings.get("config") or {}
                max_charge = int(cfg.get("max_charge") or
                                 100000000)
                if amount > max_charge:
                    raise MiniAppError(
                        "حداکثر شارژ در هر سفارش %s تومان است." %
                        "{:,}".format(max_charge))
                # Panel-wallet cap, checked BEFORE payment so a
                # paid order never hits the credit cap: current
                # balance + already-pending panel charges +
                # this amount must fit.
                wallet = master.get_reseller_wallet(
                    conn, reseller["id"])
                balance_micro = int(
                    wallet["balance_micro"] or 0) \
                    if wallet is not None else 0
                pending = conn.execute(
                    "SELECT COALESCE(SUM(price),0) AS s FROM "
                    "sales_orders WHERE kind='panel_wallet' AND "
                    "renew_reseller_id=? AND status IN "
                    "('pending','awaiting_payment')",
                    (reseller["id"],)).fetchone()["s"]
                if balance_micro + (int(pending or 0) + amount) \
                        * master.MICRO > \
                        master.MAX_WALLET_AMOUNT_TOMAN * \
                        master.MICRO:
                    raise MiniAppError(
                        "موجودی کیف پول پنل به سقف مجاز نزدیک "
                        "است؛ مبلغ کمتری شارژ کنید.")
                method = str(body.get("method") or "")
                receipt = str(body.get("receipt_image")
                              or "").strip()
                if method == "card" and not \
                        dns_sales.validate_image_data(receipt):
                    raise MiniAppError(
                        "📷 فقط عکس رسید قبول می‌شود؛ عکس رسید "
                        "را انتخاب کنید.")
                return self._pay(
                    conn, settings, user, "panel_wallet", amount,
                    method,
                    lambda m, w=0: dns_sales.create_panel_wallet_order(
                        conn, amount, uid, reseller["id"],
                        user["username"],
                        receipt_file_id=receipt
                        if m == "card" else "",
                        receipt_kind="photo" if m == "card" else "",
                        payment_method=m, now=self.app.now()))
        raise MiniAppError("درخواست شناخته‌شده نیست.", 404)


def _amount(value):
    """Whole-Toman amount from the mini app, or 0 when invalid.

    Never mangle: 50000.5, -5000, "50.5" and 1e9 must not turn
    into a different charge by stripping non-digits. Grouped
    strings (50,000 / ۵۰٬۰۰۰) are accepted as typed.
    """
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value if value > 0 else 0
    if isinstance(value, float):
        return int(value) if value > 0 and value.is_integer() else 0
    if isinstance(value, str):
        text = value.strip().translate(str.maketrans(
            "۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789"))
        text = re.sub(r"[\s,٬_]", "", text)
        # Thousands of digits raise in int() (digit limit):
        # an invalid amount, not a 500. isdecimal, not
        # isdigit: superscript/circled digits ("²", "①")
        # pass isdigit but int() rejects them (round 53).
        return int(text) if text.isdecimal() and \
            len(text) <= 18 else 0
    return 0


def _plain(text):
    text = re.sub(r"</?code>", "", str(text or ""))
    text = re.sub(r"</?b>", "", text)
    return html.unescape(text)


def handle_miniapp(app, req, conn, scope, action=None):
    """WSGI entry: page (GET) + JSON API (POST/GET)."""
    mini = MiniApp(app, scope, transport=app.telegram_transport())
    _lang_box = {"lang": "fa"}
    if action is None:
        if req.method != "GET":
            return master.json_respond(req, 405,
                                       {"error": "method"})
        return master.respond(req, 200, page_html(scope).encode(
            "utf-8"), telegram=True)
    try:
        if action == "auth":
            if req.method != "POST" or not isinstance(
                    req.json_body, dict):
                raise MiniAppError("درخواست نامعتبر است.")
            result = mini.auth(conn, req.json_body.get("init_data"))
            return master.json_respond(req, 200, result)
        if action == "status":
            if req.method != "GET":
                raise MiniAppError("درخواست نامعتبر است.", 405)
            return master.json_respond(req, 200, {
                "server_online": mini._server_online(conn)})
        user = mini.session_user(conn, req)
        _lang_box["lang"] = dns_sales.buyer_lang(
            conn, scope, user["id"])
        if action == "bootstrap":
            if req.method != "GET":
                raise MiniAppError("درخواست نامعتبر است.", 405)
            return master.json_respond(
                req, 200, mini.bootstrap(conn, user))
        if req.method != "POST" or not isinstance(req.json_body,
                                                  dict):
            raise MiniAppError("درخواست نامعتبر است.")
        result = mini.action(conn, req, user, action, req.json_body)
        if isinstance(result, dict) and result.get("message"):
            result = dict(result)
            result["message"] = localize_buyer_text(
                result["message"], _lang_box["lang"])
        return master.json_respond(req, 200, result)
    except MiniAppError as exc:
        conn.rollback()
        lang = _lang_box["lang"]
        if lang != "en" and action == "auth" and isinstance(
                req.json_body, dict):
            # Sign-in failed before a session existed: pick the
            # error language from Telegram's language_code in the
            # (unverified) payload — it only chooses wording.
            try:
                pairs = dict(parse_qsl(
                    str(req.json_body.get("init_data") or "")))
                tg_user = json.loads(pairs.get("user") or "{}")
                if str(tg_user.get("language_code") or "").lower(
                ).startswith("en"):
                    lang = "en"
            except Exception:
                pass
        return master.json_respond(req, exc.status, {
            "error": localize_buyer_text(str(exc), lang)})
    except dns_sales.ProvisionError as exc:
        conn.rollback()
        return master.json_respond(req, 400, {
            "error": localize_buyer_text(
                str(exc), _lang_box["lang"])})


def page_html(scope):
    # Round 56 defense in depth: json.dumps does not escape
    # </script>; encode for inline-script context.
    scope_json = (json.dumps(scope or MAIN)
                  .replace("<", "\\u003c").replace(">", "\\u003e")
                  .replace("&", "\\u0026")
                  .replace("\u2028", "\\u2028")
                  .replace("\u2029", "\\u2029"))
    # Main scope shows the host logo until a panel logo is set in
    # appearance; a reseller scope keeps its neutral placeholder
    # until the reseller's own logo arrives from the API.
    default_logo = (
        '<img alt="RMD PANEL" src="/assets/rambod-panel.svg">'
        if (scope or MAIN) == MAIN else "🎮")
    return """<!doctype html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>مینی‌اپ DNS گیمینگ</title>
<script src="https://telegram.org/js/telegram-web-app.js"></script>
<style>
@font-face{font-family:Vazirmatn;src:url(/assets/vazirmatn-var.woff2) format('woff2');font-display:swap}
*{box-sizing:border-box}html,body{margin:0;padding:0;overflow-x:hidden;max-width:100%}
body{font-family:Vazirmatn,system-ui,sans-serif;background:#05070a;color:#eef6f8;
background-image:radial-gradient(600px 300px at 85% -80px,rgba(0,229,255,.16),transparent 60%),
radial-gradient(500px 260px at 0% 110%,rgba(0,255,170,.08),transparent 60%);
min-height:100vh;padding:14px 14px 92px}
.wrap{max-width:560px;margin:0 auto}
header{display:flex;align-items:center;gap:10px;padding:6px 2px 14px;min-width:0}header>div{min-width:0}h1{overflow-wrap:anywhere;word-break:break-word}
.logo{width:42px;height:42px;border-radius:13px;background:#0a1118;border:1px solid rgba(0,229,255,.45);
display:grid;place-items:center;font-size:21px;box-shadow:0 0 18px rgba(0,229,255,.25)}
h1{font-size:18px;margin:0}.sub{color:#8fb3bd;font-size:12px;margin-top:2px}
.pill{margin-inline-start:auto;font-size:12px;padding:6px 10px;border-radius:999px;border:1px solid #1d2c35;background:#0a1118;white-space:nowrap}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:#ff5470;margin-inline-end:6px}
.dot.on{background:#00e5a0;box-shadow:0 0 10px #00e5a0}
.card{overflow-wrap:anywhere;background:linear-gradient(160deg,rgba(16,26,34,.92),rgba(8,13,18,.94));
border:1px solid #1b2b35;border-radius:18px;padding:16px;margin:0 0 12px;
box-shadow:0 10px 30px rgba(0,0,0,.35)}
.card h2{font-size:15px;margin:0 0 10px}
.muted{color:#8fb3bd;font-size:13px;line-height:1.9}
.big{font-size:24px;font-weight:800}
.price{color:var(--accent-text,#00e5ff);font-weight:800}
.row{display:flex;align-items:center;gap:10px;flex-wrap:wrap}.row>*{min-width:0}img{max-width:100%}
.spacer{flex:1}
button{font-family:inherit;cursor:pointer;border:0;border-radius:13px;padding:12px 16px;
font-size:14px;font-weight:700;background:linear-gradient(135deg,#00c2ff,#00e5a0);color:#02141a}
button.ghost{background:#0d1821;color:#cfeef5;border:1px solid #213845}
button.danger{background:#2a1218;color:#ff8fa3;border:1px solid #4a1e2a}
button:disabled{opacity:.45;cursor:default}
button.block{width:100%}
input,textarea,select{width:100%;max-width:100%;font-family:inherit;font-size:16px;color:#eef6f8;
background:#081017;border:1px solid #213845;border-radius:12px;padding:12px;margin:6px 0}
textarea{min-height:84px;resize:vertical}
label{font-size:12px;color:#8fb3bd}
.mono{direction:ltr;text-align:left;overflow-wrap:anywhere;user-select:text;-webkit-user-select:text;font-family:ui-monospace,monospace;font-size:12px;
word-break:break-all;background:#060b10;border:1px dashed #24404e;border-radius:10px;padding:10px;margin:8px 0}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:10px}
@media(max-width:380px){.grid{grid-template-columns:1fr}}
.chip{display:inline-block;padding:3px 9px;border-radius:999px;font-size:11px;background:#0d2129;color:#7ee7ff;border:1px solid #17414f}
.chip.off{background:#26131a;color:#ff8fa3;border-color:#4a1e2a}
nav{position:fixed;inset-inline:0;bottom:0;background:rgba(5,9,13,.94);backdrop-filter:blur(12px);
border-top:1px solid #1b2b35;padding:8px 8px calc(8px + env(safe-area-inset-bottom));z-index:5}
nav .inner{max-width:560px;margin:0 auto;display:flex;gap:4px}
nav button{flex:1 1 0;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;background:transparent;color:#8fb3bd;padding:9px 1px;font-size:11px;border-radius:12px}
@media(max-width:380px){nav button{font-size:10px;padding:9px 0}}
nav button.active{background:#0d2129;color:var(--accent-text,#00e5ff)}
button:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible,summary:focus-visible,[tabindex]:focus-visible{outline:2px solid var(--accent-text,#00e5ff);outline-offset:2px}
.toast{position:fixed;inset-inline:14px;bottom:86px;max-width:532px;margin:0 auto;z-index:9;
background:#0b1c24;border:1px solid rgba(0,229,255,.5);color:#dff8ff;border-radius:14px;
padding:13px 15px;font-size:13px;line-height:1.9;display:none;white-space:pre-wrap}
.toast.err{border-color:#ff5470;background:#240d14}
.sheet{position:fixed;inset:0;background:rgba(0,0,0,.66);z-index:8;display:none;align-items:flex-end}
.sheet.open{display:flex}
.sheet .box{background:#0a1219;border-top:1px solid #24404e;border-radius:22px 22px 0 0;
width:100%;max-width:560px;margin:0 auto;padding:18px 16px calc(18px + env(safe-area-inset-bottom));
max-height:88vh;overflow:auto}
.method{display:flex;align-items:center;gap:10px;width:100%;text-align:right;overflow-wrap:anywhere;background:#0d1821;
color:#eef6f8;border:1px solid #213845;margin:0 0 8px}
.method.sel{border-color:#00e5ff;box-shadow:0 0 0 1px #00e5ff inset}
pre{white-space:pre-wrap;font-family:inherit;font-size:13px;line-height:2;margin:0}
.empty{text-align:center;color:#8fb3bd;padding:22px 8px;font-size:13px;line-height:2}
a{color:var(--accent-text,#00e5ff)}a.btn-link{display:block;text-align:center;text-decoration:none;font-family:inherit;cursor:pointer;border-radius:13px;padding:12px 16px;font-size:14px;font-weight:700;background:linear-gradient(135deg,#00c2ff,#00e5a0);color:#02141a}a.btn-link.ghost{background:#0d1821;color:#cfeef5;border:1px solid #213845}.banner{width:100%;max-height:220px;object-fit:cover;border-radius:18px;margin:0 0 12px;display:block}.logo img{width:100%;height:100%;object-fit:contain;border-radius:13px}
</style></head><body>
<div class="wrap">
<header><div class="logo" id="logo">__LOGO__</div><div><h1 id="brand" title="DNS گیمینگ">DNS گیمینگ</h1>
<div class="sub" id="brandSub">مینی‌اپ فروش اشتراک</div></div>
<div class="pill" id="srvPill" style="display:none"><span class="dot" id="srvDot"></span><span id="srvText"></span></div></header>
<main id="view" tabindex="-1"><div class="card"><div class="empty" id="loadingText">در حال ورود امن از تلگرام…</div></div></main>
</div>
<div class="toast" id="toast" role="status" aria-live="polite"></div>
<div class="sheet" id="sheet"><div class="box" id="sheetBox" role="dialog" aria-modal="true" aria-label="پنجره"></div></div>
<nav id="mainNav" style="display:none"><div class="inner" id="nav"></div></nav>
<script>
"use strict";
const SCOPE=__SCOPE__;
const tg=window.Telegram&&window.Telegram.WebApp;
if(tg){tg.ready();tg.expand();}
const store={get(k){try{return sessionStorage.getItem(k)||"";}catch(e){return "";}},
 set(k,v){try{sessionStorage.setItem(k,v);}catch(e){}},
 del(k){try{sessionStorage.removeItem(k);}catch(e){}}};
let session=store.get("rmd_mini_session_"+SCOPE);
let csrf=store.get("rmd_mini_csrf_"+SCOPE);
let data=null,tab="home",busy=false,subView="hub";
let lastServerOnline=null;
/* Buyer language: seeded from Telegram, then the server state
   (data.lang, the stored buyer/bot language) wins — an English
   buyer gets the full English page including the rules, exactly
   like the server mini app. */
let LANG=(tg&&tg.initDataUnsafe&&tg.initDataUnsafe.user&&
 /^en/i.test(tg.initDataUnsafe.user.language_code||""))?"en":"fa";
const STR={
fa:{title:"مینی‌اپ DNS گیمینگ",brand:"DNS گیمینگ",sub:"مینی‌اپ فروش اشتراک",
loading:"در حال ورود امن از تلگرام…",dialog:"پنجره",serversOn:"سرورها: آنلاین",
serversOff:"سرورها: آفلاین",toman:"تومان",percent:"٪",gaming:"گیمینگ",
error:"خطا رخ داد.",connSlow:"اتصال طول کشید؛ اینترنت را بررسی کنید و دوباره تلاش کنید.",
connFail:"اتصال به سرور برقرار نشد؛ دوباره تلاش کنید.",
reopen:"نشست شما منقضی شده است و ورود قبلی دیگر قابل استفاده نیست.<br>مینی‌اپ را ببندید و از داخل ربات دوباره باز کنید تا ورود تازه ساخته شود.",
closeMiniapp:"بستن مینی‌اپ",closeReopen:"مینی‌اپ را ببندید و از داخل ربات دوباره باز کنید.",
retry:"تلاش دوباره",openInBot:"این مینی‌اپ را از داخل ربات تلگرام باز کنید.",
sessionExpired:"نشست منقضی شده است؛ مینی‌اپ را ببندید و از داخل ربات دوباره باز کنید.",
navHome:"🏠 خانه",navHomeFull:"خانه",navBuy:"🛒 خرید",navBuyFull:"خرید",
navSubs:"🎮 اشتراک",navSubsFull:"اشتراک من",navWallet:"👛 کیف پول",
navWalletFull:"کیف پول",navMore:"📚 آموزش",navMoreFull:"آموزش",
navPanel:"👑 پنل",navPanelFull:"پنل نمایندگی",
copyNone:"متنی برای کپی نیست.",copied:"کپی شد ✅",
copyManual:"کپی خودکار نشد؛ متن را نگه دارید و دستی کپی کنید.",
deliveryKeep:"این اطلاعات را همین حالا کپی و نگه دارید؛ رمز پنل بعداً نشان داده نمی‌شود.",
copyDelivery:"📋 کپی اطلاعات تحویل",close:"بستن",done:"انجام شد.",
trustTitle:"کانال اعتماد خرید",trustView:"مشاهده کانال اعتماد",
rulesTitle:"📜 قوانین خرید",rulesAccept:"قوانین را قبول دارم",
rulesRefreshFail:"قوانین قبول شد، اما تازه‌سازی صفحه نشد؛ مینی‌اپ را دوباره باز کنید.",
month:"ماه",day:"روز",duration:"مدت: ",volume:"حجم: ",devices:"دستگاه: ",
renewPlan:"🔁 تمدید با این پلن",buy:"🛒 خرید",
walletBalance:"موجودی کیف پول",topup:"شارژ",yourSub:"🎮 اشتراک شما",
active:"✅ فعال",inactive:"⛔ غیرفعال/منقضی",expiry:"انقضا: ",
viewSub:"مشاهده اشتراک",freeTrial:"🎁 تست رایگان",
trialText:"{days} روز تست DNS گیمینگ، بدون پرداخت.",activateTrial:"فعال‌کردن تست",
gamingPlans:"پلن‌های گیمینگ",noPlan:"فعلاً پلنی برای فروش فعال نیست.",
buyIntro:"🛒 خرید اشتراک DNS گیمینگ\\n\\n🎮 برای بازی روان‌تر و اتصال پایدارتر، بسته‌ای را انتخاب کنید که با مدت بازی و تعداد دستگاهتان جور است.\\n\\n📌 راهنمای خرید:\\n۱. بستهٔ موردنظرتان را از دکمه‌های زیر انتخاب کنید.\\n۲. روش پرداخت را انتخاب کنید و پرداخت را کامل کنید.\\n۳. بعد از تأیید پرداخت، اشتراکتان فعال می‌شود و لینک اشتراک را همین‌جا دریافت می‌کنید.\\n۴. لینک را باز کنید، «ثبت IP من» را بزنید و DNS اعلام‌شده را روی کنسول، گوشی یا مودم تنظیم کنید.\\n\\n💎 مدت، حجم و قیمت هر بسته روی دکمهٔ همان بسته نوشته شده است؛ اگر اولین خریدتان است، شروع با بستهٔ کوتاه‌تر انتخاب امن‌تری است.",subsPanels:"🎮 اشتراک‌ها و پنل‌های من",
whichView:"کدام را می‌خواهید ببینید؟",myPanels:"👑 پنل‌های من",
mySubs:"🎮 اشتراک‌های من",
noSubs:"هنوز اشتراکی ندارید.<br>قدم بعدی: یک پلن گیمینگ بخرید.",
buySub:"خرید اشتراک",activeShort:"فعال",inactiveShort:"غیرفعال/منقضی",
daysLeft:" روز مانده",usage:"مصرف: ",of:" از ",registeredIps:"IP ثبت‌شده",
ipReplaceNote:"ثبت IP تازه، اگر سقف پر باشد، خودکار جایگزین قدیمی‌ترین IP می‌شود؛ نیازی به حذف نیست.",subLink:"لینک اشتراک",copyLink:"📋 کپی لینک",open:"بازکردن",
ipPassword:"رمز ثبت IP",registerIp:"ثبت IP من",manualIp:"IP دستی (اختیاری — اگر لینک فیلتر است IP خودت را وارد کن)",
renew:"🔁 تمدید",autoRenewOff:"🔕 خاموش‌کردن تمدید خودکار",
autoRenewOn:"🔔 تمدید خودکار از کیف پول",
renewSubTitle:"تمدید اشتراک",noRenewPlan:"فعلاً پلنی برای تمدید فعال نیست.",
backToSub:"بازگشت به اشتراک من",idLabel:"شناسه: ",refCode:"کد معرف: ",
username:"یوزرنیم: ",dnsSubs:"اشتراک DNS: ",ordersCount:"سفارش: ",
invited:"زیرمجموعه: ",walletBalanceColon:"موجودی کیف پول: ",
recentTx:"تراکنش‌های اخیر: ",profile:"👤 پروفایل",
cashback:"کش‌بک کارت‌به‌کارت: ",topupWallet:"➕ شارژ کیف پول",
customAmount:"مبلغ دلخواه (تومان)",minimum:"حداقل ",giftCode:"🎁 کد هدیه",
giftCodeShort:"کد هدیه",apply:"اعمال",transfer:"🔁 انتقال موجودی",
transferHint:"فقط به خریدار همین ربات؛ گیرنده باید قبلاً ربات را استارت کرده باشد.",
recipientId:"شناسه تلگرام گیرنده",transferAmount:"مبلغ انتقال (تومان)",
amountToman:"مبلغ (تومان)",checkTransfer:"بررسی و تأیید انتقال",
referral:"👥 زیرمجموعه‌گیری",
referralText:"با لینک شما خرید کنند، {percent} مبلغ خرید به کیف پول شما اضافه می‌شود.<br>دعوت‌شده‌ها: {invited} · درآمد: {earned}",
copyInvite:"📋 کپی لینک دعوت",myOrders:"🧾 سفارش‌های من",
fromWallet:"👛 از کیف پول: ",externalPay:"پرداخت بیرونی: ",
continuePay:"ادامه پرداخت",resendReceipt:"ارسال رسید جدید",
noOrders:"سفارشی ندارید.",lastTx:"آخرین تراکنش‌ها",
detailsPrices:"جزئیات و قیمت‌ها",
panelProducts:"محصول‌های پنل (Pay as you go / دستی)",buyPanelProduct:"خرید این محصول پنل",renewPanelProduct:"تمدید با این محصول",panelTypeColon:"نوع پنل: ",panelTermColon:"مدت پنل تا: ",unlimited:"نامحدود",
panelDetails:"🎮 گیمینگ · دی‌ان‌اس کاربری {dns}<br>🌐 ترافیک نامحدود · 👤 {cap} · 📱 دستگاه هر کاربر ۱ تا ۵<br>⏳ اعتبار پنل: نامحدود تا وقتی موجودی تمام نشده<br>⏱ هزینهٔ ثابت پنل: {fixed} در ساعت<br>💵 هر کاربر فعال: {user} در ساعت ({monthly} در ماه)<br>🔋 فقط به اندازهٔ دقیقه‌های فعال از موجودی پنل کم می‌شود؛ پیش‌پرداخت ندارد.",
panelReady:"👑 پنل شما آماده است",panelLoginInfo:"اطلاعات ورود پنل نمایندگی شما",
panelName:"نام پنل: ",loginAddress:"آدرس ورود: ",usernameColon:"نام کاربری: ",
passwordColon:"رمز عبور: ",panelBalance:"موجودی کیف پول پنل: ",
statusColon:"وضعیت: ",stopped:"⛔ متوقف",minCharge:"حداقل شارژ: ",
chargeAmount:"مبلغ شارژ (تومان)",chargePanelWallet:"➕ شارژ کیف پول پنل",
enterPanel:"ورود به پنل",copyPanelInfo:"📋 کپی آدرس و نام کاربری (بدون رمز)",
nextSteps:"<b>قدم بعدی:</b><br>۱. وارد پنل شوید و رمز را عوض کنید.<br>۲. کیف پول پنل را شارژ نگه دارید تا کاربران فعال بمانند.<br>۳. ربات فروش و پلن‌ها را از داخل پنل تنظیم کنید.",
passwordNote:"رمز عبور فقط هنگام تحویل یا بازنشانی نشان داده می‌شود؛ آن را برای کسی نفرستید.",
panelCap:"سقف فروش پنل تکمیل شده است.",noPanel:"هنوز پنلی ندارید.",
createPanelTitle:"ساخت پنل",
createPanelText:"حداقل {amount} موجودی کیف پول ربات لازم است؛ همان مبلغ به کیف پول پنل شما منتقل می‌شود.",
createPanel:"ساخت پنل",panelTrial:"🎁 تست رایگان پنل (مدت {days} روز · {cap})",
userCap:"سقف کاربر: حداکثر {n} کاربر",userCapUnlimited:"سقف کاربر: نامحدود",
panelUsers:"کاربر فعلی: ",
education:"📚 آموزش راه‌اندازی DNS",support:"🎫 پشتیبانی",supportColon:"پشتیبانی: ",
department:"دپارتمان",ticketText:"متن تیکت",
ticketPlaceholder:"پیام شما برای پشتیبانی…",sendTicket:"ارسال تیکت",
answered:"پاسخ داده شد",closed:"بسته شد",openStatus:"باز",
supportReply:"💬 پاسخ پشتیبانی: ",faq:"❓ سؤالات متداول",rules:"📜 قوانین",
deptSales:"فروش",deptTech:"فنی DNS",deptFinance:"مالی",deptSupport:"پشتیبانی",
splitLabel:"کیف پول + {method} ({wallet} از کیف پول، {rest} {kind})",
cardShort:"کارت",cardToCard:"کارت‌به‌کارت",online:"آنلاین",
cardAfterFirstDead:"شماره کارت بعد از اولین پرداخت موفق نمایش داده می‌شود؛ فعلاً روش پرداخت دیگری فعال نیست؛ با پشتیبانی در تماس باشید تا راه پرداخت اول را بگوید.",
cardAfterFirst:"شماره کارت بعد از اولین پرداخت موفق نمایش داده می‌شود؛ برای پرداخت اول از روش‌های دیگر استفاده کنید.",
walletShortNoPay:"موجودی کیف پول برای این مبلغ کافی نیست و روش پرداخت دیگری فعال نیست؛ با پشتیبانی در تماس باشید.",
noPayMethod:"هیچ روش پرداختی فعال نیست؛ خرید فعلاً ممکن نیست. با پشتیبانی در تماس باشید.",
payable:"مبلغ قابل پرداخت: ",discountApplied:"<br>🏷 تخفیف اعمال‌شده: ",
walletBalanceBr:"<br>موجودی کیف پول: ",
quoteStale:"کد تخفیف تغییر کرد؛ مبلغ قبلی باطل شد. برای ادامه «اعمال تخفیف» را دوباره بزنید.",
payMethod:"روش پرداخت",payImpossible:"پرداخت ممکن نیست",
reapplyDiscount:"اول تخفیف را دوباره اعمال کنید",pay:"پرداخت",cancel:"انصراف",
discountAppliedToast:"🏷 تخفیف اعمال شد: ",noDiscount:"تخفیفی روی این مبلغ نیست.",
splitCardText:"{wallet} از کیف پول شما کم می‌شود؛ فقط سهم کارت‌به‌کارت ({rest}) را به کارت زیر واریز کنید و ",
cardText:"مبلغ {amount} را کارت‌به‌کارت به کارت زیر واریز کنید و ",
receiptPhotoOnly:"فقط عکس رسید را انتخاب کنید؛ متن قبول نمی‌شود.",
receiptTextOnly:"رسید را متنی وارد کنید.",
afterApproval:" بعد از تأیید مدیر، تحویل خودکار انجام می‌شود.",
holder:"به نام: ",copyCard:"📋 کپی شماره کارت",receiptPhoto:"📷 عکس رسید",
receiptPhotoAccepted:"فقط عکس رسید قبول می‌شود.",
receiptLabel:"رسید واریزی",receiptPlaceholder:"رسید واریزی (متن/شماره پیگیری)…",
receiptTooBig:"عکس رسید حداکثر ۶۰۰ کیلوبایت باشد.",
receiptChosen:"عکس انتخاب شد: ",discountChanged:"کد تخفیف تغییر کرده است؛ اول «اعمال تخفیف» را دوباره بزنید.",
chooseReceiptPhoto:"عکس رسید را انتخاب کنید.",
enterReceipt:"رسید واریزی را وارد کنید (متن/شماره پیگیری).",
working:"در حال انجام…",
refreshFail:"عملیات انجام شد، اما تازه‌سازی اطلاعات نشد؛ مینی‌اپ را دوباره باز کنید تا وضعیت تازه را ببینید.",
renewColon:"تمدید: ",buyColon:"خرید: ",discountOptional:"کد تخفیف (اختیاری)",
discountCode:"کد تخفیف",applyDiscount:"اعمال تخفیف",
minTopup:"حداقل مبلغ شارژ {amount} است.",maxTopup:"حداکثر مبلغ شارژ {amount} است.",
chargeWalletTitle:"شارژ کیف پول",minPanelCharge:"حداقل مبلغ شارژ کیف پول پنل {amount} است.",
chargePanelTitle:"شارژ کیف پول پنل",
copyPanelText:"نام پنل: {name}\\nآدرس ورود: {url}\\nنام کاربری: {name}\\nرمز عبور در این کپی نیست؛ هنگام تحویل یا بازنشانی رمز نشان داده می‌شود.",
confirmCreatePanel:"تأیید ساخت پنل",
confirmCreateText:"مبلغ <b class=\\\"price\\\">{amount}</b> از کیف پول ربات به کیف پول پنل شما منتقل می‌شود و پنل ساخته می‌شود. ادامه می‌دهید؟",
confirmCreateBtn:"✅ تأیید و ساخت پنل",enterGift:"کد هدیه را وارد کنید.",
enterTicket:"متن تیکت را بنویسید.",
enterTransfer:"شناسه گیرنده و مبلغ را وارد کنید.",
confirmTransferTitle:"تأیید انتقال موجودی",
confirmTransferText:"مبلغ <b class=\\\"price\\\">{amount}</b> به شناسه <span dir=\\\"ltr\\\">{target}</span> منتقل شود؟ این کار برگشت‌پذیر نیست.",
confirmTransferBtn:"✅ تأیید انتقال",
enterIpPassword:"اول رمز ثبت IP را وارد کنید.",
autoRenewTitle:"تمدید خودکار",
autoRenewText:"نزدیک انقضا، حداکثر مبلغ <b class=\\\"price\\\">{amount}</b> از کیف پول شما کم و اشتراک با همان پلن تمدید می‌شود. اگر قیمت پلن بیشتر شود، تمدید خودکار انجام نمی‌شود و به شما اطلاع داده می‌شود.",
autoRenewUnknown:"مبلغ تمدید خودکار این اشتراک مشخص نیست و فعلاً نمی‌شود روشنش کرد.",
confirmAutoRenew:"✅ تأیید تمدید خودکار",send:"ارسال",
resendSplit:"👛 از کیف پول: {wallet} (دوباره از موجودی شما کم می‌شود) · سهم کارت‌به‌کارت: {rest}",
loadError:"خطای بارگذاری مینی‌اپ؛ دوباره تلاش کنید.",
loadSlow:"ورود طول کشید؛ اینترنت را بررسی کنید و دوباره تلاش کنید."},
en:{title:"Gaming DNS Mini App",brand:"Gaming DNS",sub:"Subscription shop mini app",
loading:"Signing in securely from Telegram…",dialog:"Dialog",
serversOn:"Servers: Online",serversOff:"Servers: Offline",toman:"Toman",
percent:"%",gaming:"Gaming",error:"An error occurred.",
connSlow:"Connection took too long; check your internet and try again.",
connFail:"Could not connect to the server; try again.",
reopen:"Your session expired and the previous sign-in can no longer be used.<br>Close the mini app and reopen it from the bot to create a fresh sign-in.",
closeMiniapp:"Close mini app",
closeReopen:"Close the mini app and reopen it from the bot.",
retry:"Try again",openInBot:"Open this mini app from inside the Telegram bot.",
sessionExpired:"Session expired; close the mini app and reopen it from the bot.",
navHome:"🏠 Home",navHomeFull:"Home",navBuy:"🛒 Buy",navBuyFull:"Buy",
navSubs:"🎮 Sub",navSubsFull:"My subscription",navWallet:"👛 Wallet",
navWalletFull:"Wallet",navMore:"📚 Guide",navMoreFull:"Guides",
navPanel:"👑 Panel",navPanelFull:"Reseller panel",
copyNone:"There is no text to copy.",copied:"Copied ✅",
copyManual:"Automatic copy failed; long-press the text and copy it manually.",
deliveryKeep:"Copy and keep this information now; the panel password is not shown again later.",
copyDelivery:"📋 Copy delivery details",close:"Close",done:"Done.",
trustTitle:"Trust channel",trustView:"View trust channel",
rulesTitle:"📜 Purchase rules",rulesAccept:"I accept the rules",
rulesRefreshFail:"Rules accepted, but the page could not refresh; reopen the mini app.",
month:"months",day:"days",duration:"Duration: ",volume:"Traffic: ",
devices:"Devices: ",renewPlan:"🔁 Renew with this plan",buy:"🛒 Buy",
walletBalance:"Wallet balance",topup:"Top up",yourSub:"🎮 Your subscription",
active:"✅ Active",inactive:"⛔ Inactive/expired",expiry:"Expires: ",
viewSub:"View subscription",freeTrial:"🎁 Free trial",
trialText:"{days} days of gaming DNS trial, no payment.",
activateTrial:"Activate trial",gamingPlans:"Gaming plans",
noPlan:"No plan is available for sale right now.",
buyIntro:"🛒 Buy a gaming DNS subscription\\n\\n🎮 For smoother gameplay and a steadier connection, pick the package that fits how long you play and how many devices you use.\\n\\n📌 How to buy:\\n1. Choose your package from the buttons below.\\n2. Pick a payment method and complete the payment.\\n3. Once payment is confirmed, your subscription is activated and you receive your subscription link right here.\\n4. Open the link, press “Register my IP”, and set the shown DNS on your console, phone or modem.\\n\\n💎 Each button shows that package's duration, data and price; if this is your first purchase, starting with a shorter package is the safer choice.",
subsPanels:"🎮 My subscriptions and panels",
whichView:"Which one do you want to see?",myPanels:"👑 My panels",
mySubs:"🎮 My subscriptions",
noSubs:"You have no subscription yet.<br>Next step: buy a gaming plan.",
buySub:"Buy subscription",activeShort:"Active",
inactiveShort:"Inactive/expired",daysLeft:" days left",usage:"Used: ",
of:" of ",registeredIps:"Registered IPs",ipReplaceNote:"Registering a new IP automatically replaces the oldest one when the limit is full; no need to delete anything.",
subLink:"Subscription link",copyLink:"📋 Copy link",open:"Open",
ipPassword:"IP registration password",registerIp:"Register my IP",manualIp:"Manual IP (optional — type your own IP if the link is filtered)",
renew:"🔁 Renew",
autoRenewOff:"🔕 Turn off auto-renew",
autoRenewOn:"🔔 Auto-renew from wallet",
renewSubTitle:"Renew subscription",
noRenewPlan:"No plan is available for renewal right now.",
backToSub:"Back to my subscription",idLabel:"ID: ",refCode:"Referral code: ",
username:"Username: ",dnsSubs:"DNS subscriptions: ",ordersCount:"Orders: ",
invited:"Invited: ",walletBalanceColon:"Wallet balance: ",
recentTx:"Recent transactions: ",profile:"👤 Profile",
cashback:"Card-to-card cashback: ",topupWallet:"➕ Top up wallet",
customAmount:"Custom amount (Toman)",minimum:"Minimum ",
giftCode:"🎁 Gift code",giftCodeShort:"Gift code",apply:"Apply",
transfer:"🔁 Transfer balance",
transferHint:"Only to a buyer of this bot; the recipient must have started the bot first.",
recipientId:"Recipient Telegram ID",transferAmount:"Transfer amount (Toman)",
amountToman:"Amount (Toman)",checkTransfer:"Review and confirm transfer",
referral:"👥 Referrals",
referralText:"When they buy with your link, {percent} of the purchase is added to your wallet.<br>Invited: {invited} · Earned: {earned}",
copyInvite:"📋 Copy invite link",myOrders:"🧾 My orders",
fromWallet:"👛 From wallet: ",externalPay:"External payment: ",
continuePay:"Continue payment",resendReceipt:"Send a new receipt",
noOrders:"You have no orders.",lastTx:"Latest transactions",
detailsPrices:"Details and prices",
panelProducts:"Panel products (Pay as you go / Manual)",buyPanelProduct:"Buy this panel product",renewPanelProduct:"Renew with this product",panelTypeColon:"Panel type: ",panelTermColon:"Panel term until: ",unlimited:"unlimited",
panelDetails:"🎮 Gaming · User DNS {dns}<br>🌐 Unlimited traffic · 👤 {cap} · 📱 1 to 16 devices per user<br>⏳ Panel validity: unlimited while balance remains<br>⏱ Fixed panel cost: {fixed} per hour<br>💵 Per active user: {user} per hour ({monthly} per month)<br>🔋 Only active minutes are deducted from the panel balance; no prepayment.",
panelReady:"👑 Your panel is ready",
panelLoginInfo:"Your reseller panel sign-in details",
panelName:"Panel name: ",loginAddress:"Sign-in address: ",
usernameColon:"Username: ",passwordColon:"Password: ",
panelBalance:"Panel wallet balance: ",statusColon:"Status: ",
stopped:"⛔ Stopped",minCharge:"Minimum charge: ",
chargeAmount:"Charge amount (Toman)",
chargePanelWallet:"➕ Top up panel wallet",enterPanel:"Open panel",
copyPanelInfo:"📋 Copy address and username (no password)",
nextSteps:"<b>Next steps:</b><br>1. Sign in to the panel and change the password.<br>2. Keep the panel wallet topped up so users stay active.<br>3. Set up the sales bot and plans inside the panel.",
passwordNote:"The password is only shown at delivery or reset; do not send it to anyone.",
panelCap:"Panel sales cap reached.",noPanel:"You do not have a panel yet.",
createPanelTitle:"Create panel",
createPanelText:"At least {amount} bot-wallet balance is required; the same amount moves to your panel wallet.",
createPanel:"Create panel",panelTrial:"🎁 Free panel trial ({days} days · {cap})",
userCap:"User cap: max {n} users",userCapUnlimited:"User cap: unlimited",
panelUsers:"Current users: ",
education:"📚 DNS setup guides",support:"🎫 Support",supportColon:"Support: ",
department:"Department",ticketText:"Ticket text",
ticketPlaceholder:"Your message for support…",sendTicket:"Send ticket",
answered:"Answered",closed:"Closed",openStatus:"Open",
supportReply:"💬 Support reply: ",faq:"❓ Frequently asked questions",
rules:"📜 Rules",deptSales:"Sales",deptTech:"Technical DNS",
deptFinance:"Finance",deptSupport:"Support",
splitLabel:"Wallet + {method} ({wallet} from wallet, {rest} {kind})",
cardShort:"card",cardToCard:"card-to-card",online:"online",
cardAfterFirstDead:"The card number is shown after your first successful payment; no other payment method is active right now — contact support for the first payment route.",
cardAfterFirst:"The card number is shown after your first successful payment; use another method for the first payment.",
walletShortNoPay:"Wallet balance is not enough for this amount and no other payment method is active; contact support.",
noPayMethod:"No payment method is active; purchase is not possible right now. Contact support.",
payable:"Amount payable: ",discountApplied:"<br>🏷 Discount applied: ",
walletBalanceBr:"<br>Wallet balance: ",
quoteStale:"The discount code changed; the previous amount is void. Press apply discount again to continue.",
payMethod:"Payment method",payImpossible:"Payment is not possible",
reapplyDiscount:"Apply the discount again first",pay:"Pay",cancel:"Cancel",
discountAppliedToast:"🏷 Discount applied: ",
noDiscount:"There is no discount on this amount.",
splitCardText:"{wallet} will be deducted from your wallet; card-to-card only the card share ({rest}) to the card below and ",
cardText:"Card-to-card {amount} to the card below and ",
receiptPhotoOnly:"choose only the receipt photo; text is not accepted.",
receiptTextOnly:"enter the receipt as text.",
afterApproval:" After admin approval, delivery is automatic.",
holder:"Account holder: ",copyCard:"📋 Copy card number",
receiptPhoto:"📷 Receipt photo",
receiptPhotoAccepted:"Only a receipt photo is accepted.",
receiptLabel:"Payment receipt",
receiptPlaceholder:"Payment receipt (text/tracking number)…",
receiptTooBig:"Receipt photo must be at most 600 KB.",
receiptChosen:"Photo chosen: ",
discountChanged:"The discount code changed; press apply discount again first.",
chooseReceiptPhoto:"Choose the receipt photo.",
enterReceipt:"Enter the payment receipt (text/tracking number).",
working:"Working…",
refreshFail:"The operation completed, but refreshing failed; reopen the mini app to see the fresh status.",
renewColon:"Renew: ",buyColon:"Buy: ",
discountOptional:"Discount code (optional)",discountCode:"Discount code",
applyDiscount:"Apply discount",
minTopup:"Minimum top-up amount is {amount}.",
maxTopup:"Maximum top-up amount is {amount}.",
chargeWalletTitle:"Top up wallet",
minPanelCharge:"Minimum panel wallet charge is {amount}.",
chargePanelTitle:"Top up panel wallet",
copyPanelText:"Panel name: {name}\\nSign-in address: {url}\\nUsername: {name}\\nThe password is not in this copy; it is shown at delivery or password reset.",
confirmCreatePanel:"Confirm panel creation",
confirmCreateText:"<b class=\\\"price\\\">{amount}</b> will move from the bot wallet to your panel wallet and the panel will be created. Continue?",
confirmCreateBtn:"✅ Confirm and create panel",
enterGift:"Enter the gift code.",enterTicket:"Write your ticket message.",
enterTransfer:"Enter the recipient ID and amount.",
confirmTransferTitle:"Confirm balance transfer",
confirmTransferText:"Transfer <b class=\\\"price\\\">{amount}</b> to ID <span dir=\\\"ltr\\\">{target}</span>? This cannot be undone.",
confirmTransferBtn:"✅ Confirm transfer",
enterIpPassword:"Enter the IP registration password first.",
autoRenewTitle:"Auto-renew",
autoRenewText:"Near expiry, at most <b class=\\\"price\\\">{amount}</b> will be deducted from your wallet and the subscription renewed with the same plan. If the plan price rises, auto-renew will not run and you will be notified.",
autoRenewUnknown:"The auto-renew amount for this subscription is unknown and it cannot be enabled right now.",
confirmAutoRenew:"✅ Confirm auto-renew",send:"Send",
resendSplit:"👛 From wallet: {wallet} (deducted from your balance again) · Card-to-card share: {rest}",
loadError:"Mini app failed to load; try again.",
loadSlow:"Sign-in took too long; check your internet and try again."}};
function t(k,vars){let v=(STR[LANG]&&STR[LANG][k])||STR.fa[k]||k;
 if(vars)Object.keys(vars).forEach(x=>{v=String(v).split("{"+x+"}").join(vars[x]);});
 return v;}
function money(n){return fa(n)+" "+t("toman");}
function capText(n){return Number(n)>0?t("userCap",{n:fa(n)}):t("userCapUnlimited");}
function applyLang(){
 document.documentElement.lang=LANG;
 document.documentElement.dir=LANG==="en"?"ltr":"rtl";
 document.title=t("title");
 const sub=$("brandSub");if(sub)sub.textContent=t("sub");
 const lt=$("loadingText");if(lt)lt.textContent=t("loading");
 const box=$("sheetBox");
 if(box&&!$("sheet").classList.contains("open"))
  box.setAttribute("aria-label",t("dialog"));
 if(lastServerOnline!==null)setServerOnline(lastServerOnline);}

function setServerOnline(v){lastServerOnline=!!v;$("srvPill").style.display="";$("srvDot").className="dot"+(v?" on":"");$("srvText").textContent=v?t("serversOn"):t("serversOff");}
const $=id=>document.getElementById(id);
const esc=s=>String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fa=n=>Number(n||0).toLocaleString(LANG==="en"?"en-US":"fa-IR");
/* Focus identity across re-renders: innerHTML replacement
   destroys the focused element and focus falls to <body>.
   Capture a stable identity (id / data-nav / data-m / onclick)
   plus text selection, then restore it on the rebuilt element
   with the same identity -- never steal focus that is still
   valid somewhere else. */
function focusKey(el){
 if(!el||el===document.body)return null;
 if(el.id)return'[id="'+el.id.replace(/["\\\\]/g,"")+'"]';
 const nav=el.getAttribute&&el.getAttribute("data-nav");
 if(nav)return'[data-nav="'+nav+'"]';
 const m=el.getAttribute&&el.getAttribute("data-m");
 if(m)return'.method[data-m="'+m.replace(/["\\\\]/g,"")+'"]';
 const oc=el.getAttribute&&el.getAttribute("onclick");
 if(oc)return'[onclick="'+oc.replace(/"/g,'\\\\"')+'"]';
 return null;}
function captureFocus(){
 const el=document.activeElement,key=focusKey(el);
 if(!key)return null;
 let start=null,end=null;
 try{start=el.selectionStart;end=el.selectionEnd;}catch(e){}
 return{key:key,start:start,end:end};}
function restoreFocus(saved){
 if(!saved)return false;
 const cur=document.activeElement;
 if(cur&&cur!==document.body&&document.contains(cur))
  return false;
 let el=null;
 try{el=document.querySelector(saved.key);}catch(e){}
 if(!el)return false;
 el.focus({preventScroll:true});
 if(saved.start!=null&&el.setSelectionRange){
  try{el.setSelectionRange(saved.start,saved.end);}catch(e){}}
 return true;}

function invalidField(id,msg){const el=$(id);
 if(el){el.setAttribute("aria-invalid","true");el.focus();}
 toast(msg,1);return false;}
document.addEventListener("input",e=>{
 if(e.target&&e.target.removeAttribute)
  e.target.removeAttribute("aria-invalid");});
function toast(msg,err){const t=$("toast");t.textContent=msg;
t.setAttribute("role",err?"alert":"status");
t.setAttribute("aria-live",err?"assertive":"polite");
t.className="toast"+(err?" err":"");
t.style.display="block";clearTimeout(t._h);t._h=setTimeout(()=>t.style.display="none",5200);
if(tg&&tg.HapticFeedback)tg.HapticFeedback.notificationOccurred(err?"error":"success");}
async function fetchJson(url,opt,timeoutMs){
 const ctl=("AbortController" in window)?new AbortController():null;
 const timer=ctl?setTimeout(()=>ctl.abort(),timeoutMs||15000):null;
 try{
  const r=await fetch(url,Object.assign({cache:"no-store"},opt,ctl?{signal:ctl.signal}:{}));
  const j=await r.json().catch(()=>({}));
  if(!r.ok){const e=new Error(j.error||t("error"));e.status=r.status;throw e;}
  return j;
 }catch(e){
  if(e&&e.name==="AbortError")throw new Error(t("connSlow"));
  if(e instanceof TypeError)throw new Error(t("connFail"));
  throw e;
 }finally{if(timer)clearTimeout(timer);}}
function initFingerprint(){
 const init=tg?tg.initData:"";let h=0;
 for(let i=0;i<init.length;i++)h=(Math.imul(h,31)+
  init.charCodeAt(i))|0;
 return init?String(h)+"_"+init.length:"";}
function initAlreadyUsed(){
 const fp=initFingerprint();
 return !!fp&&store.get("rmd_mini_init_used_"+SCOPE)===fp;}
let reopenNeeded=false;
function showReopen(){
 reopenNeeded=true;
 $("view").innerHTML='<div class="card"><div class="empty">⚠️ '+
  t("reopen")+'<br><br>'+
  '<button onclick="closeMiniapp()">'+t("closeMiniapp")+'</button>'+
  '</div></div>';}
window.closeMiniapp=()=>{if(tg&&tg.close)tg.close();
 else toast(t("closeReopen"),1);};
async function api(path,body,retried){
 const opt={method:body===undefined?"GET":"POST",
  headers:{"Authorization":"Bearer "+session,"X-CSRF-Token":csrf}};
 if(body!==undefined){opt.headers["Content-Type"]="application/json";opt.body=JSON.stringify(body);}
 /* Mutating calls may wait on gateway link creation (20s
    server timeout) plus an idempotent retry waiting for the
    first attempt: aborting at 15s stranded buyers with a
    checkpoint success and no payment link. */
 try{return await fetchJson("/miniapp/api/"+path,opt,
  body===undefined?15000:45000);}
 catch(e){
  // Session expired mid-use. initData is single-use on the
  // server: re-exchanging the SAME payload always fails, so
  // only retry when this initData was never exchanged; when it
  // was, say so honestly and offer close/reopen instead of a
  // dead silent retry loop.
  if(!retried&&e.status===401&&tg&&tg.initData){
   if(initAlreadyUsed()){showReopen();throw e;}
   session="";csrf="";
   store.del("rmd_mini_session_"+SCOPE);
   store.del("rmd_mini_csrf_"+SCOPE);
   await exchangeAuth();
   return api(path,body,true);}
  throw e;}}
function showError(msg){
 if(reopenNeeded){showReopen();return;}
 $("view").innerHTML='<div class="card"><div class="empty">⚠️ '+esc(msg)+
 '<br><br><button onclick="retryAuth()">'+t("retry")+'</button></div></div>';}
window.retryAuth=()=>{
 /* Keep any stored session: auth() itself only clears it on
    a real 401, and re-exchanging used initData cannot work. */
 if(!session&&initAlreadyUsed()){showReopen();return;}
 $("view").innerHTML='<div class="card"><div class="empty">'+t("loading")+'</div></div>';
 applyLang();auth().catch(e=>showError(e.message));};
async function loadStatus(){
 try{const j=await fetchJson("/miniapp/api/status?scope="+
   encodeURIComponent(SCOPE),{method:"GET"});
  setServerOnline(j.server_online);
 }catch(e){/* Network error is not "offline": keep the last
   known status, or keep the pill hidden if never known. */
  if(lastServerOnline===null)$("srvPill").style.display="none";}}
async function auth(){
 loadStatus();
 if(session){try{await load();return;}
  catch(e){
   /* Only a real 401 means the session is gone. A network
      error / 5xx / abort must keep the stored session+CSRF:
      initData is single-use, so clearing here made the
      re-exchange fail and locked the buyer out. */
   if(!e||e.status!==401)throw e;
   session="";csrf="";
   store.del("rmd_mini_session_"+SCOPE);
   store.del("rmd_mini_csrf_"+SCOPE);}}
 await exchangeAuth();
 await load();}
async function exchangeAuth(){
 const init=tg?tg.initData:"";
 if(!init)throw new Error(t("openInBot"));
 if(initAlreadyUsed()){showReopen();
  throw new Error(t("sessionExpired"));}
 const j=await fetchJson("/miniapp/api/auth",{method:"POST",
  headers:{"Content-Type":"application/json"},
  body:JSON.stringify({scope:SCOPE,init_data:init})});
 session=j.session;csrf=j.csrf;
 store.set("rmd_mini_session_"+SCOPE,session);
 store.set("rmd_mini_csrf_"+SCOPE,csrf);
 store.set("rmd_mini_init_used_"+SCOPE,initFingerprint());}
async function load(){data=await api("bootstrap?scope="+encodeURIComponent(SCOPE));if(data&&data.lang)LANG=data.lang==="en"?"en":"fa";applyLang();render();}
function nav(){
 /* No navigation before the rules are accepted: tabs that
    render the rules screen again are dead controls, and a
    tab picked there must not decide where acceptance lands.
    The bar also starts hidden in the markup, so it never
    shows during loading either. */
 if(!data||!data.rules_accepted){
  $("nav").innerHTML="";$("mainNav").style.display="none";
  return;}
 $("mainNav").style.display="";
 /* Short visible labels so six items fit a narrow phone
    without truncation; the full name stays in aria-label. */
 const items=[["home",t("navHome"),t("navHomeFull")],
  ["buy",t("navBuy"),t("navBuyFull")],
  ["subs",t("navSubs"),t("navSubsFull")]];
 if(!data||!data.features||data.features.wallet)
  items.push(["wallet",t("navWallet"),t("navWalletFull")]);
 items.push(["more",t("navMore"),t("navMoreFull")]);
 if(data&&data.panel&&(data.panel.sellable||data.panel.panel))
  items.splice(3,0,["panel",t("navPanel"),t("navPanelFull")]);
 $("nav").innerHTML=items.map(i=>'<button class="'+
  (tab===i[0]?"active":"")+'" data-nav="'+i[0]+
  '" aria-label="'+esc(i[2])+'" title="'+esc(i[2])+'"'+
  (tab===i[0]?' aria-current="page"':"")+
  ' onclick="go(\\''+i[0]+'\\')">'+i[1]+"</button>").join("");}
const formDraft={};
function saveDraft(){document.querySelectorAll(
 "#view input,#view textarea,#view select").forEach(el=>{
  if(el.id&&el.type!=="file"&&el.type!=="password")
   formDraft[el.id]=el.value;});}
function restoreDraft(){document.querySelectorAll(
 "#view input,#view textarea,#view select").forEach(el=>{
  if(el.id&&el.id in formDraft&&el.type!=="file"&&
     el.type!=="password")
   el.value=formDraft[el.id];});}
window.go=t=>{if(!data||!data.rules_accepted)return;
 saveDraft();tab=t;if(t==="subs")subView="hub";
 render();window.scrollTo(0,0);};
window.subGo=v=>{if(!data||!data.rules_accepted)return;
 saveDraft();subView=v;render();
 window.scrollTo(0,0);};
async function copyText(text){
 text=String(text==null?"":text);
 if(!text){toast(t("copyNone"),1);return;}
 try{if(navigator.clipboard&&window.isSecureContext!==false){
   await navigator.clipboard.writeText(text);
   toast(t("copied"));return;}}catch(e){}
 // Fallback for Telegram webviews without clipboard API.
 const savedFocus=captureFocus();
 try{const ta=document.createElement("textarea");
  ta.value=text;ta.setAttribute("readonly","");
  ta.style.position="fixed";ta.style.opacity="0";
  document.body.appendChild(ta);ta.select();
  ta.setSelectionRange(0,text.length);
  const ok=document.execCommand("copy");
  document.body.removeChild(ta);
  restoreFocus(savedFocus);
  if(ok){toast(t("copied"));return;}}catch(e){
  restoreFocus(savedFocus);}
 toast(t("copyManual"),1);}
window.copyText=copyText;
window.copySub=(id,field)=>{const s=(data.subs||[]).find(
 x=>x.id===id);if(s)copyText(s[field]||"");};
window.copyReferral=()=>copyText(
 (data.referral&&data.referral.link)||"");
window.copyCard=()=>copyText(
 ((data.card&&data.card.number)||"").replace(/ /g,""));
window.deliveryText="";
function showDelivery(message,delivery){
 // Credentials/delivery stay on screen with a copy button
 // until the buyer closes them; never a vanishing toast.
 window.deliveryText=delivery||"";
 openSheet('<h2 style="margin:0 0 8px">'+esc(message)+'</h2>'+
  '<div class="mono" style="white-space:pre-wrap">'+
  esc(window.deliveryText)+'</div>'+
  '<p class="muted">'+t("deliveryKeep")+'</p>'+
  '<button class="block" onclick="copyText(window.deliveryText)">'+
  t("copyDelivery")+'</button><br>'+
  '<button class="ghost block" onclick="closeSheet()">'+t("close")+'</button>');}
function showResult(r){
 if(r&&r.delivery)showDelivery(r.message||t("done"),r.delivery);
 else toast((r&&r.message)||t("done"));}
function banner(sec){const b=(data.section_banners||{})[sec]||
 (sec==="start"?data.start_banner:"");
 return b?'<img class="banner" alt="" src="'+esc(b)+'">':"";}
function trustCard(){
 const tc=data.trust_channel||{};
 return tc.link?'<div class="card"><h2>✅ '+esc(tc.title||
 t("trustTitle"))+'</h2><p class="muted">'+
 esc((data.texts||{}).trust_intro||"")+
 '</p><a class="btn-link ghost" href="'+esc(tc.link)+'" target="_blank" rel="noopener">'+
 t("trustView")+'</a></div>':"";}
function readableAccent(color){
 const m=/^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(
  String(color||"").trim());
 if(!m)return "";
 let hex=m[1];
 if(hex.length===3)hex=hex.split("").map(c=>c+c).join("");
 const rgb=[0,2,4].map(i=>parseInt(hex.slice(i,i+2),16));
 const lum=c=>{const f=v=>{v/=255;return v<=0.03928?v/12.92:
  Math.pow((v+0.055)/1.055,2.4);};
  return 0.2126*f(c[0])+0.7152*f(c[1])+0.0722*f(c[2]);};
 const bg=lum([13,33,41]); /* #0d2129 active-tab surface */
 for(let step=0;step<=25;step++){
  const f=step*0.04;
  const mixed=rgb.map(v=>Math.round(v*(1-f)+255*f));
  if((lum(mixed)+0.05)/(bg+0.05)>=4.6)
   return "#"+mixed.map(v=>v.toString(16).padStart(2,"0"))
    .join("");}
 return "#ffffff";}
function render(){
 if(!data)return;
 const savedFocus=captureFocus();
 $("brand").textContent=data.brand;$("brand").title=data.brand||"";
 const ap=data.appearance||{};
 if(ap.accent_color){document.documentElement.style.setProperty(
  "--accent",ap.accent_color);
  /* Dark accent as TEXT on the dark background is unreadable
     (price/link/active tab/focus): derive a readable variant
     for text/focus only; the stored accent is untouched. */
  const readable=readableAccent(ap.accent_color);
  if(readable)document.documentElement.style.setProperty(
   "--accent-text",readable);}
 const logo=ap.panel_logo_url||ap.logo_url;
 if(logo)$("logo").innerHTML='<img alt="" src="'+esc(logo)+'">';
 setServerOnline(data.server_online);
 nav();
 if(!data.rules_accepted){$("view").innerHTML=
  '<div class="card"><h2>'+t("rulesTitle")+'</h2><pre>'+esc(data.rules)+
  '</pre><br><button class="block" id="acceptRulesBtn" onclick="acceptRules()">'+t("rulesAccept")+'</button></div>';
  restoreFocus(savedFocus);return;}
 ({home:vHome,buy:vBuy,subs:vSubs,wallet:vWallet,panel:vPanel,more:vMore}[tab]||vHome)();
 restoreDraft();restoreFocus(savedFocus);}
window.acceptRules=async()=>{try{await api("rules/accept?scope="+encodeURIComponent(SCOPE),{});
 }catch(e){toast(e.message,1);return;}
 try{
 /* Land on home deterministically, and move focus with the
    screen change: the accept button is gone after load(),
    so without this focus falls to <body> and keyboard /
    screen-reader users lose their place. */
 tab="home";subView="hub";await load();window.scrollTo(0,0);
 const el=document.querySelector('[data-nav="home"]')||$("view");
 if(el)el.focus({preventScroll:true});}
catch(e){/* Acceptance already succeeded server-side; a failed
   refresh must not read as a failed acceptance. */
 toast(t("rulesRefreshFail"),1);}};
function offerCard(o,renew){
 return '<div class="card"><div class="row"><h2 style="margin:0">🎮 '+esc(o.title)+
 '</h2><span class="spacer"></span><span class="price">'+money(o.price)+'</span></div>'+
 '<p class="muted"><span class="chip">'+esc(o.category||t("gaming"))+'</span> '+t("duration")+esc(o.duration_text||((o.months?fa(o.months)+" "+t("month"):"")+(o.months&&o.days?" + ":"")+(o.days?fa(o.days)+" "+t("day"):"")))+
 ' · '+t("volume")+esc(o.cap_text)+' · '+t("devices")+fa(o.max_clients)+'</p>'+
 '<button class="block" onclick="checkout(\\''+o.id+"','"+(renew||"")+'\\')">'+
 (renew?t("renewPlan"):t("buy"))+"</button></div>";}
function groupedOffers(renew){
 const cats=[];data.offers.forEach(o=>{const c=o.category||t("gaming");if(!cats.includes(c))cats.push(c);});
 return cats.map(c=>'<h2 style="font-size:14px;margin:14px 2px 8px">— '+esc(c)+'</h2>'+
  data.offers.filter(o=>(o.category||t("gaming"))===c).map(o=>offerCard(o,renew)).join("")).join("");}
function vHome(){
 let h=banner('start');
 if(data.wallet&&data.wallet.enabled)h+='<div class="card"><div class="row"><div><div class="muted">'+t("walletBalance")+'</div>'+
 '<div class="big">'+money(data.wallet.balance)+'</div></div><span class="spacer"></span>'+
 '<button class="ghost" onclick="go(\\'wallet\\')">'+t("topup")+'</button></div></div>';
 if(data.subs.length){const s=data.subs[0];
  h+='<div class="card"><h2>'+t("yourSub")+'</h2><p class="muted">'+esc(s.username)+
  ' · '+(s.status==="active"?t("active"):t("inactive"))+' · '+t("expiry")+esc(s.expires_text)+
  '</p><button class="block ghost" onclick="go(\\'subs\\')">'+t("viewSub")+'</button></div>';}
 if(data.trial_days)h+='<div class="card"><h2>'+t("freeTrial")+'</h2><p class="muted">'+
  t("trialText",{days:fa(data.trial_days)})+'</p>'+
  '<button class="block" onclick="claimTrial()">'+t("activateTrial")+'</button></div>';
 h+='<h2 style="font-size:15px;margin:16px 2px 10px">'+t("gamingPlans")+'</h2>';
 h+=data.offers.length?groupedOffers(""):
  '<div class="card"><div class="empty">'+t("noPlan")+'</div></div>';
 h+=trustCard();$("view").innerHTML=h;}
function vBuy(){
 $("view").innerHTML=banner('buy')+'<div class="card" style="white-space:pre-line;line-height:1.9">'+esc((data.texts||{}).buy_intro||t("buyIntro"))+'</div>'+
 (data.offers.length?groupedOffers(""):
 '<div class="card"><div class="empty">'+t("noPlan")+'</div></div>');}
function vSubs(){
 if(subView==="hub"){const showPanels=data.panel&&
   (data.panel.sellable||data.panel.panel);
  $("view").innerHTML=
  '<div class="card"><h2>'+t("subsPanels")+'</h2>'+
  '<p class="muted">'+t("whichView")+'</p>'+
  (showPanels?'<button class="block" onclick="subGo(\\'panels\\')">'+t("myPanels")+'</button><br>':"")+
  '<button class="block ghost" onclick="subGo(\\'subs\\')">'+t("mySubs")+'</button></div>';return;}
 if(subView==="panels"){vPanel();return;}
 if(!data.subs.length){$("view").innerHTML=
  '<div class="card"><h2>'+t("mySubs")+'</h2><div class="empty">'+t("noSubs")+'<br><br>'+
  '<button onclick="go(\\'buy\\')">'+t("buySub")+'</button></div></div>';return;}
 $("view").innerHTML=data.subs.map(s=>
 '<div class="card"><div class="row"><h2 style="margin:0">🎮 '+esc(s.username)+'</h2>'+
 '<span class="spacer"></span><span class="chip'+(s.status==="active"?"":" off")+'">'+
 (s.status==="active"?t("activeShort"):t("inactiveShort"))+'</span></div>'+
 '<p class="muted">'+t("expiry")+esc(s.expires_text)+(s.days_left!=null?" · "+fa(s.days_left)+t("daysLeft"):"")+
 '<br>'+t("usage")+esc(s.usage_text)+t("of")+esc(s.cap_text)+' · '+t("devices")+fa(s.max_clients)+
 '<br>'+t("registeredIps")+' ('+fa(s.registered_ips.length)+t("of")+fa(s.max_clients)+'):</p>'+
 (s.registered_ips.length?s.registered_ips.map(ip=>
  '<div class="row"><span class="mono" style="flex:1;margin:2px 0">'+esc(ip)+'</span></div>').join("")
  :'<p class="muted">—</p>')+
 (s.dns_primary?'<span class="muted">Primary DNS</span><div class="row"><span class="mono" style="flex:1;margin:2px 0">'+esc(s.dns_primary)+'</span><button class="ghost" aria-label="Copy Primary DNS" onclick="copySub(\\''+s.id+'\\',\\'dns_primary\\')">'+t("copyLink")+'</button></div>':"")+
 (s.dns_secondary?'<span class="muted">Secondary DNS</span><div class="row"><span class="mono" style="flex:1;margin:2px 0">'+esc(s.dns_secondary)+'</span><button class="ghost" aria-label="Copy Secondary DNS" onclick="copySub(\\''+s.id+'\\',\\'dns_secondary\\')">'+t("copyLink")+'</button></div>' :(s.dns_primary&&s.single_dns_note?'<p class="muted" role="note">'+esc(s.single_dns_note)+'</p>':""))+
 '<span class="muted">'+t("subLink")+'</span><div class="mono">'+esc(s.subscription_url)+'</div>'+
 '<div class="row"><button class="ghost" onclick="copySub(\\''+s.id+'\\',\\'subscription_url\\')">'+t("copyLink")+'</button>'+
 '<a class="btn-link ghost" href="'+esc(s.subscription_url)+'" target="_blank" rel="noopener">'+t("open")+'</a></div>'+
 '<label for="manual-ip-'+s.id+'">'+t("manualIp")+'</label>'+
 '<div class="row"><input id="manual-ip-'+s.id+'" type="text" '+
 'dir="ltr" inputmode="text" autocomplete="off" '+
 'placeholder="203.0.113.10" style="flex:1;min-width:140px"></div>'+
 ((data.ip_register_no_password||s.ip_register_no_password)?"":
 '<label for="pw-'+s.id+'">'+t("ipPassword")+'</label>'+
 '<div class="row"><input id="pw-'+s.id+'" type="password" '+
 'autocomplete="off" value="'+esc(s.reg_password||"")+'" '+
 'placeholder="'+t("ipPassword")+'" style="flex:1;min-width:140px"></div>')+
 '<div class="row"> '+
 '<button onclick="registerIp(\\''+s.id+'\\')">'+t("registerIp")+'</button></div>'+
 '<p class="muted">'+t("ipReplaceNote")+'</p>'+
 '<div class="row" style="margin-top:8px">'+
 (s.expires_at?'<button class="ghost" onclick="renewSub(\\''+s.id+'\\')">'+t("renew")+'</button>':"")+
 ((s.expires_at||s.auto_renew)?'<button class="ghost" onclick="autoRenew(\\''+s.id+"',"+(!s.auto_renew)+')">'+
 (s.auto_renew?t("autoRenewOff"):t("autoRenewOn"))+'</button>':"")+
 '</div></div>'
 ).join("");}
window.renewSub=id=>{$("view").innerHTML=
 '<h2 style="font-size:15px;margin:4px 2px 10px">'+t("renewSubTitle")+'</h2>'+
 (data.offers.length?groupedOffers(id):
  '<div class="card"><div class="empty">'+t("noRenewPlan")+'<br><br>'+
  '<button class="ghost" onclick="go(\\'subs\\')">'+t("backToSub")+'</button></div></div>');
 window.scrollTo(0,0);};
function vWallet(){
 const w=data.wallet;
 const pr=data.profile||{};
 const vals={id:t("idLabel")+'<span dir="ltr">'+esc(pr.telegram_user_id||"")+'</span>',
 referral_code:t("refCode")+esc(pr.referral_code||""),
 username:t("username")+(pr.username?'@'+esc(pr.username):'—'),
 subs:t("dnsSubs")+fa(pr.subs),orders:t("ordersCount")+fa(pr.orders),
 invited:t("invited")+fa(pr.invited),
 balance:t("walletBalanceColon")+money(pr.balance),
 transactions:t("recentTx")+fa((w.txs||[]).length)};
 const lay=data.profile_layout||{};const hidden=lay.hidden||[];
 const fields=(lay.order||Object.keys(vals)).filter(k=>!hidden.includes(k)&&vals[k]);
 let h=banner('wallet')+'<div class="card"><h2>'+esc((data.texts||{}).wallet_intro||t("profile"))+
 '</h2><p class="muted">'+fields.map(k=>vals[k]).join('<br>')+'</p></div>';
 h+='<div class="card"><div class="muted">'+t("walletBalance")+'</div><div class="big">'+
 money(w.balance)+'</div>'+
 ((data.cashback&&data.cashback.card_percent)?
 '<p class="muted">'+t("cashback")+fa(data.cashback.card_percent)+t("percent")+'</p>':"")+'</div>';
 if(w.enabled){h+='<div class="card"><h2>'+t("topupWallet")+'</h2><div class="grid">'+
  w.charge_amounts.map(a=>'<button class="ghost" onclick="chargeWallet('+a+')">'+
  money(a)+'</button>').join("")+'</div>'+
  '<label for="chargeAmt">'+t("customAmount")+'</label><div class="row" style="margin-top:10px"><input id="chargeAmt" inputmode="numeric" '+
  'placeholder="'+t("customAmount")+'" style="flex:1;min-width:150px">'+
  '<button onclick="chargeWallet(0)">'+t("topup")+'</button></div>'+
  '<p class="muted">'+t("minimum")+money(w.min_charge)+'</p></div>';
  h+='<div class="card"><h2>'+t("giftCode")+'</h2><div class="row">'+
  '<label for="giftCode">'+t("giftCodeShort")+'</label><input id="giftCode" placeholder="'+t("giftCodeShort")+'" style="flex:1;min-width:150px">'+
  '<button onclick="redeemGift()">'+t("apply")+'</button></div></div>';}
 if(w.enabled)h+='<div class="card"><h2>'+t("transfer")+'</h2>'+
  '<p class="muted">'+t("transferHint")+'</p>'+
  '<label for="transferTarget">'+t("recipientId")+'</label><input id="transferTarget" inputmode="numeric" placeholder="'+t("recipientId")+'">'+
  '<label for="transferAmt">'+t("transferAmount")+'</label><input id="transferAmt" inputmode="numeric" placeholder="'+t("amountToman")+'">'+
  '<button class="block ghost" onclick="transferWallet()">'+t("checkTransfer")+'</button></div>';
 const r=data.referral;const f=data.features||{};
 if(f.referral!==false)h+='<div class="card"><h2>'+t("referral")+'</h2><p class="muted">'+
 t("referralText",{percent:fa(r.percent)+t("percent"),invited:fa(r.invited),earned:money(r.earned)})+'</p>'+
 (r.link?'<div class="mono">'+esc(r.link)+'</div><button class="ghost" onclick="copyReferral()">'+t("copyInvite")+'</button>':"")+"</div>";
 h+='<div class="card"><h2>'+t("myOrders")+'</h2>'+
 (data.orders.length?data.orders.map(o=>'<p class="muted"><b>'+esc(o.code)+'</b> · '+
  esc(o.title)+' · '+money(o.price)+' · '+esc(o.status_text)+
  (o.wallet_amount&&o.external_amount?'<br>'+t("fromWallet")+money(o.wallet_amount)+
   ' · '+t("externalPay")+money(o.external_amount):"")+
  (o.reject_reason?"<br>❌ "+esc(o.reject_reason):"")+
  (o.can_continue_payment?'<br><button class="ghost" onclick="continuePayment(\\''+o.id+
   '\\')">'+t("continuePay")+'</button>':"")+
  (o.status==="rejected"&&(o.payment_method==="card"||o.payment_method==="split:card")?'<br><button class="ghost" onclick="resendReceipt(\\''+o.id+
   '\\')">'+t("resendReceipt")+'</button>':"")+"</p>").join(""):
  '<div class="empty">'+t("noOrders")+'</div>')+"</div>";
 if(w.txs.length)h+='<div class="card"><h2>'+t("lastTx")+'</h2>'+
  w.txs.map(tx=>'<p class="muted">'+(tx.amount>0?"➕ ":"➖ ")+money(Math.abs(tx.amount))+
  ' · '+esc(tx.kind_label||tx.kind)+' · '+esc(tx.created_text)+"</p>").join("")+"</div>";
 $("view").innerHTML=h;}
function vPanel(){
 const p=data.panel;if(!p||(!p.sellable&&!p.panel)){go("home");return;}
 const c=p.card;
 const details='<details><summary>'+t("detailsPrices")+'</summary>'+
 '<p class="muted">'+t("panelDetails",{dns:money(c.display_dns_price),
  cap:capText(p.panel?p.panel.max_users:p.max_users),
  fixed:money(c.fixed_hourly),user:money(c.user_hourly),
  monthly:money(c.monthly_per_user)})+'</p></details>';
 let h="";
 const products=(p.products||[]).map(o=>'<p class="muted"><b>'+
  esc(o.summary)+'</b></p><button class="block ghost" '+
  'onclick="checkoutPanel(&quot;'+o.id+'&quot;)">'+
  (p.panel?t("renewPanelProduct"):t("buyPanelProduct"))+
  '</button>').join("");
 const productsCard=products?'<div class="card"><h2>'+
  t("panelProducts")+'</h2>'+products+'</div>':"";
 if(p.panel){h+='<div class="card"><h2>'+t("panelReady")+'</h2>'+
  '<p class="muted">'+t("panelLoginInfo")+'</p>'+
  '<p>'+t("panelName")+'<b dir="ltr">'+esc(p.panel.username)+'</b>'+
  '<br>'+t("loginAddress")+'<span dir="ltr">'+esc(p.panel.login_url)+'</span>'+
  '<br>'+t("usernameColon")+'<b dir="ltr">'+esc(p.panel.username)+'</b>'+
  '<br>'+t("passwordColon")+'••••••••••'+
  '<br>'+t("panelTypeColon")+esc(p.panel.billing_label||"")+
  (p.panel.billing_mode==="manual"?
   '<br>'+t("panelTermColon")+esc(p.panel.term_text||t("unlimited"))+
   '<br>'+esc(p.panel.traffic_cap_text||""):
   '<br>'+t("panelBalance")+'<b>'+esc(p.panel.balance_text)+' '+t("toman")+'</b>')+
  '<br>'+t("statusColon")+(p.panel.active?t("active"):t("stopped"))+
  '<br>'+capText(p.panel.max_users)+
  '<br>'+t("panelUsers")+fa(p.panel.users||0)+
  '<br>'+t("minCharge")+money(c.min_charge)+'</p>'+
  (p.panel.billing_mode==="manual"?"":'<div class="grid">'+(c.charge_amounts||[]).map(a=>'<button class="ghost" onclick="chargePanelAmt('+a+')">'+money(a)+'</button>').join("")+'</div>'+
  '<label for="panelAmt">'+t("chargeAmount")+'</label><div class="row"><input id="panelAmt" inputmode="numeric" placeholder="'+t("chargeAmount")+'" '+
  'style="flex:1;min-width:150px"><button onclick="chargePanel()">'+t("chargePanelWallet")+'</button></div>'+
  '<p class="muted">'+t("minCharge")+money(c.min_charge)+'</p>')+
  '<a class="btn-link" href="'+esc(p.panel.login_url)+'" target="_blank" rel="noopener">'+t("enterPanel")+'</a>'+
  '<button class="ghost block" onclick="copyPanelInfo()">'+t("copyPanelInfo")+'</button>'+
  '<p class="muted">'+t("nextSteps")+'</p>'+
  '<p class="muted">'+t("passwordNote")+'</p>'+
  details+'</div>'+productsCard;}
 else if(p.cap_reached)h+='<div class="card"><div class="empty">'+t("panelCap")+'</div></div>';
 else{h+='<div class="card"><h2>'+t("myPanels")+'</h2><p class="muted">'+t("noPanel")+'</p><h2>'+t("createPanelTitle")+'</h2>'+
  '<p class="muted">'+t("createPanelText",{amount:money(p.min_balance)})+
  '<br>'+capText(p.max_users)+'</p>'+
  '<button class="block" onclick="createPanel()">'+t("createPanel")+'</button>'+
  (p.trial_days?'<br><button class="ghost block" onclick="panelTrial()">'+
   t("panelTrial",{days:fa(p.trial_days),
    cap:capText(p.trial_max_users)})+'</button>':"")+details+"</div>"+productsCard;}
 $("view").innerHTML=h;}
function deptLabel(d){
 const known={"فروش":"deptSales","فنی DNS":"deptTech",
  "مالی":"deptFinance","پشتیبانی":"deptSupport"};
 return known[d]?t(known[d]):d;}
function vMore(){
 const f=data.features||{};
 let h=banner('trust')+trustCard();

 h+='<div class="card"><h2>'+t("education")+'</h2>'+
 (data.education||[]).map(e=>'<p class="muted"><b>'+esc(e.title)+'</b><br>'+esc(e.body)+'</p>').join("")+'</div>';
 if(f.support!==false&&f.tickets!==false){h+='<div class="card"><h2>'+t("support")+'</h2>'+
 (data.support?'<p class="muted">'+t("supportColon")+esc(data.support)+"</p>":"")+
 '<label for="ticketDept">'+t("department")+'</label><select id="ticketDept">'+
 (data.ticket_departments||["فروش"]).map(d=>'<option value="'+esc(d)+'">'+esc(deptLabel(d))+'</option>').join("")+'</select>'+
 '<label for="ticketText">'+t("ticketText")+'</label><textarea id="ticketText" placeholder="'+t("ticketPlaceholder")+'"></textarea>'+
 '<button class="block" onclick="sendTicket()">'+t("sendTicket")+'</button>'+
 data.tickets.map(tk=>'<p class="muted">🎫 '+esc(tk.text)+' · '+
  esc(tk.status_text||(tk.status==="answered"?t("answered"):
   tk.status==="closed"?t("closed"):t("openStatus")))+
  (tk.department?" · "+esc(tk.department):"")+
  (tk.reply?'<br>'+t("supportReply")+esc(tk.reply):"")+
  "</p>"+(tk.status!=="closed"&&tk.id?
   '<textarea id="ticketReply'+tk.id+'" placeholder="'+
   t("ticketPlaceholder")+'"></textarea>'+
   '<button class="block" onclick="replyTicket('+tk.id+
   ')">'+t("sendTicket")+"</button>":"")).join("")+
  "</div>";}
 h+='<div class="card"><h2>'+t("faq")+'</h2><pre>'+esc(data.faq)+"</pre></div>";
 if(f.rules!==false)h+='<div class="card"><h2>'+t("rules")+'</h2><pre>'+esc(data.rules)+"</pre></div>";
 $("view").innerHTML=h;}
// ---- payment sheet ----
let payCtx=null;
let sheetReturnFocus=null;
function openSheet(html){
 const alreadyOpen=$("sheet").classList.contains("open");
 /* sheetReturnFocus is captured only when the sheet first
    opens; re-rendering an open sheet (discount quote, method
    switch) must not overwrite it with an element inside the
    sheet, and must keep the inner focus identity instead of
    jumping to the first field. */
 const innerFocus=alreadyOpen?captureFocus():null;
 if(!alreadyOpen)sheetReturnFocus=captureFocus();
 $("sheetBox").innerHTML=html;$("sheet").className="sheet open";
 const heading=$("sheetBox").querySelector("h2");
 $("sheetBox").setAttribute("aria-label",
  heading&&heading.textContent.trim()?heading.textContent.trim():t("dialog"));
 if(innerFocus&&restoreFocus(innerFocus))return;
 /* Initial focus goes to an explicit target or the first
    button, never a text field: the buy sheet used to open
    focused on the discount-code input with the keyboard up,
    covering the payment methods. */
 const box=$("sheetBox");
 const first=box.querySelector("[data-autofocus]")||
  box.querySelector("button:not([disabled])")||
  box.querySelector("input,textarea,select");
 if(first)first.focus();}
window.closeSheet=()=>{$("sheet").className="sheet";
 restoreFocus(sheetReturnFocus);sheetReturnFocus=null;};
$("sheet").addEventListener("click",e=>{if(e.target.id==="sheet")closeSheet();});
document.addEventListener("keydown",e=>{
 if(!$("sheet").classList.contains("open"))return;
 if(e.key==="Escape"){closeSheet();return;}
 if(e.key!=="Tab")return;
 const items=Array.from($("sheetBox").querySelectorAll(
  "input,textarea,select,button:not([disabled]),a[href]"))
  .filter(el=>el.offsetParent!==null);
 if(!items.length)return;
 const first=items[0],last=items[items.length-1];
 if(e.shiftKey&&document.activeElement===first){
  e.preventDefault();last.focus();}
 else if(!e.shiftKey&&document.activeElement===last){
  e.preventDefault();first.focus();}});
function paySheet(title,amount,methods,extra,allowSplit){
 // Keep the whole context so a discount quote can re-render
 // the sheet with the exact payable amount and split shares.
 const prev=payCtx||{};
 payCtx={title:title,amount:amount,baseAmount:amount,
  methods:methods||[],
  extra:extra||"",allowSplit:!!allowSplit,
  balance:(data.wallet&&data.wallet.balance)||0,
  path:prev.path||"",body:prev.body||{},
  method:prev.method||"",receiptText:prev.receiptText||"",
  receiptImage:prev.receiptImage||"",
  receiptName:prev.receiptName||"",off:0,
  discount:"",quotedCode:null,quoteStale:false};
 renderPaySheet();
 if(payCtx.path==="buy"||payCtx.path==="panel/buy")quoteDiscount(false);}
function renderPaySheet(){
 const amount=payCtx.amount,balance=payCtx.balance;
 const cardBlocked=!!data.card_blocked_after_first;
 const usable=payCtx.methods.filter(m=>
  !(cardBlocked&&m.id==="card"));
 const splitOk=payCtx.allowSplit&&
  usable.some(m=>m.id==="wallet")&&balance>0&&balance<amount;
 let shown=[];
 usable.forEach(m=>{
  if(m.id==="wallet"){if(balance>=amount&&amount>0)shown.push(m);return;}
  if(splitOk)shown.push({id:"split:"+m.id,label:
   t("splitLabel",{method:m.id==="card"?t("cardShort"):m.label,
    wallet:money(balance),rest:money(amount-balance),
    kind:m.id==="card"?t("cardToCard"):t("online")})});
  shown.push(m);});
 if(!shown.some(m=>m.id===payCtx.method))
  payCtx.method=(shown[0]||{}).id||"";
 const dead=!shown.length;
 let notice="";
 if(cardBlocked)notice='<p class="muted">'+
  (dead?t("cardAfterFirstDead"):t("cardAfterFirst"))+'</p>';
 else if(dead)notice='<p class="muted">'+
  (payCtx.methods.some(m=>m.id==="wallet")?
   t("walletShortNoPay"):t("noPayMethod"))+'</p>';
 const discountVal=($("discount")||{}).value||payCtx.discount||"";
 openSheet('<h2 style="margin:0 0 8px">'+esc(payCtx.title)+'</h2>'+
 '<p class="muted">'+t("payable")+'<b class="price">'+
 money(amount)+'</b>'+
 (payCtx.off?t("discountApplied")+money(payCtx.off):"")+
 (payCtx.allowSplit?t("walletBalanceBr")+money(balance):"")+
 '</p>'+notice+(payCtx.extra||"")+
 (payCtx.quoteStale?'<p class="muted" role="status">'+
  t("quoteStale")+'</p>':"")+
 '<div id="methods" role="radiogroup" '+
 'aria-label="'+t("payMethod")+'">'+shown.map(m=>'<button type="button" '+
  'class="method'+
  (m.id===payCtx.method?" sel":"")+'" data-m="'+esc(m.id)+
  '" role="radio" tabindex="'+(m.id===payCtx.method?"0":"-1")+
  '" aria-checked="'+
  (m.id===payCtx.method?"true":"false")+'"'+
  (m.id===payCtx.method?' data-autofocus="1"':"")+
  ' onclick="pickMethod(this)">'+
  (m.id==="card"?"💳 ":m.id==="wallet"?"👛 ":
   m.id.indexOf("split:")===0?"👛 ":"🌐 ")+esc(m.label)+
  "</button>").join("")+"</div>"+
 '<div id="cardBox"></div>'+
 '<button class="block" id="payBtn" onclick="submitPay()"'+
 (dead||payCtx.quoteStale?" disabled":"")+'>'+
 (dead?t("payImpossible"):payCtx.quoteStale?
  t("reapplyDiscount"):t("pay"))+
 '</button><br><button class="ghost block" '+
 'onclick="closeSheet()">'+t("cancel")+'</button>');
 const d=$("discount");
 if(d){d.value=discountVal;
  d.addEventListener("input",()=>{
   if(!payCtx||(payCtx.path!=="buy"&&payCtx.path!=="panel/buy")||payCtx.quoteStale)return;
   if(d.value.trim()===payCtx.quotedCode)return;
   /* The displayed amount belongs to the previously quoted
      code: editing the input voids it (back to the base price,
      no discount) and payment stays disabled until the buyer
      re-applies and gets a fresh quote. */
   payCtx.quoteStale=true;payCtx.off=0;
   payCtx.amount=payCtx.baseAmount;
   const receipt=($("receipt")||{}).value;
   if(receipt!=null)payCtx.receiptText=receipt;
   renderPaySheet();});}
 const methodsEl=$("methods");
 if(methodsEl)methodsEl.addEventListener("keydown",e=>{
  if(!["ArrowDown","ArrowUp","ArrowLeft","ArrowRight","Home","End"]
   .includes(e.key))return;
  const items=Array.from(methodsEl.querySelectorAll(".method"));
  const i=items.indexOf(document.activeElement);
  if(i<0)return;
  e.preventDefault();
  const rtl=document.documentElement.dir==="rtl";
  const d=e.key==="ArrowDown"?1:e.key==="ArrowUp"?-1:
   (e.key==="ArrowRight")!==rtl?1:-1;
  const next=e.key==="Home"?items[0]:
   e.key==="End"?items[items.length-1]:
   items[(i+d+items.length)%items.length];
  if(next){pickMethod(next);next.focus();}});
 const sel=document.querySelector(".method.sel")||
  document.querySelector(".method");
 if(sel)pickMethod(sel);}
async function quoteDiscount(manual){
 if(!payCtx||(payCtx.path!=="buy"&&payCtx.path!=="panel/buy")){if(manual)toast(t("noDiscount"));return;}
 const qpath=payCtx.path;
 const code=(($("discount")||{}).value||"").trim();
 payCtx.discount=code;
 if(!manual&&code)return;
 try{const q=await api("buy/quote?scope="+
   encodeURIComponent(SCOPE),
   {offer_id:payCtx.body.offer_id,discount_code:code});
  if(!payCtx||payCtx.path!==qpath)return;
  payCtx.quotedCode=code;payCtx.quoteStale=false;
  payCtx.amount=q.amount;payCtx.off=q.off;
  payCtx.balance=q.balance;
  const receipt=($("receipt")||{}).value;
  if(receipt!=null)payCtx.receiptText=receipt;
  renderPaySheet();
  if(manual)toast(q.off?t("discountAppliedToast")+money(q.off)
   :t("noDiscount"));
 }catch(e){if(manual){
   /* A failed re-quote also voids the displayed amount: it may
      belong to a code that no longer applies. */
   if(payCtx&&payCtx.path===qpath&&!payCtx.quoteStale){
    payCtx.quoteStale=true;payCtx.off=0;
    payCtx.amount=payCtx.baseAmount;renderPaySheet();}
   toast(e.message,1);}}}
window.quoteDiscount=quoteDiscount;
window.pickMethod=el=>{if(!el||!payCtx)return;
 // Switching method never wipes the typed receipt/image.
 const oldReceipt=$("receipt");
 if(oldReceipt)payCtx.receiptText=oldReceipt.value;
 payCtx.method=el.dataset.m;
 document.querySelectorAll(".method").forEach(b=>{
  b.classList.toggle("sel",b===el);
  b.tabIndex=b===el?0:-1;
  b.setAttribute("aria-checked",b===el?"true":"false");});
 const walletCharge=payCtx.path==="wallet/charge"||
  payCtx.path==="panel/charge";
 const splitCard=payCtx.method==="split:card";
 $("cardBox").innerHTML=(payCtx.method==="card"||splitCard)&&data.card?
  '<p class="muted">'+(splitCard?
   t("splitCardText",{wallet:money(payCtx.balance),
    rest:money(payCtx.amount-payCtx.balance)}):
   t("cardText",{amount:money(payCtx.amount)}))+
  (walletCharge?t("receiptPhotoOnly"):t("receiptTextOnly"))+
  t("afterApproval")+'</p><div class="mono">'+
  esc(data.card.number)+'</div><p class="muted">'+t("holder")+
  esc(data.card.holder)+'</p>'+
  '<button class="ghost" onclick="copyCard()">'+t("copyCard")+'</button>'+
  (walletCharge?
   '<label for="receiptFile">'+t("receiptPhoto")+'</label><input type="file" id="receiptFile" accept="image/png,image/jpeg,image/webp">'+
   '<p class="muted" id="receiptName">'+
   esc(payCtx.receiptName||t("receiptPhotoAccepted"))+'</p>'
   :'<label for="receipt">'+t("receiptLabel")+'</label>'+
    '<textarea id="receipt" placeholder="'+t("receiptPlaceholder")+'"></textarea>'):"";
 const receipt=$("receipt");
 if(receipt)receipt.value=payCtx.receiptText||"";
 const rf=$("receiptFile");
 if(rf)rf.addEventListener("change",()=>{const f=rf.files[0];if(!f)return;
  if(f.size>600*1024){toast(t("receiptTooBig"),1);rf.value="";return;}
  const r=new FileReader();r.onload=()=>{payCtx.receiptImage=r.result;
   payCtx.receiptName=t("receiptChosen")+f.name;
   $("receiptName").textContent=payCtx.receiptName;};
  r.readAsDataURL(f);});};
const digits=v=>String(v||"").replace(/[۰-۹]/g,d=>"۰۱۲۳۴۵۶۷۸۹".indexOf(d)).replace(/[٠-٩]/g,d=>"٠١٢٣٤٥٦٧٨٩".indexOf(d)).replace(/[^0-9]/g,"");
async function submitPay(){
 if(busy||!payCtx||!payCtx.method)return;
 if(payCtx.quoteStale){
  toast(t("discountChanged"),1);
  const d=$("discount");if(d)d.focus();return;}
 /* Card (or split card) needs a receipt: warn while the sheet
    and the typed receipt are still on screen, not after a
    server rejection. Wallet-charge card takes an image only. */
 if(payCtx.method==="card"||payCtx.method==="split:card"){
  const walletCharge=payCtx.path==="wallet/charge"||
   payCtx.path==="panel/charge";
  const receiptText=(($("receipt")||{}).value||"").trim();
  if(walletCharge&&!payCtx.receiptImage){
   invalidField("receiptFile",t("chooseReceiptPhoto"));return;}
  if(!walletCharge&&receiptText.length<4&&!payCtx.receiptImage){
   invalidField("receipt",
    t("enterReceipt"));return;}}
 busy=true;
 const btn=$("payBtn");btn.disabled=true;btn.textContent=t("working");
 const body=Object.assign({},payCtx.body,{method:payCtx.method,
  receipt_text:($("receipt")||{}).value||"",
  receipt_image:payCtx.receiptImage||"",
  discount_code:($("discount")||{}).value||""});
 const st=stableIdem(payCtx.path,body);
 body.idempotency_key=st.key;
 let r;
 try{
  r=await api(payCtx.path+"?scope="+encodeURIComponent(SCOPE),body);
 }catch(e){toast(e.message,1);btn.disabled=false;
  btn.textContent=t("pay");busy=false;return;}
 /* The operation succeeded: from here a refresh failure is NOT
    an operation failure, and the pay button is never re-armed
    for a second charge. */
 store.del(st.storeKey);
 closeSheet();
 showResult(r);
 if(r.payment_url){if(tg&&tg.openLink)tg.openLink(r.payment_url);
  else window.open(r.payment_url,"_blank");}
 try{await load();}
 catch(e){toast(t("refreshFail"),1);}
 busy=false;}
window.submitPay=submitPay;
const idem=()=>Date.now().toString(36)+Math.random().toString(36).slice(2,10);
// Stable idempotency key per identical request: if the response
// is lost (timeout/crash) and the buyer retries the same sheet
// or action, the same key is reused and the server replays the
// original result instead of creating a second order/charge.
// The key is cleared only after a successful response, so a
// deliberate repeat purchase gets a fresh key.
function sigHash(str){let h1=0x811c9dc5,h2=0x01000193;
 for(let i=0;i<str.length;i++){const c=str.charCodeAt(i);
  h1^=c;h1=Math.imul(h1,0x01000193);
  h2=Math.imul(h2^c,0x85ebca6b);h2^=h2>>>13;}
 return (h1>>>0).toString(36)+"_"+(h2>>>0).toString(36)+
  "_"+str.length.toString(36);}
function stableIdem(path,body){
 const k="rmd_idem_"+SCOPE+"_"+sigHash(path+"|"+JSON.stringify(body));
 let v=store.get(k);if(!v){v=idem();store.set(k,v);}
 return {key:v,storeKey:k};}
window.checkout=(offerId,renew)=>{
 const o=data.offers.find(x=>x.id===offerId);if(!o)return;
 payCtx={path:"buy",body:{offer_id:offerId,renew_user_id:renew||""}};
 paySheet((renew?t("renewColon"):t("buyColon"))+o.title,o.price,data.methods,
  '<label for="discount">'+t("discountOptional")+'</label><div class="row">'+
  '<input id="discount" placeholder="'+t("discountCode")+'" style="flex:1">'+
  '<button class="ghost" onclick="quoteDiscount(true)">'+t("applyDiscount")+'</button></div>',true);
 payCtx.path="buy";payCtx.body={offer_id:offerId,renew_user_id:renew||""};};
window.checkoutPanel=(offerId)=>{
 const o=((data.panel||{}).products||[]).find(x=>x.id===offerId);
 if(!o)return;
 payCtx={path:"panel/buy",body:{offer_id:offerId}};
 paySheet(o.summary,o.price,data.panel_methods||data.methods,
  '<label for="discount">'+t("discountOptional")+'</label><div class="row">'+
  '<input id="discount" placeholder="'+t("discountCode")+'" style="flex:1">'+
  '<button class="ghost" onclick="quoteDiscount(true)">'+t("applyDiscount")+'</button></div>',true);
 payCtx.path="panel/buy";payCtx.body={offer_id:offerId};};
window.chargeWallet=amt=>{
 const amount=amt||Number(digits(($("chargeAmt")||{}).value));
 if(!amt){
  const w=data.wallet||{};
  if(!amount||amount<(w.min_charge||0))
   return invalidField("chargeAmt",
    t("minTopup",{amount:money(w.min_charge)}));
  if(w.max_charge&&amount>w.max_charge)
   return invalidField("chargeAmt",
    t("maxTopup",{amount:money(w.max_charge)}));}
 payCtx={path:"wallet/charge",body:{amount:amount}};
 paySheet(t("chargeWalletTitle"),amount,data.charge_methods);
 payCtx.path="wallet/charge";payCtx.body={amount:amount};};
window.chargePanel=()=>{
 const amount=Number(digits(($("panelAmt")||{}).value));
 const min=(data.panel&&data.panel.card&&
  data.panel.card.min_charge)||0;
 if(!amount||amount<min)
  return invalidField("panelAmt",
   t("minPanelCharge",{amount:money(min)}));
 payCtx={path:"panel/charge",body:{amount:amount}};
 paySheet(t("chargePanelTitle"),amount,data.panel_methods);
 payCtx.path="panel/charge";payCtx.body={amount:amount};};
async function simple(path,body,after){
 if(busy)return false;busy=true;
 const st=stableIdem(path,body||{});
 let r;
 try{r=await api(path+"?scope="+encodeURIComponent(SCOPE),
  Object.assign({idempotency_key:st.key},body||{}));}
 catch(e){toast(e.message,1);busy=false;return false;}
 /* Success is final here: a failed refresh afterwards gets its
    own message and never turns the result into a failure (the
    caller may close its sheet on ok, e.g. receipt resend). */
 store.del(st.storeKey);
 showResult(r);
 try{await load();}
 catch(e){toast(t("refreshFail"),1);}
 if(after)after();
 busy=false;return true;}
window.chargePanelAmt=amt=>{const i=$("panelAmt");if(i)i.value=amt;chargePanel();};
window.copyPanelInfo=()=>{const p=data.panel&&data.panel.panel;if(!p)return;
 copyText(t("copyPanelText",{name:p.username,url:p.login_url}));};
window.claimTrial=()=>simple("trial",{});
window.panelTrial=()=>simple("panel/trial",{});
window.createPanel=()=>{
 const amount=(data.panel&&data.panel.min_balance)||0;
 const cap=(data.panel&&data.panel.max_users)||0;
 openSheet('<h2 style="margin:0 0 8px">'+t("confirmCreatePanel")+'</h2>'+
 '<p class="muted">'+t("confirmCreateText",{amount:money(amount)})+
 '<br>'+capText(cap)+'</p>'+
 '<button class="block" onclick="confirmCreatePanel('+
 amount+','+cap+')">'+t("confirmCreateBtn")+'</button><br>'+
 '<button class="ghost block" data-autofocus="1" '+
 'onclick="closeSheet()">'+t("cancel")+'</button>');};
window.confirmCreatePanel=async (amount,cap)=>{closeSheet();
 await simple("panel/create",
  {confirm_amount:amount,confirm_max_users:cap||0});};
window.redeemGift=()=>{
 const code=(($("giftCode")||{}).value||"").trim();
 if(!code)return invalidField("giftCode",t("enterGift"));
 return simple("gift",{code:code});};
window.sendTicket=()=>{
 const text=(($("ticketText")||{}).value||"").trim();
 if(text.length<3)
  return invalidField("ticketText",t("enterTicket"));
 return simple("ticket",{text:text,
  department:($("ticketDept")||{}).value||""});};
window.replyTicket=id=>{
 const text=(($("ticketReply"+id)||{}).value||"").trim();
 if(text.length<3)
  return invalidField("ticketReply"+id,t("enterTicket"));
 return simple("ticket/reply",{ticket_id:id,text:text});};
window.transferWallet=()=>{
 const target=digits(($("transferTarget")||{}).value);
 const amount=Number(digits(($("transferAmt")||{}).value));
 if(!target)return invalidField("transferTarget",t("enterTransfer"));
 if(!amount)return invalidField("transferAmt",t("enterTransfer"));
 openSheet('<h2 style="margin:0 0 8px">'+t("confirmTransferTitle")+'</h2>'+
 '<p class="muted">'+t("confirmTransferText",{amount:money(amount),target:esc(target)})+'</p>'+
 '<button class="block" onclick="confirmTransfer(\\''+target+'\\','+amount+')">'+t("confirmTransferBtn")+'</button>'+
 '<br><button class="ghost block" data-autofocus="1" '+
 'onclick="closeSheet()">'+t("cancel")+'</button>');};
window.confirmTransfer=async(target,amount)=>{closeSheet();
 await simple("wallet/transfer",{target_id:target,amount:amount,confirm:true});};
function ipNoPassword(id){const s=(data.subs||[]).find(x=>x.id===id);
 return !!(data.ip_register_no_password||(s&&s.ip_register_no_password));}
function manualIp(id){return (($("manual-ip-"+id)||{}).value||"").trim();}
window.registerIp=id=>{
 if(!ipNoPassword(id)&&!ipPassword(id))return invalidField("pw-"+id,t("enterIpPassword"));
 return simple("sub/register-ip",
  {sub_id:id,password:ipPassword(id),manual_ip:manualIp(id)});};
function ipPassword(id){return ($("pw-"+id)||{}).value||"";}
window.autoRenew=(id,on)=>{
 if(!on){simple("sub/auto-renew",{sub_id:id,enabled:false});
  return;}
 const s=(data.subs||[]).find(x=>x.id===id);
 const price=s&&s.auto_renew_price;
 openSheet('<h2 style="margin:0 0 8px">'+t("autoRenewTitle")+'</h2>'+
 '<p class="muted">'+(price?
  t("autoRenewText",{amount:money(price)}):
  t("autoRenewUnknown"))+'</p>'+
 (price?'<button class="block" data-sub="'+esc(id)+'" '+
 'onclick="confirmAutoRenew(this.dataset.sub,'+price+')">'+t("confirmAutoRenew")+'</button><br>':'')+
 '<button class="ghost block" data-autofocus="1" '+
 'onclick="closeSheet()">'+
 (price?t("cancel"):t("close"))+'</button>');};
window.confirmAutoRenew=async(id,price)=>{closeSheet();
 await simple("sub/auto-renew",{sub_id:id,enabled:true,
  confirm:true,confirm_amount:price||undefined});};
window.continuePayment=async id=>{
 if(busy)return;busy=true;
 const st=stableIdem("orders/continue-payment",{order_id:id});
 try{const r=await api("orders/continue-payment?scope="+
   encodeURIComponent(SCOPE),
   {order_id:id,idempotency_key:st.key});
  store.del(st.storeKey);
  showResult(r);
  if(r.payment_url){if(tg&&tg.openLink)tg.openLink(r.payment_url);
   else window.open(r.payment_url,"_blank");}}
 catch(e){toast(e.message,1);}
 busy=false;};
window.resendReceipt=id=>{
 const o=(data.orders||[]).find(x=>x.id===id);
 openSheet('<h2 style="margin:0 0 8px">'+t("resendReceipt")+'</h2>'+
 (o&&o.wallet_amount&&o.external_amount?
  '<p class="muted">'+t("resendSplit",{wallet:money(o.wallet_amount),
   rest:money(o.external_amount)})+'</p>':"")+
 '<label for="receipt">'+t("receiptLabel")+'</label>'+
 '<textarea id="receipt" placeholder="'+t("receiptPlaceholder")+'"></textarea>'+
 '<button class="block" onclick="submitResend(\\''+id+'\\')">'+t("send")+'</button>'+
 '<br><button class="ghost block" data-autofocus="1" '+
 'onclick="closeSheet()">'+t("cancel")+'</button>');};
window.submitResend=async id=>{
 /* Capture + validate BEFORE closing: closing first meant an
    error toast left the sheet gone and reopening rendered an
    empty textarea -- the typed receipt was lost. Empty/short
    receipts warn here instead of a silent server rejection. */
 const receipt=(($("receipt")||{}).value||"").trim();
 if(receipt.length<4){
  invalidField("receipt",
   t("enterReceipt"));return;}
 const ok=await simple("orders/resend",{order_id:id,
  receipt_text:receipt});
 if(ok)closeSheet();};
window.addEventListener("error",e=>{if(!data)showError(t("loadError"));});
setTimeout(()=>{if(!data)showError(t("loadSlow"));},25000);
auth().catch(e=>showError(e.message));
</script></body></html>""".replace("__SCOPE__", scope_json).replace("__LOGO__", default_logo)
