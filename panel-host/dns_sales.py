# -*- coding: utf-8 -*-
"""RMD PANEL — DNS subscription sales (main bot + reseller bots).

One engine, two scopes:
  * scope "main": the central bot additionally sells DNS subscriptions
    (node_users owned by the admin) and reseller accounts (created /
    renewed automatically after manual receipt approval).
  * scope <reseller_id>: the reseller's own bot sells DNS
    subscriptions to that reseller's users only, on the nodes/plans
    the admin assigned, inside the reseller's caps. Orders, revenue
    and buyers are visible only to that reseller (and the admin).

Payment is card-to-card with manual approval only. No buyer name or
phone is ever asked. Delivery after approval is automatic: a
subscription link + IP-registration password for DNS, panel login
credentials for a new reseller account.

Webhooks are registered automatically when the bot is saved/enabled
(no cron, no polling). Each reseller bot gets its own webhook URL and
secret; update dedupe is scoped per bot because Telegram update_ids
are only unique per bot.
"""

import datetime
import decimal
import hashlib
import hmac
import html
import json
import math
import re
import secrets
import sqlite3
import time
import uuid

import app as master
import gateways as _gateways

MAIN = "main"
GB = 1024 ** 3


def max_clients_cap(owner):
    """Device cap by offer owner (round 80): main plans up
    to 16 devices, a reseller's own offers up to 5."""
    return 16 if owner == MAIN else 5


def effective_max_clients(owner, value):
    """The device count a stored value effectively grants."""
    return max(1, min(max_clients_cap(owner),
                      int(value or 1)))

# Buyer-copy scrubber (server parity, sbScrubBuyerText): no
# outgoing sales-bot message may name the upstream
# arrangement behind the shop, even when an operator-
# written custom text (welcome, rules, support, payment
# note, broadcast, reply) mentions it. The patterns
# themselves name that arrangement, so they are stored
# XOR-obfuscated exactly like the server panel and
# decoded at import: a plain strings scan of the shipped
# files must not hand out the very names this hides.
_SCRUB_MASK = (0x4d, 0x91, 0x27, 0xe4, 0x6b, 0x18, 0xad, 0x5a)


def _scrub_pattern(encoded, seed):
    plain = bytes(
        b ^ _SCRUB_MASK[(i + seed) % len(_SCRUB_MASK)]
        ^ ((seed * 29 + i * 7) & 0xFF)
        for i, b in enumerate(encoded))
    return re.compile(plain.decode("utf-8"))


_FORBIDDEN_BUYER_REFS = (
    (_scrub_pattern(bytes([0xa4, 0x3c, 0xa6, 0x70, 0x4d, 0x84, 0x7e, 0x66, 0xaa, 0x08, 0xe2, 0x5d, 0x47, 0xb3, 0x44, 0xa4, 0x64, 0xda, 0x12, 0xa8, 0xd3, 0x72, 0x99, 0xaf, 0x7a, 0x98, 0x5f, 0xde, 0x89]), 1), 'اشتراک'),
    (_scrub_pattern(bytes([0x35, 0x9a, 0x4a, 0x7e, 0x89, 0x66, 0x44, 0x98, 0x3a, 0xf9, 0xb7, 0xec, 0x08, 0xbf, 0xb0, 0x5c, 0xe8, 0x39]), 2), 'اشتراک'),
    (_scrub_pattern(bytes([0x6a, 0x8b, 0xa4, 0x47, 0xf0, 0xb3, 0x4c, 0xdc, 0x41, 0x24, 0x00, 0xd1, 0x42, 0x27, 0x82, 0x3f, 0x92, 0xd9, 0x14, 0xf4, 0x61, 0x14, 0xb8, 0x75, 0xc3, 0xdc, 0x49, 0xca, 0x6b, 0xb6, 0x06, 0xce, 0x55, 0x8c, 0xd9]), 3), 'فروشگاه'),
    (_scrub_pattern(bytes([0x37, 0x5c, 0x46, 0xfa, 0xb0, 0x67, 0xca, 0x35, 0xa2, 0xd9, 0x4b, 0xe8, 0xae, 0x2e, 0x90, 0x57, 0xea, 0x9f]), 4), 'shop'),
    (_scrub_pattern(bytes([0x51, 0x86, 0x1d, 0x5a, 0xe5, 0x1b, 0x87, 0x18, 0x8d, 0x0e, 0xa7, 0x4a, 0xf1, 0x13, 0xa6, 0x4b, 0xb0, 0x7d, 0xe7, 0x80, 0x00]), 5), 'سرویس'),
    (_scrub_pattern(bytes([0x2b, 0xd0, 0x98, 0x7b, 0x8e, 0x50, 0xdd, 0xb3, 0x39, 0xd6, 0xd5, 0x36, 0x56, 0xc6, 0x08, 0x6a, 0xc1, 0x09, 0x04, 0xd0]), 6), 'service'),
    (_scrub_pattern(bytes([0x48, 0x1b, 0x90, 0x60, 0xd8, 0x09, 0x35, 0xe2, 0x80, 0xc1, 0x58, 0x8c]), 7), 'اشتراک'),
    (_scrub_pattern(bytes([0x8d, 0x41, 0xb8, 0x30, 0x33, 0x71, 0xd3, 0x2a, 0x0e, 0xd3, 0x67, 0x8a, 0x34, 0x28, 0xba, 0x6e, 0x49, 0xac]), 8), 'subscription'),
    (_scrub_pattern(bytes([0x4d, 0xae, 0x2f, 0xc2, 0xe1, 0x2f, 0xad, 0xca]), 9), 'مدیریت'),
    (_scrub_pattern(bytes([0x2d, 0xf2, 0x32, 0x06, 0xcf, 0x7d, 0x6c, 0xa3, 0x0e, 0xf1, 0x66, 0x05, 0x87, 0x45]), 10), 'shop'),
)
_EXAMPLE_HOST_RE = re.compile(
    r"(?i)([a-z0-9-]+\.)*example\.(com|net|org)")


def scrub_buyer_text(text):
    """Last line of defence for buyer-facing copy.

    Ordinary Persian/English seller text passes through
    untouched; only the forbidden upstream references
    (and example hosts) are replaced, exactly like the
    server panel."""
    text = _EXAMPLE_HOST_RE.sub("اشتراک", str(text or ""))
    for pattern, replacement in _FORBIDDEN_BUYER_REFS:
        text = pattern.sub(replacement, text)
    return text


def _scrub_markup(markup):
    """Copy of an inline keyboard with scrubbed button labels
    (seller-named custom menu buttons reach buyers too)."""
    if not isinstance(markup, dict):
        return markup
    rows = markup.get("inline_keyboard")
    if not isinstance(rows, list):
        return markup
    cleaned = []
    for row in rows:
        if not isinstance(row, list):
            cleaned.append(row)
            continue
        cleaned_row = []
        for button in row:
            if isinstance(button, dict) and \
                    isinstance(button.get("text"), str):
                button = dict(
                    button,
                    text=scrub_buyer_text(button["text"]))
            cleaned_row.append(button)
        cleaned.append(cleaned_row)
    return dict(markup, inline_keyboard=cleaned)

DEFAULT_RULES_FA = (
    "قوانین خرید:\n"
    "• پرداخت با روش‌های فعال همین ربات انجام می‌شود؛ در "
    "کارت‌به‌کارت رسید را همین‌جا بفرستید تا مدیر تأیید کند.\n"
    "• اشتراک برای استفادهٔ شخصی است و انتقال آن به دیگران مجاز "
    "نیست.\n"
    "• بعد از تأیید رسید، اشتراک به‌صورت خودکار فعال و تحویل "
    "می‌شود.\n"
    "• در صورت رد رسید، دلیل اعلام می‌شود و می‌توانید رسید جدید "
    "بفرستید.")
DEFAULT_RULES_EN = (
    "Purchase rules:\n"
    "• Pay with the methods enabled in this bot; for "
    "card-to-card send the receipt here for admin approval.\n"
    "• The subscription is personal and must not be shared.\n"
    "• After approval the subscription is activated and delivered "
    "automatically.\n"
    "• If a receipt is rejected you will see why and may send a "
    "new one.")
DEFAULT_FAQ_FA = (
    "سؤالات متداول:\n"
    "• چطور وصل شوم؟ بعد از خرید، لینک اشتراک را باز کنید، رمز "
    "ثبت IP را وارد کنید و «ثبت IP من» را بزنید؛ سپس DNS اعلام‌شده "
    "را روی دستگاه/مودم تنظیم کنید.\n"
    "• IP من عوض شد؟ همان لینک اشتراک را باز کنید و دوباره «ثبت "
    "IP من» را بزنید؛ IP تازه خودکار جایگزین قدیمی‌ترین IP "
    "می‌شود و نیازی به حذف نیست.\n"
    "• تمدید چطور است؟ از «اشتراک‌های من» در همین ربات.")
DEFAULT_FAQ_EN = (
    "FAQ:\n"
    "• How do I connect? Open your subscription link, enter the IP "
    "registration password, press “Register my IP”, then set the "
    "shown DNS on your device/router.\n"
    "• My IP changed? Open the same link and press “Register my "
    "IP” again; the new IP automatically replaces the oldest "
    "one, no need to delete anything.\n"
    "• Renewal? Use “My subscriptions” in this bot.")
# Same default FAQ for the master "register IP without password"
# mode: no registration password is mentioned at all.
DEFAULT_FAQ_NO_PASSWORD_FA = (
    "سؤالات متداول:\n"
    "• چطور وصل شوم؟ بعد از خرید، لینک اشتراک را باز کنید و "
    "«ثبت IP من» را بزنید؛ سپس DNS اعلام‌شده را روی دستگاه/مودم "
    "تنظیم کنید.\n"
    "• IP من عوض شد؟ همان لینک اشتراک را باز کنید و دوباره «ثبت "
    "IP من» را بزنید؛ IP تازه خودکار جایگزین قدیمی‌ترین IP "
    "می‌شود و نیازی به حذف نیست.\n"
    "• تمدید چطور است؟ از «اشتراک‌های من» در همین ربات.")
DEFAULT_FAQ_NO_PASSWORD_EN = (
    "FAQ:\n"
    "• How do I connect? Open your subscription link, press "
    "“Register my IP”, then set the shown DNS on your "
    "device/router.\n"
    "• My IP changed? Open the same link and press “Register my "
    "IP” again; the new IP automatically replaces the oldest "
    "one, no need to delete anything.\n"
    "• Renewal? Use “My subscriptions” in this bot.")
DEFAULT_FAQ_PANEL_FA = (
    "سؤالات متداول پنل:\n"
    "• پنل Pay as you go چطور حساب می‌شود؟ هزینهٔ ثابت پنل و هر "
    "کاربر فعال، دقیقه‌ای از کیف پول پنل کم می‌شود و ترافیک "
    "نامحدود است؛ کیف پول پنل را شارژ نگه دارید تا پنل و "
    "کاربرانش فعال بمانند.\n"
    "• پنل دستی چیست؟ پنل با مدت و سقف کاربر مشخص است و در "
    "پایان مدت، از همین بخش تمدید می‌شود.\n"
    "• ربات فروش و پلن‌ها کجا تنظیم می‌شود؟ داخل پنل "
    "نمایندگی، بعد از ورود با اطلاعات تحویل‌شده.\n"
    "• رمز پنل را گم کردم؟ از «پنل‌های من» رمز را بازنشانی "
    "کنید.")
DEFAULT_FAQ_PANEL_EN = (
    "Panel FAQ:\n"
    "• How is a Pay as you go panel billed? The fixed panel "
    "cost and each active user are charged per minute from "
    "the panel wallet, with unlimited traffic; keep the panel "
    "wallet charged so the panel and its users stay active.\n"
    "• What is a Manual panel? A panel with a set term and "
    "user cap, renewed from this section at the end of the "
    "term.\n"
    "• Where are the sales bot and plans set up? Inside the "
    "reseller panel, after signing in with the delivered "
    "credentials.\n"
    "• Lost the panel password? Reset it from “My panels”.")
_LEGACY_FAQ_DEFAULTS = frozenset((
    "سؤالات متداول:\n"
    "• چطور وصل شوم؟ بعد از خرید، لینک اشتراک را باز کنید، رمز "
    "ثبت IP را وارد کنید و «ثبت IP من» را بزنید؛ سپس DNS اعلام‌شده "
    "را روی دستگاه/مودم تنظیم کنید.\n"
    "• IP من عوض شد؟ همان لینک اشتراک را باز کنید و دوباره ثبت IP "
    "کنید.\n"
    "• تمدید چطور است؟ از «اشتراک‌های من» در همین ربات.",
    "FAQ:\n"
    "• How do I connect? Open your subscription link, enter the IP "
    "registration password, press “Register my IP”, then set the "
    "shown DNS on your device/router.\n"
    "• My IP changed? Open the same link and register again.\n"
    "• Renewal? Use “My subscriptions” in this bot.",
    "سؤالات متداول:\n"
    "• چطور وصل شوم؟ بعد از خرید، لینک اشتراک را باز کنید و "
    "«ثبت IP من» را بزنید؛ سپس DNS اعلام‌شده را روی دستگاه/مودم "
    "تنظیم کنید.\n"
    "• IP من عوض شد؟ همان لینک اشتراک را باز کنید و دوباره ثبت IP "
    "کنید.\n"
    "• تمدید چطور است؟ از «اشتراک‌های من» در همین ربات.",
    "FAQ:\n"
    "• How do I connect? Open your subscription link, press "
    "“Register my IP”, then set the shown DNS on your "
    "device/router.\n"
    "• My IP changed? Open the same link and register again.\n"
    "• Renewal? Use “My subscriptions” in this bot.",
    "سؤالات متداول:\n"
    "• چطور وصل شوم؟ بعد از خرید، لینک اشتراک را باز کنید، رمز "
    "ثبت IP را وارد کنید و «ثبت IP من» را بزنید؛ سپس DNS اعلام‌شده "
    "را روی دستگاه/مودم تنظیم کنید.\n"
    "• IP من عوض شد؟ همان لینک اشتراک را باز کنید و دوباره ثبت IP "
    "کنید.\n"
    "• تمدید چطور است؟ از دکمهٔ «تمدید» در همین ربات.",
    "FAQ:\n"
    "• How do I connect? Open your subscription link, enter the IP "
    "registration password, press “Register my IP”, then set the "
    "shown DNS on your device/router.\n"
    "• My IP changed? Open the same link and register again.\n"
    "• Renewal? Use the Renew button in this bot."))

REJECT_REASONS = {
    "bad_receipt": ("رسید خوانا نیست", "Receipt is unreadable"),
    "wrong_amount": ("مبلغ واریزی درست نیست", "Wrong amount"),
    "not_received": ("واریزی دیده نشد", "Payment not received"),
    "other": ("رسید تأیید نشد", "Receipt not accepted"),
}


def esc(value):
    return html.escape("" if value is None else str(value), quote=True)


def fmt_price(value, lang="fa"):
    value = int(value or 0)
    text = "{:,}".format(value)
    if lang == "fa":
        text = text.translate(str.maketrans("0123456789,",
                                            "۰۱۲۳۴۵۶۷۸۹٬"))
        return text + " تومان"
    return text + " Toman"


def _tehran_tz():
    tz = getattr(master, "TEHRAN", None)
    if tz is not None:
        return tz
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo("Asia/Tehran")
    except Exception:
        return datetime.timezone(datetime.timedelta(hours=3,
                                                     minutes=30))


# Jalali conversion (the arithmetic jalaali algorithm).  Keeping it
# here makes every bot/mini-app/sales-tab date use one Tehran/Jalali
# formatter instead of a mix of Gregorian, UTC and server-local dates.
_JALALI_BREAKS = (-61, 9, 38, 199, 426, 686, 756, 818, 1111, 1181,
                  1210, 1635, 2060, 2097, 2192, 2262, 2324, 2394,
                  2456, 3178)


def _tdiv(a, b):
    q = abs(a) // abs(b)
    return q if (a < 0) == (b < 0) else -q


def _tmod(a, b):
    return a - _tdiv(a, b) * b


def _jal_cal(jy):
    breaks = _JALALI_BREAKS
    gy = jy + 621
    leap_j = -14
    jp = breaks[0]
    jump = 0
    for jm in breaks[1:]:
        jump = jm - jp
        if jy < jm:
            break
        leap_j += _tdiv(jump, 33) * 8 + _tdiv(_tmod(jump, 33), 4)
        jp = jm
    n = jy - jp
    leap_j += _tdiv(n, 33) * 8 + _tdiv(_tmod(n, 33) + 3, 4)
    if _tmod(jump, 33) == 4 and jump - n == 4:
        leap_j += 1
    leap_g = _tdiv(gy, 4) - _tdiv((_tdiv(gy, 100) + 1) * 3, 4) - 150
    march = 20 + leap_j - leap_g
    if jump - n < 6:
        n = n - jump + _tdiv(jump + 4, 33) * 33
    leap = _tmod(_tmod(n + 1, 33) - 1, 4)
    if leap == -1:
        leap = 4
    return leap, gy, march


def _gregorian_to_jdn(gy, gm, gd):
    return (_tdiv((gy + _tdiv(gm - 8, 6) + 100100) * 1461, 4)
            + _tdiv(153 * _tmod(gm + 9, 12) + 2, 5) + gd
            - 34840408
            - _tdiv(_tdiv(gy + 100100 + _tdiv(gm - 8, 6), 100)
                    * 3, 4) + 752)


def _jdn_to_gregorian(jdn):
    j = 4 * jdn + 139361631
    j += _tdiv(_tdiv(4 * jdn + 183187720, 146097) * 3, 4) * 4 - 3908
    i = _tdiv(_tmod(j, 1461), 4) * 5 + 308
    gd = _tdiv(_tmod(i, 153), 5) + 1
    gm = _tmod(_tdiv(i, 153), 12) + 1
    gy = _tdiv(j, 1461) - 100100 + _tdiv(8 - gm, 6)
    return gy, gm, gd


def _jalali_to_jdn(jy, jm, jd):
    _leap, gy, march = _jal_cal(jy)
    return (_gregorian_to_jdn(gy, 3, march)
            + (jm - 1) * 31 - _tdiv(jm, 7) * (jm - 7) + jd - 1)


def _jdn_to_jalali(jdn):
    gy = _jdn_to_gregorian(jdn)[0]
    jy = gy - 621
    leap, _gy, march = _jal_cal(jy)
    jdn1f = _gregorian_to_jdn(gy, 3, march)
    k = jdn - jdn1f
    if k >= 0:
        if k <= 185:
            return jy, 1 + _tdiv(k, 31), _tmod(k, 31) + 1
        k -= 186
    else:
        jy -= 1
        k += 179
        if leap == 1:
            k += 1
    return jy, 7 + _tdiv(k, 30), _tmod(k, 30) + 1


def jalali_from_gregorian(year, month, day):
    return _jdn_to_jalali(_gregorian_to_jdn(year, month, day))


def gregorian_from_jalali(year, month, day):
    return _jdn_to_gregorian(_jalali_to_jdn(year, month, day))


def _fa_digits(text):
    return str(text).translate(str.maketrans(
        "0123456789", "۰۱۲۳۴۵۶۷۸۹"))


def fmt_jalali_ts(ts, lang="fa", with_time=True, with_zone=True):
    """One Jalali/Tehran timestamp format for bot + mini-app."""
    if not ts:
        return "—"
    try:
        dt = datetime.datetime.fromtimestamp(int(ts), _tehran_tz())
    except (OverflowError, OSError, ValueError):
        return "—"
    jy, jm, jd = jalali_from_gregorian(dt.year, dt.month, dt.day)
    text = "%04d/%02d/%02d" % (jy, jm, jd)
    if with_time:
        text += " %02d:%02d" % (dt.hour, dt.minute)
    if with_zone:
        text += " (تهران)" if lang == "fa" else " (Tehran)"
    return _fa_digits(text) if lang == "fa" else text


def fmt_jalali_date(ts, lang="fa"):
    return fmt_jalali_ts(ts, lang, with_time=False, with_zone=False)


def tehran_day_start(ts):
    dt = datetime.datetime.fromtimestamp(int(ts), _tehran_tz())
    return int(dt.replace(hour=0, minute=0, second=0,
                          microsecond=0).timestamp())


def tehran_period_bounds(now):
    """Calendar bounds in Tehran/Jalali, not rolling 24h/30d."""
    now = int(now)
    today = tehran_day_start(now)
    yesterday = tehran_day_start(today - 1)
    dt = datetime.datetime.fromtimestamp(now, _tehran_tz())
    jy, jm, _jd = jalali_from_gregorian(dt.year, dt.month, dt.day)

    def month_start(year, month):
        gy, gm, gd = gregorian_from_jalali(year, month, 1)
        return int(datetime.datetime(
            gy, gm, gd, tzinfo=_tehran_tz()).timestamp())

    month = month_start(jy, jm)
    prev_year, prev_month = (jy - 1, 12) if jm == 1 else (jy, jm - 1)
    prev = month_start(prev_year, prev_month)
    return {"today": today, "yesterday": yesterday,
            "month": month, "prev_month": prev}


def parse_tehran_date(text):
    """Parse a Jalali (preferred) or legacy Gregorian date.

    Returns the Tehran-midnight unix timestamp, or None.  Persian
    digits and either '/' or '-' separators are accepted.
    """
    raw = str(text or "").strip().translate(str.maketrans(
        "۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩/", "01234567890123456789-"))
    match = re.fullmatch(r"(\d{4})-(\d{1,2})-(\d{1,2})", raw)
    if not match:
        return None
    year, month, day = (int(part) for part in match.groups())
    try:
        if year < 1700:
            if not 1 <= month <= 12:
                return None
            max_day = 31 if month <= 6 else 30
            if month == 12 and _jal_cal(year)[0] != 0:
                max_day = 29
            if not 1 <= day <= max_day:
                return None
            gy, gm, gd = gregorian_from_jalali(year, month, day)
            if jalali_from_gregorian(gy, gm, gd) != (year, month, day):
                return None
        else:
            gy, gm, gd = year, month, day
            datetime.date(gy, gm, gd)
    except (OverflowError, ValueError):
        return None
    return int(datetime.datetime(
        gy, gm, gd, tzinfo=_tehran_tz()).timestamp())


def format_gb_value(cap_bytes):
    """Exact GB decimal for a byte cap (1.5 GB never becomes 1)."""
    cap = int(cap_bytes or 0)
    if cap <= 0:
        return "0"
    with decimal.localcontext() as ctx:
        ctx.prec = 50
        value = (decimal.Decimal(cap) / decimal.Decimal(GB)).normalize()
    return format(value, "f")


def format_traffic_cap(cap_bytes, lang="fa"):
    cap = int(cap_bytes or 0)
    if not cap:
        return "نامحدود" if lang == "fa" else "unlimited"
    # Display rounds (never truncates) beyond six decimals; the
    # edit form keeps the exact value via format_gb_value().
    with decimal.localcontext() as ctx:
        ctx.prec = 50
        gb = (decimal.Decimal(cap) / decimal.Decimal(GB)).quantize(
            decimal.Decimal("0.000001"),
            rounding=decimal.ROUND_HALF_UP).normalize()
    if gb == 0:
        mb = round(cap / (1024 ** 2), 2)
        value = ("%f" % mb).rstrip("0").rstrip(".")
        unit_fa, unit_en = " مگ", " MB"
    else:
        value = format(gb, "f")
        unit_fa, unit_en = " گیگ", " GB"
    if lang == "fa":
        return _fa_digits(value.replace(".", "٫")) + unit_fa
    return value + unit_en


def grouped_card(card):
    digits = re.sub(r"\D", "", str(card or ""))
    return " ".join(digits[i:i + 4] for i in range(0, len(digits), 4))


def valid_card(card):
    digits = re.sub(r"\D", "", str(card or ""))
    return len(digits) == 16 and digits.isdigit()


def order_code(order_id):
    return "ORD-" + str(order_id or "")[:8].upper()


# Marker stored in sales_orders.discount_code when the discount
# is the first-purchase percent (no sales_discounts row). The
# pending order itself is the atomic reservation.
FIRST_BUY_CODE = "__FIRST_BUY__"
MAX_OPEN_TICKETS = 5
CODE_ATTEMPT_LIMIT = 10
CODE_ATTEMPT_WINDOW = 3600


def parse_amount_text(value, allow_negative=False,
                      max_abs=10 ** 12):
    """Strict whole-Toman amount, or None when invalid.

    Grouped/Persian digits are accepted as typed; decimals,
    exponents, embedded text and over-cap values are rejected
    instead of being mangled by stripping non-digits
    ("50.5" must never become 505, "-5000" never +5000).
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        amount = value
    elif isinstance(value, float):
        if not value.is_integer():
            return None
        amount = int(value)
    else:
        text = str(value or "").strip().translate(str.maketrans(
            "۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩−",
            "01234567890123456789-"))
        text = re.sub(r"[\s,٬_]", "", text)
        if not re.fullmatch(r"[+-]?\d+" if allow_negative
                            else r"\+?\d+", text or ""):
            return None
        # Thousands of digits: int() itself raises past the
        # interpreter digit limit -- a user error, not a 500.
        if len(text.lstrip("+-")) > 18:
            return None
        amount = int(text)
    if abs(amount) > max_abs:
        return None
    if amount < 0 and not allow_negative:
        return None
    return amount


def _ensure_code_attempts(conn):
    conn.execute(
        "CREATE TABLE IF NOT EXISTS sales_code_attempts("
        "scope TEXT NOT NULL,telegram_user_id TEXT NOT NULL,"
        "kind TEXT NOT NULL,created_at INTEGER NOT NULL)")


def code_attempt_allowed(conn, scope, telegram_user_id, kind,
                         now=None):
    """False after CODE_ATTEMPT_LIMIT failed guesses/hour."""
    now = int(now or time.time())
    try:
        _ensure_code_attempts(conn)
        count = conn.execute(
            "SELECT COUNT(*) AS c FROM sales_code_attempts "
            "WHERE scope=? AND telegram_user_id=? AND kind=? "
            "AND created_at>=?",
            (scope, str(telegram_user_id), kind,
             now - CODE_ATTEMPT_WINDOW)).fetchone()["c"]
    except Exception:
        return True
    return count < CODE_ATTEMPT_LIMIT


def record_code_failure(conn, scope, telegram_user_id, kind,
                        now=None):
    """Record a failed code guess; commits so the caller's
    rollback of the failed action cannot erase the attempt."""
    now = int(now or time.time())
    try:
        _ensure_code_attempts(conn)
        conn.execute(
            "INSERT INTO sales_code_attempts(scope,"
            "telegram_user_id,kind,created_at) VALUES(?,?,?,?)",
            (scope, str(telegram_user_id), kind, now))
        conn.execute(
            "DELETE FROM sales_code_attempts WHERE created_at<?",
            (now - CODE_ATTEMPT_WINDOW,))
        conn.commit()
    except Exception:
        conn.rollback()


def create_support_ticket(conn, scope, telegram_user_id, username,
                          text, department="", has_photo=False,
                          now=None):
    """Insert one support ticket with cap + duplicate guard.

    Returns (ticket_id, created). An identical open ticket from
    the same buyer within a day is a duplicate submission, not
    a new ticket. Raises ProvisionError on empty text or when
    the buyer already has MAX_OPEN_TICKETS open tickets.
    Caller commits.
    """
    now = int(now or time.time())
    text = str(text or "").strip()[:3000]
    if len(text) < 3 and not has_photo:
        raise ProvisionError("متن تیکت را بنویسید.")
    duplicate = conn.execute(
        "SELECT id FROM sales_tickets WHERE scope=? AND "
        "telegram_user_id=? AND text=? AND status='open' AND "
        "created_at>=? ORDER BY created_at DESC LIMIT 1",
        (scope, str(telegram_user_id), text,
         now - 86400)).fetchone()
    if duplicate is not None:
        return duplicate["id"], False
    open_count = conn.execute(
        "SELECT COUNT(*) AS c FROM sales_tickets WHERE scope=? "
        "AND telegram_user_id=? AND status='open'",
        (scope, str(telegram_user_id))).fetchone()["c"]
    if open_count >= MAX_OPEN_TICKETS:
        raise ProvisionError(
            "تیکت باز شما زیاد است؛ اول پاسخ تیکت‌های قبلی را "
            "بگیرید.")
    ticket_id = uuid.uuid4().hex
    conn.execute(
        "INSERT INTO sales_tickets(id,scope,telegram_user_id,"
        "username,text,has_photo,status,created_at,department) "
        "VALUES(?,?,?,?,?,?, 'open',?,?)",
        (ticket_id, scope, str(telegram_user_id),
         str(username or ""), text, 1 if has_photo else 0, now,
         str(department or "")[:40]))
    master.emit_webhook_event(conn, "ticket.created", {
        "ticket": {"id": ticket_id, "scope": scope,
                   "telegram_user_id": str(telegram_user_id),
                   "username": str(username or ""), "text": text,
                   "department": str(department or "")[:40],
                   "status": "open"}}, now=now)
    return ticket_id, True


def claim_form_token(conn, token, now=None):
    """One-time web form token (double-submit guard).

    Returns True when this submission owns the token. An empty
    token is allowed for legacy/direct callers; forms rendered
    by the panel always carry one, so an accidental double
    submit of the same form is rejected. Caller commits.
    """
    token = str(token or "").strip()[:128]
    if not token:
        return True
    now = int(now or time.time())
    conn.execute(
        "CREATE TABLE IF NOT EXISTS sales_form_tokens("
        "token TEXT PRIMARY KEY,created_at INTEGER NOT NULL)")
    conn.execute(
        "DELETE FROM sales_form_tokens WHERE created_at<?",
        (now - 7 * 86400,))
    cur = conn.execute(
        "INSERT OR IGNORE INTO sales_form_tokens(token,"
        "created_at) VALUES(?,?)", (token, now))
    return cur.rowcount > 0


def payment_method_label(method, lang="fa", settings=None):
    method = str(method or "")
    base = method[len("split:"):] if method.startswith(
        "split:") else method
    if base == "card":
        label = "کارت‌به‌کارت" if lang == "fa" else "Card-to-card"
    elif base == "wallet":
        label = "کیف پول" if lang == "fa" else "Wallet"
    elif base.startswith("gateway:"):
        import gateways as gw
        gateway_id = base.split(":", 1)[1]
        config = ((settings or {}).get("gateways") or {}).get(
            gateway_id)
        label = gw.gateway_label(gateway_id, lang, config)
    else:
        label = base or "—"
    if method.startswith("split:"):
        label = ("کیف پول + " + label) if lang == "fa" else \
            ("Wallet + " + label)
    return label


def receipt_in_use(conn, owner, receipt_file_id,
                   exclude_order_id="", receipt_text=""):
    """True when this receipt already backs another live order.

    The same card receipt (Telegram file_id or mini-app/web
    image data) must never fund two orders/charges in one bot:
    a pending or approved order holding it blocks reuse. A
    rejected order does not (the transfer was not accepted).
    A text receipt (tracking reference) dedupes the same way,
    on its normalized hash -- it used to be reusable verbatim
    for a second order.
    """
    receipt = str(receipt_file_id or "")
    if receipt:
        row = conn.execute(
            "SELECT 1 FROM sales_orders WHERE owner=? AND "
            "receipt_file_id=? AND status IN "
            "('pending','approved') AND id<>? LIMIT 1",
            (owner, receipt, exclude_order_id or "")).fetchone()
        if row is not None:
            return True
    digest = master.receipt_text_hash(receipt_text)
    if digest and "receipt_text_hash" not in {
            row[1] for row in conn.execute(
                "PRAGMA table_info(sales_orders)").fetchall()}:
        # Pre-migration schema: exact-text match still dedupes.
        row = conn.execute(
            "SELECT 1 FROM sales_orders WHERE owner=? AND "
            "receipt_text=? AND status IN "
            "('pending','approved') AND id<>? LIMIT 1",
            (owner, str(receipt_text).strip(),
             exclude_order_id or "")).fetchone()
        return row is not None
    if digest:
        # Legacy/restored rows may lack the hash; backfill the
        # live ones for this owner before deciding (callers hold
        # the write lock: create_order / resubmit_receipt).
        for row in conn.execute(
                "SELECT id,receipt_text FROM sales_orders "
                "WHERE owner=? AND receipt_text<>'' AND "
                "receipt_text_hash='' AND status IN "
                "('pending','approved')",
                (owner,)).fetchall():
            old = master.receipt_text_hash(row[1])
            if old:
                conn.execute(
                    "UPDATE sales_orders SET "
                    "receipt_text_hash=? WHERE id=?",
                    (old, row[0]))
        row = conn.execute(
            "SELECT 1 FROM sales_orders WHERE owner=? AND "
            "receipt_text_hash=? AND status IN "
            "('pending','approved') AND id<>? LIMIT 1",
            (owner, digest, exclude_order_id or "")).fetchone()
        return row is not None
    return False


# ---------------------------------------------------------------------------
# settings
# ---------------------------------------------------------------------------

def main_settings(app, conn):
    bot = master.load_bot_settings(app, conn, include_token=True)
    card = master.get_setting(conn, "dns_sales_card_number") or \
        (bot.get("payment") or {}).get("card_number", "")
    holder = master.get_setting(conn, "dns_sales_card_holder") or \
        (bot.get("payment") or {}).get("card_holder", "")
    return {
        "scope": MAIN,
        "enabled": master.get_setting(conn, "dns_sales_enabled",
                                      "0") == "1",
        "token": bot.get("token", ""),
        "bot_username": bot.get("username", ""),
        "card_number": card,
        "card_holder": holder,
        "support": master.get_setting(conn, "dns_sales_support") or
        bot.get("contact_username", ""),
        "welcome": master.get_setting(conn, "dns_sales_welcome"),
        "rules": master.get_setting(conn, "dns_sales_rules"),
        "faq": master.get_setting(conn, "dns_sales_faq"),
        "banner": master.get_setting(conn, "dns_sales_banner"),
        "admin_id": str(bot.get("destinations", {}).get("orders")
                        or bot.get("manager_chat_id") or ""),
        "trial_days": master.get_int_setting(
            conn, "dns_sales_trial_days", 0, 0, 30),
        "trial_plan": master.normalize_plan(master.get_setting(
            conn, "dns_sales_trial_plan", "gaming")) or "gaming",
        "default_node_id": master.get_setting(
            conn, "dns_sales_default_node_id", ""),
        # Main bot brand comes from settings (appearance
        # brand name, then the subscription portal title),
        # not a hardcoded string.
        "brand": ((bot_config(conn, MAIN).get("appearance")
                   or {}).get("brand_name")
                  or master.get_setting(
                      conn, "sub_portal_title", "")
                  or "RMD PANEL"),
        "public_base": master.public_base_url(app),
        "referral_percent": master.get_int_setting(
            conn, "dns_sales_referral_percent", 0, 0, 100),
        "gateways": load_gateway_config(
            app, master.get_setting(
                conn, "dns_sales_gateways_enc", "")),
        "sell_mode": sell_mode_for(conn, MAIN),
        "pause_dns": master.get_setting(
            conn, "dns_sales_pause_dns", "0") == "1",
        "pause_panel": master.get_setting(
            conn, "dns_sales_pause_panel", "0") == "1",
        "panel_trial_days": master.get_int_setting(
            conn, "dns_sales_panel_trial_days", 1, 0, 30),
        "panel_sales_cap": master.get_int_setting(
            conn, "dns_sales_panel_sales_cap", 0, 0, 1000000),
        # User cap stamped on panels created from the PAYG
        # card (0 = unlimited, the historical default: existing
        # panels keep whatever cap they already have).
        "panel_max_users": master.get_int_setting(
            conn, "dns_sales_panel_max_users", 0, 0, 1000000),
        # Invite codes were removed; legacy setting is ignored.
        "panel_invite_required": False,
        "panel_min_balance": master.get_int_setting(
            conn, "dns_sales_panel_min_balance",
            master.payg_prices(conn)["min_charge"], 0, 10 ** 12),
        "payg": master.payg_prices(conn),
        "panel_default_node_mode":
            master.default_panel_node_mode(conn),
        "webhook_status": bot.get("webhook_status", ""),
        "panel_price_per_user_month": master.get_int_setting(
            conn, "dns_sales_panel_price_per_user_month", 0,
            0, 10 ** 12),
        "panel_discount_3m": master.get_int_setting(
            conn, "dns_sales_panel_discount_3m", 0, 0, 100),
        "panel_discount_6m": master.get_int_setting(
            conn, "dns_sales_panel_discount_6m", 0, 0, 100),
        "panel_discount_12m": master.get_int_setting(
            conn, "dns_sales_panel_discount_12m", 0, 0, 100),
        "panel_qty_threshold": master.get_int_setting(
            conn, "dns_sales_panel_qty_threshold", 0, 0, 1000000),
        "panel_qty_discount": master.get_int_setting(
            conn, "dns_sales_panel_qty_discount", 0, 0, 100),
        "panel_trial_max_users": master.get_int_setting(
            conn, "dns_sales_panel_trial_max_users", 5, 1, 100000),
        "config": bot_config(conn, MAIN),
    }


def reseller_settings(app, conn, reseller):
    token = ""
    if reseller["bot_token_enc"]:
        token = master.decrypt_secret(app, reseller["bot_token_enc"]) \
            or ""
    return {
        "scope": reseller["id"],
        "enabled": bool(reseller["bot_enabled"]) and
        master.reseller_active(reseller, app.now()),
        "token": token,
        "bot_username": reseller["bot_username"],
        "card_number": reseller["bot_card_number"],
        "card_holder": reseller["bot_card_holder"],
        "support": reseller["bot_support"],
        "welcome": reseller["bot_welcome"],
        "rules": reseller["bot_rules"],
        "faq": reseller["bot_faq"],
        "banner": reseller["bot_banner"]
        if "bot_banner" in reseller.keys() else "",
        "admin_id": str(reseller["bot_admin_telegram_id"] or ""),
        "trial_days": int(reseller["bot_trial_days"] or 0),
        "trial_plan": master.normalize_plan(
            reseller["bot_trial_plan"]) or "gaming",
        "default_node_id": "",
        "brand": reseller["brand_name"] or reseller["name"] or
        "فروشگاه اشتراک",
        # Buyer-facing base is the shared reseller domain,
        # never the admin/central domain.
        "public_base": master.reseller_login_url(
            app, conn).rsplit("/reseller/login", 1)[0],
        "referral_percent": int(
            reseller["bot_referral_percent"] or 0)
        if "bot_referral_percent" in reseller.keys() else 0,
        "gateways": load_gateway_config(
            app, reseller["bot_gateways_enc"]
            if "bot_gateways_enc" in reseller.keys() else ""),
        "reseller": reseller,
        "sell_mode": "dns",
        "pause_dns": bool(reseller["bot_pause_dns"])
        if "bot_pause_dns" in reseller.keys() else False,
        "pause_panel": True,
        "panel_trial_days": 0,
        "panel_trial_max_users": 0,
        "panel_max_users": 0,
        "webhook_status": reseller["bot_webhook_status"]
        if "bot_webhook_status" in reseller.keys() else "",
        "config": bot_config(conn, reseller["id"]),
    }


def settings_for(app, conn, scope):
    if scope == MAIN:
        return main_settings(app, conn)
    reseller = master.get_reseller(conn, scope)
    if reseller is None:
        cleanup_orphan_reseller_scopes(conn, scope)
        return None
    return reseller_settings(app, conn, reseller)


# ---------------------------------------------------------------------------
# extended per-bot config (payment switches, forced join, campaign, ...)
# Stored as one JSON row per scope in sales_bot_config so the main bot
# and every reseller bot are fully isolated. No secrets live here:
# bot tokens and gateway credentials stay in their encrypted stores.
# ---------------------------------------------------------------------------

# key -> (category, label, default text). Legacy welcome/rules/faq
# and support/pause/delivery fields remain the stored values for
# those keys; custom_texts carries the newer section intros.
TEXT_CATALOG = {
    "welcome": ("شروع", "متن خوش‌آمد", ""),
    "rules": ("شروع", "قوانین", ""),
    "faq": ("پشتیبانی", "سؤالات متداول", ""),
    "support_text": ("پشتیبانی", "متن راهنمای پشتیبانی",
                     "برای پشتیبانی، دپارتمان را انتخاب و پیامتان "
                     "را بنویسید؛ پاسخ در همین ربات می‌آید."),
    "pause_message": ("فروش", "متن توقف فروش",
                      "⛔ فروش فعلاً متوقف است؛ کمی بعد دوباره "
                      "تلاش کنید."),
    "delivery_footer": ("تحویل", "متن پایان تحویل",
                        "✅ اشتراک شما فعال شد؛ لینک اشتراک را "
                        "باز کنید و DNS را روی دستگاه تنظیم کنید."),
    "buy_intro": ("فروش", "متن بخش خرید",
                  "🛒 خرید اشتراک DNS گیمینگ\n\n🎮 برای بازی روان‌تر و اتصال پایدارتر، بسته‌ای را انتخاب کنید که با مدت بازی و تعداد دستگاهتان جور است.\n\n📌 راهنمای خرید:\n۱. بستهٔ موردنظرتان را از دکمه‌های زیر انتخاب کنید.\n۲. روش پرداخت را انتخاب کنید و پرداخت را کامل کنید.\n۳. بعد از تأیید پرداخت، اشتراکتان فعال می‌شود و لینک اشتراک را همین‌جا دریافت می‌کنید.\n۴. لینک را باز کنید، «ثبت IP من» را بزنید و DNS اعلام‌شده را روی کنسول، گوشی یا مودم تنظیم کنید.\n\n💎 مدت، حجم و قیمت هر بسته روی دکمهٔ همان بسته نوشته شده است؛ اگر اولین خریدتان است، شروع با بستهٔ کوتاه‌تر انتخاب امن‌تری است."),
    "renew_intro": ("فروش", "متن بخش تمدید",
                    "اشتراکی را که می‌خواهید تمدید کنید انتخاب کنید:"),
    "trial_intro": ("فروش", "متن تست رایگان",
                    "تست رایگان DNS گیمینگ آماده است."),
    "wallet_intro": ("حساب", "متن کیف پول", "👤 پروفایل شما"),
    "mysubs_intro": ("حساب", "متن اشتراک‌های من",
                     "🎮 اشتراک‌های DNS شما"),
    "orders_intro": ("حساب", "متن سفارش‌ها", "🧾 سفارش‌های شما"),
    "education_intro": ("آموزش", "متن بخش آموزش",
                        "📚 آموزش تنظیم DNS"),
    "referral_intro": ("حساب", "متن زیرمجموعه‌گیری",
                       "👥 زیرمجموعه‌گیری"),
    "panel_intro": ("پنل", "متن خرید پنل",
                    "👑 خرید پنل نمایندگی DNS گیمینگ\n\n"
                    "با پنل نمایندگی، اشتراک DNS گیمینگ را با "
                    "ربات و برند خودتان می‌فروشید و مشتری، پلن، "
                    "قیمت و پرداخت‌ها را خودتان مدیریت می‌کنید.\n\n"
                    "دو مدل فروش دارید:\n"
                    "• Pay as you go: هزینهٔ ثابت پنل و هر کاربر "
                    "فعال، دقیقه‌ای از کیف پول پنل کم می‌شود و "
                    "ترافیک نامحدود است؛ پیش‌پرداخت مدت ندارید.\n"
                    "• دستی: پنل را با مدت و سقف کاربر مشخص "
                    "می‌خرید و در پایان مدت تمدیدش می‌کنید.\n\n"
                    "مدل و محصول مناسب را از دکمه‌های زیر انتخاب "
                    "کنید؛ بعد از فعال‌سازی، اطلاعات ورود پنل "
                    "همین‌جا تحویل داده می‌شود."),
    "trust_intro": ("اعتماد", "متن کانال اعتماد",
                    "✅ خریدهای موفق در کانال اعتماد منتشر می‌شود."),
    "menu_dns_intro": ("شروع", "متن بخش خرید اشتراک DNS", ""),
    "menu_panel_intro": ("شروع", "متن بخش خرید پنل", ""),
    "education_panel_intro": ("آموزش", "متن آموزش بخش پنل",
                              "📚 آموزش پنل نمایندگی"),
    "faq_panel": ("پشتیبانی", "سؤالات متداول بخش پنل", ""),
}
# English defaults/labels for the same catalog.  Seller-written
# custom text is never machine-translated or silently replaced; only
# built-in defaults switch language.
TEXT_CATALOG_EN = {
    "welcome": ("Start", "Welcome text", ""),
    "rules": ("Start", "Rules", ""),
    "faq": ("Support", "FAQ", ""),
    "support_text": ("Support", "Support guide",
                     "Choose a department and write your message; "
                     "the reply will arrive in this bot."),
    "pause_message": ("Sales", "Sales paused text",
                      "⛔ Sales are paused for now; please try "
                      "again shortly."),
    "delivery_footer": ("Delivery", "Delivery footer",
                        "✅ Your subscription is active; open the "
                        "subscription link and set the DNS on your "
                        "device."),
    "buy_intro": ("Sales", "Buy section text",
                  "🛒 Buy a gaming DNS subscription\n\n🎮 For smoother gameplay and a steadier connection, pick the package that fits how long you play and how many devices you use.\n\n📌 How to buy:\n1. Choose your package from the buttons below.\n2. Pick a payment method and complete the payment.\n3. Once payment is confirmed, your subscription is activated and you receive your subscription link right here.\n4. Open the link, press “Register my IP”, and set the shown DNS on your console, phone or modem.\n\n💎 Each button shows that package's duration, data and price; if this is your first purchase, starting with a shorter package is the safer choice."),
    "renew_intro": ("Sales", "Renew section text",
                    "Choose the subscription to renew:"),
    "trial_intro": ("Sales", "Free trial text",
                    "Your free gaming DNS trial is ready."),
    "wallet_intro": ("Account", "Wallet text", "👤 Your profile"),
    "mysubs_intro": ("Account", "My subscriptions text",
                     "🎮 Your DNS subscriptions"),
    "orders_intro": ("Account", "Orders text", "🧾 Your orders"),
    "education_intro": ("Guides", "Guides section text",
                        "📚 DNS setup guides"),
    "referral_intro": ("Account", "Referral text", "👥 Referral"),
    "panel_intro": ("Panel", "Buy panel text",
                    "👑 Buy a gaming DNS reseller panel\n\n"
                    "Sell gaming DNS subscriptions with your own "
                    "bot and brand, and manage customers, plans, "
                    "prices and payments yourself.\n\n"
                    "Two models:\n"
                    "• Pay as you go: the fixed panel cost and "
                    "each active user are charged per minute "
                    "from the panel wallet, with unlimited "
                    "traffic and no prepaid term.\n"
                    "• Manual: buy the panel for a set term and "
                    "user cap, then renew it at the end of the "
                    "term.\n\n"
                    "Choose a model below; panel login details "
                    "are delivered right here after activation."),
    "trust_intro": ("Trust", "Trust channel text",
                    "✅ Successful purchases are posted to the "
                    "trust channel."),
    "menu_dns_intro": ("Start", "DNS section menu text", ""),
    "menu_panel_intro": ("Start", "Panel section menu text", ""),
    "education_panel_intro": ("Guides", "Panel guides text",
                              "📚 Reseller panel guides"),
    "faq_panel": ("Support", "Panel FAQ", ""),
}
# Stored copies of the old one-line buy default (older backups /
# imports) follow the new default instead of pinning the old text;
# seller-written custom text is untouched.
_LEGACY_BUY_INTRO_DEFAULTS = frozenset((
    "پلن مناسب DNS گیمینگ را انتخاب کنید:",
    "Choose a gaming DNS plan:"))
# Two-section main menu (master bot): the DNS-subscription
# section is the default and the panel section is one tap away
# on the same message; a reseller bot only ever shows the DNS
# section. Legacy layout keys (miniapp/buy/mysubs/wallet/
# education/support) keep their meaning so a layout saved by an
# older version still loads, hides and colours the same
# buttons; the newer keys are added after them.
MENU_ITEMS = ("miniapp", "buy", "mysubs", "wallet", "education",
              "support", "trial", "faq", "referral",
              "section_panel", "buy_panel", "mypanels",
              "section_dns")
MENU_LABELS = {
    "miniapp": "مینی‌اپ", "buy": "⚡ خرید اشتراک DNS",
    "mysubs": "اشتراک‌های من", "wallet": "کیف پول",
    "education": "آموزش استفاده", "support": "پشتیبانی",
    "trial": "سرویس تست", "faq": "سوالات متداول",
    "referral": "زیرمجموعه‌گیری",
    "section_panel": "بخش خرید پنل",
    "buy_panel": "⚡ خرید پنل", "mypanels": "پنل‌های من",
    "section_dns": "بخش خرید اشتراک DNS"}
MENU_LABELS_EN = {
    "miniapp": "Mini App", "buy": "⚡ Buy DNS subscription",
    "mysubs": "My subscriptions", "wallet": "Wallet",
    "education": "How to use", "support": "Support",
    "trial": "Test service", "faq": "FAQ",
    "referral": "Referral",
    "section_panel": "Panel section",
    "buy_panel": "⚡ Buy panel", "mypanels": "My panels",
    "section_dns": "DNS subscription section"}
# Fixed two-section rows: (button key per cell). The mini-app
# row and the admin row are appended after these rows.
MENU_SECTION_ROWS = {
    "dns": (("buy",), ("mysubs", "wallet"),
            ("support", "trial"), ("section_panel",),
            ("education", "faq"), ("referral",)),
    "panel": (("buy_panel",), ("mypanels", "wallet"),
              ("support", "trial"), ("section_dns",),
              ("education", "faq"), ("referral",)),
}
# Reaction picker: one side is the command/section, the other is
# the emoji. Only sections that really trigger on a user message.
REACTION_SECTIONS = (
    ("start", "🚀 شروع ربات (/start)"),
    ("buy", "🛒 پیام خرید"),
    ("mysubs", "🎮 پیام اشتراک"),
    ("wallet", "👛 پیام کیف پول"),
    ("support", "💬 پیام پشتیبانی"),
    ("message", "✉️ هر پیام دیگر"))
REACTION_LABELS_EN = {
    "start": "🚀 Bot start (/start)", "buy": "🛒 Buy message",
    "mysubs": "🎮 Subscription message",
    "wallet": "👛 Wallet message",
    "support": "💬 Support message",
    "message": "✉️ Any other message"}
# Full Telegram reaction set (Bot API ReactionTypeEmoji): the
# only emoji setMessageReaction accepts. Each entry carries a
# Persian name and a category for the web-panel picker
# (preview + search + category filter). Order follows the
# official Bot API list.
REACTION_CATALOG = (
    ("❤", "قلب", "قلب و احساس"),
    ("👍", "لایک", "دست و اشاره"),
    ("👎", "دیسلایک", "دست و اشاره"),
    ("🔥", "آتش", "محبوب"),
    ("🥰", "عاشق", "چهره"),
    ("👏", "تشویق", "دست و اشاره"),
    ("😁", "خندهٔ پهن", "چهره"),
    ("🤔", "فکر کردن", "چهره"),
    ("🤯", "انفجار ذهن", "چهره"),
    ("😱", "ترس شدید", "چهره"),
    ("🤬", "فحش", "چهره"),
    ("😢", "گریه", "چهره"),
    ("🎉", "جشن", "جشن و نماد"),
    ("🤩", "ستاره‌چشم", "چهره"),
    ("🤮", "تهوع", "چهره"),
    ("💩", "مدفوع", "جشن و نماد"),
    ("🙏", "دعا و تشکر", "دست و اشاره"),
    ("👌", "اوکی", "دست و اشاره"),
    ("🕊", "کبوتر", "حیوان و طبیعت"),
    ("🤡", "دلقک", "چهره"),
    ("🥱", "خمیازه", "چهره"),
    ("🥴", "گیج", "چهره"),
    ("😍", "قلب‌چشم", "چهره"),
    ("🐳", "نهنگ", "حیوان و طبیعت"),
    ("❤‍🔥", "قلب آتشین", "قلب و احساس"),
    ("🌚", "ماه", "حیوان و طبیعت"),
    ("🌭", "هات‌داگ", "اشیا و خوراکی"),
    ("💯", "صد", "محبوب"),
    ("🤣", "خندهٔ غلتان", "چهره"),
    ("⚡", "برق", "محبوب"),
    ("🍌", "موز", "اشیا و خوراکی"),
    ("🏆", "جام", "جشن و نماد"),
    ("💔", "قلب شکسته", "قلب و احساس"),
    ("🤨", "ابروی بالا", "چهره"),
    ("😐", "بی‌حالت", "چهره"),
    ("🍓", "توت‌فرنگی", "اشیا و خوراکی"),
    ("🍾", "شامپاین", "جشن و نماد"),
    ("💋", "بوسه", "قلب و احساس"),
    ("🖕", "انگشت وسط", "دست و اشاره"),
    ("😈", "شیطانک", "چهره"),
    ("😴", "خواب", "چهره"),
    ("😭", "زار زدن", "چهره"),
    ("🤓", "درس‌خوان", "چهره"),
    ("👻", "روح", "جشن و نماد"),
    ("👨‍💻", "برنامه‌نویس", "اشیا و خوراکی"),
    ("👀", "چشم‌ها", "محبوب"),
    ("🎃", "کدو هالووین", "جشن و نماد"),
    ("🙈", "میمون ندیدن", "حیوان و طبیعت"),
    ("😇", "فرشته", "چهره"),
    ("😨", "هراس", "چهره"),
    ("🤝", "دست دادن", "دست و اشاره"),
    ("✍", "نوشتن", "دست و اشاره"),
    ("🤗", "بغل", "چهره"),
    ("🫡", "احترام نظامی", "چهره"),
    ("🎅", "بابانوئل", "جشن و نماد"),
    ("🎄", "درخت کریسمس", "جشن و نماد"),
    ("☃", "آدم‌برفی", "جشن و نماد"),
    ("💅", "لاک ناخن", "دست و اشاره"),
    ("🤪", "دیوانه‌بازی", "چهره"),
    ("🗿", "مجسمهٔ موآی", "اشیا و خوراکی"),
    ("🆒", "کول", "جشن و نماد"),
    ("💘", "قلب تیرخورده", "قلب و احساس"),
    ("🙉", "میمون نشنیدن", "حیوان و طبیعت"),
    ("🦄", "تک‌شاخ", "حیوان و طبیعت"),
    ("😘", "بوس فرستادن", "چهره"),
    ("💊", "قرص", "اشیا و خوراکی"),
    ("🙊", "میمون نگفتن", "حیوان و طبیعت"),
    ("😎", "عینک آفتابی", "چهره"),
    ("👾", "هیولای بازی", "جشن و نماد"),
    ("🤷‍♂", "شانه بالا انداختن مرد", "دست و اشاره"),
    ("🤷", "شانه بالا انداختن", "دست و اشاره"),
    ("🤷‍♀", "شانه بالا انداختن زن", "دست و اشاره"),
    ("😡", "عصبانی", "چهره"),
)
REACTION_EMOJIS = tuple(e for e, _n, _c in REACTION_CATALOG)
REACTION_NAMES_FA = {e: n for e, n, _c in REACTION_CATALOG}
REACTION_CATEGORIES = tuple(dict.fromkeys(
    c for _e, _n, c in REACTION_CATALOG))

# Telegram animated message effects (official effect ids, the
# animated set clients offer in private chats). The first six
# are the free effects every bot may send; the rest may need
# Premium on the sending account, so sending always falls back
# to the same message without an effect. Each entry:
# (emoji, message_effect_id, Persian name, category).
MESSAGE_EFFECT_CATALOG = (
    ("🔥", "5104841245755180586", "آتش", "محبوب"),
    ("🎉", "5046509860389126442", "جشن", "جشن و نماد"),
    ("❤", "5159385139981059251", "قلب", "قلب و احساس"),
    ("👍", "5107584321108051014", "لایک", "دست و اشاره"),
    ("👎", "5104858069142078462", "دیسلایک", "دست و اشاره"),
    ("💩", "5046589136895476101", "مدفوع", "جشن و نماد"),
    ("🥰", "5170169077011841524", "عاشق", "چهره"),
    ("👏", "5170166362592510656", "تشویق", "دست و اشاره"),
    ("😁", "5048771083361059460", "خندهٔ پهن", "چهره"),
    ("🤔", "5170257231215591956", "فکر کردن", "چهره"),
    ("🤯", "5158936234294248618", "انفجار ذهن", "چهره"),
    ("😱", "4967494041374556629", "ترس شدید", "چهره"),
    ("🤬", "5170149264327704981", "فحش", "چهره"),
    ("😢", "5046551865169281494", "گریه", "چهره"),
    ("🤩", "5161554034041029689", "ستاره‌چشم", "چهره"),
    ("🤮", "5125503964049048317", "تهوع", "چهره"),
    ("🙏", "5066712811023894584", "دعا و تشکر", "دست و اشاره"),
    ("👌", "5066947642655769508", "اوکی", "دست و اشاره"),
    ("🕊", "5095856784057303751", "کبوتر", "حیوان و طبیعت"),
    ("🤡", "4988252812317033130", "دلقک", "چهره"),
    ("🥱", "4988134357119009237", "خمیازه", "چهره"),
    ("🥴", "4927250902185673331", "گیج", "چهره"),
    ("😍", "5066779159678682060", "قلب‌چشم", "چهره"),
    ("🐳", "5075655057488217321", "نهنگ", "حیوان و طبیعت"),
    ("❤‍🔥", "5066576334143095943", "قلب آتشین", "قلب و احساس"),
    ("🌚", "4961155507164283482", "ماه", "حیوان و طبیعت"),
    ("🌭", "4961017943656759969", "هات‌داگ", "اشیا و خوراکی"),
    ("💯", "4962976753686414048", "صد", "محبوب"),
    ("🤣", "5066993302453093673", "خندهٔ غلتان", "چهره"),
    ("⚡", "5123236135417415011", "برق", "محبوب"),
    ("🍌", "5123233223429587601", "موز", "اشیا و خوراکی"),
    ("🏆", "5123046001510188023", "جام", "جشن و نماد"),
    ("💔", "5123265598893064880", "قلب شکسته", "قلب و احساس"),
    ("🤨", "5122846324185629167", "ابروی بالا", "چهره"),
    ("😐", "5066978240002786236", "بی‌حالت", "چهره"),
    ("🍓", "4961016393173566021", "توت‌فرنگی", "اشیا و خوراکی"),
    ("🍾", "4961122255527478034", "شامپاین", "جشن و نماد"),
    ("💋", "4963232093787128618", "بوسه", "قلب و احساس"),
    ("🖕", "4961092903720977544", "انگشت وسط", "دست و اشاره"),
    ("😈", "4960944078809203417", "شیطانک", "چهره"),
    ("😴", "5109477370893435421", "خواب", "چهره"),
    ("😭", "5069111056337470630", "زار زدن", "چهره"),
    ("🤓", "5107633812016202563", "درس‌خوان", "چهره"),
    ("👻", "5107144215809229474", "روح", "جشن و نماد"),
    ("👨‍💻", "5107153978269893301", "برنامه‌نویس", "اشیا و خوراکی"),
    ("👀", "5107400329004058326", "چشم‌ها", "محبوب"),
    ("🎃", "5107491876231971605", "کدو هالووین", "جشن و نماد"),
    ("🙈", "4913625371842183765", "میمون ندیدن", "حیوان و طبیعت"),
    ("😇", "4913435779100836551", "فرشته", "چهره"),
    ("😨", "4913510691920413388", "هراس", "چهره"),
    ("🤝", "4916165059018752691", "دست دادن", "دست و اشاره"),
    ("✍", "4913460264709391187", "نوشتن", "دست و اشاره"),
    ("🤗", "4913445953878360935", "بغل", "چهره"),
    ("🫡", "4913930782671635058", "احترام نظامی", "چهره"),
    ("🎅", "4990285736302346915", "بابانوئل", "جشن و نماد"),
    ("🎄", "5066610182780355771", "درخت کریسمس", "جشن و نماد"),
    ("☃", "4989997728680380153", "آدم‌برفی", "جشن و نماد"),
    ("💅", "5003596415478268711", "لاک ناخن", "دست و اشاره"),
    ("🤪", "5006239241999483552", "دیوانه‌بازی", "چهره"),
    ("🗿", "5006084210859967333", "مجسمهٔ موآی", "اشیا و خوراکی"),
    ("🆒", "5006150512270115734", "کول", "جشن و نماد"),
    ("💘", "5089139004234793667", "قلب تیرخورده", "قلب و احساس"),
    ("🙉", "5089358816366035753", "میمون نشنیدن", "حیوان و طبیعت"),
    ("🦄", "5089416218603946547", "تک‌شاخ", "حیوان و طبیعت"),
    ("😘", "5159305906424382943", "بوس فرستادن", "چهره"),
    ("💊", "5089598484131087029", "قرص", "اشیا و خوراکی"),
    ("🙊", "5089447945527362129", "میمون نگفتن", "حیوان و طبیعت"),
    ("😎", "4925230459375322151", "عینک آفتابی", "چهره"),
    ("👾", "4927184970142712981", "هیولای بازی", "جشن و نماد"),
    ("🤷", "5068838802655544199", "شانه بالا انداختن", "دست و اشاره"),
    ("🤷‍♂", "5069188799540495289", "شانه بالا انداختن مرد", "دست و اشاره"),
    ("🤷‍♀", "5066849184825475891", "شانه بالا انداختن زن", "دست و اشاره"),
    ("😡", "4925068178331010095", "عصبانی", "چهره"),
    ("😂", "5127791914602463817", "اشک شوق", "چهره"),
    ("☝", "5071394291016795490", "انگشت بالا", "دست و اشاره"),
    ("✅", "5087137729863484424", "تیک", "جشن و نماد"),
    ("✌", "5067074180982244082", "پیروزی", "دست و اشاره"),
    ("✨", "5089460564141278042", "درخشش", "جشن و نماد"),
    ("❄", "5066795381770158548", "برف", "حیوان و طبیعت"),
    ("🎂", "5134366251107222485", "کیک تولد", "جشن و نماد"),
    ("🎆", "5044101728060834560", "آتش‌بازی", "جشن و نماد"),
    ("🎈", "5046284769743077765", "بادکنک", "جشن و نماد"),
    ("🎊", "5041819580008236993", "کنفتی", "جشن و نماد"),
    ("🏴‍☠", "5089131707085358138", "پرچم دزد دریایی", "جشن و نماد"),
    ("🐾", "5091878604959122376", "رد پا", "حیوان و طبیعت"),
    ("👅", "5071259338849387492", "زبان", "چهره"),
    ("👋", "5089234812070265877", "دست تکان دادن", "دست و اشاره"),
    ("👑", "5089422278802801345", "تاج", "جشن و نماد"),
    ("👮‍♂", "5026104105693611449", "پلیس", "اشیا و خوراکی"),
    ("💃", "5026437541184668623", "رقص زن", "جشن و نماد"),
    ("💎", "4965608262968804599", "الماس", "اشیا و خوراکی"),
    ("💐", "5026421185949205937", "دسته‌گل", "حیوان و طبیعت"),
    ("💥", "5121096477199827757", "انفجار", "جشن و نماد"),
    ("💸", "5125520873335292348", "پول پرنده", "اشیا و خوراکی"),
    ("🔝", "5089434807222403861", "بالا", "جشن و نماد"),
    ("🔞", "5089216884876772391", "مثبت ۱۸", "جشن و نماد"),
    ("🕺", "5026494110198924646", "رقص مرد", "جشن و نماد"),
    ("🖖", "5091606991227323336", "سلام ولکان", "دست و اشاره"),
    ("😊", "4965357582907606094", "لبخند", "چهره"),
    ("😫", "5089524022283076814", "خسته", "چهره"),
    ("😵‍💫", "5089594618660520655", "سرگیجه", "چهره"),
    ("🤌", "5041854420782941263", "انگشت ایتالیایی", "دست و اشاره"),
    ("🤍", "5055413967543861653", "قلب سفید", "قلب و احساس"),
    ("🤎", "5055664432856695007", "قلب قهوه‌ای", "قلب و احساس"),
    ("🤑", "5026331292283700185", "پول‌دوست", "چهره"),
    ("🤒", "5071299733016806207", "بیمار", "چهره"),
    ("🤕", "5086991627960976320", "زخمی", "چهره"),
    ("🤘", "5071309894909428639", "شاخ راک", "دست و اشاره"),
    ("🤥", "5066635132245378011", "دروغگو", "چهره"),
    ("🤦‍♂", "5091342528616072685", "دست به صورت", "دست و اشاره"),
    ("🤭", "5120906893048415743", "خندهٔ پنهان", "چهره"),
    ("🥳", "5089343350188802996", "مهمانی", "چهره"),
    ("🥵", "5120948558526153760", "گرما", "چهره"),
    ("🥶", "5026486074315113392", "سرما", "چهره"),
    ("🪩", "5136788470928245857", "توپ دیسکو", "جشن و نماد"),
    ("🫠", "5068809425079239498", "ذوب شدن", "چهره"),
    ("🫦", "5091663800759747631", "لب گزیدن", "چهره"),
    ("🫨", "5089613774214660825", "لرزش", "چهره"),
    ("🫵", "5026435775953109827", "اشاره به تو", "دست و اشاره"),
    ("🫶", "4967721189309940952", "قلب دستی", "قلب و احساس"),
    ("🍑", "5089178556588622814", "هلو", "اشیا و خوراکی"),
    ("🍆", "5091705285848859672", "بادمجان", "اشیا و خوراکی"),
)
MESSAGE_EFFECT_IDS = frozenset(
    eid for _e, eid, _n, _c in MESSAGE_EFFECT_CATALOG)
MESSAGE_EFFECT_BY_ID = {
    eid: (emoji, name, cat)
    for emoji, eid, name, cat in MESSAGE_EFFECT_CATALOG}
MESSAGE_EFFECT_CATEGORIES = tuple(dict.fromkeys(
    c for _e, _i, _n, c in MESSAGE_EFFECT_CATALOG))
# Bot sections that may carry a message effect, in web-panel
# order. Panel-only sections never render for a reseller bot.
EFFECT_SECTIONS = (
    ("main_menu", "🏠 منوی اصلی", "Main menu"),
    ("buy_dns", "⚡ خرید اشتراک DNS", "Buy DNS subscription"),
    ("buy_panel", "⚡ خرید پنل", "Buy panel"),
    ("my_subs", "🎮 اشتراک‌های من", "My subscriptions"),
    ("my_panels", "👑 پنل‌های من", "My panels"),
    ("wallet", "👛 کیف پول", "Wallet"),
    ("trial", "🎁 سرویس تست", "Test service"),
    ("support", "💬 پشتیبانی", "Support"),
    ("education", "📚 آموزش استفاده", "How to use"),
    ("faq", "❓ سوالات متداول", "FAQ"),
    ("referral", "👥 زیرمجموعه‌گیری", "Referral"),
    ("delivery_dns", "✅ تحویل اشتراک", "Subscription delivery"),
    ("delivery_panel", "👑 تحویل پنل", "Panel delivery"),
    ("charge", "➕ شارژ", "Charge"),
    ("receipt", "🧾 رسید", "Receipt"),
    ("ticket", "🎫 تیکت", "Ticket"),
)
EFFECT_PANEL_SECTIONS = frozenset(
    ("buy_panel", "my_panels", "delivery_panel"))
# Default: the main menu opens with the fire effect, every
# other section has none. An explicitly saved "" turns a
# section off (including the main menu).
EFFECT_DEFAULTS = {"main_menu": "5104841245755180586"}


def effect_id_for(settings, section):
    """Configured message_effect_id for a bot section (""=off).

    Unknown ids (older backup, hand-edited config) read as off
    instead of being sent to Telegram."""
    cfg = (settings or {}).get("config") or {}
    saved = cfg.get("message_effects")
    if isinstance(saved, dict) and section in saved:
        value = str(saved.get(section) or "").strip()
        return value if value in MESSAGE_EFFECT_IDS else ""
    return EFFECT_DEFAULTS.get(section, "")


def order_effect_section(kind):
    return {"dns": "delivery_dns",
            "reseller": "delivery_panel",
            "wallet": "charge",
            "panel_wallet": "charge"}.get(kind, "delivery_dns")
PROFILE_FIELDS = ("id", "referral_code", "username", "subs",
                  "orders", "invited", "balance", "transactions")
PROFILE_LABELS = {
    "id": "شناسه", "referral_code": "کد معرف",
    "username": "یوزرنیم", "subs": "اشتراک DNS",
    "orders": "سفارش", "invited": "زیرمجموعه",
    "balance": "موجودی کیف پول", "transactions": "تراکنش‌های اخیر"}
PROFILE_LABELS_EN = {
    "id": "ID", "referral_code": "Referral code",
    "username": "Username", "subs": "DNS subscriptions",
    "orders": "Orders", "invited": "Referrals",
    "balance": "Wallet balance",
    "transactions": "Recent transactions"}
BANNER_SECTIONS = ("start", "buy", "renew", "trial", "mysubs",
                   "wallet", "referral", "education",
                   "support", "faq", "orders", "rules", "panel",
                   "trust")
BANNER_LABELS = {
    "start": "شروع", "buy": "خرید", "renew": "تمدید",
    "trial": "تست رایگان", "mysubs": "اشتراک‌های من",
    "wallet": "کیف پول", "referral": "زیرمجموعه‌گیری",
    "education": "آموزش",
    "support": "پشتیبانی", "faq": "سؤالات متداول",
    "orders": "سفارش‌ها", "rules": "قوانین", "panel": "خرید پنل",
    "trust": "کانال اعتماد"}
BANNER_LABELS_EN = {
    "start": "Start", "buy": "Buy", "renew": "Renew",
    "trial": "Free trial", "mysubs": "My subscriptions",
    "wallet": "Wallet", "referral": "Referral",
    "education": "Guides",
    "support": "Support", "faq": "FAQ", "orders": "Orders",
    "rules": "Rules", "panel": "Buy panel",
    "trust": "Trust channel"}

CONFIG_DEFAULTS = {
    "pay_card": True,
    "pay_wallet": True,
    "join_channels": [],
    "daily_report": True,
    "cap_alert_remaining": 5,
    "campaign": {"enabled": False, "percent": 0, "title": "",
                 "starts_at": 0, "ends_at": 0},
    "first_buy_percent": 0,
    "min_charge": 1000,
    "max_charge": 100000000,
    "charge_amounts": [50000, 100000, 200000, 500000],
    "pending_limit": 3,
    "reminder_days": [3, 1],
    "pause_message": "",
    "support_text": "",
    "delivery_footer": "",
    "miniapp_enabled": True,
    "miniapp_button_text": "🚀 ورود به مینی‌اپ",
    "donate_url": "",
    # Feature centre (Faoxima-style switches, DNS-adapted).
    "features": {"rules": True, "trial": True, "referral": True,
                 "wallet": True, "tickets": True, "miniapp": True,
                 "new_user_notify": False, "support": True},
    "card_cashback_percent": 0,
    # manual = admin reviews; none = approve on receipt;
    # auto = approve after card_auto_minutes (periodic, no cron).
    "card_review_mode": "manual",
    "card_auto_minutes": 30,
    "card_show_after_first": False,
    "ticket_departments": ["فروش", "فنی DNS", "مالی"],
    "education": [],
    "education_panel": [],
    # True once the seller edited the guides: an emptied list
    # then stays empty instead of resurrecting the defaults.
    "education_customized": False,
    "education_panel_customized": False,
    # Per-section Telegram message effects; {} = defaults
    # (main menu fire, the rest off). Saved per scope, so the
    # master bot and every reseller bot are independent.
    "message_effects": {},
    "report_group": {"chat": "", "topics": {}},
    "antispam": {"max_messages": 0, "window_seconds": 60,
                 "reactions": {}},
    # Faoxima-style customization, DNS-adapted.
    "custom_texts": {},
    "menu_layout": {"order": [], "hidden": [], "columns": 2},
    "profile_layout": {"order": [], "hidden": []},
    "appearance": {"button_style": "default",
                   "accent_color": "#00e5ff", "logo_url": "",
                   "panel_logo_url": "", "brand_name": ""},
    "section_banners": {},
    "trust_channel": {"enabled": False, "chat": "", "link": "",
                      "title": "کانال اعتماد خرید",
                      "post_purchases": True, "show_button": True},
    "misc": {"receipt_to_topic": False, "get_link_button": True,
             "show_errors": False},
}


REMOVED_BOT_CONFIG_KEYS = frozenset((
    "cap_alert_percent", "renew_cashback_percent",
    "wholesale_min_amount"))
UNKNOWN_CONFIG_BUDGET = 262144


def _unknown_config_value(value, budget, depth=0):
    """Deep-copy a JSON-like unknown config value within budget.

    Unknown/future keys survive a downgrade-then-upgrade round trip
    instead of being silently erased by normalize_bot_config().
    Explicitly removed legacy keys are handled by the caller.
    """
    if depth > 6 or budget[0] <= 0:
        return False, None
    if value is None or isinstance(value, bool):
        budget[0] -= 8
        return True, value
    if isinstance(value, int):
        if abs(value) > 10 ** 18:
            return False, None
        budget[0] -= 24
        return True, value
    if isinstance(value, float):
        if not math.isfinite(value):
            return False, None
        budget[0] -= 24
        return True, value
    if isinstance(value, str):
        if len(value) > 65536 or len(value) > budget[0]:
            return False, None
        budget[0] -= len(value) + 8
        return True, value
    if isinstance(value, list):
        out = []
        for item in value[:100]:
            ok, clean = _unknown_config_value(item, budget, depth + 1)
            if ok:
                out.append(clean)
            if budget[0] <= 0:
                break
        return True, out
    if isinstance(value, dict):
        out = {}
        for key, item in list(value.items())[:100]:
            if not isinstance(key, str) or not key or len(key) > 100 \
                    or any(ord(ch) < 32 for ch in key):
                continue
            budget[0] -= len(key) + 8
            ok, clean = _unknown_config_value(item, budget, depth + 1)
            if ok:
                out[key] = clean
            if budget[0] <= 0:
                break
        return True, out
    return False, None


def _merge_unknown_config(dst, src, known, budget, removed=()):
    if not isinstance(dst, dict) or not isinstance(src, dict):
        return dst
    known = set(known) | set(removed)
    for key, value in src.items():
        if key in known or key in dst:
            continue
        if not isinstance(key, str) or not key or len(key) > 100 \
                or any(ord(ch) < 32 for ch in key):
            continue
        budget[0] -= len(key) + 8
        ok, clean = _unknown_config_value(value, budget)
        if ok:
            dst[key] = clean
        if budget[0] <= 0:
            break
    return dst


def _clean_join_channel(raw, budget=None):
    if not isinstance(raw, dict):
        return None
    chat = str(raw.get("chat") or "").strip()
    link = str(raw.get("link") or "").strip()
    # A private invite link is a LINK, never a chat id: keep it as
    # the join link and demand the numeric -100... id separately
    # (the add flows explain this in Persian).
    if re.fullmatch(r"https://t\.me/\+[A-Za-z0-9_-]+/?", chat) or \
            re.fullmatch(r"https://t\.me/joinchat/[A-Za-z0-9_-]+/?",
                         chat):
        if not link:
            link = chat.rstrip("/")
        chat = ""
    match = re.fullmatch(
        r"(?:https?://)?t\.me/c/(\d{5,})(?:/\d+)?/?", chat)
    if match:
        chat = "-100" + match.group(1)
    elif re.fullmatch(r"(?:https?://)?t\.me/[A-Za-z0-9_]{3,64}/?",
                      chat):
        chat = "@" + chat.rstrip("/").rsplit("/", 1)[-1]
    elif re.fullmatch(r"\d{5,}", chat):
        # Tools often show the channel id without the -100 prefix.
        chat = "-100" + chat
    elif chat and not chat.startswith("@") and \
            not re.fullmatch(r"-\d+", chat):
        chat = "@" + chat.lstrip("@")
    if not (re.fullmatch(r"@[A-Za-z0-9_]{3,64}", chat) or
            re.fullmatch(r"-100\d{5,}", chat)):
        return None
    if not link.startswith("https://t.me/"):
        link = "https://t.me/" + chat.lstrip("@") \
            if chat.startswith("@") else ""
    out = {"chat": chat,
           "title": str(raw.get("title") or chat)[:80],
           "link": link[:200]}
    if budget is not None:
        _merge_unknown_config(
            out, raw, ("chat", "title", "link"), budget)
    return out


def _join_error_reason(exc):
    """(fa, en) plain reason for a getChatMember failure."""
    text = str(exc or "").lower()
    if "chat not found" in text or "username" in text and \
            "invalid" in text or "peer_id_invalid" in text:
        return ("کانال پیدا نمی‌شود؛ شناسهٔ کانال اشتباه است.",
                "channel not found; the channel id is wrong.")
    if "member list is inaccessible" in text or \
            "not enough rights" in text or \
            "bot is not a member" in text or \
            "chat_admin_required" in text or \
            "administrator" in text:
        return ("ربات ادمین کانال نیست یا دسترسی بررسی عضویت "
                "ندارد؛ مدیر باید ربات را در کانال ادمین کند.",
                "the bot is not a channel admin or cannot check "
                "membership.")
    if "user not found" in text or "participant" in text and \
            "invalid" in text:
        return ("تلگرام کاربر را در این کانال نمی‌شناسد؛ یک بار "
                "از کانال خارج و دوباره عضو شوید یا به پشتیبانی "
                "پیام دهید.",
                "Telegram does not recognise this user in the "
                "channel.")
    return ("بررسی عضویت موقتاً ممکن نیست (خطای تلگرام).",
            "membership check is temporarily unavailable "
            "(Telegram error).")


def validate_join_channel(bot, token, channel):
    """Prove a forced-join channel is actually checkable.

    getChat alone succeeds for any public channel even when the
    bot is not an admin — exactly the misconfiguration that
    dead-ended buyers. This also proves the bot itself is
    administrator/creator via getChatMember. Returns
    (ok, message_fa, title)."""
    if not token:
        return False, ("توکن ربات تنظیم نشده است؛ اول ربات را "
                       "فعال کنید تا کانال بررسی شود."), ""
    try:
        chat = bot.api(token, "getChat",
                       {"chat_id": channel["chat"]}) or {}
    except Exception as exc:
        return False, ("کانال پیدا نشد یا ربات به آن دسترسی "
                       "ندارد: %s" % _join_error_reason(exc)[0]), ""
    title = str(chat.get("title") or channel.get("title") or "")
    try:
        me = bot.api(token, "getMe", {}) or {}
        member = bot.api(token, "getChatMember", {
            "chat_id": channel["chat"],
            "user_id": int(me.get("id") or 0)}) or {}
    except Exception as exc:
        return False, ("بررسی ادمین‌بودن ربات ممکن نشد: %s"
                       % _join_error_reason(exc)[0]), title
    if str(member.get("status") or "").lower() not in (
            "administrator", "creator"):
        return False, ("ربات ادمین این کانال نیست؛ اول ربات را "
                       "در کانال ادمین کنید، بعد کانال را اضافه "
                       "کنید. بدون ادمین‌بودن، عضویت خریدار قابل "
                       "بررسی نیست."), title
    return True, "کانال پیدا شد و ربات ادمین آن است.", title


def validate_image_data(value, max_bytes=600 * 1024):
    """Uploaded PNG/JPEG/WebP data URL, magic-checked."""
    match = re.fullmatch(
        r"data:image/(png|jpeg|webp);base64,([A-Za-z0-9+/=]+)",
        str(value or "").strip())
    if not match:
        return False
    import base64 as _b64
    try:
        raw = _b64.b64decode(match.group(2), validate=True)
    except Exception:
        return False
    if not raw or len(raw) > max_bytes:
        return False
    kind = match.group(1)
    return ((kind == "png" and raw.startswith(b"\x89PNG\r\n\x1a\n"))
            or (kind == "jpeg" and raw.startswith(b"\xff\xd8\xff"))
            or (kind == "webp" and raw[:4] == b"RIFF"
                and raw[8:12] == b"WEBP"))


# Total uploaded-banner budget across all sections: each banner
# is capped at 600 KB, but fifteen of them would bloat every
# config read and the mini-app bootstrap.
BANNER_TOTAL_MAX = 1800000


def _banner_value(value):
    """Uploaded banner (data URL) or a legacy https banner."""
    value = str(value or "").strip()
    if value.startswith("https://") and len(value) <= 500:
        return value
    if re.fullmatch(
            r"data:image/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+",
            value) and len(value) <= 900000:
        return value
    return ""


def normalize_bot_config(raw):
    cfg = dict(CONFIG_DEFAULTS)
    cfg["campaign"] = dict(CONFIG_DEFAULTS["campaign"])
    raw_source = raw if isinstance(raw, dict) else {}
    budget = [UNKNOWN_CONFIG_BUDGET]
    for key in CONFIG_DEFAULTS:
        if key in raw_source:
            cfg[key] = raw_source[key]
    cfg["miniapp_enabled"] = bool(cfg.get("miniapp_enabled", True))
    cfg["miniapp_button_text"] = str(
        cfg.get("miniapp_button_text") or "🚀 ورود به مینی‌اپ")[:40]
    donate = str(cfg.get("donate_url") or "").strip()
    cfg["donate_url"] = donate[:300] if donate.startswith(
        ("https://", "http://")) else ""
    cfg["pay_card"] = bool(cfg["pay_card"])
    cfg["pay_wallet"] = bool(cfg["pay_wallet"])
    cfg["daily_report"] = bool(cfg["daily_report"])
    channels = []
    if isinstance(cfg["join_channels"], list):
        for item in cfg["join_channels"][:10]:
            cleaned = _clean_join_channel(item, budget)
            if cleaned and cleaned["chat"] not in \
                    [c["chat"] for c in channels]:
                channels.append(cleaned)
    cfg["join_channels"] = channels
    # Legacy percent alert is ignored: warn when this many panel
    # slots remain (0 = only when the cap is full).
    try:
        cfg["cap_alert_remaining"] = max(
            0, min(1000000, int(cfg.get("cap_alert_remaining", 5))))
    except (TypeError, ValueError):
        cfg["cap_alert_remaining"] = 5
    cfg.pop("cap_alert_percent", None)
    camp = cfg["campaign"] if isinstance(cfg["campaign"], dict) \
        else {}
    def _int(value, default=0, lo=0, hi=10 ** 12):
        try:
            return max(lo, min(hi, int(value)))
        except (TypeError, ValueError):
            return default
    cfg["campaign"] = _merge_unknown_config({
        "enabled": bool(camp.get("enabled")),
        "percent": _int(camp.get("percent"), 0, 0, 100),
        "title": str(camp.get("title") or "")[:80],
        "starts_at": _int(camp.get("starts_at")),
        "ends_at": _int(camp.get("ends_at")),
    }, camp, CONFIG_DEFAULTS["campaign"], budget)
    cfg["first_buy_percent"] = _int(cfg["first_buy_percent"], 0, 0, 100)
    cfg["min_charge"] = _int(cfg["min_charge"], 1000, 100, 10 ** 9)
    # min>max stays visible so save paths can reject it
    # instead of silently clamping max up to min.
    cfg["max_charge"] = _int(cfg["max_charge"], 100000000,
                             100, 10 ** 10)
    amounts = []
    if isinstance(cfg["charge_amounts"], list):
        for value in cfg["charge_amounts"][:8]:
            amount = _int(value, 0, 0, 10 ** 10)
            if amount and amount not in amounts:
                amounts.append(amount)
    cfg["charge_amounts"] = amounts or \
        list(CONFIG_DEFAULTS["charge_amounts"])
    cfg["pending_limit"] = _int(cfg["pending_limit"], 0, 0, 100)
    days = []
    if isinstance(cfg["reminder_days"], list):
        for value in cfg["reminder_days"][:5]:
            day = _int(value, 0, 0, 60)
            if day and day not in days:
                days.append(day)
    cfg["reminder_days"] = sorted(days, reverse=True) or [3, 1]
    for key in ("pause_message", "support_text", "delivery_footer"):
        cfg[key] = str(cfg[key] or "")[:2000]
    feats = cfg.get("features") if isinstance(
        cfg.get("features"), dict) else {}
    cfg["features"] = _merge_unknown_config({
        key: bool(feats.get(key, default))
        for key, default in CONFIG_DEFAULTS["features"].items()},
        feats, CONFIG_DEFAULTS["features"], budget)
    if not cfg["features"]["miniapp"]:
        cfg["miniapp_enabled"] = False
    cfg["card_cashback_percent"] = _int(
        cfg.get("card_cashback_percent"), 0, 0, 100)
    # Removed features: legacy values are ignored entirely.
    cfg.pop("renew_cashback_percent", None)
    cfg.pop("wholesale_min_amount", None)
    cfg["card_review_mode"] = cfg.get("card_review_mode") \
        if cfg.get("card_review_mode") in ("manual", "none",
                                           "auto") else "manual"
    cfg["card_auto_minutes"] = _int(
        cfg.get("card_auto_minutes"), 30, 1, 10080)
    cfg["card_show_after_first"] = bool(
        cfg.get("card_show_after_first"))
    deps = []
    if isinstance(cfg.get("ticket_departments"), list):
        for item in cfg["ticket_departments"][:10]:
            name = str(item or "").strip()[:40]
            if name and name not in deps:
                deps.append(name)
    cfg["ticket_departments"] = deps or list(
        CONFIG_DEFAULTS["ticket_departments"])
    edu = []
    if isinstance(cfg.get("education"), list):
        for item in cfg["education"][:30]:
            if isinstance(item, dict):
                title = str(item.get("title") or "").strip()[:80]
                body = str(item.get("body") or "").strip()[:3000]
                if title and body:
                    edu.append(_merge_unknown_config(
                        {"title": title, "body": body}, item,
                        ("title", "body"), budget))
    cfg["education"] = edu
    edu_panel = []
    if isinstance(cfg.get("education_panel"), list):
        for item in cfg["education_panel"][:30]:
            if isinstance(item, dict):
                title = str(item.get("title") or "").strip()[:80]
                body = str(item.get("body") or "").strip()[:3000]
                if title and body:
                    edu_panel.append(_merge_unknown_config(
                        {"title": title, "body": body}, item,
                        ("title", "body"), budget))
    cfg["education_panel"] = edu_panel
    cfg["education_customized"] = bool(
        cfg.get("education_customized"))
    cfg["education_panel_customized"] = bool(
        cfg.get("education_panel_customized"))
    effects_raw = cfg.get("message_effects") if isinstance(
        cfg.get("message_effects"), dict) else {}
    effects = {}
    for key, _fa, _en in EFFECT_SECTIONS:
        if key in effects_raw:
            value = str(effects_raw.get(key) or "").strip()
            # Keep an explicit "" (off, incl. the main menu);
            # drop anything that is not an official effect id.
            effects[key] = value if value in MESSAGE_EFFECT_IDS \
                else ""
    cfg["message_effects"] = _merge_unknown_config(
        effects, effects_raw,
        tuple(k for k, _f, _e in EFFECT_SECTIONS), budget)
    rg = cfg.get("report_group") if isinstance(
        cfg.get("report_group"), dict) else {}
    chat = str(rg.get("chat") or "").strip()
    if chat and not re.fullmatch(r"-?\d+", chat):
        chat = ""
    topics = {}
    if isinstance(rg.get("topics"), dict):
        for key in ("purchase", "ticket", "error"):
            value = _int(rg["topics"].get(key), 0, 0, 10 ** 9)
            if value:
                topics[key] = value
    if isinstance(rg.get("topics"), dict):
        _merge_unknown_config(
            topics, rg["topics"],
            ("purchase", "ticket", "error"), budget)
    cfg["report_group"] = _merge_unknown_config(
        {"chat": chat, "topics": topics}, rg,
        ("chat", "topics"), budget)
    anti = cfg.get("antispam") if isinstance(
        cfg.get("antispam"), dict) else {}
    reactions = {}
    if isinstance(anti.get("reactions"), dict):
        known = {key for key, _label in REACTION_SECTIONS}
        for key, value in list(anti["reactions"].items())[:20]:
            emoji = str(value or "").strip()[:12]
            emoji = emoji.replace("\ufe0f", "")
            if key in known and emoji in REACTION_EMOJIS:
                reactions[str(key)] = emoji
    cfg["antispam"] = _merge_unknown_config({
        "max_messages": _int(anti.get("max_messages"), 0, 0, 1000),
        "window_seconds": _int(
            anti.get("window_seconds"), 60, 5, 86400),
        "reactions": reactions}, anti,
        ("max_messages", "window_seconds", "reactions"), budget)
    texts = cfg.get("custom_texts") if isinstance(
        cfg.get("custom_texts"), dict) else {}
    cfg["custom_texts"] = _merge_unknown_config({
        key: str(texts.get(key) or "")[:8000]
        for key in TEXT_CATALOG if str(texts.get(key) or "").strip()},
        texts, TEXT_CATALOG, budget)
    # The tariff page/button is gone; a stored tariff text from
    # an older config is dropped, never shown again.
    cfg["custom_texts"].pop("tariff_intro", None)
    def _layout(raw, allowed, columns=False,
                never_hidden=()):
        raw = raw if isinstance(raw, dict) else {}
        order = []
        for item in raw.get("order") or []:
            if item in allowed and item not in order:
                order.append(item)
        order += [item for item in allowed if item not in order]
        hidden = [item for item in raw.get("hidden") or []
                  if item in allowed
                  and item not in never_hidden]
        out = {"order": order, "hidden": hidden}
        if columns:
            out["columns"] = _int(raw.get("columns"), 2, 1, 3)
        return _merge_unknown_config(
            out, raw, ("order", "hidden", "columns"), budget)
    cfg["menu_layout"] = _layout(
        cfg.get("menu_layout"), MENU_ITEMS, columns=True,
        never_hidden=("section_panel", "section_dns"))
    cfg["profile_layout"] = _layout(cfg.get("profile_layout"),
                                    PROFILE_FIELDS)
    app_raw = cfg.get("appearance") if isinstance(
        cfg.get("appearance"), dict) else {}
    style = str(app_raw.get("button_style") or "default")
    accent = str(app_raw.get("accent_color") or "#00e5ff")
    if not re.fullmatch(r"#[0-9a-fA-F]{6}", accent):
        accent = "#00e5ff"
    def _https(value):
        value = str(value or "").strip()[:500]
        return value if value.startswith("https://") else ""
    styles_raw = app_raw.get("button_styles") if isinstance(
        app_raw.get("button_styles"), dict) else {}
    button_styles = _merge_unknown_config({
        key: value for key, value in styles_raw.items()
        if key in MENU_ITEMS and value in (
            "primary", "success", "danger")},
        styles_raw, MENU_ITEMS, budget)
    cfg["appearance"] = _merge_unknown_config({
        "button_style": style if style in (
            "default", "primary", "success", "danger") else "default",
        "button_styles": button_styles,
        "accent_color": accent.lower(),
        "logo_url": _banner_value(app_raw.get("logo_url")),
        "panel_logo_url": _banner_value(
            app_raw.get("panel_logo_url")),
        "brand_name": str(app_raw.get("brand_name") or "")
        .strip()[:80]}, app_raw,
        ("button_style", "button_styles", "accent_color",
         "logo_url", "panel_logo_url", "brand_name"), budget)
    banners = cfg.get("section_banners") if isinstance(
        cfg.get("section_banners"), dict) else {}
    kept, total = {}, 0
    for key in BANNER_SECTIONS:
        value = _banner_value(banners.get(key))
        if value and total + len(value) <= BANNER_TOTAL_MAX:
            kept[key] = value
            total += len(value)
    for key, value in banners.items():
        if key in BANNER_SECTIONS or key in kept:
            continue
        if not isinstance(key, str) or not re.fullmatch(
                r"[A-Za-z0-9_.-]{1,64}", key):
            continue
        clean = _banner_value(value)
        if clean and total + len(clean) <= BANNER_TOTAL_MAX:
            kept[key] = clean
            total += len(clean)
    kept.pop("tariff", None)
    cfg["section_banners"] = kept
    trust_raw = cfg.get("trust_channel") if isinstance(
        cfg.get("trust_channel"), dict) else {}
    trust = _clean_join_channel(trust_raw) or {
        "chat": "", "title": "کانال اعتماد خرید", "link": ""}
    cfg["trust_channel"] = {
        "enabled": bool(trust_raw.get("enabled")) and bool(
            trust["chat"]),
        "chat": trust["chat"], "link": trust["link"],
        "title": str(trust_raw.get("title") or trust["title"])[:80],
        "post_purchases": bool(
            trust_raw.get("post_purchases", True)),
        "show_button": bool(trust_raw.get("show_button", True))}
    _merge_unknown_config(
        cfg["trust_channel"], trust_raw,
        ("enabled", "chat", "link", "title", "post_purchases",
         "show_button"), budget)
    misc = cfg.get("misc") if isinstance(
        cfg.get("misc"), dict) else {}
    cfg["misc"] = _merge_unknown_config({
        "receipt_to_topic": bool(misc.get("receipt_to_topic")),
        "get_link_button": bool(misc.get("get_link_button", True)),
        "show_errors": bool(misc.get("show_errors"))}, misc,
        ("receipt_to_topic", "get_link_button", "show_errors"),
        budget)
    _merge_unknown_config(
        cfg, raw_source, CONFIG_DEFAULTS, budget,
        removed=REMOVED_BOT_CONFIG_KEYS)
    for key in REMOVED_BOT_CONFIG_KEYS:
        cfg.pop(key, None)
    return cfg


def _table_exists(conn, table):
    try:
        return conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name=?", (table,)).fetchone() is not None
    except Exception:
        return False


def _table_columns(conn, table):
    if not _table_exists(conn, table):
        return set()
    return {row[1] for row in conn.execute(
        "PRAGMA table_info(%s)" % table).fetchall()}


def cleanup_orphan_reseller_scopes(conn, scope=None):
    """Remove/rehome data whose reseller scope no longer exists.

    The panel delete flow already moves most buyer data to main;
    this is the safety net for leftovers (config, admins, sessions,
    scheduled broadcasts, code attempts, processed updates, daily
    report keys and disabled gateways) and for a reseller row removed
    outside that flow.  Money/history moves to main like the delete
    flow; ephemeral scope state is deleted and gateways are
    tombstoned, so a later reseller reusing the id inherits nothing.
    Caller commits.
    """
    if not _table_exists(conn, "resellers"):
        return []
    existing = {row[0] for row in conn.execute(
        "SELECT id FROM resellers").fetchall()}
    if scope is not None:
        scopes = [scope] if scope and scope != MAIN and \
            scope not in existing and \
            not str(scope).startswith("deleted:") else []
    else:
        found = set()
        for table, column in (
                ("sales_bot_config", "scope"),
                ("sales_bot_admins", "scope"),
                ("sales_bot_sessions", "scope"),
                ("sales_scheduled_broadcasts", "scope"),
                ("sales_code_attempts", "scope"),
                ("sales_processed_updates", "scope"),
                ("telegram_updates", "scope"),
                ("sales_bot_users", "scope"),
                ("sales_wallet_tx", "scope"),
                ("sales_tickets", "scope"),
                ("sales_orders", "owner"),
                ("sales_offers", "owner"),
                ("sales_discounts", "owner"),
                ("sales_gift_codes", "owner"),
                ("sales_reminders", "owner"),
                ("dns_trial_claims", "scope"),
                ("gateways", "owner_reseller_id"),
                ("node_users", "reseller_id"),
                ("sub_themes", "reseller_id"),
                ("reseller_nodes", "reseller_id"),
                ("reseller_sessions", "reseller_id")):
            if column not in _table_columns(conn, table):
                continue
            for row in conn.execute(
                    "SELECT DISTINCT %s FROM %s WHERE %s<>'' "
                    "AND %s<>'main'" % (column, table, column,
                                        column)).fetchall():
                value = str(row[0] or "")
                if value and value not in existing and \
                        not value.startswith("deleted:"):
                    found.add(value)
        if _table_exists(conn, "settings"):
            prefix = "dns_sales_daily_report_day:"
            for row in conn.execute(
                    "SELECT key FROM settings WHERE key LIKE ?",
                    (prefix + "%",)).fetchall():
                value = str(row[0])[len(prefix):]
                if value and value not in existing:
                    found.add(value)
        scopes = sorted(found)
    cleaned = []
    for orphan in scopes:
        tombstone = "deleted:" + orphan
        # Buyer balances/history move to main (same as panel delete).
        if _table_exists(conn, "sales_bot_users"):
            for buyer in conn.execute(
                    "SELECT * FROM sales_bot_users WHERE scope=?",
                    (orphan,)).fetchall():
                main_buyer = conn.execute(
                    "SELECT * FROM sales_bot_users WHERE scope='main' "
                    "AND telegram_user_id=?",
                    (buyer["telegram_user_id"],)).fetchone()
                if main_buyer is None:
                    conn.execute(
                        "UPDATE sales_bot_users SET scope='main' "
                        "WHERE scope=? AND telegram_user_id=?",
                        (orphan, buyer["telegram_user_id"]))
                else:
                    conn.execute(
                        "UPDATE sales_bot_users SET balance=balance+? "
                        "WHERE scope='main' AND telegram_user_id=?",
                        (int(buyer["balance"] or 0),
                         buyer["telegram_user_id"]))
                    conn.execute(
                        "DELETE FROM sales_bot_users WHERE scope=? "
                        "AND telegram_user_id=?",
                        (orphan, buyer["telegram_user_id"]))
        for table in ("sales_wallet_tx", "sales_tickets",
                      "sales_message_log"):
            if "scope" in _table_columns(conn, table):
                conn.execute(
                    "UPDATE %s SET scope='main' WHERE scope=?" % table,
                    (orphan,))
        # Discounts/gifts/orders move to main without collisions.
        if _table_exists(conn, "sales_discounts"):
            for disc in conn.execute(
                    "SELECT * FROM sales_discounts WHERE owner=?",
                    (orphan,)).fetchall():
                main_disc = conn.execute(
                    "SELECT id FROM sales_discounts WHERE owner='main' "
                    "AND code=?", (disc["code"],)).fetchone()
                if main_disc is None:
                    conn.execute(
                        "UPDATE sales_discounts SET owner='main' "
                        "WHERE id=?", (disc["id"],))
                else:
                    conn.execute(
                        "UPDATE sales_discounts SET "
                        "used_count=used_count+? WHERE id=?",
                        (int(disc["used_count"] or 0), main_disc[0]))
                    conn.execute(
                        "DELETE FROM sales_discounts WHERE id=?",
                        (disc["id"],))
        if _table_exists(conn, "sales_gift_codes"):
            for gift in conn.execute(
                    "SELECT * FROM sales_gift_codes WHERE owner=?",
                    (orphan,)).fetchall():
                main_gift = conn.execute(
                    "SELECT * FROM sales_gift_codes WHERE owner='main' "
                    "AND code=?", (gift["code"],)).fetchone()
                if main_gift is None:
                    conn.execute(
                        "UPDATE sales_gift_codes SET owner='main' "
                        "WHERE id=?", (gift["id"],))
                elif int(main_gift["amount"] or 0) == \
                        int(gift["amount"] or 0):
                    conn.execute(
                        "UPDATE sales_gift_codes SET "
                        "max_uses=max_uses+?,used_count=used_count+? "
                        "WHERE id=?",
                        (int(gift["max_uses"] or 0),
                         int(gift["used_count"] or 0), main_gift["id"]))
                    if _table_exists(conn, "sales_gift_redemptions"):
                        conn.execute(
                            "UPDATE sales_gift_redemptions SET "
                            "code_id=? WHERE code_id=? AND "
                            "telegram_user_id NOT IN (SELECT "
                            "telegram_user_id FROM "
                            "sales_gift_redemptions WHERE code_id=?)",
                            (main_gift["id"], gift["id"],
                             main_gift["id"]))
                        conn.execute(
                            "DELETE FROM sales_gift_redemptions "
                            "WHERE code_id=?", (gift["id"],))
                    conn.execute(
                        "DELETE FROM sales_gift_codes WHERE id=?",
                        (gift["id"],))
                else:
                    conn.execute(
                        "UPDATE sales_gift_codes SET owner='main',"
                        "code=? WHERE id=?",
                        ("%s-%s" % (gift["code"], gift["id"][:6]),
                         gift["id"]))
        if _table_exists(conn, "sales_orders"):
            for order in conn.execute(
                    "SELECT id,payment_method,gateway_txn FROM "
                    "sales_orders WHERE owner=? AND gateway_txn<>''",
                    (orphan,)).fetchall():
                if not conn.execute(
                        "SELECT 1 FROM sales_orders WHERE owner='main' "
                        "AND payment_method=? AND gateway_txn=?",
                        (order["payment_method"],
                         order["gateway_txn"])).fetchone():
                    continue
                candidate = "%s#dup-%s" % (
                    order["gateway_txn"], order["id"])
                while conn.execute(
                        "SELECT 1 FROM sales_orders WHERE "
                        "payment_method=? AND gateway_txn=? AND id<>? "
                        "AND owner IN ('main',?)",
                        (order["payment_method"], candidate,
                         order["id"], orphan)).fetchone():
                    candidate += "#dup"
                conn.execute(
                    "UPDATE sales_orders SET gateway_txn=? WHERE id=?",
                    (candidate, order["id"]))
            conn.execute(
                "UPDATE sales_orders SET owner='main' WHERE owner=?",
                (orphan,))
            for column in ("renew_reseller_id",
                           "provisioned_reseller_id"):
                if column in _table_columns(conn, "sales_orders"):
                    conn.execute(
                        "UPDATE sales_orders SET %s='' WHERE %s=?"
                        % (column, column), (orphan,))
        if _table_exists(conn, "node_users"):
            conn.execute(
                "UPDATE node_users SET reseller_id='' "
                "WHERE reseller_id=?", (orphan,))
        if _table_exists(conn, "dns_trial_claims"):
            conn.execute(
                "INSERT OR IGNORE INTO dns_trial_claims(scope,"
                "telegram_user_id,user_id,created_at) SELECT 'main',"
                "telegram_user_id,user_id,created_at FROM "
                "dns_trial_claims WHERE scope=?", (orphan,))
        # Gateways never become master or a new reseller's gateway.
        if "owner_reseller_id" in _table_columns(conn, "gateways"):
            if _table_exists(conn, "gateway_join_codes"):
                conn.execute(
                    "UPDATE gateway_join_codes SET revoked_at=? "
                    "WHERE gateway_id IN (SELECT id FROM gateways "
                    "WHERE owner_reseller_id=?) AND used_at IS NULL "
                    "AND revoked_at IS NULL",
                    (int(time.time()), orphan))
            columns = _table_columns(conn, "gateways")
            clears = [name for name in (
                "credential_hash", "provisional_credential_hash",
                "provisional_credential_enc", "pending_credential_enc",
                "prev_credential_hash") if name in columns]
            assignments = ["owner_reseller_id=?", "enabled=0"]
            assignments += ["%s=''" % name for name in clears]
            conn.execute(
                "UPDATE gateways SET %s WHERE owner_reseller_id=?"
                % ",".join(assignments), (tombstone, orphan))
        if _table_exists(conn, "sales_broadcast_claims") and \
                _table_exists(conn, "sales_scheduled_broadcasts"):
            conn.execute(
                "DELETE FROM sales_broadcast_claims WHERE id IN "
                "(SELECT id FROM sales_scheduled_broadcasts "
                "WHERE scope=?)", (orphan,))
        for table, column in (
                ("sales_offers", "owner"),
                ("sales_reminders", "owner"),
                ("dns_trial_claims", "scope"),
                ("sales_bot_config", "scope"),
                ("sales_bot_admins", "scope"),
                ("sales_admin_log", "scope"),
                ("sales_bot_sessions", "scope"),
                ("miniapp_sessions", "scope"),
                ("miniapp_idempotency", "scope"),
                ("sales_scheduled_broadcasts", "scope"),
                ("sales_code_attempts", "scope"),
                ("sales_processed_updates", "scope"),
                ("telegram_updates", "scope"),
                ("sales_auto_receipt_attempts", "scope"),
                ("reseller_nodes", "reseller_id"),
                ("reseller_sessions", "reseller_id"),
                ("reseller_wallets", "reseller_id"),
                ("reseller_wallet_tx", "reseller_id"),
                ("reseller_user_billing", "reseller_id")):
            if column in _table_columns(conn, table):
                conn.execute(
                    "DELETE FROM %s WHERE %s=?" % (table, column),
                    (orphan,))
        if _table_exists(conn, "sub_themes"):
            conn.execute(
                "DELETE FROM sub_themes WHERE owner_type='reseller' "
                "AND reseller_id=?", (orphan,))
        if _table_exists(conn, "settings"):
            conn.execute(
                "DELETE FROM settings WHERE key=?",
                ("dns_sales_daily_report_day:" + orphan,))
        cleaned.append(orphan)
    if cleaned:
        # Users/gateways changed ownership/enabled state above;
        # bump every config version so heartbeat hash caches
        # cannot answer "unchanged" for the old snapshot.
        try:
            master._bump_all_gateway_configs(
                conn, int(time.time()))
        except Exception:
            pass
    return cleaned


def bot_config(conn, scope):
    if scope != MAIN:
        # A deleted reseller's config must not resurrect if the id
        # is ever reused.
        cleanup_orphan_reseller_scopes(conn, scope)
    try:
        row = conn.execute(
            "SELECT config_json FROM sales_bot_config WHERE scope=?",
            (scope,)).fetchone()
    except Exception:
        row = None
    raw = {}
    if row:
        try:
            raw = json.loads(row[0] or "{}")
        except ValueError:
            raw = {}
    return normalize_bot_config(raw)


def save_bot_config(conn, scope, cfg, now=None):
    if scope != MAIN and cleanup_orphan_reseller_scopes(conn, scope):
        return normalize_bot_config({})
    cfg = normalize_bot_config(cfg)
    conn.execute(
        "INSERT INTO sales_bot_config(scope,config_json,updated_at) "
        "VALUES(?,?,?) ON CONFLICT(scope) DO UPDATE SET "
        "config_json=excluded.config_json,"
        "updated_at=excluded.updated_at",
        (scope, json.dumps(cfg, ensure_ascii=False),
         int(now or time.time())))
    return cfg


def update_bot_config(conn, scope, changes, now=None):
    cfg = bot_config(conn, scope)
    cfg.update(changes or {})
    return save_bot_config(conn, scope, cfg, now=now)


def log_admin(conn, scope, actor, action, detail="", now=None):
    """Append-only admin action log, isolated per bot scope."""
    try:
        conn.execute(
            "INSERT INTO sales_admin_log(scope,actor,action,detail,"
            "created_at) VALUES(?,?,?,?,?)",
            (scope, str(actor or "")[:80], str(action)[:80],
             str(detail or "")[:500], int(now or time.time())))
    except Exception:
        pass


def extra_admin_ids(conn, scope):
    try:
        return [r[0] for r in conn.execute(
            "SELECT telegram_user_id FROM sales_bot_admins "
            "WHERE scope=? ORDER BY created_at", (scope,)).fetchall()]
    except Exception:
        return []


def admin_ids(conn, settings):
    ids = []
    primary = str(settings.get("admin_id") or "")
    if primary:
        ids.append(primary)
    for extra in extra_admin_ids(conn, settings.get("scope", MAIN)):
        if extra not in ids:
            ids.append(extra)
    return ids


def is_bot_admin(conn, settings, user_id):
    return str(user_id) in admin_ids(conn, settings)


def is_primary_admin(settings, user_id):
    return bool(settings.get("admin_id")) and \
        str(user_id) == str(settings["admin_id"])


def campaign_off(settings, price, now=None):
    """Automatic timed campaign discount (0 when inactive)."""
    camp = (settings.get("config") or {}).get("campaign") or {}
    now = int(now or time.time())
    if not camp.get("enabled") or not camp.get("percent"):
        return 0
    if camp.get("starts_at") and now < int(camp["starts_at"]):
        return 0
    if camp.get("ends_at") and now > int(camp["ends_at"]):
        return 0
    return max(0, min(int(price),
                      int(price) * int(camp["percent"]) // 100))


def campaign_active(settings, now=None):
    return campaign_off(settings, 100, now=now) > 0


def first_buy_off(conn, settings, user_id, price):
    percent = int((settings.get("config") or {}).get(
        "first_buy_percent") or 0)
    if percent <= 0 or user_id is None:
        return 0
    # A pending purchase already reserves the first-buy slot:
    # two concurrent checkouts must not both get the discount.
    # Wallet/panel-wallet charges are not purchases.
    seen = conn.execute(
        "SELECT 1 FROM sales_orders WHERE owner=? AND "
        "telegram_user_id=? AND status IN ('pending','approved') "
        "AND kind IN ('dns','reseller') LIMIT 1",
        (settings.get("scope", MAIN), str(user_id))).fetchone()
    if seen:
        return 0
    return max(0, min(int(price), int(price) * percent // 100))


def payment_methods(settings, kind="dns", lang="fa"):
    """Enabled payment methods for a buyer right now.

    Returns list of ('card', label) / ('gateway:<id>', label) /
    ('wallet', label). Wallet is a *spending* method, so it is never
    offered for a wallet charge itself. Each method is switched
    separately: card-to-card and wallet in the bot config, every
    gateway by its own enabled flag + merchant credentials.
    """
    cfg = settings.get("config") or normalize_bot_config({})
    methods = []
    if cfg.get("pay_card") and valid_card(settings.get("card_number")):
        methods.append(("card", "کارت‌به‌کارت" if lang == "fa" else "Card-to-card"))
    import gateways as gw
    for gw_id, label in gw.enabled_gateways(
            settings.get("gateways") or {}, lang):
        methods.append(("gateway:" + gw_id, label))
    if kind not in ("wallet", "panel_wallet") and \
            feature_on(settings, "wallet"):
        methods.append(("wallet", "کیف پول" if lang == "fa" else "Wallet"))
    return methods


def payment_method_enabled(settings, method, kind="dns"):
    return method in [m for m, _label in
                      payment_methods(settings, kind)]


def no_payment_text(lang="fa"):
    return ("هیچ روش پرداختی فعال نیست؛ خرید فعلاً ممکن نیست. "
            "با پشتیبانی در تماس باشید." if lang == "fa" else
            "No payment method is enabled; purchase is not "
            "possible right now. Please contact support.")


def card_after_first_blocked(conn, settings, scope, user_id):
    """True when card-to-card exists but its number is hidden
    until the buyer's first approved payment."""
    cfg = (settings or {}).get("config") or {}
    if not cfg.get("card_show_after_first"):
        return False
    if not payment_method_enabled(settings, "card"):
        return False
    paid = conn.execute(
        "SELECT 1 FROM sales_orders WHERE owner=? AND "
        "telegram_user_id=? AND status='approved' LIMIT 1",
        (scope, str(user_id))).fetchone()
    return paid is None


def card_after_first_text(lang="fa", has_other=False):
    if lang == "fa":
        return ("شماره کارت بعد از اولین پرداخت موفق نمایش "
                "داده می‌شود؛ " + (
                    "برای پرداخت اول از روش‌های دیگر یا "
                    "پشتیبانی استفاده کنید." if has_other else
                    "فعلاً روش پرداخت دیگری فعال نیست؛ با "
                    "پشتیبانی در تماس باشید تا راه پرداخت اول "
                    "را بگوید."))
    return ("The card number is shown after your first "
            "successful payment; " + (
                "use another method or support for the first "
                "payment." if has_other else
                "no other payment method is enabled; contact "
                "support for the first payment."))


def method_disabled_text(lang="fa"):
    return ("این روش پرداخت غیرفعال شده است؛ روش دیگری را "
            "انتخاب کنید." if lang == "fa" else
            "This payment method has been disabled; choose "
            "another method.")


def offer_sold_count(conn, offer_id):
    row = conn.execute(
        "SELECT COUNT(*) AS c FROM sales_orders WHERE offer_id=? "
        "AND status IN ('pending','approved')", (offer_id,)).fetchone()
    return int(row["c"] or 0) if row else 0


def period_stats(conn, owner, since=0):
    row = conn.execute(
        "SELECT COUNT(*) AS orders,"
        "SUM(CASE WHEN status='approved' THEN 1 ELSE 0 END) "
        "AS approved,"
        "SUM(CASE WHEN status='approved' THEN price ELSE 0 END) "
        "AS revenue,"
        "SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END) "
        "AS pending FROM sales_orders WHERE owner=? AND "
        "created_at>=?", (owner, int(since or 0))).fetchone()
    return {"orders": row["orders"] or 0,
            "approved": row["approved"] or 0,
            "revenue": row["revenue"] or 0,
            "pending": row["pending"] or 0}


def feature_on(settings, name):
    cfg = (settings or {}).get("config") or {}
    feats = cfg.get("features") or {}
    if name == "miniapp":
        return bool(cfg.get("miniapp_enabled", True)) and \
            bool(feats.get("miniapp", True))
    if name == "wallet":
        return bool(cfg.get("pay_wallet", True)) and \
            bool(feats.get("wallet", True))
    return bool(feats.get(name, True))


def stats_range(conn, owner, start=0, end=None):
    """Faoxima-style bot statistics for one time window."""
    end = int(end or time.time())
    start = int(start or 0)
    def one(sql, args):
        row = conn.execute(sql, args).fetchone()
        return int(row[0] or 0) if row else 0
    users = one("SELECT COUNT(*) FROM sales_bot_users WHERE "
                "scope=? AND first_seen_at>=? AND first_seen_at<=?",
                (owner, start, end))
    buyers = one("SELECT COUNT(DISTINCT telegram_user_id) FROM "
                 "sales_orders WHERE owner=? AND status='approved' "
                 "AND kind IN ('dns','reseller') AND created_at>=? "
                 "AND created_at<=?", (owner, start, end))
    trials = one("SELECT COUNT(*) FROM dns_trial_claims WHERE "
                 "scope=? AND created_at>=? AND created_at<=?",
                 (owner, start, end))
    row = conn.execute(
        "SELECT COUNT(*) AS sales,COALESCE(SUM(price),0) AS rev,"
        "SUM(CASE WHEN renew_user_id<>'' OR "
        "renew_reseller_id<>'' THEN 1 ELSE 0 END) AS renewals "
        "FROM sales_orders WHERE owner=? AND status='approved' "
        "AND kind IN ('dns','reseller') AND created_at>=? AND "
        "created_at<=?", (owner, start, end)).fetchone()
    sales = int(row["sales"] or 0)
    revenue = int(row["rev"] or 0)
    renewals = int(row["renewals"] or 0)
    wallet_total = one(
        "SELECT COALESCE(SUM(balance),0) FROM sales_bot_users "
        "WHERE scope=?", (owner,))
    span_days = max(1.0, (end - start) / 86400.0) if start else 30.0
    return {
        "users": users, "buyers": buyers, "trials": trials,
        "sales": sales, "revenue": revenue, "renewals": renewals,
        "renew_percent": round(100.0 * renewals / sales, 1)
        if sales else 0.0,
        "conversion_percent": round(100.0 * buyers / users, 1)
        if users else 0.0,
        "avg_purchase": revenue // sales if sales else 0,
        "forecast_month": int(revenue / span_days * 30),
        "wallet_total": wallet_total,
    }


def transfer_wallet(conn, scope, from_id, to_id, amount, now=None):
    """Move buyer-wallet balance inside one bot, with ledger."""
    amount = parse_amount_text(amount, max_abs=10 ** 10) or 0
    if amount <= 0:
        raise ProvisionError("مبلغ انتقال باید بیشتر از صفر باشد.")
    if str(from_id) == str(to_id):
        raise ProvisionError("به خودتان نمی‌توانید انتقال دهید.")
    target = conn.execute(
        "SELECT blocked FROM sales_bot_users WHERE scope=? AND "
        "telegram_user_id=?", (scope, str(to_id))).fetchone()
    if target is None:
        raise ProvisionError(
            "گیرنده در این ربات پیدا نشد؛ اول باید ربات را استارت کند.")
    # Round 77 (server parity): a blocked recipient cannot use
    # the bot, so balance sent to them would be stranded --
    # refuse before debiting the sender.
    if target["blocked"]:
        raise ProvisionError(
            "گیرنده در این ربات مسدود است و انتقال به او ممکن نیست.")
    transfer_id = "transfer:" + uuid.uuid4().hex
    wallet_move(conn, scope, from_id, -amount, "transfer_out",
                transfer_id, now=now)
    wallet_move(conn, scope, to_id, amount, "transfer_in",
                transfer_id, now=now)
    return transfer_id


BULK_CHARGE_MODES = ("panel", "bot", "smart")


def _panel_owner(conn, telegram_user_id):
    """Reseller row owning a panel for this Telegram user, or None."""
    try:
        return conn.execute(
            "SELECT * FROM resellers WHERE telegram_user_id=? "
            "ORDER BY created_at LIMIT 1",
            (str(telegram_user_id),)).fetchone()
    except Exception:
        return None


def bulk_charge_wallets(conn, scope, amount, mode="smart",
                        now=None, batch_id=None):
    """Bulk wallet charge in one of three modes.

    panel: only panel owners, into their panel wallet.
    bot:   every bot user, into the bot wallet.
    smart: panel owners get it in the panel wallet (not the bot
           wallet); everyone else gets it in the bot wallet.
    Panel/smart only exist on the main bot. Idempotent per
    batch_id: replaying the same batch never double-charges.
    Returns a report dict. Caller commits.
    """
    amount = int(amount or 0)
    if amount <= 0:
        raise ProvisionError("مبلغ شارژ همگانی باید بیشتر از صفر باشد.")
    if mode not in BULK_CHARGE_MODES:
        raise ProvisionError("حالت شارژ همگانی نامعتبر است.")
    if mode in ("panel", "smart") and scope != MAIN:
        raise ProvisionError(
            "شارژ کیف پول پنل فقط در ربات اصلی است.")
    now = int(now or time.time())
    batch = str(batch_id or uuid.uuid4().hex)
    # Database-level uniqueness for one batch credit per bot
    # wallet: the seen-check below is only a fast path, this
    # partial unique index is what makes a concurrent replay
    # impossible. Legacy duplicates (pre-index double credits)
    # must not break the charge, hence the guarded create.
    try:
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS "
            "idx_sales_wallet_bulk_once ON sales_wallet_tx"
            "(scope,telegram_user_id,order_id) "
            "WHERE kind='bulk_charge' AND order_id<>''")
    except sqlite3.Error:
        pass
    rows = conn.execute(
        "SELECT telegram_user_id FROM sales_bot_users WHERE scope=? "
        "AND blocked=0 ORDER BY telegram_user_id",
        (scope,)).fetchall()
    report = {"mode": mode, "amount": amount, "panel_count": 0,
              "bot_count": 0, "skipped": 0, "batch_id": batch}
    for row in rows:
        uid = str(row["telegram_user_id"])
        owner = _panel_owner(conn, uid) if mode in (
            "panel", "smart") else None
        if mode == "panel" and owner is None:
            report["skipped"] += 1
            continue
        if owner is not None and mode == "smart":
            _w = master.get_reseller_wallet(conn, owner["id"])
            if _w is not None and \
                    _w["billing_mode"] == "manual":
                # Manual panels have no wallet: in smart mode
                # the gift lands in their bot wallet instead of
                # crashing the whole batch.
                owner = None
        if owner is not None:
            # Savepoint: credit_reseller_wallet updates the
            # balance before inserting its (unique) ledger row,
            # so a duplicate batch that loses the ledger race
            # must roll its balance update back, not commit it.
            conn.execute("SAVEPOINT bulk_panel")
            try:
                _wallet, credited = master.credit_reseller_wallet(
                    conn, owner["id"], amount, kind="bulk_charge",
                    order_id="bulk:%s:%s" % (batch, owner["id"]),
                    now=now, detail="bulk_charge:%s" % mode)
            except ValueError:
                # One uncreditable panel (manual in panel mode,
                # balance cap, ...) must not 500 the whole bulk
                # charge: skip that recipient, charge the rest.
                conn.execute("ROLLBACK TO bulk_panel")
                conn.execute("RELEASE bulk_panel")
                report["skipped"] += 1
                continue
            except Exception:
                conn.execute("ROLLBACK TO bulk_panel")
                conn.execute("RELEASE bulk_panel")
                raise
            if credited:
                conn.execute("RELEASE bulk_panel")
                report["panel_count"] += 1
            else:
                conn.execute("ROLLBACK TO bulk_panel")
                conn.execute("RELEASE bulk_panel")
                report["skipped"] += 1
        else:
            seen = conn.execute(
                "SELECT 1 FROM sales_wallet_tx WHERE scope=? AND "
                "telegram_user_id=? AND kind='bulk_charge' AND "
                "order_id=?",
                (scope, uid, "bulk:%s:%s" % (batch, uid))).fetchone()
            if seen:
                report["skipped"] += 1
                continue
            conn.execute("SAVEPOINT bulk_bot")
            try:
                wallet_move(conn, scope, uid, amount,
                            "bulk_charge",
                            order_id="bulk:%s:%s" % (batch, uid),
                            now=now)
            except sqlite3.IntegrityError:
                # Unique-index loser of a concurrent replay:
                # undo the balance move, count as skipped.
                conn.execute("ROLLBACK TO bulk_bot")
                conn.execute("RELEASE bulk_bot")
                report["skipped"] += 1
                continue
            conn.execute("RELEASE bulk_bot")
            report["bot_count"] += 1
    report["total_count"] = report["panel_count"] + \
        report["bot_count"]
    report["panel_amount"] = report["panel_count"] * amount
    report["bot_amount"] = report["bot_count"] * amount
    report["total_amount"] = report["total_count"] * amount
    return report


def bulk_extend_dns(conn, scope, days, now=None, batch_id=None):
    """Extend every DNS subscription of this bot by N days.

    Idempotent per batch_id (round 53): the web bulk form
    already carried a batch token, but only bulk charge
    honoured it -- a double-click, a refresh-resubmit or a
    retry after a 503 extended every subscription twice.
    The bot path claims its confirm session atomically and
    passes no batch. Caller commits; the claim row and the
    extensions commit together, so a rolled-back extend
    may be retried with the same batch.
    """
    days = int(days or 0)
    if days <= 0 or days > 3650:
        raise ProvisionError(
            "روز تمدید همگانی باید بین ۱ تا ۳۶۵۰ باشد.")
    now = int(now or time.time())
    batch = str(batch_id or "").strip()[:128]
    if batch:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS "
            "sales_bulk_extend_batches(scope TEXT NOT NULL,"
            "batch_id TEXT NOT NULL,days INTEGER NOT NULL,"
            "created_at INTEGER NOT NULL,"
            "PRIMARY KEY(scope,batch_id))")
        try:
            conn.execute(
                "INSERT INTO sales_bulk_extend_batches"
                "(scope,batch_id,days,created_at) "
                "VALUES(?,?,?,?)", (scope, batch, days, now))
        except sqlite3.IntegrityError:
            raise ProvisionError(
                "این تمدید همگانی قبلاً انجام شده است؛ "
                "برای تمدید دوباره صفحه را تازه کنید.")
    owner = "" if scope == MAIN else scope
    rows = conn.execute(
        "SELECT u.id,u.expires_at,n.gateway_id FROM node_users u "
        "JOIN nodes n ON n.id=u.node_id WHERE "
        "COALESCE(u.reseller_id,'')=?", (owner,)).fetchall()
    master.settle_reseller_billing(conn, owner, now)
    # Same panel-term cap as the reseller-panel extend: a
    # bulk extend in a reseller scope must not push users
    # past the panel term (main scope has no term).
    cap = None
    if owner:
        cap = master.reseller_client_expiry_cap(
            conn, master.get_reseller(conn, owner))
        if cap is not None and cap <= now:
            raise ProvisionError(
                "مدت پنل تمام شده است؛ اول پنل را تمدید کنید.")
    extended = []
    for row in rows:
        if not row["expires_at"]:
            # Lifetime (expires_at NULL/0) stays lifetime:
            # basing the extension on max(now, 0) silently
            # capped a never-expiring subscription at
            # now + days. Under a panel term it is capped at
            # the term end, like the reseller-panel extend.
            if cap is None:
                continue
            new_expiry = cap
        else:
            base = max(now, int(row["expires_at"]))
            new_expiry = base + days * 86400
            if cap is not None:
                new_expiry = min(new_expiry, cap)
            # Round 82: an extend never shortens a paid expiry
            # (panel term cut below it) nor counts as success.
            if new_expiry <= int(row["expires_at"]):
                continue
        conn.execute(
            "UPDATE node_users SET expires_at=?,updated_at=? "
            "WHERE id=?", (new_expiry, now, row["id"]))
        extended.append(row)
    for gateway_id in {row["gateway_id"] for row in extended}:
        master.bump_gateway_config(conn, gateway_id, now)
    return len(extended)


def filtered_buyers(conn, scope, kind="all", limit=15):
    base = "SELECT * FROM sales_bot_users WHERE scope=?"
    args = [scope]
    if kind == "balance":
        base += " AND balance>0"
    elif kind == "referral":
        base += (" AND telegram_user_id IN (SELECT referrer_id "
                 "FROM sales_bot_users WHERE scope=? AND "
                 "referrer_id<>'')")
        args.append(scope)
    elif kind == "active_sub":
        owner = "" if scope == MAIN else scope
        base += (" AND telegram_user_id IN (SELECT "
                 "telegram_user_id FROM node_users WHERE "
                 "COALESCE(reseller_id,'')=? AND enabled=1 AND "
                 "(expires_at IS NULL OR expires_at>?))")
        args += [owner, int(time.time())]
    elif kind == "reseller":
        base += (" AND telegram_user_id IN (SELECT "
                 "telegram_user_id FROM resellers WHERE "
                 "telegram_user_id<>'')")
    base += " ORDER BY updated_at DESC LIMIT ?"
    args.append(int(limit))
    return conn.execute(base, args).fetchall()


def _order_field(order, name, default=0):
    try:
        keys = order.keys()
    except Exception:
        keys = ()
    if name in keys and order[name] is not None:
        return order[name]
    return default


def order_wallet_amount(order):
    """Wallet share of an order (0 for legacy/plain orders)."""
    return max(0, int(_order_field(order, "wallet_amount") or 0))


def order_external_amount(order):
    """What card/gateway collects for an order.

    Split and full-wallet orders record both shares; a legacy
    order recorded neither, and its whole price was external.
    """
    wallet = order_wallet_amount(order)
    external = max(0, int(
        _order_field(order, "external_amount") or 0))
    if wallet or external:
        return external
    return max(0, int(order["price"] or 0))


def is_split_method(method):
    return str(method or "").startswith("split:")


def split_base_method(method):
    """'split:card' -> 'card'; 'split:gateway:<id>' -> gateway."""
    method = str(method or "")
    return method[len("split:"):] if is_split_method(method) \
        else method


def order_split_text(order, lang="fa"):
    """Buyer/admin line naming both shares, '' when not split."""
    wallet = order_wallet_amount(order)
    external = order_external_amount(order)
    if not wallet or not external:
        return ""
    if lang == "fa":
        return ("👛 از کیف پول: %s · پرداخت بیرونی: %s"
                % (fmt_price(wallet, lang),
                   fmt_price(external, lang)))
    return ("👛 Wallet: %s · External: %s"
            % (fmt_price(wallet, lang),
               fmt_price(external, lang)))


def apply_cashback(app, conn, order):
    """Card-to-card cashback into the buyer wallet (idempotent).

    Basis is the card share actually transferred: the whole
    price for a plain card order, only external_amount for a
    split wallet+card order (the wallet share earns no cashback).
    """
    if order["kind"] in ("wallet", "panel_wallet", "reseller"):
        # A panel purchase price is credited back in full as
        # panel-wallet balance; cashback on top would create
        # value from nothing.
        return 0
    settings = settings_for(app, conn, order["owner"]) or {}
    cfg = settings.get("config") or {}
    percent = 0
    if order["payment_method"] in ("card", "split:card"):
        percent += int(cfg.get("card_cashback_percent") or 0)
    percent = min(100, percent)
    amount = order_external_amount(order) * percent // 100
    if amount <= 0:
        return 0
    exists = conn.execute(
        "SELECT 1 FROM sales_wallet_tx WHERE scope=? AND "
        "order_id=? AND kind='cashback'",
        (order["owner"], order["id"])).fetchone()
    if exists:
        return 0
    wallet_move(conn, order["owner"], order["telegram_user_id"],
                amount, "cashback", order["id"], now=app.now())
    return amount


AUTO_RECEIPT_MAX_ATTEMPTS = 12
AUTO_RECEIPT_SCAN_LIMIT = 100
AUTO_RECEIPT_APPROVE_LIMIT = 20


def _ensure_auto_receipt_attempts(conn):
    conn.execute(
        "CREATE TABLE IF NOT EXISTS sales_auto_receipt_attempts("
        "order_id TEXT PRIMARY KEY,scope TEXT NOT NULL,"
        "attempts INTEGER NOT NULL DEFAULT 0,"
        "last_attempt_at INTEGER NOT NULL DEFAULT 0,"
        "next_retry_at INTEGER NOT NULL DEFAULT 0,"
        "last_error TEXT NOT NULL DEFAULT '')")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS "
        "idx_sales_auto_receipt_retry ON "
        "sales_auto_receipt_attempts(scope,next_retry_at)")


def _auto_receipt_error(exc):
    text = "%s: %s" % (type(exc).__name__, exc)
    text = re.sub(r"\d{3,}:[A-Za-z0-9_-]{3,}",
                  "[redacted]", text)
    text = re.sub(
        r"(?i)\b(token|password|secret|api[_-]?key|"
        r"authorization)\s*[:=]\s*[^\s,;]+",
        r"\1=[redacted]", text)
    text = re.sub(r"(?i)\bBearer\s+[^\s,;]+",
                  "Bearer [redacted]", text)
    text = re.sub(r"(https?://[^\s?]+)\?[^\s]+", r"\1?[redacted]",
                  text)
    text = re.sub(r"\b[A-Za-z0-9_+/=-]{48,}\b", "[redacted]", text)
    return " ".join(text.split())[:300]


def process_auto_receipts(app, conn, transport=None):
    """Approve card receipts per card_review_mode; no cron needed.

    The auto timer runs from receipt_submitted_at (when the current
    receipt arrived), never from created_at: a receipt resubmitted
    after rejection waits the full card_auto_minutes again.  A
    failing order is backed off (1m doubling to 6h, capped at
    AUTO_RECEIPT_MAX_ATTEMPTS) and logged, and the scan continues
    past it in the same run, so poison orders cannot starve the
    queue.  Also sweeps expired discount reservations and orphan
    reseller scopes.
    """
    now = app.now()
    _ensure_auto_receipt_attempts(conn)
    if cleanup_orphan_reseller_scopes(conn):
        conn.commit()
    if release_expired_discount_reservations(conn, now=now):
        conn.commit()
    # Attempts for decided/deleted orders are dead weight.
    conn.execute(
        "DELETE FROM sales_auto_receipt_attempts WHERE order_id "
        "NOT IN (SELECT id FROM sales_orders WHERE "
        "status='pending')")
    conn.commit()
    done = 0
    scopes = [MAIN] + [r["id"] for r in conn.execute(
        "SELECT id FROM resellers WHERE bot_enabled=1").fetchall()]
    for scope in scopes:
        settings = settings_for(app, conn, scope)
        if not settings:
            continue
        cfg = settings.get("config") or {}
        mode = cfg.get("card_review_mode") or "manual"
        if mode == "manual":
            continue
        cutoff = now if mode == "none" else \
            now - int(cfg.get("card_auto_minutes") or 30) * 60
        bot = DnsSalesBot(app, scope, transport=transport)
        approved = 0
        scanned = 0
        attempted = set()
        while approved < AUTO_RECEIPT_APPROVE_LIMIT and \
                scanned < AUTO_RECEIPT_SCAN_LIMIT:
            exclude = ""
            args = [scope, cutoff, now, AUTO_RECEIPT_MAX_ATTEMPTS]
            if attempted:
                exclude = " AND o.id NOT IN (%s)" % ",".join(
                    "?" * len(attempted))
                args.extend(sorted(attempted))
            limit = min(20, AUTO_RECEIPT_SCAN_LIMIT - scanned)
            args.append(limit)
            rows = conn.execute(
                "SELECT o.*,COALESCE(a.attempts,0) AS "
                "auto_attempts FROM sales_orders o LEFT JOIN "
                "sales_auto_receipt_attempts a ON a.order_id=o.id "
                "WHERE o.owner=? AND o.status='pending' AND "
                "o.payment_method IN ('card','split:card') AND "
                "COALESCE(o.receipt_submitted_at,o.created_at)<=? "
                "AND (o.receipt_file_id<>'' OR o.receipt_text<>'') "
                "AND COALESCE(a.next_retry_at,0)<=? AND "
                "COALESCE(a.attempts,0)<?" + exclude +
                " ORDER BY COALESCE(a.next_retry_at,0),"
                "COALESCE(o.receipt_submitted_at,o.created_at),o.id "
                "LIMIT ?", args).fetchall()
            if not rows:
                break
            for order in rows:
                if approved >= AUTO_RECEIPT_APPROVE_LIMIT or \
                        scanned >= AUTO_RECEIPT_SCAN_LIMIT:
                    break
                scanned += 1
                attempted.add(order["id"])
                buyer = conn.execute(
                    "SELECT lang FROM sales_bot_users WHERE scope=? "
                    "AND telegram_user_id=?",
                    (scope, str(order["telegram_user_id"]))).fetchone()
                lang = buyer[0] if buyer and buyer[0] in ("fa", "en") \
                    else "fa"
                try:
                    _order, text, _already = approve_order_ex(
                        app, conn, order["id"], "auto-receipt",
                        lang=lang)
                    conn.execute(
                        "DELETE FROM sales_auto_receipt_attempts "
                        "WHERE order_id=?", (order["id"],))
                    conn.commit()
                except Exception as exc:
                    conn.rollback()
                    fresh = conn.execute(
                        "SELECT status FROM sales_orders WHERE id=?",
                        (order["id"],)).fetchone()
                    if fresh is None or fresh[0] != "pending":
                        conn.execute(
                            "DELETE FROM "
                            "sales_auto_receipt_attempts WHERE "
                            "order_id=?", (order["id"],))
                        conn.commit()
                        continue
                    attempts = int(order["auto_attempts"] or 0) + 1
                    delay = min(6 * 3600,
                                60 * (2 ** min(attempts - 1, 9)))
                    next_retry = now + delay \
                        if attempts < AUTO_RECEIPT_MAX_ATTEMPTS else 0
                    error = _auto_receipt_error(exc)
                    _ensure_auto_receipt_attempts(conn)
                    conn.execute(
                        "INSERT INTO sales_auto_receipt_attempts("
                        "order_id,scope,attempts,last_attempt_at,"
                        "next_retry_at,last_error) VALUES(?,?,?,?,?,?) "
                        "ON CONFLICT(order_id) DO UPDATE SET "
                        "scope=excluded.scope,"
                        "attempts=excluded.attempts,"
                        "last_attempt_at=excluded.last_attempt_at,"
                        "next_retry_at=excluded.next_retry_at,"
                        "last_error=excluded.last_error",
                        (order["id"], scope, attempts, now,
                         next_retry, error))
                    log_admin(
                        conn, scope, "auto-receipt",
                        "auto_receipt_error",
                        "%s attempt %d/%d next=%s %s" % (
                            order_code(order["id"]), attempts,
                            AUTO_RECEIPT_MAX_ATTEMPTS,
                            fmt_jalali_ts(next_retry, "en")
                            if next_retry else "manual", error),
                        now=now)
                    conn.commit()
                    continue
                if not _already:
                    approved += 1
                    done += 1
                post_trust_purchase(app, conn, _order)
                # Record the delivery outcome on the order: an
                # approved status alone must never read as
                # "delivered in the bot" (the mini-app and the
                # panel key their success copy off delivered_at).
                if settings.get("token") and text:
                    # Claim before sending: a concurrent manual
                    # approve may already be delivering this
                    # order; only the claim winner sends.
                    claim_at = claim_order_delivery(
                        conn, order["id"], app.now())
                    conn.commit()
                    if claim_at is not None:
                        try:
                            bot.send(
                                settings["token"],
                                order["telegram_user_id"], text,
                                effect_id=effect_id_for(
                                    settings,
                                    order_effect_section(
                                        order["kind"])))
                        except Exception as exc:
                            release_order_delivery(
                                conn, order["id"], claim_at,
                                master._sanitize_bot_error(
                                    exc, settings["token"]))
                            conn.commit()
                else:
                    conn.execute(
                        "UPDATE sales_orders SET "
                        "delivery_error=? WHERE id=?",
                        ("bot token missing" if not
                         settings.get("token") else
                         "empty delivery text", order["id"]))
                    conn.commit()
    return done


def _like_escape(text):
    return text.replace("\\", "\\\\").replace(
        "%", "\\%").replace("_", "\\_")


def search_buyers(conn, scope, query, limit=10):
    query = (query or "").strip().lstrip("@").lower()
    if not query:
        return []
    like = "%" + _like_escape(query) + "%"
    return conn.execute(
        "SELECT * FROM sales_bot_users WHERE scope=? AND "
        "(telegram_user_id LIKE ? ESCAPE '\\' OR "
        "lower(username) LIKE ? ESCAPE '\\') "
        "ORDER BY updated_at DESC LIMIT ?",
        (scope, like, like, int(limit))).fetchall()


def search_orders(conn, scope, query, limit=10):
    query = (query or "").strip().lower()
    if query.startswith(("rmd-", "ord-")):
        query = query[4:]
    if not query:
        return []
    like = "%" + _like_escape(query) + "%"
    return conn.execute(
        "SELECT * FROM sales_orders WHERE owner=? AND "
        "(lower(id) LIKE ? ESCAPE '\\' OR "
        "telegram_user_id LIKE ? ESCAPE '\\' OR "
        "lower(telegram_username) LIKE ? ESCAPE '\\' OR "
        "lower(offer_title) LIKE ? ESCAPE '\\') "
        "ORDER BY created_at DESC LIMIT ?",
        (scope, like, like, like, like, int(limit))).fetchall()


def orders_csv(conn, scope):
    """Excel-friendly CSV (UTF-8 BOM) of this bot's sales/orders."""
    import csv
    import io
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["order_code", "created_at", "kind", "plan",
                     "buyer_id", "buyer_username", "price_toman",
                     "status", "payment_method", "wallet_amount",
                     "external_amount", "discount_code",
                     "discount_amount", "decided_by"])
    for order in conn.execute(
            "SELECT * FROM sales_orders WHERE owner=? "
            "ORDER BY created_at", (scope,)).fetchall():
        # Same formula-injection guard as the master export:
        # buyer/offer text must not become a spreadsheet formula.
        writer.writerow([master.csv_safe(value) for value in [
            order_code(order["id"]),
            fmt_jalali_ts(order["created_at"], "en"), order["kind"],
            order["offer_title"] or order["kind"],
            order["telegram_user_id"], order["telegram_username"],
            order["price"], order["status"],
            order["payment_method"], order_wallet_amount(order),
            order_external_amount(order), order["discount_code"],
            order["discount_amount"], order["decided_by"]]])
    return ("\ufeff" + buf.getvalue()).encode("utf-8")



def buyer_lang(conn, scope, telegram_user_id):
    try:
        row = conn.execute(
            "SELECT lang FROM sales_bot_users WHERE scope=? AND "
            "telegram_user_id=?",
            (scope, str(telegram_user_id))).fetchone()
    except Exception:
        return "fa"
    return "en" if row and row["lang"] == "en" else "fa"

def test_gateway(app, conn, scope, gateway_id, lang="fa"):
    """Create a minimal test payment link; no order is created.

    Returns (ok, message). The link only proves the merchant
    credentials work; the admin is told not to pay it.
    """
    import gateways as gw
    settings = settings_for(app, conn, scope)
    config = ((settings or {}).get("gateways") or {}).get(
        gateway_id) or {}
    if gateway_id not in gw.GATEWAYS:
        return False, ("درگاه شناخته‌شده نیست." if lang == "fa"
                       else "Unknown gateway.")
    if not config.get("enabled"):
        return False, ("این درگاه خاموش است؛ اول روشنش کنید."
                       if lang == "fa" else
                       "This gateway is off; enable it first.")
    if not gw._configured(gateway_id, config):
        return False, ("اطلاعات مرچنت این درگاه کامل نیست."
                       if lang == "fa" else
                       "Merchant credentials are incomplete.")
    callback = gateway_callback_url(
        app, conn, scope, gateway_id, "test")
    # Round 48: Rialit's minimum is 50,000 -- a flat 1,000
    # test invoice could never succeed there.
    amount = gw.test_amount(gateway_id)
    try:
        result = gw.create_payment(
            gateway_id, config, amount,
            "test-%s-%d" % (scope, app.now()), callback,
            http=app.gateway_http(), lang=lang)
    except Exception as exc:
        return False, (("تست درگاه ناموفق بود: %s" % str(exc)[:200])
                       if lang == "fa" else
                       ("Gateway test failed: %s" % str(exc)[:200]))
    url = result[0] if result else ""
    note = result[2] if result and len(result) > 2 else ""
    # Card-note gateways (Residesh) return no payment link:
    # the note IS the payment instruction. Dropping it and
    # still claiming "a test link was created" was a false
    # success -- show the note (plain, our <code> markup
    # stripped, gateway fields unescaped back to text), and
    # neither url nor note is a failure, not a success.
    plain_note = html.unescape(re.sub(
        r"</?code>", "", note or "")).strip()
    if not url and not plain_note:
        return False, (("تست درگاه لینک پرداختی برنگرداند."
                        ) if lang == "fa" else
                       "Gateway test returned no payment link.")
    if lang != "fa":
        if url:
            return True, ("✅ Gateway responded and a test "
                          "link was created:\n" + url
                          + "\nThis link is only a test; "
                          "do not pay it.")
        return True, ("✅ Gateway responded; it has no "
                      "payment page, the test payment "
                      "instruction is:\n" + plain_note
                      + "\nThis is only a test; do not pay it.")
    if url:
        return True, ("✅ درگاه پاسخ داد و لینک تست ساخته شد:\n"
                      + url
                      + "\nاین لینک فقط برای تست است؛ "
                      "پرداختش نکنید.")
    return True, ("✅ درگاه پاسخ داد؛ صفحهٔ پرداخت ندارد و "
                  "دستور پرداخت تست این است:\n" + plain_note
                  + "\nاین فقط تست است؛ پرداختش نکنید.")


SELL_MODES = ("both", "dns", "panel")


def normalize_sell_mode(value):
    return value if value in SELL_MODES else "both"


def sell_mode_for(conn, scope):
    """What a bot may sell. Reseller bots only ever sell DNS
    subscriptions; the sell-mode setting exists for the main bot
    only and can never enable panel sales for a reseller."""
    if scope != MAIN:
        return "dns"
    return normalize_sell_mode(
        master.get_setting(conn, "dns_sales_sell_mode", "both"))


def kind_allowed(conn, scope, kind):
    if kind == "wallet":
        return True
    if kind == "panel_wallet":
        return scope == MAIN and master.get_setting(
            conn, "dns_sales_pause_panel", "0") != "1" and \
            sell_mode_for(conn, scope) in ("both", "panel")
    if scope != MAIN:
        if kind != "dns":
            return False
        reseller = master.get_reseller(conn, scope)
        return not (reseller is not None and
                    "bot_pause_dns" in reseller.keys() and
                    reseller["bot_pause_dns"])
    if kind == "dns" and master.get_setting(
            conn, "dns_sales_pause_dns", "0") == "1":
        return False
    if kind == "reseller" and master.get_setting(
            conn, "dns_sales_pause_panel", "0") == "1":
        return False
    mode = sell_mode_for(conn, scope)
    if mode == "both":
        return kind in ("dns", "reseller")
    if mode == "dns":
        return kind == "dns"
    return kind == "reseller"


def offer_price_per_user_month(offer):
    """Per-product manual rate (round 87, Go round-84 parity):
    price_per_user_month on the offer itself, 0 = fixed price.
    Safe on rows/dicts from before the column existed."""
    try:
        raw = offer.get("price_per_user_month") \
            if isinstance(offer, dict) \
            else offer["price_per_user_month"]
        return max(0, int(raw or 0))
    except Exception:
        return 0


def panel_offer_price(conn, offer):
    """Per-user monthly panel pricing when configured:
    price = per_user_month x max_users x months, minus the
    duration discount (3/6/12 months) and quantity discount.
    Falls back to the offer's fixed price when unset."""
    if offer["kind"] == "reseller" and \
            offer_billing_mode(offer) == "manual":
        # Per-product rate (manual only): the effective price
        # is rate x max_users x duration_months, exactly like
        # Go's panelProductEffectivePrice. The derived total
        # is also stored in price on save; deriving here too
        # keeps a stale stored price from being charged.
        rate = offer_price_per_user_month(offer)
        users = int(offer["max_users"] or 0)
        months = int(offer["duration_months"] or 0)
        if rate > 0 and users > 0 and months > 0:
            return rate * users * months
        return int(offer["price"] or 0)  # fixed دستی price
    per = master.get_int_setting(
        conn, "dns_sales_panel_price_per_user_month", 0, 0, 10 ** 12)
    if per <= 0 or offer["kind"] != "reseller":
        return int(offer["price"] or 0)
    months = int(offer["duration_months"] or 0)
    if months <= 0:
        months = max(1, round(int(offer["duration_days"] or 0)
                              / 30))
    users = max(1, int(offer["max_users"] or 0))
    total = per * users * months
    disc = 0
    for threshold, key in (
            (12, "dns_sales_panel_discount_12m"),
            (6, "dns_sales_panel_discount_6m"),
            (3, "dns_sales_panel_discount_3m")):
        if months >= threshold:
            disc = master.get_int_setting(conn, key, 0, 0, 100)
            break
    qty_threshold = master.get_int_setting(
        conn, "dns_sales_panel_qty_threshold", 0, 0, 1000000)
    if qty_threshold and users >= qty_threshold:
        disc += master.get_int_setting(
            conn, "dns_sales_panel_qty_discount", 0, 0, 100)
    disc = min(100, disc)
    return max(0, total * (100 - disc) // 100)


def reaction_section_for(text):
    """Which reaction section a user message belongs to."""
    text = (text or "").strip()
    if text.startswith("/start"):
        return "start"
    for key, words in (("buy", ("خرید", "buy")),
                       ("mysubs", ("اشتراک",)),
                       ("wallet", ("کیف پول", "شارژ")),
                       ("support", ("پشتیبانی", "تیکت"))):
        if any(word in text for word in words):
            return key
    return "message"


def offer_category(offer, lang="fa"):
    cat = (offer["category"] if "category" in offer.keys()
           else "") or ""
    if not cat:
        return ""
    return category_label(cat, lang)


def offer_price(conn, offer):
    if offer is None:
        return 0
    if offer["kind"] == "reseller":
        return panel_offer_price(conn, offer)
    return int(offer["price"] or 0)


def panel_sales_cap_reached(conn):
    cap = master.get_int_setting(
        conn, "dns_sales_panel_sales_cap", 0, 0, 1000000)
    if cap <= 0:
        return False
    count = conn.execute(
        "SELECT COUNT(*) AS c FROM resellers WHERE enabled=1"
    ).fetchone()["c"]
    return count >= cap


def _existing_panel_for_buyer(conn, telegram_user_id="",
                              renew_reseller_id=""):
    """The buyer's existing panel (renewal target), or None.

    A renew_reseller_id naming somebody else's panel is not
    this buyer's panel: it must not bypass the sales cap or
    count as their renewal target (create_order rejects such
    an order outright)."""
    if renew_reseller_id:
        row = master.get_reseller(conn, renew_reseller_id)
        if row is not None and (
                telegram_user_id in (None, "") or str(
                    row["telegram_user_id"] or "") ==
                str(telegram_user_id)):
            return row
    if telegram_user_id not in (None, ""):
        return conn.execute(
            "SELECT * FROM resellers WHERE telegram_user_id=? "
            "AND telegram_user_id<>'' ORDER BY created_at "
            "LIMIT 1", (str(telegram_user_id),)).fetchone()
    return None


def panel_sales_cap_blocks(conn, telegram_user_id="",
                           renew_reseller_id=""):
    """Sales cap reached AND this would be a NEW panel.

    Renewing/converting the buyer's existing panel creates no
    new panel, so the cap must not block it (it did: a full
    shop locked existing owners out of renewal)."""
    if not panel_sales_cap_reached(conn):
        return False
    return _existing_panel_for_buyer(
        conn, telegram_user_id, renew_reseller_id) is None


def panel_cap_state(conn):
    """(active, cap, remaining_or_None) in plain counts."""
    cap = master.get_int_setting(
        conn, "dns_sales_panel_sales_cap", 0, 0, 1000000)
    count = conn.execute(
        "SELECT COUNT(*) AS c FROM resellers WHERE enabled=1"
    ).fetchone()["c"]
    return count, cap, (max(0, cap - count) if cap else None)


def panel_max_users(conn):
    """User cap for a panel created from the PAYG card.

    0 = unlimited. Only NEW panels get this cap; existing
    panels keep their own reseller.max_users untouched.
    """
    return master.get_int_setting(
        conn, "dns_sales_panel_max_users", 0, 0, 1000000)


def user_cap_text(cap, lang="fa"):
    """Buyer-facing user-cap label: 'سقف کاربر: ۱۰ کاربر' style
    (plain digits, matching the rest of the bot copy)."""
    cap = int(cap or 0)
    if lang == "fa":
        return ("سقف کاربر: %d کاربر" % cap) if cap else \
            "سقف کاربر: نامحدود"
    return ("User cap: %d users" % cap) if cap else \
        "User cap: unlimited"


def _offer_max_users(offer):
    """Validated user cap carried by a reseller offer (row or
    snapshot dict); 0 = unlimited, clamped to the panel range."""
    try:
        raw = offer.get("max_users") if isinstance(offer, dict) \
            else offer["max_users"]
        return max(0, min(1000000, int(raw or 0)))
    except (TypeError, ValueError, KeyError, IndexError):
        return 0


def offer_billing_mode(offer):
    """Panel product model: 'payg' | 'manual' (دستی).

    A pre-model reseller offer ('' / missing) is the legacy PAYG
    product it always was; new products name their model
    explicitly at creation — there is no default on the add form."""
    try:
        raw = offer.get("billing_mode") if isinstance(offer, dict) \
            else offer["billing_mode"]
    except Exception:
        raw = ""
    return "manual" if raw == "manual" else "payg"


def panel_product_label(offer, lang="fa"):
    return master.panel_mode_label(offer_billing_mode(offer), lang)


def traffic_cap_text(cap_bytes, lang="fa"):
    cap = int(cap_bytes or 0)
    if lang == "fa":
        return ("سقف حجم: %s" % format_traffic_cap(cap, lang)) \
            if cap else "سقف حجم: نامحدود"
    return ("Traffic cap: %s" % format_traffic_cap(cap, lang)) \
        if cap else "Traffic cap: unlimited"


def panel_min_balance(conn):
    return master.get_int_setting(
        conn, "dns_sales_panel_min_balance",
        master.payg_prices(conn)["min_charge"], 0, 10 ** 12)


def cap_panel_discount(conn, offer, base, off, code):
    """PAYG discount floor (round 85, Go round-84 parity).

    A PAYG panel product's paid amount becomes its starting
    wallet balance, so a coupon/campaign/first-buy discount
    must never bring the due below the minimum starting
    balance -- that delivered a panel born suspended (or at
    zero) and still consumed the buyer's coupon. The discount
    is capped at base-floor; at the floor itself no discount
    applies and no coupon/first-buy slot is consumed (code
    cleared). Manual (دستی) and DNS products keep the plain
    discount: a 100% code may deliver them free."""
    if offer is None or offer["kind"] != "reseller" or \
            offer_billing_mode(offer) != "payg":
        return off, code
    base = int(base or 0)
    floor = min(panel_min_balance(conn), base)
    if floor <= 0 or base - int(off or 0) >= floor:
        return off, code
    off = base - floor
    if off <= 0:
        return 0, ""
    return off, code


def create_panel_with_min_balance(app, conn, telegram_user_id,
                                  telegram_username=""):
    """Create a PAYG panel, moving the minimum balance from the
    buyer's bot wallet into the new panel wallet atomically.

    Returns (reseller, username, password, moved_amount).
    Raises ProvisionError with a plain message when the buyer
    wallet is short; nothing is created or debited then.
    Caller commits. A repeat call for a buyer who already has a
    panel returns that panel and moves nothing (idempotent).
    """
    # Serialize concurrent creates for the same buyer: without the
    # write lock two requests could both see "no panel", both pass
    # the sales cap and both move the minimum balance.
    began = False
    if not conn.in_transaction:
        conn.execute("BEGIN IMMEDIATE")
        began = True
    existing = conn.execute(
        "SELECT * FROM resellers WHERE telegram_user_id=? AND "
        "telegram_user_id<>'' ORDER BY created_at LIMIT 1",
        (str(telegram_user_id),)).fetchone()
    if existing is not None:
        return existing, existing["username"], None, 0
    if panel_sales_cap_reached(conn):
        if began:
            conn.rollback()
        raise ProvisionError("ظرفیت فروش پنل تمام شده است.")
    amount = panel_min_balance(conn)
    balance = wallet_balance(conn, MAIN, telegram_user_id)
    if balance < amount:
        raise ProvisionError(
            "برای ساخت پنل حداقل %s تومان موجودی در کیف پول "
            "ربات لازم است؛ موجودی شما %s تومان است. اول کیف "
            "پول ربات را شارژ کنید." % (
                "{:,}".format(amount), "{:,}".format(balance)))
    offer = {"duration_months": 0, "duration_days": 0,
             "allowed_plans": '["gaming"]', "plan": "gaming",
             "max_users": panel_max_users(conn),
             "traffic_cap_bytes": 0}
    conn.execute("SAVEPOINT panel_create")
    try:
        reseller, username, password = provision_reseller(
            app, conn, offer, telegram_user_id, telegram_username)
        if amount:
            order_id = "panel-create:" + reseller["id"]
            seen = conn.execute(
                "SELECT 1 FROM sales_wallet_tx WHERE scope=? AND "
                "telegram_user_id=? AND kind='panel_create' AND "
                "order_id=?", (MAIN, str(telegram_user_id),
                               order_id)).fetchone()
            if not seen:
                wallet_move(conn, MAIN, telegram_user_id, -amount,
                            "panel_create", order_id=order_id,
                            now=app.now())
                master.credit_reseller_wallet(
                    conn, reseller["id"], amount,
                    kind="panel_create", order_id=order_id,
                    now=app.now(), detail="minimum balance")
        conn.execute("RELEASE panel_create")
    except Exception:
        conn.execute("ROLLBACK TO panel_create")
        conn.execute("RELEASE panel_create")
        raise
    return (master.get_reseller(conn, reseller["id"]), username,
            password, amount)


def find_invite_code(conn, code):
    code = (code or "").strip().upper()
    if not code:
        return None
    row = conn.execute(
        "SELECT * FROM sales_invite_codes WHERE code=? AND "
        "enabled=1", (code,)).fetchone()
    if row is None:
        return None
    if row["max_uses"] and row["used_count"] >= row["max_uses"]:
        return None
    return row


def load_gateway_config(app, stored):
    """Decrypted per-seller gateway config dict ({} when unset)."""
    if not stored:
        return {}
    try:
        data = json.loads(master.decrypt_secret(app, stored) or "{}")
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def dump_gateway_config(app, config):
    return master.encrypt_secret(
        app, json.dumps(config or {}, ensure_ascii=False))


def _clean_legacy_text(value):
    return value or ""


def rules_text(settings, lang):
    custom = _clean_legacy_text(settings.get("rules")).strip()
    if custom and custom not in (DEFAULT_RULES_FA, DEFAULT_RULES_EN):
        return custom
    return DEFAULT_RULES_FA if lang == "fa" else DEFAULT_RULES_EN


def faq_text(settings, lang, section="dns", no_password=False):
    if section == "panel":
        cfg = (settings or {}).get("config") or {}
        custom = str((cfg.get("custom_texts") or {}).get(
            "faq_panel") or "").strip()
        if custom and custom not in (DEFAULT_FAQ_PANEL_FA,
                                      DEFAULT_FAQ_PANEL_EN):
            return custom
        return (DEFAULT_FAQ_PANEL_FA if lang == "fa"
                else DEFAULT_FAQ_PANEL_EN)
    custom = _clean_legacy_text(settings.get("faq")).strip()
    if custom and custom not in (DEFAULT_FAQ_FA, DEFAULT_FAQ_EN) \
            and custom not in _LEGACY_FAQ_DEFAULTS:
        # Seller-written FAQ is theirs; only the built-in
        # default follows the no-password mode.
        return custom
    if no_password:
        return (DEFAULT_FAQ_NO_PASSWORD_FA if lang == "fa"
                else DEFAULT_FAQ_NO_PASSWORD_EN)
    return DEFAULT_FAQ_FA if lang == "fa" else DEFAULT_FAQ_EN


def _strip_status_lines(text):
    """Text without the plain server-status line(s)."""
    kept = [line for line in str(text or "").splitlines()
            if not re.fullmatch(
                r"(سرور|سرورها): (آنلاین|آفلاین)|"
                r"Servers?: (online|offline)", line.strip())]
    return re.sub(r"\n{3,}", "\n\n",
                  "\n".join(kept)).strip()


def _trial_available(settings, section):
    if not feature_on(settings, "trial"):
        return False
    key = "panel_trial_days" if section == "panel" \
        else "trial_days"
    try:
        return int((settings or {}).get(key) or 0) > 0
    except (TypeError, ValueError):
        return False


def _menu_section_default(settings, section, lang,
                          status_line=""):
    brand = str((settings or {}).get("brand") or "").strip()
    if section == "panel":
        if lang != "fa":
            lines = ["👑 Panel section", ""]
            if status_line:
                lines += [status_line, ""]
            lines += [
                "Sell gaming DNS subscriptions with your own "
                "bot and brand, and manage customers, plans, "
                "prices and payments yourself.", "",
                "Two models:",
                "• Pay as you go: the fixed panel cost and "
                "each active user are charged per minute from "
                "the panel wallet, with unlimited traffic and "
                "no prepaid term.",
                "• Manual: buy the panel for a set term and "
                "user cap, then renew it at the end of the "
                "term.", "",
                "Buy a panel below, view your panels, or try "
                "the test service first."
                if _trial_available(settings, "panel") else
                "Buy a panel below or view your panels."]
            return "\n".join(lines)
        lines = ["👑 بخش خرید پنل", ""]
        if status_line:
            lines += [status_line, ""]
        lines += [
            "با پنل نمایندگی، اشتراک DNS گیمینگ را با ربات و "
            "برند خودتان می‌فروشید و مشتری، پلن، قیمت و "
            "پرداخت‌ها را خودتان مدیریت می‌کنید.", "",
            "دو مدل فروش دارید:",
            "• Pay as you go: هزینهٔ ثابت پنل و هر کاربر "
            "فعال، دقیقه‌ای از کیف پول پنل کم می‌شود و "
            "ترافیک نامحدود است؛ پیش‌پرداخت مدت ندارید.",
            "• دستی: پنل را با مدت و سقف کاربر مشخص می‌خرید "
            "و در پایان مدت تمدیدش می‌کنید.", "",
            "از دکمه‌های زیر پنل بخرید، پنل‌هایتان را ببینید "
            "یا اول سرویس تست را امتحان کنید."
            if _trial_available(settings, "panel") else
            "از دکمه‌های زیر پنل بخرید یا پنل‌هایتان را "
            "ببینید."]
        return "\n".join(lines)
    # DNS section: a seller-written welcome stays the opening
    # line, then the section explanation follows.
    welcome = welcome_text(settings, lang)
    if lang != "fa":
        lines = ["🎮 DNS subscription section", "", welcome]
        if status_line:
            lines += ["", status_line]
        lines += [
            "",
            "A gaming DNS subscription for smoother gameplay "
            "and a steadier connection on console, phone and "
            "modem; no app to install, you only set the DNS "
            "on your device.", "",
            "Buy below, manage your subscription, or try the "
            "test service first."
            if _trial_available(settings, "dns") else
            "Buy below or manage your subscription."]
        return "\n".join(lines)
    lines = ["🎮 بخش خرید اشتراک DNS", "", welcome]
    if status_line:
        lines += ["", status_line]
    lines += [
        "",
        "اشتراک DNS گیمینگ برای بازی روان‌تر و اتصال "
        "پایدارتر روی کنسول، گوشی و مودم است؛ برنامه‌ای "
        "نصب نمی‌کنید و فقط DNS دستگاه را تنظیم می‌کنید.", "",
        "از دکمه‌های زیر خرید کنید، اشتراکتان را مدیریت "
        "کنید یا اول سرویس تست را امتحان کنید."
        if _trial_available(settings, "dns") else
        "از دکمه‌های زیر خرید کنید یا اشتراکتان را مدیریت "
        "کنید."]
    return "\n".join(lines)


def menu_section_text(settings, section, lang, status_line=""):
    """Text of one main-menu section.

    A seller-written section text wins, but the plain server
    status line is always kept (saving the texts form used to
    freeze the prefilled default -- without the status line --
    as a custom text, deleting the line forever). A stored
    copy of the built-in default is still the default: it
    follows brand/language/trial changes and carries the live
    status line."""
    cfg = (settings or {}).get("config") or {}
    key = "menu_panel_intro" if section == "panel" \
        else "menu_dns_intro"
    custom = str((cfg.get("custom_texts") or {}).get(key)
                 or "").strip()
    if custom:
        defaults = {
            _strip_status_lines(_menu_section_default(
                settings, section, other))
            for other in ("fa", "en")}
        if _strip_status_lines(custom) not in defaults:
            if status_line and status_line not in custom:
                return status_line + "\n\n" + custom
            return custom
    return _menu_section_default(settings, section, lang,
                                 status_line)


def default_text_variants(settings, key):
    """Every built-in default a texts-form value may equal
    (both languages); saving one stores no custom text."""
    variants = {TEXT_CATALOG.get(key, ("", "", ""))[2],
                TEXT_CATALOG_EN.get(key, ("", "", ""))[2]}
    brand = str((settings or {}).get("brand") or "")
    if key == "welcome":
        variants |= {
            "سلام! به ربات فروش %s خوش آمدید." % brand,
            "Hello! Welcome to the %s sales bot." % brand}
    elif key == "rules":
        variants |= {DEFAULT_RULES_FA, DEFAULT_RULES_EN}
    elif key == "faq":
        variants |= {DEFAULT_FAQ_FA, DEFAULT_FAQ_EN} | \
            set(_LEGACY_FAQ_DEFAULTS)
    elif key == "faq_panel":
        variants |= {DEFAULT_FAQ_PANEL_FA, DEFAULT_FAQ_PANEL_EN}
    elif key in ("menu_dns_intro", "menu_panel_intro"):
        section = "panel" if key == "menu_panel_intro" \
            else "dns"
        for other in ("fa", "en"):
            variants.add(_menu_section_default(
                settings, section, other))
    elif key == "buy_intro":
        variants |= set(_LEGACY_BUY_INTRO_DEFAULTS)
    return {str(v).strip() for v in variants if str(v).strip()}


def welcome_text(settings, lang):
    custom = _clean_legacy_text(settings.get("welcome")).strip()
    brand = settings.get("brand") or ""
    defaults = {
        "سلام! به ربات فروش %s خوش آمدید." % brand,
        "Hello! Welcome to the %s sales bot." % brand}
    if custom and custom not in defaults:
        return custom
    if lang == "fa":
        return "سلام! به ربات فروش %s خوش آمدید." % brand
    return "Hello! Welcome to the %s sales bot." % brand


def custom_text(settings, key, lang="fa", no_password=False):
    cfg = (settings or {}).get("config") or {}
    value = str((cfg.get("custom_texts") or {}).get(key)
                or "").strip()
    catalog = TEXT_CATALOG if lang == "fa" else TEXT_CATALOG_EN
    other = TEXT_CATALOG_EN if lang == "fa" else TEXT_CATALOG
    if value:
        # A stored built-in default (either language, incl. a
        # menu default frozen by an old texts save) follows
        # the buyer language; seller-written text is returned
        # exactly as written.
        if _strip_status_lines(value) in {
                _strip_status_lines(v)
                for v in default_text_variants(settings, key)}:
            value = ""
        else:
            return value
    if key == "welcome":
        return welcome_text(settings, lang)
    if key == "rules":
        return rules_text(settings, lang)
    if key == "faq":
        return faq_text(settings, lang, no_password=no_password)
    if key == "faq_panel":
        return faq_text(settings, lang, "panel")
    if key in ("menu_dns_intro", "menu_panel_intro"):
        return menu_section_text(
            settings,
            "panel" if key == "menu_panel_intro" else "dns",
            lang)
    if key in ("support_text", "pause_message", "delivery_footer"):
        stored = str(cfg.get(key) or "").strip()
        if stored and stored not in default_text_variants(
                settings, key):
            return stored
        return catalog[key][2]
    return catalog.get(key, ("", "", ""))[2]


def styled_button(settings, button, key=None):
    appearance = (((settings or {}).get("config") or {}).get(
        "appearance") or {})
    style = (appearance.get("button_styles") or {}).get(key) \
        or appearance.get("button_style")
    if style in ("primary", "success", "danger"):
        button = dict(button)
        button["style"] = style
    return button


def section_banner(settings, section):
    cfg = (settings or {}).get("config") or {}
    banners = cfg.get("section_banners") or {}
    if banners.get(section):
        return banners[section]
    if section == "start":
        return settings.get("banner") or (
            (cfg.get("appearance") or {}).get("logo_url") or "")
    return ""


_DEPARTMENT_LABELS_EN = {
    "فروش": "Sales", "فنی DNS": "Technical DNS",
    "مالی": "Finance", "پشتیبانی": "Support",
}


def ticket_status_text(status, lang="fa"):
    """Buyer/admin label for a ticket status.

    'closed' (closed without a reply) is distinct from
    'answered': closing used to store 'answered', so buyers
    were told "پاسخ داده شد" when nobody had replied."""
    labels = {
        "open": ("باز", "Open"),
        "answered": ("پاسخ داده شد", "Answered"),
        "closed": ("بسته شد", "Closed"),
    }
    fa, en = labels.get(str(status or ""), (str(status or ""),) * 2)
    return fa if lang == "fa" else en


def department_label(department, lang="fa"):
    department = str(department or "")
    if lang == "fa":
        return department
    return _DEPARTMENT_LABELS_EN.get(department, department)


def category_label(category, lang="fa"):
    category = str(category or "")
    if category in ("", "عمده"):
        category = "گیمینگ"
    if lang != "fa" and category == "گیمینگ":
        return "Gaming"
    return category


_BUYER_ERRORS_EN = {
    "متن تیکت را بنویسید.": "Write your ticket message.",
    "مبلغ انتقال باید بیشتر از صفر باشد.":
        "Transfer amount must be greater than zero.",
    "به خودتان نمی‌توانید انتقال دهید.":
        "You cannot transfer to yourself.",
    "گیرنده در این ربات پیدا نشد؛ اول باید ربات را استارت کند.":
        "Recipient not found; they must start this bot first.",
    "ظرفیت فروش پنل تمام شده است.": "Panel sales capacity is full.",
    "سقف فروش پنل تکمیل شده است.": "Panel sales cap reached.",
    "ساخت نام کاربری انجام نشد؛ دوباره تلاش کنید.":
        "Could not create a username; please try again.",
    "این سرور به پنل شما اختصاص داده نشده است.":
        "This server is not assigned to your panel.",
    "این پلن دیگر مجاز نیست و تمدید با آن ممکن نیست.":
        "This plan is no longer allowed; renewal is blocked.",
    "این پلن برای پنل شما مجاز نیست.":
        "This plan is not allowed for your panel.",
    "این سرور غیرفعال یا در انتظار تأیید است.":
        "This server is disabled or pending approval.",
    "سقف تعداد کاربر پنل شما پر شده است.":
        "Your panel user cap is reached.",
    "ساخت اشتراک با محدودیت پنل روبه‌رو شد؛ با پشتیبانی در تماس باشید.":
        "Subscription creation hit a panel limit; contact support.",
    "پنل نمایندگی فعال نیست.": "The reseller panel is not active.",
    "موجودی کیف پول پنل تمام شده است.":
        "The panel wallet balance is empty.",
    "اشتراک پیدا نشد.": "Subscription not found.",
    "این اشتراک متعلق به خریدار دیگری است.":
        "This subscription belongs to another buyer.",
    "فعلاً سروری برای ساخت اشتراک در دسترس نیست؛ کمی بعد دوباره تلاش کنید.":
        "No server is available right now; try again shortly.",
    "موجودی کیف پول کافی نیست.": "Insufficient wallet balance.",
    "کد تخفیف معتبر نیست یا ظرفیت استفاده‌اش تمام شده است.":
        "Discount code is invalid or fully used.",
    "این محصول فعلاً برای فروش فعال نیست.":
        "This product is not currently on sale.",
    "مبلغ سفارش معتبر نیست.": "Invalid order amount.",
    "سفارش در انتظار شما زیاد است؛ اول تکلیف آن‌ها مشخص شود.":
        "You have too many pending orders.",
    "این رسید قبلاً برای سفارش دیگری ثبت شده است؛ رسید تازه بفرستید.":
        "This receipt was already used for another order.",
    "ظرفیت این پلن تمام شده است.": "This plan is sold out.",
    "تخفیف خرید اول قبلاً استفاده شده است.":
        "The first-purchase discount was already used.",
    "شارژ کیف پول با پرداخت ترکیبی ممکن نیست.":
        "Split payment is not available for wallet charges.",
    "روش پرداخت ترکیبی معتبر نیست.": "Invalid split payment method.",
    "پرداخت ترکیبی وقتی ممکن است که موجودی کیف پول بیشتر از صفر و کمتر از مبلغ سفارش باشد.":
        "Split payment needs a wallet balance above zero and below the order amount.",
    "سهم کیف پول معتبر نیست.": "Invalid wallet share.",
    "مبلغ شارژ معتبر نیست.": "Invalid charge amount.",
    "پنل پیدا نشد.": "Panel not found.",
    "سفارش پیدا نشد.": "Order not found.",
    "این سفارش در انتظار تأیید نیست.":
        "This order is not awaiting approval.",
    "این سفارش در حال تأیید است.": "This order is being approved.",
    "این پلن دیگر وجود ندارد.": "This plan no longer exists.",
    "شارژ کیف پول پنل فقط در ربات اصلی است.":
        "Panel wallet charging is only in the main bot.",
    "فروش پنل فقط در ربات اصلی است.":
        "Panel sales are only in the main bot.",
    "کد هدیه معتبر نیست.": "Invalid gift code.",
    "این کد هدیه قبلاً استفاده شده است.":
        "This gift code was already used.",
}


def buyer_error_text(error, lang="fa"):
    """Buyer-safe error in the buyer's language.

    Internal ProvisionError messages are Persian; known ones are
    translated exactly and an unknown Persian message becomes a
    generic English failure instead of leaking into an EN chat.
    """
    text = str(error or "").strip()
    if lang == "fa":
        return text
    if text in _BUYER_ERRORS_EN:
        return _BUYER_ERRORS_EN[text]
    match = re.fullmatch(
        r"برای ساخت پنل حداقل ([\d,]+) تومان موجودی در کیف پول "
        r"ربات لازم است؛ موجودی شما ([\d,]+) تومان است\. اول کیف "
        r"پول ربات را شارژ کنید\.", text)
    if match:
        return ("Creating a panel needs at least %s Toman in "
                "your bot wallet; your balance is %s Toman. "
                "Charge the bot wallet first."
                % match.groups())
    match = re.fullmatch(
        r"سقف کاربر پنل شما پر شده است \(حداکثر (\d+) کاربر\)؛ "
        r"برای ساخت کاربر تازه اول یک کاربر را حذف کنید یا "
        r"سقف پنل را ارتقا دهید\.", text)
    if match:
        return ("Your panel user cap is reached (max %s users); "
                "delete a user or upgrade the panel cap before "
                "creating a new user." % match.group(1))
    match = re.fullmatch(
        r"حداقل شارژ کیف پول پنل ([\d,]+) تومان است\.", text)
    if match:
        return ("Minimum panel wallet charge is %s Toman."
                % match.group(1))
    if any("\u0600" <= ch <= "\u06ff" for ch in text):
        return "The operation could not be completed; please try again."
    return text


def trust_channel(settings):
    return ((settings or {}).get("config") or {}).get(
        "trust_channel") or {}


def rules_version(settings):
    return hashlib.sha256(
        (rules_text(settings, "fa") + "\n" +
         rules_text(settings, "en")).encode("utf-8")).hexdigest()[:16]


# ---------------------------------------------------------------------------
# offers
# ---------------------------------------------------------------------------

def list_offers(conn, owner, kind=None, enabled_only=False):
    sql = "SELECT * FROM sales_offers WHERE owner=?"
    args = [owner]
    if kind:
        sql += " AND kind=?"
        args.append(kind)
    if enabled_only:
        sql += " AND enabled=1"
    sql += " ORDER BY sort, price, created_at"
    rows = conn.execute(sql, args).fetchall()
    if enabled_only:
        rows = [r for r in rows
                if kind_allowed(conn, owner, r["kind"])]
    if enabled_only and owner != MAIN and kind in (None, "dns"):
        reseller = master.get_reseller(conn, owner)
        allowed = master.reseller_allowed_plans(reseller) \
            if reseller is not None else []
        rows = [r for r in rows if r["kind"] != "dns"
                or (master.normalize_plan(r["plan"]) or "gaming")
                in allowed]
    return rows


def get_offer(conn, offer_id):
    return conn.execute("SELECT * FROM sales_offers WHERE id=?",
                        (offer_id,)).fetchone()


def offer_sellable(conn, scope, offer, telegram_user_id="",
                   renew_reseller_id="", now=None):
    """An offer a buyer may pay for right now in this scope.

    Old buttons stay tappable in chat history, so ownership,
    enabled state and (for resellers) the currently allowed plans
    are rechecked at payment time, not only when listing. A
    reseller shop whose panel term/volume/balance is exhausted
    sells nothing (delivery would only fail after payment),
    and the panel sales cap never blocks renewing the buyer's
    own existing panel.
    """
    if offer is None or offer["owner"] != scope or \
            not offer["enabled"]:
        return False
    if not kind_allowed(conn, scope, offer["kind"]):
        return False
    if offer["kind"] == "reseller":
        if panel_sales_cap_blocks(
                conn, telegram_user_id, renew_reseller_id):
            return False
        existing = _existing_panel_for_buyer(
            conn, telegram_user_id, renew_reseller_id)
        if existing is not None and not existing["enabled"]:
            # Admin-disabled panel: buying must not re-enable it.
            return False
    stock = int(offer["stock_limit"] or 0) \
        if "stock_limit" in offer.keys() else 0
    if stock and offer_sold_count(conn, offer["id"]) >= stock:
        return False
    if scope != MAIN and offer["kind"] == "dns":
        reseller = master.get_reseller(conn, scope)
        if reseller is None:
            return False
        plan = master.normalize_plan(offer["plan"]) or "gaming"
        if plan not in master.reseller_allowed_plans(reseller):
            return False
        if not master.reseller_service_active_readonly(
                conn, reseller,
                int(now if now is not None else time.time())):
            return False
    return True


def offer_title(offer, lang="fa"):
    title = offer["title_fa"] if lang == "fa" else offer["title_en"]
    if not title:
        title = offer["title_en"] or offer["title_fa"]
    if title:
        return title
    dur = master.duration_text(offer["duration_months"],
                               offer["duration_days"], lang)
    if offer["kind"] == "reseller":
        return ("حساب نمایندگی %s" % dur if lang == "fa"
                else "Reseller account %s" % dur)
    return "%s · %s" % (master.plan_label(offer["plan"], lang), dur)


def offer_summary(offer, lang="fa", price=None):
    parts = [offer_title(offer, lang),
             master.duration_text(offer["duration_months"],
                                  offer["duration_days"], lang)]
    if offer["kind"] == "dns":
        parts.append(master.plan_label(offer["plan"], lang))
        cap = int(offer["traffic_cap_bytes"] or 0)
        parts.append(format_traffic_cap(cap, lang))
    else:
        # Model first, then duration (already a part), user cap
        # and traffic cap — the buyer sees the type and every cap
        # before buying, unlimited included.
        parts.insert(1, panel_product_label(offer, lang))
        parts.append(user_cap_text(
            _offer_max_users(offer), lang))
        parts.append(traffic_cap_text(
            offer["traffic_cap_bytes"], lang))
        plans = master.normalize_allowed_plans(
            offer["allowed_plans"], fallback=offer["plan"])
        parts.append(master.plan_labels(plans, lang))
        if offer_billing_mode(offer) != "manual" and \
                int(offer["max_users"] or 0) > 0:
            shown = int(offer["price"] or 0) if price is None \
                else int(price)
            per = shown // int(offer["max_users"])
            parts.append(("هر کاربر %s" % fmt_price(per, lang))
                         if lang == "fa" else
                         ("%s per user" % fmt_price(per, lang)))
        elif offer_billing_mode(offer) == "manual" and \
                offer_price_per_user_month(offer) > 0:
            # Monthly manual product: name the rate the total
            # is derived from (Go shop line parity).
            rate = offer_price_per_user_month(offer)
            parts.append(
                ("هر کاربر در ماه %s" % fmt_price(rate, lang))
                if lang == "fa" else
                ("%s per user per month"
                 % fmt_price(rate, lang)))
    parts.append(fmt_price(
        int(offer["price"] or 0) if price is None else int(price),
        lang))
    return " · ".join(str(p) for p in parts if p)


def parse_offer_form(form, owner, kind, conn=None):
    """Validate one offer form; returns (values, error)."""
    def _norm(raw):
        return str(raw or "").translate(str.maketrans(
            "۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩٫٬", "01234567890123456789.,")).strip()
    def _int(name, maximum=10 ** 12):
        raw = _norm(form.get(name)).replace(",", "")
        try:
            value = int(float(raw)) if raw else 0
        except (ValueError, OverflowError):
            # float('9'*400) is inf and int(inf) raises
            # OverflowError: a huge typed amount is a form
            # error/clamp, never a 500.
            return -1
        if value < 0 or value > maximum:
            # Over-range is a form error, never a silently
            # clamped different price/duration.
            return -1
        return value
    title_fa = (form.get("title_fa") or "").strip()[:80]
    title_en = (form.get("title_en") or "").strip()[:80]
    plan = master.normalize_plan(form.get("plan") or "gaming")
    if plan is None:
        return None, "plan"
    if owner != MAIN and kind == "dns" and conn is not None:
        reseller = master.get_reseller(conn, owner)
        if reseller is None or plan not in \
                master.reseller_allowed_plans(reseller):
            return None, "plan_not_allowed"
    allowed = master.normalize_allowed_plans(
        form.get("allowed_plans") or "", fallback=plan) \
        if kind == "reseller" else [plan]
    # Panel product model, chosen first with no default: the add
    # form marker makes a missing choice an error; a legacy post
    # without the marker keeps the old PAYG product.
    billing_mode = ""
    if kind == "reseller":
        billing_mode = (form.get("billing_mode") or "").strip()
        if billing_mode not in ("payg", "manual"):
            if form.get("billing_mode_ui") or billing_mode:
                return None, "billing_mode"
            billing_mode = "payg"
    months = _int("duration_months", 120)
    days = _int("duration_days", 3650)
    if months < 0 or days < 0:
        return None, "duration"
    if months == 0 and days == 0:
        # PAYG may have no fixed duration (balance-driven);
        # manual (دستی) and DNS plans need a fixed term.
        if not (kind == "reseller" and billing_mode == "payg"):
            return None, "duration"
    price = _int("price")
    # Per-product monthly rate (round 87, Go round-84 parity):
    # a manual product may price by rate instead of a fixed
    # price, so price may be empty/0 when a rate is given; the
    # derived total is computed once caps/months are known.
    rate = _int("price_per_user_month")
    if rate < 0:
        return None, "price_per_user_month"
    if price < 0 or (price == 0 and not rate):
        return None, "price"
    # Unlimited only via its switch: switch on -> 0, switch off
    # with an empty/zero number -> error, never silent unlimited.
    _cap_value, _cap_error = master.parse_cap_field(
        form, "traffic_cap_gb", allow_float=True)
    if _cap_error:
        return None, "traffic_cap"
    try:
        cap_gb = decimal.Decimal(str(_cap_value))
    except decimal.InvalidOperation:
        return None, "traffic_cap"
    if not cap_gb.is_finite() or cap_gb < 0 or cap_gb > 10 ** 9:
        return None, "traffic_cap"
    with decimal.localcontext() as ctx:
        ctx.prec = 50
        cap_bytes = int((cap_gb * GB).to_integral_value(
            rounding=decimal.ROUND_HALF_UP))
    raw_clients = _norm(form.get("max_clients") or "1")
    if not raw_clients.isdecimal() or len(raw_clients) > 7:
        return None, "max_clients"
    max_clients = int(raw_clients)
    if max_clients < 1 or max_clients > 10 ** 6:
        return None, "max_clients"
    # Round 80: over the owner cap is an explicit error
    # naming the cap, never a silent clamp to another plan.
    if max_clients > max_clients_cap(owner):
        return None, "max_clients_cap:%d" % max_clients_cap(owner)
    # User cap (reseller plans): hard numeric validation.
    # Empty means 0 = unlimited; anything non-numeric,
    # fractional, negative or over the panel range is an
    # error, never silently clamped to a different cap.
    raw_users = _norm(form.get("max_users"))
    if form.get("max_users_unlimited"):
        max_users = 0
    elif raw_users and (not raw_users.isdecimal()
                        or len(raw_users) > 7):
        return None, "max_users"
    elif not raw_users or raw_users == "0":
        if form.get("max_users_cap_ui"):
            return None, "max_users"
        max_users = 0
    else:
        max_users = int(raw_users)
    if max_users > 10 ** 6:
        return None, "max_users"
    if kind == "reseller" and billing_mode == "payg":
        # A PAYG product has no traffic cap: its price is the
        # starting wallet balance.
        cap_bytes = 0
    if rate > 0:
        # Monthly manual pricing (Go validatePanelProducts):
        # manual only, needs a positive user cap and whole
        # months, the derived total is capped like a fixed
        # price, and a hand-set differing price is an error,
        # never silently one or the other. Legacy fixed-price
        # products (rate 0) are untouched.
        if kind != "reseller" or billing_mode != "manual" or \
                months <= 0 or max_users <= 0:
            return None, "price_per_user_month"
        if rate > 10 ** 12 // max_users // months:
            return None, "price_per_user_month"
        derived = rate * max_users * months
        if price not in (0, derived):
            return None, "price_per_user_month"
        price = derived
    _stock_value, _stock_error = master.parse_cap_field(
        form, "stock_limit")
    if _stock_error:
        return None, "stock_limit"
    if _stock_value is not None and _stock_value > 10 ** 6:
        return None, "stock_limit"
    sort_value = _int("sort", 100000)
    if sort_value < 0:
        return None, "sort"
    return {
        "owner": owner, "kind": kind,
        "title_fa": title_fa, "title_en": title_en,
        "plan": plan, "allowed_plans": json.dumps(allowed),
        "duration_months": months, "duration_days": days,
        "traffic_cap_bytes": cap_bytes,
        "max_users": max_users,
        "max_clients": max_clients,
        "price": price,
        "price_per_user_month": rate,
        "enabled": 1 if form.get("enabled") else 0,
        "sort": sort_value,
        "billing_mode": billing_mode,
        "stock_limit": max(0, _stock_value or 0),
        "category": ("گیمینگ" if (form.get("category") or "")
                     .strip() == "عمده" else
                     (form.get("category") or "").strip()[:40]),
    }, None


def save_offer(conn, values, offer_id=None, now=None):
    now = int(now or time.time())
    if offer_id:
        conn.execute(
            "UPDATE sales_offers SET title_fa=?,title_en=?,plan=?,"
            "allowed_plans=?,duration_months=?,duration_days=?,"
            "traffic_cap_bytes=?,max_users=?,max_clients=?,price=?,"
            "price_per_user_month=?,enabled=?,sort=?,"
            "stock_limit=?,category=?,"
            "billing_mode=?,updated_at=? "
            "WHERE id=? AND owner=?",
            (values["title_fa"], values["title_en"], values["plan"],
             values["allowed_plans"], values["duration_months"],
             values["duration_days"], values["traffic_cap_bytes"],
             values["max_users"], values["max_clients"],
             values["price"],
             int(values.get("price_per_user_month") or 0),
             values["enabled"], values["sort"],
             int(values.get("stock_limit") or 0),
             values.get("category") or "",
             values.get("billing_mode") or "", now,
             offer_id, values["owner"]))
        return offer_id
    offer_id = uuid.uuid4().hex
    conn.execute(
        "INSERT INTO sales_offers(id,owner,kind,title_fa,title_en,"
        "plan,allowed_plans,duration_months,duration_days,"
        "traffic_cap_bytes,max_users,max_clients,price,"
        "price_per_user_month,enabled,sort,"
        "stock_limit,category,billing_mode,created_at,updated_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (offer_id, values["owner"], values["kind"],
         values["title_fa"], values["title_en"], values["plan"],
         values["allowed_plans"], values["duration_months"],
         values["duration_days"], values["traffic_cap_bytes"],
         values["max_users"], values["max_clients"], values["price"],
         int(values.get("price_per_user_month") or 0),
         values["enabled"], values["sort"],
         int(values.get("stock_limit") or 0),
         values.get("category") or "",
         values.get("billing_mode") or "", now, now))
    return offer_id


# ---------------------------------------------------------------------------
# provisioning
# ---------------------------------------------------------------------------

class ProvisionError(Exception):
    pass


def _candidate_nodes(conn, owner, plan, default_node_id=""):
    """Enabled logical nodes on approved+enabled gateways the owner
    may sell on, least-loaded first."""
    rows = conn.execute(
        "SELECT n.*, g.name AS gateway_name, "
        "g.owner_reseller_id, "
        "(SELECT COUNT(*) FROM node_users u WHERE u.node_id=n.id) "
        "AS user_count FROM nodes n "
        "JOIN gateways g ON g.id=n.gateway_id "
        "WHERE n.enabled=1 AND g.enabled=1 "
        "AND g.approval_status='approved' "
        "ORDER BY user_count, n.created_at").fetchall()
    if owner != MAIN:
        allowed = set(master.reseller_allowed_node_ids(conn, owner))
        rows = [r for r in rows if r["id"] in allowed]
    else:
        rows = [r for r in rows
                if not (r["owner_reseller_id"] if
                        "owner_reseller_id" in r.keys() else "")]
    if default_node_id:
        rows.sort(key=lambda r: 0 if r["id"] == default_node_id
                  else 1)
    return rows


def _unique_username(conn, node_id, prefix="dns"):
    for _ in range(50):
        name = "%s-%s" % (prefix, secrets.token_hex(4))
        clash = conn.execute(
            "SELECT 1 FROM node_users WHERE node_id=? AND username=?",
            (node_id, name)).fetchone()
        if not clash:
            return name
    raise ProvisionError("ساخت نام کاربری انجام نشد؛ دوباره تلاش کنید.")


_CAP_ERROR_FA = {
    "This node is not assigned to you.":
        "این سرور به پنل شما اختصاص داده نشده است.",
    "This plan is no longer allowed; renewal with it is "
    "blocked.": "این پلن دیگر مجاز نیست و تمدید با آن ممکن نیست.",
    "This plan is not allowed for you.":
        "این پلن برای پنل شما مجاز نیست.",
    "This node is disabled or pending approval.":
        "این سرور غیرفعال یا در انتظار تأیید است.",
    "Your user cap is reached.":
        "سقف تعداد کاربر پنل شما پر شده است.",
}


def _check_reseller_caps(conn, reseller, values, existing_user_id=None):
    err = master._reseller_check_user_values(
        None, conn, reseller, values["node_id"], values,
        existing_user_id=existing_user_id)
    if err:
        # Buyer-facing: never leak the panel's English cap
        # messages into the bot/mini-app.
        raise ProvisionError(_CAP_ERROR_FA.get(err, err if any(
            "؀" <= ch <= "ۿ" for ch in err) else
            "ساخت اشتراک با محدودیت پنل روبه‌رو شد؛ با پشتیبانی "
            "در تماس باشید."))


def provision_dns(app, conn, owner, offer, telegram_user_id,
                  telegram_username="", renew_user_id="",
                  trial_days=0, now=None):
    """Create or renew a node_user for a paid/trial DNS order.

    Caller commits. Returns the node_users row. Raises
    ProvisionError with a buyer-safe reason when caps/nodes block it;
    nothing is written in that case.
    """
    now = int(now or app.now())
    settings = settings_for(app, conn, owner)
    if trial_days:
        plan = master.normalize_plan(
            (settings or {}).get("trial_plan")) or "gaming"
        months, days, cap, max_clients = 0, int(trial_days), 0, 1
        if owner != MAIN:
            _r = master.get_reseller(conn, owner)
            if _r is not None:
                allowed = master.reseller_allowed_plans(_r)
                if plan not in allowed:
                    raise ProvisionError(
                        "این پلن برای این پنل مجاز نیست.")
                if int(_r["traffic_cap_bytes"] or 0) > 0:
                    cap = GB  # capped reseller: trial must carry a cap
    else:
        plan = master.normalize_plan(offer["plan"]) or "gaming"
        months = int(offer["duration_months"] or 0)
        days = int(offer["duration_days"] or 0)
        cap = int(offer["traffic_cap_bytes"] or 0)
        max_clients = int(offer["max_clients"] or 0)
    reseller = None
    if owner != MAIN:
        reseller = master.get_reseller(conn, owner)
        if reseller is None:
            raise ProvisionError("پنل نمایندگی فعال نیست.")
        _wallet, _active = master.reseller_wallet_state(
            conn, reseller, now)
        if not _active:
            raise ProvisionError(
                "مدت یا حجم پنل دستی تمام شده است."
                if _wallet is not None and
                _wallet["billing_mode"] == "manual" else
                "موجودی کیف پول پنل تمام شده است.")
        max_clients = effective_max_clients(owner, max_clients)
        if plan not in master.reseller_allowed_plans(reseller):
            raise ProvisionError("این پلن برای این پنل مجاز نیست.")
    else:
        # Legacy main offers above the cap provision at the
        # effective count the delivery text shows.
        max_clients = effective_max_clients(owner, max_clients)

    if renew_user_id:
        user = master.get_node_user(conn, renew_user_id)
        if user is None or (user["reseller_id"] or MAIN) != owner \
                and not (owner == MAIN and not user["reseller_id"]):
            raise ProvisionError("اشتراک پیدا نشد.")
        if str(user["telegram_user_id"] or "") != \
                str(telegram_user_id):
            raise ProvisionError("این اشتراک متعلق به خریدار دیگری است.")
        # Round 24: a lifetime subscription (expires_at NULL)
        # stays lifetime on renewal, and the renewed traffic
        # stacks on the remaining volume instead of resetting
        # the cap under already-consumed usage (which left the
        # paid renewal disabled).
        if user["expires_at"] is None:
            expires = None
        else:
            base = max(now, int(user["expires_at"] or 0))
            expires = master.add_duration(base, months, days)
        _usage = int(user["usage_bytes"] or 0)
        _old_cap = int(user["traffic_cap_bytes"] or 0)
        if cap <= 0 or _old_cap <= 0:
            new_cap = 0
        else:
            new_cap = _usage + max(0, _old_cap - _usage) + cap
        values = {"node_id": user["node_id"], "plan": plan,
                  "traffic_cap_bytes": new_cap,
                  "max_clients": max_clients or
                  int(user["max_clients"] or 1),
                  "expires_at": expires}
        if reseller is not None:
            _check_reseller_caps(conn, reseller, values,
                                 existing_user_id=user["id"])
            expires = values["expires_at"]
        # Renewal deliberately does not touch download_enabled:
        # the user's existing open/closed choice survives renewal.
        # Round 87: enabled is the operator's toggle, not the
        # payment's -- a paid renewal only extends time/volume
        # and must not lift an operator suspension (Go/REST/admin
        # renewal already preserve it).
        # Settle billing under the old expiry first so the expired
        # gap is not charged; accrual resumes from the renewal.
        master.settle_reseller_billing(
            conn, user["reseller_id"], now)
        conn.execute(
            "UPDATE node_users SET plan=?,traffic_cap_bytes=?,"
            "max_clients=?,expires_at=?,updated_at=? "
            "WHERE id=?",
            (plan, values["traffic_cap_bytes"],
             max_clients or int(user["max_clients"] or 0), expires,
             now, user["id"]))
        node = master.get_logical_node(conn, user["node_id"])
        if node:
            master.bump_gateway_config(conn, node["gateway_id"], now)
        # A legacy user renewing without delivery secrets gets
        # them now (both-empty only; never rotate a known one).
        if not user["sub_token_hash"] and not user["sub_token_enc"]:
            master.ensure_user_sub_token(
                app, conn, user, commit=False)
        if not user["reg_password_hash"] and \
                not user["reg_password_enc"]:
            master.ensure_user_reg_password(
                app, conn, user, commit=False)
        fresh = master.get_node_user(conn, user["id"])
        master.emit_webhook_event(conn, "client.renewed", {
            "client": master._rest_client_json(conn, fresh, now)},
            now=now)
        return fresh

    nodes = _candidate_nodes(
        conn, owner, plan,
        (settings or {}).get("default_node_id", ""))
    if not nodes:
        raise ProvisionError("فعلاً سروری برای ساخت اشتراک در دسترس نیست؛ کمی بعد دوباره تلاش کنید.")
    expires = master.add_duration(now, months, days)
    last_err = None
    for node in nodes:
        values = {"node_id": node["id"], "plan": plan,
                  "traffic_cap_bytes": cap,
                  "max_clients": max_clients or 1,
                  "expires_at": expires}
        try:
            if reseller is not None:
                _check_reseller_caps(conn, reseller, values)
        except ProvisionError as exc:
            last_err = exc
            continue
        user_id = uuid.uuid4().hex
        username = _unique_username(conn, node["id"])
        # Bot-created users (paid and trial alike) start with
        # downloads open, like every other creation path; the
        # admin/reseller can close it later in the user's
        # advanced settings.
        conn.execute(
            "INSERT INTO node_users(id,node_id,customer,username,"
            "plan,registered_ip,traffic_cap_bytes,max_clients,"
            "expires_at,enabled,download_enabled,reseller_id,"
            "telegram_user_id,source,created_at,updated_at) "
            "VALUES(?,?,?,?,?,'',?,?,?,1,1,?,?,'bot',?,?)",
            (user_id, node["id"],
             ("@" + telegram_username) if telegram_username else
             str(telegram_user_id), username, plan,
             values["traffic_cap_bytes"], values["max_clients"],
             values["expires_at"],
             "" if owner == MAIN else owner,
             str(telegram_user_id), now, now))
        if owner != MAIN:
            master.track_reseller_user_billing(
                conn, user_id, owner, now)
        # Subscription token + IP password from creation, in the
        # caller's transaction (no inner commit): delivery only
        # displays them, and a buyer who gets the link from
        # anywhere else still has a password on file.
        master.mint_user_delivery_secrets(app, conn, user_id)
        master.bump_gateway_config(conn, node["gateway_id"], now)
        fresh = master.get_node_user(conn, user_id)
        master.emit_webhook_event(conn, "client.created", {
            "client": master._rest_client_json(conn, fresh, now)},
            now=now)
        return fresh
    raise last_err or ProvisionError("فعلاً سروری برای ساخت اشتراک در دسترس نیست؛ کمی بعد دوباره تلاش کنید.")


def _apply_panel_product(conn, reseller_id, offer, now,
                         order_id=""):
    """Land a purchased panel product on the SAME panel.

    Manual (دستی) renewal/conversion: term extends from
    max(now, current end), caps follow the new product, the
    volume accumulator resets with unconsumed volume carried
    over (remaining + new cap), users above a lowered cap are
    kept. PAYG renewal/conversion: traffic cap lifts, wallet
    model takes over, duration (if any) extends the product
    term, zero duration clears it. Idempotent per order id.
    Caller commits."""
    mode = offer_billing_mode(offer)
    months = int(offer["duration_months"] or 0) \
        if not isinstance(offer, dict) or \
        offer.get("duration_months") is not None else 0
    days = int(offer["duration_days"] or 0)
    reseller = master.get_reseller(conn, reseller_id)
    if reseller is None:
        raise ProvisionError("حساب پنل پیدا نشد.")
    if not reseller["enabled"]:
        # Admin-disabled: a purchase/renewal must never switch
        # the panel back on behind the admin's back.
        raise ProvisionError(
            "این پنل توسط مدیر غیرفعال شده است؛ برای ادامه با "
            "پشتیبانی در تماس باشید.")
    if order_id and master._row_value(
            reseller, "panel_offer_order_id") == order_id:
        return reseller
    wallet = master.bill_reseller_wallet(conn, reseller_id, now)
    was_manual = wallet is not None and \
        wallet["billing_mode"] == "manual"
    current_end = master._row_value(
        reseller, "panel_offer_expires_at")
    if months or days:
        base = max(now, int(current_end or 0))
        new_end = master.add_duration(base, months, days)
    else:
        new_end = None
    allowed = master.normalize_allowed_plans(
        offer["allowed_plans"], fallback=offer["plan"])
    if mode == "manual":
        new_cap = int(offer["traffic_cap_bytes"] or 0)
        effective_cap = new_cap
        if was_manual and int(
                reseller["traffic_cap_bytes"] or 0) > 0 and \
                new_cap > 0:
            remaining = max(0, int(
                reseller["traffic_cap_bytes"]) - int(
                master._row_value(
                    wallet, "manual_traffic_used_bytes") or 0))
            effective_cap = remaining + new_cap
        conn.execute(
            "UPDATE resellers SET max_users=?,"
            "user_cap_enforced=1,traffic_cap_bytes=?,"
            "allowed_plans=?,expires_at=NULL,"
            "panel_offer_expires_at=?,panel_offer_order_id=?,"
            "updated_at=? WHERE id=?",
            (_offer_max_users(offer), effective_cap,
             json.dumps(allowed), new_end, order_id or
             master._row_value(
                 reseller, "panel_offer_order_id") or "",
             now, reseller_id))
        master.ensure_reseller_wallet(
            conn, reseller_id, mode="manual", now=now)
        conn.execute(
            "UPDATE reseller_wallets SET billing_mode='manual',"
            "trial_ends_at=NULL,last_billed_at=?,suspended=0,"
            "manual_traffic_used_bytes=0,manual_traffic_seen=?,"
            "manual_order_id=?,updated_at=? WHERE reseller_id=?",
            (now, json.dumps(master.manual_traffic_baseline(
                conn, reseller_id)), order_id, now, reseller_id))
    else:
        conn.execute(
            "UPDATE resellers SET max_users=?,"
            "user_cap_enforced=1,"
            "traffic_cap_bytes=0,allowed_plans=?,expires_at=NULL,"
            "panel_offer_expires_at=?,panel_offer_order_id=?,"
            "updated_at=? WHERE id=?",
            (_offer_max_users(offer), json.dumps(allowed),
             new_end, order_id or master._row_value(
                 reseller, "panel_offer_order_id") or "",
             now, reseller_id))
        master.ensure_reseller_wallet(
            conn, reseller_id, mode="payg", now=now)
        conn.execute(
            "UPDATE reseller_wallets SET billing_mode='payg',"
            "trial_ends_at=NULL,last_billed_at=?,updated_at=? "
            "WHERE reseller_id=?",
            (now, now, reseller_id))
        wallet = master.get_reseller_wallet(conn, reseller_id)
        if wallet is not None and int(
                wallet["balance_micro"] or 0) <= 0:
            master._set_wallet_suspended(conn, wallet, True, now)
        elif wallet is not None:
            # Round 50: renewal/conversion with a positive
            # balance must unsuspend at once, not at the next
            # billing pass.
            master._set_wallet_suspended(conn, wallet, False, now)
    master._bump_all_gateway_configs(conn, now)
    # Flip suspension under the renewed term/caps at once.
    master.bill_reseller_wallet(conn, reseller_id, now)
    return master.get_reseller(conn, reseller_id)


def provision_reseller(app, conn, offer, telegram_user_id,
                       telegram_username="", renew_reseller_id="",
                       now=None, order_id=""):
    """Create or renew a reseller account from a main-bot order.

    The product model decides: Pay as you go (wallet; the order
    amount credits the panel wallet at approval) or دستی/manual
    (fixed duration/user/traffic caps for a fixed price, no
    wallet credit). A repeat purchase renews/converts the SAME
    panel, never a second one. Returns (reseller_row, username,
    password_or_None). Caller commits."""
    now = int(now or app.now())
    months = int(offer["duration_months"] or 0)
    days = int(offer["duration_days"] or 0)
    allowed = master.normalize_allowed_plans(
        offer["allowed_plans"], fallback=offer["plan"])
    is_trial = bool(isinstance(offer, dict) and
                    offer.get("panel_trial"))
    if renew_reseller_id:
        reseller = master.get_reseller(conn, renew_reseller_id)
        if reseller is None or str(
                reseller["telegram_user_id"] or "") != \
                str(telegram_user_id):
            raise ProvisionError("حساب پنل پیدا نشد.")
        if is_trial:
            raise ProvisionError("تست رایگان پنل قبلاً استفاده شده است.")
        reseller = _apply_panel_product(
            conn, reseller["id"], offer, now, order_id=order_id)
        return reseller, reseller["username"], None
    existing = conn.execute(
        "SELECT * FROM resellers WHERE telegram_user_id=? AND "
        "telegram_user_id<>'' ORDER BY created_at LIMIT 1",
        (str(telegram_user_id),)).fetchone()
    if existing is not None:
        # One account per buyer: a second purchase renews it.
        return provision_reseller(
            app, conn, offer, telegram_user_id, telegram_username,
            renew_reseller_id=existing["id"], now=now,
            order_id=order_id)
    node_mode = master.default_panel_node_mode(conn)
    username = "rs-" + secrets.token_hex(4)
    while conn.execute("SELECT 1 FROM resellers WHERE username=?",
                       (username,)).fetchone():
        username = "rs-" + secrets.token_hex(4)
    password = secrets.token_urlsafe(12)
    reseller_id = uuid.uuid4().hex
    mode = "trial" if is_trial else offer_billing_mode(offer)
    expires = master.add_duration(now, 0, days) if is_trial \
        else None
    offer_end = None
    if not is_trial and (months or days):
        offer_end = master.add_duration(now, months, days)
    conn.execute(
        "INSERT INTO resellers(id,username,password_hash,name,"
        "brand_name,enabled,max_users,user_cap_enforced,"
        "traffic_cap_bytes,expires_at,"
        "panel_offer_expires_at,panel_offer_order_id,"
        "allowed_plans,node_mode,telegram_user_id,created_at,"
        "updated_at) VALUES(?,?,?,?,?,1,?,1,?,?,?,?,?,?,?,?,?)",
        (reseller_id, username, master.hash_password(password),
         ("@" + telegram_username) if telegram_username else "",
         "", _offer_max_users(offer),
         int(offer["traffic_cap_bytes"] or 0)
         if mode == "manual" else 0,
         expires, offer_end, order_id,
         json.dumps(allowed), node_mode, str(telegram_user_id),
         now, now))
    master.ensure_reseller_wallet(
        conn, reseller_id, mode=mode, now=now,
        trial_ends_at=expires if is_trial else None)
    conn.execute(
        "UPDATE reseller_wallets SET billing_mode=?,"
        "trial_ends_at=?,last_billed_at=?,suspended=?,"
        "manual_order_id=?,updated_at=? WHERE reseller_id=?",
        (mode, expires if is_trial else None, now,
         1 if mode == "payg" else 0,
         order_id if mode == "manual" else "", now, reseller_id))
    if node_mode == "master":
        conn.execute(
            "INSERT OR IGNORE INTO reseller_nodes(reseller_id,"
            "node_id) SELECT ?, n.id FROM nodes n JOIN gateways g "
            "ON g.id=n.gateway_id WHERE n.enabled=1 AND "
            "g.enabled=1 AND g.approval_status='approved' "
            "AND g.owner_reseller_id=''",
            (reseller_id,))
    fresh = master.get_reseller(conn, reseller_id)
    master.emit_webhook_event(conn, "reseller.created", {
        "reseller": {"id": fresh["id"],
                     "username": fresh["username"],
                     "name": fresh["name"],
                     "brand_name": fresh["brand_name"],
                     "node_mode": master.reseller_node_mode(fresh)}},
        now=now)
    return fresh, username, password


def subscription_url(app, conn, user, owner, commit=True):
    token = master.ensure_user_sub_token(
        app, conn, user, commit=commit)
    return master.subscription_url(
        app, conn, user, token,
        reseller_id="" if owner == MAIN else owner)


def _delivery_footer(conn, owner):
    footer = (bot_config(conn, owner).get("delivery_footer")
               or "").strip()
    return ("\n\n" + esc(footer)) if footer else ""


def dns_delivery_text(app, conn, user, owner, lang="fa"):
    # No inner commit (same rule as reseller_delivery_text):
    # minting a legacy user's secrets inside the approve
    # transaction must not land it before referral/cashback
    # and the caller's idempotency checkpoint.
    url = subscription_url(app, conn, user, owner, commit=False)
    # "Register IP without password" on: delivery shows no
    # registration password and mints none just to render.
    no_password = master.ip_register_no_password(conn)
    password = "" if no_password else \
        master.ensure_user_reg_password(
            app, conn, user, commit=False)
    node = master.get_logical_node(conn, user["node_id"])
    gateway = master.get_gateway(conn, node["gateway_id"]) \
        if node else None
    # gateway_dns_pair already falls back to last_reported_ip,
    # so bot delivery shows the same pair as every surface.
    # Round 22: Secondary is the distinct second address of
    # this same node, else empty + honest single-address note
    # -- never a repeat, another node, or a public resolver.
    dns_addr, dns_secondary = master.gateway_dns_pair(
        gateway, conn=conn,
        reseller_id=(owner if owner and owner != MAIN
                     else user["reseller_id"]))
    expires = fmt_jalali_ts(user["expires_at"], lang) \
        if user["expires_at"] else "—"
    cap = int(user["traffic_cap_bytes"] or 0)
    cap_text = format_traffic_cap(cap, lang)
    if lang == "fa":
        lines = [
            "✅ اشتراک DNS شما فعال شد.",
            "نام کاربری: <code>%s</code>" % esc(user["username"]),
            "پلن: %s" % esc(master.plan_label(user["plan"], lang)),
            "حجم: %s" % esc(cap_text),
            "انقضا: %s" % esc(expires),
            "",
            "لینک اشتراک:",
            "<code>%s</code>" % esc(url),
        ]
        if not no_password:
            lines.append(
                "رمز ثبت IP: <code>%s</code>" % esc(password))
        lines.append(
            "تعداد IP قابل ثبت: %d" % effective_max_clients(
                owner, user["max_clients"]))
        if dns_addr:
            lines += ["", "Primary DNS: <code>%s</code>"
                      % esc(dns_addr)]
        if dns_secondary:
            lines += ["Secondary DNS: <code>%s</code>"
                      % esc(dns_secondary)]
        elif dns_addr:
            lines += [master.single_dns_note(lang == "en")]
        lines += ["",
                  "لینک اشتراک را باز کنید و «ثبت IP من» را "
                  "بزنید؛ سپس DNS را روی دستگاه تنظیم کنید. "
                  "اگر IP‌تان عوض شد، دوباره همان دکمه را بزنید؛ "
                  "IP تازه خودکار جایگزین قدیمی‌ترین IP می‌شود."
                  if no_password else
                  "لینک اشتراک را باز کنید، رمز ثبت IP را وارد کنید "
                  "و «ثبت IP من» را بزنید؛ سپس DNS را روی دستگاه "
                  "تنظیم کنید. اگر IP‌تان عوض شد، دوباره همان "
                  "دکمه را بزنید؛ IP تازه خودکار جایگزین "
                  "قدیمی‌ترین IP می‌شود."]
    else:
        lines = [
            "✅ Your DNS subscription is active.",
            "Username: <code>%s</code>" % esc(user["username"]),
            "Plan: %s" % esc(master.plan_label(user["plan"], lang)),
            "Traffic: %s" % esc(cap_text),
            "Expires: %s" % esc(expires),
            "",
            "Subscription link:",
            "<code>%s</code>" % esc(url),
        ]
        if not no_password:
            lines.append(
                "IP registration password: <code>%s</code>"
                % esc(password))
        lines.append(
            "IPs you can register: %d" % effective_max_clients(
                owner, user["max_clients"]))
        if dns_addr:
            lines += ["", "Primary DNS: <code>%s</code>"
                      % esc(dns_addr)]
        if dns_secondary:
            lines += ["Secondary DNS: <code>%s</code>"
                      % esc(dns_secondary)]
        elif dns_addr:
            lines += [master.single_dns_note(lang == "en")]
        lines += ["",
                  "Open the link and press “Register my IP”, "
                  "then set the DNS on your device. If your IP "
                  "changes, press the same button again; the new "
                  "IP automatically replaces the oldest one."
                  if no_password else
                  "Open the link, enter the registration password "
                  "and press “Register my IP”, then set the DNS on "
                  "your device. If your IP changes, press the "
                  "same button again; the new IP automatically "
                  "replaces the oldest one."]
    return "\n".join(lines) + _delivery_footer(conn, owner)


def reseller_delivery_text(app, conn, reseller, username, password,
                           lang="fa"):
    """Approved panel-delivery template, identical in bot/miniapp/web.

    Shows the panel type (Pay as you go / دستی), its duration and
    caps. Password is shown only at delivery/reset; otherwise
    masked. Never commits: callers run this inside the purchase /
    panel-create transaction, and an inner commit would land the
    panel (and its one-time password) before the idempotency
    checkpoint, referral and cashback -- a crash or rollback
    after it lost the password, let a replay buy a second panel
    and dropped the referral/cashback. The billing writes
    reseller_wallet_state makes ride the caller's commit (and
    recompute harmlessly if the caller rolls back)."""
    url = master.reseller_login_url(app, conn)
    prices = master.payg_prices(conn)
    _wallet, active = master.reseller_wallet_state(
        conn, reseller, app.now())
    reseller = master.get_reseller(conn, reseller["id"]) or reseller
    wallet = master.get_reseller_wallet(conn, reseller["id"])
    balance = master.fmt_micro(wallet["balance_micro"]) \
        if wallet is not None else "0"
    mode = wallet["billing_mode"] if wallet is not None else "legacy"
    offer_end = master._row_value(
        reseller, "panel_offer_expires_at")
    term_end = offer_end or reseller["expires_at"]
    expires = fmt_jalali_ts(term_end, lang) if term_end else "—"
    mode_label = master.panel_mode_label(mode, lang)
    if lang == "fa":
        lines = ["👑 <b>پنل شما آماده است</b>",
                 "اطلاعات ورود پنل نمایندگی شما", "",
                 "نام پنل: <code>%s</code>" % esc(username),
                 "آدرس ورود: %s" % esc(url),
                 "نام کاربری: <code>%s</code>" % esc(username)]
        if password:
            lines.append("رمز عبور: <code>%s</code>" % esc(password))
        else:
            lines.append("رمز عبور: •••••••••• "
                         "(رمز قبلی شما بدون تغییر است)")
        lines.append("نوع پنل: %s" % esc(mode_label))
        if mode == "manual":
            lines += [
                "مدت پنل تا: %s" % esc(
                    expires if term_end else "نامحدود"),
                user_cap_text(reseller["max_users"], "fa"),
                traffic_cap_text(
                    reseller["traffic_cap_bytes"], "fa"),
                "وضعیت: %s" % ("✅ فعال" if active else "⛔ متوقف"),
            ]
        elif mode == "trial":
            lines += [
                "مدت تست رایگان تا: %s · %s"
                % (esc(expires), user_cap_text(
                    reseller["max_users"] or 5, "fa")),
                "وضعیت: %s" % ("✅ فعال" if active else "⛔ متوقف"),
            ]
        else:
            lines += [
                "موجودی کیف پول پنل: %s تومان" % esc(balance),
                "وضعیت: %s" % ("✅ فعال" if active else "⛔ متوقف"),
                "حداقل شارژ: %s تومان" % "{:,}".format(
                    prices["min_charge"]),
                ("مدت پنل تا: %s" % esc(expires)) if term_end
                else "اعتبار پنل: نامحدود تا وقتی موجودی تمام نشده",
                user_cap_text(reseller["max_users"], "fa"),
                traffic_cap_text(
                    reseller["traffic_cap_bytes"], "fa"),
            ]
        lines += ["", "<b>قدم بعدی:</b>",
                  "۱. وارد پنل شوید و رمز را عوض کنید.",
                  ("۲. بعد از تمام‌شدن مدت یا حجم، پنل را با محصول "
                   "دستی تمدید کنید تا کاربران فعال بمانند."
                   if mode == "manual" else
                   "۲. کیف پول پنل را شارژ نگه دارید تا کاربران "
                   "فعال بمانند."),
                  "۳. ربات فروش و پلن‌ها را از داخل پنل تنظیم کنید.",
                  "",
                  "📋 کپی اطلاعات ورود: روی نام کاربری و رمز "
                  "بزنید تا کپی شود.",
                  "رمز عبور فقط همین یک بار هنگام تحویل یا "
                  "بازنشانی نشان داده می‌شود؛ آن را برای کسی نفرستید."]
    else:
        lines = ["👑 <b>Your panel is ready</b>", "",
                 "Panel name: <code>%s</code>" % esc(username),
                 "Login: %s" % esc(url),
                 "Username: <code>%s</code>" % esc(username),
                 ("Password: <code>%s</code>" % esc(password))
                 if password else "Password: ••••••••••",
                 "Panel type: %s" % esc(mode_label)]
        if mode == "manual":
            lines += [
                "Panel term until: %s" % esc(
                    expires if term_end else "unlimited"),
                user_cap_text(reseller["max_users"], "en"),
                traffic_cap_text(
                    reseller["traffic_cap_bytes"], "en"),
                "Status: %s" % ("✅ Active" if active
                                 else "⛔ Stopped"),
            ]
        else:
            lines += [
                "Panel wallet: %s Toman" % esc(balance),
                "Status: %s" % ("✅ Active" if active
                                 else "⛔ Stopped"),
                "Minimum charge: %s Toman" % "{:,}".format(
                    prices["min_charge"]),
                ("Panel term until: %s" % esc(expires))
                if term_end else
                "Panel validity: unlimited while balance remains",
                user_cap_text(reseller["max_users"], "en"),
                traffic_cap_text(
                    reseller["traffic_cap_bytes"], "en"),
            ]
        lines += ["",
                  "Next: log in, change the password, " +
                  ("renew with a Manual product when the term or "
                   "volume ends, then set up your sales bot."
                   if mode == "manual" else
                   "keep the panel wallet charged, then set up "
                   "your sales bot.")]
    return "\n".join(lines) + _delivery_footer(conn, MAIN)


def effective_charge_amounts(amounts, min_charge, max_charge=None):
    """Preset charge suggestions that respect the configured minimum.

    Presets below the minimum are never shown; the minimum itself is
    always the first suggestion so a 200k minimum starts at 200k.
    """
    minimum = max(1, int(min_charge or 1))
    maximum = int(max_charge or 0) or None
    out = []
    for value in amounts or []:
        try:
            amount = int(value)
        except (TypeError, ValueError):
            continue
        if amount >= minimum and (maximum is None or
                                  amount <= maximum) and \
                amount not in out:
            out.append(amount)
    out.sort()
    if minimum not in out and (maximum is None or
                               minimum <= maximum):
        out.insert(0, minimum)
    if len(out) < 2:
        for mult in (2, 5, 10):
            amount = minimum * mult
            if (maximum is None or amount <= maximum) and \
                    amount not in out:
                out.append(amount)
            if len(out) >= 4:
                break
    return out[:8]


# ---------------------------------------------------------------------------
# wallet / discount / referral
# ---------------------------------------------------------------------------

WALLET_TX_LABELS = {
    "charge": ("شارژ کیف پول", "Wallet charge"),
    "purchase": ("خرید اشتراک", "Subscription purchase"),
    "auto_renew": ("تمدید خودکار", "Auto-renewal"),
    "wallet_refund": ("برگشت به کیف پول", "Wallet refund"),
    "late_payment": ("پرداخت دیرهنگام سفارش منقضی",
                     "Late payment for an expired order"),
    "referral": ("کمیسیون زیرمجموعه", "Referral commission"),
    "cashback": ("کش‌بک", "Cashback"),
    "gift": ("کد هدیه", "Gift code"),
    "transfer_in": ("انتقال دریافتی", "Transfer received"),
    "transfer_out": ("انتقال ارسالی", "Transfer sent"),
    "bulk_charge": ("شارژ همگانی", "Bulk charge"),
    "panel_create": ("ساخت پنل", "Panel creation"),
    "manual": ("تنظیم مدیر", "Admin adjustment"),
    "usage": ("هزینهٔ استفاده", "Usage fee"),
}


def wallet_tx_label(kind, lang="fa"):
    label = WALLET_TX_LABELS.get(str(kind or ""))
    if label:
        return label[0] if lang == "fa" else label[1]
    return "تراکنش کیف پول" if lang == "fa" else "Wallet transaction"


def wallet_balance(conn, scope, telegram_user_id):
    row = conn.execute(
        "SELECT balance FROM sales_bot_users WHERE scope=? AND "
        "telegram_user_id=?", (scope, str(telegram_user_id))).fetchone()
    return int(row["balance"] or 0) if row else 0


def wallet_move(conn, scope, telegram_user_id, amount, kind,
                order_id="", now=None):
    """Credit (positive) or debit (negative) a buyer wallet.

    Caller commits. Raises ProvisionError when a debit exceeds the
    balance; the balance never goes negative.
    """
    now = int(now or time.time())
    amount = int(amount)
    cur = conn.execute(
        "UPDATE sales_bot_users SET balance=balance+?,updated_at=? "
        "WHERE scope=? AND telegram_user_id=? AND balance+?>=0",
        (amount, now, scope, str(telegram_user_id), amount))
    if cur.rowcount == 0:
        raise ProvisionError("موجودی کیف پول کافی نیست.")
    conn.execute(
        "INSERT INTO sales_wallet_tx(id,scope,telegram_user_id,"
        "amount,kind,order_id,created_at) VALUES(?,?,?,?,?,?,?)",
        (uuid.uuid4().hex, scope, str(telegram_user_id), amount,
         kind, order_id, now))
    balance = wallet_balance(conn, scope, telegram_user_id)
    if amount > 0:
        master.emit_webhook_event(conn, "wallet.charged", {
            "scope": scope,
            "telegram_user_id": str(telegram_user_id),
            "amount_toman": amount, "balance_toman": balance,
            "kind": kind, "order_id": order_id or None}, now=now)
    return balance


# An unpaid gateway order expires after this long whether or not
# it holds a discount/wallet reservation: the order itself (not
# just its reservations) is rejected as expired, so a never-paid
# checkout cannot sit pending forever (blocking the pending limit
# and looking payable). Card orders wait for the admin instead.
# A verified payment that still arrives after expiry is credited
# to the buyer wallet (or flagged for manual review) by the
# gateway callback, never silently lost.
DISCOUNT_RESERVATION_TTL = 86400
GATEWAY_ORDER_TTL = DISCOUNT_RESERVATION_TTL
# Per-order gateway-callback budget: at most this many callback
# attempts (each claimed atomically BEFORE any verify call or
# admin alert) per window for one order. Generous for real
# gateway retries + buyer refreshes, bounded against verify-API
# hammering and callback probing; the window resets so a flood
# cannot permanently block the genuine late callback.
GATEWAY_CALLBACK_MAX_ATTEMPTS = 20
GATEWAY_CALLBACK_WINDOW_SECONDS = 3600


def _reserve_discount(conn, owner, code, now):
    """Atomically claim one use of a discount code.

    used_count is incremented at order creation (the reservation),
    not at approval, so pending orders count against max_uses and
    concurrent orders cannot both take the last use: the conditional
    UPDATE is the claim. Caller commits or rolls back. Raises
    ProvisionError when the code is unknown, disabled, outside its
    window, or exhausted (including by pending reservations).
    """
    code = (code or "").strip().upper()
    release_expired_discount_reservations(conn, now=now)
    cur = conn.execute(
        "UPDATE sales_discounts SET used_count=used_count+1 "
        "WHERE owner=? AND code=? AND enabled=1 "
        "AND (starts_at IS NULL OR starts_at<=?) "
        "AND (expires_at IS NULL OR expires_at>=?) "
        "AND (max_uses=0 OR used_count<max_uses)",
        (owner, code, now, now))
    if cur.rowcount == 0:
        raise ProvisionError(
            "کد تخفیف معتبر نیست یا ظرفیت استفاده‌اش تمام شده است.")
    return code


def _release_discount(conn, owner, code):
    """Give back one reserved use. Caller commits."""
    conn.execute(
        "UPDATE sales_discounts SET used_count="
        "CASE WHEN used_count>0 THEN used_count-1 ELSE 0 END "
        "WHERE owner=? AND code=?",
        (owner, (code or "").strip().upper()))


def _refund_wallet_share(conn, order, now):
    """Return a held wallet share to the buyer. Caller commits.

    Only called by whoever won the pending->rejected claim (or
    the expiry claim) for an order whose wallet_reserved flag
    that same claim cleared, so the share comes back exactly
    once per reservation cycle.
    """
    amount = order_wallet_amount(order)
    if amount <= 0 or not int(
            _order_field(order, "wallet_reserved") or 0):
        return 0
    wallet_move(conn, order["owner"], order["telegram_user_id"],
                amount, "wallet_refund", order["id"], now=now)
    return amount


def release_expired_discount_reservations(conn, now=None):
    """Expire stale unpaid gateway orders, freeing reservations.

    Only gateway checkouts expire (plain or split wallet+gateway):
    a card receipt pending admin review keeps its discount and
    wallet reservations until approved or rejected. Expiry is
    independent of reservations: a plain gateway order with no
    discount and no wallet share expires too. The conditional
    UPDATE is the claim, so the discount use and the wallet
    share are each released exactly once. Caller commits.
    Returns how many orders expired.

    Round 85: legacy/imported 'awaiting_payment' gateway
    orders expire on the same lifetime; they used to hold
    their reservations forever and mini-app continue-payment
    kept minting fresh links for them past the TTL."""
    now = int(now or time.time())
    rows = conn.execute(
        "SELECT * FROM sales_orders WHERE "
        "status IN ('pending','awaiting_payment') AND "
        "(payment_method LIKE 'gateway:%' OR "
        "payment_method LIKE 'split:gateway:%') AND "
        "created_at<=? ORDER BY created_at LIMIT 500",
        (now - GATEWAY_ORDER_TTL,)).fetchall()
    done = 0
    for row in rows:
        cur = conn.execute(
            "UPDATE sales_orders SET status='rejected',"
            "reject_reason='other',decided_by='expired',"
            "decided_at=?,updated_at=?,discount_reserved=0,"
            "wallet_reserved=0 "
            "WHERE id=? AND status IN "
            "('pending','awaiting_payment')",
            (now, now, row["id"]))
        if cur.rowcount:
            if row["discount_code"] and int(
                    _order_field(row, "discount_reserved") or 0):
                _release_discount(conn, row["owner"],
                                  row["discount_code"])
            _refund_wallet_share(conn, row, now)
            done += 1
    return done


def find_discount(conn, owner, code, now=None):
    now = int(now or time.time())
    # Lazy expiry: a stale unpaid gateway reservation must not make
    # a still-valid code look exhausted here.
    release_expired_discount_reservations(conn, now=now)
    row = conn.execute(
        "SELECT * FROM sales_discounts WHERE owner=? AND code=? "
        "AND enabled=1", (owner, (code or "").strip().upper())
    ).fetchone()
    if row is None:
        return None
    if "starts_at" in row.keys() and row["starts_at"] and \
            int(row["starts_at"]) > now:
        return None
    if row["expires_at"] and int(row["expires_at"]) < now:
        return None
    if row["max_uses"] and int(row["used_count"]) >= \
            int(row["max_uses"]):
        return None
    return row


def discount_amount(discount, price):
    if discount is None:
        return 0
    off = int(price) * int(discount["percent"] or 0) // 100
    off += int(discount["amount"] or 0)
    return max(0, min(int(price), off))


def apply_referral_commission(app, conn, order):
    """Credit the buyer's referrer after an approved paid order."""
    if order["kind"] in ("wallet", "panel_wallet", "reseller") \
            or int(order["price"] or 0) <= 0:
        # Panel price returns as panel-wallet balance, so a
        # referral commission on it would double-count value.
        return 0
    settings = settings_for(app, conn, order["owner"])
    if not feature_on(settings, "referral"):
        return 0
    # Cap at 100 even if a legacy/imported reseller row carries
    # more: commission can never exceed the order price.
    percent = max(0, min(100, int(
        (settings or {}).get("referral_percent") or 0)))
    if percent <= 0:
        return 0
    # Idempotent per order (like cashback): a retried approval
    # path must never credit the referrer twice for one order.
    if conn.execute(
            "SELECT 1 FROM sales_wallet_tx WHERE scope=? AND "
            "order_id=? AND kind='referral'",
            (order["owner"], order["id"])).fetchone():
        return 0
    buyer = conn.execute(
        "SELECT referrer_id FROM sales_bot_users WHERE scope=? "
        "AND telegram_user_id=?",
        (order["owner"], str(order["telegram_user_id"]))).fetchone()
    referrer = (buyer["referrer_id"] if buyer else "") or ""
    if not referrer or referrer == str(order["telegram_user_id"]):
        return 0
    exists = conn.execute(
        "SELECT 1 FROM sales_bot_users WHERE scope=? AND "
        "telegram_user_id=?", (order["owner"], referrer)).fetchone()
    if not exists:
        return 0
    # External money only: the wallet share was already
    # charged/credited once and must not earn commission again.
    amount = order_external_amount(order) * percent // 100
    if amount <= 0:
        return 0
    wallet_move(conn, order["owner"], referrer, amount,
                "referral", order["id"], now=app.now())
    return amount


# ---------------------------------------------------------------------------
# orders
# ---------------------------------------------------------------------------

def create_order(conn, owner, offer, telegram_user_id,
                 telegram_username, receipt_file_id="",
                 receipt_kind="", receipt_text="",
                 renew_user_id="", renew_reseller_id="", now=None,
                 price=None, payment_method="card",
                 discount_code="", discount_off=0, node_mode="",
                 invite_code="", wallet_amount=None,
                 wallet_tx_kind="purchase",
                 pending_exempt=False):
    """Create a pending order; caller commits/rolls back.

    Split payment (payment_method 'split:card' or
    'split:gateway:<id>'): the wallet share is
    min(balance, price) unless an explicit wallet_amount was
    quoted to the buyer (bot card flow, where the transfer
    happens before the order exists). The share is deducted
    here, at creation, and held (wallet_reserved=1) until
    approve consumes it or reject/expiry refunds it exactly
    once. A full-wallet order passes wallet_amount=price and
    is deducted the same way. Wallet/panel-wallet charges
    never take a wallet share.
    """
    if not kind_allowed(conn, owner, offer["kind"]):
        raise ProvisionError("این محصول فعلاً برای فروش فعال نیست.")
    now = int(now or time.time())
    total = int(offer["price"] or 0) if price is None \
        else int(price)
    discount_code = (discount_code or "").strip().upper()
    # One write lock for every reservation below (stock, panel
    # cap, pending limit, receipt dedupe, first-buy slot and
    # discount use) so concurrent orders cannot race past any
    # of them. Caller commits/rolls back as before.
    began = False
    if not conn.in_transaction:
        conn.execute("BEGIN IMMEDIATE")
        began = True
    reserved = 0
    try:
        # Stale unpaid gateway orders expire here too, so they
        # never block this buyer's pending limit (or a discount
        # code) between periodic sweeps.
        release_expired_discount_reservations(conn, now=now)
        if total < 0 or total > 10 ** 12 or \
                int(discount_off or 0) < 0 or \
                int(discount_off or 0) > 10 ** 12:
            raise ProvisionError("مبلغ سفارش معتبر نیست.")
        if not pending_exempt:
            # The bot's own admins are exempt (they test-buy).
            try:
                if conn.execute(
                        "SELECT 1 FROM sales_bot_admins WHERE "
                        "scope=? AND telegram_user_id=?",
                        (owner, str(telegram_user_id))).fetchone():
                    pending_exempt = True
                elif owner == MAIN:
                    row = conn.execute(
                        "SELECT value FROM settings WHERE "
                        "key='bot_manager_chat_id'").fetchone()
                    pending_exempt = bool(row) and \
                        str(row[0]) == str(telegram_user_id)
                else:
                    row = conn.execute(
                        "SELECT bot_admin_telegram_id FROM "
                        "resellers WHERE id=?", (owner,)).fetchone()
                    pending_exempt = bool(row) and \
                        str(row[0] or "") == str(telegram_user_id)
            except Exception:
                pending_exempt = False
        if not pending_exempt:
            limit = int(bot_config(conn, owner).get(
                "pending_limit") or 0)
            if limit:
                pending = conn.execute(
                    "SELECT COUNT(*) AS c FROM sales_orders "
                    "WHERE owner=? AND telegram_user_id=? AND "
                    "status IN ('pending','awaiting_payment')",
                    (owner, str(telegram_user_id))
                ).fetchone()["c"]
                if pending >= limit:
                    raise ProvisionError(
                        "سفارش در انتظار شما زیاد است؛ اول "
                        "تکلیف آن‌ها مشخص شود.")
        if (receipt_file_id or receipt_text) and receipt_in_use(
                conn, owner, receipt_file_id,
                receipt_text=receipt_text):
            raise ProvisionError(
                "این رسید قبلاً برای سفارش دیگری ثبت شده "
                "است؛ رسید تازه بفرستید.")
        stock = 0
        try:
            stock = int(offer["stock_limit"] or 0) \
                if "stock_limit" in offer.keys() else 0
        except Exception:
            stock = 0
        if stock and offer_sold_count(conn, offer["id"]) >= stock:
            raise ProvisionError("ظرفیت این پلن تمام شده است.")
        if renew_user_id:
            _u = master.get_node_user(conn, renew_user_id)
            if _u is None or str(
                    _u["telegram_user_id"] or "") != str(
                    telegram_user_id) or (
                    (_u["reseller_id"] or MAIN) != owner
                    and not (owner == MAIN
                             and not _u["reseller_id"])):
                raise ProvisionError("اشتراک پیدا نشد.")
        if offer["kind"] == "reseller":
            if renew_reseller_id:
                # Ownership is checked at order creation, not
                # only at delivery: a renewal order naming
                # somebody else's panel (or a missing one) must
                # never be created, paid for, and only then
                # refused by provision_reseller.
                _target = master.get_reseller(
                    conn, renew_reseller_id)
                if _target is None or str(
                        _target["telegram_user_id"] or "") != \
                        str(telegram_user_id):
                    raise ProvisionError("حساب پنل پیدا نشد.")
            if panel_sales_cap_blocks(
                    conn, telegram_user_id, renew_reseller_id):
                raise ProvisionError(
                    "ظرفیت فروش پنل تمام شده است.")
            _existing = _existing_panel_for_buyer(
                conn, telegram_user_id, renew_reseller_id)
            if _existing is not None and \
                    not _existing["enabled"]:
                raise ProvisionError(
                    "این پنل توسط مدیر غیرفعال شده است؛ برای "
                    "ادامه با پشتیبانی در تماس باشید.")
        if owner != MAIN and offer["kind"] == "dns":
            _seller = master.get_reseller(conn, owner)
            if _seller is None or not \
                    master.reseller_service_active_readonly(
                        conn, _seller, now):
                raise ProvisionError(
                    "فروش این فروشگاه فعلاً متوقف است؛ کمی بعد "
                    "دوباره تلاش کنید.")
        if discount_code == FIRST_BUY_CODE:
            # Atomic first-buy reservation: this pending order
            # holds the slot until approved (consumed) or
            # rejected/expired (released).
            seen = conn.execute(
                "SELECT 1 FROM sales_orders WHERE owner=? AND "
                "telegram_user_id=? AND status IN "
                "('pending','approved') AND kind IN "
                "('dns','reseller') LIMIT 1",
                (owner, str(telegram_user_id))).fetchone()
            if seen:
                raise ProvisionError(
                    "تخفیف خرید اول قبلاً استفاده شده است.")
            reserved = 1
        elif discount_code:
            discount_code = _reserve_discount(
                conn, owner, discount_code, now)
            reserved = 1
    except Exception:
        if began:
            conn.rollback()
        raise
    order_id = uuid.uuid4().hex
    split = is_split_method(payment_method)
    if offer["kind"] in ("wallet", "panel_wallet") and \
            (split or wallet_amount):
        raise ProvisionError(
            "شارژ کیف پول با پرداخت ترکیبی ممکن نیست.")
    if split:
        base = split_base_method(payment_method)
        if base != "card" and not base.startswith("gateway:"):
            raise ProvisionError("روش پرداخت ترکیبی معتبر نیست.")
        if wallet_amount is None:
            # Read the balance under the write lock so the share
            # and its deduction below are one atomic step.
            if not conn.in_transaction:
                conn.execute("BEGIN IMMEDIATE")
            wallet_amount = min(
                wallet_balance(conn, owner, telegram_user_id),
                total)
        wallet_amount = int(wallet_amount)
        if not 0 < wallet_amount < total:
            raise ProvisionError(
                "پرداخت ترکیبی وقتی ممکن است که موجودی کیف پول "
                "بیشتر از صفر و کمتر از مبلغ سفارش باشد.")
    else:
        wallet_amount = int(wallet_amount or 0)
        if wallet_amount < 0 or wallet_amount > total or \
                (wallet_amount and payment_method != "wallet"):
            raise ProvisionError("سهم کیف پول معتبر نیست.")
    external_amount = total - wallet_amount
    has_receipt = bool(receipt_file_id or
                       (receipt_text or "").strip())
    conn.execute(
        "INSERT INTO sales_orders(id,owner,kind,offer_id,offer_title,"
        "offer_snapshot,telegram_user_id,telegram_username,price,status,"
        "receipt_file_id,receipt_kind,receipt_text,"
        "receipt_text_hash,renew_user_id,"
        "renew_reseller_id,payment_method,wallet_amount,"
        "external_amount,wallet_reserved,discount_code,"
        "discount_amount,discount_reserved,receipt_submitted_at,"
        "created_at,updated_at) VALUES(?,?,?,?,?,"
        "?,?,?,?,'pending',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (order_id, owner, offer["kind"], offer["id"],
         offer_title(offer, "fa"),
         json.dumps(dict(dict(offer), plan="gaming",
                         node_mode=master.default_panel_node_mode(
                             conn),
                         invite_code=(invite_code or "").upper(),
                         allowed_plans=json.dumps(
                             master.normalize_allowed_plans(
                                 dict(offer).get("allowed_plans"),
                                 fallback="gaming")))),
         str(telegram_user_id),
         telegram_username or "",
         total,
         receipt_file_id, receipt_kind, (receipt_text or "")[:2000],
         master.receipt_text_hash(
             (receipt_text or "")[:2000]),
         renew_user_id, renew_reseller_id, payment_method,
         wallet_amount, external_amount,
         1 if wallet_amount else 0,
         discount_code, int(discount_off or 0), reserved,
         now if has_receipt else None, now, now))
    if wallet_amount:
        # Deduct the held share now, not at approval. Raises on
        # insufficient balance; the caller rolls the order (and
        # any discount reservation) back with it.
        wallet_move(conn, owner, telegram_user_id, -wallet_amount,
                    wallet_tx_kind, order_id, now=now)
    return get_order(conn, order_id)


def create_wallet_order(conn, owner, amount, telegram_user_id,
                        telegram_username="", receipt_file_id="",
                        receipt_kind="", receipt_text="",
                        payment_method="card", now=None,
                        pending_exempt=False):
    amount = parse_amount_text(amount, max_abs=10 ** 10)
    if not amount:
        raise ProvisionError("مبلغ شارژ معتبر نیست.")
    offer = {"id": "", "kind": "wallet", "plan": "gaming",
             "allowed_plans": '["gaming"]', "price": int(amount),
             "title_fa": "شارژ کیف پول", "title_en": "Wallet charge",
             "duration_months": 0, "duration_days": 0,
             "traffic_cap_bytes": 0, "max_users": 0,
             "max_clients": 1}
    return create_order(
        conn, owner, offer, telegram_user_id, telegram_username,
        receipt_file_id, receipt_kind, receipt_text, now=now,
        price=int(amount), payment_method=payment_method,
        pending_exempt=pending_exempt)


def create_panel_wallet_order(conn, amount, telegram_user_id,
                              reseller_id, telegram_username="",
                              receipt_file_id="", receipt_kind="",
                              receipt_text="",
                              payment_method="card", now=None,
                              pending_exempt=False):
    amount = parse_amount_text(amount, max_abs=10 ** 10)
    if not amount:
        raise ProvisionError("مبلغ شارژ معتبر نیست.")
    """Charge order for a reseller panel wallet (main bot only).
    The buyer wallet is never touched; approval credits only the
    panel wallet named by renew_reseller_id."""
    prices = master.payg_prices(conn)
    if int(amount or 0) < prices["min_charge"]:
        raise ProvisionError(
            "حداقل شارژ کیف پول پنل %s تومان است."
            % "{:,}".format(prices["min_charge"]))
    reseller = master.get_reseller(conn, reseller_id)
    if reseller is None:
        raise ProvisionError("پنل پیدا نشد.")
    if not reseller["enabled"]:
        raise ProvisionError(
            "این پنل توسط مدیر غیرفعال شده است؛ برای ادامه با "
            "پشتیبانی در تماس باشید.")
    _w = master.get_reseller_wallet(conn, reseller_id)
    if _w is not None and _w["billing_mode"] == "manual":
        raise ProvisionError(
            "این پنل دستی است و کیف پول ندارد؛ برای تمدید "
            "محصول دستی بخرید.")
    offer = {"id": "", "kind": "panel_wallet", "plan": "gaming",
             "allowed_plans": '["gaming"]', "price": int(amount),
             "title_fa": "شارژ کیف پول پنل",
             "title_en": "Panel wallet charge",
             "duration_months": 0, "duration_days": 0,
             "traffic_cap_bytes": 0, "max_users": 0,
             "max_clients": 5}
    return create_order(
        conn, MAIN, offer, telegram_user_id, telegram_username,
        receipt_file_id, receipt_kind, receipt_text,
        renew_reseller_id=reseller_id, now=now,
        price=int(amount), payment_method=payment_method,
        pending_exempt=pending_exempt)


def get_order(conn, order_id):
    return conn.execute("SELECT * FROM sales_orders WHERE id=?",
                        (order_id,)).fetchone()


def claim_gateway_callback_attempt(conn, order, now):
    """Atomically claim one callback attempt for this order.

    A single conditional UPDATE (window rollover + increment +
    cap in the WHERE) committed before any verify call, so
    concurrent callbacks cannot all slip past the cap and a
    crash mid-verify does not refund the attempt. Returns
    False when the per-order budget for this window is spent.
    """
    if "gateway_callback_attempts" not in order.keys():
        # Pre-migration row shape; PanelApp migrates on boot,
        # so this only covers hand-built test rows.
        return True
    window_start = int(now) - GATEWAY_CALLBACK_WINDOW_SECONDS
    cur = conn.execute(
        "UPDATE sales_orders SET "
        "gateway_callback_attempts=CASE WHEN "
        "gateway_callback_window_at IS NULL OR "
        "gateway_callback_window_at<=? THEN 1 "
        "ELSE gateway_callback_attempts+1 END, "
        "gateway_callback_window_at=CASE WHEN "
        "gateway_callback_window_at IS NULL OR "
        "gateway_callback_window_at<=? THEN ? "
        "ELSE gateway_callback_window_at END "
        "WHERE id=? AND (gateway_callback_window_at IS NULL OR "
        "gateway_callback_window_at<=? OR "
        "gateway_callback_attempts<?)",
        (window_start, window_start, int(now), order["id"],
         window_start, GATEWAY_CALLBACK_MAX_ATTEMPTS))
    if cur.rowcount == 0:
        conn.rollback()
        return False
    conn.commit()
    return True


def claim_gateway_txn(conn, order, txn, only_if_empty=False):
    """Atomically claim a gateway transaction for one order.

    A single UPDATE ... WHERE NOT EXISTS (backed by the partial
    unique index on (owner, payment_method, gateway_txn)) so two
    concurrent callbacks carrying the same payment can never both
    claim it and approve two orders, whatever status the holder
    is in. Re-claiming the same txn for the same order is a no-op
    success (callback retry). With only_if_empty, an order that
    already recorded a different txn keeps it. Caller commits on
    success. Returns True when this order holds the txn.

    A plain 'gateway:<id>' order and a split 'split:gateway:<id>'
    order draw on the same gateway transaction space, so the
    claim checks both spellings: one payment can never approve
    one of each."""
    txn = str(txn or "")
    if not txn:
        return False
    base = split_base_method(order["payment_method"])
    sql = (
        "UPDATE sales_orders SET gateway_txn=? WHERE id=? AND "
        "NOT EXISTS (SELECT 1 FROM sales_orders other "
        "WHERE other.id<>sales_orders.id AND other.owner=? AND "
        "other.payment_method IN (?,?) AND other.gateway_txn=?)")
    params = [txn, order["id"], order["owner"],
              base, "split:" + base, txn]
    if only_if_empty:
        sql += " AND (gateway_txn='' OR gateway_txn=?)"
        params.append(txn)
    try:
        claim = conn.execute(sql, params)
    except sqlite3.IntegrityError:
        # Lost a race against the unique index: the other order
        # holds this payment.
        conn.rollback()
        return False
    return claim.rowcount > 0


def post_trust_purchase(app, conn, order):
    """Post an anonymized approved purchase once (claim first)."""
    if order is None or order["status"] != "approved":
        return False
    settings = settings_for(app, conn, order["owner"]) or {}
    trust = trust_channel(settings)
    if not trust.get("enabled") or not trust.get(
            "post_purchases") or not settings.get("token"):
        return False
    try:
        claim = conn.execute(
            "UPDATE sales_orders SET trust_posted_at=? WHERE id=? "
            "AND trust_posted_at IS NULL",
            (app.now(), order["id"]))
    except Exception:
        return False
    if claim.rowcount == 0:
        return False
    conn.commit()
    bot = DnsSalesBot(app, order["owner"],
                      transport=app.telegram_transport())
    if bot.notify_trust_purchase(conn, settings,
                                 settings["token"], order):
        return True
    conn.execute(
        "UPDATE sales_orders SET trust_posted_at=NULL WHERE id=?",
        (order["id"],))
    conn.commit()
    return False


def _emit_order_paid(conn, order_id, now):
    order = get_order(conn, order_id)
    if order is not None:
        master.emit_webhook_event(conn, "order.paid", {
            "order": master._rest_order_json(
                order, {"master": True})}, now=now)


def claim_order_delivery(conn, order_id, now, redeliver=False):
    """Atomically claim the buyer delivery of an approved order.

    Returns the claim timestamp, or None when another path
    already claimed/delivered it. The conditional UPDATE is
    the claim: concurrent approves (panel + bot + callback +
    auto-receipt) may all hold the delivery text, but only
    the claim winner may send it. Caller commits the claim
    BEFORE sending; on send failure release_order_delivery
    frees exactly this claim. ``redeliver`` is the explicit
    admin resend: it CAS-claims over the previous
    delivered_at value, so two concurrent redeliveries still
    send once."""
    now = int(now)
    if not redeliver:
        cur = conn.execute(
            "UPDATE sales_orders SET delivered_at=?,"
            "delivery_error='' WHERE id=? "
            "AND status='approved' AND delivered_at IS NULL",
            (now, order_id))
        return now if cur.rowcount else None
    row = conn.execute(
        "SELECT delivered_at FROM sales_orders WHERE id=? "
        "AND status='approved'", (order_id,)).fetchone()
    if row is None:
        return None
    previous = row[0]
    if previous is not None and int(previous) > now:
        # A claim stamped ahead of now is a redelivery still
        # in flight (see below), not a completed delivery.
        return None
    # Stamp the claim strictly past the previous value so a
    # concurrent redeliver reading after this claim commits
    # sees an in-flight claim instead of CAS-claiming over it
    # and sending a second copy in the same second.
    claim_at = now + 1 if previous is None else max(
        now + 1, int(previous) + 1)
    if previous is None:
        cur = conn.execute(
            "UPDATE sales_orders SET delivered_at=?,"
            "delivery_error='' WHERE id=? "
            "AND status='approved' AND delivered_at IS NULL",
            (claim_at, order_id))
    else:
        cur = conn.execute(
            "UPDATE sales_orders SET delivered_at=?,"
            "delivery_error='' WHERE id=? "
            "AND status='approved' AND delivered_at=?",
            (claim_at, order_id, previous))
    return claim_at if cur.rowcount else None


def release_order_delivery(conn, order_id, claim_at, error=""):
    """Free a delivery claim after a failed send (only the
    exact claim this path took; a newer claim is untouched)."""
    conn.execute(
        "UPDATE sales_orders SET delivered_at=NULL,"
        "delivery_error=? WHERE id=? AND delivered_at=?",
        (str(error or "")[:300], order_id, int(claim_at)))


def approve_order(app, conn, order_id, decided_by, lang="fa",
                  now=None):
    order, delivery, _already = approve_order_ex(
        app, conn, order_id, decided_by, lang=lang, now=now)
    return order, delivery


def approve_order_ex(app, conn, order_id, decided_by, lang="fa",
                     now=None):
    """Approve + provision atomically.

    Returns (order, delivery_text, already_approved).
    Idempotent: approving an already-approved order returns
    its delivery text again without provisioning twice, with
    already_approved=True so the caller can say so honestly
    instead of claiming a fresh approval/delivery -- the
    delivery itself still needs claim_order_delivery before
    sending. Caller commits."""
    now = int(now or app.now())
    order = get_order(conn, order_id)
    if order is None:
        raise ProvisionError("سفارش پیدا نشد.")
    if order["status"] == "approved":
        return order, _redelivery_text(app, conn, order, lang), True
    if order["status"] not in ("pending", "awaiting_payment"):
        raise ProvisionError("این سفارش در انتظار تأیید نیست.")
    if order["status"] == "awaiting_payment":
        # Round 86 (defense in depth): a legacy/imported
        # awaiting_payment order settles exactly like a
        # pending one. Normalize atomically first so every
        # conditional UPDATE below keeps its pending claim;
        # losing this race just means a concurrent settler
        # normalized it, and the decided_by claim decides.
        conn.execute(
            "UPDATE sales_orders SET status='pending' "
            "WHERE id=? AND status='awaiting_payment'",
            (order_id,))
        order = get_order(conn, order_id)
        if order is None:
            raise ProvisionError("سفارش پیدا نشد.")
        if order["status"] == "approved":
            return order, _redelivery_text(
                app, conn, order, lang), True
        if order["status"] != "pending":
            raise ProvisionError(
                "این سفارش در انتظار تأیید نیست.")
    claim = conn.execute(
        "UPDATE sales_orders SET decided_by=? WHERE id=? AND "
        "status='pending' AND (decided_by='' OR decided_by IS NULL)",
        (decided_by, order_id))
    if claim.rowcount == 0:
        # Lost the race: the winner's transaction has landed
        # by the time this UPDATE unblocks. An approved order
        # is "already approved", never a false in-progress
        # error; only a still-pending claimed row is that.
        fresh = get_order(conn, order_id)
        if fresh is not None and fresh["status"] == "approved":
            return fresh, _redelivery_text(
                app, conn, fresh, lang), True
        raise ProvisionError("این سفارش در حال تأیید است.")
    offer = None
    snap = order["offer_snapshot"] if "offer_snapshot" in \
        order.keys() else ""
    if snap:
        try:
            offer = json.loads(snap)
        except ValueError:
            offer = None
    if offer is None:
        row = get_offer(conn, order["offer_id"])
        offer = dict(row) if row is not None else None
    if offer is None:
        conn.execute(
            "UPDATE sales_orders SET decided_by='' WHERE id=? AND "
            "status='pending'", (order_id,))
        raise ProvisionError("این پلن دیگر وجود ندارد.")
    owner = order["owner"]
    try:
        approved, delivery = _approve_claimed(
            app, conn, order, offer, owner, decided_by, lang, now)
        return approved, delivery, False
    except Exception:
        conn.execute(
            "UPDATE sales_orders SET decided_by='' WHERE id=? AND "
            "status='pending'", (order_id,))
        raise


def _approve_claimed(app, conn, order, offer, owner, decided_by,
                     lang, now):
    order_id = order["id"]
    if order["kind"] == "wallet":
        conn.execute(
            "UPDATE sales_orders SET status='approved',"
            "wallet_reserved=0,"
            "decided_by=?,decided_at=?,updated_at=? WHERE id=? "
            "AND status='pending'",
            (decided_by, now, now, order_id))
        balance = wallet_move(
            conn, owner, order["telegram_user_id"],
            int(order["price"] or 0), "charge", order_id, now=now)
        text = ("✅ کیف پول شما شارژ شد.\nمبلغ: %s\nموجودی: %s"
                % (fmt_price(order["price"], lang),
                   fmt_price(balance, lang)) if lang == "fa" else
                "✅ Wallet charged.\nAmount: %s\nBalance: %s"
                % (fmt_price(order["price"], lang),
                   fmt_price(balance, lang)))
        _emit_order_paid(conn, order_id, now)
        return get_order(conn, order_id), text
    if order["kind"] == "panel_wallet":
        if owner != MAIN or not order["renew_reseller_id"]:
            raise ProvisionError("شارژ کیف پول پنل فقط در ربات اصلی است.")
        reseller = master.get_reseller(
            conn, order["renew_reseller_id"])
        if reseller is None:
            raise ProvisionError("پنل پیدا نشد.")
        _w = master.get_reseller_wallet(conn, reseller["id"])
        if _w is not None and _w["billing_mode"] == "manual":
            raise ProvisionError(
                "این پنل دستی است و کیف پول ندارد؛ برای تمدید "
                "محصول دستی بخرید.")
        conn.execute(
            "UPDATE sales_orders SET status='approved',"
            "wallet_reserved=0,"
            "provisioned_reseller_id=?,decided_by=?,decided_at=?,"
            "updated_at=? WHERE id=? AND status='pending'",
            (reseller["id"], decided_by, now, now, order_id))
        try:
            wallet, _credited = master.credit_reseller_wallet(
                conn, reseller["id"], int(order["price"] or 0),
                kind="charge", order_id=order_id, now=now)
        except ValueError as exc:
            raise ProvisionError(str(exc))
        text = (("✅ کیف پول پنل شما شارژ شد.\nمبلغ: %s\n"
                 "موجودی کیف پول پنل: %s تومان"
                 % (fmt_price(order["price"], lang),
                    esc(master.fmt_micro(
                        wallet["balance_micro"]))))
                if lang == "fa" else
                ("✅ Panel wallet charged.\nAmount: %s\n"
                 "Panel wallet balance: %s Toman"
                 % (fmt_price(order["price"], lang),
                    esc(master.fmt_micro(
                        wallet["balance_micro"])))))
        _emit_order_paid(conn, order_id, now)
        return get_order(conn, order_id), text
    if not kind_allowed(conn, owner, order["kind"]):
        raise ProvisionError("این محصول فعلاً برای فروش فعال نیست.")
    if order["kind"] == "reseller":
        if owner != MAIN:
            raise ProvisionError("فروش پنل فقط در ربات اصلی است.")
        if panel_sales_cap_blocks(
                conn, order["telegram_user_id"],
                order["renew_reseller_id"]):
            raise ProvisionError("سقف فروش پنل تکمیل شده است.")
        reseller, username, password = provision_reseller(
            app, conn, offer, order["telegram_user_id"],
            order["telegram_username"],
            renew_reseller_id=order["renew_reseller_id"], now=now,
            order_id=order_id)
        conn.execute(
            "UPDATE sales_orders SET status='approved',"
            "wallet_reserved=0,"
            "provisioned_reseller_id=?,decided_by=?,decided_at=?,"
            "updated_at=? WHERE id=? AND status='pending'",
            (reseller["id"], decided_by, now, now, order_id))
        # A paid PAYG panel order becomes wallet balance
        # (idempotent by order id). A manual (دستی) order's fixed
        # price bought term+caps — no wallet credit.
        if offer_billing_mode(offer) != "manual" and \
                int(order["price"] or 0) > 0:
            try:
                master.credit_reseller_wallet(
                    conn, reseller["id"], int(order["price"]),
                    kind="charge", order_id=order_id, now=now)
            except ValueError as exc:
                raise ProvisionError(str(exc))
        text = reseller_delivery_text(app, conn, reseller, username,
                                      password, lang)
    else:
        user = provision_dns(
            app, conn, owner, offer, order["telegram_user_id"],
            order["telegram_username"],
            renew_user_id=order["renew_user_id"], now=now)
        conn.execute(
            "UPDATE sales_orders SET status='approved',"
            "wallet_reserved=0,"
            "provisioned_user_id=?,decided_by=?,decided_at=?,"
            "updated_at=? WHERE id=? AND status='pending'",
            (user["id"], decided_by, now, now, order_id))
        text = dns_delivery_text(app, conn, user, owner, lang)
    invite = ""
    try:
        invite = json.loads(order["offer_snapshot"] or "{}").get("invite_code", "")
    except ValueError:
        invite = ""
    if invite:
        conn.execute(
            "UPDATE sales_invite_codes SET used_count=used_count+1 "
            "WHERE code=?", (invite,))
    if order["discount_code"] and not (
            "discount_reserved" in order.keys()
            and order["discount_reserved"]):
        # Legacy order created before reservations: count its use
        # now. A reserved order already counted at creation, so
        # approving it must not count twice.
        conn.execute(
            "UPDATE sales_discounts SET used_count=used_count+1 "
            "WHERE owner=? AND code=?",
            (owner, order["discount_code"]))
    apply_referral_commission(app, conn, get_order(conn, order_id))
    cashback = apply_cashback(app, conn, get_order(conn, order_id))
    if cashback:
        text += "\n🎁 کش‌بک %s به کیف پول شما اضافه شد." % \
            fmt_price(cashback, lang)
    _emit_order_paid(conn, order_id, now)
    return get_order(conn, order_id), text


def _redelivery_text(app, conn, order, lang):
    if order["kind"] == "wallet":
        balance = wallet_balance(
            conn, order["owner"], order["telegram_user_id"])
        return ("✅ کیف پول شما شارژ شد.\nمبلغ: %s\nموجودی: %s"
                % (fmt_price(order["price"], lang),
                   fmt_price(balance, lang)) if lang == "fa"
                else "✅ Wallet charged.\nAmount: %s\n"
                "Balance: %s" % (fmt_price(order["price"], lang),
                                 fmt_price(balance, lang)))
    if order["kind"] == "panel_wallet" and \
            order["provisioned_reseller_id"]:
        wallet = master.get_reseller_wallet(
            conn, order["provisioned_reseller_id"])
        if wallet:
            return ("✅ کیف پول پنل شما شارژ شد.\n"
                    "موجودی کیف پول پنل: %s تومان"
                    % esc(master.fmt_micro(
                        wallet["balance_micro"])))
    if order["kind"] == "reseller" and \
            order["provisioned_reseller_id"]:
        reseller = master.get_reseller(
            conn, order["provisioned_reseller_id"])
        if reseller:
            return reseller_delivery_text(
                app, conn, reseller, reseller["username"], None, lang)
    if order["provisioned_user_id"]:
        user = master.get_node_user(conn,
                                    order["provisioned_user_id"])
        if user:
            return dns_delivery_text(app, conn, user,
                                     order["owner"], lang)
    return ""


def reject_order(conn, order_id, decided_by, reason="other",
                 now=None):
    """Reject a pending order, releasing its reservations.

    The conditional UPDATE is the claim: only the caller that moves
    pending -> rejected releases the reserved discount use and
    refunds the held wallet share, each exactly once (a second
    reject finds no pending order and refunds nothing). Caller
    commits.
    """
    now = int(now or time.time())
    if reason not in REJECT_REASONS:
        reason = "other"
    order = get_order(conn, order_id)
    cur = conn.execute(
        "UPDATE sales_orders SET status='rejected',reject_reason=?,"
        "decided_by=?,decided_at=?,updated_at=?,discount_reserved=0,"
        "wallet_reserved=0 "
        "WHERE id=? AND status IN ('pending','awaiting_payment')",
        (reason, decided_by, now, now, order_id))
    if cur.rowcount and order is not None:
        if order["discount_code"] and \
                "discount_reserved" in order.keys() and \
                order["discount_reserved"]:
            _release_discount(conn, order["owner"],
                              order["discount_code"])
        _refund_wallet_share(conn, order, now)
    return cur.rowcount > 0


def resubmit_receipt(conn, order_id, telegram_user_id,
                     receipt_file_id="", receipt_kind="",
                     receipt_text="", now=None):
    """Buyer sends a new receipt for a rejected order -> pending.

    The auto-approve timer restarts from this receipt
    (receipt_submitted_at=now), and the discount use released on
    reject is reserved again atomically; if the code has since
    filled up or expired, the resubmit fails and the order stays
    rejected. A split order's wallet share (refunded on reject)
    is deducted and held again the same way; if the balance no
    longer covers it, the resubmit fails and nothing is held.
    Caller commits.
    """
    now = int(now or time.time())
    # One write lock for the dedupe check + claim below: two
    # rejected orders resubmitting the same receipt photo/text
    # concurrently both passed the unlocked check and both went
    # pending on one transfer. Caller commits/rolls back.
    if not conn.in_transaction:
        conn.execute("BEGIN IMMEDIATE")
    else:
        # Upgrade a deferred transaction to the write lock
        # before reading, so the checks see committed state.
        conn.execute(
            "UPDATE sales_orders SET updated_at=updated_at "
            "WHERE id=?", (order_id,))
    order = get_order(conn, order_id)
    if order is None or \
            str(order["telegram_user_id"]) != str(telegram_user_id) \
            or order["status"] != "rejected" \
            or int(order["receipt_resubmits"] or 0) >= 3:
        return False
    # A receipt can only replace a card-to-card payment: a
    # rejected/expired gateway or wallet order must never be
    # turned into a manually approvable receipt order.
    if split_base_method(order["payment_method"]) != "card":
        return False
    # Round 82: a rejected order freed its stock slot; if the
    # plan has since filled, resubmitting must not oversell it
    # (renewals of an existing subscription are exempt).
    _renew = ("renew_user_id" in order.keys() and
              order["renew_user_id"]) or (
              "renew_reseller_id" in order.keys() and
              order["renew_reseller_id"])
    if not _renew and order["kind"] in ("dns", "reseller"):
        _offer = get_offer(conn, order["offer_id"])
        if _offer is not None:
            _stock = int(_offer["stock_limit"] or 0) \
                if "stock_limit" in _offer.keys() else 0
            if _stock and offer_sold_count(
                    conn, _offer["id"]) >= _stock:
                return False
    if (receipt_file_id or receipt_text) and receipt_in_use(
            conn, order["owner"], receipt_file_id,
            exclude_order_id=order_id,
            receipt_text=receipt_text):
        return False
    cur = conn.execute(
        "UPDATE sales_orders SET status='pending',receipt_file_id=?,"
        "receipt_kind=?,receipt_text=?,receipt_text_hash=?,"
        "reject_reason='',"
        "receipt_resubmits=receipt_resubmits+1,decided_by='',"
        "decided_at=NULL,receipt_submitted_at=?,updated_at=? "
        "WHERE id=? AND telegram_user_id=? AND status='rejected' "
        "AND receipt_resubmits < 3",
        (receipt_file_id, receipt_kind, (receipt_text or "")[:2000],
         master.receipt_text_hash((receipt_text or "")[:2000]),
         now, now, order_id, str(telegram_user_id)))
    if not cur.rowcount:
        return False

    def undo():
        # Undo the claim above; the order stays rejected and
        # no reservation is held.
        conn.execute(
            "UPDATE sales_orders SET status='rejected',"
            "receipt_file_id=?,receipt_kind=?,receipt_text=?,"
            "receipt_text_hash=?,"
            "reject_reason=?,decided_by=?,decided_at=?,"
            "receipt_submitted_at=?,"
            "receipt_resubmits=receipt_resubmits-1,"
            "discount_reserved=0,wallet_reserved=0,updated_at=? "
            "WHERE id=? AND status='pending'",
            (order["receipt_file_id"], order["receipt_kind"],
             order["receipt_text"],
             order["receipt_text_hash"]
             if "receipt_text_hash" in order.keys() else
             master.receipt_text_hash(order["receipt_text"]),
             order["reject_reason"],
             order["decided_by"], order["decided_at"],
             order["receipt_submitted_at"]
             if "receipt_submitted_at" in order.keys()
             else None,
             now, order_id))

    wallet_share = order_wallet_amount(order)
    if wallet_share:
        try:
            wallet_move(conn, order["owner"],
                        order["telegram_user_id"], -wallet_share,
                        "purchase", order_id, now=now)
        except ProvisionError:
            undo()
            return False
        conn.execute(
            "UPDATE sales_orders SET wallet_reserved=1 "
            "WHERE id=?", (order_id,))
    if order["discount_code"] == FIRST_BUY_CODE:
        seen = conn.execute(
            "SELECT 1 FROM sales_orders WHERE owner=? AND "
            "telegram_user_id=? AND id<>? AND status IN "
            "('pending','approved') AND kind IN "
            "('dns','reseller') LIMIT 1",
            (order["owner"], str(telegram_user_id),
             order_id)).fetchone()
        if seen:
            if wallet_share:
                wallet_move(conn, order["owner"],
                            order["telegram_user_id"],
                            wallet_share, "wallet_refund",
                            order_id, now=now)
            undo()
            return False
        conn.execute(
            "UPDATE sales_orders SET discount_reserved=1 "
            "WHERE id=?", (order_id,))
    elif order["discount_code"]:
        try:
            _reserve_discount(conn, order["owner"],
                              order["discount_code"], now)
        except ProvisionError:
            if wallet_share:
                wallet_move(conn, order["owner"],
                            order["telegram_user_id"],
                            wallet_share, "wallet_refund",
                            order_id, now=now)
            undo()
            return False
        conn.execute(
            "UPDATE sales_orders SET discount_reserved=1 "
            "WHERE id=?", (order_id,))
    return True


def owner_stats(conn, owner):
    row = conn.execute(
        "SELECT COUNT(*) AS orders, "
        "SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END) "
        "AS pending, "
        "SUM(CASE WHEN status='approved' THEN price ELSE 0 END) "
        "AS revenue, "
        "SUM(CASE WHEN status='approved' THEN 1 ELSE 0 END) "
        "AS approved FROM sales_orders WHERE owner=?",
        (owner,)).fetchone()
    split = {}
    for kind in ("dns", "reseller"):
        r = conn.execute(
            "SELECT COUNT(*) AS n, SUM(CASE WHEN "
            "status='approved' THEN price ELSE 0 END) AS rev "
            "FROM sales_orders WHERE owner=? AND kind=? AND "
            "status='approved'", (owner, kind)).fetchone()
        split[kind] = {"approved": r["n"] or 0,
                       "revenue": r["rev"] or 0}
    return {"orders": row["orders"] or 0,
            "pending": row["pending"] or 0,
            "revenue": row["revenue"] or 0,
            "approved": row["approved"] or 0,
            "dns": split["dns"], "panel": split["reseller"]}


# ---------------------------------------------------------------------------
# Telegram bot engine (one instance per scope)
# ---------------------------------------------------------------------------

def btn(text, data):
    return {"text": text, "callback_data": data}


def kb(*rows):
    return {"inline_keyboard": [list(r) for r in rows if r]}


T = {
    "buy": ("🛒 خرید", "🛒 Buy"),
    "buy_dns": ("🎮 خرید اشتراک DNS", "🎮 Buy DNS subscription"),
    "buy_reseller": ("👑 خرید پنل", "👑 Buy panel"),
    "trial": ("🎁 تست رایگان", "🎁 Free trial"),
    "my_subs": ("📦 اشتراک‌های من", "📦 My subscriptions"),
    "renew": ("🔁 تمدید", "🔁 Renew"),
    "orders": ("🧾 سفارش‌های من", "🧾 My orders"),
    "faq": ("❓ سؤالات متداول", "❓ FAQ"),
    "support": ("💬 پشتیبانی", "💬 Support"),
    "rules": ("📜 قوانین", "📜 Rules"),
    "accept": ("✅ قوانین را قبول دارم", "✅ I accept the rules"),
    "back": ("⬅️ بازگشت", "⬅️ Back"),
    "menu": ("🏠 منوی اصلی", "🏠 Main menu"),
    "cancel": ("✖️ لغو", "✖️ Cancel"),
    "admin": ("🛠 مدیریت فروش", "🛠 Sales admin"),
    "pending_orders": ("🧾 سفارش‌های در انتظار", "🧾 Pending orders"),
    "stats": ("📊 آمار فروش", "📊 Sales stats"),
    "approve": ("✅ تأیید و تحویل", "✅ Approve & deliver"),
    "reject": ("❌ رد رسید", "❌ Reject receipt"),
    "resend_receipt": ("🧾 ارسال رسید جدید", "🧾 Send a new receipt"),
    "pay_now": ("💳 پرداخت کارت‌به‌کارت", "💳 Card-to-card payment"),
    "wallet": ("👛 کیف پول", "👛 Wallet"),
    "charge": ("➕ شارژ کیف پول", "➕ Charge wallet"),
    "referral": ("👥 زیرمجموعه‌گیری", "👥 Referral"),
    "discount": ("🏷 کد تخفیف", "🏷 Discount code"),
    "pay_wallet": ("👛 پرداخت از کیف پول", "👛 Pay from wallet"),
    "pay_card": ("💳 کارت‌به‌کارت", "💳 Card-to-card"),
    "ticket": ("🎫 تیکت پشتیبانی", "🎫 Support ticket"),
    "education": ("📚 آموزش", "📚 Guides"),
}


def tr(lang, key):
    fa, en = T[key]
    return fa if lang == "fa" else en



def _localize_education(items, defaults_fa, defaults_en, lang):
    """Known built-in guides follow the buyer language even
    after the list was materialised by a first edit in the
    web panel (which may be in the other language); seller
    guides pass through untouched."""
    target = defaults_fa if lang == "fa" else defaults_en
    mapping = {}
    for source in (defaults_fa, defaults_en):
        for item, localized in zip(source, target):
            mapping[(item["title"], item["body"])] = localized
    return [dict(mapping.get((item.get("title"),
                               item.get("body")), item))
            for item in items]

def _utf16_len(text):
    """Length in UTF-16 code units (Telegram's counting):
    astral characters (most emoji) count as two."""
    return sum(2 if ord(ch) > 0xFFFF else 1 for ch in text)


def _telegram_chunks(text, limit=4000):
    """Split an over-long buyer text into Telegram-sized chunks.

    Telegram caps a message at 4096 characters counted in
    UTF-16 code units after HTML entities are parsed, so a
    3000-emoji text (6000 units) or an ``&amp;``-heavy text
    must be measured by visible length, not ``len(text)``.
    Long welcome/rules/FAQ/custom texts (stored up to 8000
    chars) used to exceed the cap and the whole screen --
    including its buttons -- was rejected.

    Splitting is line-aware, never cuts an entity or a tag,
    and closes/reopens open markup (<b>, <a href=…>, …) at
    chunk boundaries so every chunk is valid Telegram HTML.
    """
    text = text or ""
    limit = max(2, int(limit))
    tokens = []
    for match in re.finditer(
            r"</?[a-zA-Z][^>]*>"
            r"|&(?:#\d+|#[xX][0-9a-fA-F]+|[a-zA-Z][a-zA-Z0-9]+);"
            r"|[^<&]+|.", text, re.DOTALL):
        raw = match.group(0)
        if len(raw) > 1 and raw[0] == "<" and \
                (raw[1].isalpha() or raw[1] == "/"):
            name = re.match(r"</?([a-zA-Z][a-zA-Z0-9-]*)",
                            raw).group(1).lower()
            kind = "close" if raw.startswith("</") else \
                "void" if raw.endswith("/>") else "open"
            tokens.append((kind, raw, 0, name))
        elif len(raw) > 2 and raw[0] == "&" and raw.endswith(";"):
            tokens.append(("entity", raw,
                           _utf16_len(html.unescape(raw)), ""))
        else:
            tokens.append(("text", raw, _utf16_len(raw), ""))
    if sum(token[2] for token in tokens) <= 4096:
        return [text]

    chunks = []
    current = []          # raw parts of the chunk being built
    current_len = 0       # its visible UTF-16 length
    stack = []            # (name, raw) open tags at its end
    line = []             # tokens of the line being accumulated
    line_len = 0
    line_stack = []       # open tags at the end of that line

    def closers(open_stack):
        return "".join("</%s>" % name
                       for name, _raw in reversed(open_stack))

    def reopeners(open_stack):
        return "".join(raw for _name, raw in open_stack)

    def flush():
        nonlocal current, current_len
        if not current:
            return
        chunks.append("".join(current) + closers(stack))
        current = [reopeners(stack)] if stack else []
        current_len = 0

    def hard_split_line():
        """A single line longer than the limit: fill chunks
        with it, cutting only between code points (never
        inside an entity/tag, and not inside a grapheme
        cluster when that can be avoided)."""
        nonlocal current, current_len, stack
        if current:
            flush()
        piece = []
        piece_len = 0
        piece_stack = list(stack)
        prefix = reopeners(piece_stack)

        def finish_piece():
            nonlocal piece, piece_len, prefix
            chunks.append(prefix + "".join(piece)
                          + closers(piece_stack))
            piece = []
            piece_len = 0
            prefix = reopeners(piece_stack)

        glue = ("\u0300-\u036f\u200c\u200d\u20d0-\u20ff"
                "\ufe00-\ufe0f\U0001f3fb-\U0001f3ff")
        for kind, raw, visible, name in line:
            if kind == "text":
                rest = raw
                while rest:
                    room = limit - piece_len
                    if room <= 0:
                        finish_piece()
                        continue
                    take, used = "", 0
                    for ch in rest:
                        width = 2 if ord(ch) > 0xFFFF else 1
                        if used + width > room:
                            break
                        take += ch
                        used += width
                    if not take:
                        finish_piece()
                        continue
                    # Keep combining marks / ZWJ sequences /
                    # variation selectors with their base.
                    while len(take) > 1 and len(take) < len(rest) \
                            and (re.match("[%s]" % glue,
                                          rest[len(take)])
                                 or take[-1] in "\u200c\u200d"):
                        take = take[:-1]
                    piece.append(take)
                    piece_len += _utf16_len(take)
                    rest = rest[len(take):]
                    if rest:
                        finish_piece()
            elif kind == "entity":
                if piece and piece_len + visible > limit:
                    finish_piece()
                piece.append(raw)
                piece_len += visible
            elif kind == "open":
                piece_stack.append((name, raw))
                piece.append(raw)
            elif kind == "close":
                for idx in range(len(piece_stack) - 1, -1, -1):
                    if piece_stack[idx][0] == name:
                        del piece_stack[idx:]
                        break
                piece.append(raw)
            else:  # void
                piece.append(raw)
        # The last piece stays open: following lines may join it.
        current = ([prefix] if prefix else []) + piece
        current_len = piece_len
        stack = piece_stack

    def complete_line():
        nonlocal current_len, stack, line, line_len, line_stack
        if line_len > limit:
            hard_split_line()
        else:
            separator = 1 if current else 0
            if current and \
                    current_len + separator + line_len > limit:
                flush()
                separator = 0
            if separator:
                current.append("\n")
            current.extend(raw for _k, raw, _v, _n in line)
            current_len += separator + line_len
            stack = line_stack
        line = []
        line_len = 0
        line_stack = list(stack)

    for kind, raw, visible, name in tokens:
        if kind == "text" and "\n" in raw:
            segments = raw.split("\n")
            for index, segment in enumerate(segments):
                if index:
                    complete_line()
                if segment:
                    line.append(("text", segment,
                                 _utf16_len(segment), ""))
                    line_len += _utf16_len(segment)
            continue
        if kind == "open":
            line_stack.append((name, raw))
        elif kind == "close":
            for idx in range(len(line_stack) - 1, -1, -1):
                if line_stack[idx][0] == name:
                    del line_stack[idx:]
                    break
            else:
                continue  # unmatched close: invalid HTML, drop
        line.append((kind, raw, visible, name))
        line_len += visible
    complete_line()
    if current:
        chunks.append("".join(current) + closers(stack))
    return chunks or [""]


class DnsSalesBot:
    """Sales bot for one scope ('main' or a reseller id)."""

    def __init__(self, app, scope, transport=None):
        self.app = app
        self.scope = scope
        self.transport = transport

    # -- plumbing ------------------------------------------------------
    # 8s, not 15: a bot update often writes before it sends, so
    # the send runs inside the write transaction; a hung
    # Telegram call must stay inside the panel's 10s
    # busy_timeout or every concurrent writer (admin login,
    # heartbeat, miniapp) 503s as "panel busy" behind one
    # buyer message.
    def api(self, token, method, payload, timeout=8):
        return master.telegram_api_call(
            token, method, payload, timeout=timeout,
            transport=self.transport)

    @staticmethod
    def _effect_rejected(exc):
        """True only for Telegram explicitly refusing the
        message effect. A timeout/429/network failure is not
        proof the message was not sent: resending it without
        the effect would duplicate it (and double the lock
        time), so those propagate instead of falling back."""
        description = str(getattr(exc, "description", "") or "")
        if not description:
            return False
        code = int(getattr(exc, "error_code", 0) or 0)
        if code not in (0, 400):
            return False
        text = description.lower()
        return "effect" in text

    def send(self, token, chat_id, text, markup=None,
             effect_id=""):
        chunks = _telegram_chunks(scrub_buyer_text(text))
        if len(chunks) > 1:
            result = None
            for index, chunk in enumerate(chunks):
                result = self.send(
                    token, chat_id, chunk,
                    markup if index == len(chunks) - 1 else None,
                    effect_id if index == 0 else "")
            return result
        # Buyer-copy scrubber on every outgoing message (and
        # button label): seller custom texts and broadcasts
        # ride this path, exactly like the server panel.
        payload = {"chat_id": chat_id,
                   "text": chunks[0],
                   "parse_mode": "HTML"}
        if markup is not None:
            payload["reply_markup"] = _scrub_markup(markup)
        if effect_id and effect_id in MESSAGE_EFFECT_IDS:
            payload["message_effect_id"] = effect_id
            try:
                # Short first attempt: effect + fallback must
                # stay inside the same ~8s budget as a plain
                # send, never 8+8s holding the write lock.
                return self.api(token, "sendMessage", payload,
                                timeout=3)
            except RuntimeError as exc:
                if not self._effect_rejected(exc):
                    raise
                # Fallback: the same message without the
                # effect (Premium-only effect, old client,
                # effect rejected). Never lose the message.
                payload.pop("message_effect_id", None)
                return self.api(token, "sendMessage", payload,
                                timeout=4)
        return self.api(token, "sendMessage", payload)

    def _strip_keyboard(self, token, chat_id, message_id):
        """Remove a stale page's buttons (best effort, short
        timeout so it cannot stretch the write lock)."""
        if not message_id:
            return
        try:
            self.api(token, "editMessageReplyMarkup", {
                "chat_id": chat_id, "message_id": message_id,
                "reply_markup": {"inline_keyboard": []}},
                timeout=2)
        except RuntimeError:
            pass

    def present(self, token, chat_id, text, markup=None,
                message_id=None, effect_id="",
                force_edit=False):
        # A message effect only exists on a freshly sent
        # message; editing cannot add one. With an effect
        # configured for the section, the screen is sent as a
        # new message so the effect actually plays -- except
        # when the caller forces the edit (switching between
        # the two menu sections always edits the same
        # message, effect or not). The old page must not stay
        # behind with live buttons: its keyboard is stripped
        # once the new screen is out, so a stale tap cannot
        # restart/clear the flow the new screen started.
        # Visible UTF-16 length, not len(text): an emoji-heavy
        # screen under 4096 Python chars can still exceed
        # Telegram's cap and fail the edit outright.
        if len(_telegram_chunks(scrub_buyer_text(text))) > 1:
            result = self.send(token, chat_id, text, markup,
                               effect_id=effect_id)
            if message_id:
                self._strip_keyboard(token, chat_id, message_id)
            return result
        if message_id and not (effect_id and not force_edit):
            try:
                self.api(token, "editMessageText", {
                    "chat_id": chat_id, "message_id": message_id,
                    "text": scrub_buyer_text(text),
                    "parse_mode": "HTML",
                    "reply_markup": _scrub_markup(markup) or
                    {"inline_keyboard": []}})
                return
            except RuntimeError as exc:
                if "not modified" in str(exc).lower():
                    return
                description = str(getattr(
                    exc, "description", "") or "").lower()
                if not any(marker in description for marker in (
                        "message to edit not found",
                        "message_id_invalid",
                        "message can't be edited",
                        "message can not be edited",
                        "there is no text in the message")):
                    # Timeout/429/network: the edit may have
                    # landed; sending a second copy would
                    # duplicate the screen. Propagate.
                    raise
        result = self.send(token, chat_id, text, markup,
                           effect_id=effect_id)
        if message_id:
            new_id = result.get("message_id") \
                if isinstance(result, dict) else None
            if new_id != message_id:
                self._strip_keyboard(token, chat_id, message_id)
        return result

    def _effect(self, settings, section):
        return effect_id_for(settings, section)

    def answer(self, token, callback_id, text=""):
        try:
            self.api(token, "answerCallbackQuery",
                     {"callback_query_id": callback_id,
                      "text": scrub_buyer_text(text)})
        except RuntimeError:
            pass

    # -- users / sessions ----------------------------------------------

    def report_event(self, conn, settings, token, kind, text,
                     timeout=8):
        cfg = settings.get("config") or {}
        group = cfg.get("report_group") or {}
        chat = group.get("chat") or ""
        if not chat or not token:
            return False
        payload = {"chat_id": chat, "text": text[:3900],
                   "parse_mode": "HTML"}
        topic = (group.get("topics") or {}).get(kind)
        if topic:
            payload["message_thread_id"] = int(topic)
        try:
            self.api(token, "sendMessage", payload,
                     timeout=timeout)
            return True
        except Exception:
            return False

    def antispam_blocked(self, conn, settings, user_id):
        cfg = settings.get("config") or {}
        anti = cfg.get("antispam") or {}
        limit = int(anti.get("max_messages") or 0)
        if limit <= 0 or self.is_admin(settings, user_id, conn):
            return False
        now = self.app.now()
        window = int(anti.get("window_seconds") or 60)
        try:
            conn.execute(
                "DELETE FROM sales_message_log WHERE scope=? AND "
                "created_at<?", (self.scope, now - window))
            count = conn.execute(
                "SELECT COUNT(*) AS c FROM sales_message_log "
                "WHERE scope=? AND telegram_user_id=? AND "
                "created_at>=?",
                (self.scope, str(user_id), now - window)
            ).fetchone()["c"]
            conn.execute(
                "INSERT INTO sales_message_log(scope,"
                "telegram_user_id,created_at) VALUES(?,?,?)",
                (self.scope, str(user_id), now))
            conn.commit()
        except Exception:
            conn.rollback()
            return False
        return count >= limit

    def show_reactions(self, conn, settings, token, chat_id,
                       section="", message_id=None):
        anti = (settings.get("config") or {}).get(
            "antispam") or {}
        reactions = anti.get("reactions") or {}
        if section:
            label = dict(REACTION_SECTIONS).get(section, section)
            current_emoji = reactions.get(section) or ""
            current = ("%s %s" % (
                current_emoji,
                REACTION_NAMES_FA.get(current_emoji, ""))
                if current_emoji else "خاموش")
            lines = ["😀 ری‌اکشن «%s»" % label,
                     "الان: %s" % current, "",
                     "یکی از ری‌اکشن‌ها را انتخاب کنید؛ ربات "
                     "همان را روی پیام کاربر می‌گذارد."]
            rows = []
            for idx in range(0, len(REACTION_EMOJIS), 4):
                rows.append([
                    btn(("✅ " if reactions.get(section) == e
                         else "") + e,
                        "ds:adm:reactset:%s:%d" % (section, i))
                    for i, e in enumerate(
                        REACTION_EMOJIS[idx:idx + 4], idx)])
            rows.append([btn("🚫 خاموش", "ds:adm:reactset:%s:-1"
                             % section)])
            rows.append([btn("⬅️ ری‌اکشن‌ها", "ds:adm:react")])
        else:
            lines = ["😀 ری‌اکشن‌ها",
                     "برای هر دستور/بخش یک ری‌اکشن انتخاب کنید؛ "
                     "ربات روی پیام کاربر همان ایموجی را "
                     "می‌گذارد. روی هر بخش بزنید تا ری‌اکشنش "
                     "را انتخاب کنید.", ""]
            rows = [[btn("%s  ←  %s" % (
                label, reactions.get(key) or "خاموش"),
                "ds:adm:react:" + key)]
                for key, label in REACTION_SECTIONS]
            rows.append(self._sec_back("features"))
        self.present(token, chat_id, esc("\n".join(lines)),
                     kb(*rows), message_id)

    def react(self, settings, token, chat_id, message_id, section):
        cfg = settings.get("config") or {}
        emoji = ((cfg.get("antispam") or {}).get("reactions")
                 or {}).get(section)
        emoji = str(emoji or "").replace("\ufe0f", "")
        if emoji not in REACTION_EMOJIS or not message_id:
            return
        try:
            self.api(token, "setMessageReaction", {
                "chat_id": chat_id, "message_id": message_id,
                "reaction": [{"type": "emoji", "emoji": emoji}]})
        except Exception:
            pass

    def get_user(self, conn, user_id, username=""):
        now = self.app.now()
        row = conn.execute(
            "SELECT * FROM sales_bot_users WHERE scope=? AND "
            "telegram_user_id=?",
            (self.scope, str(user_id))).fetchone()
        if row is None:
            conn.execute(
                "INSERT INTO sales_bot_users(scope,telegram_user_id,"
                "username,lang,first_seen_at,updated_at) "
                "VALUES(?,?,?,'fa',?,?)",
                (self.scope, str(user_id), username or "", now, now))
            row = conn.execute(
                "SELECT * FROM sales_bot_users WHERE scope=? AND "
                "telegram_user_id=?",
                (self.scope, str(user_id))).fetchone()
        elif username and row["username"] != username:
            conn.execute(
                "UPDATE sales_bot_users SET username=?,updated_at=? "
                "WHERE scope=? AND telegram_user_id=?",
                (username, now, self.scope, str(user_id)))
        return row

    def lang_of(self, conn, user_id, username=""):
        # The sales bot is Persian-only; any stored legacy language
        # choice is ignored.
        self.get_user(conn, user_id, username)
        return "fa"

    def set_lang(self, conn, user_id, lang):
        self.get_user(conn, user_id)
        conn.execute(
            "UPDATE sales_bot_users SET lang=?,updated_at=? WHERE "
            "scope=? AND telegram_user_id=?",
            (lang, self.app.now(), self.scope, str(user_id)))

    def rules_ok(self, conn, settings, user_id, username=""):
        row = self.get_user(conn, user_id, username)
        return bool(row["rules_accepted_at"]) and \
            row["rules_version"] == rules_version(settings)

    def accept_rules(self, conn, settings, user_id, username=""):
        self.get_user(conn, user_id, username)
        conn.execute(
            "UPDATE sales_bot_users SET rules_version=?,"
            "rules_accepted_at=?,updated_at=? WHERE scope=? AND "
            "telegram_user_id=?",
            (rules_version(settings), self.app.now(),
             self.app.now(), self.scope, str(user_id)))

    def get_session(self, conn, user_id):
        row = conn.execute(
            "SELECT * FROM sales_bot_sessions WHERE scope=? AND "
            "telegram_user_id=?",
            (self.scope, str(user_id))).fetchone()
        if row is None:
            return "", {}
        # A half-finished purchase/renew flow must not stay armed
        # forever: a receipt photo sent days later is not an order.
        if int(row["updated_at"] or 0) < self.app.now() - 86400:
            self.clear_session(conn, user_id)
            return "", {}
        try:
            data = json.loads(row["data_json"] or "{}")
        except ValueError:
            data = {}
        return row["state"], data if isinstance(data, dict) else {}

    def set_session(self, conn, user_id, state, data):
        conn.execute(
            "INSERT INTO sales_bot_sessions(scope,telegram_user_id,"
            "state,data_json,updated_at) VALUES(?,?,?,?,?) "
            "ON CONFLICT(scope,telegram_user_id) DO UPDATE SET "
            "state=excluded.state,data_json=excluded.data_json,"
            "updated_at=excluded.updated_at",
            (self.scope, str(user_id), state,
             json.dumps(data or {}), self.app.now()))

    def clear_session(self, conn, user_id):
        conn.execute(
            "DELETE FROM sales_bot_sessions WHERE scope=? AND "
            "telegram_user_id=?", (self.scope, str(user_id)))

    def claim_session(self, conn, user_id, state):
        """Atomically consume a session in ``state``; data or None.

        The conditional DELETE is the claim: two concurrent taps
        (transfer confirm, wallet purchase, bulk confirm) both
        read the session first, but only the one whose DELETE
        removes the row may move money; the other gets None.
        Caller commits with the money move, so a rollback (failed
        transfer/purchase) restores the session for a retry, and
        an expired session is never claimed.
        """
        row = conn.execute(
            "DELETE FROM sales_bot_sessions WHERE scope=? AND "
            "telegram_user_id=? AND state=? AND updated_at>=? "
            "RETURNING data_json",
            (self.scope, str(user_id), state,
             self.app.now() - 86400)).fetchone()
        if row is None:
            return None
        try:
            data = json.loads(row["data_json"] or "{}")
        except ValueError:
            data = {}
        return data if isinstance(data, dict) else {}

    def is_admin(self, settings, user_id, conn=None):
        if is_primary_admin(settings, user_id):
            return True
        if conn is not None:
            return str(user_id) in extra_admin_ids(conn, self.scope)
        return False

    def is_primary(self, settings, user_id):
        return is_primary_admin(settings, user_id)

    def is_blocked(self, conn, user_id, username=""):
        row = self.get_user(conn, user_id, username)
        if row["blocked"]:
            return True
        if self.scope != MAIN:
            return False
        exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='bot_users'").fetchone()
        if exists:
            legacy = conn.execute(
                "SELECT blocked_at FROM bot_users WHERE "
                "telegram_user_id=?", (str(user_id),)).fetchone()
            return bool(legacy and legacy["blocked_at"])
        return False

    def blocked_reply(self, token, chat_id, lang):
        self.send(token, chat_id, esc(
            "دسترسی شما به ربات محدود شده است." if lang == "fa"
            else "Your access to this bot is restricted."))

    def join_check(self, settings, token, user_id):
        """Live forced-join check: (missing, unverifiable).

        ``missing`` = Telegram positively says the buyer is not a
        member (left/kicked, or restricted with is_member=false).
        ``unverifiable`` = [(channel, reason_fa, reason_en)] when
        the check itself failed (channel not found, bot not admin,
        API error): that is the shop's misconfiguration, never the
        buyer's fault, so it must not dead-end them.
        """
        channels = (settings.get("config") or {}).get(
            "join_channels") or []
        missing = []
        unverifiable = []
        for channel in channels:
            try:
                member = self.api(token, "getChatMember", {
                    "chat_id": channel["chat"],
                    "user_id": int(user_id)})
            except Exception as exc:
                unverifiable.append(
                    (channel,) + _join_error_reason(exc))
                continue
            status = str((member or {}).get("status") or "") \
                .strip().lower()
            joined = status in ("creator", "administrator",
                                "member") or (
                status == "restricted"
                and (member or {}).get("is_member") is not False)
            if not joined:
                missing.append(channel)
        return missing, unverifiable

    def join_missing(self, settings, token, user_id):
        """Channels the buyer positively has not joined yet."""
        return self.join_check(settings, token, user_id)[0]

    def join_gate(self, conn, settings, token, chat_id, lang,
                  user_id, message_id=None):
        """True when the buyer may purchase (joined or no gate).

        An unverifiable channel (bot not admin, wrong id, API
        down) never locks the buyer out: they get the plain
        reason and may continue; the panel validation is where
        the misconfiguration gets fixed."""
        if self.is_admin(settings, user_id, conn):
            return True
        missing, unverifiable = self.join_check(
            settings, token, user_id)
        if missing:
            rows = []
            for channel in missing:
                if channel.get("link"):
                    rows.append([{"text": "📢 " + channel["title"],
                                  "url": channel["link"]}])
            rows.append([btn("✅ عضو شدم" if lang == "fa"
                             else "✅ I joined", "ds:joincheck")])
            rows.append([btn(tr(lang, "menu"), "ds:menu")])
            self.present(token, chat_id, esc(
                "برای خرید، اول در کانال‌های زیر عضو شوید و بعد "
                "«عضو شدم» را بزنید:" if lang == "fa" else
                "To buy, first join the channels below, then tap "
                "“I joined”:"),
                {"inline_keyboard": rows}, message_id)
            return False
        if unverifiable:
            reasons = []
            for channel, reason_fa, reason_en in unverifiable:
                reasons.append("«%s»: %s" % (
                    channel.get("title") or channel.get("chat"),
                    reason_fa if lang == "fa" else reason_en))
            # Separate notice, then let the caller's screen
            # proceed: no dead-end, no button loop back into the
            # same gate.
            self.send(token, chat_id, esc(
                ("بررسی عضویت کانال فعلاً ممکن نیست و این تقصیر "
                 "شما نیست؛ خرید شما قفل نمی‌شود.\n" + "\n".join(
                     reasons) + "\n"
                 "اگر مشکلی بود به پشتیبانی پیام دهید.")
                if lang == "fa" else
                ("Channel membership cannot be verified right now "
                 "and that is not your fault; your purchase is "
                 "not blocked.\n" + "\n".join(reasons))))
        return True

    # -- screens ---------------------------------------------------------
    def show_rules(self, conn, settings, token, chat_id, lang,
                   message_id=None):
        text = "%s\n\n%s" % (esc(welcome_text(settings, lang)),
                             esc(rules_text(settings, lang)))
        markup = kb([btn(tr(lang, "accept"), "ds:rules:accept")])
        self.present(token, chat_id, text, markup, message_id)

    def menu_section(self, conn, section="dns"):
        """The section a menu may show for this bot.

        Master (both sell modes): dns default, panel one tap
        away. Sell-mode dns / reseller bot: dns only, no panel
        section and no switch button. Sell-mode panel: panel
        only."""
        if self.scope != MAIN:
            return "dns"
        mode = sell_mode_for(conn, self.scope)
        if mode == "dns":
            return "dns"
        if mode == "panel":
            return "panel"
        return "panel" if section == "panel" else "dns"

    def menu_markup(self, conn, settings, lang, user_id,
                    section="dns"):
        section = self.menu_section(conn, section)
        cfg = settings.get("config") or {}
        layout = cfg.get("menu_layout") or {}
        # A layout saved by an older version keeps working:
        # its hidden buttons stay hidden and its per-button
        # colours still apply (order/columns stay stored and
        # editable; the two-section rows themselves are fixed).
        hidden = set(layout.get("hidden") or [])
        # The section switch can never be hidden: hiding it
        # trapped buyers in one section with no way back.
        hidden.discard("section_panel")
        hidden.discard("section_dns")
        labels = MENU_LABELS if lang == "fa" else MENU_LABELS_EN
        suffix = "" if section == "dns" else ":panel"
        buttons = {}
        buttons["buy"] = btn(labels["buy"], "ds:offers:dns")
        buttons["buy_panel"] = btn(labels["buy_panel"],
                                   "ds:offers:reseller")
        buttons["mysubs"] = btn(labels["mysubs"], "ds:mysubslist")
        buttons["mypanels"] = btn(labels["mypanels"],
                                  "ds:mypanels")
        if feature_on(settings, "wallet"):
            buttons["wallet"] = btn(labels["wallet"], "ds:wallet")
        if feature_on(settings, "support") and \
                feature_on(settings, "tickets"):
            buttons["support"] = btn(labels["support"],
                                     "ds:support" + suffix)
        # No dead test-service button by default: it only
        # appears when a trial is actually configured for
        # this section (days > 0).
        if _trial_available(settings, section):
            buttons["trial"] = btn(
                labels["trial"],
                "ds:trial" if section == "dns"
                else "ds:paneltrial")
        # The section switch exists only when the other
        # section does: master bot selling both. A reseller
        # bot (and a single-mode master) has no switch and no
        # trace of the other section.
        if self.scope == MAIN and \
                sell_mode_for(conn, self.scope) == "both":
            buttons["section_panel"] = btn(
                labels["section_panel"], "ds:section:panel")
            buttons["section_dns"] = btn(
                labels["section_dns"], "ds:section:dns")
        buttons["education"] = btn(labels["education"],
                                   "ds:education" + suffix)
        buttons["faq"] = btn(labels["faq"], "ds:faq" + suffix)
        if feature_on(settings, "referral"):
            buttons["referral"] = btn(labels["referral"],
                                      "ds:referral")
        rows = []
        for row_keys in MENU_SECTION_ROWS[section]:
            row = [styled_button(settings, buttons[key], key)
                   for key in row_keys
                   if key in buttons and key not in hidden]
            if row:
                rows.append(row)
        if not rows:
            # Hiding every item must never leave buyers with
            # an empty menu: the section core comes back.
            core = "buy" if section == "dns" else "buy_panel"
            rows = [[buttons[core]]]
        # The mini app stays reachable from both sections.
        if feature_on(settings, "miniapp") and \
                "miniapp" not in hidden:
            import miniapp as miniapp_mod
            url = miniapp_mod.miniapp_url(self.app, conn,
                                          self.scope)
            if url:
                rows.append([styled_button(settings, {
                    "text": miniapp_mod.miniapp_button_text(
                        settings, lang),
                    "web_app": {"url": url}}, "miniapp")])
        if self.is_admin(settings, user_id, conn):
            rows.append([btn(
                "🛠 پنل مدیریت" if lang == "fa"
                else "🛠 Admin panel", "ds:adm")])
        return kb(*rows)

    def send_section_banner(self, settings, token, chat_id,
                            section):
        banner = section_banner(settings, section)
        if banner.startswith("data:image/"):
            # Uploaded in the web panel; Telegram fetches it from
            # the panel's public banner endpoint.
            import hashlib as _hl
            base = str(settings.get("public_base") or "").rstrip(
                "/")
            if not base.startswith("https://"):
                return
            banner = "%s/sales/banner/%s/%s?v=%s" % (
                base, self.scope, section,
                _hl.sha256(banner.encode()).hexdigest()[:12])
        if banner.startswith("https://"):
            try:
                self.api(token, "sendPhoto",
                         {"chat_id": chat_id, "photo": banner})
            except RuntimeError:
                pass

    def show_menu(self, conn, settings, token, chat_id, lang,
                  user_id, message_id=None, intro="",
                  section="dns"):
        section = self.menu_section(conn, section)
        if message_id is None:
            self.send_section_banner(settings, token, chat_id,
                                     "start")
        text = intro or esc(menu_section_text(
            settings, section, lang,
            self.server_status_line(conn, lang)))
        # The main-menu effect plays on a fresh menu message
        # (/start); returning to the menu or switching section
        # edits the same message and never replays it.
        self.present(
            token, chat_id, text,
            self.menu_markup(conn, settings, lang, user_id,
                             section),
            message_id,
            effect_id=(self._effect(settings, "main_menu")
                       if message_id is None and not intro
                       else ""),
            force_edit=bool(message_id))

    def show_buy(self, conn, settings, token, chat_id, lang,
                 user_id, message_id=None, section="dns"):
        # No intermediate "what are you buying" hub: each
        # section's buy button opens that section's shop.
        # show_offers sends the section banner itself; sending
        # one here too duplicated it on every shop entry.
        if not self.join_gate(conn, settings, token, chat_id, lang,
                              user_id, message_id):
            return
        section = self.menu_section(conn, section)
        kind = "reseller" if section == "panel" else "dns"
        if not kind_allowed(conn, self.scope, kind):
            # Paused selling still shows the section shop page
            # (with its pause note) instead of a dead end.
            self.show_offers(conn, settings, token, chat_id, lang,
                             kind, message_id, user_id=user_id)
            return
        self.show_offers(conn, settings, token, chat_id, lang,
                         kind, message_id, user_id=user_id)

    def server_status_line(self, conn, lang):
        # Light scan: only the columns health needs, and one
        # aggregate nodes query for the whole fleet instead
        # of a query per gateway on every menu render.
        cols = ("id,enabled,approval_status,last_heartbeat_at,"
                "last_health_status,last_error,owner_reseller_id")
        if self.scope == MAIN:
            rows = conn.execute(
                "SELECT %s FROM gateways WHERE enabled=1 AND "
                "approval_status='approved' AND "
                "owner_reseller_id=''" % cols).fetchall()
        else:
            # A reseller bot reports only its own/assigned
            # servers, never the upstream fleet.
            rows = conn.execute(
                "SELECT DISTINCT %s FROM gateways g JOIN "
                "nodes n ON n.gateway_id=g.id JOIN "
                "reseller_nodes rn ON rn.node_id=n.id WHERE "
                "rn.reseller_id=? AND g.enabled=1 AND "
                "g.approval_status='approved'"
                % ",".join("g." + c for c in cols.split(",")),
                (self.scope,)).fetchall()
            own = conn.execute(
                "SELECT %s FROM gateways WHERE enabled=1 AND "
                "approval_status='approved' AND "
                "owner_reseller_id=?" % cols,
                (self.scope,)).fetchall()
            rows = list(rows) + [g for g in own if g["id"] not
                                 in {r["id"] for r in rows}]
        online = master.gateways_any_serving(
            conn, rows, self.app.now(),
            "" if self.scope == MAIN else self.scope)
        if lang == "fa":
            word = "سرورها" if len(rows) != 1 else "سرور"
            return "%s: %s" % (word, "آنلاین" if online
                               else "آفلاین")
        word = "Servers" if len(rows) != 1 else "Server"
        return "%s: %s" % (word, "online" if online else "offline")

    def payg_card_text(self, conn, settings, lang="fa"):
        prices = master.payg_prices(conn)
        monthly = prices["user_hourly"] * 24 * 30
        cap = panel_max_users(conn)
        if lang != "fa":
            return (
                "🛒 🎮 Gaming { user DNS %s Toman }\n\n"
                "🌐 Traffic: unlimited ♾\n"
                "👤 %s\n"
                "📱 Devices per user: 1 to 5, selectable\n"
                "⏳ Panel validity: unlimited while balance remains\n"
                "💵 Each active user: %s Toman/hour\n"
                "⏱ Fixed panel cost: %s Toman/hour\n"
                "📅 Each active user per month: %s Toman\n\n"
                "🔋 Only active users are charged: no prepayment "
                "and traffic is free. Each user is charged only "
                "for active minutes. (Pay as you go)\n"
                "🔋 Minimum panel balance: %s Toman — moved from "
                "your bot wallet to your panel wallet."
                % ("{:,}".format(prices["display_dns_price"]),
                   user_cap_text(cap, "en"),
                   "{:,}".format(prices["user_hourly"]),
                   "{:,}".format(prices["fixed_hourly"]),
                   "{:,}".format(monthly),
                   "{:,}".format(panel_min_balance(conn))))
        return (
            "🛒 🎮 گیمینگ { دی‌ان‌اس کاربری %s تومان }\n\n"
            "🌐 ترافیک: نامحدود ♾\n"
            "%s"
            "📱 دستگاه هر کاربر: ۱ تا ۵ قابل انتخاب\n"
            "⏳ اعتبار پنل: نامحدود تا وقتی موجودی تمام نشده\n"
            "💵 هر کاربر فعال: %s تومان در ساعت\n"
            "⏱ هزینهٔ ثابت پنل: %s تومان در ساعت\n"
            "📅 هر کاربر فعال در ماه: %s تومان\n\n"
            "🔋 فقط کاربرهای فعال حساب می‌شن: پیش‌پرداختی نداره "
            "و ترافیک آزاده. هر کاربر فقط به اندازهٔ دقیقه‌هایی "
            "که فعاله از موجودی پنلت کم می‌شه. (Pay as you go)\n"
            "🔋 حداقل موجودی ساخت پنل: %s تومان — از کیف پول "
            "رباتت کم و به کیف پول پنلت اضافه می‌شه."
            % ("{:,}".format(prices["display_dns_price"]),
               ("👤 تعداد کاربر: نامحدود\n" if not cap else
                "👤 سقف کاربر: حداکثر %d کاربر\n" % cap),
               "{:,}".format(prices["user_hourly"]),
               "{:,}".format(prices["fixed_hourly"]),
               "{:,}".format(monthly),
               "{:,}".format(panel_min_balance(conn))))

    def _my_panel(self, conn, user_id):
        if self.scope != MAIN:
            return None
        return conn.execute(
            "SELECT * FROM resellers WHERE telegram_user_id=? "
            "AND telegram_user_id<>'' ORDER BY created_at LIMIT 1",
            (str(user_id),)).fetchone()

    def show_panel_payg(self, conn, settings, token, chat_id, lang,
                        message_id=None, user_id=None):
        self.send_section_banner(settings, token, chat_id, "panel")
        if self.scope != MAIN or not kind_allowed(
                conn, self.scope, "reseller"):
            self.show_menu(conn, settings, token, chat_id, lang,
                           user_id, message_id)
            return
        text = self.server_status_line(conn, lang) + "\n\n" + \
            self.payg_card_text(conn, settings, lang)
        rows = []
        existing = self._my_panel(conn, user_id) \
            if user_id is not None else None
        if existing is not None:
            wallet, active = master.reseller_wallet_state(
                conn, existing, self.app.now())
            conn.commit()
            text += (("\n\n👑 پنل شما: <code>%s</code>\n"
                      "موجودی کیف پول پنل: %s تومان\nوضعیت: %s\n%s"
                      % (esc(existing["username"]),
                         esc(master.fmt_micro(
                             wallet["balance_micro"])),
                         "فعال" if active else
                         "متوقف — کیف پول پنل را شارژ کنید",
                         user_cap_text(existing["max_users"],
                                       "fa")))
                     if lang == "fa" else
                     ("\n\n👑 Your panel: <code>%s</code>\n"
                      "Panel wallet balance: %s Toman\n"
                      "Status: %s\n%s"
                      % (esc(existing["username"]),
                         esc(master.fmt_micro(
                             wallet["balance_micro"])),
                         "Active" if active else
                         "Stopped — charge the panel wallet",
                         user_cap_text(existing["max_users"],
                                       "en"))))
            if wallet["billing_mode"] == "manual":
                _end = master._row_value(
                    existing, "panel_offer_expires_at") or \
                    existing["expires_at"]
                text += (("\n\nنوع پنل: دستی\nمدت پنل تا: %s\n"
                          "%s\n%s" % (
                              esc(fmt_jalali_ts(_end, lang))
                              if _end else "نامحدود",
                              user_cap_text(
                                  existing["max_users"], "fa"),
                              traffic_cap_text(
                                  existing["traffic_cap_bytes"],
                                  "fa")))
                         if lang == "fa" else
                         ("\n\nPanel type: Manual\nTerm until: "
                          "%s\n%s\n%s" % (
                              esc(fmt_jalali_ts(_end, lang))
                              if _end else "unlimited",
                              user_cap_text(
                                  existing["max_users"], "en"),
                              traffic_cap_text(
                                  existing["traffic_cap_bytes"],
                                  "en"))))
                rows.append([btn(
                    "🔁 تمدید پنل دستی" if lang == "fa"
                    else "🔁 Renew Manual panel",
                    "ds:offers:reseller")])
            else:
                rows.append([btn(
                    "➕ شارژ کیف پول پنل" if lang == "fa"
                    else "➕ Charge panel wallet",
                    "ds:panelcharge")])
                rows.append([btn(
                    "🔁 تمدید / تغییر نوع پنل" if lang == "fa"
                    else "🔁 Renew / change panel type",
                    "ds:offers:reseller")])
        elif panel_sales_cap_reached(conn):
            text += ("\n\nسقف فروش پنل تکمیل شده است."
                     if lang == "fa" else
                     "\n\nPanel sales cap reached.")
        else:
            rows.append([btn(
                "👑 ساخت پنل Pay as you go" if lang == "fa"
                else "👑 Create Pay as you go panel",
                "ds:panelcreate")])
            if any(offer_sellable(conn, MAIN, o)
                   for o in list_offers(
                       conn, MAIN, "reseller", enabled_only=True)):
                rows.append([btn(
                    "🖥 محصول‌های پنل (Pay as you go / دستی)"
                    if lang == "fa" else
                    "🖥 Panel products (Pay as you go / Manual)",
                    "ds:offers:reseller")])
            if int(settings.get("panel_trial_days") or 0) > 0:
                text += (("\n\n🎁 تست رایگان پنل: مدت %d روز · %s"
                          % (int(settings.get(
                              "panel_trial_days") or 0),
                             user_cap_text(
                                 settings.get(
                                     "panel_trial_max_users")
                                 or 5, "fa")))
                         if lang == "fa" else
                         ("\n\n🎁 Free panel trial: %d days · %s"
                          % (int(settings.get(
                              "panel_trial_days") or 0),
                             user_cap_text(
                                 settings.get(
                                     "panel_trial_max_users")
                                 or 5, "en"))))
                rows.append([btn(
                    "🎁 تست رایگان پنل" if lang == "fa"
                    else "🎁 Free panel trial", "ds:paneltrial")])
        rows.append([btn(tr(lang, "back"), "ds:section:panel")])
        self.present(token, chat_id, text, kb(*rows), message_id,
                     effect_id=self._effect(settings,
                                            "buy_panel"))

    def start_panel_create(self, conn, settings, token, chat_id,
                           lang, user, message_id=None,
                           node_mode="", invite_code=""):
        user_id = user.get("id")
        if self.scope != MAIN or not kind_allowed(
                conn, self.scope, "reseller"):
            self.show_menu(conn, settings, token, chat_id, lang,
                           user_id, message_id)
            return
        if self._my_panel(conn, user_id) is not None:
            self.show_panel_payg(conn, settings, token, chat_id,
                                 lang, message_id, user_id)
            return
        if panel_sales_cap_reached(conn):
            self.present(token, chat_id, esc(
                "سقف فروش پنل تکمیل شده است؛ فعلاً پنل جدید "
                "فروخته نمی‌شود." if lang == "fa" else
                "Panel sales cap reached; no new panel is sold "
                "right now."),
                kb([btn(tr(lang, "menu"), "ds:menu")]), message_id)
            return
        try:
            reseller, username, password, moved = \
                create_panel_with_min_balance(
                    self.app, conn, user_id,
                    user.get("username", ""))
        except ProvisionError as exc:
            self.present(
                token, chat_id, esc(buyer_error_text(exc, lang)),
                kb([btn("👛 کیف پول و شارژ" if lang == "fa"
                        else "👛 Wallet & charge", "ds:wallet")],
                            [btn(tr(lang, "back"), "ds:offers:reseller")]),
                         message_id)
            return
        self.clear_session(conn, user_id)
        text = reseller_delivery_text(
            self.app, conn, reseller, username, password, lang)
        if moved:
            text += (("\n\n✅ %s تومان از کیف پول ربات شما کم و "
                      "به کیف پول پنل اضافه شد."
                      % "{:,}".format(moved)) if lang == "fa" else
                     ("\n\n✅ %s Toman moved from your bot wallet "
                      "to your panel wallet."
                      % "{:,}".format(moved)))
        conn.commit()
        self.send(token, chat_id, text,
                  kb([btn("➕ شارژ کیف پول پنل" if lang == "fa"
                          else "➕ Charge panel wallet",
                          "ds:panelcharge")],
                     [btn(tr(lang, "menu"), "ds:section:panel")]),
                  effect_id=self._effect(settings,
                                         "delivery_panel"))

    def start_panel_charge(self, conn, settings, token, chat_id,
                           lang, user_id, message_id=None):
        reseller = self._my_panel(conn, user_id)
        if reseller is not None:
            _w = master.get_reseller_wallet(conn, reseller["id"])
            if _w is not None and _w["billing_mode"] == "manual":
                self.show_offers(
                    conn, settings, token, chat_id, lang,
                    "reseller", message_id,
                    renew_reseller_id=reseller["id"],
                    user_id=user_id)
                return
        if reseller is None:
            self.show_panel_payg(conn, settings, token, chat_id,
                                 lang, message_id, user_id)
            return
        if not payment_methods(settings, "panel_wallet"):
            self.present(token, chat_id, esc(
                no_payment_text(lang)),
                kb([btn(tr(lang, "menu"), "ds:menu")]), message_id)
            return
        prices = master.payg_prices(conn)
        wallet, _active = master.reseller_wallet_state(
            conn, reseller, self.app.now())
        conn.commit()
        self.set_session(conn, user_id,
                         "awaiting_panel_charge_amount",
                         {"renew_reseller_id": reseller["id"]})
        conn.commit()
        cfg = settings.get("config") or {}
        rows = [[btn(("➕ شارژ %s تومان" % "{:,}".format(amount))
                     if lang == "fa" else
                     ("➕ Charge %s Toman" % "{:,}".format(amount)),
                     "ds:panelcharge:%d" % amount)]
                for amount in effective_charge_amounts(
                    cfg.get("charge_amounts"),
                    prices["min_charge"])]
        rows.append([btn(tr(lang, "cancel"), "ds:cancel")])
        self.present(token, chat_id, esc(
            ("موجودی کیف پول پنل: %s تومان\n"
             "مبلغ شارژ را انتخاب کنید یا به تومان بفرستید. "
             "حداقل شارژ: %s تومان"
             % (master.fmt_micro(wallet["balance_micro"]),
                "{:,}".format(prices["min_charge"])))
            if lang == "fa" else
            ("Panel wallet balance: %s Toman\n"
             "Choose a charge amount or send it in Toman. "
             "Minimum charge: %s Toman"
             % (master.fmt_micro(wallet["balance_micro"]),
                "{:,}".format(prices["min_charge"])))),
            kb(*rows), message_id,
            effect_id=self._effect(settings, "charge"))

    def _panel_charge_amount_message(self, conn, settings, token,
                                     chat_id, lang, user, text,
                                     data):
        amount = parse_amount_text(text) or 0
        prices = master.payg_prices(conn)
        if amount < prices["min_charge"]:
            self.send(token, chat_id, esc(
                ("حداقل شارژ کیف پول پنل %s تومان است."
                 % "{:,}".format(prices["min_charge"]))
                if lang == "fa" else
                ("Minimum panel wallet charge is %s Toman."
                 % "{:,}".format(prices["min_charge"]))))
            return True
        reseller = self._my_panel(conn, user.get("id"))
        if reseller is None or reseller["id"] != \
                data.get("renew_reseller_id"):
            self.clear_session(conn, user.get("id"))
            conn.commit()
            self.show_menu(conn, settings, token, chat_id, lang,
                           user.get("id"))
            return True
        self.set_session(conn, user.get("id"), "choosing_payment", {
            "kind": "panel_wallet", "amount": amount,
            "offer_id": "", "renew_user_id": "",
            "renew_reseller_id": reseller["id"],
            "discount_code": "", "discount_off": 0})
        conn.commit()
        self.show_payment_methods(conn, settings, token, chat_id,
                                  lang, user.get("id"))
        return True

    def show_offers(self, conn, settings, token, chat_id, lang,
                    kind, message_id=None, renew_user_id="",
                    renew_reseller_id="", user_id=None, page=0):
        if kind == "reseller" and self.scope == MAIN:
            # Panel products of both models (Pay as you go /
            # دستی) list here with type+duration+caps; with no
            # product defined the PAYG card is the whole shop.
            _products = [o for o in list_offers(
                conn, MAIN, "reseller", enabled_only=True)
                if offer_sellable(
                    conn, MAIN, o, telegram_user_id=user_id or "",
                    renew_reseller_id=renew_reseller_id,
                    now=self.app.now())]
            if not _products and not renew_reseller_id:
                self.show_panel_payg(
                    conn, settings, token, chat_id, lang,
                    message_id, user_id)
                return
        if page == 0:
            # Pagination edits the offers page in place; the
            # banner is sent once on entry, not per page.
            self.send_section_banner(
                settings, token, chat_id,
                "renew" if (renew_user_id or renew_reseller_id)
                else "panel" if kind == "reseller" else "buy")
        offers = [o for o in list_offers(conn, self.scope, kind,
                                         enabled_only=True)
                  if offer_sellable(
                      conn, self.scope, o,
                      telegram_user_id=user_id or "",
                      renew_reseller_id=renew_reseller_id,
                      now=self.app.now())]
        if not offers:
            paused = (settings.get("pause_dns") if kind == "dns"
                      else settings.get("pause_panel"))
            custom_pause = ((settings.get("config") or {}).get(
                "pause_message") or "").strip()
            if kind == "reseller" and self.scope == MAIN and \
                    panel_sales_cap_blocks(
                        conn, user_id or "", renew_reseller_id):
                text = ("سقف فروش پنل تکمیل شده است؛ فعلاً پنل "
                        "جدید فروخته نمی‌شود." if lang == "fa" else
                        "Panel sales cap reached; no new panel "
                        "is sold right now.")
            elif paused and custom_pause:
                text = custom_text(settings, "pause_message", lang)
            else:
                text = ("فروش فعلاً در حالت تعمیرات متوقف است."
                        if paused and lang == "fa" else
                        "Sales are paused for maintenance."
                        if paused else
                        "فعلاً پلنی برای فروش فعال نیست."
                        if lang == "fa" else
                        "No plan is currently on sale.")
            self.present(
                token, chat_id, esc(text),
                kb([btn(tr(lang, "menu"),
                        "ds:section:panel" if kind == "reseller"
                        else "ds:menu")]),
                message_id,
                effect_id=self._effect(
                    settings,
                    "buy_panel" if kind == "reseller"
                    else "buy_dns"))
            return
        intro_key = ("renew_intro" if (renew_user_id or
                                       renew_reseller_id)
                     else "panel_intro" if kind == "reseller"
                     else "buy_intro")
        title = custom_text(settings, intro_key, lang)
        camp = (settings.get("config") or {}).get("campaign") or {}
        if campaign_active(settings, now=self.app.now()):
            title = ("🏷 %s: %d٪ تخفیف خودکار روی همه پلن‌ها\n%s"
                     % (camp.get("title") or "کمپین تخفیف",
                        int(camp.get("percent") or 0), title)
                     if lang == "fa" else
                     "🏷 %d%% campaign discount on all plans\n%s"
                     % (int(camp.get("percent") or 0), title))
        title = self.server_status_line(conn, lang) + \
            "\n\n" + title
        if (renew_user_id or renew_reseller_id) and user_id is not None:
            # Renew target lives in the session: offer+target ids in
            # callback_data would exceed Telegram's 64-byte limit.
            self.set_session(conn, user_id, "choosing_renew_offer", {
                "renew_user_id": renew_user_id,
                "renew_reseller_id": renew_reseller_id})
            conn.commit()
        elif user_id is not None:
            # A plain buy list must not inherit a renew target left
            # in the session by an earlier, abandoned renew flow.
            state, _data = self.get_session(conn, user_id)
            if state == "choosing_renew_offer":
                self.clear_session(conn, user_id)
                conn.commit()
        rows = []
        if kind == "reseller" and self.scope == MAIN and \
                not renew_reseller_id and \
                self._my_panel(conn, user_id) is None:
            rows.append([btn(
                "👑 ساخت پنل Pay as you go" if lang == "fa"
                else "👑 Create Pay as you go panel",
                "ds:panel")])
        if kind == "reseller" and self.scope == MAIN and \
                int(settings.get("panel_trial_days") or 0) > 0 and \
                not panel_sales_cap_reached(conn) and \
                self._my_panel(conn, user_id) is None:
            rows.append([btn(
                "🎁 تست رایگان پنل" if lang == "fa"
                else "🎁 Free panel trial", "ds:paneltrial")])
        # Paginate instead of silently dropping plans past the
        # first page (Telegram button lists stay usable).
        page_size = 20
        pages = max(1, (len(offers) + page_size - 1) // page_size)
        try:
            page = int(page or 0)
        except (TypeError, ValueError):
            page = 0
        page = min(max(page, 0), pages - 1)
        if pages > 1:
            title += ("\n\nصفحه %d از %d (%d پلن)" % (
                page + 1, pages, len(offers)) if lang == "fa"
                else "\n\nPage %d of %d (%d plans)" % (
                    page + 1, pages, len(offers)))
        for offer in offers[page * page_size:
                            (page + 1) * page_size]:
            cat = offer_category(offer, lang)
            label = offer_summary(offer, lang,
                                  price=offer_price(conn, offer))
            if cat:
                label = cat + " · " + label
            rows.append([btn(label[:64],
                             "ds:offer:%s" % offer["id"])])
        if pages > 1:
            nav = []
            if page > 0:
                nav.append(btn(
                    "⬅️ قبلی" if lang == "fa" else "⬅️ Prev",
                    "ds:offers:%s:%d" % (kind, page - 1)))
            if page < pages - 1:
                nav.append(btn(
                    "بعدی ➡️" if lang == "fa" else "Next ➡️",
                    "ds:offers:%s:%d" % (kind, page + 1)))
            if nav:
                rows.append(nav)
        if kind == "dns" and not renew_user_id:
            if feature_on(settings, "trial") and \
                    int(settings.get("trial_days") or 0) > 0:
                rows.append([btn(tr(lang, "trial"), "ds:trial")])
        rows.append([btn(tr(lang, "back"),
                         "ds:mypanels" if renew_reseller_id
                         else "ds:mysubslist" if renew_user_id
                         else "ds:section:panel"
                         if kind == "reseller" else "ds:menu")])
        self.present(
            token, chat_id, esc(title), kb(*rows), message_id,
            effect_id=self._effect(
                settings,
                "buy_panel" if kind == "reseller"
                else "buy_dns"))

    def show_payment(self, conn, settings, token, chat_id, lang,
                     offer, renew_user_id="", renew_reseller_id="",
                     message_id=None, user_id=None, node_mode="",
                     invite_code=""):
        uid = user_id if user_id is not None else chat_id
        if not self.join_gate(conn, settings, token, chat_id, lang,
                              uid, message_id):
            return
        pending_limit = int((settings.get("config") or {}).get(
            "pending_limit") or 0)
        if pending_limit and not self.is_admin(settings, uid, conn):
            pending = conn.execute(
                "SELECT COUNT(*) AS c FROM sales_orders WHERE "
                "owner=? AND telegram_user_id=? AND "
                "status IN ('pending','awaiting_payment')",
                (self.scope, str(uid))
            ).fetchone()["c"]
            if pending >= pending_limit:
                self.present(token, chat_id, esc(
                    "شما %d سفارش پرداخت‌نشده/در انتظار تأیید دارید؛ "
                    "اول تکلیف آن‌ها مشخص شود، بعد سفارش تازه "
                    "بزنید." % pending if lang == "fa" else
                    "You have too many pending orders."),
                    kb([btn(tr(lang, "orders"), "ds:orders")],
                       [btn(tr(lang, "menu"), "ds:menu")]),
                    message_id)
                return
        self.set_session(conn, uid, "choosing_payment", {
            "kind": offer["kind"], "offer_id": offer["id"],
            "renew_user_id": renew_user_id,
            "renew_reseller_id": renew_reseller_id,
            "node_mode": master.default_panel_node_mode(conn),
            "invite_code": (invite_code or "").upper(),
            "discount_code": "", "discount_off": 0})
        conn.commit()
        # Card-to-card stays one step when it is the only usable
        # method and no discount/campaign choice is needed.
        amount = offer_price(conn, offer)
        methods = payment_methods(settings, offer["kind"])
        # A partial balance makes split wallet+card usable too,
        # so the one-step card shortcut must not hide that choice.
        usable = [m for m, _l in methods if m != "wallet" or
                  wallet_balance(conn, self.scope, uid) > 0]
        has_discount = conn.execute(
            "SELECT 1 FROM sales_discounts WHERE owner=? AND "
            "enabled=1 LIMIT 1", (self.scope,)).fetchone()
        if usable == ["card"] and not has_discount and \
                not campaign_active(settings, now=self.app.now()) \
                and not first_buy_off(conn, settings, uid, amount) \
                and not card_after_first_blocked(
                    conn, settings, self.scope, uid):
            self.show_card_payment(
                conn, settings, token, chat_id, lang, uid,
                message_id)
            return
        self.show_payment_methods(
            conn, settings, token, chat_id, lang, uid, message_id)

    def _pay_session(self, conn, user_id):
        state, data = self.get_session(conn, user_id)
        return data if state == "choosing_payment" else None

    def _pay_amount(self, conn, data, settings=None, user_id=None):
        if data.get("kind") in ("wallet", "panel_wallet"):
            return int(data.get("amount") or 0), None
        offer = get_offer(conn, data.get("offer_id", ""))
        if offer is None:
            return 0, None
        base = offer_price(conn, offer)
        if settings is not None and user_id is not None:
            off, _code = self._effective_off(
                conn, data, settings, user_id)
        else:
            off = int(data.get("discount_off") or 0)
            if settings is not None:
                off = max(off, campaign_off(
                    settings, base, now=self.app.now()))
        return max(0, base - off), offer

    def _effective_off(self, conn, data, settings, user_id):
        if data.get("kind") in ("wallet", "panel_wallet"):
            return 0, ""
        offer = get_offer(conn, data.get("offer_id", ""))
        if offer is None:
            return 0, ""
        base = offer_price(conn, offer)
        # Recalculate at purchase time: a code entered earlier
        # may have expired, filled up, or changed value, and
        # the offer price may have moved since it was quoted.
        best, code = 0, ""
        stored = str(data.get("discount_code") or "")
        if stored:
            discount = find_discount(
                conn, self.scope, stored, now=self.app.now())
            if discount is not None:
                best = discount_amount(discount, base)
                code = discount["code"] if best else ""
        camp = campaign_off(settings, base, now=self.app.now())
        # Round 82: on a tie the campaign / first-buy discount
        # wins, so the buyer's coupon is not consumed for the
        # same discount (miniapp parity).
        if camp >= best and camp > 0:
            best, code = camp, ""
        first = first_buy_off(conn, settings, user_id, base)
        if first >= best and first > 0:
            best, code = first, FIRST_BUY_CODE
        return cap_panel_discount(conn, offer, base, best, code)

    def show_payment_methods(self, conn, settings, token, chat_id,
                             lang, user_id, message_id=None):
        data = self._pay_session(conn, user_id)
        if data is None:
            self.show_menu(conn, settings, token, chat_id, lang,
                           user_id, message_id)
            return
        amount, offer = self._pay_amount(conn, data, settings, user_id)
        title = ("شارژ کیف پول پنل" if lang == "fa"
                 else "Panel wallet charge") \
            if data.get("kind") == "panel_wallet" else \
            ("شارژ کیف پول" if lang == "fa" else "Wallet charge") \
            if data.get("kind") == "wallet" else \
            offer_summary(offer, lang,
                        price=offer_price(conn, offer)) if offer else ""
        balance = wallet_balance(conn, self.scope, user_id)
        lines = ["🧾 <b>%s</b>" % esc(title),
                 "%s: <b>%s</b>" % (
                     "مبلغ قابل پرداخت" if lang == "fa" else "Amount",
                     esc(fmt_price(amount, lang)))]
        off, _code = self._effective_off(
            conn, data, settings, user_id)
        if off:
            lines.append("🏷 %s: %s" % (
                "تخفیف" if lang == "fa" else "Discount",
                esc(fmt_price(off, lang))))
        if data.get("kind") == "panel_wallet":
            _pw = master.get_reseller_wallet(
                conn, data.get("renew_reseller_id", ""))
            if _pw is not None:
                lines.append(
                    ("موجودی کیف پول پنل: %s تومان" if lang == "fa"
                     else "Panel wallet balance: %s Toman") %
                    esc(master.fmt_micro(_pw["balance_micro"])))
        elif (settings.get("config") or {}).get("pay_wallet", True):
            lines.append("%s: %s" % (
                "موجودی کیف پول" if lang == "fa"
                else "Wallet balance",
                esc(fmt_price(balance, lang))))
        lines.append("")
        # Only enabled methods are shown; each one is switched
        # separately (card / every gateway / wallet).
        methods = payment_methods(settings, data.get("kind"), lang)
        # Card hidden until the first approved payment is not a
        # usable method for this buyer: never offer a button
        # that only leads to a dead end.
        card_blocked = card_after_first_blocked(
            conn, settings, self.scope, user_id)
        if card_blocked:
            methods = [(m, label) for m, label in methods
                       if m != "card"]
        # Split payment: a partial balance (never for a wallet /
        # panel-wallet charge, where wallet is not offered) can
        # cover part of the price, card/gateway the rest. The
        # plain full-external buttons stay as a choice too.
        split_ok = data.get("kind") not in (
            "wallet", "panel_wallet") and \
            any(m == "wallet" for m, _l in methods) and \
            0 < balance < amount
        rows = []
        for method, label in methods:
            if method == "card":
                if split_ok:
                    rows.append([btn(
                        ("👛 کیف پول + کارت (%s از کیف پول، "
                         "%s کارت‌به‌کارت)" % (
                             fmt_price(balance, lang),
                             fmt_price(amount - balance, lang))
                         if lang == "fa" else
                         "👛 Wallet + card (%s wallet, %s card)"
                         % (fmt_price(balance, lang),
                            fmt_price(amount - balance, lang))),
                        "ds:pay:splitcard")])
                rows.append([btn(tr(lang, "pay_card"),
                                 "ds:pay:card")])
            elif method == "wallet":
                if balance >= amount and amount > 0:
                    rows.append([btn(tr(lang, "pay_wallet"),
                                     "ds:pay:wallet")])
            else:
                if split_ok:
                    rows.append([btn(
                        ("👛 کیف پول + آنلاین (%s از کیف پول، "
                         "%s آنلاین)" % (
                             fmt_price(balance, lang),
                             fmt_price(amount - balance, lang))
                         if lang == "fa" else
                         "👛 Wallet + online (%s wallet, "
                         "%s online)" % (
                             fmt_price(balance, lang),
                             fmt_price(amount - balance, lang))),
                        "ds:pay:splitgw:" +
                        method.split(":", 1)[1])])
                rows.append([btn("🌐 " + label,
                                 "ds:pay:gw:" +
                                 method.split(":", 1)[1])])
        if card_blocked:
            lines.append(esc(card_after_first_text(
                lang, has_other=bool(rows))))
        if not rows:
            if not card_blocked:
                # Wallet-only with a short balance is not "no
                # method": say what is actually missing.
                lines.append(esc(
                    ("موجودی کیف پول برای این مبلغ کافی نیست و "
                     "روش پرداخت دیگری فعال نیست؛ با پشتیبانی "
                     "در تماس باشید." if lang == "fa" else
                     "Your wallet balance does not cover this "
                     "and no other payment method is enabled; "
                     "contact support.")
                    if any(m == "wallet" for m, _l in methods)
                    else no_payment_text(lang)))
            rows.append([btn(tr(lang, "support"), "ds:support")])
        else:
            lines.append("روش پرداخت را انتخاب کنید:"
                         if lang == "fa" else
                         "Choose a payment method:")
            if data.get("kind") not in ("wallet", "panel_wallet"):
                rows.append([btn(tr(lang, "discount"),
                                 "ds:discount")])
        rows.append([btn(tr(lang, "cancel"), "ds:cancel")])
        self.present(
            token, chat_id, "\n".join(lines), kb(*rows),
            message_id,
            effect_id=self._effect(settings, "charge")
            if data.get("kind") in ("wallet", "panel_wallet")
            else "")

    def show_card_payment(self, conn, settings, token, chat_id,
                          lang, user_id, message_id=None,
                          split=False):
        data = self._pay_session(conn, user_id)
        if split and (data is None or data.get("kind") in (
                "wallet", "panel_wallet") or not
                payment_method_enabled(
                    settings, "wallet", data.get("kind", "dns"))):
            # Split is never offered for a wallet/panel charge;
            # a stale/forged split button lands back on the
            # enabled methods.
            self.present(token, chat_id, esc(
                method_disabled_text(lang)),
                kb([btn("💳 روش‌های پرداخت" if lang == "fa"
                        else "💳 Payment methods", "ds:paymethods")],
                   [btn(tr(lang, "menu"), "ds:menu")]),
                message_id)
            return
        if not payment_method_enabled(
                settings, "card",
                (data or {}).get("kind", "dns")):
            # Old button for a now-disabled method: rejected
            # server-side, buyer is offered the enabled methods.
            self.present(token, chat_id, esc(
                method_disabled_text(lang)
                if payment_methods(settings, (data or {}).get("kind", "dns"))
                else no_payment_text(lang)),
                kb([btn("💳 روش‌های پرداخت" if lang == "fa"
                        else "💳 Payment methods", "ds:paymethods")],
                   [btn(tr(lang, "menu"), "ds:menu")]),
                message_id)
            return
        if data is None:
            self.show_menu(conn, settings, token, chat_id, lang,
                           user_id, message_id)
            return
        amount, _offer = self._pay_amount(conn, data, settings, user_id)
        if card_after_first_blocked(
                conn, settings, self.scope, user_id):
            others = [(m, label) for m, label in payment_methods(
                settings, data.get("kind")) if m != "card" and
                (m != "wallet" or wallet_balance(
                    conn, self.scope, user_id) >= amount > 0)]
            self.present(token, chat_id, esc(
                card_after_first_text(lang, has_other=bool(others))),
                kb([btn("💳 روش‌های پرداخت" if lang == "fa" else "💳 Payment methods", "ds:paymethods")],
                   [btn(tr(lang, "support"), "ds:support")],
                   [btn(tr(lang, "menu"), "ds:menu")]),
                message_id)
            return
        off, code = self._effective_off(conn, data, settings, user_id)
        # Split: quote both shares now and pin the wallet share
        # in the session. The buyer transfers only the external
        # share; the pinned wallet share is deducted when the
        # receipt creates the order, so the two always add up
        # to the price even if the balance moves in between.
        wallet_share = 0
        if split:
            wallet_share = min(
                wallet_balance(conn, self.scope, user_id), amount)
            if not 0 < wallet_share < amount:
                self.show_payment_methods(
                    conn, settings, token, chat_id, lang, user_id,
                    message_id)
                return
        card_amount = amount - wallet_share
        data = dict(data, price=amount, discount_off=off,
                    discount_code=code, split=bool(split),
                    wallet_amount=wallet_share)
        self.set_session(conn, user_id, "awaiting_receipt", data)
        conn.commit()
        split_line = ""
        if split:
            split_line = (
                "\n👛 %s از کیف پول شما کم می‌شود؛ فقط سهم "
                "کارت‌به‌کارت را واریز کنید."
                % esc(fmt_price(wallet_share, lang))
                if lang == "fa" else
                "\n👛 %s comes from your wallet; transfer only "
                "the card share."
                % esc(fmt_price(wallet_share, lang)))
        if lang == "fa":
            text = (
                "مبلغ <b>%s</b> را کارت‌به‌کارت به کارت زیر واریز "
                "کنید و رسید (عکس یا متن) را همین‌جا بفرستید. بعد "
                "از تأیید مدیر، تحویل خودکار انجام می‌شود.%s\n\n"
                "شماره کارت:\n<code>%s</code>\nبه نام: %s"
                % (esc(fmt_price(card_amount, lang)), split_line,
                   esc(grouped_card(settings["card_number"])),
                   esc(settings.get("card_holder") or "—")))
        else:
            text = (
                "Transfer <b>%s</b> card-to-card to the card below "
                "and send the receipt (photo or text) here. "
                "Delivery is automatic after admin approval.%s\n\n"
                "Card:\n<code>%s</code>\nHolder: %s"
                % (esc(fmt_price(card_amount, lang)), split_line,
                   esc(grouped_card(settings["card_number"])),
                   esc(settings.get("card_holder") or "—")))
        self.present(
            token, chat_id, text,
            kb([btn(tr(lang, "cancel"), "ds:cancel")]),
            message_id,
            effect_id=self._effect(
                settings,
                "charge" if data.get("kind") in
                ("wallet", "panel_wallet") else "receipt"))

    def show_wallet(self, conn, settings, token, chat_id, lang,
                    user_id, message_id=None):
        if not feature_on(settings, "wallet"):
            self.show_menu(conn, settings, token, chat_id, lang,
                           user_id, message_id)
            return
        balance = wallet_balance(conn, self.scope, user_id)
        txs = conn.execute(
            "SELECT * FROM sales_wallet_tx WHERE scope=? AND "
            "telegram_user_id=? ORDER BY created_at DESC LIMIT 5",
            (self.scope, str(user_id))).fetchall()
        profile = conn.execute(
            "SELECT * FROM sales_bot_users WHERE scope=? AND "
            "telegram_user_id=?",
            (self.scope, str(user_id))).fetchone()
        subs = len(self.my_subs(conn, user_id))
        orders = conn.execute(
            "SELECT COUNT(*) AS c FROM sales_orders WHERE owner=? "
            "AND telegram_user_id=?",
            (self.scope, str(user_id))).fetchone()["c"]
        invited = conn.execute(
            "SELECT COUNT(*) AS c FROM sales_bot_users WHERE "
            "scope=? AND referrer_id=?",
            (self.scope, str(user_id))).fetchone()["c"]
        self.send_section_banner(settings, token, chat_id,
                                 "wallet")
        values = {
            "id": ("شناسه: <code>%s</code>" if lang == "fa"
                   else "ID: <code>%s</code>") % esc(user_id),
            "referral_code": ("کد معرف: <code>%s</code>"
                              if lang == "fa" else
                              "Referral code: <code>%s</code>")
            % esc(user_id),
            "username": ("یوزرنیم: %s" if lang == "fa"
                         else "Username: %s") % esc(
                "@" + profile["username"]
                if profile and profile["username"] else "—"),
            "subs": ("اشتراک DNS: %d" if lang == "fa"
                     else "DNS subscriptions: %d") % subs,
            "orders": ("سفارش: %d" if lang == "fa"
                       else "Orders: %d") % orders,
            "invited": ("زیرمجموعه: %d" if lang == "fa"
                        else "Invited: %d") % invited,
            "balance": ("👛 موجودی کیف پول: <b>%s</b>"
                        if lang == "fa" else
                        "👛 Wallet balance: <b>%s</b>")
            % esc(fmt_price(balance, lang)),
            "transactions": "\n".join(
                "%s %s · %s" % (
                    "➕" if tx["amount"] > 0 else "➖",
                    esc(fmt_price(abs(tx["amount"]), lang)),
                    esc(wallet_tx_label(tx["kind"], lang))) for tx in txs)}
        layout = (settings.get("config") or {}).get(
            "profile_layout") or {}
        hidden = set(layout.get("hidden") or [])
        lines = [esc(custom_text(settings, "wallet_intro", lang))]
        for key in layout.get("order") or PROFILE_FIELDS:
            if key not in hidden and values.get(key):
                lines.append(values[key])
        cfg = settings.get("config") or {}
        rows = []
        if not cfg.get("pay_wallet", True):
            lines.append(esc(
                "کیف پول فعلاً غیرفعال است." if lang == "fa"
                else "Wallet is currently disabled."))
        elif not payment_methods(settings, "wallet"):
            lines.append(esc(no_payment_text(lang)))
        else:
            rows = [[btn("%s %s" % (tr(lang, "charge"),
                                    fmt_price(amount, lang)),
                         "ds:charge:%d" % amount)]
                    for amount in effective_charge_amounts(
                        cfg.get("charge_amounts") or
                        (50000, 100000, 200000, 500000),
                        cfg.get("min_charge") or 1000,
                        cfg.get("max_charge"))]
            rows.append([btn("✏️ " + ("مبلغ دلخواه" if lang == "fa"
                                      else "Custom amount"),
                             "ds:charge:custom")])
            rows.append([btn("🎁 کد هدیه" if lang == "fa" else "🎁 Gift code", "ds:gift")])
        if feature_on(settings, "referral"):
            rows.append([btn(tr(lang, "referral"),
                             "ds:referral")])
        rows.append([btn(tr(lang, "orders"), "ds:orders")])
        rows.append([btn(tr(lang, "menu"), "ds:menu")])
        self.present(token, chat_id, "\n".join(lines), kb(*rows),
                     message_id,
                     effect_id=self._effect(settings, "wallet"))

    def education_items(self, settings, lang="fa",
                        section="dns"):
        cfg = settings.get("config") or {}
        if section == "panel" and self.scope == MAIN:
            items = list(cfg.get("education_panel") or [])
            defaults_fa = [
                {"title": "👑 ساخت پنل و ورود اول",
                 "body": "از بخش خرید پنل، مدل Pay as you go یا "
                         "دستی را انتخاب کنید؛ بعد از فعال‌سازی، "
                         "آدرس ورود و نام کاربری و رمز پنل همین‌جا "
                         "تحویل داده می‌شود. وارد پنل شوید و رمز "
                         "را همان اول عوض کنید."},
                {"title": "🤖 تنظیم ربات فروش و پلن‌ها",
                 "body": "داخل پنل نمایندگی، ربات فروش خودتان را "
                         "وصل کنید، پلن‌های اشتراک و قیمت‌ها را "
                         "بسازید و روش‌های پرداخت را فعال کنید؛ "
                         "مشتری از ربات خودتان خرید می‌کند."},
                {"title": "👛 شارژ کیف پول پنل و تمدید",
                 "body": "در مدل Pay as you go هزینهٔ ثابت پنل و "
                         "هر کاربر فعال دقیقه‌ای از کیف پول پنل "
                         "کم می‌شود؛ موجودی را شارژ نگه دارید. در "
                         "مدل دستی، پنل را پیش از پایان مدت از "
                         "همین ربات تمدید کنید."},
                {"title": "👥 مدیریت مشتری و اشتراک‌ها",
                 "body": "مشتری‌ها و اشتراک‌هایشان داخل پنل "
                         "نمایندگی مدیریت می‌شوند؛ وضعیت، انقضا و "
                         "تمدید هر اشتراک همان‌جا دیده می‌شود."},
            ]
            defaults_en = [
                {"title": "👑 Create the panel & first sign-in",
                 "body": "In the panel section choose Pay as "
                         "you go or Manual; after activation the "
                         "panel address, username and password "
                         "are delivered here. Sign in and change "
                         "the password first."},
                {"title": "🤖 Set up the sales bot & plans",
                 "body": "Inside the reseller panel connect "
                         "your sales bot, create subscription "
                         "plans and prices, and enable payment "
                         "methods; customers buy from your bot."},
                {"title": "👛 Panel wallet & renewal",
                 "body": "With Pay as you go the fixed panel "
                         "cost and each active user are charged "
                         "per minute from the panel wallet; keep "
                         "it charged. With Manual, renew before "
                         "the term ends from this bot."},
                {"title": "👥 Manage customers & subscriptions",
                 "body": "Customers and their subscriptions are "
                         "managed inside the reseller panel, "
                         "with status, expiry and renewal there."},
            ]
            if cfg.get("education_panel_customized"):
                return _localize_education(
                    items, defaults_fa, defaults_en, lang)
            if items and items not in (defaults_fa, defaults_en):
                return _localize_education(
                    items, defaults_fa, defaults_en, lang)
            return defaults_fa if lang == "fa" else defaults_en
        items = list(cfg.get("education") or [])
        defaults_fa = [
            {"title": "🎮 ست‌کردن DNS روی کنسول",
             "body": "در تنظیمات شبکه کنسول، DNS را دستی کنید و "
                     "DNS اعلام‌شده در لینک اشتراک را وارد کنید؛ "
                     "قبلش از همان لینک «ثبت IP من» را بزنید."},
            {"title": "🌐 ست‌کردن DNS روی روتر",
             "body": "در پنل روتر بخش WAN/Internet، DNS دستی را "
                     "فعال و DNS اشتراک را وارد کنید؛ بعد روتر "
                     "را یک بار ری‌استارت کنید."},
            {"title": "📱 ست‌کردن DNS روی گوشی",
             "body": "در تنظیمات Wi-Fi شبکه، IP را دستی کنید و "
                     "DNS اشتراک را در بخش DNS وارد کنید."},
        ]
        defaults_en = [
            {"title": "🎮 Set DNS on a console",
             "body": "In the console network settings, choose "
                     "manual DNS and enter the DNS shown in your "
                     "subscription link; first press “Register my "
                     "IP” in that link."},
            {"title": "🌐 Set DNS on a router",
             "body": "In the router WAN/Internet panel, enable "
                     "manual DNS and enter your subscription DNS; "
                     "then restart the router once."},
            {"title": "📱 Set DNS on a phone",
             "body": "In the Wi-Fi network settings, use a manual "
                     "IP configuration and enter your subscription "
                     "DNS in the DNS field."},
        ]
        if cfg.get("education_customized"):
            return _localize_education(
                items, defaults_fa, defaults_en, lang)
        if items and items not in (defaults_fa, defaults_en):
            return _localize_education(
                items, defaults_fa, defaults_en, lang)
        return defaults_fa if lang == "fa" else defaults_en

    def show_education(self, conn, settings, token, chat_id, lang,
                       user_id, message_id=None, index=None,
                       section="dns"):
        section = self.menu_section(conn, section)
        suffix = "" if section == "dns" else ":panel"
        self.send_section_banner(settings, token, chat_id, "education")
        items = self.education_items(settings, lang, section)
        if index is not None and 0 <= index < len(items):
            item = items[index]
            self.present(
                token, chat_id, esc(
                    item["title"] + "\n\n" + item["body"]),
                kb([btn("⬅️ آموزش" if lang == "fa"
                        else "⬅️ Guides",
                        "ds:education" + suffix)],
                   [btn(tr(lang, "menu"),
                        "ds:section:panel" if section == "panel"
                        else "ds:menu")]),
                message_id,
                effect_id=self._effect(settings, "education"))
            return
        rows = [[btn(item["title"][:48],
                     "ds:edu:%s:%d" % (section, i))]
                for i, item in enumerate(items)]
        rows.append([btn(
            "سوالات متداول" if lang == "fa" else "FAQ",
            "ds:faq" + suffix)])
        if feature_on(settings, "rules"):
            rows.append([btn(tr(lang, "rules"), "ds:rules")])
        trust = trust_channel(settings)
        if trust.get("enabled") and trust.get("show_button") and \
                trust.get("link"):
            rows.append([{
                "text": "✅ " + (
                    trust.get("title") if trust.get("title") and
                    trust.get("title") != "کانال اعتماد خرید" else
                    ("کانال اعتماد خرید" if lang == "fa"
                     else "Purchase trust channel")),
                "url": trust["link"]}])
        rows.append([btn(tr(lang, "menu"),
                         "ds:section:panel" if section == "panel"
                         else "ds:menu")])
        intro_key = ("education_panel_intro"
                     if section == "panel" else "education_intro")
        self.present(
            token, chat_id,
            esc(custom_text(settings, intro_key, lang)),
            kb(*rows), message_id,
            effect_id=self._effect(settings, "education"))

    def show_support_departments(self, conn, settings, token,
                                 chat_id, lang, user_id,
                                 message_id=None, section="dns"):
        section = self.menu_section(conn, section)
        suffix = "" if section == "dns" else ":panel"
        if not feature_on(settings, "support") or \
                not feature_on(settings, "tickets"):
            self.present(token, chat_id, esc(
                "پشتیبانی فعلاً غیرفعال است." if lang == "fa"
                else "Support is currently disabled."),
                kb([btn(tr(lang, "menu"), "ds:menu")]), message_id)
            return
        cfg = settings.get("config") or {}
        deps = cfg.get("ticket_departments") or ["فروش"]
        rows = [[btn("🎫 " + department_label(dep, lang), "ds:support:%d" % i)]
                for i, dep in enumerate(deps)]
        rows.append([btn(
            "سوالات متداول" if lang == "fa" else "FAQ",
            "ds:faq" + suffix)])
        rows.append([btn(tr(lang, "menu"),
                         "ds:section:panel" if section == "panel"
                         else "ds:menu")])
        # Typing directly also works (default department); choosing
        # a department button overwrites this session.
        self.set_session(conn, user_id, "awaiting_support",
                         {"department": deps[0] if deps else "",
                          "section": section})
        conn.commit()
        custom = (cfg.get("support_text") or "").strip()
        text = ("💬 پشتیبانی\nدپارتمان را انتخاب کنید:"
                if lang == "fa" else
                "💬 Support\nChoose a department:")
        if custom:
            text = custom_text(settings, "support_text", lang) + \
                "\n\n" + text
        self.present(token, chat_id, esc(text), kb(*rows),
                     message_id,
                     effect_id=self._effect(settings, "support"))

    def show_referral(self, conn, settings, token, chat_id, lang,
                      user_id, message_id=None):
        self.send_section_banner(settings, token, chat_id, "referral")
        if not feature_on(settings, "referral"):
            self.show_menu(conn, settings, token, chat_id, lang,
                           user_id, message_id)
            return
        percent = int(settings.get("referral_percent") or 0)
        invited = conn.execute(
            "SELECT COUNT(*) AS c FROM sales_bot_users WHERE "
            "scope=? AND referrer_id=?",
            (self.scope, str(user_id))).fetchone()["c"]
        earned = conn.execute(
            "SELECT COALESCE(SUM(amount),0) AS s FROM "
            "sales_wallet_tx WHERE scope=? AND telegram_user_id=? "
            "AND kind='referral'",
            (self.scope, str(user_id))).fetchone()["s"]
        username = (settings.get("bot_username") or "").lstrip("@")
        link = ("https://t.me/%s?start=ref_%s" % (username, user_id)
                if username else "")
        if lang == "fa":
            lines = [esc(custom_text(settings, "referral_intro", lang)),
                     "با لینک شما خرید کنند، %d٪ مبلغ خرید به کیف "
                     "پول شما اضافه می‌شود." % percent,
                     "دعوت‌شده‌ها: %d" % invited,
                     "درآمد شما: %s" % fmt_price(earned, lang)]
            if link:
                lines += ["", "لینک دعوت شما:",
                          "<code>%s</code>" % esc(link)]
        else:
            lines = [esc(custom_text(settings, "referral_intro", lang)),
                     "Earn %d%% of purchases made through your link, "
                     "credited to your wallet." % percent,
                     "Invited: %d" % invited,
                     "Earned: %s" % fmt_price(earned, lang)]
            if link:
                lines += ["", "Your invite link:",
                          "<code>%s</code>" % esc(link)]
        self.present(token, chat_id, "\n".join(
            esc(line) if "<code>" not in line else line
            for line in lines),
            kb([btn("⬅️ کیف پول" if lang == "fa" else "⬅️ Wallet", "ds:wallet")],
               [btn(tr(lang, "menu"), "ds:menu")]),
            message_id,
            effect_id=self._effect(settings, "referral"))

    def my_subs(self, conn, user_id):
        if self.scope == MAIN:
            return conn.execute(
                "SELECT * FROM node_users WHERE telegram_user_id=? "
                "AND (reseller_id='' OR reseller_id IS NULL) "
                "ORDER BY created_at LIMIT 20", (str(user_id),)).fetchall()
        return conn.execute(
            "SELECT * FROM node_users WHERE telegram_user_id=? AND "
            "reseller_id=? ORDER BY created_at LIMIT 20",
            (str(user_id), self.scope)).fetchall()

    def show_my_subs(self, conn, settings, token, chat_id, lang,
                     user_id, message_id=None, view="hub"):
        self.send_section_banner(settings, token, chat_id, "mysubs")
        if self.scope != MAIN:
            view = "subs"
        subs = self.my_subs(conn, user_id)
        reseller = None
        if self.scope == MAIN:
            reseller = conn.execute(
                "SELECT * FROM resellers WHERE telegram_user_id=? "
                "AND telegram_user_id<>'' ORDER BY created_at "
                "LIMIT 1", (str(user_id),)).fetchone()
        if view == "hub":
            # Panels entry only when panels exist for this
            # buyer: an existing panel stays visible even if
            # new panel sales are paused, but a buyer with no
            # panel is not offered a disabled section.
            show_panels = reseller is not None or \
                kind_allowed(conn, self.scope, "reseller")
            text = (("🎮 <b>اشتراک‌ها و پنل‌های من</b>\n"
                     "کدام را می‌خواهید ببینید?")
                    if lang == "fa" else
                    ("🎮 <b>My subscriptions & panels</b>\n"
                     "Which would you like to view?"))
            rows = []
            if show_panels:
                rows.append([btn("👑 پنل‌های من" if lang == "fa" else "👑 My panels", "ds:mypanels")])
            rows += [
                [btn("🎮 اشتراک‌های من" if lang == "fa" else "🎮 My subscriptions", "ds:mysubslist")],
                [btn(tr(lang, "menu"), "ds:menu")],
            ]
            self.present(token, chat_id, text, kb(*rows),
                         message_id,
                         effect_id=self._effect(settings,
                                                "my_subs"))
            return
        if view == "subs" and not subs:
            text = (("🎮 <b>اشتراک‌های من</b>\n"
                     "هنوز اشتراکی ندارید.\n"
                     "قدم بعدی: یک پلن گیمینگ بخرید یا تست "
                     "رایگان بگیرید.") if lang == "fa" else
                    ("🎮 <b>My subscriptions</b>\n"
                     "You have no subscription yet.\n"
                     "Next step: buy a gaming plan or take a "
                     "free trial."))
            rows = [[btn("⚡ خرید اشتراک DNS" if lang == "fa"
                         else "⚡ Buy DNS subscription",
                         "ds:offers:dns")]]
            if feature_on(settings, "trial") and \
                    int(settings.get("trial_days") or 0) > 0:
                rows.append([btn(tr(lang, "trial"), "ds:trial")])
            rows.append([btn(tr(lang, "menu"), "ds:menu")])
            self.present(token, chat_id, text, kb(*rows),
                         message_id,
                         effect_id=self._effect(settings,
                                                "my_subs"))
            return
        if view == "panels" and reseller is None:
            text = (("👑 <b>پنل‌های من</b>\n"
                     "هنوز پنلی ندارید.\n"
                     "قدم بعدی: از بخش خرید، پنل نمایندگی "
                     "بسازید.") if lang == "fa" else
                    ("👑 <b>My panels</b>\n"
                     "You have no panel yet.\n"
                     "Next step: create a reseller panel from "
                     "the buy section."))
            rows = []
            if kind_allowed(conn, self.scope, "reseller"):
                rows.append([btn("👑 ساخت پنل" if lang == "fa" else "👑 Create panel", "ds:panel")])
            rows.append([btn(tr(lang, "menu"),
                             "ds:section:panel")])
            self.present(token, chat_id, text, kb(*rows),
                         message_id,
                         effect_id=self._effect(settings,
                                                "my_panels"))
            return
        now = self.app.now()
        lines = [("👑 <b>پنل‌های من</b>" if view == "panels"
                  else "🎮 <b>اشتراک‌های من</b>")
                 if lang == "fa" else
                 ("👑 <b>My panels</b>" if view == "panels"
                  else "🎮 <b>My subscriptions</b>")]
        rows = []
        for user in (subs if view == "subs" else []):
            status = master.user_status_key(user, now)
            label = {"active": "✅", "disabled": "⛔",
                     "expired": "⌛"}.get(status, "•")
            status_text = ({
                "active": "فعال", "disabled": "غیرفعال",
                "expired": "منقضی"} if lang == "fa" else {
                "active": "Active", "disabled": "Disabled",
                "expired": "Expired"}).get(status, status)
            lines.append(
                (("\n%s <b>اشتراک</b> <code>%s</code>"
                  "\nوضعیت: %s · پلن: %s"
                  "\nانقضا: %s") if lang == "fa" else
                 ("\n%s <b>Subscription</b> <code>%s</code>"
                  "\nStatus: %s · Plan: %s"
                  "\nExpires: %s")) % (
                    label, esc(user["username"]),
                    esc(status_text),
                    esc(master.plan_label(user["plan"], lang)),
                    esc(fmt_jalali_ts(user["expires_at"], lang))
                    if user["expires_at"] else
                    ("نامحدود" if lang == "fa" else "Unlimited")))
            rows.append([btn(
                ("📋 جزئیات %s" if lang == "fa"
                 else "📋 Details %s") % user["username"],
                "ds:sub:" + user["id"])])
            if kind_allowed(conn, self.scope, "dns") and \
                    user["expires_at"]:
                rows.append([btn(
                    "%s %s" % (tr(lang, "renew"), user["username"]),
                    "ds:renew:u:" + user["id"])])
        if view == "panels" and reseller is not None:
            wallet, active = master.reseller_wallet_state(
                conn, reseller, now)
            conn.commit()
            if wallet["billing_mode"] == "legacy":
                lines.append(
                    (("\n👑 <b>پنل شما</b> <code>%s</code>"
                      "\nموجودی کیف پول پنل: <b>%s تومان</b>"
                      "\nوضعیت: %s · انقضا: %s"
                      "\nقدم بعدی: برای فعال‌ماندن پنل، کیف پول "
                      "پنل را شارژ کنید.") if lang == "fa" else
                     ("\n👑 <b>Your panel</b> <code>%s</code>"
                      "\nPanel wallet balance: <b>%s Toman</b>"
                      "\nStatus: %s · Expires: %s"
                      "\nNext step: charge the panel wallet to "
                      "keep it active.")) % (
                        esc(reseller["username"]),
                        esc(master.fmt_micro(
                            wallet["balance_micro"])),
                        ("✅ فعال" if active else "⛔ متوقف")
                        if lang == "fa" else
                        ("✅ Active" if active else "⛔ Stopped"),
                        esc(fmt_jalali_ts(reseller["expires_at"], lang))
                        if reseller["expires_at"] else
                        ("نامحدود" if lang == "fa"
                         else "Unlimited")))
            else:
                lines.append(
                    (("\n👑 <b>پنل شما</b> <code>%s</code>"
                      "\nموجودی کیف پول پنل: <b>%s تومان</b>"
                      "\nوضعیت: %s%s") if lang == "fa" else
                     ("\n👑 <b>Your panel</b> <code>%s</code>"
                      "\nPanel wallet balance: <b>%s Toman</b>"
                      "\nStatus: %s%s")) % (
                        esc(reseller["username"]),
                        esc(master.fmt_micro(
                            wallet["balance_micro"])),
                        ("✅ فعال" if active else "⛔ متوقف")
                        if lang == "fa" else
                        ("✅ Active" if active else "⛔ Stopped"),
                        "" if active else
                        ("\nقدم بعدی: کیف پول پنل را شارژ کنید "
                         "تا پنل و کاربرانش دوباره فعال شوند."
                         if lang == "fa" else
                         "\nNext step: charge the panel wallet "
                         "so the panel and its users reactivate.")))
            if kind_allowed(conn, self.scope, "reseller"):
                rows.append([btn(
                    "➕ شارژ کیف پول پنل" if lang == "fa"
                    else "➕ Charge panel wallet",
                    "ds:panelcharge")])
            rows.append([btn(
                "🔑 بازنشانی رمز پنل" if lang == "fa"
                else "🔑 Reset panel password",
                "ds:resetpw:" + reseller["id"])])
        rows.append([btn(tr(lang, "orders"), "ds:orders")])
        rows.append([btn(tr(lang, "menu"),
                         "ds:section:panel" if view == "panels"
                         else "ds:menu")])
        self.present(
            token, chat_id, "\n".join(lines), kb(*rows),
            message_id,
            effect_id=self._effect(
                settings,
                "my_panels" if view == "panels" else "my_subs"))

    def show_sub_details(self, conn, settings, token, chat_id,
                         lang, user_id, sub_id, message_id=None):
        user = master.get_node_user(conn, sub_id)
        owner = "" if self.scope == MAIN else self.scope
        if user is None or str(user["telegram_user_id"] or "") != \
                str(user_id) or (user["reseller_id"] or "") != owner:
            self.show_my_subs(conn, settings, token, chat_id, lang,
                              user_id, message_id)
            return
        now = self.app.now()
        usage = int(user["usage_bytes"] or 0)
        cap = int(user["traffic_cap_bytes"] or 0)
        days = "—"
        if user["expires_at"]:
            days = str(max(0, (int(user["expires_at"]) - now +
                               86399) // 86400))
        url = subscription_url(self.app, conn, user, self.scope)
        conn.commit()
        active = master.user_status_key(user, now) == "active"
        if lang == "fa":
            lines = [
                "🎮 <b>%s</b>" % esc(user["username"]),
                "وضعیت: %s" % ("فعال" if active
                                else "غیرفعال/منقضی"),
                "انقضا: %s · %s روز مانده" % (
                    esc(fmt_jalali_ts(user["expires_at"], lang))
                    if user["expires_at"] else "—", days),
                "مصرف: %s از %s" % (
                    esc(master.human_bytes(usage)),
                    esc(master.human_bytes(cap)) if cap
                    else "نامحدود"),
                "دستگاه: %d" % effective_max_clients(
                    self.scope, user["max_clients"]),
                "لینک اشتراک:\n<code>%s</code>" % esc(url),
            ]
        else:
            lines = [
                "🎮 <b>%s</b>" % esc(user["username"]),
                "Status: %s" % ("Active" if active
                                 else "Disabled/expired"),
                "Expires: %s · %s days left" % (
                    esc(fmt_jalali_ts(user["expires_at"], lang))
                    if user["expires_at"] else "—", days),
                "Usage: %s of %s" % (
                    esc(master.human_bytes(usage)),
                    esc(master.human_bytes(cap)) if cap
                    else "unlimited"),
                "Devices: %d" % effective_max_clients(
                    self.scope, user["max_clients"]),
                "Subscription link:\n<code>%s</code>" % esc(url),
            ]
        auto = bool(user["auto_renew"]) if \
            "auto_renew" in user.keys() else False
        _ar_price = auto_renew_price(conn, user)
        _ar_cap = _auto_renew_cap(user)
        if lang == "fa":
            lines.append(
                "تمدید خودکار: %s" % (
                    ("روشن · حداکثر %s از کیف پول"
                     % fmt_price(_ar_cap, lang))
                    if auto and _ar_cap > 0 else
                    "روشن" if auto else
                    ("خاموش · مبلغ فعلی %s"
                     % fmt_price(_ar_price, lang))
                    if _ar_price else "خاموش"))
        else:
            lines.append(
                "Auto-renew: %s" % (
                    ("on · up to %s from wallet"
                     % fmt_price(_ar_cap, lang))
                    if auto and _ar_cap > 0 else
                    "on" if auto else
                    ("off · current price %s"
                     % fmt_price(_ar_price, lang))
                    if _ar_price else "off"))
        rows = []
        if ((settings.get("config") or {}).get("misc") or {}).get(
                "get_link_button", True) and url:
            rows.append([{"text": "🔗 دریافت لینک اشتراک"
                          if lang == "fa" else
                          "🔗 Get subscription link",
                          "url": url}])
        if user["expires_at"]:
            rows.append([btn(tr(lang, "renew"),
                             "ds:renew:u:" + user["id"])])
        rows += [
            [btn("📨 ارسال دوباره تحویل" if lang == "fa"
                 else "📨 Resend delivery",
                 "ds:redeliver:" + user["id"])],
            [btn("🧹 بازنشانی IP ثبت‌شده" if lang == "fa"
                 else "🧹 Reset registered IPs",
                 "ds:resetip:" + user["id"])],
            [btn((("🔕 خاموش‌کردن تمدید خودکار" if auto else
                   "🔔 روشن‌کردن تمدید خودکار از کیف پول")
                  if lang == "fa" else
                  ("🔕 Turn off auto-renew" if auto else
                   "🔔 Turn on wallet auto-renew")),
                 "ds:autorenew:" + user["id"])],
            [btn(tr(lang, "back"), "ds:mysubs")],
        ]
        self.present(token, chat_id, "\n".join(lines), kb(*rows),
                     message_id)

    def _gift_code_message(self, conn, settings, token, chat_id,
                           lang, user, text):
        try:
            amount = redeem_gift_code(
                conn, self.scope, text, user.get("id"),
                now=self.app.now())
        except ProvisionError as exc:
            # Undo any partial write: the webhook handler commits
            # at the end, so a failed redemption must not leave
            # a burned code/redemption behind.
            conn.rollback()
            self.send(token, chat_id,
                      esc(buyer_error_text(exc, lang)))
            return True
        self.clear_session(conn, user.get("id"))
        conn.commit()
        self.send(token, chat_id, esc(
            ("🎁 کد هدیه اعمال شد؛ %s به کیف پول شما اضافه شد."
             % fmt_price(amount, lang)) if lang == "fa" else
            ("🎁 Gift code applied; %s added to your wallet."
             % fmt_price(amount, lang))),
            kb([btn(tr(lang, "wallet"), "ds:wallet")],
               [btn(tr(lang, "menu"), "ds:menu")]))
        return True

    def show_orders(self, conn, settings, token, chat_id, lang,
                    user_id, message_id=None):
        self.send_section_banner(settings, token, chat_id, "orders")
        rows_data = conn.execute(
            "SELECT * FROM sales_orders WHERE owner=? AND "
            "telegram_user_id=? ORDER BY created_at DESC LIMIT 10",
            (self.scope, str(user_id))).fetchall()
        if not rows_data:
            text = ("سفارشی ندارید." if lang == "fa"
                    else "No orders yet.")
            self.present(token, chat_id, esc(text),
                         kb([btn("⬅️ کیف پول" if lang == "fa" else "⬅️ Wallet", "ds:wallet")]),
                         message_id)
            return
        lines, rows = [esc(custom_text(settings, "orders_intro", lang))], []
        for order in rows_data:
            status = master.order_status_label(order["status"], lang)
            lines.append("🧾 <code>%s</code> · %s · %s · %s" % (
                esc(order_code(order["id"])),
                esc(order["offer_title"] or order["kind"]),
                esc(fmt_price(order["price"], lang)), esc(status)))
            if order_split_text(order, lang):
                lines.append("   " + esc(
                    order_split_text(order, lang)))
            if order["status"] == "rejected":
                reason = REJECT_REASONS.get(
                    order["reject_reason"], REJECT_REASONS["other"])
                lines.append("   ❌ %s" % esc(
                    reason[0] if lang == "fa" else reason[1]))
                if split_base_method(
                        order["payment_method"]) == "card":
                    rows.append([btn(
                        "%s %s" % (tr(lang, "resend_receipt"),
                                   order_code(order["id"])),
                        "ds:resend:" + order["id"])])
        rows.append([btn("⬅️ کیف پول" if lang == "fa" else "⬅️ Wallet", "ds:wallet")])
        self.present(token, chat_id, "\n".join(lines), kb(*rows),
                     message_id)

    def notify_trust_purchase(self, conn, settings, token, order):
        trust = trust_channel(settings)
        if not trust.get("enabled") or not trust.get(
                "post_purchases") or not trust.get("chat"):
            return False
        # Anonymized: no buyer id, username, link or credentials.
        kind = {"dns": "اشتراک DNS گیمینگ",
                "reseller": "پنل نمایندگی",
                "wallet": "شارژ کیف پول",
                "panel_wallet": "شارژ کیف پول پنل"}.get(
                    order["kind"], "خرید")
        text = ("✅ خرید موفق\n%s\nمبلغ: %s\nکد سفارش: %s\n%s"
                % (kind, fmt_price(order["price"]),
                   order_code(order["id"]),
                   custom_text(settings, "trust_intro")))
        try:
            self.send(token, trust["chat"], esc(text))
            return True
        except RuntimeError:
            return False

    # -- admin ---------------------------------------------------------
    def notify_admins(self, conn, settings, token, text,
                      markup=None):
        sent = 0
        for admin_id in admin_ids(conn, settings):
            try:
                self.send(token, admin_id, text, markup)
                sent += 1
            except RuntimeError:
                continue
        return sent

    def notify_admin_order(self, conn, settings, token, order):
        """Notify admins; returns how many notifications landed.

        A pending card order — wallet and panel-wallet charges
        included — always carries approve+reject buttons. A failed
        photo send falls back to a text message with the same
        buttons, so the receipt is never silently invisible; the
        caller tells the buyer when no admin could be reached."""
        targets = admin_ids(conn, settings)
        lang = "fa"
        split_line = order_split_text(order, lang)
        text = (
            "🧾 سفارش جدید <code>%s</code>\n%s\nمبلغ: %s%s\n"
            "خریدار: %s (<code>%s</code>)%s" % (
                esc(order_code(order["id"])),
                esc(order["offer_title"] or order["kind"]),
                esc(fmt_price(order["price"], lang)),
                ("\n" + esc(split_line)) if split_line else "",
                esc("@" + order["telegram_username"]
                    if order["telegram_username"] else "—"),
                esc(order["telegram_user_id"]),
                ("\nتمدید است." if order["renew_user_id"] or
                 order["renew_reseller_id"] else "")))
        text += "\nروش پرداخت: %s" % esc(payment_method_label(
            order["payment_method"], lang, settings))
        if order["status"] == "pending" and \
                split_base_method(
                    order["payment_method"]) == "card":
            # Every pending card receipt is manually approvable,
            # wallet/panel-wallet charges included; a wallet or
            # gateway order has no receipt to check.
            markup = kb(
                [btn("✅ بررسی و تأیید",
                     "ds:adm:ok:" + order["id"]),
                 btn(tr(lang, "reject"),
                     "ds:adm:no:" + order["id"])])
        elif order["status"] == "pending":
            markup = kb([btn(tr(lang, "reject"),
                             "ds:adm:no:" + order["id"])])
        else:
            markup = None
        sent = 0
        for admin_id in targets:
            try:
                if order["receipt_file_id"] and str(
                        order["receipt_file_id"]).startswith(
                        "data:image/"):
                    import base64 as _b64
                    raw = _b64.b64decode(
                        str(order["receipt_file_id"]).split(
                            ",", 1)[1])
                    master.telegram_send_document(
                        token, admin_id, "receipt.jpg", raw,
                        caption="🧾 عکس رسید سفارش %s" %
                        order_code(order["id"]),
                        transport=self.transport)
                    self.send(token, admin_id, text, markup)
                elif order["receipt_file_id"] and \
                        order["receipt_kind"] in ("photo", "document"):
                    method = "sendPhoto" if \
                        order["receipt_kind"] == "photo" else \
                        "sendDocument"
                    field = "photo" if method == "sendPhoto" \
                        else "document"
                    # Short caption only: slicing the full HTML
                    # text could cut a tag in half and Telegram
                    # would reject the whole notification.
                    self.api(token, method, {
                        "chat_id": admin_id, field:
                        order["receipt_file_id"],
                        "caption": "🧾 عکس رسید سفارش %s" %
                        order_code(order["id"])})
                    self.send(token, admin_id, text, markup)
                else:
                    body = text
                    if order["receipt_text"]:
                        body += "\n\nرسید:\n%s" % esc(
                            order["receipt_text"][:1500])
                    self.send(token, admin_id, body, markup)
                sent += 1
            except Exception:
                # Photo/document failed: the admin must still see
                # the order and be able to approve it; the receipt
                # image itself is viewable in the web panel.
                try:
                    self.send(token, admin_id, text + esc(
                        "\n⚠️ ارسال عکس رسید ناموفق بود؛ عکس رسید "
                        "در پنل تحت وب ربات ← سفارش‌ها قابل مشاهده "
                        "است."), markup)
                    sent += 1
                except Exception:
                    continue
        cfg = settings.get("config") or {}
        if (cfg.get("misc") or {}).get("receipt_to_topic"):
            self.report_event(conn, settings, token, "purchase",
                              text)
        if order["status"] == "pending" and not sent:
            try:
                log_admin(conn, self.scope, "system",
                          "receipt_notify_failed",
                          order_code(order["id"]),
                          now=self.app.now())
                conn.commit()
            except Exception:
                conn.rollback()
        return sent

    # -- full in-bot admin panel ---------------------------------------
    # Every seller setting that is safe in chat is manageable here
    # with step-by-step glass buttons. Secrets (bot token, gateway
    # merchant credentials) are deliberately web-panel only.
    # Reseller bots never see panel-sale settings.
    def _log(self, conn, actor, action, detail=""):
        log_admin(conn, self.scope, actor, action, detail,
                  now=self.app.now())

    def _fresh(self, conn):
        return settings_for(self.app, conn, self.scope)

    def _save_seller(self, conn, key, value):
        main_keys = {
            "card_number": "dns_sales_card_number",
            "card_holder": "dns_sales_card_holder",
            "support": "dns_sales_support",
            "welcome": "dns_sales_welcome",
            "rules": "dns_sales_rules",
            "faq": "dns_sales_faq",
            "banner": "dns_sales_banner",
            "trial_days": "dns_sales_trial_days",
            "trial_plan": "dns_sales_trial_plan",
            "referral_percent": "dns_sales_referral_percent",
            "pause_dns": "dns_sales_pause_dns",
            "pause_panel": "dns_sales_pause_panel",
            "sell_mode": "dns_sales_sell_mode",
            "panel_trial_days": "dns_sales_panel_trial_days",
            "panel_trial_max_users":
                "dns_sales_panel_trial_max_users",
            "panel_sales_cap": "dns_sales_panel_sales_cap",
            "panel_max_users": "dns_sales_panel_max_users",
            "panel_min_balance": "dns_sales_panel_min_balance",
            "panel_price_per_user_month":
                "dns_sales_panel_price_per_user_month",
            "panel_discount_3m": "dns_sales_panel_discount_3m",
            "panel_discount_6m": "dns_sales_panel_discount_6m",
            "panel_discount_12m": "dns_sales_panel_discount_12m",
            "panel_qty_threshold": "dns_sales_panel_qty_threshold",
            "panel_qty_discount": "dns_sales_panel_qty_discount",
            "payg_display_dns_price":
                "dns_sales_payg_display_dns_price",
            "payg_fixed_hourly": "dns_sales_payg_fixed_hourly",
            "payg_user_hourly": "dns_sales_payg_user_hourly",
            "payg_min_charge": "dns_sales_payg_min_charge",
            "panel_default_node_mode":
                "dns_sales_panel_default_node_mode",
        }
        reseller_cols = {
            "card_number": "bot_card_number",
            "card_holder": "bot_card_holder",
            "support": "bot_support",
            "welcome": "bot_welcome",
            "rules": "bot_rules",
            "faq": "bot_faq",
            "banner": "bot_banner",
            "trial_days": "bot_trial_days",
            "trial_plan": "bot_trial_plan",
            "referral_percent": "bot_referral_percent",
            "pause_dns": "bot_pause_dns",
        }
        if self.scope == MAIN:
            if key not in main_keys:
                return False
            master.set_setting(conn, main_keys[key], str(value))
            return True
        if key not in reseller_cols:
            return False
        conn.execute(
            "UPDATE resellers SET %s=?,updated_at=? WHERE id=?"
            % reseller_cols[key],
            (value, self.app.now(), self.scope))
        return True

    def _adm_rows(self, settings):
        return [
            [btn("💖 حمایت مالی (دونیت)", "ds:adm:sec:donate")],
            [btn("🚦 آمادگی فروش", "ds:adm:sec:readiness"),
             btn("📁 مدیریت پنل‌ها و سرورها",
                 "ds:adm:sec:panels")],
            [btn("🏢 فروشگاه و مالی", "ds:adm:sec:shop")],
            [btn("👥 مدیریت کاربران", "ds:adm:sec:users")],
            [btn("📚 بخش آموزش", "ds:adm:sec:education"),
             btn("👍 بخش پشتیبانی", "ds:adm:sec:support")],
            [btn("📣 کانال و اطلاع‌رسانی",
                 "ds:adm:sec:channel")],
            [btn("⚙️ تنظیمات فنی و ربات",
                 "ds:adm:sec:technical")],
            [btn("🏠 بازگشت به منوی اصلی", "ds:menu")],
        ]

    def show_admin(self, conn, settings, token, chat_id, lang,
                   message_id=None, intro=""):
        stats = owner_stats(conn, self.scope)
        lines = []
        if intro:
            lines.append(intro)
        lines.append("🛠 مدیریت ربات — مدیریت فروش")
        lines.append("سفارش در انتظار: %d · تأییدشده: %d · "
                     "درآمد: %s" % (stats["pending"],
                                     stats["approved"],
                                     fmt_price(stats["revenue"])))
        lines.append("فروش اشتراک: %d · %s" % (
            stats["dns"]["approved"],
            fmt_price(stats["dns"]["revenue"])))
        if self.scope == MAIN:
            labels = {"both": "هم پنل و هم اشتراک",
                      "dns": "فقط اشتراک", "panel": "فقط پنل"}
            lines.append("فروش پنل: %d · %s" % (
                stats["panel"]["approved"],
                fmt_price(stats["panel"]["revenue"])))
            lines.append("حالت فروش: %s" %
                         labels[sell_mode_for(conn, MAIN)])
        methods = payment_methods(settings)
        lines.append("روش‌های پرداخت فعال: %s" % (
            "، ".join(label for _m, label in methods)
            if methods else "هیچ‌کدام ⚠️"))
        self.present(token, chat_id, esc("\n".join(lines)),
                     kb(*self._adm_rows(settings)), message_id)

    # One-step-back parents: every admin page returns exactly one
    # level up (e.g. sales -> shop settings -> admin panel).
    ADMIN_PARENTS = {
        "donate": None, "readiness": None,
        "panels": None, "shop": None,
        "users": None, "education": None, "support": None,
        "channel": None, "technical": None,
        "sales": "shop", "plans": "shop", "pay": "shop",
        "discount": "shop", "referral": "shop",
        "panel": "panels", "stats": "shop",
        "wallet": "shop", "tickets": "support",
        "join": "channel", "bcast": "channel",
        "admins": "technical", "tools": "technical",
        "features": "technical",
    }
    ADMIN_PARENT_LABELS = {
        None: "⬅️ مدیریت ربات", "shop": "⬅️ فروشگاه و مالی",
        "panels": "⬅️ پنل‌ها و سرورها",
        "support": "⬅️ بخش پشتیبانی",
        "channel": "⬅️ کانال و اطلاع‌رسانی",
        "technical": "⬅️ تنظیمات فنی و ربات",
        "education": "⬅️ بخش آموزش",
        "panels": "⬅️ پنل‌ها و سرورها", "users": "⬅️ کاربران",
    }

    def _sec_back(self, section=None):
        parent = self.ADMIN_PARENTS.get(section)
        if section and section.startswith("edu_"):
            parent = "education"
        if parent:
            return [btn(self.ADMIN_PARENT_LABELS[parent],
                        "ds:adm:sec:" + parent)]
        return [btn("⬅️ مدیریت ربات", "ds:adm")]

    def _toggle_btn(self, label, on, data):
        return btn(("✅ " if on else "⛔ ") + label, data)


    def _online_gateways(self, conn):
        now = self.app.now()
        if self.scope == MAIN:
            rows = conn.execute(
                "SELECT * FROM gateways WHERE enabled=1 AND "
                "approval_status='approved'").fetchall()
        else:
            # Assigned nodes (master or shared by the admin)
            # plus, in own mode, the reseller's own gateways --
            # the same union reseller_allowed_node_ids uses, so
            # a sub-reseller on a shared node sees it online.
            rows = conn.execute(
                "SELECT g.* FROM gateways g JOIN nodes n "
                "ON n.gateway_id=g.id JOIN reseller_nodes rn "
                "ON rn.node_id=n.id WHERE rn.reseller_id=? "
                "AND g.enabled=1 AND n.enabled=1 AND "
                "g.approval_status='approved'",
                (self.scope,)).fetchall()
            reseller = master.get_reseller(conn, self.scope)
            if reseller and reseller["node_mode"] == "own":
                rows = list(rows) + conn.execute(
                    "SELECT * FROM gateways WHERE enabled=1 AND "
                    "approval_status='approved' AND "
                    "owner_reseller_id=?",
                    (self.scope,)).fetchall()
        seen = {}
        for row in rows:
            seen[row["id"]] = row
        rows = list(seen.values())
        return rows, [g for g in rows
                      if master.gateway_serving(
                          conn, g, now,
                          "" if self.scope == MAIN
                          else self.scope)]

    def _readiness_items(self, conn, settings, lang="fa"):
        cfg = settings.get("config") or {}
        methods = payment_methods(settings)
        import gateways as gw
        gateway_ok = any(
            (entry or {}).get("enabled") and
            gw._configured(gw_id, entry or {})
            for gw_id, entry in
            (settings.get("gateways") or {}).items())
        card_ok = bool(cfg.get("pay_card") and
                       valid_card(settings.get("card_number")) and
                       settings.get("card_holder"))
        offers = [o for o in list_offers(conn, self.scope, "dns")
                  if o["enabled"]]
        gateways, online = self._online_gateways(conn)
        webhook = str(settings.get("webhook_status") or "")
        labels = {
            "token": ("توکن ربات", "Bot token"),
            "webhook": ("وبهوک ربات", "Bot webhook"),
            "plan": ("پلن فعال", "Active plan"),
            "method": ("روش پرداخت فعال", "Active payment method"),
            "pay_ready": ("کارت یا درگاه آماده",
                          "Card or gateway ready"),
            "join": ("کانال جوین اجباری", "Forced-join channel"),
            "miniapp": ("مینی‌اپ", "Mini App"),
            "node": ("نود آنلاین", "Online node"),
            "rules": ("متن قوانین (در پنل تحت وب)",
                      "Rules text (in the web panel)"),
        }
        def label(key):
            return labels[key][0 if lang == "fa" else 1]
        return [
            (label("token"), bool(settings.get("token")),
             "technical"),
            (label("webhook"), webhook == "connected",
             "technical"),
            (label("plan"), bool(offers), "plans"),
            (label("method"), bool(methods), "pay"),
            (label("pay_ready"), card_ok or gateway_ok, "pay"),
            (label("join"), True, "join"),
            (label("miniapp"),
             bool(cfg.get("miniapp_enabled", True)), "sales"),
            (label("node"), bool(online), "panels"),
            (label("rules"),
             bool(rules_text(settings, lang).strip()), "shop"),
        ]

    def _show_admin_hub(self, conn, settings, token, chat_id,
                        lang, section, message_id=None, intro=""):
        cfg = settings.get("config") or {}
        lines = [intro] if intro else []
        rows = []
        if section == "readiness":
            lines.append("🚦 آمادگی فروش" if lang == "fa"
                         else "🚦 Sales readiness")
            for label, ok, target in self._readiness_items(
                    conn, settings, lang):
                detail = ""
                if target == "join":
                    count = len(cfg.get("join_channels") or [])
                    if lang == "fa":
                        detail = (" (%d کانال)" % count if count
                                  else " (اختیاری، فعال نیست)")
                    else:
                        detail = (" (%d channels)" % count if count
                                  else " (optional, not enabled)")
                lines.append("%s %s%s" % (
                    "✅" if ok else "❌", label, detail))
                rows.append([btn(
                    ("تنظیم: " if lang == "fa" else "Configure: ")
                    + label, "ds:adm:sec:" + target)])
        elif section == "donate":
            lines.append("💖 حمایت مالی (دونیت)")
            url = cfg.get("donate_url") or ""
            lines.append("لینک حمایت: %s" % (url or "تنظیم نشده"))
            if url:
                rows.append([{"text": "💖 باز کردن لینک حمایت",
                              "url": url}])
            rows.append([btn("✏️ تنظیم لینک حمایت",
                             "ds:adm:set:donate_url")])
        elif section == "finance":
            # Merged into shop: old buttons land in the one place.
            return self._show_admin_hub(
                conn, settings, token, chat_id, lang, "shop",
                message_id, intro=intro)
        elif section == "shop":
            stats = owner_stats(conn, self.scope)
            lines += ["🏢 فروشگاه و مالی",
                      "درآمد تأییدشده: %s · سفارش در انتظار: %d"
                      % (fmt_price(stats["revenue"]),
                         stats["pending"])]
            rows = [
                [btn("🛒 فروش و حالت فروش",
                     "ds:adm:sec:sales")],
                [btn("🏷 پلن‌ها و قیمت‌ها",
                     "ds:adm:sec:plans"),
                 btn("💳 روش‌های پرداخت", "ds:adm:sec:pay")],
                [btn("👛 کیف پول", "ds:adm:sec:wallet"),
                 btn("🧾 سفارش‌های در انتظار",
                     "ds:adm:pending")],
                [btn("🎁 تخفیف و کمپین",
                     "ds:adm:sec:discount"),
                 btn("👥 زیرمجموعه‌گیری",
                     "ds:adm:sec:referral")],
                [btn("📊 آمار و گزارش", "ds:adm:sec:stats")],
            ]
            lines.append("🎨 ظاهر، چیدمان، بنر و متن‌ها در پنل "
                         "تحت وب ربات تنظیم می‌شوند.")
        elif section == "support":
            open_count = conn.execute(
                "SELECT COUNT(*) AS c FROM sales_tickets WHERE "
                "scope=? AND status='open'",
                (self.scope,)).fetchone()["c"]
            lines += ["👍 بخش پشتیبانی",
                      "تیکت باز: %d" % open_count,
                      "آیدی پشتیبانی: %s" %
                      (settings.get("support") or "—")]
            rows = [[btn("🎫 تیکت‌ها", "ds:adm:sec:tickets")]]
            lines.append("آیدی و متن پشتیبانی در پنل تحت وب "
                         "ربات ← محتوا ← متن‌ها تنظیم می‌شود.")
            lines.append("دپارتمان‌ها: " + "، ".join(
                cfg.get("ticket_departments") or []))
            for idx, dep in enumerate(
                    cfg.get("ticket_departments") or []):
                rows.append([btn("🗑 دپارتمان " + dep,
                                 "ds:adm:deptdel:%d" % idx)])
            rows.append([btn("➕ افزودن دپارتمان",
                             "ds:adm:set:dept_add")])
        elif section == "channel":
            lines.append("📣 کانال و اطلاع‌رسانی")
            rows = [
                [btn("📢 جوین اجباری کانال",
                     "ds:adm:sec:join")],
                [btn("📣 پیام همگانی", "ds:adm:sec:bcast")],
                [btn("🧾 گروه گزارش و تاپیک‌ها",
                     "ds:adm:set:report_group")],
            ]
            lines.append("بنر، متن و کانال اعتماد در پنل تحت "
                         "وب ربات ← محتوا تنظیم می‌شوند.")
            rg = cfg.get("report_group") or {}
            lines.append("گروه گزارش: %s · تاپیک‌ها: %s" % (
                rg.get("chat") or "تنظیم نشده",
                rg.get("topics") or "—"))
        elif section == "technical":
            lines += ["⚙️ تنظیمات فنی و ربات",
                      "ربات: @%s" %
                      (settings.get("bot_username") or "—"),
                      "وبهوک: %s" %
                      (settings.get("webhook_status") or
                       "ثبت نشده"),
                      "مینی‌اپ: %s" % (
                          "روشن" if cfg.get(
                              "miniapp_enabled", True)
                          else "خاموش")]
            rows = [
                [btn("🧪 تست اتصال ربات", "ds:adm:conntest"),
                 btn("🖥 وضعیت سرورها", "ds:adm:servers")],
                [btn("🛡 ادمین‌های ربات",
                     "ds:adm:sec:admins"),
                 btn("🧾 لاگ ادمین‌ها", "ds:adm:log")],
                [btn("🧰 ابزارها و بکاپ", "ds:adm:sec:tools")],
                [btn("🎛 مرکز وضعیت قابلیت‌ها",
                     "ds:adm:sec:features")],
            ]
        elif section == "education":
            lines.append("📚 بخش آموزش")
            rows = [
                [btn("📌 آموزش فعال‌سازی مینی‌اپ در BotFather",
                     "ds:adm:sec:edu_miniapp")],
                [btn("👛 شارژ کیف پول پنل",
                     "ds:adm:sec:edu_wallet"),
                 btn("🌐 دامنه اشتراک",
                     "ds:adm:sec:edu_domain")],
            ]
            if self.scope == MAIN:
                rows.insert(1, [
                    btn("🖥 اتصال نود", "ds:adm:sec:edu_node"),
                    btn("👑 ساخت نماینده",
                        "ds:adm:sec:edu_reseller")])
            lines.append("آموزش‌های خریدار (قابل افزودن/ویرایش/"
                         "حذف):")
            for idx, item in enumerate(
                    self.education_items(settings)):
                lines.append("📚 " + item["title"])
                rows.append([
                    btn("✏️ " + item["title"][:28],
                        "ds:adm:eduedit:%d" % idx),
                    btn("🗑", "ds:adm:edudel:%d" % idx)])
            rows.append([btn("➕ افزودن آموزش",
                             "ds:adm:set:edu_add")])
        elif section.startswith("edu_"):
            guides = {
                "edu_miniapp": (
                    "📌 آموزش فعال‌سازی مینی‌اپ در BotFather",
                    "۱. در BotFather دستور /mybots را بزنید.\n"
                    "۲. ربات را انتخاب کنید.\n"
                    "۳. Bot Settings ← Menu Button ← "
                    "Configure Menu Button را بزنید.\n"
                    "۴. آدرس مینی‌اپ پنل را وارد کنید؛ همان "
                    "آدرسی که در پنل تحت وب ربات ← فروش "
                    "نشان داده می‌شود.\n"
                    "۵. متن دکمه را بنویسید و ذخیره کنید.\n"
                    "دکمه ورود به مینی‌اپ داخل خود ربات هم "
                    "خودکار هست."),
                "edu_node": (
                    "🖥 اتصال نود",
                    "در پنل مستر ← نودها یک نود بسازید و کد "
                    "اتصال یک‌بارمصرف بگیرید. روی سرور دستور "
                    "نصب اسم‌پرس ریلیز را بزنید، اسم نود، "
                    "آدرس پنل و کد همان مشتری را بدهید؛ بعد "
                    "نود را در پنل تأیید کنید تا آنلاین شود."),
                "edu_reseller": (
                    "👑 ساخت نماینده",
                    "نماینده از خرید پنل در ربات اصلی یا ساخت "
                    "دستی در پنل مستر ساخته می‌شود. حالت سرور "
                    "را فقط مدیر تعیین می‌کند: نودهای مستر یا "
                    "نود خودش. خریدار این انتخاب را نمی‌بیند."),
                "edu_wallet": (
                    "👛 شارژ کیف پول پنل",
                    "از داخل پنل خودتان مبلغ دلخواه شارژ "
                    "می‌کنید. هزینه ثابت پنل و هر کاربر از "
                    "ساخته‌شدن تا حذف‌شدن دقیقه‌ای از همان "
                    "کیف پول کم می‌شود."),
                "edu_domain": (
                    "🌐 دامنه اشتراک",
                    "نماینده در تنظیمات پنل خودش دامنه اشتراک "
                    "را وارد می‌کند، رکورد CNAME و TXT نشان‌"
                    "داده‌شده را در DNS دامنه می‌گذارد و دکمه "
                    "بررسی اتصال را می‌زند. نیم‌سرور عوض "
                    "نمی‌شود."),
            }
            if self.scope != MAIN and section in (
                    "edu_node", "edu_reseller"):
                section = "edu_wallet"
            title, body = guides.get(section,
                                     guides["edu_wallet"])
            lines += [title, body]
            rows = [[btn("⬅️ بخش آموزش",
                         "ds:adm:sec:education")]]
        elif section == "panels":
            lines.append("📁 مدیریت پنل‌ها و سرورها")
            gateways, online = self._online_gateways(conn)
            lines.append("سرورها: %d آنلاین از %d" % (
                len(online), len(gateways)))
            if self.scope == MAIN:
                rows.append([btn(
                    "👑 قیمت و تنظیمات پنل نمایندگی",
                    "ds:adm:sec:panel")])
                for row in conn.execute(
                        "SELECT r.*,COALESCE(w.balance_micro,0) "
                        "AS balance_micro,COALESCE(w.billing_mode,"
                        "'legacy') AS billing_mode,COALESCE("
                        "w.suspended,0) AS suspended FROM "
                        "resellers r LEFT JOIN reseller_wallets w "
                        "ON w.reseller_id=r.id ORDER BY "
                        "r.created_at DESC LIMIT 10").fetchall():
                    users = conn.execute(
                        "SELECT COUNT(*) AS c FROM node_users "
                        "WHERE reseller_id=?",
                        (row["id"],)).fetchone()["c"]
                    lines.append(
                        "%s %s · %s · کیف پول %s تومان · "
                        "%d کاربر" % (
                            "✅" if row["enabled"] else "⛔",
                            row["username"],
                            "نودهای مستر" if row["node_mode"]
                            == "master" else "نود خودش",
                            master.fmt_micro(
                                row["balance_micro"]), users))
                    rows.append([btn(
                        "👑 " + row["username"],
                        "ds:adm:panelres:" + row["id"])])
            else:
                reseller = master.get_reseller(conn, self.scope)
                wallet = master.ensure_reseller_wallet(
                    conn, self.scope, now=self.app.now()) if reseller else None
                if reseller and wallet:
                    lines.append(
                        "پنل شما: %s · کیف پول %s تومان" % (
                            "نودهای مستر" if
                            reseller["node_mode"] == "master"
                            else "نود خودش",
                            master.fmt_micro(
                                wallet["balance_micro"])))
                lines.append(
                    "حالت سرور را مدیر پنل اصلی تعیین می‌کند.")
            for gw_row in gateways[:10]:
                is_online = master.gateway_serving(
                    conn, gw_row, self.app.now(),
                    "" if self.scope == MAIN else self.scope)
                lines.append("%s %s · %s%s" % (
                    "🟢" if is_online else "🔴",
                    gw_row["name"],
                    "آنلاین" if is_online else "آفلاین",
                    " · نسخه " + gw_row["version"]
                    if gw_row["version"] else ""))
                if self.scope == MAIN or \
                        gw_row["owner_reseller_id"] == self.scope:
                    rows.append([btn(
                        "⬆ آپدیت نود " + gw_row["name"][:24],
                        "ds:adm:nodeupd:" + gw_row["id"])])
            if not gateways:
                lines.append("هنوز سروری وصل نشده است.")
        else:
            return False
        rows.append(self._sec_back(section))
        self.present(token, chat_id, esc("\n".join(lines)[:3900]),
                     kb(*rows), message_id)
        return True

    def show_admin_section(self, conn, settings, token, chat_id,
                           lang, section, message_id=None,
                           intro=""):
        cfg = settings.get("config") or {}
        lines = [intro] if intro else []
        rows = []
        if section == "features":
            lines.append("🎛 مرکز وضعیت قابلیت‌ها")
            labels = [("rules", "📜 قوانین"),
                      ("trial", "🎁 تست رایگان"),
                      ("referral", "👥 زیرمجموعه‌گیری"),
                      ("wallet", "👛 کیف پول"),
                      ("tickets", "🎫 تیکت"),
                      ("miniapp", "🚀 مینی‌اپ"),
                      ("new_user_notify", "👤 اعلان کاربر جدید"),
                      ("support", "💬 پشتیبانی")]
            for key, label in labels:
                rows.append([self._toggle_btn(
                    label, feature_on(settings, key),
                    "ds:adm:feature:" + key)])
            anti = cfg.get("antispam") or {}
            reactions = anti.get("reactions") or {}
            lines.append("آنتی‌اسپم: %s پیام در %d ثانیه" % (
                anti.get("max_messages") or "خاموش",
                int(anti.get("window_seconds") or 60)))
            lines.append("ری‌اکشن‌ها: %s" % (
                " · ".join("%s %s" % (label, reactions[key])
                           for key, label in REACTION_SECTIONS
                           if reactions.get(key)) or "همه خاموش"))
            rows.append([
                btn("🛡 سقف پیام آنتی‌اسپم",
                    "ds:adm:set:antispam_max"),
                btn("😀 ری‌اکشن‌ها", "ds:adm:react")])
            rows.append(self._sec_back("features"))
            self.present(token, chat_id,
                         esc("\n".join(lines)[:3900]),
                         kb(*rows), message_id)
            return
        if section in ("readiness", "donate", "finance", "shop",
                       "support", "channel", "technical",
                       "education", "panels") or \
                section.startswith("edu_"):
            self._show_admin_hub(conn, settings, token, chat_id,
                                 lang, section, message_id, intro)
            return
        if section in ("appearance", "texts", "invite"):
            # Appearance/layout/banners/texts live in the web
            # panel now; invite codes were removed entirely.
            note = ("این بخش حذف شده است."
                    if section == "invite" else
                    "🎨 ظاهر، چیدمان، بنر و متن‌ها از ربات "
                    "برداشته شدند؛ در پنل تحت وب ربات ← محتوا "
                    "با کشیدن دکمه‌ها و آپلود عکس تنظیمشان کنید.")
            self.present(token, chat_id, esc(note),
                         kb(self._sec_back("sales")), message_id)
            return
        if section == "panel" and self.scope != MAIN:
            self.present(token, chat_id, esc(
                "این بخش فقط در ربات اصلی است."),
                kb(self._sec_back()), message_id)
            return
        if section == "sales":
            lines.append("🛒 فروش و حالت فروش")
            if self.scope == MAIN:
                mode = sell_mode_for(conn, MAIN)
                labels = {"both": "هم پنل و هم اشتراک",
                          "dns": "فقط اشتراک",
                          "panel": "فقط پنل"}
                lines.append("حالت فروش: %s" % labels[mode])
                for value in SELL_MODES:
                    rows.append([btn(
                        ("✅ " if value == mode else "") +
                        labels[value], "ds:adm:mode:" + value)])
                rows.append([self._toggle_btn(
                    "توقف فروش پنل (تعمیرات)",
                    settings.get("pause_panel"),
                    "ds:adm:tog:pause_panel")])
            rows.append([self._toggle_btn(
                "توقف فروش اشتراک (تعمیرات)",
                settings.get("pause_dns"), "ds:adm:tog:pause_dns")])
            lines.append("تست رایگان اشتراک: %d روز" %
                         int(settings.get("trial_days") or 0))
            rows.append([btn("🎁 روز تست اشتراک",
                             "ds:adm:set:trial_days")])
            if self.scope == MAIN:
                lines.append("تست رایگان پنل: %d روز · سقف %d کاربر"
                             % (int(settings.get(
                                 "panel_trial_days") or 0),
                                int(settings.get(
                                    "panel_trial_max_users") or 0)))
                rows.append([
                    btn("🎁 روز تست پنل",
                        "ds:adm:set:panel_trial_days"),
                    btn("👥 سقف کاربر تست پنل",
                        "ds:adm:set:panel_trial_max_users")])
            lines.append(
                "سفارش پرداخت‌نشده/در انتظار تأیید هر خریدار: "
                "حداکثر %s تا؛ بیشتر از آن سفارش تازه نمی‌تواند "
                "بزند تا تکلیف قبلی‌ها مشخص شود."
                % (cfg.get("pending_limit") or "نامحدود"))
            rows.append([btn("🧾 حداکثر سفارش پرداخت‌نشده",
                             "ds:adm:set:pending_limit")])
            lines.append("یادآوری انقضا: %s روز قبل" % " و ".join(
                str(d) for d in cfg.get("reminder_days") or []))
            rows.append([btn("⏰ روزهای یادآوری انقضا",
                             "ds:adm:set:reminder_days")])
            lines.append("مینی‌اپ تلگرام: %s · دکمه: %s" % (
                "روشن" if cfg.get("miniapp_enabled", True)
                else "خاموش",
                cfg.get("miniapp_button_text") or "🚀 ورود به مینی‌اپ"))
            rows.append([self._toggle_btn(
                "مینی‌اپ تلگرام", cfg.get("miniapp_enabled", True),
                "ds:adm:tog:miniapp_enabled"),
                btn("✏️ متن دکمه مینی‌اپ",
                    "ds:adm:set:miniapp_button_text")])
        elif section == "pay":
            lines.append("💳 روش‌های پرداخت")
            lines.append("هر روش جدا روشن/خاموش می‌شود؛ خریدار "
                         "فقط روش فعال را می‌بیند.")
            rows.append([self._toggle_btn(
                "کارت‌به‌کارت", cfg.get("pay_card"),
                "ds:adm:tog:pay_card")])
            lines.append("کارت: %s · %s" % (
                grouped_card(settings.get("card_number")) or "—",
                settings.get("card_holder") or "—"))
            rows.append([btn("💳 شماره کارت",
                             "ds:adm:set:card_number"),
                         btn("👤 نام صاحب کارت",
                             "ds:adm:set:card_holder")])
            rows.append([self._toggle_btn(
                "پرداخت از کیف پول", cfg.get("pay_wallet"),
                "ds:adm:tog:pay_wallet")])
            lines.append("شارژ کیف پول: از %s تا %s" % (
                fmt_price(cfg.get("min_charge") or 0),
                fmt_price(cfg.get("max_charge") or 0)))
            rows.append([btn("➕ حداقل شارژ",
                             "ds:adm:set:min_charge"),
                         btn("➕ حداکثر شارژ",
                             "ds:adm:set:max_charge")])
            rows.append([btn("🔢 مبلغ‌های آماده شارژ",
                             "ds:adm:set:charge_amounts")])
            mode_labels = {"manual": "با بررسی مدیر",
                           "none": "بدون بررسی",
                           "auto": "خودکار زمان‌دار"}
            lines.append(
                "تأیید رسید کارت: %s%s · کش‌بک کارت: %d٪ · "
                "نمایش کارت بعد از اولین پرداخت: %s" % (
                    mode_labels.get(cfg.get("card_review_mode"),
                                    "با بررسی مدیر"),
                    " (%d دقیقه)" % int(
                        cfg.get("card_auto_minutes") or 30)
                    if cfg.get("card_review_mode") == "auto"
                    else "",
                    int(cfg.get("card_cashback_percent") or 0),
                    "روشن" if cfg.get("card_show_after_first")
                    else "خاموش"))
            rows.append([
                btn("🧾 حالت تأیید رسید", "ds:adm:cardmode"),
                btn("⏱ دقیقه تأیید خودکار",
                    "ds:adm:set:card_auto_minutes")])
            rows.append([
                btn("🎁 کش‌بک کارت", "ds:adm:set:card_cashback"),
                self._toggle_btn(
                    "نمایش کارت بعد از اولین پرداخت",
                    cfg.get("card_show_after_first"),
                    "ds:adm:tog:card_show_after_first")])
            import gateways as gw
            lines.append("درگاه‌ها (مرچنت فقط در پنل تحت وب "
                         "وارد می‌شود):")
            for gw_id, (label_fa, _en, _f) in gw.GATEWAYS.items():
                entry = (settings.get("gateways") or {}).get(
                    gw_id) or {}
                configured = gw._configured(gw_id, entry)
                rows.append([
                    self._toggle_btn(
                        label_fa + ("" if configured
                                    else " (مرچنت ندارد)"),
                        entry.get("enabled") and configured,
                        "ds:adm:gw:%s:tog" % gw_id),
                    btn("🧪 تست", "ds:adm:gw:%s:test" % gw_id)])
        elif section == "plans":
            lines.append("🏷 پلن‌ها و قیمت‌ها")
            kinds = ["dns"] + (["reseller"]
                               if self.scope == MAIN else [])
            for kind in kinds:
                lines.append("— %s" % (
                    "پلن اشتراک" if kind == "dns"
                    else "پلن پنل نمایندگی"))
                for offer in list_offers(conn, self.scope, kind):
                    stock = int(offer["stock_limit"] or 0) \
                        if "stock_limit" in offer.keys() else 0
                    lines.append("%s %s · %s%s" % (
                        "✅" if offer["enabled"] else "⛔",
                        offer_summary(
                            offer, "fa",
                            price=offer_price(conn, offer)),
                        "فروخته: %d" %
                        offer_sold_count(conn, offer["id"]),
                        " از %d" % stock if stock else ""))
                    rows.append([
                        btn(("⛔ خاموش " if offer["enabled"]
                             else "✅ روشن ") +
                            offer_title(offer, "fa")[:24],
                            "ds:adm:offer:%s:tog" % offer["id"]),
                        btn("💰 قیمت",
                            "ds:adm:offer:%s:price" % offer["id"]),
                        btn("📦 ظرفیت",
                            "ds:adm:offer:%s:stock" % offer["id"]),
                        btn("🗑", "ds:adm:offer:%s:del" %
                            offer["id"])])
                rows.append([btn(
                    "➕ پلن اشتراک جدید" if kind == "dns"
                    else "➕ پلن پنل جدید",
                    "ds:adm:offernew:" + kind)])
            lines.append("ویرایش کامل پلن (مدت/حجم/کلاینت) در "
                         "پنل تحت وب است.")
        elif section == "panel":
            cap = int(settings.get("panel_sales_cap") or 0)
            count = conn.execute(
                "SELECT COUNT(*) AS c FROM resellers "
                "WHERE enabled=1").fetchone()["c"]
            lines.append("👑 پنل نمایندگی")
            lines.append("نماینده فعال: %d%s" % (
                count, " از سقف %d" % cap if cap else ""))
            _payg = master.payg_prices(conn)
            lines.append(
                "مدل فروش: Pay as you go\n"
                "دی‌ان‌اس کاربری نمایشی: %s\n"
                "هزینه ثابت پنل: %s/ساعت\n"
                "هر کاربر فعال: %s/ساعت (%s/ماه)\n"
                "حداقل شارژ کیف پول پنل: %s" % (
                    fmt_price(_payg["display_dns_price"]),
                    fmt_price(_payg["fixed_hourly"]),
                    fmt_price(_payg["user_hourly"]),
                    fmt_price(_payg["user_hourly"] * 24 * 30),
                    fmt_price(_payg["min_charge"])))
            rows.append([
                btn("💵 قیمت نمایشی DNS",
                    "ds:adm:set:payg_display"),
                btn("⏱ هزینه ثابت/ساعت",
                    "ds:adm:set:payg_fixed")])
            rows.append([
                btn("👤 هر کاربر/ساعت",
                    "ds:adm:set:payg_user"),
                btn("➕ حداقل شارژ پنل",
                    "ds:adm:set:payg_min")])
            _count, _cap, _remain = panel_cap_state(conn)
            if _cap:
                lines.append("جای خالی پنل تازه: %d تا" % _remain)
            lines.append(
                "حداقل موجودی ساخت پنل: %s (از کیف پول "
                "ربات خریدار کم و به کیف پول پنلش اضافه می‌شود)"
                % fmt_price(settings.get("panel_min_balance") or 0))
            lines.append(
                "هشدار سقف: وقتی فقط %d جای خالی ماند خبر بده "
                "(۰=فقط وقتی پر شد)"
                % int(cfg.get("cap_alert_remaining", 5)))
            rows.append([btn("🚧 سقف فروش پنل",
                             "ds:adm:set:panel_cap"),
                         btn("🔔 هشدار جای خالی",
                             "ds:adm:set:cap_alert")])
            rows.append([btn("🔋 حداقل موجودی ساخت پنل",
                             "ds:adm:set:panel_min_balance")])
            _pcap = int(settings.get("panel_max_users") or 0)
            lines.append(
                "سقف کاربر پنل‌های تازه: %s (۰=نامحدود؛ "
                "پنل‌های موجود سقف فعلی‌شان را نگه می‌دارند و "
                "برای هر نماینده جدا از پنل مستر قابل تغییر است)"
                % ("%d کاربر" % _pcap if _pcap else "نامحدود"))
            rows.append([btn("👥 سقف کاربر پنل تازه",
                             "ds:adm:set:panel_max_users")])
            _dnm = settings.get("panel_default_node_mode") or "own"
            lines.append(
                "سرور پنل‌های تازه: %s (خریدار انتخاب نمی‌کند؛ "
                "برای هر نماینده از پنل مستر قابل تغییر است)"
                % ("نودهای مستر" if _dnm == "master"
                   else "نود خودش"))
            rows.append([btn(
                "🖥 سرور پنل تازه: %s" % (
                    "نودهای مستر" if _dnm == "master"
                    else "نود خودش"),
                "ds:adm:tog:panel_default_node")])
        elif section == "wallet":
            total = conn.execute(
                "SELECT COALESCE(SUM(balance),0) AS s FROM "
                "sales_bot_users WHERE scope=?",
                (self.scope,)).fetchone()["s"]
            lines.append("👛 کیف پول خریداران")
            lines.append("مجموع موجودی: %s" % fmt_price(total))
            for row in conn.execute(
                    "SELECT telegram_user_id,username,balance FROM "
                    "sales_bot_users WHERE scope=? AND balance<>0 "
                    "ORDER BY balance DESC LIMIT 10",
                    (self.scope,)).fetchall():
                lines.append("%s (%s): %s" % (
                    "@" + row["username"] if row["username"]
                    else "—", row["telegram_user_id"],
                    fmt_price(row["balance"])))
                rows.append([btn(
                    "👤 " + str(row["telegram_user_id"]),
                    "ds:adm:user:%s:view" %
                    row["telegram_user_id"])])
            lines.append("آخرین تراکنش‌ها:")
            for tx in conn.execute(
                    "SELECT * FROM sales_wallet_tx WHERE scope=? "
                    "ORDER BY created_at DESC LIMIT 8",
                    (self.scope,)).fetchall():
                lines.append("%s · %s · %s" % (
                    tx["telegram_user_id"], tx["kind"],
                    fmt_price(tx["amount"])))
            rows.append([btn("➕ شارژ/کسر دستی کیف پول",
                             "ds:adm:set:wallet_user")])
        elif section == "discount":
            camp = cfg.get("campaign") or {}
            lines.append("🎁 تخفیف و کمپین")
            lines.append("کمپین: %s · %d٪%s" % (
                "فعال" if campaign_active(
                    settings, now=self.app.now()) else "خاموش",
                int(camp.get("percent") or 0),
                " · تا " + fmt_jalali_ts(camp["ends_at"], lang)
                if camp.get("ends_at") else ""))
            rows.append([self._toggle_btn(
                "کمپین تخفیف زمان‌دار", camp.get("enabled"),
                "ds:adm:camp:tog")])
            rows.append([btn("٪ درصد کمپین",
                             "ds:adm:set:campaign_percent"),
                         btn("🗓 مدت کمپین (روز)",
                             "ds:adm:set:campaign_days")])
            rows.append([btn("🏷 عنوان کمپین",
                             "ds:adm:set:campaign_title")])
            lines.append("تخفیف خرید اول: %d٪" %
                         int(cfg.get("first_buy_percent") or 0))
            rows.append([btn("🎁 تخفیف خرید اول",
                             "ds:adm:set:first_buy")])
            lines.append("کدهای تخفیف:")
            for d in conn.execute(
                    "SELECT * FROM sales_discounts WHERE owner=? "
                    "ORDER BY created_at DESC LIMIT 20",
                    (self.scope,)).fetchall():
                window = ""
                if "starts_at" in d.keys() and d["starts_at"]:
                    window += " از " + fmt_jalali_ts(d["starts_at"], lang)
                if d["expires_at"]:
                    window += " تا " + fmt_jalali_ts(d["expires_at"], lang)
                lines.append("%s %s · %s · %d/%s%s" % (
                    "✅" if d["enabled"] else "⛔", d["code"],
                    ("%d%%" % d["percent"]) if d["percent"]
                    else fmt_price(d["amount"]),
                    d["used_count"], d["max_uses"] or "∞", window))
                rows.append([
                    btn(("⛔ " if d["enabled"] else "✅ ") +
                        d["code"], "ds:adm:disc:%s:tog" % d["id"]),
                    btn("🗑", "ds:adm:disc:%s:del" % d["id"])])
            rows.append([btn("➕ کد تخفیف جدید", "ds:adm:discnew")])
        elif section == "referral":
            lines.append("👥 زیرمجموعه‌گیری")
            lines.append("کمیسیون: %d٪ از خرید زیرمجموعه، به "
                         "کیف پول دعوت‌کننده" %
                         int(settings.get("referral_percent") or 0))
            rows.append([btn("٪ درصد کمیسیون",
                             "ds:adm:set:referral_percent")])
            lines.append("برترین دعوت‌کننده‌ها:")
            for row in conn.execute(
                    "SELECT referrer_id,COUNT(*) AS c FROM "
                    "sales_bot_users WHERE scope=? AND "
                    "referrer_id<>'' GROUP BY referrer_id "
                    "ORDER BY c DESC LIMIT 10",
                    (self.scope,)).fetchall():
                earned = conn.execute(
                    "SELECT COALESCE(SUM(amount),0) AS s FROM "
                    "sales_wallet_tx WHERE scope=? AND "
                    "telegram_user_id=? AND kind='referral'",
                    (self.scope, row["referrer_id"])).fetchone()["s"]
                lines.append("%s · %d نفر · %s" % (
                    row["referrer_id"], row["c"],
                    fmt_price(earned)))
        elif section == "tickets":
            lines.append("🎫 تیکت‌های پشتیبانی")
            # Round 78: answered tickets stay listed (open
            # first) so they can be replied to again / closed.
            open_rows = conn.execute(
                "SELECT * FROM sales_tickets WHERE scope=? AND "
                "status IN ('open','answered') ORDER BY "
                "CASE status WHEN 'open' THEN 0 ELSE 1 END,"
                "created_at DESC LIMIT 15",
                (self.scope,)).fetchall()
            if not open_rows:
                lines.append("تیکت بازی نیست.")
            for t in open_rows:
                lines.append("🎫 %s (%s)%s: %s" % (
                    "@" + t["username"] if t["username"] else "—",
                    t["telegram_user_id"],
                    " · پاسخ‌داده‌شده"
                    if t["status"] == "answered" else "",
                    (t["text"] or "")[:120]))
                rows.append([
                    btn("✉️ پاسخ " + str(t["telegram_user_id"]),
                        "ds:adm:reply:%s:%s" % (
                            t["telegram_user_id"], t["id"])),
                    btn("✔️ بستن", "ds:adm:ticket:%s:close" %
                        t["id"])])
            answered = conn.execute(
                "SELECT COUNT(*) AS c FROM sales_tickets WHERE "
                "scope=? AND status='answered'",
                (self.scope,)).fetchone()["c"]
            closed = conn.execute(
                "SELECT COUNT(*) AS c FROM sales_tickets WHERE "
                "scope=? AND status='closed'",
                (self.scope,)).fetchone()["c"]
            lines.append("پاسخ‌داده‌شده: %d · بسته‌شده: %d"
                         % (answered, closed))
        elif section == "users":
            lines.append("👤 کاربران و جست‌وجو")
            rows.append([btn("🔎 جست‌وجوی کاربر",
                             "ds:adm:set:search_user"),
                         btn("🔎 جست‌وجوی سفارش",
                             "ds:adm:set:search_order")])
            rows.append([
                btn("👛 دارای موجودی", "ds:adm:userfilter:balance"),
                btn("👥 زیرمجموعه‌دار",
                    "ds:adm:userfilter:referral")])
            rows.append([
                btn("🎮 اشتراک فعال",
                    "ds:adm:userfilter:active_sub"),
                btn("👑 نماینده", "ds:adm:userfilter:reseller")])
            rows.append([btn("👥 کل کاربران",
                             "ds:adm:userfilter:all")])
            rows.append([
                btn("➕ شارژ همگانی کیف پول",
                    "ds:adm:bulkmenu"),
                btn("🔁 تمدید همگانی DNS",
                    "ds:adm:set:bulk_extend")])
            lines.append("خریداران اخیر:")
            for row in conn.execute(
                    "SELECT * FROM sales_bot_users WHERE scope=? "
                    "ORDER BY updated_at DESC LIMIT 10",
                    (self.scope,)).fetchall():
                lines.append("%s %s (%s) · کیف پول %s" % (
                    "🚫" if row["blocked"] else "👤",
                    "@" + row["username"] if row["username"]
                    else "—", row["telegram_user_id"],
                    fmt_price(row["balance"])))
                rows.append([btn(
                    "👤 " + str(row["telegram_user_id"]),
                    "ds:adm:user:%s:view" %
                    row["telegram_user_id"])])
        elif section == "join":
            lines.append("📢 جوین اجباری کانال قبل از خرید")
            lines.append("ربات باید در کانال ادمین باشد تا "
                         "عضویت بررسی شود.")
            for idx, channel in enumerate(
                    cfg.get("join_channels") or []):
                lines.append("📢 %s (%s)" % (channel["title"],
                                             channel["chat"]))
                rows.append([btn("🗑 حذف " + channel["chat"],
                                 "ds:adm:join:%d:del" % idx)])
            rows.append([btn("➕ افزودن کانال",
                             "ds:adm:set:join_add"),
                         btn("🧪 تست کانال‌ها", "ds:adm:jointest")])
        elif section == "bcast":
            lines.append("📣 پیام همگانی")
            rows.append([btn("👥 خریدارهای اشتراک",
                             "ds:adm:bcast:dns")])
            if self.scope == MAIN:
                rows.append([btn("👑 نماینده‌ها",
                                 "ds:adm:bcast:panel")])
            rows.append([btn("🌐 همه کاربران ربات",
                             "ds:adm:bcast:all")])
            rows.append([btn("🗓 پیام زمان‌بندی‌شده",
                             "ds:adm:schednew")])
            # Round 78: every pending item up to the cap is
            # listed (was LIMIT 10: the rest were invisible and
            # uncancellable), each cancel button labelled so
            # the right one can be picked among many.
            for row in conn.execute(
                    "SELECT * FROM sales_scheduled_broadcasts "
                    "WHERE scope=? AND sent_at IS NULL "
                    "ORDER BY send_at,id LIMIT ?",
                    (self.scope, MAX_PENDING_SCHEDULED)).fetchall():
                lines.append("🗓 %s · %s: %s" % (
                    fmt_jalali_ts(row["send_at"], lang), row["audience"],
                    row["text"][:80]))
                rows.append([btn(
                    "🗑 لغو %s · %s" % (
                        fmt_jalali_ts(row["send_at"], lang),
                        row["text"][:24]),
                    "ds:adm:sched:%s:del" % row["id"])])
        elif section == "stats":
            now = self.app.now()
            lines.append("📊 آمار ربات")
            bounds = tehran_period_bounds(now)
            ranges = [("کل", 0, now), ("ساعت اخیر", now - 3600, now),
                      ("امروز", bounds["today"], now),
                      ("دیروز", bounds["yesterday"],
                       bounds["today"] - 1),
                      ("ماه فعلی", bounds["month"], now),
                      ("ماه قبل", bounds["prev_month"],
                       bounds["month"] - 1)]
            for label, since, until in ranges:
                st = stats_range(conn, self.scope, since, until)
                lines.append(
                    "%s: کاربر %d · خریدار %d · تست %d · فروش %d"
                    " · %s · تمدید %d (%s٪) · تبدیل %s٪ · "
                    "میانگین %s · پیش‌بینی ماه %s" % (
                        label, st["users"], st["buyers"],
                        st["trials"], st["sales"],
                        fmt_price(st["revenue"]), st["renewals"],
                        st["renew_percent"],
                        st["conversion_percent"],
                        fmt_price(st["avg_purchase"]),
                        fmt_price(st["forecast_month"])))
            lines.append("موجودی کیف پول کاربران: %s" %
                         fmt_price(stats_range(
                             conn, self.scope)["wallet_total"]))
            if self.scope == MAIN:
                split = owner_stats(conn, MAIN)
                lines.append("اشتراک: %d · %s | پنل: %d · %s" % (
                    split["dns"]["approved"],
                    fmt_price(split["dns"]["revenue"]),
                    split["panel"]["approved"],
                    fmt_price(split["panel"]["revenue"])))
            rows.append([btn("🗓 آمار تاریخ مشخص",
                             "ds:adm:set:stats_date")])
            rows.append([self._toggle_btn(
                "گزارش روزانه", cfg.get("daily_report"),
                "ds:adm:tog:daily_report"),
                btn("📤 ارسال گزارش الان", "ds:adm:reportnow")])
            rows.append([btn("⬇️ خروجی اکسل/CSV فروش",
                             "ds:adm:export")])
        elif section == "admins":
            lines.append("🛡 ادمین‌های ربات")
            lines.append("ادمین اصلی: %s" %
                         (settings.get("admin_id") or "—"))
            for extra in extra_admin_ids(conn, self.scope):
                lines.append("ادمین: %s" % extra)
                rows.append([btn("🗑 حذف ادمین " + extra,
                                 "ds:adm:admin:%s:del" % extra)])
            lines.append("افزودن/حذف ادمین فقط با ادمین اصلی "
                         "است.")
            rows.append([btn("➕ افزودن ادمین",
                             "ds:adm:set:admin_add")])
        elif section == "tools":
            lines.append("🧰 بکاپ تنظیمات ربات")
            rows.append([btn("💾 بکاپ تنظیمات ربات",
                             "ds:adm:backup"),
                         btn("♻️ برگرداندن بکاپ",
                             "ds:adm:restore")])
            lines.append("توکن ربات و مرچنت درگاه در بکاپ نیست "
                         "و فقط در پنل تحت وب مدیریت می‌شود.")
        else:
            self.show_admin(conn, settings, token, chat_id, lang,
                            message_id, intro=intro)
            return
        rows.append(self._sec_back(section))
        self.present(token, chat_id, esc("\n".join(lines)[:3900]),
                     kb(*rows), message_id)

    FIELD_SECTIONS = {
        "trial_days": "sales", "panel_trial_days": "sales",
        "panel_trial_max_users": "sales", "pending_limit": "sales",
        "reminder_days": "sales", "miniapp_button_text": "sales",
        "card_number": "pay", "card_holder": "pay",
        "min_charge": "pay", "max_charge": "pay",
        "charge_amounts": "pay", "card_auto_minutes": "pay",
        "card_cashback": "pay", "payg_display": "panel",
        "payg_fixed": "panel", "payg_user": "panel",
        "payg_min": "panel", "panel_cap": "panel",
        "cap_alert": "panel", "panel_min_balance": "panel",
        "panel_max_users": "panel",
        "campaign_percent": "discount", "campaign_days": "discount",
        "campaign_title": "discount", "first_buy": "discount",
        "referral_percent": "referral", "wallet_user": "wallet",
        "search_user": "users", "search_order": "users",
        "bulk_charge": "users", "bulk_extend": "users",
        "dept_add": "support", "edu_add": "education",
        "report_group": "channel", "antispam_max": "features",
        "reaction_set": "features", "stats_date": "stats",
        "join_add": "join", "admin_add": "admins",
        "donate_url": "donate", "panel_wallet_amount": "panels",
    }

    def _adm_prompt(self, conn, token, chat_id, user_id, field,
                    label, data=None, message_id=None):
        payload = dict(data or {}, field=field)
        self.set_session(conn, user_id, "adm_input", payload)
        conn.commit()
        section = self.FIELD_SECTIONS.get(field)
        back = ("ds:adm:sec:" + section) if section else "ds:adm"
        self.present(token, chat_id, esc(label),
                     kb([btn("✖️ لغو", back)]), message_id)

    def _user_panel(self, conn, target_id):
        if self.scope != MAIN:
            return None
        return _panel_owner(conn, target_id)

    def show_admin_user(self, conn, settings, token, chat_id, lang,
                        target_id, message_id=None, intro=""):
        row = conn.execute(
            "SELECT * FROM sales_bot_users WHERE scope=? AND "
            "telegram_user_id=?", (self.scope, str(target_id))
        ).fetchone()
        if row is None:
            self.present(token, chat_id, esc(
                "کاربر در این ربات پیدا نشد."),
                kb([btn("⬅️ کاربران", "ds:adm:sec:users")]),
                message_id)
            return
        owner = "" if self.scope == MAIN else self.scope
        subs = conn.execute(
            "SELECT * FROM node_users WHERE telegram_user_id=? "
            "AND COALESCE(reseller_id,'')=? ORDER BY created_at DESC",
            (str(target_id), owner)).fetchall()
        orders = conn.execute(
            "SELECT * FROM sales_orders WHERE owner=? AND "
            "telegram_user_id=? ORDER BY created_at DESC LIMIT 5",
            (self.scope, str(target_id))).fetchall()
        txs = conn.execute(
            "SELECT * FROM sales_wallet_tx WHERE scope=? AND "
            "telegram_user_id=? ORDER BY created_at DESC LIMIT 5",
            (self.scope, str(target_id))).fetchall()
        panel = self._user_panel(conn, target_id)
        lines = [intro] if intro else []
        lines.append("👤 %s (%s)%s" % (
            "@" + row["username"] if row["username"] else "—",
            row["telegram_user_id"],
            " · 🚫 بن شده" if row["blocked"] else ""))
        lines.append("کیف پول ربات: %s" % fmt_price(row["balance"]))
        active = [x for x in subs if x["enabled"]]
        lines.append("اشتراک DNS: %d فعال از %d" %
                     (len(active), len(subs)))
        for sub in subs[:3]:
            lines.append("🎮 %s · %s · تا %s" % (
                sub["username"], "فعال" if sub["enabled"]
                else "غیرفعال",
                fmt_jalali_ts(sub["expires_at"], lang)
                if sub["expires_at"] else "نامحدود"))
        if panel is not None:
            wallet = master.ensure_reseller_wallet(
                conn, panel["id"], now=self.app.now())
            lines.append("👑 پنل %s: %s · کیف پول پنل %s تومان" % (
                panel["username"],
                "فعال" if panel["enabled"] else "موقت غیرفعال",
                master.fmt_micro(wallet["balance_micro"])))
        for order in orders[:3]:
            lines.append("🧾 %s · %s · %s · %s" % (
                order_code(order["id"]),
                order["offer_title"] or order["kind"],
                fmt_price(order["price"]),
                master.order_status_label(order["status"], "fa")))
        for tx in txs[:3]:
            lines.append("💳 %s · %s" % (
                tx["kind"] or "—", fmt_price(tx["amount"])))
        tid = str(target_id)
        rows = [
            [btn("✉️ پیام مستقیم به کاربر",
                 "ds:adm:reply:" + tid)],
            [btn("🎮 اشتراک‌ها", "ds:adm:user:%s:subs" % tid),
             btn("🧾 سفارش‌ها", "ds:adm:user:%s:orders" % tid),
             btn("💳 تراکنش‌ها", "ds:adm:user:%s:txs" % tid)],
            [btn("👛 شارژ/کسر کیف پول ربات",
                 "ds:adm:user:%s:wallet" % tid)],
        ]
        if panel is not None:
            rows.append([btn(
                "👑 شارژ/کسر کیف پول پنل",
                "ds:adm:user:%s:panelwallet" % tid)])
        if subs:
            rows.append([
                btn("🔁 تمدید اشتراک",
                    "ds:adm:user:%s:extend" % tid),
                btn("⛔ غیرفعال‌کردن اشتراک" if active else
                    "✅ فعال‌کردن اشتراک",
                    "ds:adm:user:%s:subtoggle" % tid)])
        if panel is not None:
            rows.append([
                btn("👑 وضعیت پنل",
                    "ds:adm:panelres:" + panel["id"]),
                btn("⛔ غیرفعال موقت پنل" if panel["enabled"]
                    else "✅ فعال‌کردن پنل",
                    "ds:adm:user:%s:paneltoggle" % tid)])
        rows.append([
            btn("✅ رفع بن" if row["blocked"] else "🚫 بن خریدار",
                "ds:adm:user:%s:%s" % (
                    tid, "unban" if row["blocked"] else "ban"))])
        rows.append([btn("⬅️ کاربران", "ds:adm:sec:users")])
        self.present(token, chat_id, esc("\n".join(lines)[:3900]),
                     kb(*rows), message_id)

    def show_admin_order(self, conn, settings, token, chat_id, lang,
                         order_id, message_id=None):
        order = get_order(conn, order_id)
        if order is None or order["owner"] != self.scope:
            self.present(token, chat_id, esc("سفارش پیدا نشد."),
                         kb([btn("⬅️ مدیریت", "ds:adm")]),
                         message_id)
            return
        lines = ["🧾 سفارش %s" % order_code(order["id"]),
                 "%s · %s" % (order["offer_title"] or order["kind"],
                              fmt_price(order["price"]))]
        if order_split_text(order):
            lines.append(order_split_text(order))
        lines += [
                 "خریدار: %s (%s)" % (
                     "@" + order["telegram_username"]
                     if order["telegram_username"] else "—",
                     order["telegram_user_id"]),
                 "وضعیت: %s · پرداخت: %s" % (
                     master.order_status_label(
                         order["status"], "fa"),
                     order["payment_method"]),
                 fmt_jalali_ts(order["created_at"], lang)]
        rows = []
        if order["status"] == "pending":
            rows.append([
                btn("✅ تأیید و تحویل", "ds:adm:ok:" + order["id"]),
                btn("❌ رد رسید", "ds:adm:no:" + order["id"])])
        rows.append([btn("👤 خریدار",
                         "ds:adm:user:%s:view" %
                         order["telegram_user_id"])])
        rows.append([btn("⬅️ مدیریت", "ds:adm")])
        self.present(token, chat_id, esc("\n".join(lines)),
                     kb(*rows), message_id)

    def admin_callback(self, conn, settings, token, chat_id, lang,
                       user, parts, message_id=None):
        """All ds:adm:* actions beyond the original few."""
        user_id = user.get("id")
        sub = parts[2] if len(parts) > 2 else ""
        cfg = settings.get("config") or {}
        # Extra admins are operators, not owners: money-moving
        # and destination-changing actions stay primary-only
        # (card destination, gateways, prices, discounts,
        # bulk charge, wallet adjust, backup/export, panel
        # money). They can still review orders and tickets.
        if not self.is_primary(settings, user_id):
            primary_only = {
                "backup", "restore", "restoreconfirm", "export",
                "bulkcharge", "bulkchargeok", "bulkextendok",
                "bulkmenu", "camp", "disc", "discnew", "gw",
                "offer", "offernew", "cardmode", "panelcharge",
                "paneltoggle", "panelmode", "nodeupd", "admin",
                "feature", "tog", "sched", "schednew", "join",
                "jointest", "deptdel", "edudel", "eduedit",
                "reportnow"}
            sensitive_set = {
                "card_number", "card_holder", "min_charge",
                "max_charge", "charge_amounts", "card_cashback",
                "card_auto_minutes", "bulk_charge",
                "bulk_extend", "campaign_percent",
                "campaign_days", "campaign_title", "first_buy",
                "referral_percent", "wallet_user", "admin_add",
                "report_group", "donate_url", "payg_display",
                "payg_fixed", "payg_user", "payg_min",
                "panel_min_balance", "panel_cap", "trial_days",
                "panel_trial_days", "panel_trial_max_users",
                # Round 62: abuse controls are owner settings
                # too -- an extra admin could set
                # pending_limit=0 (unlimited unpaid orders)
                # or antispam_max=0 (spam gate off).
                "pending_limit", "antispam_max", "cap_alert",
                # Round 58: adding a forced-join channel is
                # destination-changing (buyer funnel), like
                # join delete/test already primary-only.
                "join_add", "dept_add", "edu_add"}
            blocked = sub in primary_only or (
                sub == "set" and len(parts) > 3 and
                (parts[3] in sensitive_set or
                 parts[3].startswith("panel_"))) or (
                sub == "user" and len(parts) > 4 and
                parts[4] in ("wallet", "panelwallet", "extend",
                             "subtoggle", "paneltoggle"))
            if blocked:
                conn.commit()
                self.present(
                    token, chat_id, esc(
                        "فقط ادمین اصلی می‌تواند این کار را انجام دهد."),
                    kb([btn(tr(lang, "back"), "ds:adm")]),
                    message_id)
                return
        def done(section, intro):
            conn.commit()
            fresh = self._fresh(conn)
            if section:
                self.show_admin_section(
                    conn, fresh, token, chat_id, lang, section,
                    message_id, intro=intro)
            else:
                self.show_admin(conn, fresh, token, chat_id, lang,
                                message_id, intro=intro)
        if sub == "sec" and len(parts) > 3:
            self.show_admin_section(conn, settings, token, chat_id,
                                    lang, parts[3], message_id)
            return
        if sub == "react":
            section = parts[3] if len(parts) > 3 else ""
            if section not in dict(REACTION_SECTIONS):
                section = ""
            self.show_reactions(conn, settings, token, chat_id,
                                section, message_id)
            return
        if sub == "reactset" and len(parts) > 4:
            section = parts[3]
            if section in dict(REACTION_SECTIONS):
                anti = dict(cfg.get("antispam") or {})
                reactions = dict(anti.get("reactions") or {})
                try:
                    idx = int(parts[4])
                except ValueError:
                    idx = -1
                if 0 <= idx < len(REACTION_EMOJIS):
                    reactions[section] = REACTION_EMOJIS[idx]
                else:
                    reactions.pop(section, None)
                anti["reactions"] = reactions
                update_bot_config(conn, self.scope,
                                  {"antispam": anti},
                                  now=self.app.now())
                self._log(conn, user_id, "reaction",
                          "%s=%s" % (section,
                                     reactions.get(section,
                                                   "off")))
                conn.commit()
            self.show_reactions(conn, self._fresh(conn), token,
                                chat_id, section, message_id)
            return
        if sub == "set" and len(parts) > 3 and \
                parts[3] == "reaction_set":
            # Old free-text button: open the clear picker.
            self.show_reactions(conn, settings, token, chat_id,
                                "", message_id)
            return

        if sub in ("layout", "menucols", "style", "trust",
                   "misc", "errors", "textview", "textreset",
                   "inv", "invnew"):
            done("shop", "این تنظیم در پنل تحت وب ربات ← محتوا "
                         "است.")
            return
        if sub == "panelres" and len(parts) > 3:
            if self.scope != MAIN:
                done("panels", "این بخش فقط در ربات اصلی است.")
                return
            reseller = master.get_reseller(conn, parts[3])
            if reseller is None:
                done("panels", "نماینده پیدا نشد.")
                return
            wallet = master.ensure_reseller_wallet(
                conn, reseller["id"], now=self.app.now())
            users = conn.execute(
                "SELECT COUNT(*) AS c FROM node_users WHERE "
                "reseller_id=?", (reseller["id"],)).fetchone()["c"]
            lines = [
                "👑 نماینده %s" % reseller["username"],
                "وضعیت: %s" % ("فعال" if reseller["enabled"]
                                else "موقت غیرفعال — کاربرانش "
                                     "از نود حذف شده‌اند"),
                "حالت سرور: %s" % (
                    "نودهای مستر" if reseller["node_mode"]
                    == "master" else "نود خودش"),
                "کیف پول پنل: %s تومان · %s%s" % (
                    master.fmt_micro(wallet["balance_micro"]),
                    wallet["billing_mode"],
                    " · متوقف" if wallet["suspended"] else ""),
                "کاربران: %d" % users,
            ]
            rows = [
                [btn("⛔ غیرفعال‌کردن موقت پنل"
                     if reseller["enabled"] else
                     "✅ فعال‌کردن دوباره پنل",
                     "ds:adm:paneltoggle:" + reseller["id"])],
                [btn("🖥 تغییر حالت سرور",
                     "ds:adm:panelmode:" + reseller["id"])],
                [btn("👛 شارژ دستی کیف پول پنل",
                     "ds:adm:panelcharge:" + reseller["id"])],
                [btn("⬅️ پنل‌ها و سرورها",
                     "ds:adm:sec:panels")],
            ]
            self.present(token, chat_id, esc("\n".join(lines)),
                         kb(*rows), message_id)
            return
        if sub == "paneltoggle" and len(parts) > 3:
            if self.scope != MAIN:
                done("panels", "این بخش فقط در ربات اصلی است.")
                return
            reseller = master.get_reseller(conn, parts[3])
            if reseller is None:
                done("panels", "نماینده پیدا نشد.")
                return
            enabled = 0 if reseller["enabled"] else 1
            master.settle_reseller_billing(
                conn, reseller["id"], self.app.now())
            conn.execute(
                "UPDATE resellers SET enabled=?,updated_at=? "
                "WHERE id=?",
                (enabled, self.app.now(), reseller["id"]))
            master._bump_all_gateway_configs(conn, self.app.now())
            self._log(conn, user_id,
                      "reseller_enable" if enabled
                      else "reseller_disable",
                      reseller["username"])
            conn.commit()
            self.admin_callback(
                conn, self._fresh(conn), token, chat_id, lang,
                user, ["ds", "adm", "panelres", reseller["id"]],
                message_id)
            return
        if sub == "panelmode" and len(parts) > 3:
            if self.scope != MAIN:
                done("panels", "این بخش فقط در ربات اصلی است.")
                return
            reseller = master.get_reseller(conn, parts[3])
            if reseller is None:
                done("panels", "نماینده پیدا نشد.")
                return
            mode = "own" if reseller["node_mode"] == "master" \
                else "master"
            conn.execute(
                "UPDATE resellers SET node_mode=?,updated_at=? "
                "WHERE id=?", (mode, self.app.now(),
                               reseller["id"]))
            self._log(conn, user_id, "reseller_node_mode",
                      reseller["username"] + ":" + mode)
            conn.commit()
            self.admin_callback(
                conn, self._fresh(conn), token, chat_id, lang,
                user, ["ds", "adm", "panelres", reseller["id"]],
                message_id)
            return
        if sub == "panelcharge" and len(parts) > 3:
            if self.scope != MAIN:
                done("panels", "این بخش فقط در ربات اصلی است.")
                return
            reseller = master.get_reseller(conn, parts[3])
            if reseller is None:
                done("panels", "نماینده پیدا نشد.")
                return
            self._adm_prompt(
                conn, token, chat_id, user_id,
                "panel_wallet_amount",
                "مبلغ شارژ دستی کیف پول پنل %s (تومان):" %
                reseller["username"],
                {"reseller_id": reseller["id"]}, message_id)
            return
        if sub == "nodeupd" and len(parts) > 3:
            gateway = conn.execute(
                "SELECT * FROM gateways WHERE id=?",
                (parts[3],)).fetchone()
            if gateway is None or not (
                    self.scope == MAIN or
                    gateway["owner_reseller_id"] == self.scope):
                done("panels", "سرور پیدا نشد.")
                return
            if master._needs_multipanel_update_bootstrap(gateway):
                error = master._start_node_reinstall(
                    conn, gateway, self.app.now(), False,
                    gateway["owner_reseller_id"] or "", "",
                    actor="bot-update-bootstrap")
                if error:
                    done("panels", master._reinstall_error_text(
                        error, "fa"))
                    return
                conn.execute(
                    "UPDATE gateways SET update_version='',"
                    "update_url='',update_sha256='',"
                    "update_status=? WHERE id=?",
                    ("shared gateway: updating via same-token "
                     "reinstall (official latest, all panels "
                     "preserved)", gateway["id"]))
                conn.commit()
                done("panels", "⬆ آپدیت نود مشترک %s از راه نصب "
                     "مجدد با همان توکن ثبت شد؛ همهٔ پنل‌ها "
                     "حفظ می‌شوند." % gateway["name"])
                return
            found = master.fetch_latest_release_update(
                gateway["arch"] or "")
            if not found:
                done("panels", "دریافت آخرین نسخه ممکن نشد؛ "
                               "دوباره تلاش کنید.")
                return
            version, url, sha = found
            conn.execute(
                "UPDATE gateways SET update_version=?,"
                "update_url=?,update_sha256=?,update_status='' "
                "WHERE id=?", (version, url, sha, gateway["id"]))
            master.log_node_event(
                conn, gateway["id"], "update_directive_set",
                version, "", self.app.now())
            self._log(conn, user_id, "node_update", gateway["name"])
            done("panels", "⬆ آپدیت %s برای نود %s ثبت شد." %
                 (version, gateway["name"]))
            return
        if sub == "tog" and len(parts) > 3:
            key = parts[3]
            if key in ("pay_card", "pay_wallet", "daily_report",
                       "miniapp_enabled", "card_show_after_first"):
                update_bot_config(conn, self.scope,
                                  {key: not cfg.get(key, True)},
                                  now=self.app.now())
                section = "pay" if key.startswith("pay_") or \
                    key == "card_show_after_first" else (
                        "stats" if key == "daily_report"
                        else "sales")
            elif key in ("pause_dns", "pause_panel"):
                if key == "pause_panel" and self.scope != MAIN:
                    done(None, "این تنظیم فقط در ربات اصلی است.")
                    return
                cur = settings.get(key)
                self._save_seller(conn, key, 0 if cur else 1)
                section = "sales"
            elif key == "panel_default_node" \
                    and self.scope == MAIN:
                cur = settings.get("panel_default_node_mode")
                self._save_seller(
                    conn, "panel_default_node_mode",
                    "own" if cur == "master" else "master")
                section = "panel"
            else:
                done(None, "این تنظیم در این ربات نیست.")
                return
            self._log(conn, user_id, "toggle:" + key)
            done(section, "✅ ذخیره شد.")
            return
        if sub == "set" and len(parts) > 3:
            field = parts[3]
            labels = {
                "trial_days": "روز تست رایگان اشتراک را بفرستید (۰=خاموش):",
                "panel_trial_days": "روز تست رایگان پنل را بفرستید (۰=خاموش):",
                "panel_trial_max_users": "سقف کاربر تست پنل را بفرستید:",
                "pending_limit": "هر خریدار حداکثر چند سفارش پرداخت‌نشده/در انتظار تأیید داشته باشد؟ (۰=نامحدود):",
                "reminder_days": "روزهای یادآوری انقضا را با ویرگول بفرستید، مثل 3,1:",
                "card_number": "شماره کارت ۱۶ رقمی را بفرستید:",
                "card_holder": "نام صاحب کارت را بفرستید:",
                "min_charge": "حداقل شارژ کیف پول (تومان):",
                "max_charge": "حداکثر شارژ کیف پول (تومان):",
                "charge_amounts": "مبلغ‌های آماده شارژ را با ویرگول بفرستید، مثل 50000,100000:",
                "payg_display": "قیمت نمایشی دی‌ان‌اس کاربری (تومان):",
                "payg_fixed": "هزینهٔ ثابت پنل در ساعت (تومان):",
                "payg_user": "هزینهٔ هر کاربر فعال در ساعت (تومان):",
                "payg_min": "حداقل شارژ کیف پول پنل (تومان):",
                "panel_disc3": "درصد تخفیف ۳ ماهه پنل:",
                "panel_disc6": "درصد تخفیف ۶ ماهه پنل:",
                "panel_disc12": "درصد تخفیف ۱۲ ماهه پنل:",
                "panel_qty_thr": "تخفیف تعداد پنل از چند کاربر؟",
                "panel_qty_disc": "درصد تخفیف تعداد پنل:",
                "panel_cap": "سقف فروش پنل (۰=نامحدود):",
                "card_cashback": "درصد کش‌بک کارت (۰ تا ۱۰۰):",
                "card_auto_minutes": "دقیقه تأیید خودکار رسید:",
                "bulk_charge": "مبلغ شارژ همگانی هر کاربر (تومان):",
                "bulk_extend": "تمدید همگانی چند روز؟",
                "dept_add": "نام دپارتمان تازه:",
                "edu_add": "عنوان آموزش تازه:",
                "report_group": "آیدی عددی گروه گزارش و تاپیک‌ها را بفرستید، مثل: -100123 11 22 33 (خرید تیکت خطا)؛ برای حذف 0:",
                "antispam_max": "سقف پیام در دقیقه (۰=خاموش):",
                "stats_date": "تاریخ جلالی آمار را بفرستید، مثل 1405/10/04:",
                "cap_alert": "وقتی چند جای خالی برای پنل تازه ماند هشدار بدهم؟ (۰=فقط وقتی سقف پر شد):",
                "panel_min_balance": "حداقل موجودی کیف پول ربات برای ساخت پنل (تومان؛ از کیف پول ربات کم و به کیف پول پنل اضافه می‌شود):",
                "panel_max_users": "سقف تعداد کاربر پنل‌های تازه را بفرستید (۰=نامحدود؛ پنل‌های موجود تغییر نمی‌کنند):",
                "campaign_percent": "درصد کمپین تخفیف:",
                "campaign_days": "کمپین چند روز از الان فعال باشد؟",
                "campaign_title": "عنوان کمپین را بفرستید:",
                "first_buy": "درصد تخفیف خرید اول (۰=خاموش):",
                "referral_percent": "درصد کمیسیون زیرمجموعه:",
                "wallet_user": "آیدی عددی خریدار را بفرستید:",
                "search_user": "آیدی عددی یا یوزرنیم خریدار را بفرستید:",
                "search_order": "کد سفارش، آیدی یا یوزرنیم خریدار را بفرستید:",
                "join_add": "آیدی کانال را بفرستید، مثل @mychannel:",
                "admin_add": "آیدی عددی ادمین جدید را بفرستید:",
                "miniapp_button_text": "متن دکمه مینی‌اپ را بفرستید:",
                "donate_url": "لینک حمایت مالی را بفرستید (برای حذف «-»):",
            }
            if field.startswith("panel_") and self.scope != MAIN:
                done(None, "این تنظیم فقط در ربات اصلی است.")
                return
            if field == "admin_add" and not self.is_primary(
                    settings, user_id):
                done("admins", "فقط ادمین اصلی می‌تواند ادمین "
                               "اضافه کند.")
                return
            if field not in labels:
                done(None, "این تنظیم شناخته‌شده نیست.")
                return
            self._adm_prompt(conn, token, chat_id, user_id, field,
                             labels[field], message_id=message_id)
            return
        if sub == "gw" and len(parts) > 4:
            gw_id, act = parts[3], parts[4]
            import gateways as gw
            if gw_id not in gw.GATEWAYS:
                done("pay", "درگاه شناخته‌شده نیست.")
                return
            if act == "test":
                ok, message = test_gateway(
                    self.app, conn, self.scope, gw_id)
                self._log(conn, user_id, "gateway_test", gw_id)
                conn.commit()
                self.present(token, chat_id, esc(message),
                             kb([btn("⬅️ روش‌های پرداخت",
                                     "ds:adm:sec:pay")]),
                             message_id)
                return
            config = dict(settings.get("gateways") or {})
            entry = dict(config.get(gw_id) or {})
            entry["enabled"] = not entry.get("enabled")
            config[gw_id] = entry
            encoded = dump_gateway_config(self.app, config)
            if self.scope == MAIN:
                master.set_setting(conn, "dns_sales_gateways_enc",
                                   encoded)
            else:
                conn.execute(
                    "UPDATE resellers SET bot_gateways_enc=?,"
                    "updated_at=? WHERE id=?",
                    (encoded, self.app.now(), self.scope))
            self._log(conn, user_id, "gateway_toggle", gw_id)
            done("pay", "✅ %s %s شد." % (
                gw.gateway_label(gw_id, "fa", entry),
                "روشن" if entry["enabled"] else "خاموش"))
            return
        if sub == "offer" and len(parts) > 4:
            offer = get_offer(conn, parts[3])
            act = parts[4]
            if offer is None or offer["owner"] != self.scope:
                done("plans", "پلن پیدا نشد.")
                return
            if act == "tog":
                conn.execute(
                    "UPDATE sales_offers SET enabled=?,"
                    "updated_at=? WHERE id=?",
                    (0 if offer["enabled"] else 1,
                     self.app.now(), offer["id"]))
                self._log(conn, user_id, "offer_toggle",
                          offer["id"])
                done("plans", "✅ ذخیره شد.")
            elif act == "del":
                conn.execute("DELETE FROM sales_offers WHERE id=?",
                             (offer["id"],))
                self._log(conn, user_id, "offer_delete",
                          offer["id"])
                done("plans", "🗑 پلن حذف شد.")
            elif act in ("price", "stock"):
                self._adm_prompt(
                    conn, token, chat_id, user_id,
                    "offer_" + act,
                    "قیمت جدید پلن (تومان):" if act == "price"
                    else "ظرفیت فروش پلن (۰=نامحدود):",
                    {"offer_id": offer["id"]}, message_id)
            return
        if sub == "offernew" and len(parts) > 3:
            kind = parts[3]
            if kind == "reseller" and self.scope != MAIN:
                done("plans", "پلن پنل فقط در ربات اصلی است.")
                return
            if kind == "reseller" and len(parts) <= 4:
                # Panel product type first, no default: the admin
                # picks Pay as you go or دستی, then that form.
                self.present(
                    token, chat_id,
                    esc("نوع محصول پنل را انتخاب کنید:"),
                    kb([btn("Pay as you go",
                            "ds:adm:offernew:reseller:payg")],
                       [btn("دستی",
                            "ds:adm:offernew:reseller:manual")],
                       [btn("دستی ماهانه (هر کاربر/ماه)",
                            "ds:adm:offernew:reseller:"
                            "manual_monthly")],
                       [btn("⬅️ پلن‌ها", "ds:adm:sec:plans")]),
                    message_id)
                return
            billing_mode = parts[4] if len(parts) > 4 else ""
            if kind == "reseller" and billing_mode not in (
                    "payg", "manual", "manual_monthly"):
                done("plans", "نوع محصول پنل را انتخاب کنید: "
                              "Pay as you go یا دستی.")
                return
            self._adm_prompt(conn, token, chat_id, user_id,
                             "offer_new_title",
                             "عنوان پلن را بفرستید:",
                             {"kind": kind,
                              "billing_mode": billing_mode},
                             message_id)
            return
        if sub == "disc" and len(parts) > 4:
            row = conn.execute(
                "SELECT * FROM sales_discounts WHERE id=? AND "
                "owner=?", (parts[3], self.scope)).fetchone()
            if row is None:
                done("discount", "کد تخفیف پیدا نشد.")
                return
            if parts[4] == "tog":
                conn.execute(
                    "UPDATE sales_discounts SET enabled=1-enabled "
                    "WHERE id=?", (row["id"],))
            elif parts[4] == "del":
                conn.execute(
                    "DELETE FROM sales_discounts WHERE id=?",
                    (row["id"],))
            self._log(conn, user_id, "discount:" + parts[4],
                      row["code"])
            done("discount", "✅ ذخیره شد.")
            return
        if sub == "discnew":
            self._adm_prompt(conn, token, chat_id, user_id,
                             "discount_code",
                             "کد تخفیف را بفرستید، مثل OFF20:",
                             message_id=message_id)
            return
        if sub == "camp" and len(parts) > 3 and parts[3] == "tog":
            camp = dict(cfg.get("campaign") or {})
            camp["enabled"] = not camp.get("enabled")
            if camp["enabled"] and not camp.get("starts_at"):
                camp["starts_at"] = self.app.now()
            update_bot_config(conn, self.scope,
                              {"campaign": camp},
                              now=self.app.now())
            self._log(conn, user_id, "campaign_toggle")
            done("discount", "✅ کمپین %s شد." % (
                "روشن" if camp["enabled"] else "خاموش"))
            return
        if sub == "join" and len(parts) > 4 and parts[4] == "del":
            channels = list(cfg.get("join_channels") or [])
            try:
                removed = channels.pop(int(parts[3]))
            except (ValueError, IndexError):
                done("join", "کانال پیدا نشد.")
                return
            update_bot_config(conn, self.scope,
                              {"join_channels": channels},
                              now=self.app.now())
            self._log(conn, user_id, "join_remove",
                      removed["chat"])
            done("join", "🗑 کانال حذف شد.")
            return
        if sub == "jointest":
            lines = ["🧪 تست کانال‌های جوین اجباری"]
            for channel in cfg.get("join_channels") or []:
                ok, message, title = validate_join_channel(
                    self, token, channel)
                lines.append("%s %s (%s): %s" % (
                    "✅" if ok else "❌",
                    title or channel["title"], channel["chat"],
                    message))
            if len(lines) == 1:
                lines.append("کانالی ثبت نشده است.")
            self._log(conn, user_id, "join_test")
            conn.commit()
            self.present(token, chat_id, esc("\n".join(lines)),
                         kb([btn("⬅️ جوین اجباری",
                                 "ds:adm:sec:join")]), message_id)
            return
        if sub == "user" and len(parts) > 4:
            target, act = parts[3], parts[4]
            if act == "view":
                self.show_admin_user(conn, settings, token,
                                     chat_id, lang, target,
                                     message_id)
            elif act in ("ban", "unban"):
                # Round 67 (Go parity): an admin (primary or
                # extra) can never be banned -- an extra admin
                # banned the primary and locked them out of
                # the mini-app, which had no admin exemption.
                if self.is_admin(settings, target, conn):
                    self.present(
                        token, chat_id, esc(
                            "ادمین را نمی‌شود بن کرد."),
                        kb([btn(tr(lang, "back"), "ds:adm")]),
                        message_id)
                    return
                self.get_user(conn, target)
                conn.execute(
                    "UPDATE sales_bot_users SET blocked=?,"
                    "updated_at=? WHERE scope=? AND "
                    "telegram_user_id=?",
                    (1 if act == "ban" else 0, self.app.now(),
                     self.scope, str(target)))
                self._log(conn, user_id, "user_" + act, target)
                conn.commit()
                self.show_admin_user(
                    conn, self._fresh(conn), token, chat_id, lang,
                    target, message_id,
                    intro="🚫 خریدار بن شد." if act == "ban"
                    else "✅ بن برداشته شد.")
            elif act == "wallet":
                self._adm_prompt(
                    conn, token, chat_id, user_id, "wallet_amount",
                    "مبلغ شارژ (+) یا کسر (−) کیف پول ربات %s "
                    "(تومان):" % target,
                    {"target": str(target)}, message_id)
            elif act in ("subs", "orders", "txs"):
                owner = "" if self.scope == MAIN else self.scope
                if act == "subs":
                    items = conn.execute(
                        "SELECT * FROM node_users WHERE "
                        "telegram_user_id=? AND "
                        "COALESCE(reseller_id,'')=? ORDER BY "
                        "created_at DESC LIMIT 20",
                        (str(target), owner)).fetchall()
                    lines = ["🎮 اشتراک‌های %s" % target] + [
                        "%s · %s · تا %s" % (
                            x["username"],
                            "فعال" if x["enabled"] else "غیرفعال",
                            fmt_jalali_ts(x["expires_at"], lang)
                            if x["expires_at"] else "نامحدود")
                        for x in items] or ["اشتراکی نیست."]
                elif act == "orders":
                    items = conn.execute(
                        "SELECT * FROM sales_orders WHERE owner=? "
                        "AND telegram_user_id=? ORDER BY "
                        "created_at DESC LIMIT 20",
                        (self.scope, str(target))).fetchall()
                    lines = ["🧾 سفارش‌های %s" % target] + [
                        "%s · %s · %s · %s" % (
                            order_code(x["id"]),
                            x["offer_title"] or x["kind"],
                            fmt_price(x["price"]),
                            master.order_status_label(
                                x["status"], "fa"))
                        for x in items] or ["سفارشی نیست."]
                else:
                    items = conn.execute(
                        "SELECT * FROM sales_wallet_tx WHERE "
                        "scope=? AND telegram_user_id=? ORDER BY "
                        "created_at DESC LIMIT 20",
                        (self.scope, str(target))).fetchall()
                    lines = ["💳 تراکنش‌های %s" % target] + [
                        "%s · %s · %s" % (
                            fmt_jalali_ts(x["created_at"], lang),
                            x["kind"] or "—",
                            fmt_price(x["amount"]))
                        for x in items] or ["تراکنشی نیست."]
                self.present(
                    token, chat_id, esc("\n".join(lines)[:3900]),
                    kb([btn("⬅️ کاربر",
                            "ds:adm:user:%s:view" % target)]),
                    message_id)
            elif act == "panelwallet":
                panel = self._user_panel(conn, target)
                if panel is None:
                    self.show_admin_user(
                        conn, settings, token, chat_id, lang,
                        target, message_id,
                        intro="این کاربر پنل ندارد.")
                else:
                    self._adm_prompt(
                        conn, token, chat_id, user_id,
                        "user_panel_wallet_amount",
                        "مبلغ شارژ (+) یا کسر (−) کیف پول پنل "
                        "%s (تومان):" % panel["username"],
                        {"target": str(target),
                         "reseller_id": panel["id"]}, message_id)
            elif act == "extend":
                self._adm_prompt(
                    conn, token, chat_id, user_id, "user_extend_days",
                    "اشتراک‌های فعال %s چند روز تمدید شود؟"
                    % target, {"target": str(target)}, message_id)
            elif act == "subtoggle":
                owner = "" if self.scope == MAIN else self.scope
                active = conn.execute(
                    "SELECT COUNT(*) AS c FROM node_users WHERE "
                    "telegram_user_id=? AND "
                    "COALESCE(reseller_id,'')=? AND enabled=1",
                    (str(target), owner)).fetchone()["c"]
                master.settle_reseller_billing(
                    conn, owner, self.app.now())
                conn.execute(
                    "UPDATE node_users SET enabled=?,updated_at=? "
                    "WHERE telegram_user_id=? AND "
                    "COALESCE(reseller_id,'')=?",
                    (0 if active else 1, self.app.now(),
                     str(target), owner))
                master._bump_all_gateway_configs(
                    conn, self.app.now())
                self._log(conn, user_id, "user_sub_toggle",
                          str(target))
                conn.commit()
                self.show_admin_user(
                    conn, self._fresh(conn), token, chat_id, lang,
                    target, message_id,
                    intro="⛔ اشتراک غیرفعال شد." if active
                    else "✅ اشتراک فعال شد.")
            elif act == "paneltoggle":
                panel = self._user_panel(conn, target)
                if panel is None:
                    self.show_admin_user(
                        conn, settings, token, chat_id, lang,
                        target, message_id,
                        intro="این کاربر پنل ندارد.")
                else:
                    enabled = 0 if panel["enabled"] else 1
                    master.settle_reseller_billing(
                        conn, panel["id"], self.app.now())
                    conn.execute(
                        "UPDATE resellers SET enabled=?,"
                        "updated_at=? WHERE id=?",
                        (enabled, self.app.now(), panel["id"]))
                    master._bump_all_gateway_configs(
                        conn, self.app.now())
                    self._log(conn, user_id,
                              "reseller_enable" if enabled
                              else "reseller_disable",
                              panel["username"])
                    conn.commit()
                    self.show_admin_user(
                        conn, self._fresh(conn), token, chat_id,
                        lang, target, message_id,
                        intro="✅ پنل فعال شد." if enabled
                        else "⛔ پنل موقت غیرفعال شد.")
            return
        if sub == "ticket" and len(parts) > 4 and \
                parts[4] == "close":
            # Round 78: answered tickets close too; the error
            # names the real state.
            cur = conn.execute(
                "UPDATE sales_tickets SET status='closed',"
                "answered_at=?,answered_by=? WHERE id=? AND "
                "scope=? AND status IN ('open','answered')",
                (self.app.now(), str(user_id),
                 parts[3], self.scope))
            if cur.rowcount == 0:
                conn.rollback()
                row = conn.execute(
                    "SELECT status FROM sales_tickets "
                    "WHERE id=? AND scope=?",
                    (parts[3], self.scope)).fetchone()
                done("tickets",
                     "این تیکت قبلاً بسته شده است."
                     if row and row[0] == "closed" else
                     "تیکت پیدا نشد.")
                return
            self._log(conn, user_id, "ticket_close", parts[3])
            done("tickets", "✔️ تیکت بسته شد.")
            return
        if sub == "admin" and len(parts) > 4 and parts[4] == "del":
            if not self.is_primary(settings, user_id):
                done("admins", "فقط ادمین اصلی می‌تواند ادمین "
                               "حذف کند.")
                return
            conn.execute(
                "DELETE FROM sales_bot_admins WHERE scope=? AND "
                "telegram_user_id=?", (self.scope, parts[3]))
            self._log(conn, user_id, "admin_remove", parts[3])
            done("admins", "🗑 ادمین حذف شد.")
            return
        if sub == "order" and len(parts) > 3:
            self.show_admin_order(conn, settings, token, chat_id,
                                  lang, parts[3], message_id)
            return
        if sub == "schednew":
            rows = [[btn("👥 خریدارهای اشتراک",
                         "ds:adm:sched:dns")]]
            if self.scope == MAIN:
                rows.append([btn("👑 نماینده‌ها",
                                 "ds:adm:sched:panel")])
            rows.append([btn("🌐 همه کاربران ربات",
                             "ds:adm:sched:all")])
            rows.append([btn("⬅️ پیام همگانی", "ds:adm:sec:bcast")])
            self.present(token, chat_id, esc(
                "پیام زمان‌بندی‌شده به چه کسانی ارسال شود؟"),
                kb(*rows), message_id)
            return
        if sub == "sched" and len(parts) > 3:
            if len(parts) > 4 and parts[4] == "del":
                # Round 78: honest result; log only a real cancel.
                result = cancel_scheduled_broadcast(
                    conn, self.scope, parts[3], now=self.app.now())
                ok, message = broadcast_cancel_message(result)
                if ok:
                    self._log(conn, user_id, "broadcast_cancel",
                              parts[3])
                done("bcast", message)
            elif parts[3] in ("dns", "panel", "all"):
                if parts[3] == "panel" and self.scope != MAIN:
                    done("bcast", "این گیرنده فقط در ربات اصلی "
                                  "است.")
                    return
                self._adm_prompt(
                    conn, token, chat_id, user_id, "sched_text",
                    "متن پیام زمان‌بندی‌شده را بفرستید:",
                    {"audience": parts[3]}, message_id)
            return
        if sub == "export":
            content = orders_csv(conn, self.scope)
            self._log(conn, user_id, "export_csv")
            conn.commit()
            try:
                master.telegram_send_document(
                    token, chat_id, "sales-export.csv", content,
                    caption="خروجی فروش و سفارش‌ها (CSV، در اکسل "
                            "باز می‌شود)",
                    transport=self.transport)
            except RuntimeError:
                self.send(token, chat_id, esc(
                    "ارسال فایل ناموفق بود؛ از پنل تحت وب خروجی "
                    "بگیرید."))
            return
        if sub == "backup":
            if not self.is_primary(settings, user_id):
                done("tools", "بکاپ فقط با ادمین اصلی است.")
                return
            payload = export_bot_settings(self.app, conn,
                                          self.scope)
            self._log(conn, user_id, "backup_export")
            conn.commit()
            try:
                master.telegram_send_document(
                    token, chat_id, "bot-settings-backup.json",
                    json.dumps(payload, ensure_ascii=False,
                               indent=1).encode("utf-8"),
                    caption="بکاپ تنظیمات ربات (بدون توکن و "
                            "مرچنت درگاه)",
                    transport=self.transport)
            except RuntimeError:
                self.send(token, chat_id, esc(
                    "ارسال بکاپ ناموفق بود."))
            return
        if sub == "restore":
            if not self.is_primary(settings, user_id):
                done("tools", "برگرداندن بکاپ فقط با ادمین اصلی "
                              "است.")
                return
            self.set_session(conn, user_id, "awaiting_restore", {})
            conn.commit()
            self.present(token, chat_id, esc(
                "فایل بکاپ تنظیمات را بفرستید یا متن JSON آن را "
                "همین‌جا بچسبانید. قبل از اعمال، تأیید می‌گیرم."),
                kb([btn("✖️ لغو", "ds:adm")]), message_id)
            return
        if sub == "restoreconfirm":
            state, data = self.get_session(conn, user_id)
            if state != "adm_restore_confirm" or \
                    not self.is_primary(settings, user_id):
                done("tools", "بکاپی برای برگرداندن نیست.")
                return
            try:
                payload = json.loads(data.get("json") or "{}")
                summary = import_bot_settings(
                    self.app, conn, self.scope, payload)
            except (ValueError, ProvisionError) as exc:
                conn.rollback()
                done("tools", "❌ برگرداندن انجام نشد: %s" % exc)
                return
            self.clear_session(conn, user_id)
            self._log(conn, user_id, "backup_restore", summary)
            done("tools", "♻️ بکاپ برگردانده شد: " + summary)
            return
        if sub == "conntest":
            try:
                me = self.api(token, "getMe", {})
                info = self.api(token, "getWebhookInfo", {})
                text = ("✅ ربات وصل است: @%s\nاتصال تلگرام: %s" %
                        ((me or {}).get("username", "—"),
                         "ثبت شده" if (info or {}).get("url")
                         else "ثبت نشده"))
            except Exception as exc:
                text = "❌ تست اتصال ناموفق بود: %s" % str(exc)[:200]
            self._log(conn, user_id, "connection_test")
            conn.commit()
            self.present(token, chat_id, esc(text),
                         kb([btn("⬅️ ابزارها", "ds:adm:sec:tools")]),
                         message_id)
            return
        if sub == "servers":
            bot = DnsSalesBot(self.app, self.scope,
                              transport=self.transport)
            line = bot.server_status_line(conn, "fa")
            self.present(token, chat_id, esc("🖥 " + line),
                         kb([btn("⬅️ ابزارها", "ds:adm:sec:tools")]),
                         message_id)
            return
        if sub == "reportnow":
            sent = send_daily_report(self.app, conn, self.scope,
                                     transport=self.transport,
                                     force=True)
            self._log(conn, user_id, "daily_report_now")
            conn.commit()
            self.present(token, chat_id, esc(
                "📊 گزارش روزانه ارسال شد." if sent else
                "ارسال گزارش ناموفق بود."),
                kb([btn("⬅️ آمار", "ds:adm:sec:stats")]),
                message_id)
            return
        if sub == "log":
            lines = ["🧾 لاگ کارهای ادمین‌ها"]
            for row in conn.execute(
                    "SELECT * FROM sales_admin_log WHERE scope=? "
                    "ORDER BY created_at DESC, id DESC LIMIT 20",
                    (self.scope,)).fetchall():
                lines.append("%s · %s · %s %s" % (
                    fmt_jalali_ts(row["created_at"], lang), row["actor"],
                    row["action"], row["detail"]))
            if len(lines) == 1:
                lines.append("هنوز لاگی نیست.")
            self.present(token, chat_id, esc("\n".join(lines)),
                         kb([btn("⬅️ مدیریت", "ds:adm")]),
                         message_id)
            return
        if sub == "feature" and len(parts) > 3:
            feats = dict(cfg.get("features") or {})
            key = parts[3]
            if key in CONFIG_DEFAULTS["features"]:
                feats[key] = not feature_on(settings, key)
                changes = {"features": feats}
                if key == "miniapp":
                    changes["miniapp_enabled"] = feats[key]
                if key == "wallet":
                    changes["pay_wallet"] = feats[key]
                update_bot_config(conn, self.scope, changes,
                                  now=self.app.now())
                self._log(conn, user_id, "feature:" + key,
                          str(feats[key]))
            done("features", "✅ ذخیره شد.")
            return
        if sub == "cardmode":
            modes = ["manual", "none", "auto"]
            cur = cfg.get("card_review_mode") or "manual"
            nxt = modes[(modes.index(cur) + 1) % len(modes)] \
                if cur in modes else "manual"
            update_bot_config(conn, self.scope,
                              {"card_review_mode": nxt},
                              now=self.app.now())
            self._log(conn, user_id, "card_review_mode", nxt)
            done("pay", "✅ حالت تأیید رسید عوض شد.")
            return
        if sub == "userfilter" and len(parts) > 3:
            kind = parts[3]
            rows_data = filtered_buyers(conn, self.scope, kind)
            lines = ["👥 کاربران (%s): %d" % (kind, len(rows_data))]
            btns = []
            for row in rows_data:
                lines.append("%s (%s) · کیف پول %s" % (
                    "@" + row["username"] if row["username"]
                    else "—", row["telegram_user_id"],
                    fmt_price(row["balance"])))
                btns.append([btn(
                    "👤 " + str(row["telegram_user_id"]),
                    "ds:adm:user:%s:view" %
                    row["telegram_user_id"])])
            btns.append([btn("⬅️ کاربران", "ds:adm:sec:users")])
            self.present(token, chat_id, esc("\n".join(lines)),
                         kb(*btns), message_id)
            return
        if sub == "bulkmenu":
            rows = []
            if self.scope == MAIN:
                rows.append([btn(
                    "👑 فقط کیف پول پنل پنل‌دارها",
                    "ds:adm:bulkcharge:panel")])
                rows.append([btn(
                    "🧠 هوشمند: پنل‌دار ← پنل، بقیه ← ربات",
                    "ds:adm:bulkcharge:smart")])
            rows.append([btn(
                "👛 کیف پول ربات همه کاربران",
                "ds:adm:bulkcharge:bot")])
            rows.append([btn("⬅️ کاربران", "ds:adm:sec:users")])
            self.present(token, chat_id, esc(
                "➕ شارژ همگانی کیف پول\nحالت شارژ را انتخاب کنید:"),
                kb(*rows), message_id)
            return
        if sub == "bulkcharge" and len(parts) > 3 and \
                parts[3] in BULK_CHARGE_MODES:
            self._adm_prompt(
                conn, token, chat_id, user_id, "bulk_charge",
                "مبلغ شارژ همگانی هر کاربر (تومان):",
                {"mode": parts[3]}, message_id)
            return
        if sub in ("bulkchargeok", "bulkextendok"):
            # Claim atomically: a double-tap on confirm must
            # not run the bulk charge/extend twice. Rollback on
            # failure restores the confirm session.
            data = self.claim_session(
                conn, user_id, "adm_bulk_confirm")
            if data is None:
                conn.rollback()
                done("users", "عملیات همگانی در انتظاری نیست.")
                return
            try:
                if sub == "bulkchargeok":
                    report = bulk_charge_wallets(
                        conn, self.scope, data.get("amount"),
                        mode=data.get("mode") or "smart",
                        now=self.app.now(),
                        batch_id=data.get("batch_id"))
                    count = report["total_count"]
                    detail = "charge:%s:%s:panel%d:bot%d" % (
                        report["mode"], data.get("amount"),
                        report["panel_count"],
                        report["bot_count"])
                else:
                    count = bulk_extend_dns(
                        conn, self.scope, data.get("days"),
                        now=self.app.now())
                    detail = "extend:%s:%d" % (
                        data.get("days"), count)
            except ProvisionError as exc:
                conn.rollback()
                done("users", "❌ " + str(exc))
                return
            self._log(conn, user_id, "bulk", detail)
            if sub == "bulkchargeok":
                done("users",
                     "✅ شارژ همگانی انجام شد: %d پنل (%s) + "
                     "%d ربات (%s) = %s" % (
                         report["panel_count"],
                         fmt_price(report["panel_amount"]),
                         report["bot_count"],
                         fmt_price(report["bot_amount"]),
                         fmt_price(report["total_amount"])))
            else:
                done("users",
                     "✅ عملیات همگانی روی %d مورد انجام شد."
                     % count)
            return
        if sub == "deptdel" and len(parts) > 3 and \
                parts[3].isdigit():
            deps = list(cfg.get("ticket_departments") or [])
            idx = int(parts[3])
            if idx < len(deps):
                removed = deps.pop(idx)
                update_bot_config(
                    conn, self.scope,
                    {"ticket_departments": deps},
                    now=self.app.now())
                self._log(conn, user_id, "dept_delete", removed)
            done("support", "🗑 دپارتمان حذف شد.")
            return
        if sub in ("edudel", "eduedit") and len(parts) > 3 and \
                parts[3].isdigit():
            items = list(cfg.get("education") or
                         self.education_items(settings))
            idx = int(parts[3])
            if sub == "edudel":
                if idx < len(items):
                    removed = items.pop(idx)
                    update_bot_config(
                        conn, self.scope, {"education": items,
                         "education_customized": True},
                        now=self.app.now())
                    self._log(conn, user_id, "education_delete",
                              removed.get("title", ""))
                done("education", "🗑 آموزش حذف شد.")
            else:
                self._adm_prompt(
                    conn, token, chat_id, user_id, "edu_title",
                    "عنوان آموزش را بفرستید:",
                    {"edu_index": idx}, message_id)
            return
        self.show_admin(conn, settings, token, chat_id, lang,
                        message_id)

    def admin_message(self, conn, settings, token, chat_id, lang,
                      user, message, state, data):
        """Text answers to in-bot admin prompts (step by step)."""
        user_id = user.get("id")
        raw = message.get("text") or message.get("caption") or ""
        text = raw.strip() if isinstance(raw, str) else ""
        cfg = settings.get("config") or {}

        def finish(section, intro):
            self.clear_session(conn, user_id)
            conn.commit()
            fresh = self._fresh(conn)
            if section:
                self.show_admin_section(conn, fresh, token, chat_id,
                                        lang, section,
                                        intro=intro)
            else:
                self.show_admin(conn, fresh, token, chat_id, lang,
                                intro=intro)
            return True

        def fail(label):
            self.send(token, chat_id, esc(label),
                      kb([btn("✖️ لغو", "ds:adm")]))
            return True

        def num(value=None):
            return parse_amount_text(
                text if value is None else value,
                allow_negative=True)

        if state in ("awaiting_broadcast", "awaiting_restore") \
                and not self.is_primary(settings, user_id):
            self.clear_session(conn, user_id)
            conn.commit()
            return fail("فقط ادمین اصلی می‌تواند این کار را انجام دهد.")
        if state == "awaiting_broadcast":
            self.clear_session(conn, user_id)
            conn.commit()
            sent = broadcast(self.app, conn, self.scope,
                             data.get("audience", "dns"), text,
                             transport=self.transport)
            self._log(conn, user_id, "broadcast",
                      "%s:%d" % (data.get("audience"), sent))
            return finish("bcast",
                          "📣 پیام همگانی به %d نفر ارسال شد."
                          % sent)
        if state == "awaiting_restore":
            payload_text = text
            document = message.get("document") or {}
            if isinstance(document, dict) and \
                    document.get("file_id"):
                payload_text = self._download_telegram_file(
                    token, document["file_id"]) or ""
            try:
                payload = json.loads(payload_text or "{}")
                if not isinstance(payload, dict) or \
                        payload.get("format") not in (
                            "BOT-SETTINGS-1",
                            "RMD-BOT-SETTINGS-1"):
                    raise ValueError("format")
            except ValueError:
                return fail("این فایل بکاپ تنظیمات ربات نیست؛ "
                            "دوباره بفرستید یا لغو کنید.")
            self.set_session(conn, user_id, "adm_restore_confirm",
                             {"json": payload_text[:500000]})
            conn.commit()
            self.send(token, chat_id, esc(
                "بکاپ خوانده شد. تنظیمات، پلن‌ها و کدهای تخفیف "
                "این ربات با بکاپ جایگزین می‌شود؛ سفارش‌ها و "
                "کیف پول دست نمی‌خورد. ادامه بدهم؟"),
                kb([btn("♻️ بله، برگردان",
                        "ds:adm:restoreconfirm")],
                   [btn("✖️ لغو", "ds:adm")]))
            return True
        if state != "adm_input":
            return finish(None, "")
        field = data.get("field", "")
        if not self.is_primary(settings, user_id) and (
                field in {
                    "card_number", "card_holder", "min_charge",
                    "max_charge", "charge_amounts",
                    "card_cashback", "card_auto_minutes",
                    "bulk_charge", "bulk_extend",
                    "campaign_percent", "campaign_days",
                    "campaign_title", "first_buy",
                    "referral_percent", "wallet_user",
                    "wallet_amount", "user_panel_wallet_amount",
                    "panel_wallet_amount", "admin_add",
                    "discount_code", "discount_percent",
                    "discount_max", "gift_amount", "gift_max",
                    "offer_price", "offer_stock",
                    "user_extend_days", "report_group",
                    "donate_url", "join_add", "dept_add",
                    "edu_add",
                    # Round 62: typed-step parity with the
                    # callback gate -- abuse controls, plus
                    # wizard steps whose entry callback is
                    # primary-only (a session opened before
                    # demotion to extra admin must not finish
                    # minting a plan/discount/broadcast).
                    "pending_limit", "antispam_max",
                    "cap_alert", "trial_days",
                    "discount_days", "offer_new_title",
                    "offer_new_price", "offer_new_months",
                    "offer_new_max_users", "offer_new_traffic",
                    "offer_new_rate", "sched_text",
                    "sched_hours", "edu_body",
                    # Round 87: typed-step parity for the PAYG
                    # price fields the callback gate already
                    # treats as primary-only -- a session opened
                    # before demotion must not reprice PAYG.
                    "payg_display", "payg_fixed",
                    "payg_user", "payg_min"}
                or field.startswith("panel_")):
            self.clear_session(conn, user_id)
            conn.commit()
            return fail("فقط ادمین اصلی می‌تواند این کار را انجام دهد.")
        # -- multi-step wizards --------------------------------------
        if field == "discount_code":
            code = re.sub(r"[^A-Za-z0-9_-]", "", text).upper()
            if not code:
                return fail("کد تخفیف نامعتبر است؛ دوباره بفرستید:")
            self._adm_prompt(conn, token, chat_id, user_id,
                             "discount_percent",
                             "درصد تخفیف %s را بفرستید:" % code,
                             {"code": code})
            return True
        if field == "discount_percent":
            percent = num()
            if percent is None or not 1 <= percent <= 100:
                return fail("درصد باید بین ۱ تا ۱۰۰ باشد:")
            self._adm_prompt(conn, token, chat_id, user_id,
                             "discount_max",
                             "سقف استفاده (۰=نامحدود):",
                             dict(data, percent=percent))
            return True
        if field == "discount_max":
            max_uses = num()
            if max_uses is None or max_uses < 0:
                return fail("عدد درست بفرستید:")
            self._adm_prompt(conn, token, chat_id, user_id,
                             "discount_days",
                             "چند روز فعال باشد؟ (۰=بدون انقضا)",
                             dict(data, max_uses=max_uses))
            return True
        if field == "discount_days":
            days = num()
            if days is None or days < 0:
                return fail("عدد درست بفرستید:")
            now = self.app.now()
            conn.execute(
                "INSERT INTO sales_discounts(id,owner,code,percent,"
                "amount,max_uses,used_count,starts_at,expires_at,"
                "enabled,created_at) VALUES(?,?,?,?,0,?,0,?,?,1,?) "
                "ON CONFLICT(owner,code) DO UPDATE SET "
                "percent=excluded.percent,"
                "max_uses=excluded.max_uses,"
                "starts_at=excluded.starts_at,"
                "expires_at=excluded.expires_at,enabled=1",
                (uuid.uuid4().hex, self.scope, data["code"],
                 data["percent"], data["max_uses"], now,
                 now + days * 86400 if days else None, now))
            self._log(conn, user_id, "discount_create",
                      data["code"])
            return finish("discount", "✅ کد تخفیف ساخته شد.")
        if field == "offer_new_title":
            if not text:
                return fail("عنوان پلن را بفرستید:")
            if data.get("billing_mode") == "manual_monthly":
                # Monthly manual product (round 87): the rate
                # step replaces the fixed-price step; the total
                # is derived rate x user cap x months on save.
                self._adm_prompt(
                    conn, token, chat_id, user_id,
                    "offer_new_rate",
                    "قیمت هر کاربر در ماه (تومان):",
                    dict(data, title=text[:80]))
                return True
            self._adm_prompt(
                conn, token, chat_id, user_id, "offer_new_price",
                ("قیمت ثابت محصول دستی (تومان):"
                 if data.get("billing_mode") == "manual" else
                 "مبلغ شروع کیف پول پنل Pay as you go (تومان):"
                 if data.get("billing_mode") == "payg" else
                 "قیمت پلن (تومان):"),
                dict(data, title=text[:80]))
            return True
        if field == "offer_new_rate":
            rate = num()
            if not rate or rate <= 0 or rate > 10 ** 12:
                return fail("قیمت هر کاربر در ماه را درست "
                            "بفرستید:")
            self._adm_prompt(
                conn, token, chat_id, user_id, "offer_new_months",
                "مدت محصول دستی ماهانه چند ماه؟",
                dict(data, price_per_user_month=rate))
            return True
        if field == "offer_new_price":
            price = num()
            if not price or price <= 0:
                return fail("قیمت درست بفرستید:")
            self._adm_prompt(
                conn, token, chat_id, user_id, "offer_new_months",
                ("مدت محصول دستی چند ماه؟"
                 if data.get("billing_mode") == "manual" else
                 "مدت محصول Pay as you go چند ماه؟ "
                 "(۰=بدون محدودیت زمان، تا وقتی موجودی هست)"
                 if data.get("billing_mode") == "payg" else
                 "مدت پلن چند ماه؟"),
                dict(data, price=price))
            return True
        if field in ("offer_new_months", "offer_new_max_users",
                     "offer_new_traffic"):
            kind = data.get("kind", "dns")
            if kind == "reseller" and self.scope != MAIN:
                return finish("plans",
                              "پلن پنل فقط در ربات اصلی است.")
            billing_mode = data.get("billing_mode") or ""
            if field == "offer_new_months":
                months = num()
                _min_months = 0 if (
                    kind == "reseller" and
                    billing_mode == "payg") else 1
                if months is None or months < _min_months or \
                        months > 120:
                    return fail(
                        "مدت باید %d تا ۱۲۰ ماه باشد:"
                        % _min_months)
                if kind == "reseller":
                    self._adm_prompt(
                        conn, token, chat_id, user_id,
                        "offer_new_max_users",
                        ("سقف تعداد کاربر این محصول پنل "
                         "چند نفر باشد؟ (بیشتر از صفر؛ قیمت "
                         "ماهانه به‌ازای هر کاربر حساب می‌شود):"
                         if billing_mode == "manual_monthly"
                         else
                         "سقف تعداد کاربر این محصول پنل "
                         "چند نفر باشد؟ (۰=نامحدود):"),
                        dict(data, months=months))
                    return True
                max_users = 0
            elif field == "offer_new_max_users":
                months = int(data.get("months") or 0)
                max_users = num()
                if max_users is None or max_users < 0 or \
                        max_users > 1000000 or \
                        (billing_mode == "manual_monthly"
                         and max_users <= 0):
                    return fail(
                        "سقف کاربر باید عدد صحیح ۱ تا ۱۰۰۰۰۰۰ "
                        "باشد:"
                        if billing_mode == "manual_monthly"
                        else
                        "سقف کاربر باید عدد صحیح ۰ تا ۱۰۰۰۰۰۰ "
                        "باشد (۰=نامحدود):")
                if kind == "reseller" and \
                        billing_mode in ("manual",
                                         "manual_monthly"):
                    self._adm_prompt(
                        conn, token, chat_id, user_id,
                        "offer_new_traffic",
                        "سقف حجم محصول دستی چند گیگ باشد؟ "
                        "(۰=نامحدود):",
                        dict(data, max_users=max_users))
                    return True
            else:  # offer_new_traffic (manual only)
                months = int(data.get("months") or 0)
                max_users = int(data.get("max_users") or 0)
                traffic_gb = num()
                if traffic_gb is None or traffic_gb < 0:
                    return fail(
                        "سقف حجم باید عدد نامنفی باشد "
                        "(۰=نامحدود):")
                data = dict(data, traffic_gb=traffic_gb)
            _monthly = billing_mode == "manual_monthly"
            values, error = parse_offer_form({
                "title_fa": data.get("title", ""), "plan": "gaming",
                "price": "0" if _monthly else
                str(data.get("price") or 0),
                "price_per_user_month": str(
                    data.get("price_per_user_month") or 0)
                if _monthly else "0",
                "duration_months": str(months), "enabled": "1",
                "max_users": str(max_users),
                "traffic_cap_gb": str(data.get("traffic_gb") or 0),
                "billing_mode": "manual" if _monthly else
                data.get("billing_mode") or "",
                "billing_mode_ui": "1" if kind == "reseller"
                else "",
                "allowed_plans": "gaming",
            }, self.scope, kind, conn=conn)
            if error:
                return finish("plans", "❌ پلن ساخته نشد.")
            save_offer(conn, values, now=self.app.now())
            self._log(conn, user_id, "offer_create",
                      data.get("title", ""))
            enabled = conn.execute(
                "SELECT COUNT(*) AS c FROM sales_offers WHERE "
                "owner=? AND kind=? AND enabled=1",
                (self.scope, kind)).fetchone()["c"]
            warn = ("\n⚠️ %d پلن فعال دارید؛ در ربات صفحه‌بندی "
                    "می‌شوند و مینی‌اپ همه را نشان می‌دهد."
                    % enabled) if enabled > 20 else ""
            return finish("plans", "✅ پلن ساخته شد." + warn)
        if field == "sched_text":
            if not text:
                return fail("متن پیام را بفرستید:")
            self._adm_prompt(conn, token, chat_id, user_id,
                             "sched_hours",
                             "چند ساعت دیگر ارسال شود؟",
                             dict(data, text=text[:3000]))
            return True
        if field == "sched_hours":
            hours = num()
            if hours is None or hours < 0 or hours > 24 * 60:
                return fail("ساعت درست بفرستید:")
            if not str(data.get("text") or "").strip():
                return finish("bcast",
                              "❌ متن پیام خالی است؛ چیزی "
                              "زمان‌بندی نشد.")
            if pending_scheduled_count(conn, self.scope) >= \
                    MAX_PENDING_SCHEDULED:
                return finish(
                    "bcast",
                    "❌ سقف پیام‌های همگانی زمان‌بندی‌شده پر شده "
                    "است (حداکثر %d پیام در انتظار)؛ اول یکی "
                    "را لغو کنید." % MAX_PENDING_SCHEDULED)
            conn.execute(
                "INSERT INTO sales_scheduled_broadcasts(id,scope,"
                "audience,text,send_at,created_by,created_at) "
                "VALUES(?,?,?,?,?,?,?)",
                (uuid.uuid4().hex, self.scope,
                 data.get("audience", "dns"), data.get("text", ""),
                 self.app.now() + hours * 3600, str(user_id),
                 self.app.now()))
            self._log(conn, user_id, "broadcast_schedule",
                      data.get("audience", ""))
            return finish("bcast",
                          "🗓 پیام زمان‌بندی شد.")
        if field == "wallet_user":
            target = re.sub(r"\D", "", text)
            if not target:
                return fail("آیدی عددی درست بفرستید:")
            self._adm_prompt(conn, token, chat_id, user_id,
                             "wallet_amount",
                             "مبلغ شارژ (+) یا کسر (−) کیف پول %s "
                             "(تومان):" % target,
                             {"target": target})
            return True
        if field == "wallet_amount":
            amount = num()
            target = str(data.get("target") or "")
            if not amount or not target or abs(amount) > 100000000:
                return fail("مبلغ درست بفرستید:")
            self.get_user(conn, target)
            try:
                wallet_move(conn, self.scope, target, amount,
                            "manual", now=self.app.now())
            except ProvisionError:
                conn.rollback()
                return finish("wallet",
                              "❌ موجودی برای کسر کافی نیست.")
            self._log(conn, user_id, "wallet_adjust",
                      "%s:%d" % (target, amount))
            self.clear_session(conn, user_id)
            conn.commit()
            self.show_admin_user(
                conn, self._fresh(conn), token, chat_id, lang,
                target,
                intro="✅ کیف پول ربات به‌روز شد؛ موجودی: %s"
                % fmt_price(wallet_balance(
                    conn, self.scope, target)))
            return True
        if field == "user_extend_days":
            days = num()
            target = str(data.get("target") or "")
            if not days or days <= 0 or days > 3650 or not target:
                return fail("روز درست بفرستید:")
            owner = "" if self.scope == MAIN else self.scope
            now = self.app.now()
            rows = conn.execute(
                "SELECT u.id,u.expires_at,n.gateway_id "
                "FROM node_users u JOIN nodes n ON n.id=u.node_id "
                "WHERE u.telegram_user_id=? "
                "AND COALESCE(u.reseller_id,'')=? "
                "AND u.enabled=1", (target, owner)).fetchall()
            master.settle_reseller_billing(conn, owner, now)
            # Round 67: same lifetime + panel-term cap as
            # bulk_extend_dns. This path silently turned a
            # lifetime subscription into now+days and let a
            # reseller extend past their panel term.
            cap = None
            if owner:
                cap = master.reseller_client_expiry_cap(
                    conn, master.get_reseller(conn, owner))
                if cap is not None and cap <= now:
                    return fail(
                        "مدت پنل تمام شده است؛ اول پنل را "
                        "تمدید کنید:")
            extended = []
            for x in rows:
                if not x["expires_at"]:
                    if cap is None:
                        continue
                    new_expiry = cap
                else:
                    base = max(now, int(x["expires_at"]))
                    new_expiry = base + days * 86400
                    if cap is not None:
                        new_expiry = min(new_expiry, cap)
                    if new_expiry <= int(x["expires_at"]):
                        continue
                conn.execute(
                    "UPDATE node_users SET expires_at=?,"
                    "updated_at=? WHERE id=?",
                    (new_expiry, now, x["id"]))
                extended.append(x)
            for gateway_id in {x["gateway_id"]
                               for x in extended}:
                master.bump_gateway_config(conn, gateway_id, now)
            self._log(conn, user_id, "user_extend",
                      "%s:%d:%d" % (target, days, len(rows)))
            self.clear_session(conn, user_id)
            conn.commit()
            self.show_admin_user(
                conn, self._fresh(conn), token, chat_id, lang,
                target,
                intro="✅ %d اشتراک %d روز تمدید شد."
                % (len(extended), days))
            return True
        if field == "user_panel_wallet_amount":
            amount = num()
            target = str(data.get("target") or "")
            reseller_id = str(data.get("reseller_id") or "")
            if not amount or not reseller_id or \
                    abs(amount) > 100000000:
                return fail("مبلغ درست بفرستید:")
            try:
                if amount > 0:
                    master.credit_reseller_wallet(
                        conn, reseller_id, amount, kind="manual",
                        now=self.app.now())
                else:
                    master.debit_reseller_wallet(
                        conn, reseller_id, -amount, kind="manual",
                        now=self.app.now())
            except (ProvisionError, ValueError) as exc:
                conn.rollback()
                return fail("❌ " + str(exc))
            self._log(conn, user_id, "panel_wallet_adjust",
                      "%s:%d" % (reseller_id, amount))
            self.clear_session(conn, user_id)
            conn.commit()
            self.show_admin_user(
                conn, self._fresh(conn), token, chat_id, lang,
                target, intro="✅ کیف پول پنل به‌روز شد.")
            return True
        if field in ("offer_price", "offer_stock"):
            value = num()
            offer = get_offer(conn, data.get("offer_id", ""))
            if offer is None or offer["owner"] != self.scope or \
                    value is None or value < 0 or \
                    (field == "offer_price" and value <= 0):
                return fail("مقدار درست بفرستید:")
            if field == "offer_price" and \
                    offer_price_per_user_month(offer) > 0:
                # Monthly manual product: its price is derived
                # from the rate; a hand-set quick price would
                # break rate x cap x months. Change the rate
                # in the web form instead.
                return finish(
                    "plans",
                    "این محصول قیمت ماهانهٔ هر کاربر دارد؛ "
                    "نرخ را از فرم وب تغییر دهید.")
            column = "price" if field == "offer_price" \
                else "stock_limit"
            conn.execute(
                "UPDATE sales_offers SET %s=?,updated_at=? "
                "WHERE id=?" % column,
                (value, self.app.now(), offer["id"]))
            self._log(conn, user_id, field, offer["id"])
            return finish("plans", "✅ ذخیره شد.")
        if field == "search_user":
            rows = search_buyers(conn, self.scope, text)
            self.clear_session(conn, user_id)
            conn.commit()
            if not rows:
                self.send(token, chat_id, esc(
                    "کاربری پیدا نشد."),
                    kb([btn("⬅️ کاربران", "ds:adm:sec:users")]))
                return True
            if len(rows) == 1:
                self.show_admin_user(
                    conn, settings, token, chat_id, lang,
                    rows[0]["telegram_user_id"])
                return True
            lines = ["👤 نتیجه جست‌وجو:"]
            btns = []
            for row in rows:
                lines.append("%s (%s)" % (
                    "@" + row["username"] if row["username"]
                    else "—", row["telegram_user_id"]))
                btns.append([btn(
                    "👤 " + str(row["telegram_user_id"]),
                    "ds:adm:user:%s:view" %
                    row["telegram_user_id"])])
            btns.append([btn("⬅️ کاربران", "ds:adm:sec:users")])
            self.send(token, chat_id, esc("\n".join(lines)),
                      kb(*btns))
            return True
        if field == "search_order":
            rows = search_orders(conn, self.scope, text)
            self.clear_session(conn, user_id)
            conn.commit()
            if not rows:
                self.send(token, chat_id, esc(
                    "سفارشی پیدا نشد."),
                    kb([btn("⬅️ کاربران", "ds:adm:sec:users")]))
                return True
            if len(rows) == 1:
                self.show_admin_order(conn, settings, token,
                                      chat_id, lang, rows[0]["id"])
                return True
            lines = ["🧾 نتیجه جست‌وجو:"]
            btns = []
            for order in rows:
                lines.append("%s · %s · %s" % (
                    order_code(order["id"]),
                    order["offer_title"] or order["kind"],
                    master.order_status_label(
                        order["status"], "fa")))
                btns.append([btn(
                    "🧾 " + order_code(order["id"]),
                    "ds:adm:order:" + order["id"])])
            btns.append([btn("⬅️ کاربران", "ds:adm:sec:users")])
            self.send(token, chat_id, esc("\n".join(lines)),
                      kb(*btns))
            return True
        if field in ("bulk_charge", "bulk_extend"):
            value = num()
            if not value or value <= 0:
                return fail("عدد درست بفرستید:")
            mode = data.get("mode") or "smart"
            data2 = {"amount": value, "mode": mode,
                     "batch_id": uuid.uuid4().hex} \
                if field == "bulk_charge" else {"days": value}
            self.set_session(conn, user_id, "adm_bulk_confirm",
                             data2)
            conn.commit()
            mode_label = {
                "panel": "فقط کیف پول پنل پنل‌دارها",
                "bot": "کیف پول ربات همه کاربران",
                "smart": "هوشمند (پنل‌دار ← پنل، بقیه ← ربات)",
            }.get(mode, mode)
            label = ("شارژ همگانی %s — %s" %
                     (fmt_price(value), mode_label)) \
                if field == "bulk_charge" \
                else "تمدید همگانی %d روزه همه اشتراک‌های DNS" \
                % value
            self.send(token, chat_id, esc(
                "⚠️ %s انجام شود؟" % label),
                kb([btn("✅ بله، انجام بده",
                        "ds:adm:bulkchargeok"
                        if field == "bulk_charge"
                        else "ds:adm:bulkextendok")],
                   [btn("✖️ لغو", "ds:adm:sec:users")]))
            return True
        if field == "dept_add":
            if not text:
                return fail("نام دپارتمان را بفرستید:")
            deps = list(cfg.get("ticket_departments") or [])
            if text[:40] not in deps:
                deps.append(text[:40])
            update_bot_config(conn, self.scope,
                              {"ticket_departments": deps},
                              now=self.app.now())
            self._log(conn, user_id, "dept_add", text[:40])
            return finish("support", "✅ دپارتمان اضافه شد.")
        if field in ("edu_add", "edu_title"):
            if not text:
                return fail("عنوان آموزش را بفرستید:")
            self._adm_prompt(conn, token, chat_id, user_id,
                             "edu_body", "متن آموزش را بفرستید:",
                             dict(data, title=text[:80]))
            return True
        if field == "edu_body":
            if not text:
                return fail("متن آموزش را بفرستید:")
            items = list(cfg.get("education") or
                         self.education_items(settings))
            item = {"title": data.get("title", "")[:80],
                    "body": text[:3000]}
            idx = data.get("edu_index")
            if isinstance(idx, int) and idx < len(items):
                items[idx] = item
            else:
                items.append(item)
            update_bot_config(
                conn, self.scope,
                {"education": items,
                 "education_customized": True},
                now=self.app.now())
            self._log(conn, user_id, "education_save",
                      item["title"])
            return finish("education", "✅ آموزش ذخیره شد.")
        if field == "report_group":
            nums = re.findall(r"-?\d+", text)
            if not nums:
                return fail("آیدی گروه را بفرستید:")
            if nums[0] == "0":
                update_bot_config(conn, self.scope,
                                  {"report_group": {"chat": "",
                                                    "topics": {}}},
                                  now=self.app.now())
                return finish("channel",
                              "✅ گروه گزارش حذف شد.")
            topics = {}
            for key, value in zip(("purchase", "ticket", "error"),
                                  nums[1:4]):
                if int(value) > 0:
                    topics[key] = int(value)
            update_bot_config(
                conn, self.scope,
                {"report_group": {"chat": nums[0],
                                  "topics": topics}},
                now=self.app.now())
            self._log(conn, user_id, "report_group", nums[0])
            return finish("channel", "✅ گروه گزارش ذخیره شد.")
        if field == "stats_date":
            start = parse_tehran_date(text)
            if start is None:
                return fail("تاریخ جلالی را مثل 1405/10/04 بفرستید:")
            end = tehran_day_start(start + 90000) - 1
            st = stats_range(conn, self.scope, start, end)
            self.clear_session(conn, user_id)
            conn.commit()
            self.send(token, chat_id, esc(
                "📊 آمار %s\nکاربر %d · خریدار %d · تست %d · "
                "فروش %d · %s · تمدید %d (%s٪) · تبدیل %s٪ · "
                "میانگین %s" % (
                    fmt_jalali_date(start), st["users"],
                    st["buyers"],
                    st["trials"], st["sales"],
                    fmt_price(st["revenue"]), st["renewals"],
                    st["renew_percent"],
                    st["conversion_percent"],
                    fmt_price(st["avg_purchase"]))),
                kb([btn("⬅️ آمار", "ds:adm:sec:stats")]))
            return True
        # -- single-value settings -----------------------------------
        int_fields = {
            "trial_days": ("trial_days", 0, 30, "sales"),
            "panel_trial_days": ("panel_trial_days", 0, 30,
                                 "sales"),
            "panel_trial_max_users": ("panel_trial_max_users", 1,
                                      100000, "sales"),
            "payg_display": ("payg_display_dns_price", 0,
                             10 ** 12, "panel"),
            "payg_fixed": ("payg_fixed_hourly", 0, 10 ** 9,
                           "panel"),
            "payg_user": ("payg_user_hourly", 0, 10 ** 9,
                          "panel"),
            "payg_min": ("payg_min_charge", 1, 10 ** 12,
                         "panel"),
            "panel_disc3": ("panel_discount_3m", 0, 100, "panel"),
            "panel_disc6": ("panel_discount_6m", 0, 100, "panel"),
            "panel_disc12": ("panel_discount_12m", 0, 100,
                             "panel"),
            "panel_qty_thr": ("panel_qty_threshold", 0, 1000000,
                              "panel"),
            "panel_qty_disc": ("panel_qty_discount", 0, 100,
                               "panel"),
            "panel_cap": ("panel_sales_cap", 0, 1000000, "panel"),
            "panel_min_balance": ("panel_min_balance", 0,
                                  10 ** 12, "panel"),
            "panel_max_users": ("panel_max_users", 0,
                                1000000, "panel"),
            "referral_percent": ("referral_percent", 0, 100,
                                 "referral"),
        }
        if field in int_fields:
            key, lo, hi, section = int_fields[field]
            value = num()
            if value is None or not lo <= value <= hi:
                return fail("عدد بین %d تا %d بفرستید:" % (lo, hi))
            if key.startswith("payg_"):
                master.bill_all_reseller_wallets(
                    conn, self.app.now())
            if not self._save_seller(conn, key, value):
                return finish(section,
                              "این تنظیم در این ربات نیست.")
            self._log(conn, user_id, "set:" + field, str(value))
            return finish(section, "✅ ذخیره شد.")
        config_ints = {
            "pending_limit": (0, 100, "sales"),
            "min_charge": (100, 10 ** 9, "pay"),
            "max_charge": (100, 10 ** 10, "pay"),
            "first_buy_percent": (0, 100, "discount"),
            "cap_alert_remaining": (0, 1000000, "panel"),
            "card_cashback_percent": (0, 100, "pay"),
            "card_auto_minutes": (1, 10080, "pay"),
            "antispam_max": (0, 1000, "features"),
        }
        field_alias = {"first_buy": "first_buy_percent",
                       "cap_alert": "cap_alert_remaining",
                       "card_cashback": "card_cashback_percent"}
        if field in field_alias or field in config_ints:
            key = field_alias.get(field, field)
            lo, hi, section = config_ints[key]
            value = num()
            if value is None or not lo <= value <= hi:
                return fail("عدد درست بفرستید:")
            if key in ("min_charge", "max_charge"):
                other = cfg.get("max_charge" if key ==
                                "min_charge" else "min_charge")
                if other and ((key == "min_charge" and
                               value > int(other)) or
                              (key == "max_charge" and
                               value < int(other))):
                    return fail(
                        "حداقل شارژ نمی‌تواند از حداکثر بیشتر "
                        "باشد:")
            if key == "antispam_max":
                anti = dict(cfg.get("antispam") or {})
                anti["max_messages"] = value
                anti.setdefault("window_seconds", 60)
                update_bot_config(conn, self.scope,
                                  {"antispam": anti},
                                  now=self.app.now())
            else:
                update_bot_config(conn, self.scope, {key: value},
                                  now=self.app.now())
            self._log(conn, user_id, "set:" + key, str(value))
            return finish(section, "✅ ذخیره شد.")
        if field == "reminder_days":
            days = [num(part) for part in
                    re.split(r"[,،\s]+", text) if part.strip()]
            if not days or any(d is None or d < 1 or d > 60
                               for d in days):
                return fail("روزها را مثل 3,1 بفرستید:")
            update_bot_config(conn, self.scope,
                              {"reminder_days": days},
                              now=self.app.now())
            self._log(conn, user_id, "set:reminder_days", text)
            return finish("sales", "✅ ذخیره شد.")
        if field == "charge_amounts":
            amounts = [num(part) for part in
                       re.split(r"[,،\s]+", text) if part.strip()]
            if not amounts or any(not a or a <= 0
                                  for a in amounts):
                return fail("مبلغ‌ها را مثل 50000,100000 بفرستید:")
            update_bot_config(conn, self.scope,
                              {"charge_amounts": amounts},
                              now=self.app.now())
            self._log(conn, user_id, "set:charge_amounts", text)
            return finish("pay", "✅ ذخیره شد.")
        if field in ("campaign_percent", "campaign_days",
                     "campaign_title"):
            camp = dict(cfg.get("campaign") or {})
            if field == "campaign_title":
                camp["title"] = text[:80]
            else:
                value = num()
                if value is None or value < 0 or \
                        (field == "campaign_percent"
                         and value > 100):
                    return fail("عدد درست بفرستید:")
                if field == "campaign_percent":
                    camp["percent"] = value
                else:
                    camp["starts_at"] = self.app.now()
                    camp["ends_at"] = self.app.now() + \
                        value * 86400 if value else 0
            update_bot_config(conn, self.scope, {"campaign": camp},
                              now=self.app.now())
            self._log(conn, user_id, "set:" + field, text[:80])
            return finish("discount", "✅ کمپین ذخیره شد.")
        if field == "card_number":
            card = re.sub(r"\D", "", text)
            if not valid_card(card):
                return fail("شماره کارت باید ۱۶ رقم باشد:")
            self._save_seller(conn, "card_number", card)
            self._log(conn, user_id, "set:card_number")
            return finish("pay", "✅ شماره کارت ذخیره شد.")
        if field == "join_add":
            channel = _clean_join_channel({"chat": text})
            if channel is None:
                return fail(
                    "آیدی کانال درست نیست؛ برای کانال عمومی مثل "
                    "@mychannel و برای کانال خصوصی شناسهٔ عددی "
                    "-100... را بفرستید (لینک دعوت را در پنل تحت "
                    "وب، فیلد لینک بگذارید):")
            if channel["chat"].startswith("-") and \
                    not channel.get("link"):
                return fail(
                    "برای کانال خصوصی/عددی لینک دعوت هم لازم "
                    "است؛ کانال را از پنل تحت وب ربات ← جوین "
                    "اجباری با شناسهٔ -100... و لینک دعوت "
                    "t.me/+... اضافه کنید:")
            ok, message, title = validate_join_channel(
                self, token, channel)
            if not ok:
                return fail(message + " دوباره بفرستید:")
            if title:
                channel["title"] = title[:80]
            channels = list(cfg.get("join_channels") or [])
            if channel["chat"] not in [c["chat"]
                                       for c in channels]:
                channels.append(channel)
            update_bot_config(conn, self.scope,
                              {"join_channels": channels},
                              now=self.app.now())
            self._log(conn, user_id, "join_add", channel["chat"])
            return finish("join", "✅ کانال اضافه شد؛ تستش کنید.")
        if field == "admin_add":
            if not self.is_primary(settings, user_id):
                return finish("admins",
                              "فقط ادمین اصلی می‌تواند ادمین "
                              "اضافه کند.")
            target = re.sub(r"\D", "", text)
            if not target:
                return fail("آیدی عددی درست بفرستید:")
            conn.execute(
                "INSERT OR IGNORE INTO sales_bot_admins(scope,"
                "telegram_user_id,added_by,created_at) "
                "VALUES(?,?,?,?)",
                (self.scope, target, str(user_id), self.app.now()))
            self._log(conn, user_id, "admin_add", target)
            return finish("admins", "✅ ادمین اضافه شد.")
        text_fields = {
            "card_holder": ("card_holder", "pay", 80),
        }
        if field in text_fields:
            key, section, limit = text_fields[field]
            value = "" if text == "-" else text[:limit]
            self._save_seller(conn, key, value)
            self._log(conn, user_id, "set:" + field)
            return finish(section, "✅ ذخیره شد.")
        if field == "donate_url":
            value = "" if text == "-" else text[:300]
            if value and not value.startswith(
                    ("https://", "http://")):
                return fail("لینک حمایت باید با https:// "
                            "شروع شود:")
            update_bot_config(conn, self.scope,
                              {"donate_url": value},
                              now=self.app.now())
            self._log(conn, user_id, "set:donate_url")
            return finish("donate", "✅ ذخیره شد.")
        if field == "panel_wallet_amount":
            if self.scope != MAIN:
                return finish("panels",
                              "این بخش فقط در ربات اصلی است.")
            amount = parse_amount_text(
                text, allow_negative=True) or 0
            reseller_id = str(data.get("reseller_id") or "")
            if amount <= 0 or not master.get_reseller(
                    conn, reseller_id):
                return fail("مبلغ درست را بفرستید:")
            master.credit_reseller_wallet(
                conn, reseller_id, amount, kind="manual",
                now=self.app.now(), detail="bot_admin")
            self._log(conn, user_id, "panel_wallet_charge",
                      reseller_id)
            return finish("panels", "✅ کیف پول پنل شارژ شد.")
        if field == "miniapp_button_text":
            value = text[:40] or "🚀 ورود به مینی‌اپ"
            update_bot_config(conn, self.scope,
                              {"miniapp_button_text": value},
                              now=self.app.now())
            self._log(conn, user_id, "set:miniapp_button_text",
                      value)
            return finish("sales", "✅ ذخیره شد.")
        if field in ("support_text", "pause_message",
                     "delivery_footer", "welcome", "rules", "faq",
                     "support", "banner", "accent_color",
                     "logo_url", "panel_logo_url", "trust_chat") \
                or field.startswith(("text_", "banner_")):
            return finish("shop", "این تنظیم در پنل تحت وب ربات "
                                  "← محتوا است.")
        return finish(None, "این ورودی شناخته‌شده نیست.")

    def _download_telegram_file(self, token, file_id):
        try:
            info = self.api(token, "getFile", {"file_id": file_id})
            path = (info or {}).get("file_path", "")
            if not path:
                return ""
            downloader = self.app.cfg.get(
                "telegram_file_downloader")
            if downloader is not None:
                content = downloader(
                    "https://api.telegram.org/file/bot%s/%s"
                    % (token, path))
            else:
                import urllib.request
                with urllib.request.urlopen(
                        "https://api.telegram.org/file/bot%s/%s"
                        % (token, path), timeout=20) as resp:
                    content = resp.read(600000)
            if isinstance(content, bytes):
                return content.decode("utf-8", "replace")
            return str(content or "")
        except Exception:
            return ""


    def show_admin_pending(self, conn, settings, token, chat_id,
                           lang, message_id=None):
        rows_data = conn.execute(
            "SELECT * FROM sales_orders WHERE owner=? AND "
            "status='pending' ORDER BY created_at LIMIT 10",
            (self.scope,)).fetchall()
        if not rows_data:
            self.present(token, chat_id,
                         esc("سفارش در انتظاری نیست."
                             if lang == "fa" else
                             "No pending orders."),
                         kb([btn(tr(lang, "back"),
                                 "ds:adm:sec:finance")]),
                         message_id)
            return
        lines, rows = [], []
        for order in rows_data:
            lines.append("🧾 <code>%s</code> · %s · %s" % (
                esc(order_code(order["id"])),
                esc(order["offer_title"] or order["kind"]),
                esc(fmt_price(order["price"], lang))))
            if order_split_text(order, lang):
                lines.append("   " + esc(
                    order_split_text(order, lang)))
            rows.append([
                btn("✅ " + order_code(order["id"]),
                    "ds:adm:ok:" + order["id"]),
                btn("❌ " + order_code(order["id"]),
                    "ds:adm:no:" + order["id"])])
        rows.append([btn(tr(lang, "back"),
                         "ds:adm:sec:finance")])
        self.present(token, chat_id, "\n".join(lines), kb(*rows),
                     message_id)

    def admin_decide(self, conn, settings, token, chat_id, lang,
                     user_id, order_id, approve, message_id=None,
                     confirm=False):
        order = get_order(conn, order_id)
        if order is None or order["owner"] != self.scope:
            self.present(token, chat_id, esc("سفارش پیدا نشد."),
                         kb([btn(tr(lang, "back"), "ds:adm")]),
                         message_id)
            return
        if approve and order["status"] not in (
                "pending", "awaiting_payment"):
            # Already decided: never re-deliver from approve;
            # redelivery is its own explicit action.
            self.present(token, chat_id, esc(
                "این سفارش قبلاً تعیین تکلیف شده است."),
                kb([btn(tr(lang, "pending_orders"),
                        "ds:adm:pending")]), message_id)
            return
        if approve and split_base_method(
                order["payment_method"]) != "card":
            self.present(token, chat_id, esc(
                "این سفارش کارت‌به‌کارت نیست و تأیید دستی "
                "ندارد؛ پرداختش خودکار بررسی می‌شود."),
                kb([btn(tr(lang, "pending_orders"),
                        "ds:adm:pending")]), message_id)
            return
        if approve and not self.is_primary(settings, user_id) \
                and str(order["telegram_user_id"]) == str(user_id):
            self.present(token, chat_id, esc(
                "ادمین اضافه نمی‌تواند سفارش خودش را تأیید "
                "کند."),
                kb([btn(tr(lang, "pending_orders"),
                        "ds:adm:pending")]), message_id)
            return
        if approve and not confirm:
            # Two-step: show exactly what is being approved
            # (method, amounts, receipt) before any delivery.
            receipt = ("عکس رسید" if order["receipt_file_id"]
                       else "متن رسید" if order["receipt_text"]
                       else "بدون رسید")
            lines = [
                "🧾 تأیید سفارش %s" % order_code(order_id),
                order["offer_title"] or order["kind"],
                "مبلغ: %s" % fmt_price(order["price"], lang),
                "روش پرداخت: %s" % payment_method_label(
                    order["payment_method"], lang, settings),
            ]
            if int(order["wallet_amount"] or 0):
                lines.append("سهم کیف پول: %s · سهم کارت: %s" % (
                    fmt_price(order["wallet_amount"], lang),
                    fmt_price(order_external_amount(order),
                              lang)))
            lines.append("رسید: %s" % receipt)
            if order["receipt_text"]:
                lines.append("متن رسید: %s" %
                             str(order["receipt_text"])[:200])
            lines.append("خریدار: %s (%s)" % (
                "@" + order["telegram_username"]
                if order["telegram_username"] else "—",
                order["telegram_user_id"]))
            lines.append("با تأیید، سفارش تحویل می‌شود. "
                         "ادامه بدهم؟")
            self.present(
                token, chat_id, esc("\n".join(lines)),
                kb([btn("✅ بله، تأیید و تحویل",
                        "ds:adm:okc:" + order_id)],
                   [btn(tr(lang, "back"), "ds:adm:pending")]),
                message_id)
            return
        if not approve:
            rows = [[btn(label[0] if lang == "fa" else label[1],
                         "ds:adm:rej:%s:%s" % (order_id, key))]
                    for key, label in REJECT_REASONS.items()]
            rows.append([btn(tr(lang, "back"), "ds:adm:pending")])
            self.present(
                token, chat_id,
                esc("دلیل رد رسید %s:" % order_code(order_id)),
                kb(*rows), message_id)
            return
        buyer_lang = self.lang_of(conn, order["telegram_user_id"])
        try:
            order, delivery, already = approve_order_ex(
                self.app, conn, order_id,
                "telegram:%s" % user_id, lang=buyer_lang)
        except ProvisionError as exc:
            conn.rollback()
            self.present(
                token, chat_id,
                esc("تأیید انجام نشد: %s\nسفارش همچنان در انتظار "
                    "است؛ مشکل (سرور/سقف/پلن) را رفع و دوباره تأیید "
                    "کنید." % exc),
                kb([btn(tr(lang, "back"), "ds:adm:pending")]),
                message_id)
            return
        if not already:
            self._log(conn, user_id, "order_approve", order_id)
        conn.commit()
        post_trust_purchase(self.app, conn, order)
        if self.scope == MAIN:
            check_panel_cap_alert(self.app, conn,
                                  transport=self.transport)
            conn.commit()
        # Atomic delivery claim: a concurrent approve (panel /
        # another admin / auto-receipt) that claimed first is
        # the one that sends; this tap sends nothing again.
        claim_at = claim_order_delivery(
            conn, order_id, self.app.now())
        conn.commit()
        delivered = False
        if claim_at is not None:
            try:
                self.send(
                    token, order["telegram_user_id"],
                    "🧾 <code>%s</code>\n\n%s" % (
                        esc(order_code(order["id"])), delivery),
                    kb([btn(tr(buyer_lang, "menu"), "ds:menu")]),
                    effect_id=self._effect(
                        settings,
                        order_effect_section(order["kind"])))
                delivered = True
            except RuntimeError as exc:
                release_order_delivery(
                    conn, order_id, claim_at, str(exc)[:300])
                conn.commit()
        if already or claim_at is None:
            note = ("✅ سفارش %s قبلاً تأیید و تحویل شده بود؛ "
                    "چیزی دوباره ارسال نشد."
                    % order_code(order_id))
        elif delivered:
            note = ("✅ سفارش %s تأیید و تحویل شد."
                    % order_code(order_id))
        else:
            note = ("✅ سفارش %s تأیید شد، ولی ارسال به خریدار "
                    "ناموفق بود؛ از پنل دوباره تحویل دهید."
                    % order_code(order_id))
        self.present(
            token, chat_id, esc(note),
            kb([btn(tr(lang, "pending_orders"), "ds:adm:pending")],
               [btn(tr(lang, "menu"), "ds:menu")]),
            message_id)

    def admin_reject(self, conn, settings, token, chat_id, lang,
                     user_id, order_id, reason, message_id=None):
        order = get_order(conn, order_id)
        if order is None or order["owner"] != self.scope:
            return
        if not reject_order(conn, order_id,
                            "telegram:%s" % user_id, reason):
            self.present(token, chat_id,
                         esc("این سفارش دیگر در انتظار نیست."),
                         kb([btn(tr(lang, "back"),
                                 "ds:adm:pending")]), message_id)
            return
        self._log(conn, user_id, "order_reject", order_id)
        conn.commit()
        buyer_lang = self.lang_of(conn, order["telegram_user_id"])
        label = REJECT_REASONS.get(reason, REJECT_REASONS["other"])
        text = ("❌ رسید سفارش <code>%s</code> رد شد.\nدلیل: %s\n"
                "می‌توانید رسید جدید بفرستید."
                % (esc(order_code(order_id)),
                   esc(label[0] if buyer_lang == "fa" else label[1]))
                if buyer_lang == "fa" else
                "❌ Receipt for order <code>%s</code> was rejected.\n"
                "Reason: %s\nYou may send a new receipt."
                % (esc(order_code(order_id)), esc(label[1])))
        notified = True
        try:
            self.send(token, order["telegram_user_id"], text,
                      kb([btn(tr(buyer_lang, "resend_receipt"),
                              "ds:resend:" + order_id)]),
                      effect_id=self._effect(settings,
                                             "receipt"))
        except RuntimeError:
            notified = False
        self.present(token, chat_id,
                     esc("رسید رد و به خریدار اعلام شد."
                         if notified else
                         "رسید رد شد، ولی اعلام به خریدار "
                         "ناموفق بود؛ خریدار هنوز خبر ندارد."),
                     kb([btn(tr(lang, "pending_orders"),
                             "ds:adm:pending")]), message_id)

    def claim_panel_trial(self, conn, settings, token, chat_id,
                          lang, user):
        days = int(settings.get("panel_trial_days") or 0)
        if self.scope != MAIN or days <= 0 or not kind_allowed(
                conn, self.scope, "reseller"):
            self.present(token, chat_id, esc(
                "تست رایگان پنل فعال نیست." if lang == "fa"
                else "Free panel trial is not enabled."),
                kb([btn(tr(lang, "menu"), "ds:section:panel")]),
                effect_id=self._effect(settings, "trial"))
            return
        user_id = str(user.get("id"))
        claimed = conn.execute(
            "SELECT 1 FROM dns_trial_claims WHERE scope=? AND "
            "telegram_user_id=?", ("main-panel", user_id)).fetchone()
        existing = conn.execute(
            "SELECT 1 FROM resellers WHERE telegram_user_id=?",
            (user_id,)).fetchone()
        if claimed or existing:
            self.present(token, chat_id, esc(
                "تست رایگان پنل قبلاً استفاده شده است."
                if lang == "fa" else
                "Free panel trial already used."),
                kb([btn(tr(lang, "buy"), "ds:buy")],
                   [btn(tr(lang, "menu"), "ds:menu")]))
            return
        if panel_sales_cap_reached(conn):
            # A free trial creates a panel too: it obeys the
            # same sales cap as a purchase (and is not consumed
            # by this refusal).
            self.present(token, chat_id, esc(
                "سقف فروش پنل تکمیل شده است؛ فعلاً پنل جدید "
                "(حتی تستی) ساخته نمی‌شود."
                if lang == "fa" else
                "Panel sales cap reached; no new panel "
                "(trial included) right now."),
                kb([btn(tr(lang, "menu"), "ds:menu")]))
            return
        offer = {"duration_months": 0, "duration_days": days,
                 "allowed_plans": '["gaming"]', "plan": "gaming",
                 "max_users": int(settings.get(
                     "panel_trial_max_users") or 5),
                 "traffic_cap_bytes": 0, "node_mode": "master",
                 "panel_trial": True}
        try:
            reseller, username, password = provision_reseller(
                self.app, conn, offer, user_id,
                user.get("username", ""))
        except ProvisionError as exc:
            # A concurrent claim that committed first lands
            # here (existing panel + trial offer): controlled
            # answer, not a raw 500.
            conn.rollback()
            self.present(token, chat_id, esc(
                "تست فعلاً ممکن نیست: %s" % exc
                if lang == "fa" else
                "Trial is not available now: %s"
                % buyer_error_text(exc, lang)),
                kb([btn(tr(lang, "menu"), "ds:menu")]))
            return
        try:
            conn.execute(
                "INSERT INTO dns_trial_claims(scope,"
                "telegram_user_id,user_id,created_at) "
                "VALUES(?,?,?,?)",
                ("main-panel", user_id, reseller["id"],
                 self.app.now()))
        except sqlite3.IntegrityError:
            # Round 53: concurrent claim (bot + mini app or
            # double tap) -- roll the provision back and
            # answer controlled, never a raw 500 (mini-app
            # parity, round 52).
            conn.rollback()
            self.present(token, chat_id, esc(
                "تست رایگان پنل قبلاً استفاده شده است."
                if lang == "fa" else
                "Free panel trial already used."),
                kb([btn(tr(lang, "buy"), "ds:buy")],
                   [btn(tr(lang, "menu"), "ds:menu")]))
            return
        text = reseller_delivery_text(
            self.app, conn, reseller, username, password, lang)
        conn.commit()
        self.send(token, chat_id, text,
                  kb([btn(tr(lang, "menu"), "ds:section:panel")]),
                  effect_id=self._effect(settings, "trial"))

    def reset_panel_password(self, conn, settings, token, chat_id,
                             lang, user_id, reseller_id):
        if self.scope != MAIN:
            return
        reseller = master.get_reseller(conn, reseller_id)
        if reseller is None or str(
                reseller["telegram_user_id"] or "") != str(user_id):
            self.present(token, chat_id, esc(
                "پنل پیدا نشد." if lang == "fa"
                else "Panel not found."),
                kb([btn(tr(lang, "menu"), "ds:menu")]))
            return
        password = secrets.token_urlsafe(9)
        conn.execute(
            "UPDATE resellers SET password_hash=?,updated_at=? "
            "WHERE id=?",
            (master.hash_password(password), self.app.now(),
             reseller_id))
        # Round 59: a bot password reset revokes every active
        # reseller session, like the other password-change
        # paths in app.py -- there is no current web session
        # to preserve here.
        conn.execute(
            "DELETE FROM reseller_sessions WHERE reseller_id=?",
            (reseller_id,))
        conn.commit()
        text = ("🔑 رمز پنل شما بازنشانی شد.\n"
                "نام کاربری: <code>%s</code>\n"
                "رمز تازه: <code>%s</code>\n"
                "آن را همین حالا ذخیره کنید."
                % (esc(reseller["username"]), esc(password))
                if lang == "fa" else
                "🔑 Your panel password was reset.\n"
                "Username: <code>%s</code>\n"
                "New password: <code>%s</code>\nSave it now."
                % (esc(reseller["username"]), esc(password)))
        self.send(token, chat_id, text,
                  kb([btn(tr(lang, "menu"), "ds:menu")]))

    # -- trial -----------------------------------------------------------
    def claim_trial(self, conn, settings, token, chat_id, lang,
                    user):
        if not feature_on(settings, "trial") or \
                not kind_allowed(conn, self.scope, "dns"):
            self.present(token, chat_id, esc(
                "تست رایگان فعال نیست." if lang == "fa"
                else "Free trial is not enabled."),
                kb([btn(tr(lang, "menu"), "ds:menu")]),
                effect_id=self._effect(settings, "trial"))
            return
        days = int(settings.get("trial_days") or 0)
        if days <= 0:
            self.present(token, chat_id,
                         esc("تست رایگان فعال نیست."
                             if lang == "fa" else
                             "Free trial is not enabled."),
                         kb([btn(tr(lang, "menu"), "ds:menu")]))
            return
        user_id = str(user.get("id"))
        claimed = conn.execute(
            "SELECT 1 FROM dns_trial_claims WHERE scope=? AND "
            "telegram_user_id=?", (self.scope, user_id)).fetchone()
        if claimed:
            self.present(token, chat_id,
                         esc("تست رایگان قبلاً استفاده شده است."
                             if lang == "fa" else
                             "You already used the free trial."),
                         kb([btn(tr(lang, "buy"), "ds:buy")],
                            [btn(tr(lang, "menu"), "ds:menu")]))
            return
        try:
            sub = provision_dns(
                self.app, conn, self.scope, None, user_id,
                user.get("username", ""), trial_days=days)
        except ProvisionError as exc:
            conn.rollback()
            self.present(token, chat_id,
                         esc(("تست فعلاً ممکن نیست: %s" % exc)
                             if lang == "fa" else
                             ("Trial is not available now: %s"
                              % buyer_error_text(exc, lang))),
                         kb([btn(tr(lang, "menu"), "ds:menu")]))
            return
        try:
            conn.execute(
                "INSERT INTO dns_trial_claims(scope,"
                "telegram_user_id,user_id,created_at) "
                "VALUES(?,?,?,?)",
                (self.scope, user_id, sub["id"],
                 self.app.now()))
        except sqlite3.IntegrityError:
            # Round 53: concurrent claim (bot + mini app or
            # double tap) -- roll the provision back and
            # answer controlled, never a raw 500 (mini-app
            # parity, round 52).
            conn.rollback()
            self.present(token, chat_id,
                         esc("تست رایگان قبلاً استفاده شده است."
                             if lang == "fa" else
                             "You already used the free trial."),
                         kb([btn(tr(lang, "buy"), "ds:buy")],
                            [btn(tr(lang, "menu"), "ds:menu")]))
            return
        text = dns_delivery_text(self.app, conn, sub, self.scope,
                                 lang)
        conn.commit()
        self.send(token, chat_id, text,
                  kb([btn(tr(lang, "menu"), "ds:menu")]),
                  effect_id=self._effect(settings, "trial"))

    # -- update handling -------------------------------------------------
    def process_update(self, update):
        # Round 79: cap the bot connection's writer-queue
        # budget like the mini-app/background paths. Uncapped
        # it queued for the full foreground 10s, and with
        # Telegram sends inside the handler transaction a
        # busy bot became a standing writer in front of the
        # admin/buyer writes. Past the cap the claim below is
        # released and Telegram's retry reprocesses cleanly.
        conn = self.app.db(
            busy_timeout_ms=master.BACKGROUND_BUSY_TIMEOUT_MS)
        try:
            settings = settings_for(self.app, conn, self.scope)
            if not settings or not settings["enabled"] or \
                    not settings["token"]:
                return False
            update_id = update.get("update_id") \
                if isinstance(update, dict) else None
            if isinstance(update_id, int) and \
                    not isinstance(update_id, bool):
                # Claim before handling: Telegram retries a
                # webhook whose response was lost, and a retry
                # must never create a second order/ticket/
                # charge. The claim is committed up front; a
                # handler failure after partial side effects
                # still does not re-execute on retry.
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS "
                    "sales_processed_updates(scope TEXT NOT "
                    "NULL,update_id INTEGER NOT NULL,"
                    "created_at INTEGER NOT NULL,PRIMARY KEY"
                    "(scope,update_id))")
                cur = conn.execute(
                    "INSERT OR IGNORE INTO "
                    "sales_processed_updates(scope,update_id,"
                    "created_at) VALUES(?,?,?)",
                    (self.scope, update_id, self.app.now()))
                conn.execute(
                    "DELETE FROM sales_processed_updates WHERE "
                    "created_at<?",
                    (self.app.now() - 7 * 86400,))
                conn.commit()
                if cur.rowcount == 0:
                    return True
            token = settings["token"]
            try:
                if isinstance(update.get("callback_query"), dict):
                    return self.handle_callback(
                        conn, settings, token,
                        update["callback_query"])
                if isinstance(update.get("message"), dict):
                    return self.handle_message(
                        conn, settings, token, update["message"])
            except Exception:
                # Round 50: a transient handler failure (DB
                # locked, network, crash) must not eat the
                # update forever: release the claim so
                # Telegram's retry reprocesses it, like the
                # Go panel's durable inbox.
                if isinstance(update_id, int) and \
                        not isinstance(update_id, bool):
                    try:
                        conn.rollback()
                        conn.execute(
                            "DELETE FROM "
                            "sales_processed_updates WHERE "
                            "scope=? AND update_id=?",
                            (self.scope, update_id))
                        conn.commit()
                    except Exception:
                        pass
                raise
            return False
        finally:
            conn.close()

    def _gate(self, conn, settings, token, chat_id, user):
        if not feature_on(settings, "rules"):
            return True
        if self.rules_ok(conn, settings, user.get("id"),
                         user.get("username", "")):
            return True
        lang = self.lang_of(conn, user.get("id"),
                            user.get("username", ""))
        self.show_rules(conn, settings, token, chat_id, lang)
        conn.commit()
        return False

    def handle_message(self, conn, settings, token, message):
        chat = message.get("chat") or {}
        user = message.get("from") or {}
        if not isinstance(chat, dict) or not isinstance(user, dict):
            return False
        chat_id, user_id = chat.get("id"), user.get("id")
        if chat_id is None or user_id is None:
            return False
        if chat.get("type") not in (None, "private"):
            return False
        raw_text = message.get("text")
        text = raw_text.strip() if isinstance(raw_text, str) else ""
        _existed = conn.execute(
            "SELECT 1 FROM sales_bot_users WHERE scope=? AND "
            "telegram_user_id=?",
            (self.scope, str(user_id))).fetchone()
        lang = self.lang_of(conn, user_id, user.get("username", ""))
        if _existed is None and feature_on(
                settings, "new_user_notify"):
            self.notify_admins(
                conn, settings, token,
                "👤 کاربر جدید ربات: %s (<code>%s</code>)" % (
                    esc("@" + user["username"]
                        if user.get("username") else "—"),
                    esc(user_id)))
        if self.antispam_blocked(conn, settings, user_id):
            self.send(token, chat_id, esc(
                "⏳ پیام‌هایتان زیاد شده؛ کمی صبر کنید."))
            return True
        self.react(settings, token, chat_id,
                   message.get("message_id"),
                   reaction_section_for(text))
        if self.scope == MAIN and text.startswith("/connectadmin"):
            parts = text.split(maxsplit=1)
            code = parts[1].strip() if len(parts) > 1 else ""
            ok = master.verify_admin_connect_code(
                self.app, conn, code, chat_id,
                user.get("username", ""))
            conn.commit()
            self.send(token, chat_id, esc(
                "✅ چت مدیر متصل شد." if ok and lang == "fa" else
                "✅ Manager chat connected." if ok else
                "کد اتصال معتبر نیست یا منقضی شده است."
                if lang == "fa" else
                "The connect code is invalid or expired."))
            return True
        if self.is_blocked(conn, user_id, user.get("username", "")) \
                and not self.is_admin(settings, user_id, conn):
            self.blocked_reply(token, chat_id, lang)
            conn.commit()
            return True
        if text.startswith("/start"):
            payload = text[6:].strip()
            if payload.startswith("ref_"):
                referrer = payload[4:].strip()
                row = self.get_user(
                    conn, user_id, user.get("username", ""))
                if referrer.isdigit() and \
                        referrer != str(user_id) and \
                        not row["referrer_id"] and conn.execute(
                            "SELECT 1 FROM sales_bot_users WHERE "
                            "scope=? AND telegram_user_id=?",
                            (self.scope, referrer)).fetchone():
                    conn.execute(
                        "UPDATE sales_bot_users SET referrer_id=? "
                        "WHERE scope=? AND telegram_user_id=?",
                        (referrer, self.scope, str(user_id)))
                    conn.commit()
            _state, _data = self.get_session(conn, user_id)
            if _state in ("awaiting_receipt", "awaiting_resend"):
                # /start must not silently drop a receipt flow:
                # the buyer then sends the photo into the void.
                if not self._gate(conn, settings, token, chat_id,
                                  user):
                    return True
                self.send(token, chat_id, esc(
                    "🧾 شما وسط ارسال رسید هستید؛ عکس رسید را "
                    "همین‌جا بفرستید تا ثبت شود. برای لغو، دکمهٔ "
                    "لغو را بزنید." if lang == "fa" else
                    "🧾 You are in the middle of sending a "
                    "receipt; send the receipt photo here. Tap "
                    "cancel to abort."),
                    kb([btn(tr(lang, "cancel"), "ds:cancel")]))
                conn.commit()
                return True
            self.clear_session(conn, user_id)
            if not self._gate(conn, settings, token, chat_id, user):
                return True
            self.show_menu(conn, settings, token, chat_id, lang,
                           user_id)
            conn.commit()
            return True
        if self.is_admin(settings, user_id, conn):
            if text in ("/admin", "/panel", "مدیریت"):
                self.show_admin(conn, settings, token, chat_id,
                                lang)
                conn.commit()
                return True
            _state, _data = self.get_session(conn, user_id)
            if _state == "awaiting_admin_reply":
                return self._admin_reply_message(
                    conn, settings, token, chat_id, lang, user,
                    message, _data)
            if _state.startswith("adm_") or \
                    _state in ("awaiting_broadcast",
                               "awaiting_restore"):
                return self.admin_message(
                    conn, settings, token, chat_id, lang, user,
                    message, _state, _data)
        if not self._gate(conn, settings, token, chat_id, user):
            return True
        if text.startswith("/") and not text.startswith("/start"):
            self.clear_session(conn, user_id)
            if not self._gate(conn, settings, token, chat_id, user):
                return True
            self.show_menu(conn, settings, token, chat_id, lang,
                           user_id)
            conn.commit()
            return True
        state, data = self.get_session(conn, user_id)
        if state in ("awaiting_receipt", "awaiting_resend"):
            return self._receipt_message(
                conn, settings, token, chat_id, lang, user, message,
                state, data)
        if state == "awaiting_discount":
            return self._discount_message(
                conn, settings, token, chat_id, lang, user, text,
                data)
        if state == "awaiting_panel_charge_amount":
            return self._panel_charge_amount_message(
                conn, settings, token, chat_id, lang, user, text,
                data)
        if state == "awaiting_gift_code":
            return self._gift_code_message(
                conn, settings, token, chat_id, lang, user, text)
        if state == "awaiting_charge_amount":
            return self._charge_amount_message(
                conn, settings, token, chat_id, lang, user, text)
        if state == "awaiting_transfer":
            return self._transfer_message(
                conn, settings, token, chat_id, lang, user, text)
        if state == "awaiting_support":
            return self._support_message(
                conn, settings, token, chat_id, lang, user, message,
                data)
        if state == "awaiting_invite":
            # Invite codes were removed; old sessions just reset.
            self.clear_session(conn, user.get("id"))
            conn.commit()
            self.show_menu(conn, settings, token, chat_id, lang,
                           user.get("id"))
            return True
        if state == "awaiting_broadcast" and \
                self.is_admin(settings, user_id, conn):
            self.clear_session(conn, user_id)
            # Commit our own session clear before the paced
            # send loop: _broadcast_chunk must not commit a
            # caller's pending writes, and holding the write
            # lock across the broadcast starves heartbeat.
            conn.commit()
            raw = message.get("text") or ""
            text = raw.strip() if isinstance(raw, str) else ""
            sent = broadcast(self.app, conn, self.scope,
                             data.get("audience", "dns"), text,
                             transport=self.transport)
            conn.commit()
            self.send(token, chat_id, esc(
                "📣 پیام همگانی به %d نفر ارسال شد." % sent))
            return True
        if state == "awaiting_admin_reply" and \
                self.is_admin(settings, user_id, conn):
            return self._admin_reply_message(
                conn, settings, token, chat_id, lang, user, message,
                data)
        if message.get("photo") or message.get("document"):
            # A photo outside any receipt/support flow used to be
            # silently ignored (just the menu): the buyer believed
            # the receipt was sent and no order ever existed.
            self.send(token, chat_id, esc(
                "⚠️ این عکس به‌عنوان رسید ثبت نشد، چون جریان "
                "پرداختی فعالی ندارید. اول شارژ کیف پول یا خرید "
                "را انتخاب کنید و روش کارت‌به‌کارت را بزنید، بعد "
                "عکس رسید را بفرستید." if lang == "fa" else
                "⚠️ This photo was not registered as a receipt "
                "because you have no active payment flow. Choose "
                "wallet charge or a purchase and the card-to-card "
                "method first, then send the receipt photo."),
                kb([btn("💳 شارژ کیف پول" if lang == "fa"
                        else "💳 Charge wallet", "ds:wallet")],
                   [btn(tr(lang, "menu"), "ds:menu")]))
            conn.commit()
            return True
        self.show_menu(conn, settings, token, chat_id, lang, user_id)
        conn.commit()
        return True

    def _receipt_message(self, conn, settings, token, chat_id, lang,
                         user, message, state, data):
        user_id = user.get("id")
        if not payment_method_enabled(settings, "card"):
            self.clear_session(conn, user_id)
            conn.commit()
            self.send(token, chat_id, esc(
                method_disabled_text(lang)
                if payment_methods(settings) else
                no_payment_text(lang)),
                kb([btn(tr(lang, "menu"), "ds:menu")]))
            return True
        file_id, kind = "", ""
        photos = message.get("photo")
        if isinstance(photos, list) and photos and \
                isinstance(photos[-1], dict):
            file_id = photos[-1].get("file_id", "")
            kind = "photo"
        elif isinstance(message.get("document"), dict):
            file_id = message["document"].get("file_id", "")
            kind = "document"
        raw = message.get("text") or message.get("caption") or ""
        text = raw.strip() if isinstance(raw, str) else ""
        wallet_charge = data.get("kind") in (
            "wallet", "panel_wallet")
        if state == "awaiting_resend":
            _existing = get_order(conn, data.get("order_id", ""))
            wallet_charge = bool(_existing) and _existing[
                "kind"] in ("wallet", "panel_wallet")
        if wallet_charge and kind != "photo":
            self.send(token, chat_id, esc(
                "📷 برای شارژ کیف پول فقط عکس رسید را بفرستید؛ "
                "متن قبول نمی‌شود."
                if lang == "fa" else
                "📷 Send only a photo of the receipt for wallet "
                "charges; text is not accepted."))
            return True
        if wallet_charge:
            text = ""
        if not file_id and len(text) < 4:
            self.send(token, chat_id, esc(
                "رسید را به‌صورت عکس بفرستید."
                if lang == "fa" else
                "Send the receipt as a photo or text."))
            return True
        if state == "awaiting_resend":
            order_id = data.get("order_id", "")
            if not resubmit_receipt(conn, order_id, user_id, file_id,
                                    kind, text):
                self.clear_session(conn, user_id)
                conn.commit()
                self.send(token, chat_id, esc(
                    "این سفارش قابل ارسال مجدد نیست."
                    if lang == "fa" else
                    "This order cannot be resubmitted."))
                return True
            order = get_order(conn, order_id)
        elif data.get("kind") == "panel_wallet":
            try:
                order = create_panel_wallet_order(
                    conn, int(data.get("amount") or 0), user_id,
                    data.get("renew_reseller_id", ""),
                    user.get("username", ""), file_id, kind, text,
                    now=self.app.now())
            except ProvisionError as exc:
                self.clear_session(conn, user_id)
                conn.commit()
                self.send(token, chat_id,
                          esc(buyer_error_text(exc, lang)),
                          kb([btn(tr(lang, "menu"), "ds:menu")]))
                return True
        elif data.get("kind") == "wallet":
            try:
                order = create_wallet_order(
                    conn, self.scope,
                    int(data.get("amount") or 0), user_id,
                    user.get("username", ""), file_id, kind,
                    text, now=self.app.now())
            except ProvisionError as exc:
                conn.rollback()
                self.clear_session(conn, user_id)
                conn.commit()
                self.send(token, chat_id,
                          esc(buyer_error_text(exc, lang)),
                          kb([btn(tr(lang, "menu"), "ds:menu")]))
                return True
        else:
            offer = get_offer(conn, data.get("offer_id", ""))
            if not offer_sellable(
                    conn, self.scope, offer,
                    telegram_user_id=user_id,
                    renew_reseller_id=data.get(
                        "renew_reseller_id", ""),
                    now=self.app.now()):
                self.clear_session(conn, user_id)
                conn.commit()
                self.send(token, chat_id, esc(
                    "این پلن دیگر فعال نیست."
                    if lang == "fa" else
                    "This plan is no longer available."))
                return True
            # One pending order per buyer+offer+target: a double-sent
            # receipt updates nothing and creates no duplicate.
            dup = conn.execute(
                "SELECT * FROM sales_orders WHERE owner=? AND "
                "telegram_user_id=? AND offer_id=? AND "
                "status='pending' AND renew_user_id=? AND "
                "renew_reseller_id=? ORDER BY created_at DESC "
                "LIMIT 1",
                (self.scope, str(user_id), offer["id"],
                 data.get("renew_user_id", ""),
                 data.get("renew_reseller_id", ""))).fetchone()
            desired_method = "split:card" if data.get("split") \
                else "card"
            if dup is not None and \
                    dup["payment_method"] != desired_method:
                # A pending order paid another way (e.g. plain
                # card) must not silently absorb this receipt:
                # its shares would not match what was transferred.
                self.clear_session(conn, user_id)
                conn.commit()
                self.send(token, chat_id, esc(
                    "یک سفارش در انتظار با روش پرداخت دیگری "
                    "دارید؛ اول تکلیف آن مشخص شود."
                    if lang == "fa" else
                    "You already have a pending order with a "
                    "different payment method."),
                    kb([btn(tr(lang, "orders"), "ds:orders")],
                       [btn(tr(lang, "menu"), "ds:menu")]))
                return True
            if dup is not None:
                # A corrected receipt replaces the pending one and
                # restarts the auto-approve timer; re-sending the
                # identical receipt changes nothing. For a split
                # order the wallet share was already deducted at
                # creation, so a re-sent receipt deducts nothing.
                if (file_id or text) and receipt_in_use(
                        conn, self.scope, file_id,
                        receipt_text=text[:2000],
                        exclude_order_id=dup["id"]):
                    self.clear_session(conn, user_id)
                    conn.commit()
                    self.send(token, chat_id, esc(
                        "این رسید قبلاً برای سفارش دیگری ثبت "
                        "شده است؛ رسید تازه بفرستید."
                        if lang == "fa" else
                        "This receipt was already used for "
                        "another order."),
                        kb([btn(tr(lang, "menu"), "ds:menu")]))
                    return True
                if (dup["receipt_file_id"], dup["receipt_kind"],
                        dup["receipt_text"]) == (
                        file_id, kind, text[:2000]):
                    self.clear_session(conn, user_id)
                    conn.commit()
                    self.send(token, chat_id, esc(
                        "🧾 رسید سفارش %s قبلاً ثبت شده و در "
                        "انتظار تأیید مدیر است."
                        % order_code(dup["id"])
                        if lang == "fa" else
                        "🧾 Receipt for order %s is already "
                        "registered." % order_code(dup["id"])),
                        kb([btn(tr(lang, "orders"), "ds:orders")],
                           [btn(tr(lang, "menu"), "ds:menu")]))
                    return True
                if (dup["receipt_file_id"], dup["receipt_kind"],
                        dup["receipt_text"]) != (
                        file_id, kind, text[:2000]):
                    conn.execute(
                        "UPDATE sales_orders SET receipt_file_id=?,"
                        "receipt_kind=?,receipt_text=?,"
                        "receipt_text_hash=?,"
                        "receipt_submitted_at=?,updated_at=? "
                        "WHERE id=? AND status='pending'",
                        (file_id, kind, text[:2000],
                         master.receipt_text_hash(text[:2000]),
                         self.app.now(), self.app.now(), dup["id"]))
                order = get_order(conn, dup["id"])
            else:
                # Recompute price/discount now: the quoted
                # session values may be stale (code expired,
                # price changed). For split, the external
                # share already transferred stays fixed and
                # the wallet share absorbs the difference.
                amount, _offer = self._pay_amount(
                    conn, data, settings, user_id)
                off, code = self._effective_off(
                    conn, data, settings, user_id)
                wallet_share = 0
                if data.get("split"):
                    external = int(data.get("price") or 0) - \
                        int(data.get("wallet_amount") or 0)
                    wallet_share = amount - external
                    if not 0 < wallet_share < amount:
                        self.clear_session(conn, user_id)
                        conn.commit()
                        self.send(token, chat_id, esc(
                            "مبلغ سفارش عوض شده است؛ دوباره روش "
                            "پرداخت را انتخاب کنید."
                            if lang == "fa" else
                            "The order amount changed; choose a "
                            "payment method again."),
                            kb([btn(tr(lang, "menu"),
                                    "ds:menu")]))
                        return True
                try:
                    order = create_order(
                        conn, self.scope, offer, user_id,
                        user.get("username", ""), file_id, kind, text,
                        renew_user_id=data.get("renew_user_id", ""),
                        renew_reseller_id=data.get(
                            "renew_reseller_id", ""),
                        now=self.app.now(),
                        price=amount,
                        payment_method=desired_method,
                        wallet_amount=wallet_share,
                        discount_code=code,
                        discount_off=off,
                        node_mode=data.get("node_mode", ""),
                        invite_code=data.get("invite_code", ""))
                except ProvisionError as exc:
                    conn.rollback()
                    self.clear_session(conn, user_id)
                    conn.commit()
                    message = str(exc)
                    if data.get("split") and \
                            "موجودی کیف پول کافی نیست" in message:
                        message = (
                            "موجودی کیف پول از سهم اعلام‌شده کمتر "
                            "شده است؛ دوباره روش پرداخت را "
                            "انتخاب کنید." if lang == "fa" else
                            "Wallet balance dropped below the "
                            "quoted share; choose a payment "
                            "method again.")
                    self.send(token, chat_id, esc(
                        buyer_error_text(message, lang)),
                              kb([btn(tr(lang, "menu"),
                                      "ds:menu")]))
                    return True
        self.clear_session(conn, user_id)
        conn.commit()
        split_line = order_split_text(order, lang)
        notified = self.notify_admin_order(
            conn, settings, token, order)
        if notified:
            buyer_note = (
                "🧾 رسید سفارش %s ثبت شد و در انتظار تأیید مدیر "
                "است. نتیجه همین‌جا اعلام می‌شود.%s" % (
                    order_code(order["id"]),
                    ("\n" + split_line) if split_line else "")
                if lang == "fa" else
                "🧾 Receipt for order %s received; awaiting admin "
                "approval. The result will be announced here.%s" % (
                    order_code(order["id"]),
                    ("\n" + split_line) if split_line else ""))
        else:
            buyer_note = (
                "🧾 رسید سفارش %s در پنل مدیر ثبت شد و در انتظار "
                "تأیید است، ولی اعلان تلگرام مدیر ارسال نشد؛ "
                "اگر تأیید طول کشید به پشتیبانی پیام دهید و کد "
                "سفارش را بگویید." % order_code(order["id"])
                if lang == "fa" else
                "🧾 Receipt for order %s is registered in the "
                "admin panel, but the admin Telegram notification "
                "could not be sent; contact support with the "
                "order code if approval takes long."
                % order_code(order["id"]))
        self.send(token, chat_id, esc(buyer_note),
                  kb([btn(tr(lang, "orders"), "ds:orders")],
                     [btn(tr(lang, "menu"), "ds:menu")]),
                  effect_id=self._effect(settings, "receipt"))
        self.report_event(
            conn, settings, token, "purchase",
            "🧾 سفارش تازه %s · %s · %s" % (
                order_code(order["id"]),
                esc(order["offer_title"] or order["kind"]),
                esc(fmt_price(order["price"], lang))))
        if (settings.get("config") or {}).get(
                "card_review_mode") == "none":
            process_auto_receipts(
                self.app, conn, transport=self.transport)
            conn.commit()
        return True

    def _discount_message(self, conn, settings, token, chat_id,
                          lang, user, text, data):
        user_id = user.get("id")
        if not code_attempt_allowed(
                conn, self.scope, user_id, "discount",
                now=self.app.now()):
            self.send(token, chat_id, esc(
                "تلاش برای کد تخفیف زیاد شده؛ کمی بعد دوباره "
                "تلاش کنید." if lang == "fa" else
                "Too many discount attempts; try again later."))
            return True
        discount = find_discount(conn, self.scope, text,
                                 now=self.app.now())
        offer = get_offer(conn, data.get("offer_id", ""))
        if discount is None:
            record_code_failure(conn, self.scope, user_id,
                                "discount", now=self.app.now())
        if discount is None or offer is None:
            self.send(token, chat_id, esc(
                "کد تخفیف معتبر نیست." if lang == "fa"
                else "Invalid discount code."))
            return True
        _base = offer_price(conn, offer)
        off, _code = cap_panel_discount(
            conn, offer, _base,
            discount_amount(discount, _base), discount["code"])
        data = dict(data, discount_code=discount["code"],
                    discount_off=off)
        self.set_session(conn, user_id, "choosing_payment", data)
        conn.commit()
        if off > 0:
            _msg = ("🏷 تخفیف %s اعمال شد." % fmt_price(off, lang)
                    if lang == "fa" else
                    "🏷 Discount of %s applied."
                    % fmt_price(off, lang))
        else:
            # PAYG floor: the code is valid but cannot lower
            # this product below its minimum starting balance;
            # it is not consumed.
            _msg = ("🏷 این کد روی این محصول تخفیفی نمی‌دهد و "
                    "مصرف هم نمی‌شود." if lang == "fa" else
                    "🏷 This code gives no discount on this "
                    "product and is not consumed.")
        self.send(token, chat_id, esc(_msg))
        self.show_payment_methods(conn, settings, token, chat_id,
                                  lang, user_id)
        return True

    def _charge_amount_message(self, conn, settings, token,
                               chat_id, lang, user, text):
        # Strict: "100000.5" must not become 1000005 and
        # "-100000" must not become +100000 (round 22).
        amount = parse_amount_text(text) or 0
        cfg = settings.get("config") or {}
        if not cfg.get("pay_wallet", True) or \
                not payment_methods(settings, "wallet"):
            self.clear_session(conn, user.get("id"))
            conn.commit()
            self.send(token, chat_id, esc(no_payment_text(lang)),
                      kb([btn(tr(lang, "menu"), "ds:menu")]))
            return True
        if amount < int(cfg.get("min_charge") or 1000) or \
                amount > int(cfg.get("max_charge") or 100000000):
            self.send(token, chat_id, esc(
                "مبلغ شارژ بین %s و %s باشد." % (
                    fmt_price(cfg.get("min_charge") or 1000, lang),
                    fmt_price(cfg.get("max_charge") or 100000000,
                              lang))
                if lang == "fa" else
                "Charge amount is out of the allowed range."))
            return True
        self.set_session(conn, user.get("id"), "choosing_payment", {
            "kind": "wallet", "amount": amount, "offer_id": "",
            "renew_user_id": "", "renew_reseller_id": "",
            "discount_code": "", "discount_off": 0})
        conn.commit()
        self.show_payment_methods(conn, settings, token, chat_id,
                                  lang, user.get("id"))
        return True


    def _transfer_message(self, conn, settings, token, chat_id,
                          lang, user, text):
        nums = text.translate(str.maketrans(
            "۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩",
            "01234567890123456789")).split()
        if len(nums) != 2 or not nums[0].isdigit() or \
                parse_amount_text(nums[1]) is None:
            self.send(token, chat_id, esc(
                "شناسه گیرنده و مبلغ را بفرستید، مثل: 123456789 50000"
                if lang == "fa" else
                "Send recipient ID and amount, e.g. "
                "123456789 50000"))
            return True
        to_id, amount = nums[0], parse_amount_text(nums[1])
        # Confirmation step: show summary, confirm by button.
        self.set_session(conn, user.get("id"),
                         "awaiting_transfer_confirm",
                         {"to_id": to_id, "amount": amount})
        conn.commit()
        self.send(token, chat_id, esc(
            ("🔁 انتقال %s به شناسه %s؟" % (
                fmt_price(amount, lang), to_id))
            if lang == "fa" else
            ("🔁 Transfer %s to ID %s?" % (
                fmt_price(amount, lang), to_id))),
            kb([btn("✅ تأیید انتقال" if lang == "fa"
                    else "✅ Confirm transfer", "ds:transferok")],
               [btn(tr(lang, "cancel"), "ds:cancel")]))
        return True

    def _support_message(self, conn, settings, token, chat_id,
                         lang, user, message, data=None):
        user_id = user.get("id")
        self.clear_session(conn, user_id)
        conn.commit()
        targets = admin_ids(conn, settings)
        raw = message.get("text") or message.get("caption") or ""
        text = raw.strip() if isinstance(raw, str) else ""
        if not targets:
            self.send(token, chat_id, esc(
                "پشتیبانی فعلاً فعال نیست." if lang == "fa"
                else "Support is not available right now."))
            return True
        department = str((data or {}).get("department")
                         or "")[:40]
        try:
            ticket_id, created = create_support_ticket(
                conn, self.scope, user_id,
                user.get("username") or "", text,
                department=department,
                has_photo=isinstance(message.get("photo"), list)
                and bool(message.get("photo")),
                now=self.app.now())
            conn.commit()
            master.kick_webhook_delivery(self.app)
        except Exception as exc:
            conn.rollback()
            # Never claim success for a ticket that was not
            # stored, and never notify admins about it.
            self.send(token, chat_id, esc(
                buyer_error_text(exc, lang)
                if isinstance(exc, ProvisionError) else
                "ثبت تیکت ناموفق بود؛ دوباره تلاش کنید."
                if lang == "fa" else
                "Ticket could not be saved; please retry."),
                kb([btn(tr(lang, "menu"), "ds:menu")]))
            return True
        if not created:
            self.send(token, chat_id, esc(
                "🎫 تیکت شما قبلاً ثبت شده است؛ پاسخ همین‌جا "
                "می‌آید." if lang == "fa" else
                "🎫 Your ticket is already registered."),
                kb([btn(tr(lang, "menu"), "ds:menu")]),
                effect_id=self._effect(settings, "ticket"))
            return True
        department = str((data or {}).get("department") or "")
        head = "🎫 تیکت پشتیبانی%s از %s (<code>%s</code>)" % (
            (" [" + esc(department) + "]") if department else "",
            esc("@" + user["username"] if user.get("username")
                else "—"), esc(user_id))
        self.report_event(conn, settings, token, "ticket",
                          head + "\n" + esc(text[:1000]))
        markup = kb([btn("✉️ پاسخ", "ds:adm:reply:%s:%s" % (user_id, ticket_id))])
        for admin_id in targets:
            try:
                photos = message.get("photo")
                if isinstance(photos, list) and photos and \
                        isinstance(photos[-1], dict):
                    self.api(token, "sendPhoto", {
                        "chat_id": admin_id,
                        "photo": photos[-1].get("file_id", ""),
                        "caption": (head + "\n" + esc(text))[:1000],
                        "parse_mode": "HTML",
                        "reply_markup": markup})
                else:
                    self.send(token, admin_id,
                              head + "\n\n" + esc(text[:3000]),
                              markup)
            except RuntimeError:
                continue
        self.send(token, chat_id, esc(
            "🎫 تیکت شما ثبت شد؛ پاسخ همین‌جا می‌آید."
            if lang == "fa" else
            "🎫 Ticket received; the reply will arrive here."),
            kb([btn(tr(lang, "menu"), "ds:menu")]),
            effect_id=self._effect(settings, "ticket"))
        return True

    def _admin_reply_message(self, conn, settings, token, chat_id,
                             lang, user, message, data):
        self.clear_session(conn, user.get("id"))
        conn.commit()
        target = data.get("target_user_id", "")
        raw = message.get("text") or message.get("caption") or ""
        text = raw.strip() if isinstance(raw, str) else ""
        ticket_id = str(data.get("ticket_id") or "")
        prev_ticket = None
        if ticket_id:
            # Round 78: replying again to an answered ticket is
            # allowed. Claim first, pinning the previous state:
            # a double-sent reply (or two admins) must not
            # deliver twice. Restored below if the send fails.
            row = conn.execute(
                "SELECT status,answered_at,answered_by,"
                "reply_text FROM sales_tickets WHERE id=? AND "
                "scope=? AND telegram_user_id=?",
                (ticket_id, self.scope, str(target))).fetchone()
            if row is None or row[0] == "closed":
                self.send(token, chat_id, esc(
                    "این تیکت قبلاً بسته شده است."
                    if row else "تیکت پیدا نشد."))
                return True
            prev_ticket = (row[0], row[1], row[2] or "",
                           row[3] or "")
            claim = conn.execute(
                "UPDATE sales_tickets SET status='answered',"
                "answered_at=?,answered_by=?,reply_text=? "
                "WHERE id=? AND "
                "scope=? AND telegram_user_id=? AND status=? "
                "AND COALESCE(answered_at,0)=COALESCE(?,0) "
                "AND COALESCE(reply_text,'')=?",
                (self.app.now(), str(user.get("id")),
                 text[:3000], ticket_id,
                 self.scope, str(target), prev_ticket[0],
                 prev_ticket[1], prev_ticket[3]))
            conn.commit()
            if claim.rowcount == 0:
                self.send(token, chat_id, esc(
                    "همین حالا پاسخ دیگری برای این تیکت "
                    "ثبت شد."))
                return True
        target_row = conn.execute(
            "SELECT lang FROM sales_bot_users WHERE scope=? AND "
            "telegram_user_id=?", (self.scope, str(target))).fetchone()
        target_lang = "en" if target_row and \
            target_row["lang"] == "en" else "fa"
        reply_head = ("💬 پاسخ پشتیبانی" if target_lang == "fa"
                      else "💬 Support reply")
        try:
            photos = message.get("photo")
            if isinstance(photos, list) and photos and \
                    isinstance(photos[-1], dict):
                self.api(token, "sendPhoto", {
                    "chat_id": target,
                    "photo": photos[-1].get("file_id", ""),
                    "caption": scrub_buyer_text(
                        reply_head + "\n" + esc(text))[:1000],
                    "parse_mode": "HTML"})
            else:
                self.send(token, target,
                          reply_head + "\n\n" + esc(text[:3000]),
                          effect_id=self._effect(settings,
                                                 "ticket"))
            try:
                if ticket_id:
                    pass  # claimed before sending, above
                log_admin(conn, self.scope, user.get("id"),
                          "ticket_reply" if ticket_id
                          else "direct_message", str(target),
                          now=self.app.now())
                if ticket_id:
                    master.emit_webhook_event(
                        conn, "ticket.replied", {
                            "ticket": {"id": ticket_id,
                                       "scope": self.scope,
                                       "telegram_user_id":
                                           str(target),
                                       "status": "answered"}},
                        now=self.app.now())
                conn.commit()
                master.kick_webhook_delivery(self.app)
            except Exception:
                conn.rollback()
            self.send(token, chat_id, esc("✅ پاسخ ارسال شد."))
        except RuntimeError:
            if ticket_id and prev_ticket is not None:
                conn.execute(
                    "UPDATE sales_tickets SET status=?,"
                    "answered_at=?,answered_by=?,"
                    "reply_text=? WHERE id=? "
                    "AND status='answered'",
                    (prev_ticket[0], prev_ticket[1],
                     prev_ticket[2], prev_ticket[3],
                     ticket_id))
                conn.commit()
            self.send(token, chat_id,
                      esc("ارسال پاسخ ناموفق بود."))
        return True

    def pay_from_wallet(self, conn, settings, token, chat_id, lang,
                        user, message_id=None):
        user_id = user.get("id")
        data = self._pay_session(conn, user_id)
        if not payment_method_enabled(settings, "wallet"):
            self.present(token, chat_id, esc(
                method_disabled_text(lang)
                if payment_methods(settings, (data or {}).get("kind", "dns"))
                else no_payment_text(lang)),
                kb([btn("💳 روش‌های پرداخت" if lang == "fa"
                        else "💳 Payment methods", "ds:paymethods")],
                   [btn(tr(lang, "menu"), "ds:menu")]),
                message_id)
            return
        if data is None or data.get("kind") in (
                "wallet", "panel_wallet"):
            self.show_menu(conn, settings, token, chat_id, lang,
                           user_id, message_id)
            return
        if not self.join_gate(conn, settings, token, chat_id, lang,
                              user_id, message_id):
            return
        offer = get_offer(conn, data.get("offer_id", ""))
        if not offer_sellable(
                conn, self.scope, offer, telegram_user_id=user_id,
                renew_reseller_id=data.get("renew_reseller_id", ""),
                now=self.app.now()):
            self.present(token, chat_id, esc(
                "این پلن دیگر فعال نیست." if lang == "fa"
                else "This plan is no longer available."),
                kb([btn(tr(lang, "menu"), "ds:menu")]), message_id)
            return
        amount, _o = self._pay_amount(conn, data, settings, user_id)
        if wallet_balance(conn, self.scope, user_id) < amount:
            self.present(token, chat_id, esc(
                "موجودی کیف پول کافی نیست." if lang == "fa"
                else "Insufficient wallet balance."),
                kb([btn(tr(lang, "charge"), "ds:wallet")],
                   [btn(tr(lang, "menu"), "ds:menu")]), message_id)
            return
        # Claim the checkout session atomically: a double-tap
        # must not create (and charge) two wallet orders. The
        # claim commits with the order below; any failure rolls
        # both back, restoring the session for a retry.
        claimed = self.claim_session(
            conn, user_id, "choosing_payment")
        if claimed is None or claimed.get("offer_id") != \
                data.get("offer_id") or claimed.get("kind") != \
                data.get("kind"):
            conn.rollback()
            self.present(token, chat_id, esc(
                "این خرید قبلاً انجام شده است؛ سفارش‌ها را "
                "ببینید." if lang == "fa" else
                "This purchase was already processed."),
                kb([btn(tr(lang, "orders"), "ds:orders")],
                   [btn(tr(lang, "menu"), "ds:menu")]),
                message_id)
            return
        data = claimed
        try:
            # create_order deducts the full wallet share itself.
            order = create_order(
                conn, self.scope, offer, user_id,
                user.get("username", ""),
                renew_user_id=data.get("renew_user_id", ""),
                renew_reseller_id=data.get("renew_reseller_id", ""),
                now=self.app.now(), price=amount,
                payment_method="wallet", wallet_amount=amount,
                discount_code=self._effective_off(
                    conn, data, settings, user_id)[1],
                discount_off=self._effective_off(
                    conn, data, settings, user_id)[0],
                node_mode=data.get("node_mode", ""),
                invite_code=data.get("invite_code", ""))
        except ProvisionError as exc:
            conn.rollback()
            message = str(exc)
            if "موجودی کیف پول کافی نیست" in message:
                message = ("موجودی کیف پول کافی نیست."
                           if lang == "fa" else
                           "Insufficient wallet balance.")
            self.present(token, chat_id, esc(
                buyer_error_text(message, lang)),
                kb([btn(tr(lang, "menu"), "ds:menu")]),
                message_id)
            return
        try:
            order, delivery = approve_order(
                self.app, conn, order["id"], "wallet", lang=lang)
        except ProvisionError as exc:
            conn.rollback()
            self.present(token, chat_id, esc(
                "تحویل انجام نشد و مبلغ به کیف پول برگشت: %s" % exc
                if lang == "fa" else
                "Delivery failed; the amount was refunded: %s"
                % buyer_error_text(exc, lang)),
                kb([btn(tr(lang, "menu"), "ds:menu")]), message_id)
            return
        claim_order_delivery(conn, order["id"], self.app.now())
        conn.commit()
        post_trust_purchase(self.app, conn, order)
        self.present(
            token, chat_id,
            "🧾 <code>%s</code>\n\n%s" % (
                esc(order_code(order["id"])), delivery),
            kb([btn(tr(lang, "menu"), "ds:menu")]),
            message_id,
            effect_id=self._effect(
                settings, order_effect_section(order["kind"])))
        self.notify_admin_order(conn, settings, token, order)

    def pay_via_gateway(self, conn, settings, token, chat_id, lang,
                        user, gateway_id, message_id=None,
                        split=False):
        import gateways as gw
        user_id = user.get("id")
        data = self._pay_session(conn, user_id)
        if split and (data is None or data.get("kind") in (
                "wallet", "panel_wallet") or not
                payment_method_enabled(
                    settings, "wallet", data.get("kind", "dns"))):
            # Split never applies to a wallet/panel charge.
            self.present(token, chat_id, esc(
                method_disabled_text(lang)),
                kb([btn("💳 روش‌های پرداخت" if lang == "fa"
                        else "💳 Payment methods", "ds:paymethods")],
                   [btn(tr(lang, "menu"), "ds:menu")]),
                message_id)
            return
        config = (settings.get("gateways") or {}).get(gateway_id)
        if not payment_method_enabled(
                settings, "gateway:" + gateway_id,
                (data or {}).get("kind", "dns")):
            self.present(token, chat_id, esc(
                method_disabled_text(lang)
                if payment_methods(settings, (data or {}).get("kind", "dns"))
                else no_payment_text(lang)),
                kb([btn("💳 روش‌های پرداخت" if lang == "fa"
                        else "💳 Payment methods", "ds:paymethods")],
                   [btn(tr(lang, "menu"), "ds:menu")]),
                message_id)
            return
        if data is None:
            self.show_menu(conn, settings, token, chat_id, lang,
                           user_id, message_id)
            return
        if not self.join_gate(conn, settings, token, chat_id, lang,
                              user_id, message_id):
            return
        amount, offer = self._pay_amount(conn, data, settings, user_id)
        if data.get("kind") not in ("panel_wallet", "wallet") \
                and not offer_sellable(
                    conn, self.scope, offer,
                    telegram_user_id=user_id,
                    renew_reseller_id=data.get(
                        "renew_reseller_id", ""),
                    now=self.app.now()):
            self.present(token, chat_id, esc(
                "این پلن دیگر فعال نیست." if lang == "fa"
                else "This plan is no longer available."),
                kb([btn(tr(lang, "menu"), "ds:menu")]),
                message_id)
            return
        # Claim the checkout session atomically BEFORE creating
        # the order: a double-tap on the gateway button used to
        # create two orders (and deduct a split wallet share
        # twice), because the session was only cleared after
        # the payment link came back. The claim commits with
        # the order; a creation failure rolls both back and
        # restores the session for a retry.
        claimed = self.claim_session(
            conn, user_id, "choosing_payment")
        if claimed is None or claimed.get("kind") != \
                data.get("kind") or claimed.get("offer_id") != \
                data.get("offer_id") or claimed.get("amount") != \
                data.get("amount"):
            conn.rollback()
            self.present(token, chat_id, esc(
                "این خرید قبلاً انجام شده است؛ سفارش‌ها را "
                "ببینید." if lang == "fa" else
                "This purchase was already processed."),
                kb([btn(tr(lang, "orders"), "ds:orders")],
                   [btn(tr(lang, "menu"), "ds:menu")]),
                message_id)
            return
        data = claimed
        if data.get("kind") == "panel_wallet":
            try:
                order = create_panel_wallet_order(
                    conn, amount, user_id,
                    data.get("renew_reseller_id", ""),
                    user.get("username", ""),
                    payment_method="gateway:" + gateway_id,
                    now=self.app.now())
            except ProvisionError as exc:
                conn.rollback()
                self.present(
                    token, chat_id,
                    esc(buyer_error_text(exc, lang)),
                    kb([btn(tr(lang, "menu"), "ds:menu")]),
                    message_id)
                return
        elif data.get("kind") == "wallet":
            try:
                order = create_wallet_order(
                    conn, self.scope, amount, user_id,
                    user.get("username", ""),
                    payment_method="gateway:" + gateway_id,
                    now=self.app.now())
            except ProvisionError as exc:
                conn.rollback()
                self.present(
                    token, chat_id,
                    esc(buyer_error_text(exc, lang)),
                    kb([btn(tr(lang, "menu"), "ds:menu")]),
                    message_id)
                return
        else:
            try:
                order = create_order(
                    conn, self.scope, offer, user_id,
                    user.get("username", ""),
                    renew_user_id=data.get("renew_user_id", ""),
                    renew_reseller_id=data.get(
                        "renew_reseller_id", ""),
                    now=self.app.now(), price=amount,
                    payment_method=("split:gateway:" + gateway_id
                                    if split else
                                    "gateway:" + gateway_id),
                    discount_code=self._effective_off(
                        conn, data, settings, user_id)[1],
                    discount_off=self._effective_off(
                        conn, data, settings, user_id)[0],
                    node_mode=data.get("node_mode", ""),
                    invite_code=data.get("invite_code", ""))
            except ProvisionError as exc:
                conn.rollback()
                self.present(
                    token, chat_id,
                    esc(buyer_error_text(exc, lang)),
                    kb([btn(tr(lang, "menu"), "ds:menu")]),
                    message_id)
                return
        conn.commit()
        # The gateway collects only the external share; a split
        # order's wallet share was already deducted at creation.
        external = order_external_amount(order)
        callback = gateway_callback_url(
            self.app, conn, self.scope, gateway_id, order["id"])
        # Snapshot the conversion rate from the SAME config
        # the create call prices with (round 48).
        gateway_rate = gw.configured_rate(gateway_id, config)
        try:
            result = gw.create_payment(
                gateway_id, config, external, order["id"], callback,
                http=self.app.gateway_http(), lang=lang)
            url, ref = result[0], result[1]
            note = result[2] if len(result) > 2 else ""
        except Exception:
            # Reject through reject_order so a reserved discount
            # use and a split order's wallet share are released,
            # not held by the dead checkout.
            reject_order(conn, order["id"], "gateway",
                         now=self.app.now())
            # The dead checkout must not eat the purchase
            # session: restore it so another method can be
            # chosen without restarting the whole flow.
            self.set_session(conn, user_id, "choosing_payment",
                             data)
            conn.commit()
            self.present(token, chat_id, esc(
                "ساخت لینک پرداخت ناموفق بود؛ روش دیگری را "
                "انتخاب کنید." if lang == "fa" else
                "Could not create the payment link; choose "
                "another method."),
                kb([btn("💳 روش‌های پرداخت" if lang == "fa"
                        else "💳 Payment methods",
                        "ds:paymethods")],
                   [btn(tr(lang, "menu"), "ds:menu")]),
                message_id)
            return
        conn.execute(
            "UPDATE sales_orders SET gateway_ref=?,"
            "gateway_rate=?,updated_at=? WHERE id=?",
            (ref, gateway_rate, self.app.now(), order["id"]))
        self.clear_session(conn, user_id)
        conn.commit()
        label = gw.gateway_label(gateway_id, lang, config)
        split_line = order_split_text(order, lang)
        text = esc(
            "🧾 سفارش %s\nمبلغ پرداخت آنلاین: %s%s\nبرای پرداخت "
            "روی دکمه زیر بزنید؛ بعد از پرداخت موفق، تحویل "
            "خودکار انجام می‌شود." % (
                order_code(order["id"]),
                fmt_price(external, lang),
                ("\n" + split_line) if split_line else "")
            if lang == "fa" else
            "🧾 Order %s\nOnline amount: %s%s\nTap below to pay; "
            "delivery is automatic after successful payment."
            % (order_code(order["id"]),
               fmt_price(external, lang),
               ("\n" + split_line) if split_line else ""))
        if note:
            # Note is built by our adapter (exact amount / card);
            # card digits stay copyable, the rest is plain text.
            text += "\n\n" + note
        rows = []
        if url:
            rows.append([{"text": "🌐 " + label, "url": url}])
        rows.append([btn(tr(lang, "orders"), "ds:orders")])
        rows.append([btn(tr(lang, "menu"), "ds:menu")])
        self.present(token, chat_id, text,
                     {"inline_keyboard": rows}, message_id)

    def handle_callback(self, conn, settings, token, callback):
        user = callback.get("from") or {}
        message = callback.get("message") or {}
        if not isinstance(user, dict) or \
                not isinstance(message, dict):
            return False
        chat = message.get("chat") or {}
        if not isinstance(chat, dict):
            return False
        chat_id, user_id = chat.get("id"), user.get("id")
        raw_data = callback.get("data") or ""
        data = raw_data if isinstance(raw_data, str) else ""
        message_id = message.get("message_id")
        if chat_id is None or user_id is None:
            return False
        if chat.get("type") not in (None, "private"):
            return False
        self.answer(token, callback.get("id", ""))
        lang = self.lang_of(conn, user_id, user.get("username", ""))
        if self.is_blocked(conn, user_id, user.get("username", "")) \
                and not self.is_admin(settings, user_id, conn):
            self.blocked_reply(token, chat_id, lang)
            conn.commit()
            return True
        if data.startswith("ds:lang:"):
            # Old language buttons in chat history: the bot stays
            # Persian and no language menu opens.
            lang = "fa"
            if not self.rules_ok(conn, settings, user_id):
                self.show_rules(conn, settings, token, chat_id, lang,
                                message_id)
            else:
                self.show_menu(conn, settings, token, chat_id, lang,
                               user_id, message_id)
            return True
        if data == "ds:rules:accept":
            self.accept_rules(conn, settings, user_id,
                              user.get("username", ""))
            conn.commit()
            self.show_menu(conn, settings, token, chat_id, lang,
                           user_id, message_id)
            return True
        # The admin approving from the order notification may
        # never have accepted buyer rules; admin actions bypass
        # the buyer gate (identity is the configured admin id).
        if not (data.startswith("ds:adm") and
                self.is_admin(settings, user_id, conn)):
            if not self._gate(conn, settings, token, chat_id, user):
                return True
        parts = data.split(":")
        # ds:<action>[:args...]
        action = parts[1] if len(parts) > 1 else ""
        # A stale page (sent before an effect screen replaced
        # it, tap already queued) must not clear/overwrite a
        # live buy flow. The current buy screens only carry
        # pay/discount/support/cancel buttons, so any other
        # navigation tap while choosing payment or awaiting a
        # receipt is stale: strip that old keyboard, remind,
        # and keep the session exactly as it was. Cancel on
        # the current screen remains the way out.
        if not data.startswith("ds:adm"):
            _state, _data = self.get_session(conn, user_id)
            if _state in ("choosing_payment",
                          "awaiting_receipt",
                          "awaiting_resend",
                          "awaiting_discount") and \
                    action not in ("cancel", "pay", "discount",
                                   "paymethods", "joincheck"):
                self._strip_keyboard(token, chat_id, message_id)
                self.send(token, chat_id, esc(
                    "🧾 شما وسط خرید هستید؛ خریدتان گم نشده "
                    "است. پرداخت را ادامه دهید یا با دکمهٔ "
                    "لغو در صفحهٔ خرید آن را لغو کنید."
                    if lang == "fa" else
                    "🧾 You are in the middle of a purchase; "
                    "it is not lost. Continue paying or cancel "
                    "it from the purchase screen."),
                    kb([btn(tr(lang, "cancel"), "ds:cancel")]))
                conn.commit()
                return True
        if action == "menu" or data == "ds:cancel":
            self.clear_session(conn, user_id)
            conn.commit()
            self.show_menu(conn, settings, token, chat_id, lang,
                           user_id, message_id)
        elif action == "joincheck":
            missing, unverifiable = self.join_check(
                settings, token, user_id)
            if missing:
                self.join_gate(conn, settings, token, chat_id,
                               lang, user_id, message_id)
            else:
                if unverifiable:
                    reasons = "\n".join(
                        "«%s»: %s" % (
                            ch.get("title") or ch.get("chat"),
                            fa if lang == "fa" else en)
                        for ch, fa, en in unverifiable)
                    self.send(token, chat_id, esc(
                        ("بررسی عضویت کانال فعلاً ممکن نیست و "
                         "این تقصیر شما نیست؛ خرید شما قفل "
                         "نمی‌شود.\n" + reasons)
                        if lang == "fa" else
                        ("Channel membership cannot be verified "
                         "right now; your purchase is not "
                         "blocked.\n" + reasons)))
                else:
                    self.send(token, chat_id, esc(
                        "✅ عضویت شما تأیید شد." if lang == "fa"
                        else "✅ Your membership is confirmed."))
                self.show_menu(conn, settings, token, chat_id,
                               lang, user_id, message_id)
        elif action == "section":
            # Switching section edits the same menu message.
            self.clear_session(conn, user_id)
            conn.commit()
            self.show_menu(
                conn, settings, token, chat_id, lang, user_id,
                message_id,
                section=parts[2] if len(parts) > 2 else "dns")
        elif action == "buy":
            self.show_buy(conn, settings, token, chat_id, lang,
                          user_id, message_id,
                          section=parts[2] if len(parts) > 2
                          else "dns")
        elif action == "panel":
            # "ساخت پنل" from My panels: show the PAYG card
            # first (price/minimum), never create silently.
            self.show_panel_payg(conn, settings, token, chat_id,
                                 lang, message_id, user_id)
        elif action == "panelcreate":
            if self.join_gate(conn, settings, token, chat_id, lang,
                              user_id, message_id):
                self.start_panel_create(
                    conn, settings, token, chat_id, lang, user,
                    message_id)
        elif action == "panelcharge":
            if self.join_gate(conn, settings, token, chat_id, lang,
                              user_id, message_id):
                if len(parts) > 2 and parts[2].isdigit():
                    self._panel_charge_amount_message(
                        conn, settings, token, chat_id, lang, user,
                        parts[2],
                        {"renew_reseller_id":
                         (self._my_panel(conn, user_id) or
                          {"id": ""})["id"]})
                else:
                    self.start_panel_charge(
                        conn, settings, token, chat_id, lang,
                        user_id, message_id)
        elif action == "nodemode":
            # Old buttons in chat history: the buyer never chooses
            # the node mode; the master admin sets it.
            self.clear_session(conn, user_id)
            conn.commit()
            self.show_panel_payg(conn, settings, token, chat_id,
                                 lang, message_id, user_id)
        elif action == "paymethods":
            self.show_payment_methods(conn, settings, token,
                                      chat_id, lang, user_id,
                                      message_id)
        elif action == "offers" and len(parts) > 2:
            kind = parts[2] if parts[2] in ("dns", "reseller") \
                else "dns"
            if not self.join_gate(conn, settings, token, chat_id,
                                  lang, user_id, message_id):
                pass
            elif not kind_allowed(conn, self.scope, kind):
                self.show_buy(conn, settings, token, chat_id, lang,
                              user_id, message_id)
            else:
                page = int(parts[3]) if len(parts) > 3 and \
                    parts[3].isdigit() else 0
                renew_user = renew_reseller = ""
                if len(parts) > 3:
                    _state, _data = self.get_session(conn, user_id)
                    if _state == "choosing_renew_offer":
                        renew_user = _data.get("renew_user_id", "")
                        renew_reseller = _data.get(
                            "renew_reseller_id", "")
                self.show_offers(conn, settings, token, chat_id,
                                 lang, kind, message_id,
                                 renew_user_id=renew_user,
                                 renew_reseller_id=renew_reseller,
                                 user_id=user_id, page=page)
        elif action == "offer" and len(parts) > 2:
            offer = get_offer(conn, parts[2])
            renew_user = renew_reseller = ""
            if len(parts) > 4 and parts[3] == "u":
                renew_user = parts[4]
            elif len(parts) > 4 and parts[3] == "r":
                renew_reseller = parts[4]
            else:
                _state, _data = self.get_session(conn, user_id)
                if _state == "choosing_renew_offer":
                    renew_user = _data.get("renew_user_id", "")
                    renew_reseller = _data.get(
                        "renew_reseller_id", "")
            if not offer_sellable(
                    conn, self.scope, offer,
                    telegram_user_id=user_id,
                    renew_reseller_id=renew_reseller,
                    now=self.app.now()):
                self.present(token, chat_id, esc(
                    "این پلن دیگر فعال نیست." if lang == "fa" else
                    "This plan is no longer available."),
                    kb([btn(tr(lang, "menu"), "ds:menu")]),
                    message_id)
            else:
                if offer["kind"] == "reseller" and \
                        not renew_reseller:
                    _mine = self._my_panel(conn, user_id)
                    if _mine is not None:
                        renew_reseller = _mine["id"]
                self.show_payment(conn, settings, token, chat_id,
                                  lang, offer, renew_user,
                                  renew_reseller, message_id, user_id=user_id)
                conn.commit()
        elif action == "paneltrial":
            if self.join_gate(conn, settings, token, chat_id, lang,
                              user_id, message_id):
                self.claim_panel_trial(conn, settings, token,
                                       chat_id, lang, user)
        elif action == "resetpw" and len(parts) > 2:
            self.reset_panel_password(
                conn, settings, token, chat_id, lang, user_id,
                parts[2])
        elif action == "trial":
            if not feature_on(settings, "trial"):
                self.show_menu(conn, settings, token, chat_id, lang,
                               user_id, message_id)
            elif self.join_gate(conn, settings, token, chat_id, lang,
                              user_id, message_id):
                self.claim_trial(conn, settings, token, chat_id,
                                 lang, user)
        elif action == "mysubs":
            self.show_my_subs(conn, settings, token, chat_id, lang,
                              user_id, message_id)
        elif action == "mypanels":
            self.show_my_subs(conn, settings, token, chat_id, lang,
                              user_id, message_id, view="panels")
        elif action == "mysubslist":
            self.show_my_subs(conn, settings, token, chat_id, lang,
                              user_id, message_id, view="subs")
        elif action == "renew":
            if len(parts) > 3 and parts[2] == "u" and \
                    kind_allowed(conn, self.scope, "dns"):
                self.show_offers(conn, settings, token, chat_id,
                                 lang, "dns", message_id,
                                 renew_user_id=parts[3], user_id=user_id)
            elif len(parts) > 3 and parts[2] == "r" and \
                    kind_allowed(conn, self.scope, "reseller"):
                _panel = self._my_panel(conn, user_id)
                _w = master.get_reseller_wallet(
                    conn, _panel["id"]) if _panel else None
                if _w is not None and \
                        _w["billing_mode"] == "manual":
                    self.show_offers(
                        conn, settings, token, chat_id, lang,
                        "reseller", message_id,
                        renew_reseller_id=_panel["id"],
                        user_id=user_id)
                else:
                    self.start_panel_charge(
                        conn, settings, token, chat_id, lang,
                        user_id, message_id)
            else:
                self.show_my_subs(conn, settings, token, chat_id,
                                  lang, user_id, message_id)
        elif action == "orders":
            self.show_orders(conn, settings, token, chat_id, lang,
                             user_id, message_id)
        elif action == "resend" and len(parts) > 2:
            order = get_order(conn, parts[2])
            if order is not None and \
                    not payment_method_enabled(settings, "card"):
                self.present(token, chat_id, esc(
                    method_disabled_text(lang)
                    if payment_methods(settings) else
                    no_payment_text(lang)),
                    kb([btn(tr(lang, "support"), "ds:support")],
                       [btn(tr(lang, "menu"), "ds:menu")]),
                    message_id)
            elif order is None or order["owner"] != self.scope or \
                    str(order["telegram_user_id"]) != str(user_id) \
                    or order["status"] != "rejected":
                self.present(token, chat_id, esc(
                    "این سفارش قابل ارسال مجدد نیست."
                    if lang == "fa" else
                    "This order cannot be resubmitted."),
                    kb([btn(tr(lang, "orders"), "ds:orders")]),
                    message_id)
            else:
                self.set_session(conn, user_id, "awaiting_resend",
                                 {"order_id": order["id"]})
                conn.commit()
                split_line = order_split_text(order, lang)
                self.present(token, chat_id, esc(
                    ("رسید جدید سفارش %s را بفرستید.%s" % (
                        order_code(order["id"]),
                        ("\n" + split_line +
                         "\nسهم کیف پول دوباره از موجودی شما کم "
                         "می‌شود.") if split_line else "")
                     if lang == "fa" else
                     "Send the new receipt for order %s.%s" % (
                         order_code(order["id"]),
                         ("\n" + split_line) if split_line
                         else ""))),
                    kb([btn(tr(lang, "cancel"), "ds:cancel")]),
                    message_id)
        elif action == "sub" and len(parts) > 2:
            self.show_sub_details(conn, settings, token, chat_id,
                                  lang, user_id, parts[2],
                                  message_id)
        elif action in ("redeliver", "resetip", "resetipok",
                        "autorenew") and len(parts) > 2:
            _u = master.get_node_user(conn, parts[2])
            _owner = "" if self.scope == MAIN else self.scope
            if _u is None or str(_u["telegram_user_id"] or "") != \
                    str(user_id) or \
                    (_u["reseller_id"] or "") != _owner:
                self.show_my_subs(conn, settings, token, chat_id,
                                  lang, user_id, message_id)
            elif action == "redeliver":
                self.send(
                    token, chat_id, dns_delivery_text(
                        self.app, conn, _u, self.scope, lang),
                    kb([btn(tr(lang, "menu"), "ds:menu")]),
                    effect_id=self._effect(settings,
                                           "delivery_dns"))
                conn.commit()
            elif action == "resetip":
                # Destructive: confirm first, showing what
                # will be removed.
                ips = [i for i in (_u["registered_ip"] or "")
                       .split(",") if i]
                self.present(token, chat_id, esc(
                    ("🧹 همهٔ IPهای ثبت‌شدهٔ این اشتراک پاک شود؟"
                     + ("\n" + "، ".join(ips) if ips else
                        "\nفعلاً IP ثبت‌شده‌ای نیست."))
                    if lang == "fa" else
                    ("🧹 Clear all registered IPs for this "
                     "subscription?"
                     + ("\n" + ", ".join(ips) if ips else
                        "\nNo IP is currently registered."))),
                    kb([btn("✅ بله، پاک کن" if lang == "fa"
                            else "✅ Yes, clear",
                            "ds:resetipok:" + _u["id"])],
                       [btn(tr(lang, "cancel"),
                            "ds:sub:" + _u["id"])]),
                    message_id)
            elif action == "resetipok":
                conn.execute(
                    "UPDATE node_users SET registered_ip='',"
                    "updated_at=? WHERE id=?",
                    (self.app.now(), _u["id"]))
                _node = master.get_logical_node(conn, _u["node_id"])
                if _node:
                    master.bump_gateway_config(
                        conn, _node["gateway_id"], self.app.now())
                conn.commit()
                self.present(token, chat_id, esc(
                    "✅ IP ثبت‌شده پاک شد؛ از لینک اشتراک دوباره "
                    "ثبت کنید." if lang == "fa" else
                    "✅ Registered IPs cleared; register again "
                    "from the subscription link."),
                    kb([btn(tr(lang, "menu"), "ds:menu")]),
                    message_id)
            else:
                # Enabling records today's price as the
                # buyer-confirmed ceiling; a later price rise
                # stops auto-renew instead of charging more
                # than agreed.
                try:
                    set_auto_renew(
                        conn, _u,
                        not bool(_u["auto_renew"])
                        if "auto_renew" in _u.keys() else True,
                        self.app.now())
                except ProvisionError as exc:
                    conn.rollback()
                    self.present(token, chat_id, esc(
                        buyer_error_text(exc, lang)),
                        kb([btn(tr(lang, "back"),
                                "ds:sub:" + _u["id"])]),
                        message_id)
                    return True
                conn.commit()
                self.show_sub_details(
                    conn, settings, token, chat_id, lang, user_id,
                    _u["id"], message_id)
        elif action == "gift":
            if not feature_on(settings, "wallet"):
                self.show_menu(conn, settings, token, chat_id, lang,
                               user_id, message_id)
                return True
            self.set_session(conn, user_id, "awaiting_gift_code",
                             {})
            conn.commit()
            self.present(token, chat_id, esc(
                "کد هدیه را بفرستید." if lang == "fa"
                else "Send your gift code."),
                kb([btn(tr(lang, "cancel"), "ds:cancel")]),
                message_id)
        elif action == "wallet":
            self.show_wallet(conn, settings, token, chat_id, lang,
                             user_id, message_id)
        elif action == "referral":
            self.show_referral(conn, settings, token, chat_id,
                               lang, user_id, message_id)
        elif action == "charge" and len(parts) > 2:
            cfg = settings.get("config") or {}
            if not feature_on(settings, "wallet") or \
                    not payment_methods(settings, "wallet"):
                self.present(token, chat_id, esc(
                    no_payment_text(lang)),
                    kb([btn(tr(lang, "menu"), "ds:menu")]),
                    message_id)
            elif parts[2] == "custom":
                self.set_session(conn, user_id,
                                 "awaiting_charge_amount", {})
                conn.commit()
                self.present(
                    token, chat_id, esc(
                        "مبلغ شارژ را به تومان بفرستید."
                        if lang == "fa" else
                        "Send the charge amount in Toman."),
                    kb([btn(tr(lang, "cancel"), "ds:cancel")]),
                    message_id,
                    effect_id=self._effect(settings, "charge"))
            elif parts[2].isdigit() and \
                    int(cfg.get("min_charge") or 1000) <= \
                    int(parts[2]) <= \
                    int(cfg.get("max_charge") or 100000000):
                self.set_session(conn, user_id, "choosing_payment", {
                    "kind": "wallet", "amount": int(parts[2]),
                    "offer_id": "", "renew_user_id": "",
                    "renew_reseller_id": "", "discount_code": "",
                    "discount_off": 0})
                conn.commit()
                self.show_payment_methods(
                    conn, settings, token, chat_id, lang, user_id,
                    message_id)
            else:
                self.show_wallet(conn, settings, token, chat_id,
                                 lang, user_id, message_id)
        elif action == "discount":
            data = self._pay_session(conn, user_id)
            if data is None:
                self.show_menu(conn, settings, token, chat_id,
                               lang, user_id, message_id)
            else:
                self.set_session(conn, user_id,
                                 "awaiting_discount", data)
                conn.commit()
                self.present(token, chat_id, esc(
                    "کد تخفیف را بفرستید." if lang == "fa"
                    else "Send your discount code."),
                    kb([btn(tr(lang, "cancel"), "ds:cancel")]),
                    message_id)
        elif action == "pay" and len(parts) > 2:
            if parts[2] == "card":
                self.show_card_payment(
                    conn, settings, token, chat_id, lang, user_id,
                    message_id)
            elif parts[2] == "splitcard":
                self.show_card_payment(
                    conn, settings, token, chat_id, lang, user_id,
                    message_id, split=True)
            elif parts[2] == "wallet":
                self.pay_from_wallet(
                    conn, settings, token, chat_id, lang, user,
                    message_id)
            elif parts[2] == "gw" and len(parts) > 3:
                self.pay_via_gateway(
                    conn, settings, token, chat_id, lang, user,
                    parts[3], message_id)
            elif parts[2] == "splitgw" and len(parts) > 3:
                self.pay_via_gateway(
                    conn, settings, token, chat_id, lang, user,
                    parts[3], message_id, split=True)
            else:
                self.show_payment_methods(
                    conn, settings, token, chat_id, lang, user_id,
                    message_id)
        elif action == "education":
            self.show_education(
                conn, settings, token, chat_id, lang, user_id,
                message_id,
                section=parts[2] if len(parts) > 2 else "dns")
        elif action == "edu" and len(parts) > 2:
            # ds:edu:<section>:<index>; legacy ds:edu:<index>
            # from old chat history still opens the DNS guide.
            if parts[2].isdigit():
                self.show_education(
                    conn, settings, token, chat_id, lang,
                    user_id, message_id, int(parts[2]))
            elif len(parts) > 3 and parts[3].isdigit():
                self.show_education(
                    conn, settings, token, chat_id, lang,
                    user_id, message_id, int(parts[3]),
                    section=parts[2])
            else:
                self.show_education(
                    conn, settings, token, chat_id, lang,
                    user_id, message_id, section=parts[2])
        elif action == "transfer":
            if not feature_on(settings, "wallet"):
                self.show_menu(conn, settings, token, chat_id,
                               lang, user_id, message_id)
            else:
                self.set_session(conn, user_id,
                                 "awaiting_transfer", {})
                conn.commit()
                self.present(token, chat_id, esc(
                    ("🔁 انتقال موجودی\nشناسه عددی گیرنده و مبلغ "
                     "را بفرستید، مثل:\n123456789 50000\nگیرنده "
                     "باید قبلاً همین ربات را استارت کرده باشد.")
                    if lang == "fa" else
                    ("🔁 Transfer balance\nSend the recipient's "
                     "numeric ID and amount, e.g.:\n"
                     "123456789 50000\nThe recipient must have "
                     "started this bot first.")),
                    kb([btn(tr(lang, "cancel"), "ds:cancel")]),
                    message_id)
        elif action == "transferok":
            if not feature_on(settings, "wallet"):
                self.show_menu(conn, settings, token, chat_id, lang,
                               user_id, message_id)
                return True
            # Claim first: a double-tap on confirm must move
            # the money exactly once.
            data = self.claim_session(
                conn, user_id, "awaiting_transfer_confirm")
            if data is None:
                conn.rollback()
                self.show_wallet(conn, settings, token, chat_id,
                                 lang, user_id, message_id)
            else:
                try:
                    transfer_wallet(
                        conn, self.scope, user_id,
                        data.get("to_id"), data.get("amount"),
                        now=self.app.now())
                    conn.commit()
                    self.present(token, chat_id, esc(
                        "✅ انتقال انجام شد." if lang == "fa"
                        else "✅ Transfer completed."),
                        kb([btn(tr(lang, "wallet"), "ds:wallet")],
                           [btn(tr(lang, "menu"), "ds:menu")]),
                        message_id)
                except ProvisionError as exc:
                    # A debit whose credit failed must not be
                    # committed by the webhook's final commit.
                    conn.rollback()
                    self.present(
                        token, chat_id,
                        esc(buyer_error_text(exc, lang)),
                        kb([btn(tr(lang, "wallet"),
                                         "ds:wallet")]),
                                 message_id)
        elif action == "mytickets":
            if not feature_on(settings, "support") or \
                    not feature_on(settings, "tickets"):
                self.show_menu(conn, settings, token, chat_id, lang,
                               user_id, message_id)
                return True
            rows_data = conn.execute(
                "SELECT * FROM sales_tickets WHERE scope=? AND "
                "telegram_user_id=? ORDER BY created_at DESC "
                "LIMIT 10", (self.scope, str(user_id))).fetchall()
            lines = ["🎫 تیکت‌های من" if lang == "fa" else "🎫 My tickets"]
            for t in rows_data:
                status_text = ticket_status_text(
                    t["status"], lang)
                reply = (t["reply_text"] or "")[:500] \
                    if "reply_text" in t.keys() else ""
                lines.append("%s [%s] %s · %s%s" % (
                    "🟢" if t["status"] == "open" else "✅",
                    department_label(
                        t["department"] if "department" in t.keys()
                        and t["department"] else "پشتیبانی", lang),
                    (t["text"] or "")[:80], status_text,
                    ("\n💬 " + reply) if reply else ""))
            if not rows_data:
                lines.append("تیکتی ندارید." if lang == "fa" else "You have no tickets.")
            self.present(token, chat_id, esc("\n".join(lines)),
                         kb([btn(tr(lang, "support"), "ds:support")],
                            [btn(tr(lang, "menu"), "ds:menu")]),
                         message_id,
                         effect_id=self._effect(settings,
                                                "ticket"))
        elif action == "faq":
            # No 3500-char truncation: FAQ is stored up to
            # 8000 chars and present()/chunking delivers the
            # whole text across messages, buttons on the last.
            _section = self.menu_section(
                conn, parts[2] if len(parts) > 2 else "dns")
            _suffix = "" if _section == "dns" else ":panel"
            self.send_section_banner(settings, token, chat_id, "faq")
            self.present(
                token, chat_id,
                esc(faq_text(
                    settings, lang, _section,
                    no_password=master.ip_register_no_password(
                        conn))),
                kb([btn("⬅️ آموزش استفاده"
                        if lang == "fa" else "⬅️ How to use",
                        "ds:education" + _suffix)],
                   [btn(tr(lang, "menu"),
                        "ds:section:panel" if _section == "panel"
                        else "ds:menu")]),
                message_id,
                effect_id=self._effect(settings, "faq"))
        elif action == "support":
            _section = self.menu_section(
                conn, parts[2] if len(parts) > 2
                and not parts[2].isdigit() else "dns")
            if not feature_on(settings, "support") or \
                    not feature_on(settings, "tickets"):
                self.show_support_departments(
                    conn, settings, token, chat_id, lang, user_id,
                    message_id, section=_section)
            elif len(parts) > 2 and parts[2].isdigit():
                cfg = settings.get("config") or {}
                deps = cfg.get("ticket_departments") or ["فروش"]
                idx = int(parts[2])
                department = deps[idx] if idx < len(deps) else ""
                _state, _data = self.get_session(conn, user_id)
                _section = self.menu_section(
                    conn, (_data or {}).get("section") or "dns")
                self.set_session(conn, user_id, "awaiting_support",
                                 {"department": department,
                                  "section": _section})
                conn.commit()
                self.present(token, chat_id, esc(
                    ("🎫 تیکت [%s]\nپیام پشتیبانی را همین‌جا "
                     "بفرستید (متن یا عکس)؛ پاسخ در همین ربات "
                     "می‌آید." % department_label(department, lang))
                    if lang == "fa" else
                    ("🎫 Ticket [%s]\nSend your support message "
                     "here (text or photo); the reply will arrive "
                     "in this bot."
                     % department_label(department, lang))),
                    kb([btn(tr(lang, "cancel"), "ds:cancel")]),
                    message_id,
                    effect_id=self._effect(settings, "ticket"))
            else:
                self.show_support_departments(
                    conn, settings, token, chat_id, lang, user_id,
                    message_id, section=_section)
        elif action == "rules":
            if not feature_on(settings, "rules"):
                self.show_menu(conn, settings, token, chat_id, lang,
                               user_id, message_id)
                return True
            self.send_section_banner(settings, token, chat_id,
                                     "rules")
            self.present(token, chat_id,
                         esc(rules_text(settings, lang)),
                         kb([btn(tr(lang, "menu"), "ds:menu")]),
                         message_id)
        elif action == "adm":
            if not self.is_admin(settings, user_id, conn):
                self.present(token, chat_id, esc(
                    "دسترسی مدیریت ندارید." if lang == "fa" else
                    "No admin access."),
                    kb([btn(tr(lang, "menu"), "ds:menu")]),
                    message_id)
                return True
            sub = parts[2] if len(parts) > 2 else ""
            if sub == "mode" and len(parts) > 3 and \
                    self.scope == MAIN and \
                    self.is_primary(settings, user_id) and \
                    parts[3] in SELL_MODES:
                master.set_setting(conn, "dns_sales_sell_mode",
                                   parts[3])
                self._log(conn, user_id, "sell_mode", parts[3])
                conn.commit()
                settings = settings_for(self.app, conn, self.scope)
                self.show_admin(conn, settings, token, chat_id,
                                lang, message_id)
            elif sub == "pause" and len(parts) > 3 and \
                    self.is_primary(settings, user_id):
                if parts[3] == "dns":
                    if self.scope == MAIN:
                        cur = master.get_setting(
                            conn, "dns_sales_pause_dns", "0")
                        master.set_setting(
                            conn, "dns_sales_pause_dns",
                            "0" if cur == "1" else "1")
                    else:
                        conn.execute(
                            "UPDATE resellers SET bot_pause_dns="
                            "1-bot_pause_dns WHERE id=?",
                            (self.scope,))
                elif parts[3] == "panel" and self.scope == MAIN:
                    cur = master.get_setting(
                        conn, "dns_sales_pause_panel", "0")
                    master.set_setting(
                        conn, "dns_sales_pause_panel",
                        "0" if cur == "1" else "1")
                conn.commit()
                settings = settings_for(self.app, conn, self.scope)
                self.show_admin(conn, settings, token, chat_id,
                                lang, message_id)
            elif sub == "bcast" and not self.is_primary(
                    settings, user_id):
                self.present(token, chat_id, esc(
                    "فقط ادمین اصلی می‌تواند پیام همگانی بفرستد."),
                    kb([btn(tr(lang, "back"), "ds:adm")]),
                    message_id)
            elif sub == "bcast" and len(parts) > 3 and \
                    parts[3] in ("dns", "panel", "all") and \
                    not (parts[3] == "panel" and
                         self.scope != MAIN):
                self.set_session(conn, user_id,
                                 "awaiting_broadcast",
                                 {"audience": parts[3]})
                conn.commit()
                self.present(token, chat_id, esc(
                    "متن پیام همگانی را بفرستید."),
                    kb([btn(tr(lang, "cancel"), "ds:cancel")]),
                    message_id)
            elif sub == "bcast":
                rows = [[btn("👥 خریدارهای اشتراک",
                             "ds:adm:bcast:dns")],
                        [btn("🌐 همه کاربران ربات",
                             "ds:adm:bcast:all")]]
                if self.scope == MAIN:
                    rows.append([btn("👑 نماینده‌ها",
                                     "ds:adm:bcast:panel")])
                rows.append([btn(tr(lang, "back"), "ds:adm")])
                self.present(token, chat_id, esc(
                    "پیام همگانی به چه کسانی ارسال شود؟"),
                    kb(*rows), message_id)
            elif sub == "pending":
                self.show_admin_pending(conn, settings, token,
                                        chat_id, lang, message_id)
            elif sub == "ok" and len(parts) > 3:
                self.admin_decide(conn, settings, token, chat_id,
                                  lang, user_id, parts[3], True,
                                  message_id)
            elif sub == "okc" and len(parts) > 3:
                self.admin_decide(conn, settings, token, chat_id,
                                  lang, user_id, parts[3], True,
                                  message_id, confirm=True)
            elif sub == "no" and len(parts) > 3:
                self.admin_decide(conn, settings, token, chat_id,
                                  lang, user_id, parts[3], False,
                                  message_id)
            elif sub == "reply" and len(parts) > 3:
                self.set_session(conn, user_id,
                                 "awaiting_admin_reply",
                                 {"target_user_id": parts[3],
                                  "ticket_id": parts[4]
                                  if len(parts) > 4 else ""})
                conn.commit()
                self.present(token, chat_id, esc(
                    "پاسخ پشتیبانی را بفرستید."),
                    kb([btn(tr(lang, "cancel"), "ds:cancel")]),
                    message_id)
            elif sub == "rej" and len(parts) > 4:
                self.admin_reject(conn, settings, token, chat_id,
                                  lang, user_id, parts[3], parts[4],
                                  message_id)
            elif sub == "":
                self.show_admin(conn, settings, token, chat_id,
                                lang, message_id)
            else:
                self.admin_callback(conn, settings, token, chat_id,
                                    lang, user, parts, message_id)
        else:
            self.show_menu(conn, settings, token, chat_id, lang,
                           user_id, message_id)
        conn.commit()
        return True



def send_daily_report(app, conn, scope, transport=None, force=False):
    """Daily sales report to every admin of one bot scope."""
    settings = settings_for(app, conn, scope)
    if not settings or not settings.get("token"):
        return 0
    if not force and not (settings.get("config") or {}).get(
            "daily_report", True):
        return 0
    targets = admin_ids(conn, settings)
    if not targets:
        return 0
    now = app.now()
    today = period_stats(
        conn, scope, tehran_period_bounds(now)["today"])
    week = period_stats(conn, scope, now - 7 * 86400)
    stats = owner_stats(conn, scope)
    lines = ["📊 گزارش روزانه فروش",
             "امروز (%s): %d سفارش · %d تأیید · %s" % (
                 fmt_jalali_date(now),
                 today["orders"], today["approved"],
                 fmt_price(today["revenue"])),
             "۷ روز: %d سفارش · %s" % (
                 week["orders"], fmt_price(week["revenue"])),
             "اشتراک: %d · %s" % (
                 stats["dns"]["approved"],
                 fmt_price(stats["dns"]["revenue"]))]
    if scope == MAIN:
        lines.append("پنل: %d · %s" % (
            stats["panel"]["approved"],
            fmt_price(stats["panel"]["revenue"])))
        gateways = conn.execute(
            "SELECT * FROM gateways WHERE enabled=1 AND "
            "approval_status='approved' AND owner_reseller_id=''"
        ).fetchall()
        online = sum(1 for g in gateways
                     if master.gateway_serving(conn, g, now))
        word = "سرورها" if len(gateways) != 1 else "سرور"
        lines.append("%s: %s (%d از %d)" % (
            word, "آنلاین" if online else "آفلاین", online,
            len(gateways)))
        cap = master.get_int_setting(
            conn, "dns_sales_panel_sales_cap", 0, 0, 1000000)
        if cap:
            count = conn.execute(
                "SELECT COUNT(*) AS c FROM resellers "
                "WHERE enabled=1").fetchone()["c"]
            lines.append("سقف فروش پنل: %d از %d" % (count, cap))
    lines.append("سفارش در انتظار: %d" % stats["pending"])
    bot = DnsSalesBot(app, scope, transport=transport
                      or app.telegram_transport())
    return bot.notify_admins(conn, settings, settings["token"],
                             esc("\n".join(lines)))


def process_daily_report(app, conn, transport=None):
    """Once per Tehran/Jalali day per bot scope."""
    now = app.now()
    day = fmt_jalali_date(now, "en").replace("/", "-")
    sent = 0
    scopes = [MAIN] + [r[0] for r in conn.execute(
        "SELECT id FROM resellers WHERE bot_enabled=1").fetchall()]
    for scope in scopes:
        key = "dns_sales_daily_report_day" if scope == MAIN else \
            "dns_sales_daily_report_day:" + scope
        if master.get_setting(conn, key, "") == day:
            continue
        # Claim the day and commit BEFORE sending, so the
        # Telegram calls never run inside a write transaction
        # (and a concurrent run cannot double-send); a zero
        # delivery releases the claim for a later retry.
        master.set_setting(conn, key, day)
        conn.commit()
        if send_daily_report(app, conn, scope,
                             transport=transport):
            sent += 1
        else:
            master.set_setting(conn, key, "")
            conn.commit()
    return sent


def check_panel_cap_alert(app, conn, transport=None):
    """Warn main admins once when few panel slots remain / full.

    Plain counts, no percent: the admin sets how many remaining
    slots trigger the warning (0 = only when full)."""
    count, cap, remaining = panel_cap_state(conn)
    if not cap:
        return 0
    settings = main_settings(app, conn)
    warn_at = int((settings.get("config") or {}).get(
        "cap_alert_remaining", 5))
    if remaining > warn_at:
        return 0
    key = "%d:%d:%d" % (cap, warn_at, remaining)
    if master.get_setting(conn, "dns_sales_cap_alert_key", "") == key:
        return 0
    if not settings.get("token"):
        return 0
    bot = DnsSalesBot(app, MAIN, transport=transport
                      or app.telegram_transport())
    if remaining == 0:
        text = ("🚧 سقف فروش پنل پر شد: %d پنل فعال از سقف %d؛ "
                "پنل تازه ساخته نمی‌شود." % (count, cap))
    else:
        text = ("🚧 فقط %d جای خالی برای پنل تازه مانده است "
                "(%d پنل فعال از سقف %d)." % (remaining, count, cap))
    # Claim + commit before the Telegram send (no write lock
    # held across the network); release on zero delivery.
    master.set_setting(conn, "dns_sales_cap_alert_key", key)
    log_admin(conn, MAIN, "system", "panel_cap_alert", text,
              now=app.now())
    conn.commit()
    sent = bot.notify_admins(conn, settings, settings["token"],
                             esc(text))
    if not sent:
        master.set_setting(conn, "dns_sales_cap_alert_key", "")
        conn.commit()
    return sent


def _ensure_broadcast_claims(conn):
    conn.execute(
        "CREATE TABLE IF NOT EXISTS sales_broadcast_claims("
        "id TEXT PRIMARY KEY,claimed_at INTEGER NOT NULL DEFAULT 0,"
        "attempts INTEGER NOT NULL DEFAULT 0,"
        "last_error TEXT NOT NULL DEFAULT '',"
        "lease_until INTEGER NOT NULL DEFAULT 0,"
        "cursor_id TEXT NOT NULL DEFAULT '',"
        "partial_sent INTEGER NOT NULL DEFAULT 0)")
    cols = {row[1] for row in conn.execute(
        "PRAGMA table_info(sales_broadcast_claims)").fetchall()}
    for name, definition in (
            ("lease_until", "INTEGER NOT NULL DEFAULT 0"),
            ("cursor_id", "TEXT NOT NULL DEFAULT ''"),
            ("partial_sent", "INTEGER NOT NULL DEFAULT 0")):
        if cols and name not in cols:
            conn.execute(
                "ALTER TABLE sales_broadcast_claims ADD COLUMN "
                "%s %s" % (name, definition))


def _broadcast_recipient_estimate(conn, scope, audience):
    """Rough recipient count, for sizing the claim lease."""
    try:
        if audience == "panel":
            row = conn.execute(
                "SELECT COUNT(DISTINCT telegram_user_id) AS c "
                "FROM resellers WHERE telegram_user_id<>'' "
                "AND enabled=1").fetchone()
        elif audience == "all":
            row = conn.execute(
                "SELECT COUNT(*) AS c FROM sales_bot_users "
                "WHERE scope=? AND blocked=0", (scope,)).fetchone()
        else:
            row = conn.execute(
                "SELECT COUNT(DISTINCT telegram_user_id) AS c "
                "FROM sales_orders WHERE owner=? AND kind='dns' "
                "AND status='approved'", (scope,)).fetchone()
        return int(row[0] or 0)
    except Exception:
        return 0


def _broadcast_lease_seconds(recipients):
    """Claim lease proportional to audience size: at the
    paced send rate a big broadcast legitimately takes far
    longer than the old fixed 900s, after which a second
    worker reclaimed and re-sent to everyone."""
    return max(900, min(6 * 3600, 300 + int(recipients) // 5))


def _broadcast_budget_seconds(app):
    try:
        return max(0.0, float(app.cfg.get(
            "broadcast_budget_seconds", 20)))
    except (TypeError, ValueError):
        return 20.0


# Round 78: pending scheduled broadcasts per scope are capped,
# matching the server panel (maxPendingScheduled). Without it the
# table (and every list rendering it) grew without bound, and a
# message past the old LIMIT 10 was invisible and uncancellable.
MAX_PENDING_SCHEDULED = 100


def pending_scheduled_count(conn, scope):
    row = conn.execute(
        "SELECT COUNT(*) AS c FROM sales_scheduled_broadcasts "
        "WHERE scope=? AND sent_at IS NULL", (scope,)).fetchone()
    return int(row[0] or 0) if row else 0


def cancel_scheduled_broadcast(conn, scope, broadcast_id, now=None):
    """Cancel unless a fresh claim is already sending it.

    Round 78: returns {"status": ..., "sent": n} instead of a
    bare bool the callers ignored (they reported "cancelled"
    even while a send was in flight). Statuses: cancelled
    (nothing sent), partial (sent>0 already delivered, the rest
    cancelled), sending (fresh claim, NOT cancelled),
    already_sent, not_found.
    """
    now = int(now or time.time())
    _ensure_broadcast_claims(conn)

    def classify():
        row = conn.execute(
            "SELECT sent_at,sent_count FROM "
            "sales_scheduled_broadcasts WHERE id=? AND scope=?",
            (broadcast_id, scope)).fetchone()
        if row is None:
            return {"status": "not_found", "sent": 0}
        claim = conn.execute(
            "SELECT claimed_at,lease_until,partial_sent FROM "
            "sales_broadcast_claims WHERE id=?",
            (broadcast_id,)).fetchone()
        sent = int(row[1] or 0)
        if claim is not None:
            sent = max(sent, int(claim[2] or 0))
        if row[0] is not None:
            return {"status": "already_sent", "sent": sent}
        if claim is not None:
            lease = int(claim[1] or 0) or int(claim[0] or 0) + 900
            if lease > now:
                return {"status": "sending", "sent": sent}
        return {"status": "pending", "sent": sent}

    state = classify()
    if state["status"] != "pending":
        return state
    cur = conn.execute(
        "DELETE FROM sales_scheduled_broadcasts WHERE id=? AND "
        "scope=? AND sent_at IS NULL AND NOT EXISTS (SELECT 1 FROM "
        "sales_broadcast_claims c WHERE c.id="
        "sales_scheduled_broadcasts.id AND "
        "COALESCE(NULLIF(c.lease_until,0),c.claimed_at+900)>?)",
        (broadcast_id, scope, now))
    if not cur.rowcount:
        # Lost a race with the sender: report the real state.
        state = classify()
        if state["status"] == "pending":
            state = {"status": "sending", "sent": state["sent"]}
        return state
    conn.execute(
        "DELETE FROM sales_broadcast_claims WHERE id=?",
        (broadcast_id,))
    return {"status": "partial" if state["sent"] else "cancelled",
            "sent": state["sent"]}


def broadcast_cancel_message(result):
    """(ok, fa message) for a cancel_scheduled_broadcast result."""
    status = (result or {}).get("status")
    sent = int((result or {}).get("sent") or 0)
    if status == "cancelled":
        return True, "🗑 پیام زمان‌بندی‌شده لغو شد."
    if status == "partial":
        return True, (
            "🗑 پیام زمان‌بندی‌شده لغو شد؛ ولی تا حالا به %d نفر "
            "ارسال شده بود و آن‌ها پیام را گرفته‌اند." % sent)
    if status == "sending":
        return False, (
            "⏳ این پیام همین حالا در حال ارسال است و لغو نشد"
            + ("؛ تا حالا به %d نفر رسیده است." % sent
               if sent else "."))
    if status == "already_sent":
        return False, (
            "این پیام قبلاً ارسال شده است (%d نفر) و قابل لغو "
            "نیست." % sent)
    return False, "پیام زمان‌بندی‌شده پیدا نشد؛ شاید قبلاً لغو شده است."


def process_scheduled_broadcasts(app, conn, transport=None):
    """Send due scheduled broadcasts (opportunistic, no cron).

    Host/server parity: a broadcast is marked sent only after at
    least one real delivery; zero deliveries (or an error) moves it
    one hour later instead of dropping it.  An atomic claim stops
    concurrent periodic runs sending the same broadcast twice, and
    one failing row never blocks the rest of the queue.
    """
    now = app.now()
    _ensure_broadcast_claims(conn)
    if cleanup_orphan_reseller_scopes(conn):
        conn.commit()
    conn.execute(
        "DELETE FROM sales_broadcast_claims WHERE id NOT IN "
        "(SELECT id FROM sales_scheduled_broadcasts)")
    conn.commit()
    sent_total = 0
    # One periodic run gets a bounded time budget for ALL due
    # broadcasts; unfinished ones persist their cursor and are
    # re-queued for the next run instead of holding periodic.
    deadline = time.monotonic() + _broadcast_budget_seconds(app)
    rows = conn.execute(
        "SELECT b.* FROM sales_scheduled_broadcasts b LEFT JOIN "
        "sales_broadcast_claims c ON c.id=b.id WHERE "
        "b.sent_at IS NULL AND b.send_at<=? AND "
        "COALESCE(NULLIF(c.lease_until,0),"
        "COALESCE(c.claimed_at,0)+900)<=? "
        "ORDER BY b.send_at,b.id "
        "LIMIT 20", (now, now)).fetchall()
    for row in rows:
        if time.monotonic() >= deadline:
            break
        lease_until = now + _broadcast_lease_seconds(
            _broadcast_recipient_estimate(
                conn, row["scope"], row["audience"]))
        cur = conn.execute(
            "INSERT INTO sales_broadcast_claims(id,claimed_at,"
            "attempts,last_error,lease_until) VALUES(?,?,1,'',?) "
            "ON CONFLICT(id) DO UPDATE SET "
            "claimed_at=excluded.claimed_at,"
            "lease_until=excluded.lease_until,"
            "attempts=sales_broadcast_claims.attempts+1 "
            "WHERE COALESCE(NULLIF("
            "sales_broadcast_claims.lease_until,0),"
            "sales_broadcast_claims.claimed_at+900)<=?",
            (row["id"], now, lease_until, now))
        conn.commit()
        if not cur.rowcount:
            continue
        fresh = conn.execute(
            "SELECT * FROM sales_scheduled_broadcasts WHERE id=? "
            "AND sent_at IS NULL", (row["id"],)).fetchone()
        claim = conn.execute(
            "SELECT attempts,cursor_id,partial_sent FROM "
            "sales_broadcast_claims WHERE id=?",
            (row["id"],)).fetchone()
        attempts = int(claim[0] or 1) if claim else 1
        cursor = str(claim[1] or "") if claim else ""
        partial_sent = int(claim[2] or 0) if claim else 0
        if fresh is None:
            conn.execute(
                "DELETE FROM sales_broadcast_claims WHERE id=?",
                (row["id"],))
            conn.commit()
            continue
        error = ""
        done = True
        try:
            sent, cursor, done = broadcast(
                app, conn, fresh["scope"], fresh["audience"],
                fresh["text"], transport=transport,
                deadline=deadline, cursor=cursor)
        except Exception as exc:
            sent = 0
            error = _auto_receipt_error(exc)
        total_sent = partial_sent + sent
        if not done and not error:
            # Budget spent: persist progress, release the claim
            # and re-queue for the next periodic run.
            conn.execute(
                "UPDATE sales_broadcast_claims SET claimed_at=0,"
                "lease_until=0,cursor_id=?,partial_sent=?,"
                "last_error='' WHERE id=?",
                (cursor, total_sent, fresh["id"]))
            conn.execute(
                "UPDATE sales_scheduled_broadcasts SET "
                "send_at=?,sent_count=? WHERE id=? AND "
                "sent_at IS NULL", (now, total_sent, fresh["id"]))
            sent_total += sent
            conn.commit()
            break
        if total_sent > 0:
            sent = total_sent
            conn.execute(
                "UPDATE sales_scheduled_broadcasts SET sent_at=?,"
                "sent_count=? WHERE id=? AND sent_at IS NULL",
                (now, sent, fresh["id"]))
            conn.execute(
                "DELETE FROM sales_broadcast_claims WHERE id=?",
                (fresh["id"],))
            log_admin(conn, fresh["scope"], fresh["created_by"],
                      "broadcast_scheduled_sent", str(sent), now=now)
            sent_total += total_sent - partial_sent
        else:
            retry_at = now + 3600
            conn.execute(
                "UPDATE sales_scheduled_broadcasts SET send_at=?,"
                "sent_count=0 WHERE id=? AND sent_at IS NULL",
                (retry_at, fresh["id"]))
            conn.execute(
                "UPDATE sales_broadcast_claims SET claimed_at=0,"
                "lease_until=0,cursor_id='',partial_sent=0,"
                "last_error=? WHERE id=?",
                (error or "zero deliveries", fresh["id"]))
            log_admin(
                conn, fresh["scope"], fresh["created_by"],
                "broadcast_scheduled_retry",
                "attempt %d next=%s %s" % (
                    attempts, fmt_jalali_ts(retry_at, "en"),
                    error or "zero deliveries"), now=now)
        conn.commit()
    return sent_total


# ---------------------------------------------------------------------------
def handle_banner_image(app, req, conn, scope, section):
    """Public uploaded-banner image (banners are public by design)."""
    if section not in BANNER_SECTIONS and section != "logo":
        return master.json_respond(req, 404, {"status": "not_found"})
    if scope != MAIN and master.get_reseller(conn, scope) is None:
        return master.json_respond(req, 404, {"status": "not_found"})
    settings = settings_for(app, conn, scope)
    if section == "logo":
        cfg = settings.get("config") or {}
        value = (cfg.get("appearance") or {}).get("logo_url") or ""
    else:
        value = section_banner(settings, section)
    match = re.fullmatch(
        r"data:image/(png|jpeg|webp);base64,([A-Za-z0-9+/=]+)",
        value or "")
    if not match:
        return master.json_respond(req, 404, {"status": "not_found"})
    import base64 as _b64
    try:
        raw = _b64.b64decode(match.group(2), validate=True)
    except Exception:
        return master.json_respond(req, 404, {"status": "not_found"})
    return master.respond(
        req, 200, raw,
        content_type="image/" + match.group(1),
        extra_headers=[("Cache-Control", "public, max-age=86400")])


# bot-settings backup / restore (no token, no gateway secrets)
# ---------------------------------------------------------------------------

def export_bot_settings(app, conn, scope):
    settings = settings_for(app, conn, scope) or {}
    offers = [dict(o) for o in list_offers(conn, scope)]
    for offer in offers:
        offer.pop("owner", None)
    discounts = []
    for d in conn.execute(
            "SELECT code,percent,amount,max_uses,used_count,"
            "starts_at,expires_at,enabled FROM sales_discounts "
            "WHERE owner=?", (scope,)).fetchall():
        discounts.append(dict(d))
    gift_codes = []
    try:
        for g in conn.execute(
                "SELECT code,amount,max_uses,used_count,"
                "expires_at,enabled FROM sales_gift_codes "
                "WHERE owner=?", (scope,)).fetchall():
            gift_codes.append(dict(g))
    except Exception:
        gift_codes = []
    payload = {
        "format": "BOT-SETTINGS-1",
        "scope_kind": "main" if scope == MAIN else "reseller",
        "exported_at": app.now(),
        "settings": {
            key: settings.get(key) for key in (
                "card_number", "card_holder", "support", "welcome",
                "rules", "faq", "banner", "trial_days",
                "referral_percent", "pause_dns")},
        "config": bot_config(conn, scope),
        "gateway_enabled": {
            gw_id: bool((entry or {}).get("enabled"))
            for gw_id, entry in
            (settings.get("gateways") or {}).items()},
        "offers": offers,
        "discounts": discounts,
        "gift_codes": gift_codes,
        "admins": extra_admin_ids(conn, scope),
    }
    if scope == MAIN:
        payload["panel_settings"] = {
            key: settings.get(key) for key in (
                "sell_mode", "pause_panel", "panel_trial_days",
                "panel_trial_max_users", "panel_sales_cap",
                "panel_max_users", "panel_min_balance",
                "panel_price_per_user_month", "panel_discount_3m",
                "panel_discount_6m", "panel_discount_12m",
                "panel_qty_threshold", "panel_qty_discount",
                "payg")}
    return payload


def _backup_int(value, default=0, lo=0, hi=10 ** 12):
    if isinstance(value, bool):
        return default
    try:
        return max(lo, min(hi, int(value)))
    except (TypeError, ValueError):
        return default


def _validate_backup(payload):
    """Reject a corrupt backup before anything is written.

    A half-valid file must never partially replace settings,
    plans or codes: types are checked up front and any
    structural problem raises a buyer-safe Persian error with
    the current configuration untouched.
    """
    def bad():
        raise ProvisionError(
            "فایل بکاپ خراب یا ناقص است؛ چیزی تغییر نکرد.")
    if not isinstance(payload, dict):
        bad()
    for key in ("settings", "panel_settings", "config",
                "gateway_enabled"):
        if key in payload and payload[key] is not None and \
                not isinstance(payload[key], dict):
            bad()
    for key in ("offers", "discounts", "gift_codes", "admins"):
        if key in payload and payload[key] is not None and \
                not isinstance(payload[key], list):
            bad()
    for key in ("offers", "discounts", "gift_codes"):
        for item in payload.get(key) or []:
            if not isinstance(item, dict):
                bad()
            for field, value in item.items():
                if field in ("price", "price_per_user_month",
                             "duration_months",
                             "duration_days",
                             "traffic_cap_bytes", "max_users",
                             "max_clients", "sort",
                             "stock_limit", "percent", "amount",
                             "max_uses", "used_count",
                             "starts_at", "expires_at",
                             "enabled") and value is not None:
                    if isinstance(value, bool):
                        continue
                    try:
                        int(value)
                    except (TypeError, ValueError):
                        bad()
    settings = payload.get("settings") or {}
    card = re.sub(r"\D", "", str(settings.get(
        "card_number") or ""))
    if card and not valid_card(card):
        bad()
    banner = str(settings.get("banner") or "")
    if banner and not _banner_value(banner):
        bad()
    config = payload.get("config") or {}
    banners = config.get("section_banners")
    if banners is not None and not isinstance(banners, dict):
        bad()
    if isinstance(banners, dict) and sum(
            len(str(v or "")) for v in banners.values()) > \
            BANNER_TOTAL_MAX:
        bad()


def import_bot_settings(app, conn, scope, payload):
    """Restore a bot-settings backup into one scope.

    Orders, wallets and buyers are untouched. Panel-sale settings
    and reseller-kind offers are stripped when restoring into a
    reseller bot, so a main backup can never enable panel sales
    there. Gateway credentials/token are never in the backup and
    stay as they are; only enabled flags are applied.
    """
    if not isinstance(payload, dict) or payload.get(
            "format") not in ("BOT-SETTINGS-1",
                              "RMD-BOT-SETTINGS-1"):
        raise ProvisionError("فایل بکاپ معتبر نیست")
    _validate_backup(payload)
    bot = DnsSalesBot(app, scope)
    saved = payload.get("settings") or {}
    for key in ("card_number", "card_holder", "support", "welcome",
                "rules", "faq", "banner", "trial_days",
                "referral_percent", "pause_dns"):
        if key in saved:
            value = saved[key]
            if key in ("trial_days", "referral_percent"):
                value = _backup_int(value, 0, 0, 100)
            elif key == "pause_dns":
                value = 1 if value else 0
            else:
                value = str(value or "")[:8000]
            bot._save_seller(conn, key, value)
    if scope == MAIN and isinstance(
            payload.get("panel_settings"), dict):
        panel = payload["panel_settings"]
        mapping = {
            "sell_mode": "sell_mode",
            "pause_panel": "pause_panel",
            "panel_trial_days": "panel_trial_days",
            "panel_trial_max_users": "panel_trial_max_users",
            "panel_sales_cap": "panel_sales_cap",
            "panel_max_users": "panel_max_users",
            "panel_min_balance": "panel_min_balance",
            "panel_price_per_user_month":
                "panel_price_per_user_month",
            "panel_discount_3m": "panel_discount_3m",
            "panel_discount_6m": "panel_discount_6m",
            "panel_discount_12m": "panel_discount_12m",
            "panel_qty_threshold": "panel_qty_threshold",
            "panel_qty_discount": "panel_qty_discount",
        }
        payg = panel.get("payg") or {}
        if isinstance(payg, dict):
            master.bill_all_reseller_wallets(conn, app.now())
            for key, seller_key in (
                    ("display_dns_price",
                     "payg_display_dns_price"),
                    ("fixed_hourly", "payg_fixed_hourly"),
                    ("user_hourly", "payg_user_hourly"),
                    ("min_charge", "payg_min_charge")):
                if key in payg:
                    bot._save_seller(
                        conn, seller_key,
                        _backup_int(payg[key]))
        for key, seller_key in mapping.items():
            if key in panel:
                value = panel[key]
                if key == "sell_mode":
                    value = normalize_sell_mode(value)
                elif isinstance(value, bool):
                    value = 1 if value else 0
                elif key != "sell_mode":
                    value = _backup_int(value)
                bot._save_seller(conn, seller_key, value)
    if isinstance(payload.get("config"), dict):
        save_bot_config(conn, scope, payload["config"],
                        now=app.now())
    # Gateway enabled flags only; credentials preserved.
    settings = settings_for(app, conn, scope) or {}
    config = dict(settings.get("gateways") or {})
    changed = False
    for gw_id, enabled in (payload.get("gateway_enabled")
                           or {}).items():
        if gw_id in config:
            entry = dict(config[gw_id] or {})
            entry["enabled"] = bool(enabled)
            config[gw_id] = entry
            changed = True
    if changed:
        encoded = dump_gateway_config(app, config)
        if scope == MAIN:
            master.set_setting(conn, "dns_sales_gateways_enc",
                               encoded)
        else:
            conn.execute(
                "UPDATE resellers SET bot_gateways_enc=?,"
                "updated_at=? WHERE id=?",
                (encoded, app.now(), scope))
    # Offers + discounts are replaced (confirm step is in the UI).
    conn.execute("DELETE FROM sales_offers WHERE owner=?", (scope,))
    offer_count = 0
    for offer in payload.get("offers") or []:
        if not isinstance(offer, dict):
            continue
        kind = offer.get("kind") or "dns"
        if kind not in ("dns", "reseller"):
            continue
        if kind == "reseller" and scope != MAIN:
            continue
        values, error = parse_offer_form({
            "title_fa": offer.get("title_fa") or "",
            "title_en": offer.get("title_en") or "",
            "plan": "gaming",
            "price": str(offer.get("price") or 0),
            # Monthly manual rate survives the round-trip
            # (export is dict(offer), so it is already there);
            # without it the product silently became fixed.
            "price_per_user_month": str(
                _backup_int(offer.get("price_per_user_month"))),
            "duration_months": str(
                offer.get("duration_months") or 0),
            "duration_days": str(offer.get("duration_days") or 0),
            "traffic_cap_gb": format_gb_value(
                _backup_int(offer.get("traffic_cap_bytes"))),
            "max_users": str(offer.get("max_users") or 0),
            "max_clients": str(offer.get("max_clients") or 1),
            "enabled": "1" if offer.get("enabled") else "",
            "sort": str(offer.get("sort") or 0),
            "stock_limit": str(offer.get("stock_limit") or 0),
            "allowed_plans": "gaming",
            "category": str(offer.get("category") or "")[:40],
            # The exported model must survive the round-trip:
            # without it parse_offer_form defaulted a Manual
            # (دستی) panel product to Pay as you go (and zeroed
            # its traffic cap). The UI marker makes an unknown
            # mode an error instead of a silent PAYG.
            "billing_mode": str(
                offer.get("billing_mode") or
                ("payg" if kind == "reseller" else "")),
            "billing_mode_ui": "1" if kind == "reseller" else "",
        }, scope, kind, conn=conn)
        if error:
            continue
        save_offer(conn, values, now=app.now())
        offer_count += 1
    conn.execute("DELETE FROM sales_discounts WHERE owner=?",
                 (scope,))
    discount_count = 0
    for d in payload.get("discounts") or []:
        if not isinstance(d, dict) or not d.get("code"):
            continue
        conn.execute(
            "INSERT OR IGNORE INTO sales_discounts(id,owner,code,"
            "percent,amount,max_uses,used_count,starts_at,"
            "expires_at,enabled,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (uuid.uuid4().hex, scope,
             re.sub(r"[^A-Za-z0-9_-]", "", str(d["code"])).upper(),
             _backup_int(d.get("percent"), 0, 0, 100),
             _backup_int(d.get("amount")),
             _backup_int(d.get("max_uses")),
             _backup_int(d.get("used_count")),
             _backup_int(d.get("starts_at")) or None,
             _backup_int(d.get("expires_at")) or None,
             1 if d.get("enabled", 1) else 0, app.now()))
        discount_count += 1
    # Gift codes ride along in new backups; an old backup
    # without them leaves current codes untouched. Import
    # MERGES instead of replace: deleting codes dropped
    # their redemption history, so a spent code came back
    # to life for the same buyer, and a backup max_uses=0
    # minted an unlimited code. Existing codes keep their
    # id/redemptions, used_count never goes backwards, and
    # max_uses is at least 1. Codes absent from the backup
    # are disabled, not deleted, so history survives.
    if isinstance(payload.get("gift_codes"), list):
        seen_codes = set()
        for g in payload["gift_codes"]:
            if not isinstance(g, dict) or not g.get("code"):
                continue
            code = re.sub(r"[^A-Za-z0-9_-]", "",
                          str(g["code"])).upper()
            if not code or _backup_int(g.get("amount")) <= 0:
                continue
            seen_codes.add(code)
            max_uses = max(1, _backup_int(g.get("max_uses")))
            existing = conn.execute(
                "SELECT * FROM sales_gift_codes WHERE owner=? "
                "AND code=?", (scope, code)).fetchone()
            if existing is None:
                conn.execute(
                    "INSERT OR IGNORE INTO sales_gift_codes(id,"
                    "owner,code,amount,max_uses,used_count,"
                    "expires_at,enabled,created_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?)",
                    (uuid.uuid4().hex, scope, code,
                     _backup_int(g.get("amount")), max_uses,
                     _backup_int(g.get("used_count")),
                     _backup_int(g.get("expires_at")) or None,
                     1 if g.get("enabled", 1) else 0,
                     app.now()))
            else:
                redeemed = conn.execute(
                    "SELECT COUNT(*) AS c FROM "
                    "sales_gift_redemptions WHERE code_id=?",
                    (existing["id"],)).fetchone()["c"]
                used = max(
                    int(existing["used_count"] or 0),
                    _backup_int(g.get("used_count")),
                    int(redeemed or 0))
                conn.execute(
                    "UPDATE sales_gift_codes SET amount=?,"
                    "max_uses=?,used_count=?,expires_at=?,"
                    "enabled=? WHERE id=?",
                    (_backup_int(g.get("amount")), max_uses,
                     used,
                     _backup_int(g.get("expires_at")) or None,
                     1 if g.get("enabled", 1) else 0,
                     existing["id"]))
        for row in conn.execute(
                "SELECT id,code FROM sales_gift_codes "
                "WHERE owner=?", (scope,)).fetchall():
            if row["code"] not in seen_codes:
                conn.execute(
                    "UPDATE sales_gift_codes SET enabled=0 "
                    "WHERE id=?", (row["id"],))
    conn.execute("DELETE FROM sales_bot_admins WHERE scope=?",
                 (scope,))
    for admin_id in payload.get("admins") or []:
        admin_id = re.sub(r"\D", "", str(admin_id))
        if admin_id:
            conn.execute(
                "INSERT OR IGNORE INTO sales_bot_admins(scope,"
                "telegram_user_id,added_by,created_at) "
                "VALUES(?,?,'restore',?)",
                (scope, admin_id, app.now()))
    return "%d پلن و %d کد تخفیف" % (offer_count, discount_count)


def handle_sales_download(app, req, conn, scope, kind):
    """CSV export / settings-backup download for the web panel."""
    if kind == "csv":
        content = orders_csv(conn, scope)
        filename = "sales-export.csv"
        content_type = "text/csv; charset=utf-8"
    else:
        content = json.dumps(
            export_bot_settings(app, conn, scope),
            ensure_ascii=False, indent=1).encode("utf-8")
        filename = "bot-settings-backup.json"
        content_type = "application/json; charset=utf-8"
    log_admin(conn, scope, "panel",
              "export_csv" if kind == "csv" else "backup_export",
              now=app.now())
    conn.commit()
    return master.respond(
        req, 200, content, content_type,
        extra_headers=[("Content-Disposition",
                        'attachment; filename="%s"' % filename)])


def broadcast(app, conn, scope, audience, text, transport=None,
              deadline=None, cursor=""):
    """Message subscription buyers ('dns') or resellers ('panel',
    main bot only). Returns recipients reached; with a deadline
    returns (sent, cursor, done) for scheduled resumption."""
    result = _broadcast_chunk(
        app, conn, scope, audience, text, transport=transport,
        deadline=deadline, cursor=cursor)
    return result if deadline is not None else result[0]


def _broadcast_chunk(app, conn, scope, audience, text,
                     transport=None, deadline=None, cursor=""):
    """One time-bounded slice of a broadcast.

    Returns (sent, cursor, done): recipients are visited in a
    stable order and ``cursor`` is the last processed recipient
    id, so a scheduled broadcast can stop at its deadline,
    persist the cursor and resume in the next periodic run
    instead of holding the whole run hostage. A recipient is
    only passed (cursor advanced) once its send attempts are
    finished; stopping mid-retry re-queues that recipient.
    """
    settings = settings_for(app, conn, scope)
    if not settings or not settings["token"] or not text.strip():
        return 0, cursor or "", True
    if audience == "panel":
        if scope != MAIN:
            return 0, cursor or "", True
        blocked = {r[0] for r in conn.execute(
            "SELECT telegram_user_id FROM sales_bot_users WHERE "
            "scope=? AND blocked=1", (scope,)).fetchall()}
        ids = [r[0] for r in conn.execute(
            "SELECT DISTINCT telegram_user_id FROM resellers "
            "WHERE telegram_user_id<>'' AND enabled=1").fetchall()
            if r[0] not in blocked]
    elif audience == "all":
        admins = set(admin_ids(conn, settings))
        ids = [r[0] for r in conn.execute(
            "SELECT telegram_user_id FROM sales_bot_users WHERE "
            "scope=? AND blocked=0", (scope,)).fetchall()
            if r[0] not in admins]
    else:
        blocked = {r[0] for r in conn.execute(
            "SELECT telegram_user_id FROM sales_bot_users WHERE "
            "scope=? AND blocked=1", (scope,)).fetchall()}
        ids = [r[0] for r in conn.execute(
            "SELECT DISTINCT telegram_user_id FROM sales_orders "
            "WHERE owner=? AND kind='dns' AND status='approved'",
            (scope,)).fetchall() if r[0] not in blocked]
    ids = sorted({str(i) for i in ids if str(i)})
    # Never hold the write lock across the send loop -- but
    # never commit the caller's transaction either: a pending
    # caller write committed here could no longer roll back
    # with the rest of the caller's unit. Callers therefore
    # commit their own session/state writes before calling
    # (bot broadcast prompt, scheduled-broadcast claim); this
    # chunk only reads (autocommit SELECTs hold no snapshot
    # once fetched), so with that contract no lock is held
    # across the paced sends and no stale snapshot can turn
    # the caller's post-broadcast write into database_busy.
    if cursor:
        ids = [i for i in ids if i > str(cursor)]
    bot = DnsSalesBot(app, scope, transport=transport)
    sent = 0
    # Paced sends (Telegram flood limits) with per-recipient
    # retry: one transient failure/429 no longer silently
    # drops that recipient, and a big audience no longer
    # hammers the API unpaced. Rate is cfg-tunable; tests set
    # broadcast_rate_per_sec=0 to disable pacing/sleeps.
    rate = app.cfg.get("broadcast_rate_per_sec", 25)
    try:
        rate = float(rate)
    except (TypeError, ValueError):
        rate = 25.0
    interval = 1.0 / rate if rate > 0 else 0.0
    next_at = time.monotonic()
    last = str(cursor or "")
    for telegram_id in ids:
        if deadline is not None and \
                time.monotonic() >= deadline:
            return sent, last, False
        delivered = False
        stopped = False
        for attempt in range(3):
            if interval:
                wait = next_at - time.monotonic()
                if wait > 0:
                    if deadline is not None and \
                            time.monotonic() + wait > deadline:
                        stopped = True
                        break
                    time.sleep(wait)
                next_at = max(next_at, time.monotonic()) + interval
            try:
                bot.send(settings["token"], telegram_id, esc(text))
                delivered = True
                break
            except Exception as exc:
                if attempt == 2 or not rate:
                    break
                match = re.search(
                    r"retry[_ ]?after[^0-9]*([0-9]+)",
                    str(exc), re.IGNORECASE)
                delay = min(30.0, float(match.group(1))) \
                    if match else 0.5 * (attempt + 1)
                if deadline is not None and \
                        time.monotonic() + delay > deadline:
                    stopped = True
                    break
                time.sleep(delay)
                next_at = time.monotonic()
        if stopped:
            return sent, last, False
        last = telegram_id
        if delivered:
            sent += 1
    return sent, last, True


# ---------------------------------------------------------------------------
# webhook registration (automatic, no cron)
# ---------------------------------------------------------------------------

def gateway_callback_url(app, conn, scope, gateway_id, order_id):
    if scope == MAIN:
        base = master.public_base_url(app)
    else:
        base = master.reseller_login_url(app, conn).rsplit(
            "/reseller/login", 1)[0]
    return "%s/pay/callback/%s/%s" % (base, gateway_id, order_id)


def reseller_webhook_url(app, reseller_id):
    base = master.public_base_url(app)
    return base + "/telegram/webhook/reseller/" + reseller_id


def sync_reseller_webhook(app, conn, reseller, transport=None,
                          previous_token=""):
    """Register/clear one reseller bot webhook. Caller commits.

    Only the secret hash is stored; the previous hash stays valid
    for in-flight updates. Returns a status dict, never raises for
    Telegram-side errors.
    """
    settings = reseller_settings(app, conn, reseller)
    _tok = settings.get("token") or ""
    if _tok:
        _main = master.load_bot_settings(app, conn,
                                         include_token=True)
        _backup = master.load_backup_settings(
            app, conn, include_token=True)
        _taken = {_main.get("token") or "",
                  _backup.get("token") or ""}
        for _other in conn.execute(
                "SELECT * FROM resellers WHERE id<>? AND "
                "bot_token_enc<>''", (reseller["id"],)).fetchall():
            _taken.add(master.decrypt_secret(
                app, _other["bot_token_enc"]) or "")
        if _tok in _taken:
            conn.execute(
                "UPDATE resellers SET bot_webhook_status='error',"
                "bot_webhook_error=?,bot_webhook_checked_at=? "
                "WHERE id=?",
                ("Bot token is already used by another bot.",
                 app.now(), reseller["id"]))
            return {"ok": False, "status": "error",
                    "error": "Bot token already in use.",
                    "username": ""}
    token = settings["token"]
    transport = transport if transport is not None else \
        app.telegram_transport()
    now = app.now()
    if previous_token and previous_token != token:
        try:
            master.telegram_api_call(
                previous_token, "deleteWebhook",
                {"drop_pending_updates": False}, timeout=8,
                transport=transport)
        except RuntimeError:
            pass
    if not settings["enabled"] or not token:
        target = token or previous_token
        if target:
            try:
                master.telegram_api_call(
                    target, "deleteWebhook",
                    {"drop_pending_updates": False}, timeout=8,
                    transport=transport)
            except RuntimeError:
                pass
        status = "disabled" if not reseller["bot_enabled"] \
            else "error"
        error = "" if status == "disabled" else \
            "Bot is enabled but its token is missing or unreadable."
        conn.execute(
            "UPDATE resellers SET bot_webhook_status=?,"
            "bot_webhook_error=?,bot_webhook_checked_at=?,"
            "bot_webhook_secret_hash='',"
            "bot_webhook_secret_hash_prev='',"
            "bot_webhook_secret_hash_prev_expires_at=NULL,"
            "bot_webhook_secret_hash_prev_expiry_hash='' "
            "WHERE id=?",
            (status, error, now, reseller["id"]))
        return {"ok": status == "disabled", "status": status,
                "error": error, "username": ""}
    url = reseller_webhook_url(app, reseller["id"])
    if not url.startswith("https://"):
        error = "Webhook needs an HTTPS central URL."
        conn.execute(
            "UPDATE resellers SET bot_webhook_status='error',"
            "bot_webhook_error=?,bot_webhook_checked_at=? WHERE id=?",
            (error, now, reseller["id"]))
        return {"ok": False, "status": "error", "error": error,
                "username": ""}
    rotated_hash = ""
    username = ""
    try:
        me = master.telegram_api_call(token, "getMe", {}, timeout=8,
                                      transport=transport)
        username = me.get("username", "") \
            if isinstance(me, dict) else ""
        secret = secrets.token_urlsafe(32)
        master.telegram_api_call(token, "setWebhook", {
            "url": url, "secret_token": secret,
            "allowed_updates": ["message", "callback_query"],
            "drop_pending_updates": False, "max_connections": 10,
        }, timeout=10, transport=transport)
        # Do NOT write the rotated hash yet: a write here opened
        # a transaction that held the SQLite write lock across
        # the getWebhookInfo call below.  It is stored with the
        # status write after the network, and also on the error
        # path (setWebhook already succeeded by then).
        rotated_hash = hashlib.sha256(
            secret.encode()).hexdigest()
        info = master.telegram_api_call(token, "getWebhookInfo", {},
                                        timeout=8,
                                        transport=transport)
        if not isinstance(info, dict) or info.get("url") != url:
            raise RuntimeError(
                "Telegram webhook URL could not be verified.")
        conn.execute(
            "UPDATE resellers SET bot_webhook_secret_hash_prev="
            "bot_webhook_secret_hash,"
            "bot_webhook_secret_hash_prev_expires_at="
            "CASE WHEN bot_webhook_secret_hash<>'' THEN ? "
            "ELSE NULL END,"
            "bot_webhook_secret_hash_prev_expiry_hash="
            "bot_webhook_secret_hash,bot_webhook_secret_hash=?,"
            "bot_username=CASE WHEN ?<>'' THEN '@'||? ELSE "
            "bot_username END WHERE id=?",
            (now + master.PREV_WEBHOOK_SECRET_TTL_SECONDS,
             rotated_hash, username, username, reseller["id"]))
        conn.execute(
            "UPDATE resellers SET bot_webhook_status='connected',"
            "bot_webhook_error=?,bot_webhook_checked_at=? WHERE id=?",
            (master._sanitize_bot_error(
                info.get("last_error_message", ""), token),
             now, reseller["id"]))
        return {"ok": True, "status": "connected", "error": "",
                "username": username}
    except RuntimeError as exc:
        error = master._sanitize_bot_error(exc, token, previous_token)
        if rotated_hash:
            conn.execute(
                "UPDATE resellers SET "
                "bot_webhook_secret_hash_prev="
                "bot_webhook_secret_hash,"
                "bot_webhook_secret_hash_prev_expires_at="
                "CASE WHEN bot_webhook_secret_hash<>'' THEN ? "
                "ELSE NULL END,"
                "bot_webhook_secret_hash_prev_expiry_hash="
                "bot_webhook_secret_hash,bot_webhook_secret_hash=?,"
                "bot_username=CASE WHEN ?<>'' THEN '@'||? ELSE "
                "bot_username END WHERE id=?",
                (now + master.PREV_WEBHOOK_SECRET_TTL_SECONDS,
                 rotated_hash, username, username,
                 reseller["id"]))
        conn.execute(
            "UPDATE resellers SET bot_webhook_status='error',"
            "bot_webhook_error=?,bot_webhook_checked_at=? WHERE id=?",
            (error, now, reseller["id"]))
        return {"ok": False, "status": "error", "error": error,
                "username": ""}


def maybe_sync_reseller_webhooks(app, conn, limit=20):
    """Repair enabled reseller webhooks opportunistically (throttled
    per reseller by bot_webhook_checked_at). Caller commits."""
    now = app.now()
    rows = conn.execute(
        "SELECT * FROM resellers WHERE bot_enabled=1 AND "
        "bot_token_enc<>'' ORDER BY bot_webhook_checked_at LIMIT ?",
        (limit,)).fetchall()
    done = 0
    for reseller in rows:
        checked = reseller["bot_webhook_checked_at"] or 0
        healthy = reseller["bot_webhook_status"] == "connected"
        if healthy and now - checked < 6 * 3600:
            continue
        if not healthy and checked and now - checked < 300:
            continue
        sync_reseller_webhook(app, conn, reseller)
        # Commit between resellers: one sync's status writes
        # must not hold the write lock across the next sync's
        # Telegram calls.
        conn.commit()
        done += 1
    return done


# ---------------------------------------------------------------------------
# expiry reminders (opportunistic, deduped; no cron)
# ---------------------------------------------------------------------------

def redeem_gift_code(conn, owner, code, telegram_user_id, now=None):
    """Redeem a gift code into the buyer wallet. One redemption
    per buyer per code; caller commits. Returns amount."""
    now = int(now or time.time())
    if not code_attempt_allowed(conn, owner, telegram_user_id,
                                "gift", now=now):
        raise ProvisionError(
            "تلاش برای کد هدیه زیاد شده؛ کمی بعد دوباره "
            "تلاش کنید.")
    row = conn.execute(
        "SELECT * FROM sales_gift_codes WHERE owner=? AND code=? "
        "AND enabled=1", (owner, (code or "").strip().upper())
    ).fetchone()
    # A legacy/imported max_uses=0 is one use, never
    # unlimited.
    if row is None or (row["expires_at"] and
                       int(row["expires_at"]) < now) or \
            int(row["used_count"]) >= max(
                1, int(row["max_uses"] or 0)):
        record_code_failure(conn, owner, telegram_user_id,
                            "gift", now=now)
        raise ProvisionError("کد هدیه معتبر نیست.")
    seen = conn.execute(
        "SELECT 1 FROM sales_gift_redemptions WHERE code_id=? "
        "AND telegram_user_id=?",
        (row["id"], str(telegram_user_id))).fetchone()
    if seen:
        raise ProvisionError("این کد هدیه قبلاً استفاده شده است.")
    # Claim one use atomically: the conditional UPDATE is the
    # claim, so concurrent redeemers cannot all pass the
    # used_count check above and overshoot max_uses.
    claim = conn.execute(
        "UPDATE sales_gift_codes SET used_count=used_count+1 "
        "WHERE id=? AND enabled=1 "
        "AND (expires_at IS NULL OR expires_at>=?) "
        "AND used_count<MAX(1,max_uses)",
        (row["id"], now))
    if claim.rowcount == 0:
        raise ProvisionError("کد هدیه معتبر نیست.")

    def _release():
        conn.execute(
            "UPDATE sales_gift_codes SET used_count="
            "CASE WHEN used_count>0 THEN used_count-1 ELSE 0 END "
            "WHERE id=?", (row["id"],))

    try:
        conn.execute(
            "INSERT INTO sales_gift_redemptions(code_id,"
            "telegram_user_id,created_at) VALUES(?,?,?)",
            (row["id"], str(telegram_user_id), now))
    except sqlite3.IntegrityError:
        # Same buyer raced themselves; give the use back.
        _release()
        raise ProvisionError("این کد هدیه قبلاً استفاده شده است.")
    try:
        wallet_move(conn, owner, telegram_user_id,
                    int(row["amount"]), "gift", row["id"], now=now)
    except ProvisionError:
        # No wallet row to credit: do not burn the code or the
        # buyer's one redemption on a failed credit.
        conn.execute(
            "DELETE FROM sales_gift_redemptions WHERE code_id=? "
            "AND telegram_user_id=?",
            (row["id"], str(telegram_user_id)))
        _release()
        raise
    return int(row["amount"])


def auto_renew_price(conn, user):
    """Price auto-renew would charge today (the original
    offer's current price), or None when it cannot be known
    in advance -- then auto-renew must not be enabled,
    because the buyer cannot consent to an amount."""
    try:
        owner = user["reseller_id"] or MAIN
        original = conn.execute(
            "SELECT offer_id FROM sales_orders WHERE owner=? "
            "AND telegram_user_id=? AND kind='dns' AND "
            "status='approved' AND (provisioned_user_id=? OR "
            "renew_user_id=?) ORDER BY decided_at DESC, "
            "created_at DESC LIMIT 1",
            (owner, str(user["telegram_user_id"]),
             user["id"], user["id"])).fetchone()
        if original is None:
            return None
        offer = get_offer(conn, original["offer_id"])
        if offer is None:
            return None
        price = offer_price(conn, offer)
        return int(price) if price and price > 0 else None
    except Exception:
        return None


def set_auto_renew(conn, user, enabled, now):
    """Toggle auto-renew with the buyer-confirmed ceiling.

    Enabling stores today's price as auto_renew_max_amount:
    process_auto_renew may charge at most that, and a later
    price rise stops auto-renew with a notice instead of
    charging an amount the buyer never agreed to. Returns
    the stored ceiling (0 when disabling)."""
    if not enabled:
        conn.execute(
            "UPDATE node_users SET auto_renew=0,"
            "auto_renew_max_amount=0,updated_at=? WHERE id=?",
            (now, user["id"]))
        return 0
    price = auto_renew_price(conn, user)
    if not price:
        raise ProvisionError(
            "مبلغ تمدید خودکار مشخص نیست و فعلاً نمی‌شود "
            "روشنش کرد.")
    conn.execute(
        "UPDATE node_users SET auto_renew=1,"
        "auto_renew_max_amount=?,updated_at=? WHERE id=?",
        (price, now, user["id"]))
    return price


def _auto_renew_cap(user):
    try:
        return int(user["auto_renew_max_amount"] or 0)
    except (KeyError, IndexError, TypeError, ValueError):
        return 0


def process_auto_renew(app, conn, transport=None):
    """Opt-in auto-renewal from the buyer wallet: when an
    opted-in subscription is within a day of expiry (or expired
    within the last week), renew the SAME offer it was bought
    with if the wallet covers it. Never charges a long-expired,
    disabled, blocked or wallet-disabled case, and never
    silently substitutes a different duration/cap plan.
    Caller commits. Returns renewed count."""
    now = app.now()
    renewed = 0
    try:
        users = conn.execute(
            "SELECT * FROM node_users WHERE auto_renew=1 AND "
            "enabled=1 AND telegram_user_id<>'' AND "
            "expires_at IS NOT NULL AND expires_at<=? AND "
            "expires_at>=?",
            (now + 86400, now - 7 * 86400)).fetchall()
    except Exception:
        return 0
    for user in users:
        owner = user["reseller_id"] or MAIN
        settings = settings_for(app, conn, owner)
        if not settings or not settings.get("enabled"):
            continue
        cfg = settings.get("config") or {}
        if not cfg.get("pay_wallet", True) or \
                not feature_on(settings, "wallet"):
            continue
        blocked = conn.execute(
            "SELECT blocked FROM sales_bot_users WHERE scope=? "
            "AND telegram_user_id=?",
            (owner, str(user["telegram_user_id"]))).fetchone()
        if blocked is not None and blocked["blocked"]:
            continue
        original = conn.execute(
            "SELECT offer_id FROM sales_orders WHERE owner=? "
            "AND telegram_user_id=? AND kind='dns' AND "
            "status='approved' AND (provisioned_user_id=? OR "
            "renew_user_id=?) ORDER BY decided_at DESC, "
            "created_at DESC LIMIT 1",
            (owner, str(user["telegram_user_id"]), user["id"],
             user["id"])).fetchone()
        if original is None:
            continue
        offer = get_offer(conn, original["offer_id"])
        if offer is None or offer["owner"] != owner or \
                not offer_sellable(
                    conn, owner, offer, now=now) or \
                master.normalize_plan(offer["plan"]) != \
                master.normalize_plan(user["plan"]):
            continue
        price = offer_price(conn, offer)
        if price <= 0:
            continue
        cap = _auto_renew_cap(user)
        if cap <= 0 or price > cap:
            # No confirmed ceiling (legacy opt-in) or the
            # price rose above what the buyer agreed to:
            # never charge; stop auto-renew and tell the
            # buyer to re-confirm at the new amount.
            conn.execute(
                "UPDATE node_users SET auto_renew=0,"
                "auto_renew_max_amount=0,updated_at=? "
                "WHERE id=? AND auto_renew=1",
                (now, user["id"]))
            conn.commit()
            settings = settings_for(app, conn, owner)
            if settings and settings.get("token") and \
                    settings.get("enabled"):
                bot = DnsSalesBot(app, owner,
                                  transport=transport)
                try:
                    bot.send(settings["token"],
                             user["telegram_user_id"], esc(
                                 "⚠️ تمدید خودکار انجام نشد و "
                                 "خاموش شد: مبلغ فعلی پلن %s "
                                 "است و از سقف تأییدشدهٔ شما%s "
                                 "بیشتر شده. برای ادامه، تمدید "
                                 "خودکار را با مبلغ تازه دوباره "
                                 "روشن کنید." % (
                                     fmt_price(price),
                                     (" (%s)" % fmt_price(cap))
                                     if cap > 0 else "")))
                except RuntimeError:
                    pass
            continue
        if wallet_balance(
                conn, owner, user["telegram_user_id"]) < price:
            continue
        # Claim this expiry exactly once: two overlapping cron
        # runs both snapshot the same user, but only the run
        # whose claim row lands may charge. The claim commits
        # with the renewal; a failure rolls it back so the next
        # run can retry. Stale claims are pruned.
        conn.execute(
            "CREATE TABLE IF NOT EXISTS "
            "sales_auto_renew_claims(user_id TEXT NOT NULL,"
            "expires_at INTEGER NOT NULL,claimed_at INTEGER "
            "NOT NULL,PRIMARY KEY(user_id,expires_at))")
        conn.execute(
            "DELETE FROM sales_auto_renew_claims "
            "WHERE claimed_at<?", (now - 30 * 86400,))
        claim = conn.execute(
            "INSERT OR IGNORE INTO sales_auto_renew_claims"
            "(user_id,expires_at,claimed_at) VALUES(?,?,?)",
            (user["id"], int(user["expires_at"]), now))
        if claim.rowcount == 0:
            conn.rollback()
            continue
        # Re-check after the claim: the snapshot may be stale
        # (buyer turned auto-renew off, renewed manually, was
        # disabled, or spent the balance while we waited).
        fresh = master.get_node_user(conn, user["id"])
        if fresh is None or not fresh["enabled"] or not (
                "auto_renew" in fresh.keys()
                and fresh["auto_renew"]) or \
                int(fresh["expires_at"] or 0) != \
                int(user["expires_at"]) or \
                str(fresh["telegram_user_id"]) != \
                str(user["telegram_user_id"]) or \
                master.normalize_plan(fresh["plan"]) != \
                master.normalize_plan(offer["plan"]):
            conn.rollback()
            continue
        offer = get_offer(conn, offer["id"])
        if offer is None or not offer_sellable(
                conn, owner, offer, now=now):
            conn.rollback()
            continue
        price = offer_price(conn, offer)
        if price <= 0 or price > _auto_renew_cap(fresh) or \
                wallet_balance(
                    conn, owner,
                    user["telegram_user_id"]) < price:
            conn.rollback()
            continue
        try:
            order = create_order(
                conn, owner, offer, user["telegram_user_id"], "",
                renew_user_id=user["id"], now=now, price=price,
                payment_method="wallet", wallet_amount=price,
                wallet_tx_kind="auto_renew",
                pending_exempt=True)
            approve_order(app, conn, order["id"], "auto_renew",
                          now=now)
            claim_order_delivery(conn, order["id"], now)
        except ProvisionError:
            conn.rollback()
            continue
        conn.commit()
        renewed += 1
        settings = settings_for(app, conn, owner)
        if settings and settings.get("token") and \
                settings.get("enabled"):
            bot = DnsSalesBot(app, owner, transport=transport)
            try:
                bot.send(settings["token"],
                         user["telegram_user_id"], esc(
                             "✅ اشتراک شما خودکار از کیف پول "
                             "تمدید شد."))
            except RuntimeError:
                pass
    return renewed


def process_sales_reminders(app, conn, transport=None):
    """Remind DNS buyers / reseller buyers before expiry through
    the bot they bought from.

    Bounded work per run: the SQL window only loads subjects
    expiring within the maximum reminder horizon (60 days, the
    config cap), at most ``reminder_max_per_run`` sends (cfg,
    default 100) inside a ``reminder_budget_seconds`` budget
    (cfg, default 20s); the rest wait for the next periodic run.
    Each reminder is claimed (dedupe row) and COMMITTED before
    its Telegram send, so a slow send never holds the SQLite
    write lock; a failed send releases its claim for a later
    retry. Caller commits any remainder.
    """
    now = app.now()
    sent = 0
    transport = transport if transport is not None else \
        app.telegram_transport()
    try:
        budget = max(0.0, float(app.cfg.get(
            "reminder_budget_seconds", 20)))
    except (TypeError, ValueError):
        budget = 20.0
    try:
        max_sends = max(1, int(app.cfg.get(
            "reminder_max_per_run", 100)))
    except (TypeError, ValueError):
        max_sends = 100
    deadline = time.monotonic() + budget
    horizon = now + 60 * 86400
    subjects = []
    for user in conn.execute(
            "SELECT id,reseller_id,telegram_user_id,expires_at,"
            "username FROM node_users WHERE "
            "telegram_user_id<>'' AND expires_at IS NOT NULL "
            "AND expires_at>? AND expires_at<=? AND enabled=1 "
            "ORDER BY expires_at LIMIT 2000",
            (now, horizon)).fetchall():
        subjects.append(("dns", user["id"],
                         user["reseller_id"] or MAIN,
                         user["telegram_user_id"],
                         int(user["expires_at"]),
                         user["username"]))
    for reseller in conn.execute(
            # Round 81: manual/PAYG panel terms live in
            # panel_offer_expires_at (expires_at stays NULL),
            # so those panels never got a term reminder.
            "SELECT id,telegram_user_id,"
            "COALESCE(panel_offer_expires_at,expires_at) "
            "AS expires_at,username "
            "FROM resellers WHERE telegram_user_id<>'' AND "
            "COALESCE(panel_offer_expires_at,expires_at) "
            "IS NOT NULL AND "
            "COALESCE(panel_offer_expires_at,expires_at)>? AND "
            "COALESCE(panel_offer_expires_at,expires_at)<=? "
            "AND enabled=1 "
            "ORDER BY expires_at LIMIT 2000",
            (now, horizon)).fetchall():
        subjects.append(("reseller", reseller["id"], MAIN,
                         reseller["telegram_user_id"],
                         int(reseller["expires_at"]),
                         reseller["username"]))
    settings_cache = {}
    days_cache = {}
    for kind, subject_id, owner, telegram_id, expires, name in \
            subjects:
        if sent >= max_sends or time.monotonic() >= deadline:
            break
        days_left = (expires - now) / 86400.0
        # Catch-up windows: a reminder missed while the panel was
        # quiet is still sent (3-day any time in (1,3], 1-day in
        # (0,1]); dedupe keeps each to once per expiry.
        if owner not in days_cache:
            days_cache[owner] = sorted(
                (bot_config(conn, owner).get("reminder_days")
                 or [3, 1]), reverse=True)
        reminder_days = days_cache[owner]
        for idx, days_before in enumerate(reminder_days):
            if sent >= max_sends or \
                    time.monotonic() >= deadline:
                break
            lower = reminder_days[idx + 1] \
                if idx + 1 < len(reminder_days) else 0
            if not (lower < days_left <= days_before):
                continue
            if owner not in settings_cache:
                settings_cache[owner] = settings_for(app, conn,
                                                     owner)
            settings = settings_cache[owner]
            if not settings or not settings["token"] or \
                    not settings.get("enabled"):
                continue
            bot = DnsSalesBot(app, owner, transport=transport)
            lang = bot.lang_of(conn, telegram_id)
            if kind == "reseller":
                text = ("⏰ پنل نمایندگی «%s» تا %s منقضی می‌شود."
                        % (name, fmt_jalali_ts(expires, lang))
                        if lang == "fa" else
                        "⏰ Reseller panel expires on %s."
                        % fmt_jalali_ts(expires, lang))
                renew_cb = "ds:renew:r:" + subject_id
            else:
                text = ("⏰ اشتراک «%s» تا %s منقضی می‌شود."
                        % (name, fmt_jalali_ts(expires, lang))
                        if lang == "fa" else
                        "⏰ Subscription expires on %s."
                        % fmt_jalali_ts(expires, lang))
                renew_cb = "ds:renew:u:" + subject_id
            # Claim + commit BEFORE the network send: the dedupe
            # row is the claim, and no write transaction is open
            # while Telegram is called.
            claim = conn.execute(
                "INSERT OR IGNORE INTO sales_reminders("
                "subject_type,subject_id,owner,telegram_user_id,"
                "days_before,expires_at,sent_at) "
                "VALUES(?,?,?,?,?,?,?)",
                (kind, subject_id, owner, str(telegram_id),
                 days_before, expires, now))
            conn.commit()
            if not claim.rowcount:
                continue
            try:
                bot.send(settings["token"], telegram_id,
                         esc(text),
                         kb([btn("🔁 تمدید سریع" if lang == "fa"
                                 else "🔁 Quick renew",
                                 renew_cb)]))
            except RuntimeError:
                # Release the claim so a later run retries.
                conn.execute(
                    "DELETE FROM sales_reminders WHERE "
                    "subject_type=? AND subject_id=? AND "
                    "days_before=? AND expires_at=?",
                    (kind, subject_id, days_before, expires))
                conn.commit()
                continue
            sent += 1
    return sent


# ---------------------------------------------------------------------------
# panel pages (admin /admin/sales, reseller /reseller/sales)
# ---------------------------------------------------------------------------

def _stat(label, value):
    return ('<div class="stat"><div class="label">%s</div>'
            '<div class="value">%s</div></div>' % (esc(label), value))


def _offer_fields(lang, offer=None, kind="dns", allowed_plans=None,
                  owner=MAIN):
    en = lang == "en"
    v = dict(offer) if offer else {}
    creating = offer is None or bool(v.get("_creating"))

    def val(key, default=""):
        return esc(v.get(key, default))

    # Exact decimal text (never float/"%g"): a plain edit must
    # round-trip the stored byte cap unchanged.
    cap_gb_num = (v.get("traffic_cap_gb")
                  if "traffic_cap_gb" in v else
                  format_gb_value(v.get("traffic_cap_bytes")))
    plans = list(master.PLANS) if allowed_plans is None else \
        master.normalize_allowed_plans(allowed_plans, allow_empty=True)
    plan = master.normalize_plan(v.get("plan")) or \
        (plans[0] if plans else "")
    if plans and plan not in plans:
        plan = plans[0]
    plan_opts = "".join(
        '<option value="%s"%s>%s</option>' % (
            p, " selected" if p == plan else "",
            esc(master.plan_label(p, lang))) for p in plans) or (
        '<option value="">%s</option>' % (
            "No allowed plan" if en else "پلن مجازی ندارید"))
    allowed = master.normalize_allowed_plans(
        v.get("allowed_plans") or "", fallback=plan)
    allowed_checks = ""
    type_html = ""
    if kind == "reseller":
        allowed_checks = (
            '<label>%s</label><div>%s</div>' % (
                "Allowed plans" if en else "پلن‌های مجاز",
                "".join(
                    '<label class="check"><input type="checkbox" '
                    'name="allowed_plans" value="%s"%s><span>%s'
                    '</span></label>' % (
                        p, " checked" if p in allowed else "",
                        esc(master.plan_label(p, lang)))
                    for p in master.PLANS)))
        # Panel product type first, neither model pre-selected on
        # add: Pay as you go or دستی (Manual), then that form.
        mode = v.get("billing_mode") \
            if v.get("billing_mode") in ("payg", "manual") else \
            (offer_billing_mode(v) if not creating else "")
        type_html = (
            '<div class="card" style="margin:0 0 14px;'
            'padding:14px" data-panel-type-picker>'
            '<input type="hidden" name="billing_mode_ui" value="1">'
            '<h3>%s</h3>%s</div>'
            "<script>(function(){"
            "var picker=document.currentScript.previousElementSibling;"
            "if(!picker)return;var form=picker.closest('form');"
            "if(!form)return;"
            "function sync(){var sel=form.querySelector("
            "'[data-panel-type]:checked');"
            "form.querySelectorAll('[data-panel-model]').forEach("
            "function(el){el.hidden=!sel||"
            "el.getAttribute('data-panel-model')!==sel.value;"
            # The hidden monthly rate must not submit: a
            # monthly product switched to PAYG would otherwise
            # send its rate and fail validation.
            "el.querySelectorAll("
            "'[name=price_per_user_month]')"
            ".forEach(function(i){i.disabled=el.hidden;});});"
            "var rest=form.querySelector('[data-panel-rest]');"
            "if(rest)rest.hidden=!sel;}"
            "form.querySelectorAll('[data-panel-type]').forEach("
            "function(r){r.addEventListener('change',sync);});"
            "sync();})();</script>"
            % ("Choose the panel product type" if en else
               "نوع محصول پنل را انتخاب کنید",
               "".join(
                   '<label class="check"><input type="radio" '
                   'name="billing_mode" value="%s" '
                   'data-panel-type%s><span><b>%s</b>'
                   '<span class="sub" style="display:block">'
                   '%s</span></span></label>'
                   % (value,
                      " checked" if mode == value else "",
                      esc(label), esc(desc))
                   for value, label, desc in (
                       ("payg", "Pay as you go",
                        "Wallet model: the price becomes the "
                        "starting panel-wallet balance; fixed fee "
                        "+ per active user, minimum charge. No "
                        "traffic cap." if en else
                        "مدل کیف پولی: قیمت، موجودی شروع کیف پول "
                        "پنل می‌شود؛ هزینهٔ ثابت + هر کاربر فعال و "
                        "حداقل شارژ. سقف حجم ندارد."),
                       ("manual",
                        "Manual" if en else "دستی",
                        "Fixed duration, user cap, traffic cap "
                        "and a fixed price." if en else
                        "مدت ثابت، سقف کاربر، سقف حجم و قیمت "
                        "ثابت.")))))
    rest_open = ('<div data-panel-rest%s>'
                 % (" hidden" if kind == "reseller" and creating
                    and not v.get("billing_mode") else ""))
    traffic_field = (
        '<div data-panel-model="manual"%s><label>%s</label>%s</div>'
        % ("" if kind != "reseller" or
           v.get("billing_mode") == "manual" or
           (not creating and "billing_mode" not in v
            and offer_billing_mode(v) == "manual")
           else " hidden",
           "Traffic cap (GB)" if en else "سقف حجم (گیگ)",
           master.cap_field_html(
               "traffic_cap_gb", cap_gb_num, lang, step="any")))
    if kind == "dns":
        traffic_field = (
            '<div><label>%s</label>%s</div>'
            % ("Traffic cap (GB)" if en else "سقف حجم (گیگ)",
               master.cap_field_html(
                   "traffic_cap_gb", cap_gb_num, lang, step="any")))
    # Monthly manual rate (round 87): manual products only.
    # With a rate, the fixed price is derived
    # (rate x user cap x months) and the price field is left
    # empty; rate 0 keeps the legacy fixed price.
    rate_field = ""
    if kind == "reseller":
        _manual_shown = (
            v.get("billing_mode") == "manual" or
            (not creating and "billing_mode" not in v
             and offer_billing_mode(v) == "manual"))
        rate_field = (
            '<div data-panel-model="manual"%s>'
            '<div class="grid2"><div><label>%s</label>'
            '<input type="number" name="price_per_user_month" '
            'min="0" dir="ltr" value="%s"></div></div>'
            '<p class="muted small">%s</p></div>'
            % ("" if _manual_shown else " hidden",
               "Price per user per month (Toman, 0 = fixed price)"
               if en else
               "قیمت هر کاربر در ماه (تومان، ۰ = قیمت ثابت)",
               val("price_per_user_month", 0)
               if str(v.get("price_per_user_month")
                      or "").strip() else 0,
               "With a monthly rate the total is derived "
               "automatically (rate x user cap x months); "
               "leave the price field empty. A user cap and "
               "whole months are required." if en else
               "با نرخ ماهانه، قیمت نهایی خودکار حساب می‌شود "
               "(نرخ × سقف کاربر × ماه)؛ فیلد قیمت را خالی "
               "بگذارید. سقف کاربر و مدت ماهانه لازم است."))
    _rate_now = offer_price_per_user_month(v)
    _price_value = val("price", "")
    _price_placeholder = ""
    if _rate_now > 0 and "id" in v:
        # Editing a monthly product: the stored price is the
        # derived total; showing it as a hand-set price would
        # make any rate/cap/months edit fail the match check.
        _price_value = ""
        _price_placeholder = str(int(v.get("price") or 0))
    return (
        '<input type="hidden" name="kind" value="%s">%s%s'
        '<div class="grid2"><div><label>%s</label>'
        '<input type="text" name="title_fa" maxlength="80" '
        'value="%s"></div>'
        '<div><label>%s</label>'
        '<input type="text" name="title_en" maxlength="80" '
        'dir="ltr" value="%s"></div></div>'
        '<div class="grid2"><div><label>%s</label>'
        '<select name="plan">%s</select></div>'
        '<div><label>%s</label>'
        '<input type="number" name="price" min="0" dir="ltr" '
        'value="%s" placeholder="%s"></div></div>'
        '%s'
        '<div class="grid2"><div><label>%s</label>'
        '<input type="number" name="duration_months" min="0" '
        'max="120" dir="ltr" value="%s"></div>'
        '<div><label>%s</label>'
        '<input type="number" name="duration_days" min="0" '
        'max="3650" dir="ltr" value="%s"></div></div>'
        '%s'
        '<div class="grid2">%s'
        '<div><label>%s</label>%s</div></div>'
        '<div class="grid2"><div><label>%s</label>'
        '<input type="number" name="max_clients" min="1" '
        'max="%d" step="1" required dir="ltr" '
        'value="%s"></div></div>'
        '<div class="grid2"><div><label>%s</label>'
        '<input type="number" name="sort" min="0" dir="ltr" '
        'value="%s"></div>'
        '<div><label class="check"><input type="checkbox" '
        'name="enabled" value="1"%s><span>%s</span></label></div>'
        '</div>'
        '<div class="grid2"><div><label>%s</label>%s</div>'
        '<div><label>%s</label>'
        '<input type="text" name="category" maxlength="40" '
        'value="%s" placeholder="%s"></div></div></div>'
        % (kind, type_html, rest_open,
           "Title (FA)" if en else "عنوان فارسی", val("title_fa"),
           "Title (EN)" if en else "عنوان انگلیسی", val("title_en"),
           "Plan" if en else "پلن", plan_opts,
           ("Price (Toman)" if en else "قیمت (تومان)"),
           _price_value, _price_placeholder, allowed_checks,
           "Duration (months)" if en else "مدت (ماه)",
           val("duration_months", 1),
           "Duration (days)" if en else "مدت (روز)",
           val("duration_days", 0),
           rate_field,
           traffic_field,
           "User cap" if en else "سقف کاربر",
           master.cap_field_html(
               "max_users", v.get("max_users") or 0, lang,
               max_value=1000000),
           "Number of clients (number of IPs that can be registered)" if en else
           "تعداد کلاینت (تعداد IP های قابل ثبت)",
           max_clients_cap(owner),
           val("max_clients", 1)
           if str(v.get("max_clients") or "").strip() else 1,
           "Sort" if en else "ترتیب", val("sort", 0),
           " checked" if v.get("enabled", 1) else "",
           "Enabled" if en else "فعال",
           "Stock limit" if en else "ظرفیت فروش",
           master.cap_field_html(
               "stock_limit", v.get("stock_limit") or 0, lang,
               max_value=1000000),
           "Category" if en else "دسته‌بندی پلن",
           val("category", ""), "Gaming" if en else "گیمینگ"))


def _offers_html(conn, lang, owner, base, csrf, form_values=None,
                 form_target=""):
    en = lang == "en"
    allowed_plans = None
    if owner != MAIN:
        reseller = master.get_reseller(conn, owner)
        allowed_plans = master.reseller_allowed_plans(reseller) \
            if reseller is not None else []
    kinds = [("dns", "DNS plans" if en else "پلن‌های DNS")]
    if owner == MAIN:
        kinds.append(("reseller",
                      "Reseller plans" if en else "پلن‌های نمایندگی"))
    blocks = []
    for kind, title in kinds:
        offers = list_offers(conn, owner, kind)
        rows, modals = [], []
        for offer in offers:
            oid = esc(offer["id"])
            menu = [
                '<button class="menu-item" type="button" '
                'data-open="edit-offer-%s">%s</button>'
                % (oid, "Edit" if en else "ویرایش"),
                master.menu_action(
                    csrf, "%s/offers/%s/toggle" % (base, oid),
                    ("Disable" if offer["enabled"] else "Enable")
                    if en else
                    ("غیرفعال‌کردن" if offer["enabled"]
                     else "فعال‌کردن")),
                "",
                master.menu_action(
                    csrf, "%s/offers/%s/delete" % (base, oid),
                    "Delete" if en else "حذف", danger=True,
                    confirm=("Delete this plan?" if en else
                             "این پلن حذف شود؟"),
                    confirm_ok="Delete" if en else "حذف"),
            ]
            rows.append(
                '<tr><td data-label="%s"><b>%s</b></td>'
                '<td data-label="%s">%s</td>'
                '<td data-label="%s">%s</td>'
                '<td data-label="%s"><span class="badge %s">%s'
                '</span></td>'
                '<td class="actions-cell">%s</td></tr>'
                % ("Plan" if en else "پلن",
                   esc(offer_summary(offer, lang,
                                  price=offer_price(conn, offer))),
                   "Price" if en else "قیمت",
                   esc(fmt_price(offer_price(conn, offer), lang)),
                   "Duration" if en else "مدت",
                   esc(master.duration_text(
                       offer["duration_months"],
                       offer["duration_days"], lang)),
                   "Status" if en else "وضعیت",
                   "b-active" if offer["enabled"] else "b-disabled",
                   ("Active" if offer["enabled"] else "Disabled")
                   if en else
                   ("فعال" if offer["enabled"] else "غیرفعال"),
                   master.dots_menu(menu)))
            modals.append(master.modal(
                "edit-offer-%s" % oid,
                "Edit plan" if en else "ویرایش پلن",
                '<form method="post" action="%s/offers/%s/edit">'
                '%s%s<div class="form-foot">'
                '<button class="btn ghost" type="button" '
                'data-close>%s</button>'
                '<button class="btn" type="submit">%s</button>'
                '</div></form>'
                % (base, oid, master.csrf_field(csrf),
                   _offer_fields(
                       lang,
                       form_values
                       if form_target == "edit-offer-%s" % oid
                       else offer,
                       kind, allowed_plans=allowed_plans,
                       owner=owner),
                   "Cancel" if en else "لغو",
                   "Save" if en else "ذخیره"),
                lang=lang,
                open_=form_target == "edit-offer-%s" % oid))
        table = ('<div class="table-wrap"><table class="responsive">'
                 '<thead><tr><th>%s</th><th>%s</th><th>%s</th>'
                 '<th>%s</th><th></th></tr></thead><tbody>%s</tbody>'
                 '</table></div>'
                 % ("Plan" if en else "پلن",
                    "Price" if en else "قیمت",
                    "Duration" if en else "مدت",
                    "Status" if en else "وضعیت", "".join(rows))) \
            if rows else '<div class="empty">%s</div>' % (
                "No plan yet." if en else "هنوز پلنی نیست.")
        add_modal = master.modal(
            "add-offer-%s" % kind,
            ("Add DNS plan" if kind == "dns" else
             "Add reseller plan") if en else
            ("افزودن پلن DNS" if kind == "dns" else
             "افزودن پلن نمایندگی"),
            '<form method="post" action="%s/offers/new">%s%s'
            '<div class="form-foot">'
            '<button class="btn ghost" type="button" data-close>%s'
            '</button><button class="btn" type="submit">%s</button>'
            '</div></form>'
            % (base, master.csrf_field(csrf),
               _offer_fields(
                   lang,
                   form_values
                   if form_target == "add-offer-%s" % kind
                   else None,
                   kind, allowed_plans=allowed_plans,
                   owner=owner),
               "Cancel" if en else "لغو",
               "Add" if en else "افزودن"),
            lang=lang,
            open_=form_target == "add-offer-%s" % kind)
        enabled_count = sum(1 for o in offers if o["enabled"])
        warn = ('<p class="muted small">⚠️ %s</p>' % (
            "Over 20 active plans: the bot paginates them "
            "(20 per page) and the mini-app shows all." if en
            else "بیش از ۲۰ پلن فعال دارید؛ ربات آن‌ها را "
                 "صفحه‌بندی می‌کند (هر صفحه ۲۰ پلن) و مینی‌اپ "
                 "همه را نشان می‌دهد.")) \
            if enabled_count > 20 else ""
        blocks.append(
            '<div class="card"><div class="page-head"><h2>%s</h2>'
            '<button class="btn" type="button" '
            'data-open="add-offer-%s">+ %s</button></div>%s%s</div>%s%s'
            % (esc(title), kind, "Add" if en else "افزودن", warn,
               table, add_modal, "".join(modals)))
    return "".join(blocks)


def _orders_html(app, conn, lang, owner, base, csrf, req):
    en = lang == "en"
    query = (req.query.get("q") or "").strip().lower()
    status = (req.query.get("status") or "").strip()
    sql = "SELECT * FROM sales_orders WHERE owner=?"
    params = [owner]
    if status in ("pending", "approved", "rejected"):
        sql += " AND status=?"
        params.append(status)
    if query:
        sql += (" AND (lower(id) LIKE ? OR lower(telegram_username)"
                " LIKE ? OR telegram_user_id LIKE ? OR "
                "lower(offer_title) LIKE ?)")
        like = "%" + query.replace("rmd-", "") + "%"
        params += [like, like, like, like]
    sql += (" ORDER BY CASE status WHEN 'pending' THEN 0 ELSE 1 END,"
            " created_at DESC LIMIT 200")
    rows_data = conn.execute(sql, params).fetchall()
    rows = []
    for order in rows_data[:100]:
        oid = esc(order["id"])
        badge = {"pending": "b-pending", "approved": "b-active",
                 "rejected": "b-expired"}.get(order["status"],
                                               "b-disabled")
        actions = []
        if order["status"] == "pending" and \
                split_base_method(order["payment_method"]) == "card":
            receipt_label = order["receipt_kind"] or (
                "text" if order["receipt_text"] else "none")
            actions.append(master.menu_action(
                csrf, "%s/orders/%s/approve" % (base, oid),
                "Approve & deliver" if en else "تأیید و تحویل",
                confirm=(
                    "Approve order %s? Method: %s, amount: %s, "
                    "receipt: %s." % (
                        order_code(order["id"]),
                        payment_method_label(
                            order["payment_method"],
                            "en" if en else "fa"),
                        fmt_price(order["price"], lang),
                        receipt_label) if en else
                    "سفارش %s تأیید شود؟ روش پرداخت: %s، مبلغ: "
                    "%s، رسید: %s." % (
                        order_code(order["id"]),
                        payment_method_label(
                            order["payment_method"], "fa"),
                        fmt_price(order["price"], lang),
                        receipt_label)),
                confirm_ok="Approve" if en else "تأیید"))
            actions.append(master.menu_action(
                csrf, "%s/orders/%s/reject" % (base, oid),
                "Reject receipt" if en else "رد رسید", danger=True,
                confirm=("Reject this receipt?" if en else
                         "این رسید رد شود؟"),
                confirm_ok="Reject" if en else "رد"))
        elif order["status"] == "approved":
            actions.append(master.menu_action(
                csrf, "%s/orders/%s/redeliver" % (base, oid),
                "Resend delivery" if en else "ارسال دوبارهٔ تحویل"))
        receipt = order["receipt_kind"] or (
            "text" if order["receipt_text"] else "—")
        if order["receipt_file_id"]:
            actions.insert(0,
                '<a class="menu-item" target="_blank" '
                'rel="noopener" href="%s/orders/%s/receipt">%s</a>'
                % (base, oid,
                   "View receipt" if en else "مشاهدهٔ رسید"))
        rows.append(
            '<tr><td><input type="checkbox" name="order_ids" '
            'value="%s" form="bulkOrders"></td>'
            '<td data-label="%s"><b class="mono">%s</b>'
            '<span class="sub">%s</span></td>'
            '<td data-label="%s">%s<span class="sub">%s</span></td>'
            '<td data-label="%s">%s</td>'
            '<td data-label="%s">%s%s</td>'
            '<td data-label="%s"><span class="badge %s">%s</span>'
            '%s</td>'
            '<td class="actions-cell">%s</td></tr>'
            % (oid, "Order" if en else "سفارش",
               esc(order_code(order["id"])),
               esc(fmt_jalali_ts(order["created_at"], lang)),
               "Buyer" if en else "خریدار",
               esc("@" + order["telegram_username"]
                   if order["telegram_username"] else "—"),
               esc(order["telegram_user_id"]),
               "Plan" if en else "پلن",
               esc(order["offer_title"] or order["kind"]),
               "Price" if en else "قیمت",
               esc(fmt_price(order["price"], lang)),
               ('<span class="sub">%s</span>' % esc(
                   order_split_text(order, lang)))
               if order_split_text(order, lang) else "",
               "Status" if en else "وضعیت", badge,
               esc(master.order_status_label(order["status"], lang)),
               ('<span class="sub">%s: %s</span>' % (
                   "receipt" if en else "رسید", esc(receipt))),
               master.dots_menu(actions) if actions else ""))
    table = ('<div class="table-wrap"><table class="responsive">'
             '<thead><tr><th></th><th>%s</th><th>%s</th><th>%s</th>'
             '<th>%s</th><th>%s</th><th></th></tr></thead>'
             '<tbody>%s</tbody>'
             '</table></div>'
             % ("Order" if en else "سفارش",
                "Buyer" if en else "خریدار",
                "Plan" if en else "پلن",
                "Price" if en else "قیمت",
                "Status" if en else "وضعیت", "".join(rows))) \
        if rows else '<div class="empty">%s</div>' % (
            "No order found." if en else "سفارشی پیدا نشد.")
    status_opts = "".join(
        '<option value="%s"%s>%s</option>' % (
            value, " selected" if status == value else "", label)
        for value, label in (
            ("", "All" if en else "همه"),
            ("pending", "Pending" if en else "در انتظار"),
            ("approved", "Approved" if en else "تأییدشده"),
            ("rejected", "Rejected" if en else "ردشده")))
    return (
        '<div class="card"><h2>%s</h2>'
        '<form class="toolbar" method="get" action="%s">'
        '<span class="search">%s<input type="text" name="q" '
        'value="%s" placeholder="%s"></span>'
        '<select name="status">%s</select>'
        '<button class="btn ghost" type="submit">%s</button></form>'
        '<form id="bulkOrders" method="post" action="%s">%s'
        '<input type="hidden" name="section" value="stats">'
        '<div style="margin:8px 0;display:flex;gap:8px;'
        'flex-wrap:wrap;align-items:center">'
        '<label class="check"><input type="checkbox" '
        'name="bulk_confirm" value="1"><span>%s</span></label>'
        '<button class="btn small" type="submit" name="action" '
        'value="bulk_approve">✅ %s</button>'
        '<button class="btn small danger" type="submit" '
        'name="action" value="bulk_reject">❌ %s</button></div></form>'
        '%s</div>'
        % ("Orders" if en else "سفارش‌ها", base,
           master.icon("search"), esc(req.query.get("q") or ""),
           "Search code/buyer…" if en else "جست‌وجوی کد/خریدار…",
           status_opts, "Search" if en else "جست‌وجو", base,
           master.csrf_field(csrf),
           "I checked the selected receipts" if en else
           "رسیدهای انتخاب‌شده را بررسی کردم",
           "Bulk approve selected" if en else
           "تأیید گروهی انتخاب‌شده‌ها",
           "Bulk reject selected" if en else
           "رد گروهی انتخاب‌شده‌ها", table))


def _deliver_from_panel(app, conn, owner, order, delivery,
                        redeliver=False):
    """Send the delivery text once. Returns True when this
    path sent it, "already" when a concurrent path claimed
    the delivery first (nothing was sent here), False on a
    real send failure (claim released for redelivery)."""
    settings = settings_for(app, conn, owner)
    if not settings or not settings["token"] or not delivery:
        conn.execute(
            "UPDATE sales_orders SET delivery_error=? WHERE id=?",
            ("bot token missing" if not settings or not
             settings.get("token") else "empty delivery text",
             order["id"]))
        return False
    claim_at = claim_order_delivery(
        conn, order["id"], app.now(), redeliver=redeliver)
    if claim_at is None:
        conn.rollback()
        return "already"
    # Commit the claim before the network send so a concurrent
    # approve/redeliver sees it and does not send twice.
    conn.commit()
    bot = DnsSalesBot(app, owner,
                      transport=app.telegram_transport())
    lang = bot.lang_of(conn, order["telegram_user_id"])
    try:
        bot.send(settings["token"], order["telegram_user_id"],
                 "🧾 <code>%s</code>\n\n%s" % (
                     esc(order_code(order["id"])), delivery),
                 kb([btn(tr(lang, "menu"), "ds:menu")]),
                 effect_id=effect_id_for(
                     settings,
                     order_effect_section(order["kind"])))
    except RuntimeError as exc:
        release_order_delivery(
            conn, order["id"], claim_at,
            master._sanitize_bot_error(exc, settings["token"]))
        return False
    return True

def _offer_form_submitted(req, creating):
    """Submitted offer-form values for re-rendering the filled
    form after a validation error (nothing secret in it)."""
    form = req.form

    def cap(name):
        if form.get(name + "_unlimited") == "1":
            return 0
        return form.get(name, "")

    multi = getattr(req, "form_multi", {}) or {}
    return {
        "_creating": creating,
        "title_fa": form.get("title_fa", ""),
        "title_en": form.get("title_en", ""),
        "plan": form.get("plan", ""),
        "price": form.get("price", ""),
        "price_per_user_month":
            form.get("price_per_user_month", ""),
        "duration_months": form.get("duration_months", ""),
        "duration_days": form.get("duration_days", ""),
        "traffic_cap_gb": cap("traffic_cap_gb"),
        "max_users": cap("max_users"),
        "max_clients": form.get("max_clients", ""),
        "sort": form.get("sort", ""),
        "enabled": 1 if form.get("enabled") == "1" else 0,
        "stock_limit": cap("stock_limit"),
        "category": form.get("category", ""),
        "billing_mode": form.get("billing_mode", ""),
        "allowed_plans": list(multi.get("allowed_plans") or []),
    }


def _offer_form_error_text(error, en):
    if isinstance(error, str) and \
            error.startswith("max_clients_cap:"):
        _cap = error.split(":", 1)[1]
        return ("Devices (registered IPs) are capped at %s "
                "for this shop." % _cap if en else
                "تعداد دستگاه (IP قابل ثبت) برای این فروشگاه "
                "حداکثر %s است." % _cap)
    if error == "billing_mode":
        return ("Choose the panel product type first: "
                "Pay as you go or Manual." if en else
                "اول نوع محصول پنل را انتخاب کنید: "
                "Pay as you go یا دستی.")
    if error == "price_per_user_month":
        return ("Monthly per-user pricing needs a Manual "
                "product with a user cap and whole months, "
                "and the price field empty (or exactly "
                "rate x user cap x months)." if en else
                "قیمت ماهانهٔ هر کاربر فقط برای محصول دستی "
                "با سقف کاربر و مدت ماهانه است و فیلد قیمت "
                "باید خالی باشد (یا دقیقاً نرخ × سقف کاربر "
                "× ماه).")
    if error in ("max_users", "traffic_cap", "stock_limit"):
        return ("Type a cap or turn Unlimited on; an empty "
                "cap is not unlimited." if en else
                "عدد سقف را وارد کنید یا «نامحدود» را روشن "
                "کنید؛ خالی یعنی نامحدود نیست.")
    return ("Plan price/duration is invalid." if en else
            "قیمت یا مدت پلن نامعتبر است.")


def _offer_form_error_page(app, req, conn, owner, base, error,
                           form_target, creating):
    reseller = (master.get_reseller(conn, owner)
                if owner != MAIN else None)
    return _render_sales_page(
        app, req, conn, owner, base, reseller,
        form_error=_offer_form_error_text(
            error, getattr(req, "lang", "en") == "en"),
        form_values=_offer_form_submitted(req, creating),
        form_target=form_target, status=400)


def handle_offer_action(app, req, conn, owner, base, offer_id,
                        action):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    offer = get_offer(conn, offer_id) if offer_id else None
    if action == "new":
        kind = req.form.get("kind") or "dns"
        if kind not in ("dns", "reseller") or \
                (kind == "reseller" and owner != MAIN):
            kind = "dns"
        form = dict(req.form)
        multi = getattr(req, "form_multi", {}) or {}
        if multi.get("allowed_plans"):
            form["allowed_plans"] = ",".join(multi["allowed_plans"])
        values, error = parse_offer_form(form, owner, kind, conn=conn)
        if error:
            return _offer_form_error_page(
                app, req, conn, owner, base, error,
                "add-offer-%s" % kind, creating=True)
        save_offer(conn, values, now=app.now())
        log_admin(conn, owner, "panel", "offer_create", kind,
                  now=app.now())
        enabled = conn.execute(
            "SELECT COUNT(*) AS c FROM sales_offers WHERE "
            "owner=? AND kind=? AND enabled=1",
            (owner, kind)).fetchone()["c"]
        conn.commit()
        return master.redirect(
            req, base + "?tab=plans&msg=" + (
                "plans_over_20" if enabled > 20 else "sales_saved"))
    if offer is None or offer["owner"] != owner:
        return _sales_error(req, owner, base,
                            "Plan not found." if en else
                            "پلن پیدا نشد.", status=404)
    if action == "edit":
        form = dict(req.form)
        multi = getattr(req, "form_multi", {}) or {}
        if multi.get("allowed_plans"):
            form["allowed_plans"] = ",".join(multi["allowed_plans"])
        values, error = parse_offer_form(form, owner, offer["kind"], conn=conn)
        if error:
            return _offer_form_error_page(
                app, req, conn, owner, base, error,
                "edit-offer-%s" % offer_id, creating=False)
        save_offer(conn, values, offer_id=offer_id, now=app.now())
    elif action == "toggle":
        if not offer["enabled"] and owner != MAIN and \
                offer["kind"] == "dns":
            reseller = master.get_reseller(conn, owner)
            if reseller is None or (master.normalize_plan(
                    offer["plan"]) or "gaming") not in \
                    master.reseller_allowed_plans(reseller):
                return _sales_error(
                    req, owner, base,
                    "This plan is not allowed for you." if en else
                    "این پلن برای شما مجاز نیست.")
        conn.execute(
            "UPDATE sales_offers SET enabled=?,updated_at=? "
            "WHERE id=?",
            (0 if offer["enabled"] else 1, app.now(), offer_id))
    elif action == "delete":
        conn.execute("DELETE FROM sales_offers WHERE id=?",
                     (offer_id,))
    else:
        return _sales_error(req, owner, base, "Invalid action.",
                            status=404)
    log_admin(conn, owner, "panel", "offer:" + action, offer_id,
              now=app.now())
    conn.commit()
    return master.redirect(req, base + "?tab=plans&msg=sales_saved")


def handle_order_receipt_image(app, req, conn, owner, order_id):
    """Serve the receipt photo in the web panel (scope-bound).

    Telegram file_ids are fetched with the owning scope's bot
    token; data:image receipts (mini-app / web panel) are decoded
    directly. Failures say so in Persian instead of a bare 404."""
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    # Defense in depth beside admin_role_forbidden: a
    # viewer/operator master session never receives the bank
    # receipt photo, whichever route reaches here. (Reseller
    # sessions carry no admin_role and see only their own
    # scope's receipts, enforced by the owner check below.)
    if getattr(req, "admin_role", "admin") in ("viewer",
                                               "operator"):
        return master.respond(
            req, 403, "دسترسی به عکس رسید فقط برای مدیر است."
            if not en else
            "Receipt photos are admin-only.",
            content_type="text/plain; charset=utf-8")
    order = get_order(conn, order_id)
    if order is None or order["owner"] != owner:
        return master.respond(
            req, 404, "سفارش پیدا نشد." if not en
            else "Order not found.",
            content_type="text/plain; charset=utf-8")
    file_id = str(order["receipt_file_id"] or "")
    if not file_id:
        return master.respond(
            req, 404,
            ("برای این سفارش عکس رسیدی ثبت نشده است؛ رسید متنی: "
             + (order["receipt_text"] or "—")) if not en else
            "No receipt photo for this order.",
            content_type="text/plain; charset=utf-8")
    raw = b""
    if file_id.startswith("data:image/"):
        import base64 as _b64
        try:
            raw = _b64.b64decode(file_id.split(",", 1)[1],
                                 validate=True)
        except Exception:
            raw = b""
    else:
        settings = settings_for(app, conn, owner)
        bot = DnsSalesBot(app, owner,
                          transport=app.telegram_transport())
        try:
            info = bot.api(settings.get("token") or "", "getFile",
                           {"file_id": file_id}) or {}
            path = str(info.get("file_path") or "")
            if path:
                downloader = app.cfg.get(
                    "telegram_file_downloader")
                url = ("https://api.telegram.org/file/bot%s/%s"
                       % (settings.get("token") or "", path))
                if downloader is not None:
                    content = downloader(url)
                else:
                    import urllib.request
                    with urllib.request.urlopen(
                            url, timeout=20) as resp:
                        content = resp.read(8 * 1024 * 1024)
                raw = content if isinstance(content, bytes) \
                    else str(content or "").encode("utf-8", "replace")
        except Exception:
            raw = b""
    if not raw:
        return master.respond(
            req, 502,
            ("دانلود عکس رسید از تلگرام ناموفق بود؛ سفارش در "
             "پنل ثبت است و از اعلان ربات هم قابل بررسی است."
             if not en else
             "Downloading the receipt photo from Telegram failed."),
            content_type="text/plain; charset=utf-8")
    if raw.startswith(b"\x89PNG"):
        ctype = "image/png"
    elif raw.startswith(b"\xff\xd8\xff"):
        ctype = "image/jpeg"
    elif raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        ctype = "image/webp"
    else:
        ctype = "application/octet-stream"
    return master.respond(
        req, 200, raw, content_type=ctype,
        extra_headers=[("X-Content-Type-Options", "nosniff"),
                       ("Cache-Control", "private, no-store"),
                       ("Content-Disposition",
                        "inline; filename=receipt")])


def handle_order_action(app, req, conn, owner, base, order_id,
                        action):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    order = get_order(conn, order_id)
    if order is None or order["owner"] != owner:
        return _sales_error(req, owner, base,
                            "Order not found." if en else
                            "سفارش پیدا نشد.", status=404)
    if action == "approve":
        if order["status"] not in ("pending", "awaiting_payment"):
            return _sales_error(
                req, owner, base,
                "Order already decided." if en else
                "این سفارش قبلاً تعیین‌تکلیف شده است.")
        if split_base_method(order["payment_method"]) != "card":
            return _sales_error(
                req, owner, base,
                "Only card-to-card orders can be approved "
                "manually." if en else
                "فقط سفارش کارت‌به‌کارت تأیید دستی دارد.")
        bot = DnsSalesBot(app, owner)
        buyer_lang = bot.lang_of(conn, order["telegram_user_id"])
        try:
            order, delivery, already = approve_order_ex(
                app, conn, order_id, "panel", lang=buyer_lang)
        except ProvisionError as exc:
            conn.rollback()
            return _sales_error(
                req, owner, base,
                ("Approval failed: %s. The order stays pending."
                 % exc) if en else
                ("تأیید انجام نشد: %s. سفارش همچنان در انتظار "
                 "است." % exc))
        if not already:
            log_admin(conn, owner, "panel", "order_approve",
                      order_id, now=app.now())
        conn.commit()
        post_trust_purchase(app, conn, order)
        delivered = _deliver_from_panel(
            app, conn, owner, order, delivery)
        conn.commit()
        if owner == MAIN:
            check_panel_cap_alert(app, conn,
                                  transport=app.telegram_transport())
            conn.commit()
        # Approved is not delivered: when the bot send failed
        # (or no token), say so instead of the delivered flash;
        # a concurrent approve that already delivered is named
        # as such, never as this click's fresh delivery.
        return master.redirect(
            req, base + "?tab=stats&msg=" + (
                "sales_already_approved"
                if already or delivered == "already" else
                "sales_approved" if delivered else
                "sales_approved_undelivered"))
    if action == "redeliver":
        if order["status"] != "approved":
            return _sales_error(
                req, owner, base,
                "Only an approved order can be redelivered."
                if en else
                "فقط سفارش تأییدشده دوباره تحویل داده می‌شود.")
        bot = DnsSalesBot(app, owner)
        buyer_lang = bot.lang_of(conn, order["telegram_user_id"])
        delivery = _redelivery_text(app, conn, order, buyer_lang)
        result = _deliver_from_panel(
            app, conn, owner, order, delivery,
            redeliver=True) if delivery else False
        if result == "already":
            conn.commit()
            return _sales_error(
                req, owner, base,
                "This order is already being redelivered; "
                "nothing was sent twice." if en else
                "این سفارش همین حالا در حال ارسال دوباره است؛ "
                "چیزی دوبار ارسال نشد.")
        if not result:
            conn.commit()
            return _sales_error(
                req, owner, base,
                "Redelivery failed; check the bot connection."
                if en else
                "ارسال دوباره ناموفق بود؛ اتصال ربات را "
                "بررسی کنید.")
        log_admin(conn, owner, "panel", "order_redeliver",
                  order_id, now=app.now())
        conn.commit()
        return master.redirect(req, base + "?tab=stats&msg=sales_saved")
    if action == "reject":
        reason = req.form.get("reason") or "other"
        # reject_order's conditional UPDATE is the race claim:
        # its result decides, never the stale row fetched at
        # entry (a concurrent approve/reject used to fall
        # through to the "rejected" success flash + audit log).
        if not reject_order(conn, order_id, "panel", reason):
            conn.rollback()
            return _sales_error(
                req, owner, base,
                "Order already decided." if en else
                "این سفارش قبلاً تعیین‌تکلیف شده است.")
        conn.commit()
        notified = False
        settings = settings_for(app, conn, owner)
        if settings and settings["token"]:
            bot = DnsSalesBot(
                app, owner, transport=app.telegram_transport())
            buyer_lang = bot.lang_of(
                conn, order["telegram_user_id"])
            label = REJECT_REASONS.get(
                reason, REJECT_REASONS["other"])
            try:
                bot.send(
                    settings["token"],
                    order["telegram_user_id"],
                    ("❌ رسید سفارش <code>%s</code> رد شد.\n"
                     "دلیل: %s" % (esc(order_code(order_id)),
                                    esc(label[0])))
                    if buyer_lang == "fa" else
                    ("❌ Receipt for order <code>%s</code> was "
                     "rejected.\nReason: %s"
                     % (esc(order_code(order_id)),
                        esc(label[1]))),
                    kb([btn(tr(buyer_lang, "resend_receipt"),
                            "ds:resend:" + order_id)])
                    if split_base_method(
                        order["payment_method"]) == "card"
                    else None)
                notified = True
            except RuntimeError:
                notified = False
        log_admin(conn, owner, "panel", "order_reject", order_id,
                  now=app.now())
        conn.commit()
        return master.redirect(
            req, base + "?tab=stats&msg=" + (
                "sales_rejected" if notified else
                "sales_rejected_unnotified"))
    return _sales_error(req, owner, base, "Invalid action.",
                        status=404)


def _sales_error(req, owner, base, message, status=400,
                 tab="", sub=""):
    # Rendered by the owning page handler via a flash query
    # param; kept simple and safe (no reflected HTML). The
    # tab/sub the admin was on survive the redirect, and the
    # page script restores the unsaved form values, so an
    # error never dumps them back on the default tab with an
    # empty form.
    import urllib.parse as _up
    form = getattr(req, "form", {}) or {}
    query = getattr(req, "query", {}) or {}
    path = str(getattr(req, "path", "") or "")
    inferred = ("plans" if "/sales/offers" in path else
                "stats" if "/sales/orders" in path else
                "discount" if "/sales/discounts" in path else "")
    tab = tab or form.get("tab") or query.get("tab") or inferred
    sub = sub or form.get("sub") or form.get(
        "appearance_part") or form.get("pay_part") or \
        query.get("sub") or ""
    if sub == "all":
        sub = ""
    url = base + "?"
    if re.fullmatch(r"[a-z_]+", tab or ""):
        url += "tab=" + tab + "&"
    if re.fullmatch(r"[a-z_]+", sub or ""):
        url += "sub=" + sub + "&"
    return master.redirect(
        req, url + "err=sales_error&err_text=" +
        _up.quote(str(message)[:300]))


_SALES_MESSAGES_EN = {
    'یوزرنیم ربات نامعتبر است.': 'Invalid bot username.',
    'تنظیمات ذخیره شد ولی اتصال تلگرام انجام نشد.': 'Settings saved, but Telegram connection failed.',
    'شماره کارت باید ۱۶ رقم باشد.': 'Card number must be 16 digits.',
    'حداقل شارژ نمی\u200cتواند از حداکثر بیشتر باشد.': 'Minimum charge cannot exceed maximum charge.',
    'این بخش فقط در ربات اصلی است.': 'This section is only in the main bot.',
    'متن شناخته\u200cشده نیست.': 'Unknown text.',
    'متن به پیش\u200cفرض برگشت.': 'Text reset to default.',
    'عکس بنر معتبر نیست؛ PNG/JPEG/WebP تا ۶۰۰ کیلوبایت انتخاب کنید.': 'Invalid banner image; choose PNG/JPEG/WebP up to 600 KB.',
    'لینک حمایت باید با https:// شروع شود.': 'Donation link must start with https://.',
    'مجموع حجم بنرها از سقف مجاز بیشتر است؛ چند بنر را حذف یا کوچک\u200cتر کنید.': 'Total banner size exceeds the limit; remove or shrink some banners.',
    'عکس لوگو معتبر نیست؛ PNG/JPEG/WebP تا ۶۰۰ کیلوبایت انتخاب کنید.': 'Invalid logo image; choose PNG/JPEG/WebP up to 600 KB.',
    'آیدی کانال اعتماد نامعتبر است.': 'Invalid trust channel ID.',
    'آیدی کانال نامعتبر است.': 'Invalid channel ID.',
    'کانال پیدا نشد.': 'Channel not found.',
    'کانالی ثبت نشده است.': 'No channel is registered.',
    'پیام زمان\u200cبندی شد.': 'Message scheduled.',
    'تیکت پیدا نشد.': 'Ticket not found.',
    'این تیکت قبلاً بسته شده است.': 'This ticket is already closed.',
    'متن پاسخ یا توکن ربات نیست.': 'Reply text or bot token is missing.',
    'این تیکت قبلاً پاسخ داده شده است.': 'This ticket was already answered.',
    'ارسال پاسخ ناموفق بود.': 'Sending the reply failed.',
    'پاسخ ارسال شد.': 'Reply sent.',
    'انجام شد.': 'Done.',
    'برای عملیات همگانی تأیید را بزنید.': 'Confirm the bulk action first.',
    'آیدی عددی نامعتبر است.': 'Invalid numeric ID.',
    'برای عملیات گروهی، تیک تأیید بررسی رسیدها را بزنید.': 'Confirm receipt review for the bulk action first.',
    'گزارش ارسال شد.': 'Report sent.',
    'ارسال گزارش ناموفق بود.': 'Sending the report failed.',
    'برای برگرداندن بکاپ، تأیید را بزنید.': 'Confirm backup restore first.',
    'بخش نامعتبر است.': 'Invalid section.',
}


def _sales_message_text(text, lang="fa"):
    text = str(text or "")
    if lang == "fa" or not text:
        return text
    if text in _SALES_MESSAGES_EN:
        return _SALES_MESSAGES_EN[text]
    patterns = [
        (r"پیام همگانی به (\d+) نفر ارسال شد\.",
         r"Broadcast sent to \1 people."),
        (r"عکس بنر (.+) معتبر نیست؛ PNG/JPEG/WebP تا ۶۰۰ کیلوبایت انتخاب کنید\.",
         r"Invalid banner image; choose PNG/JPEG/WebP up to 600 KB."),
        (r"شارژ همگانی: (\d+) پنل \((.+)\) \+ (\d+) ربات \((.+)\) = (.+)",
         r"Bulk charge: \1 panels (\2) + \3 bots (\4) = \5"),
        (r"عملیات همگانی روی (\d+) مورد انجام شد\.",
         r"Bulk action completed on \1 items."),
        (r"قیمت (\d+) پلن به‌روز شد\.",
         r"Prices updated for \1 plans."),
        (r"انجام شد: (\d+) · ناموفق: (\d+)",
         r"Done: \1 · Failed: \2"),
        (r"برگرداندن انجام نشد: (.+)", r"Restore failed."),
        (r"بکاپ برگردانده شد: (.+)", r"Backup restored."),
        (r"تست اتصال ناموفق بود: (.+)",
         r"Connection test failed."),
        (r"✅ ربات وصل است: (@\S+)",
         r"✅ Bot connected: \1"),
    ]
    for pattern, replacement in patterns:
        if re.fullmatch(pattern, text):
            return re.sub(pattern, replacement, text).replace(
                "تومان", "Toman")
    out = text.replace("ربات ادمین کانال نیست",
                       "bot is not a channel admin")
    out = out.replace("؛ ", "; ")
    if any("\u0600" <= ch <= "\u06ff" for ch in out):
        if "✅" in out or "❌" in out:
            return out
        return "Operation failed; check the values and try again."
    return out


def _sales_flash(req, lang):
    en = lang == "en"
    msg = req.query.get("msg", "")
    texts = {
        "sales_saved": ("Saved." if en else "ذخیره شد."),
        "sales_approved": ("Order approved and delivered."
                           if en else "سفارش تأیید و تحویل شد."),
        "sales_already_approved": (
            "This order was already approved and delivered; "
            "nothing was sent again." if en else
            "این سفارش قبلاً تأیید و تحویل شده بود؛ چیزی "
            "دوباره ارسال نشد."),
        "sales_rejected": ("Receipt rejected." if en
                           else "رسید رد شد."),
        "plans_over_20": (
            "Saved. Over 20 active plans: the bot paginates "
            "them and the mini-app shows all." if en else
            "ذخیره شد. بیش از ۲۰ پلن فعال دارید؛ در ربات "
            "صفحه‌بندی می‌شوند و مینی‌اپ همه را نشان می‌دهد."),
    }
    # Partial-success flashes render as errors, never as the
    # plain success copy: the order was decided, but the buyer
    # was not reached.
    warn_texts = {
        "sales_approved_undelivered": (
            "Order approved, but delivery to the buyer in the "
            "bot failed; use redeliver." if en else
            "سفارش تأیید شد، ولی تحویل به خریدار در ربات "
            "ناموفق بود؛ از «ارسال دوباره» استفاده کنید."),
        "sales_rejected_unnotified": (
            "Receipt rejected, but notifying the buyer in the "
            "bot failed." if en else
            "رسید رد شد، ولی اعلام به خریدار در ربات ناموفق بود."),
    }
    out = ""
    if msg in warn_texts:
        out += master.alert_html("err", warn_texts[msg])
    if msg in texts:
        out += master.alert_html("ok", texts[msg])
    if req.query.get("err"):
        detail = _sales_message_text(
            (req.query.get("err_text") or "")[:300], lang)
        out += master.alert_html(
            "err", detail or ("Operation failed; check the values "
            "and try again." if en else
            "عملیات انجام نشد؛ مقادیر را بررسی و دوباره تلاش کنید."))
    return out


def _gateway_form_error(form, only_ids=None):
    """Reject a non-public / non-HTTPS seller base_url at save
    time (SSRF), instead of storing it and failing at payment
    time. Returns an error string or ""."""
    import gateways as gw
    for gateway_id in gw.USER_BASE_URL_GATEWAYS:
        if only_ids and gateway_id not in only_ids:
            continue
        key = "gw_%s_base_url" % gateway_id
        if key in form and not gw.base_url_syntax_ok(
                gateway_id, form.get(key)):
            return ("آدرس پایه درگاه باید HTTPS عمومی با پورت "
                    "۴۴۳ باشد؛ آدرس داخلی/خصوصی قبول نمی‌شود.")
    return ""


def _parse_gateway_form(form, current, only_ids=None):
    """Merge submitted gateway fields into the stored config.

    Secret fields left blank keep their stored value.
    """
    import gateways as gw
    config = dict(current or {})
    for gateway_id, (_fa, _en, fields) in gw.GATEWAYS.items():
        if only_ids and gateway_id not in only_ids:
            continue
        if not any(key.startswith("gw_" + gateway_id + "_")
                   for key in form):
            # Not on this form (the main pay tab no longer
            # renders every gateway): keep it untouched
            # instead of disabling it.
            continue
        entry = dict(config.get(gateway_id) or {})
        entry["enabled"] = bool(form.get("gw_%s_enabled" % gateway_id))
        for field, _ffa, _fen, secret in fields:
            form_key = "gw_%s_%s" % (gateway_id, field)
            if secret and str(form.get(
                    "gw_%s_%s_clear" % (gateway_id, field))
                    or "") == "1":
                # Explicit clear: a leaked/rotated secret must
                # be removable, not only replaceable.
                entry[field] = ""
                continue
            if form_key not in form:
                continue
            value = (form.get(form_key) or "").strip()
            if value or not secret:
                # Blank non-secret fields clear too; a blank
                # secret keeps the stored one (it is never
                # rendered back into the form).
                entry[field] = value[:500]
        config[gateway_id] = entry
    return config



def _gateways_summary_html(lang, config, base):
    """Main pay tab: one status row per gateway linking to
    its own sub-tab, instead of rendering (and scanning)
    every gateway credential form on the main tab."""
    import gateways as gw
    en = lang == "en"
    rows = ""
    for gateway_id, (label_fa, label_en, _fields) in \
            gw.GATEWAYS.items():
        entry = (config or {}).get(gateway_id) or {}
        on = bool(entry.get("enabled"))
        rows += (
            '<div style="display:flex;gap:10px;flex-wrap:wrap;'
            'align-items:center;justify-content:space-between;'
            'padding:7px 0;border-top:'
            '1px solid rgba(128,128,128,.25)">'
            '<span>%s %s</span>'
            '<a class="btn small ghost" '
            'href="%s?tab=pay&amp;sub=%s">%s</a></div>' % (
                "🟢" if on else "⚪",
                esc(label_en if en else label_fa),
                esc(base), esc(gateway_id),
                ("Configure" if en else "تنظیم")))
    return ('<h3>%s</h3><p class="muted small">%s</p>%s' % (
        "Payment gateways (optional)" if en else
        "درگاه‌های پرداخت (اختیاری)",
        "Each gateway has its own page; open it to enter "
        "credentials and enable it." if en else
        "هر درگاه صفحهٔ خودش را دارد؛ برای وارد کردن مرچنت و "
        "روشن‌کردنش همان را باز کنید.", rows))


def _gateways_html(lang, config, only_ids=None):
    import gateways as gw
    en = lang == "en"
    if not gw.GATEWAYS:
        return ""
    blocks = []
    for gateway_id, (label_fa, label_en, fields) in \
            gw.GATEWAYS.items():
        if only_ids and gateway_id not in only_ids:
            continue
        entry = (config or {}).get(gateway_id) or {}
        inputs = []
        for field, ffa, fen, secret in fields:
            value = "" if secret else esc(entry.get(field) or "")
            placeholder = ("unchanged" if en else "بدون تغییر") \
                if secret and entry.get(field) else ""
            inputs.append(
                '<div><label for="gw-%s-%s">%s</label>'
                '<input type="%s" id="gw-%s-%s" '
                'aria-label="%s" '
                'name="gw_%s_%s" dir="ltr" autocomplete="off" '
                'value="%s" placeholder="%s"></div>'
                % (gateway_id, field,
                   esc(fen if en else ffa),
                   "password" if secret else "text",
                   gateway_id, field,
                   esc(fen if en else ffa),
                   gateway_id, field, value, placeholder))
            if secret and entry.get(field):
                inputs.append(
                    '<div><label class="check"><input '
                    'type="checkbox" name="gw_%s_%s_clear" '
                    'value="1"><span>%s</span></label></div>'
                    % (gateway_id, field,
                       "Clear saved value" if en else
                       "پاک کردن مقدار ذخیره‌شده"))
        blocks.append(
            '<fieldset class="gw"><legend>%s</legend>'
            '<label class="check"><input type="checkbox" '
            'name="gw_%s_enabled" value="1"%s><span>%s</span>'
            '</label><div class="grid2">%s</div></fieldset>'
            % (esc(label_en if en else label_fa), gateway_id,
               " checked" if entry.get("enabled") else "",
               "Enabled" if en else "فعال باشد",
               "".join(inputs)))
    return ('<h3>%s</h3><p class="muted small">%s</p>%s'
            % ("Payment gateways (optional)" if en else
               "درگاه‌های پرداخت (اختیاری)",
               "Each gateway is offered only when you enable it "
               "with your own merchant credentials; card-to-card "
               "and wallet have their own switches above." if en
               else
               "هر درگاه فقط وقتی فعال می‌شود که با مرچنت خودتان "
               "روشنش کنید؛ کارت‌به‌کارت و کیف پول کلید جدا "
               "دارند. برای "
               "بلوپال، واریزا، اطلس‌پی و ریالیت آدرس وب‌هوک را "
               "در پنل همان درگاه روی "
               "https://دامنه‌پنل/pay/callback/نام‌درگاه بگذارید "
               "(مثل blupal). درگاه سفارشی و کانکتور فقط آدرس "
               "HTTPS عمومی می‌گیرند و امضای HMAC، بررسی دقیق "
               "مبلغ/سفارش و استعلام سرور-به-سرور دارند.",
               "".join(blocks)))


def _discounts_html(conn, lang, owner, base, csrf,
                    mask_codes=False):
    # viewer/operator sessions see that codes exist and how
    # they perform, never the codes themselves (a code is a
    # bearer discount), and get no create/toggle/delete forms.
    en = lang == "en"
    rows = conn.execute(
        "SELECT * FROM sales_discounts WHERE owner=? "
        "ORDER BY created_at DESC", (owner,)).fetchall()
    items = []
    for d in rows:
        actions = "" if mask_codes else (
            '<form method="post" action="%s/sales/discounts/%s/'
            'toggle">%s<button class="btn small" type="submit">'
            '%s</button></form> '
            '<form method="post" action="%s/sales/discounts/%s/'
            'delete">%s<button class="btn small danger" '
            'type="submit">%s</button></form>' % (
                base.rsplit("/sales", 1)[0], d["id"],
                master.csrf_field(csrf),
                "Toggle" if en else "روشن/خاموش",
                base.rsplit("/sales", 1)[0], d["id"],
                master.csrf_field(csrf),
                "Delete" if en else "حذف"))
        items.append(
            '<tr><td><code>%s</code></td><td>%s</td><td>%d/%s</td>'
            '<td>%s</td><td>%s</td></tr>'
            % (esc("••••••" if mask_codes else d["code"]),
               esc(("%d%%" % d["percent"]) if d["percent"] else
                   fmt_price(d["amount"], lang)),
               d["used_count"],
               d["max_uses"] or "∞",
               (("on" if d["enabled"] else "off") if en else
                ("فعال" if d["enabled"] else "خاموش")) +
               ((" · " + fmt_jalali_ts(d["starts_at"], lang) + " → " +
                 fmt_jalali_ts(d["expires_at"], lang))
                if "starts_at" in d.keys() and d["starts_at"]
                and d["expires_at"] else ""),
               actions))
    if mask_codes:
        create_form = ""
    else:
        create_form = (
            '<form method="post" action="%s/sales/discounts/new">%s'
            '<div class="grid2"><div><label>%s</label>'
            '<input type="text" name="code" dir="ltr" required></div>'
            '<div><label>%s</label><input type="number" name="percent" '
            'min="0" max="100" dir="ltr" value="0"></div></div>'
            '<div class="grid2"><div><label>%s</label>'
            '<input type="number" name="amount" min="0" dir="ltr" '
            'value="0"></div>'
            '<div><label>%s</label><input type="number" '
            'name="max_uses" min="0" dir="ltr" value="0"></div></div>'
            '<div class="grid2"><div><label>%s</label>'
            '<input type="number" name="starts_in_days" min="0" '
            'dir="ltr" value="0"></div>'
            '<div><label>%s</label><input type="number" '
            'name="valid_days" min="0" dir="ltr" value="0"></div></div>'
            '<div class="form-foot"><button class="btn" type="submit">'
            '%s</button></div></form>'
            % (base.rsplit("/sales", 1)[0], master.csrf_field(csrf),
               "Code" if en else "کد",
               "Percent off" if en else "درصد تخفیف",
               "Amount off (Toman)" if en else "مبلغ تخفیف (تومان)",
               "Max uses (0=unlimited)" if en else
               "سقف استفاده (۰=نامحدود)",
               "Starts in days (0=now)" if en else
               "شروع از چند روز دیگر (۰=الان)",
               "Valid days (0=no expiry)" if en else
               "مدت اعتبار روز (۰=بدون انقضا)",
               "Add code" if en else "افزودن کد"))
    return (
        '<div class="card"><h2>%s</h2>%s'
        '<table class="table"><tbody>%s</tbody></table></div>'
        % ("Discount codes" if en else "کدهای تخفیف",
           create_form, "".join(items)))


def handle_discount_action(app, req, conn, owner, base,
                           discount_id, action):
    if action == "new" and req.form.get("gift_code"):
        code = re.sub(r"[^A-Za-z0-9_-]", "",
                      (req.form.get("gift_code") or "")
                      .strip()).upper()
        amount = parse_amount_text(req.form.get("gift_amount")) or 0
        max_uses = max(1, parse_amount_text(
            req.form.get("gift_max_uses")) or 1)
        valid_days = parse_amount_text(
            req.form.get("gift_valid_days")) or 0
        if not code or amount <= 0:
            return _sales_error(req, owner, base,
                                "کد هدیه نامعتبر است.")
        conn.execute(
            "INSERT INTO sales_gift_codes(id,owner,code,amount,"
            "max_uses,expires_at,enabled,created_at) "
            "VALUES(?,?,?,?,?,?,1,?) "
            "ON CONFLICT(owner,code) DO UPDATE SET "
            "amount=excluded.amount,max_uses=excluded.max_uses,"
            "expires_at=excluded.expires_at,enabled=1",
            (uuid.uuid4().hex, owner, code, amount, max_uses,
             app.now() + valid_days * 86400 if valid_days
             else None, app.now()))
        log_admin(conn, owner, "panel", "gift_code:new", code,
                  now=app.now())
        conn.commit()
        return master.redirect(
            req, base + "?tab=discount&msg=sales_saved")
    if action == "new":
        code = re.sub(r"[^A-Za-z0-9_-]", "",
                      (req.form.get("code") or "").strip()).upper()
        percent = max(0, min(100, parse_amount_text(
            req.form.get("percent")) or 0))
        amount = parse_amount_text(req.form.get("amount")) or 0
        max_uses = parse_amount_text(req.form.get("max_uses")) or 0
        if not code or (percent == 0 and amount == 0):
            return _sales_error(req, owner, base,
                                "کد تخفیف نامعتبر است.")
        starts_in = parse_amount_text(
            req.form.get("starts_in_days")) or 0
        valid_days = parse_amount_text(
            req.form.get("valid_days")) or 0
        starts_at = app.now() + starts_in * 86400
        conn.execute(
            "INSERT INTO sales_discounts(id,owner,code,percent,"
            "amount,max_uses,starts_at,expires_at,enabled,"
            "created_at) VALUES(?,?,?,?,?,?,?,?,1,?) "
            "ON CONFLICT(owner,code) DO UPDATE SET "
            "percent=excluded.percent,amount=excluded.amount,"
            "max_uses=excluded.max_uses,"
            "starts_at=excluded.starts_at,"
            "expires_at=excluded.expires_at,enabled=1",
            (uuid.uuid4().hex, owner, code, percent, amount,
             max_uses, starts_at,
             starts_at + valid_days * 86400 if valid_days
             else None, app.now()))
    elif action == "toggle":
        conn.execute(
            "UPDATE sales_discounts SET enabled=1-enabled "
            "WHERE id=? AND owner=?", (discount_id, owner))
    elif action == "delete":
        conn.execute(
            "DELETE FROM sales_discounts WHERE id=? AND owner=?",
            (discount_id, owner))
    else:
        return _sales_error(req, owner, base, "Invalid action.",
                            status=404)
    log_admin(conn, owner, "panel", "discount:" + action,
              discount_id or "", now=app.now())
    conn.commit()
    return master.redirect(req, base + "?tab=discount&msg=sales_saved")


def handle_gateway_callback(app, req, conn, gateway_id, order_id):
    """Gateway return/webhook: verify, approve once, deliver."""
    import gateways as gw
    params = dict(req.query or {})
    params.update(req.form or {})
    if isinstance(req.json_body, dict):
        params.update(req.json_body)
    # Round 56: Plisio/NOWPayments sign only the POST body.
    # Our own callback URL carries ?json=true, and merging the
    # query into params put json="true" inside the signed body,
    # so every real Plisio IPN failed verify_hash and paid
    # orders were never delivered. Keep body-only params for
    # signature verification (Go parity).
    body_params = dict(req.form or {})
    if isinstance(req.json_body, dict):
        body_params.update(req.json_body)
    params["_headers"] = {
        key[5:].replace("_", "-").lower(): value
        for key, value in (getattr(req, "environ", {}) or {}).items()
        if key.startswith("HTTP_")}
    params["_raw_body"] = getattr(req, "raw_body", b"") or b""
    params["_client_ip"] = getattr(req, "ip", "") or ""
    order = get_order(conn, order_id) if order_id else None
    if order is None and not order_id:
        # Webhooks registered in the gateway panel carry no order
        # id in the URL: resolve by the gateway reference (or the
        # order ref the gateway echoes back).
        data = params.get("data") if isinstance(
            params.get("data"), dict) else {}
        candidates = [params.get(key) for key in (
            "invoice_id", "slug", "txn_id", "orderId", "token",
            "id", "PaymentId", "PaymentID")]
        candidates += [data.get("id")]
        for candidate in candidates:
            if candidate in (None, "") or isinstance(
                    candidate, bool) or not isinstance(
                    candidate, (str, int)):
                continue
            # The candidate is attacker/gateway-controlled text:
            # escape LIKE wildcards so "%"/"_" cannot match an
            # arbitrary (newest) order, and require a UNIQUE
            # match -- the same gateway reference can exist
            # under several tenants (each with its own merchant
            # account), and picking the newest silently settled
            # one tenant's callback against another's order.
            # An exact ref beats prefix refs ("ref:extra"); an
            # ambiguous candidate selects nothing and the
            # order-ref echo below may still identify it.
            text = str(candidate)
            escaped = text.replace("\\", "\\\\") \
                .replace("%", "\\%").replace("_", "\\_")
            methods = ("gateway:" + gateway_id,
                       "split:gateway:" + gateway_id)
            exact = conn.execute(
                "SELECT * FROM sales_orders WHERE "
                "payment_method IN (?,?) AND gateway_ref=? "
                "LIMIT 2", methods + (text,)).fetchall()
            picked = exact or conn.execute(
                "SELECT * FROM sales_orders WHERE "
                "payment_method IN (?,?) AND "
                "gateway_ref LIKE ? ESCAPE '\\' LIMIT 2",
                methods + (escaped + ":%",)).fetchall()
            if len(picked) == 1:
                order = picked[0]
                order_id = order["id"]
                break
        if order is None:
            for key in ("order_id", "order_number",
                        "merchantOrderRef", "ref"):
                value = params.get(key) or data.get(key)
                if value:
                    row = get_order(conn, str(value))
                    if row is not None and row["payment_method"] in (
                            "gateway:" + gateway_id,
                            "split:gateway:" + gateway_id):
                        order = row
                        order_id = row["id"]
                        break
    # Return page: buyer's language, mobile viewport, and
    # channel-neutral delivery wording (the purchase may have
    # come from the mini app; the callback cannot tell, so the
    # page never claims delivery happened "in the bot").
    _page_texts = {
        "ok": ("✅ پرداخت موفق بود؛ سفارش شما فعال شد.",
               "✅ Payment successful; your order is active."),
        "undelivered": (
            "✅ پرداخت موفق بود، ولی تحویل خودکار انجام نشد؛ "
            "پشتیبانی پیگیری می‌کند.",
            "✅ Payment successful, but automatic delivery "
            "did not finish; support will follow up."),
        "fail": ("❌ پرداخت تأیید نشد؛ اگر مبلغ کم شده، با "
                 "پشتیبانی در تماس باشید.",
                 "❌ Payment was not confirmed; if money was "
                 "deducted, contact support."),
        "recorded": (
            "✅ پرداخت شما ثبت شد؛ سفارش نیازمند پیگیری "
            "پشتیبانی است و به‌زودی بررسی می‌شود.",
            "✅ Your payment was recorded; the order needs "
            "support follow-up and will be checked soon."),
        "claimed": (
            "✅ پرداخت موفق بود؛ تحویل سفارش را بررسی کنید.",
            "✅ Payment successful; please check your order "
            "delivery."),
    }
    page_ok = "ok"
    page_undelivered = "undelivered"
    page_fail = "fail"

    def respond_page(text, status=200):
        lang = "fa"
        if order is not None:
            lang = buyer_lang(conn, order["owner"],
                              order["telegram_user_id"])
        elif getattr(req, "lang", "fa") == "en":
            lang = "en"
        en = lang == "en"
        if text in _page_texts:
            text = _page_texts[text][1 if en else 0]
        body = (
            '<!doctype html><html lang="%s" dir="%s"><head>'
            '<meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,'
            'initial-scale=1">'
            '<title>%s</title>'
            '</head><body style="font-family:sans-serif;'
            'text-align:center;padding:3rem"><h2>%s</h2>'
            '<p>%s</p></body></html>'
            % ("en" if en else "fa",
               "ltr" if en else "rtl",
               "Payment" if en else "پرداخت",
               esc(text),
               "You can close this page and return to the bot "
               "or mini app." if en else
               "می‌توانید این صفحه را ببندید و به ربات یا "
               "مینی‌اپ برگردید."))
        return master.respond(req, status, body)
    if order is None or order["payment_method"] not in (
            "gateway:" + gateway_id,
            "split:gateway:" + gateway_id):
        return respond_page(page_fail, 404)
    # Claim one attempt from the per-order budget before any
    # verify call or admin alert: an unauthenticated caller who
    # knows/guesses an order id must not be able to hammer the
    # gateway verify API (or spam admin notifications on the
    # unverifiable path) without bound.
    if not claim_gateway_callback_attempt(conn, order, app.now()):
        return respond_page(page_fail, 429)
    settings = settings_for(app, conn, order["owner"])
    config = ((settings or {}).get("gateways") or {}).get(
        gateway_id) or {}
    if not gw.gateway_ready(gateway_id, config):
        # Credentials were removed after this order was created,
        # so the payment cannot be verified here. Never lose it
        # silently: record the gateway reference the callback
        # carries and alert the admins for manual settlement.
        # (A merely disabled gateway with credentials intact
        # still verifies/settles below: disabling stops NEW
        # checkouts, it must not swallow money already paid for
        # an order created while the gateway was enabled.)
        order = get_order(conn, order_id) or order
        if order["status"] == "approved":
            # Already delivered: an unverifiable replay proves
            # nothing and gets no manual-review blessing.
            return respond_page(page_fail, 400)
        candidate = ""
        for key in ("Authority", "authority", "ref_id", "txn_id",
                    "transaction_id", "invoice_id", "token", "id",
                    "PaymentId", "PaymentID", "slug"):
            value = params.get(key)
            if value not in (None, ""):
                candidate = str(value)[:200]
                break
        if candidate and order["status"] != "approved":
            claim_gateway_txn(conn, order, candidate,
                              only_if_empty=True)
        log_admin(conn, order["owner"], "gateway",
                  "gateway_callback_unverifiable",
                  "%s %s" % (order_code(order["id"]),
                             candidate or "-"), now=app.now())
        conn.commit()
        try:
            bot = DnsSalesBot(app, order["owner"],
                              transport=app.telegram_transport())
            token = (settings or {}).get("token")
            if token:
                bot.notify_admins(
                    conn, settings, token,
                    "⚠️ پرداخت درگاه قابل تأیید خودکار نیست "
                    "(تنظیمات درگاه حذف/ناقص شده)؛ بررسی دستی "
                    "لازم است.\nسفارش: <code>%s</code>\n"
                    "مبلغ درگاه: %s تومان\nمرجع: <code>%s</code>"
                    % (esc(order_code(order["id"])),
                       "{:,}".format(
                           order_external_amount(order)),
                       esc(candidate or "-")))
        except Exception:
            pass
        return respond_page("recorded")
    try:
        # Verify only the external share: a split order's wallet
        # share was already deducted at creation and never went
        # through the gateway.
        verify_params = params
        if gateway_id in ("plisio", "nowpayments"):
            verify_params = dict(body_params)
            for key in ("_headers", "_raw_body", "_client_ip"):
                verify_params[key] = params.get(key)
        ok, txn = gw.verify_payment(
            gateway_id, config, order_external_amount(order),
            dict(order), verify_params, http=app.gateway_http())
    except Exception:
        ok, txn = False, ""
    # Verify is a network call: the order may have been approved
    # by a concurrent callback, rejected by an admin or expired
    # while it ran. Every status decision below must use the
    # fresh row -- the stale one auto-delivered over a rejection,
    # skipped the late-payment credit for an order that expired
    # mid-verify, and re-delivered an already-approved order.
    fresh = get_order(conn, order_id)
    if fresh is None:
        return respond_page(page_fail, 404)
    order = fresh
    if order["status"] == "approved":
        # A duplicate callback only gets the success page when
        # it actually verifies (or carries the recorded
        # transaction id); a bare replay of the return URL
        # proves nothing.
        stored_txn = str(order["gateway_txn"] or "") \
            if "gateway_txn" in order.keys() else ""
        param_values = {str(v) for v in params.values()
                        if isinstance(v, (str, int))}
        if ok or (stored_txn and stored_txn in param_values):
            # Approved is not delivered: only a recorded
            # delivery earns the delivered page.
            return respond_page(
                page_ok if order["delivered_at"]
                else page_undelivered)
        return respond_page(page_fail, 400)
    if not ok:
        return respond_page(page_fail)
    # Round 86: awaiting_payment (legacy/imported) settles
    # like pending; approve_order normalizes it atomically.
    if order["status"] not in ("pending", "awaiting_payment"):
        # Paid after the order was rejected/expired: never lose
        # the money silently and never auto-deliver over an
        # admin's rejection. An EXPIRED order (nobody rejected
        # it; the buyer just paid late) credits the external
        # share to the buyer wallet exactly once -- the txn
        # claim and the credit commit together, and a duplicate
        # callback finds the late_payment row and does nothing.
        # Anything else (admin rejection, panel/reseller kinds,
        # no txn to dedupe on, no wallet row) is recorded and
        # alerted for manual delivery/refund.
        credited = 0
        already = bool(conn.execute(
            "SELECT 1 FROM sales_wallet_tx WHERE scope=? AND "
            "order_id=? AND kind='late_payment'",
            (order["owner"], order["id"])).fetchone())
        if txn and not already and \
                order["decided_by"] == "expired" and \
                order["kind"] in ("dns", "wallet") and \
                order_external_amount(order) > 0 and \
                claim_gateway_txn(conn, order, txn,
                                  only_if_empty=True):
            try:
                wallet_move(conn, order["owner"],
                            order["telegram_user_id"],
                            order_external_amount(order),
                            "late_payment", order["id"],
                            now=app.now())
                conn.commit()
                credited = order_external_amount(order)
            except Exception:
                conn.rollback()
        if not credited and not already and txn and \
                claim_gateway_txn(conn, order, txn,
                                  only_if_empty=True):
            conn.commit()
        try:
            bot = DnsSalesBot(app, order["owner"],
                              transport=app.telegram_transport())
            token = (settings or {}).get("token") or ""
            if token and credited:
                try:
                    bot.send(
                        token, order["telegram_user_id"],
                        "✅ پرداخت دیرهنگام سفارش منقضی "
                        "<code>%s</code> به کیف پول شما برگشت: "
                        "%s تومان. می‌توانید دوباره خرید کنید."
                        % (esc(order_code(order["id"])),
                           "{:,}".format(credited)))
                except Exception:
                    pass
            if token:
                bot.notify_admins(
                    conn, settings, token,
                    ("✅ پرداخت دیرهنگام سفارش منقضی به کیف پول "
                     "خریدار برگشت.\n" if credited else
                     "⚠️ پرداخت درگاه برای سفارش ردشده/منقضی ثبت شد؛ "
                     "تحویل دستی یا بازپرداخت لازم است.\n") +
                    "سفارش: <code>%s</code>\nمبلغ درگاه: %s تومان%s\n"
                    "تراکنش: <code>%s</code>" % (
                        esc(order_code(order["id"])),
                        "{:,}".format(
                            order_external_amount(order)),
                        ("\n" + esc(order_split_text(order)) +
                         " (سهم کیف پول هنگام رد/انقضا برگشته است)")
                        if order_split_text(order) else "",
                        esc(txn or "-")))
        except Exception:
            pass
        return respond_page("recorded")
    if txn:
        # Atomic unique claim before approval: one payment can
        # approve exactly one order, even under concurrent
        # callbacks or when the holder is not approved yet.
        if not claim_gateway_txn(conn, order, txn):
            conn.rollback()
            return respond_page(page_fail)
        conn.commit()
    bot = DnsSalesBot(app, order["owner"],
                      transport=app.telegram_transport())
    lang = bot.lang_of(conn, order["telegram_user_id"])
    try:
        order, delivery = approve_order(
            app, conn, order_id, "gateway:" + gateway_id, lang=lang)
    except ProvisionError:
        conn.rollback()
        return respond_page(page_undelivered)
    conn.commit()
    post_trust_purchase(app, conn, order)
    token = (settings or {}).get("token") or ""
    delivered = False
    delivery_claimed_elsewhere = False
    if token:
        # Claim the delivery atomically: a concurrent callback
        # that also verified (and got the redelivery text from
        # approve_order) must not send the same delivery twice.
        claim_at = claim_order_delivery(conn, order_id, app.now())
        conn.commit()
        if claim_at is not None:
            try:
                bot.send(token, order["telegram_user_id"],
                         "🧾 <code>%s</code>\n\n%s" % (
                             esc(order_code(order["id"])),
                             delivery),
                         kb([btn(tr(lang, "menu"), "ds:menu")]),
                         effect_id=effect_id_for(
                             settings,
                             order_effect_section(
                                 order["kind"])))
            except RuntimeError as exc:
                # Send failed: release the claim so a later
                # callback / admin redelivery can deliver, and
                # record why -- the page below must not claim
                # a delivery that never landed.
                release_order_delivery(
                    conn, order_id, claim_at,
                    master._sanitize_bot_error(exc, token))
                conn.commit()
            else:
                delivered = True
            bot.notify_admin_order(conn, settings, token, order)
        else:
            delivery_claimed_elsewhere = True
    else:
        conn.execute(
            "UPDATE sales_orders SET delivery_error=? WHERE id=?",
            ("bot token missing", order_id))
        conn.commit()
    if delivered:
        return respond_page(page_ok)
    if delivery_claimed_elsewhere:
        # A concurrent callback holds the delivery claim; this
        # page cannot honestly say it landed yet.
        return respond_page("claimed")
    return respond_page(page_undelivered)


def handle_reseller_wallet(app, req, conn, reseller):
    """Panel wallet page inside the reseller web panel: balance,
    ledger and charge (card receipt or gateway) into this panel's
    own wallet only."""
    lang = getattr(req, "lang", "fa")
    en = lang == "en"
    now = app.now()
    wallet, active = master.reseller_wallet_state(
        conn, reseller, now)
    conn.commit()
    prices = master.payg_prices(conn)
    settings = main_settings(app, conn)
    methods = payment_methods(settings, "panel_wallet")
    error = ""
    notice = ""
    if req.method == "POST":
        if wallet["billing_mode"] == "manual" and req.csrf_ok():
            error = ("این پنل دستی است و کیف پول ندارد؛ برای "
                     "تمدید محصول دستی بخرید.")
        elif not req.csrf_ok():
            error = "درخواست نامعتبر است (CSRF)."
        else:
            amount = parse_amount_text(
                req.form.get("amount"), max_abs=10 ** 10) or 0
            method = (req.form.get("method") or "card").strip()
            if not claim_form_token(
                    conn, req.form.get("form_token"), now=now):
                conn.rollback()
                error = "این فرم قبلاً ارسال شده است."
            elif amount < prices["min_charge"]:
                error = ("حداقل شارژ کیف پول پنل %s تومان است."
                         % "{:,}".format(prices["min_charge"]))
            elif method not in [m for m, _l in methods]:
                error = "این روش پرداخت فعال نیست."
            elif method == "card":
                receipt = (req.form.get("receipt_image")
                           or "").strip()
                if not validate_image_data(receipt):
                    error = ("📷 فقط عکس رسید قبول می‌شود؛ عکس "
                             "رسید کارت‌به‌کارت را انتخاب کنید "
                             "(PNG/JPEG/WebP تا ۶۰۰ کیلوبایت).")
                else:
                    try:
                        order = create_panel_wallet_order(
                            conn, amount,
                            reseller["telegram_user_id"] or
                            ("web:" + reseller["id"]),
                            reseller["id"],
                            receipt_file_id=receipt,
                            receipt_kind="photo", now=now)
                    except ProvisionError as exc:
                        conn.rollback()
                        error = str(exc)
                        order = None
                    if order is not None:
                        conn.commit()
                        bot = DnsSalesBot(
                            app, MAIN,
                            transport=app.telegram_transport())
                        notified = 0
                        if settings.get("token"):
                            notified = bot.notify_admin_order(
                                conn, settings,
                                settings["token"], order)
                        notice = (
                            "🧾 رسید شارژ سفارش %s ثبت شد و در "
                            "انتظار تأیید مدیر است."
                            % order_code(order["id"])
                            if notified else
                            "🧾 رسید شارژ سفارش %s در پنل مدیر "
                            "ثبت شد، ولی اعلان تلگرام مدیر ارسال "
                            "نشد؛ اگر تأیید طول کشید به پشتیبانی "
                            "پیام دهید و کد سفارش را بگویید."
                            % order_code(order["id"]))
            else:
                gateway_id = method.split(":", 1)[1]
                import gateways as gw
                try:
                    order = create_panel_wallet_order(
                        conn, amount,
                        reseller["telegram_user_id"] or
                        ("web:" + reseller["id"]), reseller["id"],
                        payment_method=method, now=now)
                except ProvisionError as exc:
                    conn.rollback()
                    error = str(exc)
                    order = None
                if order is not None:
                    conn.commit()
                    callback = gateway_callback_url(
                        app, conn, MAIN, gateway_id, order["id"])
                    gateway_config = (
                        settings.get("gateways") or {}).get(
                            gateway_id)
                    gateway_rate = gw.configured_rate(
                        gateway_id, gateway_config)
                    try:
                        result = gw.create_payment(
                            gateway_id, gateway_config,
                            amount, order["id"], callback,
                            http=app.gateway_http(), lang=lang)
                        url, ref = result[0], result[1]
                        note = result[2] if len(result) > 2 else ""
                    except Exception:
                        reject_order(conn, order["id"], "gateway",
                                     now=now)
                        conn.commit()
                        error = "ساخت لینک پرداخت ناموفق بود."
                    else:
                        conn.execute(
                            "UPDATE sales_orders SET gateway_ref=?,"
                            "gateway_rate=?,updated_at=? "
                            "WHERE id=?",
                            (ref, gateway_rate, now, order["id"]))
                        conn.commit()
                        if url:
                            return master.redirect(req, url)
                        # Card-based gateways (Residesh) have no
                        # payment page: the note IS the payment
                        # instruction (exact amount + card).
                        # Dropping it left the reseller with a
                        # pending order and no way to pay. The
                        # alert escapes text, so strip our own
                        # <code> markup and unescape the
                        # gateway-supplied fields back to plain.
                        plain_note = html.unescape(re.sub(
                            r"</?code>", "", note or ""))
                        notice = ("سفارش پرداخت ساخته شد."
                                  + ("\n" + plain_note
                                     if plain_note else ""))
        wallet, active = master.reseller_wallet_state(
            conn, reseller, now)
        conn.commit()
    txs = conn.execute(
        "SELECT * FROM reseller_wallet_tx WHERE reseller_id=? "
        "ORDER BY created_at DESC LIMIT 30",
        (reseller["id"],)).fetchall()
    kind_labels = {"charge": "شارژ", "usage": "هزینهٔ استفاده",
                   "manual": "تنظیم مدیر"}
    tx_items = "".join(
        '<tr><td>%s</td><td>%s</td><td dir="ltr">%s</td>'
        '<td dir="ltr">%s</td></tr>' % (
            esc(fmt_jalali_ts(t["created_at"], lang)),
            esc(kind_labels.get(t["kind"], wallet_tx_label(t["kind"]))),
            esc(("+" if t["amount_micro"] > 0 else "") +
                master.fmt_micro(t["amount_micro"])),
            esc(master.fmt_micro(t["balance_after_micro"])))
        for t in txs)
    if not tx_items:
        tx_items = ('<tr><td colspan="4" class="muted">'
                    'هنوز تراکنشی نیست.</td></tr>')
    method_options = "".join(
        '<option value="%s">%s</option>' % (esc(m), esc(label))
        for m, label in methods)
    mode_text = {
        "legacy": "این پنل از مدل قبلی است و فعلاً هزینه‌ای از "
                  "کیف پول کم نمی‌شود. شارژ کیف پول، پنل را به "
                  "مدل Pay as you go می‌برد.",
        "trial": "تست رایگان فعال است؛ در مدت تست هزینه‌ای کم "
                 "نمی‌شود.",
        "payg": "هزینهٔ ثابت پنل و هر کاربر فعال دقیقه‌ای از "
                "همین کیف پول کم می‌شود.",
        "manual": "این پنل دستی است و کیف پول ندارد؛ مدت و "
                  "حجم ثابت دارد و برای تمدید باید محصول "
                  "دستی بخرید.",
    }.get(wallet["billing_mode"], "")
    is_manual = wallet["billing_mode"] == "manual"
    card_note = ""
    if any(m == "card" for m, _l in methods):
        card_note = (
            '<p class="muted small">کارت‌به‌کارت: '
            '<span class="mono" dir="ltr">%s</span> به نام %s — '
            'بعد از واریز، فقط عکس رسید را انتخاب کنید؛ متن قبول نمی‌شود.</p>'
            % (esc(grouped_card(settings.get("card_number") or "")),
               esc(settings.get("card_holder") or "—")))
    if is_manual:
        _end = master._row_value(reseller, "panel_offer_expires_at") \
            or reseller["expires_at"]
        _used = master.manual_projected_used(
            conn, wallet, reseller["id"])
        stats_html = (
            '<div class="stats">'
            '<div class="stat"><div class="label">نوع پنل</div>'
            '<div class="value">دستی</div></div>'
            '<div class="stat"><div class="label">وضعیت پنل</div>'
            '<div class="value">%s</div></div>'
            '<div class="stat"><div class="label">پایان مدت</div>'
            '<div class="value">%s</div></div>'
            '<div class="stat"><div class="label">حجم مصرفی / سقف</div>'
            '<div class="value">%s / %s</div></div></div>'
            % ("فعال" if active else "متوقف",
               esc(fmt_jalali_ts(_end, lang)) if _end
               else "نامحدود",
               esc(master.human_bytes(_used)),
               esc(master.human_bytes(
                   reseller["traffic_cap_bytes"]))
               if reseller["traffic_cap_bytes"] else "نامحدود"))
        charge_html = (
            '<div class="card"><h2>تمدید پنل دستی</h2>'
            '<p class="muted">این پنل کیف پول ندارد و شارژ '
            'ساعتی نمی‌شود؛ برای ادامه، محصول دستی را از '
            'ربات اصلی تمدید کنید.</p></div>')
    else:
        stats_html = (
            '<div class="stats">'
            '<div class="stat"><div class="label">موجودی</div>'
            '<div class="value">%s تومان</div></div>'
            '<div class="stat"><div class="label">وضعیت پنل</div>'
            '<div class="value">%s</div></div>'
            '<div class="stat"><div class="label">هزینهٔ ثابت</div>'
            '<div class="value">%s تومان/ساعت</div></div>'
            '<div class="stat"><div class="label">هر کاربر فعال</div>'
            '<div class="value">%s تومان/ساعت</div></div></div>'
            % (esc(master.fmt_micro(wallet["balance_micro"])),
               "فعال" if active else "متوقف",
               "{:,}".format(prices["fixed_hourly"]),
               "{:,}".format(prices["user_hourly"])))
        charge_html = (
            '<div class="card"><h2>شارژ کیف پول پنل</h2>'
            + '<div class="offer-quick-row">%s</div>' % "".join(
                '<button class="btn ghost small" type="button" '
                'onclick="document.querySelector('
                '\'input[name=amount]\').value=%d">%s تومان</button>'
                % (amount, "{:,}".format(amount))
                for amount in effective_charge_amounts(
                    (settings.get("config") or {}).get(
                        "charge_amounts"), prices["min_charge"]))
            + '<form method="post" action="/reseller/wallet">%s'
            '<input type="hidden" name="form_token" value="%s">'
            '<div class="grid2"><div><label>مبلغ (تومان، حداقل %s)'
            '</label><input type="number" name="amount" dir="ltr" '
            'min="%d" required></div>'
            '<div><label>روش پرداخت</label><select name="method">%s'
            '</select></div></div>'
            '<div><label>📷 عکس رسید کارت‌به‌کارت</label>'
            '<input type="file" id="receipt-file" '
            'accept="image/png,image/jpeg,image/webp">'
            '<input type="hidden" name="receipt_image" '
            'id="receipt-image" value="">'
            '<p class="muted small" id="receipt-name">فقط عکس '
            'رسید قبول می‌شود؛ متن قبول نمی‌شود.</p>'
            '<script>document.getElementById('
            "'receipt-file').addEventListener('change',function(){"
            'var f=this.files[0];if(!f)return;'
            'if(f.size>600*1024){alert('
            "'عکس رسید حداکثر ۶۰۰ کیلوبایت باشد.');"
            'this.value="";return}'
            'var r=new FileReader();r.onload=function(){'
            'document.getElementById('
            "'receipt-image').value=r.result;"
            'document.getElementById('
            "'receipt-name').textContent='عکس انتخاب شد: '+f.name};"
            'r.readAsDataURL(f)});</script></div>%s'
            '<div class="form-foot"><button class="btn" '
            'type="submit">شارژ کیف پول پنل</button></div></form></div>'
            % (master.csrf_field(req.csrf_token()),
               uuid.uuid4().hex,
               "{:,}".format(prices["min_charge"]),
               prices["min_charge"], method_options, card_note))
    body = (
        (master.alert_html("err", error) if error else "")
        + (master.alert_html("ok", notice) if notice else "")
        + '<div class="page-head"><div><h1>%s</h1>'
        '<div class="sub">%s</div></div></div>'
        % ("پنل دستی" if is_manual else "کیف پول پنل",
           esc(mode_text))
        + stats_html + charge_html
        + '<div class="card"><h2>تراکنش‌ها</h2>'
        '<div class="table-wrap"><table class="responsive">'
        '<thead><tr><th>زمان</th><th>نوع</th><th>مبلغ (تومان)</th>'
        '<th>موجودی بعد (تومان)</th></tr></thead>'
        '<tbody>%s</tbody></table></div></div>' % tx_items)
    return master.respond(
        req, 200, master.reseller_page(
            req, reseller,
            "پنل دستی" if is_manual else "کیف پول پنل", body,
            csrf=req.csrf_token()))


def _wallet_html(conn, lang, owner, base, csrf):
    """Buyer wallets of this seller: balances, recent moves and a
    manual adjustment, all inside the same panel."""
    en = lang == "en"
    rows = conn.execute(
        "SELECT telegram_user_id,username,balance FROM "
        "sales_bot_users WHERE scope=? AND balance<>0 "
        "ORDER BY balance DESC LIMIT 20", (owner,)).fetchall()
    total = conn.execute(
        "SELECT COALESCE(SUM(balance),0) AS s FROM sales_bot_users "
        "WHERE scope=?", (owner,)).fetchone()["s"]
    items = "".join(
        '<tr><td dir="ltr">%s</td><td>%s</td><td>%s</td></tr>' % (
            esc(r["telegram_user_id"]),
            esc("@" + r["username"] if r["username"] else "—"),
            esc(fmt_price(r["balance"], lang))) for r in rows)
    if not items:
        items = '<tr><td colspan="3" class="muted">%s</td></tr>' % (
            "No wallet balance yet." if en
            else "هنوز موجودی کیف پولی نیست.")
    tx = conn.execute(
        "SELECT * FROM sales_wallet_tx WHERE scope=? "
        "ORDER BY created_at DESC LIMIT 10", (owner,)).fetchall()
    tx_items = "".join(
        '<tr><td dir="ltr">%s</td><td>%s</td><td>%s</td></tr>' % (
            esc(t["telegram_user_id"]), esc(wallet_tx_label(t["kind"], lang)),
            esc(fmt_price(t["amount"], lang))) for t in tx)
    return (
        '<div class="card"><h2>%s</h2>'
        '<p class="muted small">%s: <b>%s</b></p>'
        '<table class="tbl"><tr><th>Telegram ID</th><th>%s</th>'
        '<th>%s</th></tr>%s</table>'
        '<h3>%s</h3><table class="tbl"><tr><th>Telegram ID</th>'
        '<th>%s</th><th>%s</th></tr>%s</table>'
        '<form method="post" action="%s">%s'
        '<input type="hidden" name="wallet_form" value="1">'
        '<input type="hidden" name="form_token" value="%s">'
        '<div class="grid2"><div><label>%s</label>'
        '<input type="text" name="wallet_user_id" dir="ltr" '
        'inputmode="numeric"></div>'
        '<div><label>%s</label>'
        '<input type="text" name="wallet_amount" dir="ltr" '
        'inputmode="numeric" placeholder="+50000 / -50000">'
        '</div></div>'
        '<div class="form-foot"><button class="btn" type="submit">'
        '%s</button></div></form></div>'
        % ("Buyer wallets" if en else "کیف پول خریداران",
           "Total balance" if en else "مجموع موجودی",
           esc(fmt_price(total, lang)),
           "Username" if en else "یوزرنیم",
           "Balance" if en else "موجودی", items,
           "Recent wallet moves" if en else "آخرین تراکنش‌های کیف پول",
           "Kind" if en else "نوع",
           "Amount" if en else "مبلغ", tx_items,
           base, master.csrf_field(csrf), uuid.uuid4().hex,
           "Telegram numeric ID" if en else "آیدی عددی تلگرام",
           "Amount Toman (+ credit / - debit)" if en
           else "مبلغ تومان (+ شارژ / − کسر)",
           "Apply" if en else "اعمال"))


def _tickets_html(conn, lang, owner, base="", csrf="", status=""):
    en = lang == "en"
    try:
        sql = "SELECT * FROM sales_tickets WHERE scope=?"
        params = [owner]
        if status in ("open", "answered", "closed"):
            sql += " AND status=?"
            params.append(status)
        sql += (" ORDER BY CASE status WHEN 'open' THEN 0 ELSE 1 "
                "END, created_at DESC LIMIT 30")
        rows = conn.execute(sql, params).fetchall()
    except Exception:
        rows = []
    items = ""
    for r in rows:
        actions = ""
        # Round 78: answered tickets keep reply/close actions.
        if base and csrf and r["status"] in ("open", "answered"):
            actions = (
                '<form method="post" action="%s">%s'
                '<input type="hidden" name="section" '
                'value="tickets">'
                '<input type="hidden" name="ticket_id" value="%s">'
                '<input type="text" name="reply_text" '
                'placeholder="%s">'
                '<button class="btn small" type="submit" '
                'name="action" value="reply">%s</button> '
                '<button class="btn small ghost" type="submit" '
                'name="action" value="close">%s</button></form>' % (
                    base, master.csrf_field(csrf), esc(r["id"]),
                    "Reply…" if en else "پاسخ…",
                    "Reply" if en else "پاسخ",
                    "Close" if en else "بستن"))
        items += (
            '<tr><td dir="ltr">%s</td><td>%s</td><td>%s</td>'
            '<td>%s</td><td>%s</td></tr>' % (
                esc(r["telegram_user_id"]),
                esc("@" + r["username"] if r["username"] else "—"),
                esc((r["text"] or "")[:300] +
                    (" 📷" if r["has_photo"] else "")),
                esc(ticket_status_text(r["status"], lang)),
                actions))
    if not items:
        items = '<tr><td colspan="5" class="muted">%s</td></tr>' % (
            "No support ticket yet." if en
            else "هنوز تیکتی ثبت نشده است.")
    return (
        '<div class="card"><h2>%s</h2>'
        '<p class="muted small">%s</p>'
        '<div class="table-wrap"><table class="responsive">'
        '<thead><tr><th>Telegram ID</th><th>%s</th><th>%s</th>'
        '<th>%s</th><th></th></tr></thead>'
        '<tbody>%s</tbody></table></div></div>'
        % ("Support tickets" if en else "تیکت‌های پشتیبانی",
           "Reply here or in the bot; the buyer gets it in the "
           "bot." if en else
           "پاسخ را همین‌جا یا در ربات بدهید؛ خریدار در ربات "
           "می‌گیرد." + (
               ' <a href="%s?tab=tickets">همه</a> · '
               '<a href="%s?tab=tickets&tstatus=open">باز</a> · '
               '<a href="%s?tab=tickets&tstatus=answered">'
               'پاسخ‌داده‌شده</a> · '
               '<a href="%s?tab=tickets&tstatus=closed">'
               'بسته‌شده</a>' % (base, base, base, base)
               if base and not en else ""),
           "Username" if en else "یوزرنیم",
           "Message" if en else "پیام",
           "Status" if en else "وضعیت", items))

def handle_wallet_adjust(app, conn, owner, form):
    """Manual wallet credit/debit from the panel. Returns bool."""
    user_id = re.sub(r"\D", "", form.get("wallet_user_id") or "")
    # Accept what an admin actually types/pastes: grouped digits
    # (50,000 / ۵۰٬۰۰۰) and an explicit +/- sign. Anything else
    # (decimals, text) is rejected instead of silently mangled.
    raw = (form.get("wallet_amount") or "").strip().translate(
        str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩",
                       "01234567890123456789"))
    raw = re.sub(r"[\s,٬_]", "", raw)
    if not re.fullmatch(r"[+-]?\d+", raw or ""):
        return False
    amount = int(raw)
    if not user_id or amount == 0 or abs(amount) > 100000000:
        return False
    now = app.now()
    if not claim_form_token(conn, form.get("form_token"),
                            now=now):
        conn.rollback()
        return False
    conn.execute(
        "INSERT OR IGNORE INTO sales_bot_users(scope,"
        "telegram_user_id,username,lang,first_seen_at,updated_at) "
        "VALUES(?,?,'','fa',?,?)", (owner, user_id, now, now))
    try:
        wallet_move(conn, owner, user_id, amount, "manual",
                    now=now)
    except ProvisionError:
        conn.rollback()
        return False
    conn.commit()
    return True


SALES_TABS_MAIN = (
    ("readiness", "آمادگی فروش", "Sales readiness"),
    ("sales", "فروش و حالت فروش", "Sales & sell mode"),
    ("pay", "روش‌های پرداخت و درگاه‌ها", "Payment & gateways"),
    ("plans", "پلن‌ها و قیمت‌ها", "Plans & prices"),
    ("panel", "پنل نمایندگی", "Reseller panel"),
    ("wallet", "کیف پول", "Wallet"),
    ("discount", "تخفیف، کمپین و کمیسیون",
     "Discount, campaign & commission"),
    ("tickets", "تیکت‌ها", "Tickets"),
    ("texts", "بنر و متن‌ها", "Banner & texts"),
    ("appearance", "ظاهر و چیدمان", "Appearance & layout"),
    ("join", "جوین اجباری", "Forced join"),
    ("bcast", "پیام همگانی", "Broadcast"),
    ("stats", "آمار، گزارش و سفارش‌ها", "Stats, report & orders"),
    ("users", "کاربران و جست‌وجو", "Users & search"),
    ("admins", "ادمین‌های ربات", "Bot admins"),
    ("tools", "بکاپ و لاگ", "Backup & log"),
    ("education", "آموزش", "Guides"),
    ("features", "مرکز قابلیت‌ها", "Feature centre"),
)
SALES_TABS_RESELLER = tuple(
    tab for tab in SALES_TABS_MAIN if tab[0] != "panel")


# Faoxima-like tree: مدیریت / پیکربندی / تنظیمات with expandable
# sub-options under تنظیمات; each sub-option is its own clean page.
SALES_TREE = (
    ("مدیریت", "Management", (
        ("readiness", "", "🚦 آمادگی فروش", "Sales readiness"),
        ("stats", "", "📊 آمار و سفارش‌ها", "Stats & orders"),
        ("users", "", "👥 کاربران", "Users"),
        ("tickets", "", "🎫 تیکت‌ها", "Tickets"),
        ("bcast", "", "📣 پیام همگانی", "Broadcast"),
    )),
    ("پیکربندی", "Configuration", (
        ("sales", "", "🏪 فروش و حالت فروش", "Sales & sell mode"),
        ("plans", "", "🏷 پلن‌ها و قیمت‌ها", "Plans & prices"),
        ("panel", "", "👑 پنل نمایندگی", "Reseller panel"),
        ("pay", "", "💳 روش‌های پرداخت", "Payment methods"),
        ("wallet", "", "👛 کیف پول", "Wallet"),
        ("discount", "", "🎁 تخفیف، کمپین و کمیسیون",
         "Discount & commission"),
        ("join", "", "🔗 جوین اجباری", "Forced join"),
        ("admins", "", "🛡 ادمین‌های ربات", "Bot admins"),
        ("education", "", "📚 آموزش", "Guides"),
        ("features", "", "🎛 مرکز قابلیت‌ها", "Feature centre"),
        ("tools", "", "💾 بکاپ و لاگ", "Backup & log"),
    )),
)
SALES_SETTINGS_TREE = (
    ("texts", "", "T متن‌های ربات", "Bot texts"),
    ("appearance", "keyboard", "⌨️ چیدمان کیبورد",
     "Keyboard layout"),
    ("appearance", "menu", "🧩 منوی سفارشی", "Custom menu"),
    ("appearance", "account", "👤 چیدمان حساب",
     "Account layout"),
    ("appearance", "colors", "🎨 رنگ‌بندی دکمه‌ها",
     "Button colors"),
    ("appearance", "look", "✨ تنظیمات ظاهر", "Appearance"),
    ("appearance", "misc", "⚙️ تنظیمات متفرقه", "Misc"),
    ("appearance", "trust", "🛡 کانال اعتماد", "Trust channel"),
    ("appearance", "banners", "🖼 تنظیم بنر", "Banners"),
) + tuple(
    # Server parity: every one of the 15 payment gateways is
    # its own settings-tree entry (its own clean sub-page),
    # not just the two custom ones.
    ("pay", _gw_id,
     ("🖥 " if _gw_id == "custom_api" else
      "🔗 " if _gw_id == "payment_connector" else "💳 ")
     + _gw_labels[0],
     _gw_labels[1])
    for _gw_id, _gw_labels in _gateways.GATEWAYS.items())


def _sales_tabs(lang, base, tab, scope, sub=""):
    tabs = SALES_TABS_MAIN if scope == MAIN else \
        SALES_TABS_RESELLER
    valid = {t[0] for t in tabs}
    en = lang == "en"

    def link(key, item_sub, label_fa, label_en):
        if key not in valid:
            return ""
        href = "%s?tab=%s" % (base, key)
        if item_sub:
            href += "&sub=" + item_sub
        active = key == tab and (item_sub or "") == (sub or "")
        return ('<a href="%s"%s>%s</a>' % (
            href, ' class="active"' if active else "",
            esc(label_en if en else label_fa)))

    out = ['<nav class="sales-tree">']
    for group_fa, group_en, items in SALES_TREE:
        links = "".join(link(*item) for item in items)
        if links:
            group_open = any(
                key == tab and (item_sub or "") == (sub or "")
                for key, item_sub, _fa, _en in items)
            group_icon = "sliders" if group_en == "Management" \
                else "settings"
            out.append(
                '<details class="tree-settings"%s>'
                '<summary>%s<span>%s</span></summary>'
                '<div class="tree-sub">%s</div></details>' % (
                    " open" if group_open else "",
                    master.icon(group_icon),
                    esc(group_en if en else group_fa), links))
    settings_links = "".join(
        link(*item) for item in SALES_SETTINGS_TREE)
    settings_open = any(
        key == tab and (item_sub or "") == (sub or "")
        for key, item_sub, _fa, _en in SALES_SETTINGS_TREE)
    out.append(
        '<details class="tree-settings"%s><summary>%s<span>%s</span>'
        '</summary><div class="tree-sub">%s</div></details>' % (
            " open" if settings_open else "", master.icon("appearance"),
            "Settings" if en else "تنظیمات", settings_links))
    out.append("</nav>")
    return "".join(out)


def _fint(form, name, default=0, lo=0, hi=10 ** 12):
    raw = form.get(name) or ""
    if isinstance(raw, (list, tuple)):
        raw = raw[0] if raw else ""
    if str(raw).strip() == "":
        value = default
    else:
        parsed = parse_amount_text(raw, allow_negative=True)
        value = default if parsed is None else parsed
    return max(lo, min(hi, value))


def _check(name, label, on):
    return ('<label class="check"><input type="checkbox" '
            'name="%s" value="1"%s><span>%s</span></label>' % (
                name, " checked" if on else "", esc(label)))


def _field(label, name, value, kind="number", attrs=""):
    fid = "f-" + name
    return ('<div><label for="%s">%s</label>'
            '<input type="%s" id="%s" name="%s" '
            'dir="ltr" value="%s" %s></div>' % (
                esc(fid), esc(label), kind, esc(fid), name,
                esc(value), attrs))


def _section_card(title, base, csrf, section, inner, en,
                  save_label=None):
    return ('<div class="card"><h2>%s</h2>'
            '<form method="post" action="%s">%s'
            '<input type="hidden" name="section" value="%s">%s'
            '<div class="form-foot"><button class="btn" '
            'type="submit">%s</button></div></form></div>' % (
                esc(title), base, master.csrf_field(csrf), section,
                inner, save_label or ("Save" if en else "ذخیره")))


def _actor(scope, reseller=None):
    return "panel" if scope == MAIN else \
        "reseller:" + (reseller["username"] if reseller else scope)


def _save_gateway_config(app, conn, scope, config):
    encoded = dump_gateway_config(app, config)
    if scope == MAIN:
        master.set_setting(conn, "dns_sales_gateways_enc", encoded)
    else:
        conn.execute(
            "UPDATE resellers SET bot_gateways_enc=?,updated_at=? "
            "WHERE id=?", (encoded, app.now(), scope))


def _handle_sales_section_post(app, req, conn, scope, base,
                               reseller=None):
    """Independent save per web-panel section. Returns redirect."""
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    form = req.form
    section = form.get("section") or ""
    action = form.get("action") or ""
    actor = _actor(scope, reseller)
    settings = settings_for(app, conn, scope)
    cfg = settings.get("config") or {}
    bot = DnsSalesBot(app, scope,
                      transport=app.telegram_transport())

    def back(tab=None, note="", err=""):
        import urllib.parse as _up
        url = "%s?tab=%s" % (base, tab or section or "sales")
        # Stay on the sub-section the form came from
        # (appearance parts / custom gateway), on success and
        # on error alike.
        sub = form.get("sub") or form.get("appearance_part") \
            or form.get("pay_part") or ""
        if sub and sub != "all" and \
                re.fullmatch(r"[a-z_]+", sub):
            url += "&sub=" + sub
        if note:
            url += "&note_text=" + _up.quote(
                _sales_message_text(note, lang)[:300])
        elif err:
            url += "&err=sales_error&err_text=" + \
                _up.quote(_sales_message_text(err, lang)[:300])
        else:
            url += "&msg=sales_saved"
        return master.redirect(req, url)

    # Legacy single-purpose forms keep working.
    if form.get("wallet_form"):
        if not handle_wallet_adjust(app, conn, scope, form):
            # Never report success (or log an adjustment) when
            # nothing moved: bad amount, or a debit beyond the
            # buyer's balance.
            return back("wallet", err=(
                "Wallet adjustment failed: check the amount and "
                "the buyer's balance." if en else
                "تنظیم کیف پول انجام نشد؛ مبلغ و موجودی خریدار "
                "را بررسی کنید."))
        log_admin(conn, scope, actor, "wallet_adjust",
                  form.get("wallet_user_id", ""), now=app.now())
        conn.commit()
        return back("wallet")
    if form.get("broadcast_form") and not section:
        audience = form.get("audience") or "dns"
        if audience == "panel" and scope != MAIN:
            audience = "dns"
        sent = broadcast(app, conn, scope, audience,
                         (form.get("broadcast_text") or "")[:3000],
                         transport=app.telegram_transport())
        log_admin(conn, scope, actor, "broadcast",
                  "%s:%d" % (audience, sent), now=app.now())
        conn.commit()
        return back("bcast", note="پیام همگانی به %d نفر ارسال شد."
                    % sent)
    if form.get("gateways_form") and not section:
        section = "pay"
        form = dict(form, pay_card="1" if cfg.get("pay_card")
                    else "", pay_wallet="1" if cfg.get(
                        "pay_wallet") else "",
                    card_number=settings.get("card_number") or "",
                    card_holder=settings.get("card_holder") or "",
                    referral_percent=str(
                        settings.get("referral_percent") or 0))
        # fall through to pay handling below (referral included)

    if section == "sales":
        if scope == MAIN:
            master.set_setting(
                conn, "dns_sales_enabled",
                "1" if form.get("enabled") else "0")
            master.set_setting(conn, "dns_sales_sell_mode",
                               normalize_sell_mode(
                                   form.get("sell_mode")))
            bot._save_seller(conn, "pause_panel",
                             1 if form.get("pause_panel") else 0)
            bot._save_seller(conn, "panel_trial_days",
                             _fint(form, "panel_trial_days", 1, 0, 30))
            bot._save_seller(
                conn, "panel_trial_max_users",
                _fint(form, "panel_trial_max_users", 5, 1, 100000))
            bot._save_seller(conn, "default_node_id", "") \
                if False else None
            node_id = (form.get("default_node_id") or "").strip()
            master.set_setting(
                conn, "dns_sales_default_node_id",
                node_id if conn.execute(
                    "SELECT 1 FROM nodes n JOIN gateways g ON "
                    "g.id=n.gateway_id WHERE n.id=? AND "
                    "g.owner_reseller_id=''", (node_id,)).fetchone()
                else "")
        else:
            bot_username = (form.get("bot_username") or "").strip()
            if bot_username and not re.match(
                    r"^@?[A-Za-z0-9_]{3,64}$", bot_username):
                return back("sales", err="یوزرنیم ربات نامعتبر است.")
            if bot_username and not bot_username.startswith("@"):
                bot_username = "@" + bot_username
            admin_id = re.sub(r"\D", "",
                              form.get("admin_telegram_id") or "")
            old_token = master.decrypt_secret(
                app, reseller["bot_token_enc"]) or "" \
                if reseller["bot_token_enc"] else ""
            new_token = (form.get("bot_token") or "").strip()
            conn.execute(
                "UPDATE resellers SET bot_enabled=?,bot_username=?,"
                "bot_token_enc=?,bot_admin_telegram_id=?,"
                "bot_pause_dns=?,updated_at=? WHERE id=?",
                (1 if form.get("enabled") else 0, bot_username,
                 master.encrypt_secret(app, new_token)
                 if new_token else reseller["bot_token_enc"],
                 admin_id,
                 1 if form.get("pause_dns") else 0,
                 app.now(), scope))
            bot._save_seller(conn, "trial_days",
                             _fint(form, "trial_days", 0, 0, 30))
            bot._save_seller(conn, "trial_plan", "gaming")
            amounts = [int(x) for x in re.split(
                r"[,،\s]+", form.get("reminder_days") or "")
                if x.strip().isdecimal()]
            update_bot_config(conn, scope, {
                "pending_limit": _fint(form, "pending_limit", 0,
                                       0, 100),
                "reminder_days": amounts or [3, 1],
                "daily_report": bool(form.get("daily_report")),
                "miniapp_enabled": bool(form.get("miniapp_enabled")),
                "miniapp_button_text": (
                    form.get("miniapp_button_text") or
                    "🚀 ورود به مینی‌اپ")[:40],
            }, now=app.now())
            conn.commit()
            fresh = master.get_reseller(conn, scope)
            result = sync_reseller_webhook(
                app, conn, fresh,
                previous_token=old_token
                if new_token and new_token != old_token else "")
            log_admin(conn, scope, actor, "bot_settings",
                      result.get("status", ""), now=app.now())
            conn.commit()
            return back("sales", err="" if result["ok"] else
                        "تنظیمات ذخیره شد ولی اتصال تلگرام انجام "
                        "نشد.")
        bot._save_seller(conn, "pause_dns",
                         1 if form.get("pause_dns") else 0)
        bot._save_seller(conn, "trial_days",
                         _fint(form, "trial_days", 0, 0, 30))
        bot._save_seller(conn, "trial_plan", "gaming")
        amounts = [int(x) for x in re.split(
            r"[,،\s]+", form.get("reminder_days") or "")
            if x.strip().isdecimal()]
        update_bot_config(conn, scope, {
            "pending_limit": _fint(form, "pending_limit", 0, 0, 100),
            "reminder_days": amounts or [3, 1],
            "daily_report": bool(form.get("daily_report")),
            "miniapp_enabled": bool(form.get("miniapp_enabled")),
            "miniapp_button_text": (
                form.get("miniapp_button_text") or
                "🚀 ورود به مینی‌اپ")[:40],
        }, now=app.now())
        log_admin(conn, scope, actor, "sales_settings",
                  now=app.now())
        conn.commit()
        return back("sales")

    if section == "pay":
        if action.startswith("test_gateway:"):
            gw_id = action.split(":", 1)[1]
            ok, message = test_gateway(app, conn, scope, gw_id, lang)
            log_admin(conn, scope, actor, "gateway_test", gw_id,
                      now=app.now())
            conn.commit()
            return back("pay", note=message if ok else "",
                        err="" if ok else message)
        pay_part = form.get("pay_part") or ""
        _gw_err = _gateway_form_error(
            form, only_ids=(pay_part,) if pay_part in _gateways.GATEWAYS
            else None)
        if _gw_err:
            return back("pay", err=_gw_err)
        if pay_part in _gateways.GATEWAYS:
            current = load_gateway_config(
                app, master.get_setting(
                    conn, "dns_sales_gateways_enc", "")
                if scope == MAIN else
                (reseller["bot_gateways_enc"] or ""))
            _save_gateway_config(
                app, conn, scope,
                _parse_gateway_form(form, current,
                                    only_ids=(pay_part,)))
            log_admin(conn, scope, actor, "gateway_settings",
                      pay_part, now=app.now())
            conn.commit()
            import urllib.parse as _up2
            return master.redirect(
                req, "%s?tab=pay&sub=%s&msg=sales_saved" % (
                    base, pay_part))
        card = re.sub(r"\D", "", form.get("card_number") or "")
        if card and not valid_card(card):
            return back("pay", err="شماره کارت باید ۱۶ رقم باشد.")
        if _fint(form, "min_charge", 1000, 100) > _fint(
                form, "max_charge", 100000000, 100):
            return back(
                "pay", err="حداقل شارژ نمی‌تواند از حداکثر "
                "بیشتر باشد.")
        bot._save_seller(conn, "card_number", card)
        bot._save_seller(conn, "card_holder",
                         (form.get("card_holder") or "").strip()[:80])
        amounts = []
        for part in re.split(r"[,،\s]+",
                             form.get("charge_amounts") or ""):
            if part.strip().isdecimal() and int(part) > 0:
                amounts.append(int(part))
        update_bot_config(conn, scope, {
            "pay_card": bool(form.get("pay_card")),
            "pay_wallet": bool(form.get("pay_wallet")),
            "min_charge": _fint(form, "min_charge", 1000, 100),
            "max_charge": _fint(form, "max_charge", 100000000, 100),
            "charge_amounts": amounts or
            cfg.get("charge_amounts"),
            "card_review_mode": form.get("card_review_mode")
            if form.get("card_review_mode") in
            ("manual", "none", "auto") else
            cfg.get("card_review_mode", "manual"),
            "card_auto_minutes": _fint(
                form, "card_auto_minutes", 30, 1, 10080),
            "card_cashback_percent": _fint(
                form, "card_cashback_percent", 0, 0, 100),
            "card_show_after_first": bool(
                form.get("card_show_after_first")),
        }, now=app.now())
        if "referral_percent" in form:
            bot._save_seller(
                conn, "referral_percent",
                _fint(form, "referral_percent", 0, 0, 100))
        current = load_gateway_config(
            app, master.get_setting(conn, "dns_sales_gateways_enc",
                                    "") if scope == MAIN else
            (reseller["bot_gateways_enc"] or ""))
        _save_gateway_config(app, conn, scope,
                             _parse_gateway_form(form, current))
        log_admin(conn, scope, actor, "payment_settings",
                  now=app.now())
        conn.commit()
        return back("pay")

    if section == "panel":
        if scope != MAIN:
            return back("sales", err="این بخش فقط در ربات اصلی است.")
        # Hard validation for the new-panel user cap: an
        # invalid value is an error, never a silent clamp to
        # a different cap (0 = unlimited).
        _cap = None
        if "panel_max_users" in form or \
                form.get("panel_max_users_unlimited"):
            _cap, _cap_err = master.parse_cap_field(
                form, "panel_max_users")
            if _cap_err or _cap is None or _cap > 1000000:
                return back(
                    "panel",
                    err="عدد سقف کاربر پنل تازه را وارد کنید یا "
                        "«نامحدود» را روشن کنید؛ خالی یعنی "
                        "نامحدود نیست.")
        _sales_cap, _sales_err = master.parse_cap_field(
            form, "panel_sales_cap")
        if _sales_err or (_sales_cap or 0) > 1000000:
            return back(
                "panel",
                err="عدد سقف فروش پنل را وارد کنید یا "
                    "«نامحدود» را روشن کنید؛ خالی یعنی "
                    "نامحدود نیست.")
        master.bill_all_reseller_wallets(conn, app.now())
        bot._save_seller(conn, "panel_sales_cap",
                         _sales_cap or 0)
        for field, key, hi in (
                ("payg_display_dns_price",
                 "payg_display_dns_price", 10 ** 12),
                ("payg_fixed_hourly", "payg_fixed_hourly",
                 10 ** 9),
                ("payg_user_hourly", "payg_user_hourly", 10 ** 9),
                ("payg_min_charge", "payg_min_charge",
                 10 ** 12)):
            bot._save_seller(
                conn, key,
                _fint(form, field, 1 if key == "payg_min_charge"
                      else 0, 1 if key == "payg_min_charge" else 0,
                      hi))
        bot._save_seller(
            conn, "panel_min_balance",
            _fint(form, "panel_min_balance", 0, 0, 10 ** 12))
        if _cap is not None:
            bot._save_seller(conn, "panel_max_users", _cap)
        bot._save_seller(
            conn, "panel_default_node_mode",
            "master" if form.get("panel_default_node_mode")
            == "master" else "own")
        update_bot_config(conn, scope, {
            "cap_alert_remaining": _fint(
                form, "cap_alert_remaining", 5, 0, 1000000)},
            now=app.now())
        log_admin(conn, scope, actor, "panel_settings",
                  now=app.now())
        conn.commit()
        check_panel_cap_alert(app, conn,
                              transport=app.telegram_transport())
        conn.commit()
        return back("panel")

    if section == "discount":
        camp = dict(cfg.get("campaign") or {})
        camp["enabled"] = bool(form.get("campaign_enabled"))
        camp["percent"] = _fint(form, "campaign_percent", 0, 0, 100)
        camp["title"] = (form.get("campaign_title") or "")[:80]
        days = _fint(form, "campaign_days", 0, 0, 3650)
        if days:
            camp["starts_at"] = app.now()
            camp["ends_at"] = app.now() + days * 86400
        elif form.get("campaign_clear_window"):
            camp["starts_at"] = 0
            camp["ends_at"] = 0
        update_bot_config(conn, scope, {
            "campaign": camp,
            "first_buy_percent": _fint(
                form, "first_buy_percent", 0, 0, 100)},
            now=app.now())
        bot._save_seller(conn, "referral_percent",
                         _fint(form, "referral_percent", 0, 0, 100))
        log_admin(conn, scope, actor, "discount_settings",
                  now=app.now())
        conn.commit()
        return back("discount")

    if section == "texts":
        if action.startswith("reset:"):
            key = action.split(":", 1)[1]
            if key not in TEXT_CATALOG:
                return back("texts", err="متن شناخته‌شده نیست.")
            if key in ("welcome", "rules", "faq"):
                bot._save_seller(conn, key, "")
            elif key in ("support_text", "pause_message",
                         "delivery_footer"):
                update_bot_config(conn, scope, {key: ""},
                                  now=app.now())
            else:
                texts = dict(cfg.get("custom_texts") or {})
                texts.pop(key, None)
                update_bot_config(conn, scope,
                                  {"custom_texts": texts},
                                  now=app.now())
            log_admin(conn, scope, actor, "text_reset", key,
                      now=app.now())
            conn.commit()
            return back("texts", note="متن به پیش‌فرض برگشت.")
        banner_data = (form.get("banner_data") or "").strip()
        if banner_data and not validate_image_data(banner_data):
            return back("texts", err="عکس بنر معتبر نیست؛ "
                        "PNG/JPEG/WebP تا ۶۰۰ کیلوبایت انتخاب کنید.")
        if form.get("banner_remove"):
            bot._save_seller(conn, "banner", "")
        elif banner_data:
            bot._save_seller(conn, "banner", banner_data)
        # Saving the prefilled form must not freeze a built-in
        # default (either language) as a custom text, and a
        # partial post must not wipe texts it did not carry.
        for key, limit in (("welcome", 2000), ("rules", 8000),
                           ("faq", 8000), ("support", 120)):
            value = form.get("text_" + key)
            if value is None:
                value = form.get(key)
            if value is None:
                continue
            value = value.strip()[:limit]
            if key in TEXT_CATALOG and _strip_status_lines(
                    value) in {_strip_status_lines(v) for v in
                               default_text_variants(
                                   settings, key)}:
                value = ""
            bot._save_seller(conn, key, value)
        donate = (form.get("donate_url") or "").strip()[:300] \
            if "donate_url" in form else \
            (cfg.get("donate_url") or "")
        if donate and not donate.startswith(
                ("https://", "http://")):
            return back("texts",
                        err="لینک حمایت باید با https:// شروع شود.")
        custom = dict(cfg.get("custom_texts") or {})
        for key in TEXT_CATALOG:
            if key in ("welcome", "rules", "faq", "support_text",
                       "pause_message", "delivery_footer"):
                continue
            if ("text_" + key) not in form:
                continue
            value = (form.get("text_" + key) or "").strip()[:8000]
            if value and _strip_status_lines(value) not in {
                    _strip_status_lines(v) for v in
                    default_text_variants(settings, key)}:
                custom[key] = value
            else:
                custom.pop(key, None)
        changes = {}
        for key in ("support_text", "pause_message",
                    "delivery_footer"):
            raw = form.get("text_" + key)
            if raw is None:
                raw = form.get(key)
            if raw is None:
                continue
            value = raw.strip()[:2000]
            changes[key] = "" if value in \
                default_text_variants(settings, key) else value
        changes["donate_url"] = donate
        changes["custom_texts"] = custom
        update_bot_config(conn, scope, changes, now=app.now())
        log_admin(conn, scope, actor, "texts_settings",
                  now=app.now())
        conn.commit()
        return back("texts")

    if section == "appearance":
        multi = getattr(req, "form_multi", {}) or {}
        part = form.get("appearance_part") or "all"
        if part not in ("all", "keyboard", "menu", "account",
                        "colors", "look", "misc", "trust",
                        "banners"):
            part = "all"

        def layout(prefix, allowed, old):
            raw_order = multi.get(prefix + "_order") or []
            order = [key for key in raw_order if key in allowed]
            if not order:
                return dict(old or {})
            order += [key for key in allowed
                      if key not in order]
            hidden = [key for key in allowed
                      if not form.get(prefix + "_show_" + key)
                      and not (prefix == "menu" and key in (
                          "section_panel", "section_dns"))]
            return {"order": order, "hidden": hidden}

        changes = {}
        old_menu = dict(cfg.get("menu_layout") or {})
        if part in ("all", "keyboard", "menu", "colors"):
            menu = layout("menu", MENU_ITEMS, old_menu)
            if "menu_columns" in form:
                menu["columns"] = _fint(form, "menu_columns",
                                        2, 1, 3)
            elif old_menu.get("columns"):
                menu["columns"] = old_menu["columns"]
            changes["menu_layout"] = menu
        if part in ("all", "account"):
            changes["profile_layout"] = layout(
                "profile", PROFILE_FIELDS,
                cfg.get("profile_layout") or {})
        if part in ("all", "banners"):
            old_banners = cfg.get("section_banners") or {}
            banners = {}
            for key in BANNER_SECTIONS:
                data = (form.get("banner_data_" + key)
                        or "").strip()
                if data and not validate_image_data(data):
                    return back(
                        "appearance",
                        err="عکس بنر %s معتبر نیست؛ "
                            "PNG/JPEG/WebP تا ۶۰۰ کیلوبایت "
                            "انتخاب کنید." % BANNER_LABELS[key])
                if form.get("banner_remove_" + key):
                    continue
                value = data or old_banners.get(key) or ""
                if value:
                    banners[key] = value
            if sum(len(v) for v in banners.values()) > \
                    BANNER_TOTAL_MAX:
                return back(
                    "appearance",
                    err="مجموع حجم بنرها از سقف مجاز بیشتر است؛ "
                        "چند بنر را حذف یا کوچک‌تر کنید.")
            changes["section_banners"] = banners
        if part in ("all", "colors", "look"):
            old_appearance = dict(cfg.get("appearance") or {})
            appearance = dict(old_appearance)
            if "button_style" in form:
                appearance["button_style"] = (
                    form.get("button_style") or "default")
            if "accent_color" in form:
                appearance["accent_color"] = (
                    form.get("accent_color") or "#00e5ff")
            if any(("menu_style_" + key) in form
                   for key in MENU_ITEMS):
                appearance["button_styles"] = {
                    key: form.get("menu_style_" + key)
                    for key in MENU_ITEMS
                    if form.get("menu_style_" + key) in (
                        "primary", "success", "danger")}
            if part in ("all", "look"):
                if "brand_name" in form:
                    appearance["brand_name"] = (
                        form.get("brand_name") or "").strip()[:80]
                for key in ("logo_url", "panel_logo_url"):
                    data = (form.get(key + "_data")
                            or "").strip()
                    if data and not validate_image_data(data):
                        return back(
                            "appearance",
                            err="عکس لوگو معتبر نیست؛ "
                                "PNG/JPEG/WebP تا ۶۰۰ "
                                "کیلوبایت انتخاب کنید.")
                    appearance[key] = "" if form.get(
                        key + "_remove") else (
                        data or old_appearance.get(key) or "")
            changes["appearance"] = appearance
        if part in ("all", "trust"):
            trust_chat = (form.get("trust_chat") or "").strip()
            trust = _clean_join_channel({
                "chat": trust_chat,
                "title": form.get("trust_title") or "",
                "link": form.get("trust_link") or ""}) \
                if trust_chat else {
                    "chat": "", "title": "کانال اعتماد خرید",
                    "link": ""}
            if trust_chat and trust is None:
                return back("appearance",
                            err="آیدی کانال اعتماد نامعتبر است.")
            changes["trust_channel"] = {
                "enabled": bool(form.get("trust_enabled")),
                "chat": trust["chat"], "link": trust["link"],
                "title": trust["title"],
                "post_purchases": bool(
                    form.get("trust_post_purchases")),
                "show_button": bool(
                    form.get("trust_show_button"))}
        if part in ("all", "misc"):
            changes["misc"] = {
                "receipt_to_topic": bool(
                    form.get("misc_receipt_to_topic")),
                "get_link_button": bool(
                    form.get("misc_get_link_button")),
                "show_errors": bool(
                    form.get("misc_show_errors"))}
        update_bot_config(conn, scope, changes, now=app.now())
        log_admin(conn, scope, actor, "appearance_settings",
                  part, now=app.now())
        conn.commit()
        if part != "all":
            return master.redirect(
                req, "%s?tab=appearance&sub=%s&msg=sales_saved"
                % (base, part))
        return back("appearance")

    if section == "join":
        if action == "add":
            channel = _clean_join_channel(
                {"chat": form.get("join_chat") or "",
                 "title": form.get("join_title") or "",
                 "link": form.get("join_link") or ""})
            if channel is None:
                return back("join", err=(
                    "آیدی کانال نامعتبر است. برای کانال عمومی "
                    "@username یا لینک t.me/username و برای کانال "
                    "خصوصی شناسهٔ عددی -100... را در فیلد کانال و "
                    "لینک دعوت t.me/+... را در فیلد لینک بگذارید."))
            if channel["chat"].startswith("-") and \
                    not channel.get("link"):
                return back("join", err=(
                    "برای کانال خصوصی/عددی، لینک دعوت "
                    "(t.me/+...) هم لازم است تا خریدار بتواند "
                    "عضو شود."))
            ok, message, title = validate_join_channel(
                bot, settings.get("token") or "", channel)
            if not ok:
                return back("join", err=message)
            if title:
                channel["title"] = title[:80]
            channels = list(cfg.get("join_channels") or [])
            if channel["chat"] not in [c["chat"]
                                       for c in channels]:
                channels.append(channel)
            update_bot_config(conn, scope,
                              {"join_channels": channels},
                              now=app.now())
            log_admin(conn, scope, actor, "join_add",
                      channel["chat"], now=app.now())
            conn.commit()
            return back("join")
        if action.startswith("remove:"):
            channels = list(cfg.get("join_channels") or [])
            try:
                removed = channels.pop(int(action.split(":")[1]))
            except (ValueError, IndexError):
                return back("join", err="کانال پیدا نشد.")
            update_bot_config(conn, scope,
                              {"join_channels": channels},
                              now=app.now())
            log_admin(conn, scope, actor, "join_remove",
                      removed["chat"], now=app.now())
            conn.commit()
            return back("join")
        if action == "test":
            lines = []
            for channel in cfg.get("join_channels") or []:
                ok, message, title = validate_join_channel(
                    bot, settings.get("token") or "", channel)
                lines.append("%s %s: %s" % (
                    "✅" if ok else "❌",
                    title or channel["chat"], message))
            log_admin(conn, scope, actor, "join_test",
                      now=app.now())
            conn.commit()
            return back("join", note="؛ ".join(lines)
                        or "کانالی ثبت نشده است.")
        if action == "report_group":
            chat = re.sub(r"[^\d-]", "",
                          form.get("report_chat") or "")
            topics = {}
            for key in ("purchase", "ticket", "error"):
                value = _fint(form, "topic_" + key, 0, 0, 10 ** 9)
                if value:
                    topics[key] = value
            update_bot_config(conn, scope, {
                "report_group": {"chat": chat, "topics": topics}},
                now=app.now())
            log_admin(conn, scope, actor, "report_group", chat,
                      now=app.now())
            conn.commit()
            return back("join")
        return back("join")

    if section == "features":
        # Per-field save: a partial/older features post only
        # changes the fields it actually carries. Rebuilding
        # reactions/effects from missing fields used to wipe
        # every configured reaction/effect.
        feats = dict(cfg.get("features") or {})
        full_form = bool(form.get("features_form"))
        for key in CONFIG_DEFAULTS["features"]:
            if ("feat_" + key) in form or full_form:
                feats[key] = bool(form.get("feat_" + key))
            else:
                feats.setdefault(
                    key, CONFIG_DEFAULTS["features"][key])
        anti = dict(cfg.get("antispam") or {})
        if "antispam_max" in form:
            anti["max_messages"] = _fint(
                form, "antispam_max", 0, 0, 1000)
        if "antispam_window" in form:
            anti["window_seconds"] = _fint(
                form, "antispam_window", 60, 5, 86400)
        reactions = dict(anti.get("reactions") or {})
        for key, _label in REACTION_SECTIONS:
            if ("reaction_" + key) not in form:
                continue
            emoji = (form.get("reaction_" + key) or "").strip()
            emoji = emoji.replace("️", "")
            if emoji in REACTION_EMOJIS:
                reactions[key] = emoji
            else:
                reactions.pop(key, None)
        anti["reactions"] = reactions
        changes = {
            "features": feats,
            "miniapp_enabled": feats["miniapp"],
            "pay_wallet": feats["wallet"],
            "antispam": anti}
        # A reseller bot has no panel sections: those keys are
        # neither shown nor accepted from its form.
        effects = dict(cfg.get("message_effects") or {})
        effects_changed = False
        for key, _f, _e in EFFECT_SECTIONS:
            if scope != MAIN and key in EFFECT_PANEL_SECTIONS:
                continue
            if ("effect_" + key) not in form:
                continue
            value = (form.get("effect_" + key)
                     or "").strip()
            effects[key] = value \
                if value in MESSAGE_EFFECT_IDS else ""
            effects_changed = True
        if effects_changed:
            changes["message_effects"] = effects
        update_bot_config(conn, scope, changes, now=app.now())
        log_admin(conn, scope, actor, "features", now=app.now())
        conn.commit()
        return back("features")

    if section == "education":
        # Panel-section guides are master-only and stored
        # separately from the DNS guides. The admin list shows
        # the built-in defaults before anything is stored, so
        # the first add/remove/edit must start from those
        # defaults (materialise them): adding the first guide
        # used to replace every default, and deleting a
        # default did nothing. Once edited, the list is the
        # seller's own -- empty stays empty.
        panel_guides = action.startswith("panel_") \
            and scope == MAIN
        guide_section = "panel" if panel_guides else "dns"
        store_key = "education_panel" if panel_guides \
            else "education"
        flag_key = store_key + "_customized"
        items = [dict(item) for item in bot.education_items(
            settings, lang, guide_section)]
        verb = action[len("panel_"):] if panel_guides else action
        changed = False
        if verb in ("add", ""):
            title = (form.get("edu_title") or "").strip()[:80]
            body = (form.get("edu_body") or "").strip()[:3000]
            if title and body:
                items.append({"title": title, "body": body})
                changed = True
        elif verb.startswith("remove:"):
            try:
                idx = int(verb.split(":")[1])
            except ValueError:
                idx = -1
            if 0 <= idx < len(items):
                items.pop(idx)
                changed = True
        elif verb.startswith("edit:"):
            try:
                idx = int(verb.split(":")[1])
            except ValueError:
                idx = -1
            title = (form.get("edu_title") or "").strip()[:80]
            body = (form.get("edu_body") or "").strip()[:3000]
            if title and body and 0 <= idx < len(items):
                items[idx] = {"title": title, "body": body}
                changed = True
        if changed:
            update_bot_config(
                conn, scope,
                {store_key: items, flag_key: True},
                now=app.now())
            log_admin(conn, scope, store_key, action,
                      now=app.now())
            conn.commit()
        return back("education")

    if section == "bcast":
        audience = form.get("audience") or "dns"
        if audience not in ("dns", "panel", "all") or \
                (audience == "panel" and scope != MAIN):
            audience = "dns"
        text = (form.get("broadcast_text") or "")[:3000]
        if action == "schedule":
            hours = _fint(form, "delay_hours", 0, 0, 24 * 60)
            if not text.strip():
                # Empty text used to insert nothing yet report
                # "scheduled" -- a false success.
                return back("bcast",
                            err="متن پیام همگانی خالی است؛ "
                                "چیزی زمان‌بندی نشد.")
            if pending_scheduled_count(conn, scope) >= \
                    MAX_PENDING_SCHEDULED:
                return back(
                    "bcast",
                    err="سقف پیام‌های همگانی زمان‌بندی‌شده پر "
                        "شده است (حداکثر %d پیام در انتظار)؛ "
                        "اول یکی را لغو کنید."
                        % MAX_PENDING_SCHEDULED)
            conn.execute(
                "INSERT INTO sales_scheduled_broadcasts(id,"
                "scope,audience,text,send_at,created_by,"
                "created_at) VALUES(?,?,?,?,?,?,?)",
                (uuid.uuid4().hex, scope, audience, text,
                 app.now() + hours * 3600, actor, app.now()))
            log_admin(conn, scope, actor,
                      "broadcast_schedule", audience,
                      now=app.now())
            conn.commit()
            return back("bcast", note="پیام زمان‌بندی شد.")
        if action.startswith("cancel:"):
            # Round 78: honest result; log only a real cancel.
            result = cancel_scheduled_broadcast(
                conn, scope, action.split(":", 1)[1],
                now=app.now())
            ok, message = broadcast_cancel_message(result)
            if ok:
                log_admin(conn, scope, actor, "broadcast_cancel",
                          now=app.now())
            conn.commit()
            return back("bcast",
                        note=message if ok else None,
                        err=None if ok else message)
        sent = broadcast(app, conn, scope, audience, text,
                         transport=app.telegram_transport())
        log_admin(conn, scope, actor, "broadcast",
                  "%s:%d" % (audience, sent), now=app.now())
        conn.commit()
        return back("bcast",
                    note="پیام همگانی به %d نفر ارسال شد." % sent)

    if section == "tickets":
        if action in ("dept_add", "dept_remove"):
            deps = list(cfg.get("ticket_departments") or [])
            if action == "dept_add":
                name = (form.get("department") or "").strip()[:40]
                if name and name not in deps:
                    deps.append(name)
            else:
                name = (form.get("department") or "").strip()
                deps = [d for d in deps if d != name]
            update_bot_config(conn, scope,
                              {"ticket_departments": deps},
                              now=app.now())
            log_admin(conn, scope, actor, action, name,
                      now=app.now())
            conn.commit()
            return back("tickets")
        ticket_id = form.get("ticket_id") or ""
        row = conn.execute(
            "SELECT * FROM sales_tickets WHERE id=? AND scope=?",
            (ticket_id, scope)).fetchone()
        if row is None:
            return back("tickets", err="تیکت پیدا نشد.")
        if action == "close":
            # Round 78: an answered ticket can be closed too;
            # "already closed" is only said when it really is.
            cur = conn.execute(
                "UPDATE sales_tickets SET status='closed',"
                "answered_at=?,answered_by=? WHERE id=? AND scope=? AND "
                "status IN ('open','answered')",
                (app.now(), actor, ticket_id, scope))
            if cur.rowcount == 0:
                conn.rollback()
                return back(
                    "tickets",
                    err="این تیکت قبلاً بسته شده است."
                    if row["status"] == "closed" else
                    "بستن تیکت انجام نشد؛ دوباره تلاش کنید.")
            log_admin(conn, scope, actor, "ticket_close",
                      ticket_id, now=app.now())
            conn.commit()
            return back("tickets")
        if action == "reply":
            text = (form.get("reply_text") or "").strip()[:3000]
            if not text or not settings.get("token"):
                return back("tickets",
                            err="متن پاسخ یا توکن ربات نیست.")
            if row["status"] == "closed":
                return back("tickets",
                            err="این تیکت قبلاً بسته شده است.")
            # Round 78: replying again to an answered ticket is
            # allowed. The claim pins the previous state, so two
            # admins replying at once still cannot both deliver.
            prev = (row["status"], row["answered_at"],
                    row["answered_by"] or "",
                    row["reply_text"] or "")
            claim = conn.execute(
                "UPDATE sales_tickets SET status='answered',"
                "answered_at=?,answered_by=?,reply_text=? "
                "WHERE id=? AND scope=? AND status=? AND "
                "COALESCE(answered_at,0)=COALESCE(?,0) AND "
                "COALESCE(reply_text,'')=?",
                (app.now(), actor, text, ticket_id, scope,
                 prev[0], prev[1], prev[3]))
            conn.commit()
            if claim.rowcount == 0:
                return back(
                    "tickets",
                    err="همین حالا پاسخ دیگری برای این تیکت "
                        "ثبت شد؛ صفحه را تازه کنید.")
            try:
                bot.send(
                    settings["token"], row["telegram_user_id"],
                    ("💬 پاسخ پشتیبانی" if buyer_lang(
                        conn, scope, row["telegram_user_id"]) == "fa"
                     else "💬 Support reply")
                    + "\n\n" + esc(text),
                    effect_id=effect_id_for(settings, "ticket"))
            except RuntimeError:
                # Restore the exact previous state (an answered
                # ticket keeps its earlier reply record).
                conn.execute(
                    "UPDATE sales_tickets SET status=?,"
                    "answered_at=?,answered_by=?,"
                    "reply_text=? WHERE id=? "
                    "AND scope=? AND status='answered'",
                    (prev[0], prev[1], prev[2], prev[3],
                     ticket_id, scope))
                conn.commit()
                return back("tickets", err="ارسال پاسخ ناموفق بود.")
            log_admin(conn, scope, actor, "ticket_reply",
                      row["telegram_user_id"], now=app.now())
            master.emit_webhook_event(conn, "ticket.replied", {
                "ticket": master._rest_ticket_json(
                    row, {"master": True})},
                now=app.now())
            conn.commit()
            master.kick_webhook_delivery(app)
            return back("tickets", note="پاسخ ارسال شد.")
        return back("tickets")

    if section == "users":
        target = re.sub(r"\D", "", form.get("target") or "")
        if action in ("ban", "unban") and target:
            bot.get_user(conn, target)
            conn.execute(
                "UPDATE sales_bot_users SET blocked=?,updated_at=? "
                "WHERE scope=? AND telegram_user_id=?",
                (1 if action == "ban" else 0, app.now(), scope,
                 target))
            log_admin(conn, scope, actor, "user_" + action, target,
                      now=app.now())
            conn.commit()
            return back("users", note="انجام شد.")
        if action in ("bulk_charge", "bulk_extend"):
            if not form.get("confirm_bulk"):
                return back("users", err="برای عملیات همگانی "
                                         "تأیید را بزنید.")
            try:
                if action == "bulk_charge":
                    report = bulk_charge_wallets(
                        conn, scope,
                        _fint(form, "bulk_amount", 0, 0, 10 ** 9),
                        mode=form.get("bulk_mode") or "smart",
                        now=app.now(),
                        batch_id=form.get("bulk_batch") or None)
                    count = report["total_count"]
                else:
                    count = bulk_extend_dns(
                        conn, scope,
                        _fint(form, "bulk_days", 0, 0, 3650),
                        now=app.now(),
                        batch_id=form.get("bulk_batch")
                        or None)
            except ProvisionError as exc:
                conn.rollback()
                return back("users", err=str(exc))
            log_admin(conn, scope, actor, action, str(count),
                      now=app.now())
            conn.commit()
            if action == "bulk_charge":
                return back(
                    "users",
                    note="شارژ همگانی: %d پنل (%s) + %d ربات "
                         "(%s) = %s" % (
                             report["panel_count"],
                             fmt_price(report["panel_amount"]),
                             report["bot_count"],
                             fmt_price(report["bot_amount"]),
                             fmt_price(report["total_amount"])))
            return back("users",
                        note="عملیات همگانی روی %d مورد انجام شد."
                        % count)
        return back("users")

    if section == "admins":
        if action == "add":
            target = re.sub(r"\D", "",
                            form.get("admin_id") or "")
            if not target:
                return back("admins", err="آیدی عددی نامعتبر است.")
            conn.execute(
                "INSERT OR IGNORE INTO sales_bot_admins(scope,"
                "telegram_user_id,added_by,created_at) "
                "VALUES(?,?,?,?)", (scope, target, actor, app.now()))
            log_admin(conn, scope, actor, "admin_add", target,
                      now=app.now())
            conn.commit()
            return back("admins")
        if action.startswith("remove:"):
            target = action.split(":", 1)[1]
            conn.execute(
                "DELETE FROM sales_bot_admins WHERE scope=? AND "
                "telegram_user_id=?", (scope, target))
            log_admin(conn, scope, actor, "admin_remove", target,
                      now=app.now())
            conn.commit()
            return back("admins")
        return back("admins")

    if section == "plans":
        percent = _fint(form, "bulk_percent", 0, -90, 500)
        if "bulk_percent" in form:
            # Round 78: an enabled plan never drops to price 0
            # (floor 1); rowcount counts only real price moves,
            # and changed=0 says so instead of fake success.
            expr = ("CASE WHEN enabled=1 THEN MAX(1, "
                    "CAST(price*(100+?)/100 AS INTEGER)) "
                    "ELSE MAX(0, CAST(price*(100+?)/100 "
                    "AS INTEGER)) END")
            sql = ("UPDATE sales_offers SET price=" + expr +
                   ",updated_at=? WHERE owner=? AND kind='dns'")
            params = [percent, percent, app.now(), scope]
            if form.get("bulk_enabled_only"):
                sql += " AND enabled=1"
            sql += " AND price<>" + expr
            params += [percent, percent]
            cur = conn.execute(sql, params)
            if cur.rowcount:
                log_admin(conn, scope, actor, "bulk_price",
                          "%d%% x%d" % (percent, cur.rowcount),
                          now=app.now())
            conn.commit()
            if not cur.rowcount:
                return back("plans",
                            err="هیچ پلنی تغییر نکرد.")
            return back("plans", note="قیمت %d پلن به‌روز شد." %
                        cur.rowcount)
        update_bot_config(conn, scope, {
        }, now=app.now())
        log_admin(conn, scope, actor, "shop_settings",
                  now=app.now())
        conn.commit()
        return back("plans")

    if section == "stats":
        if action in ("bulk_approve", "bulk_reject"):
            if not form.get("bulk_confirm"):
                return back(
                    "stats", err="برای عملیات گروهی، تیک تأیید "
                    "بررسی رسیدها را بزنید.")
            ids = [i for i in (getattr(req, "form_multi", {}) or {})
                   .get("order_ids", []) if i][:50]
            done = failed = undelivered = 0
            for oid in ids:
                order = get_order(conn, oid)
                if order is None or order["owner"] != scope or \
                        order["status"] != "pending" or (
                            action == "bulk_approve" and
                            split_base_method(
                                order["payment_method"])
                            != "card"):
                    failed += 1
                    continue
                if action == "bulk_reject":
                    if reject_order(conn, oid, "panel", "other",
                                    now=app.now()):
                        done += 1
                    else:
                        failed += 1
                    continue
                try:
                    order, delivery, already = approve_order_ex(
                        app, conn, oid, "panel",
                        lang=buyer_lang(
                            conn, scope,
                            order["telegram_user_id"]))
                except ProvisionError:
                    conn.rollback()
                    failed += 1
                    continue
                conn.commit()
                post_trust_purchase(app, conn, order)
                result = _deliver_from_panel(
                    app, conn, scope, order, delivery)
                if result is True:
                    done += 1
                elif result == "already" or already:
                    # Another path claimed/confirmed delivery;
                    # not this bulk run's success to claim.
                    failed += 1
                else:
                    # Approved but not delivered is not "done".
                    undelivered += 1
                conn.commit()
            log_admin(conn, scope, actor, action,
                      "%d ok %d failed %d undelivered"
                      % (done, failed, undelivered),
                      now=app.now())
            conn.commit()
            if undelivered:
                return back(
                    "stats", err=(
                        "انجام شد: %d · "
                        "ناموفق: %d · "
                        "تأیید‌شده ولی "
                        "تحویل‌نشده: %d"
                        % (done, failed, undelivered)))
            return back("stats", note="انجام شد: %d · ناموفق: %d" %
                        (done, failed))
        if action == "report_now":
            sent = send_daily_report(
                app, conn, scope,
                transport=app.telegram_transport(), force=True)
            log_admin(conn, scope, actor, "daily_report_now",
                      now=app.now())
            conn.commit()
            return back("stats", note="گزارش ارسال شد." if sent
                        else "", err="" if sent else
                        "ارسال گزارش ناموفق بود.")
        update_bot_config(conn, scope, {
            "daily_report": bool(form.get("daily_report"))},
            now=app.now())
        log_admin(conn, scope, actor, "report_settings",
                  now=app.now())
        conn.commit()
        return back("stats")

    if section == "tools":
        if action == "restore":
            if not form.get("confirm_restore"):
                return back("tools", err="برای برگرداندن بکاپ، "
                                         "تأیید را بزنید.")
            try:
                payload = json.loads(
                    form.get("backup_json") or "{}")
                summary = import_bot_settings(app, conn, scope,
                                              payload)
            except (ValueError, ProvisionError) as exc:
                conn.rollback()
                return back("tools",
                            err="برگرداندن انجام نشد: %s" % exc)
            log_admin(conn, scope, actor, "backup_restore", summary,
                      now=app.now())
            conn.commit()
            return back("tools",
                        note="بکاپ برگردانده شد: " + summary)
        if action == "conn_test":
            try:
                me = bot.api(settings.get("token") or "", "getMe",
                             {})
                note = "✅ ربات وصل است: @%s" % (
                    (me or {}).get("username", "—"))
            except Exception as exc:
                return back("tools",
                            err="تست اتصال ناموفق بود: %s"
                            % str(exc)[:200])
            log_admin(conn, scope, actor, "connection_test",
                      now=app.now())
            conn.commit()
            return back("tools", note=note)
        return back("tools")

    return back("sales", err="بخش نامعتبر است.")


def _legacy_sales_post(app, req, conn, scope, base, reseller=None):
    """Old one-big-form POST (kept for compatibility)."""
    form = dict(req.form)
    if scope == MAIN:
        # Map the old full form onto the section handlers so every
        # field lands in exactly one place.
        form["section"] = "sales"
        req.form = form
        resp = _handle_sales_section_post(app, req, conn, scope,
                                          base, reseller)
        cfg = bot_config(conn, MAIN)
        form2 = dict(form, section="pay",
                     pay_card="1" if cfg.get("pay_card") else "",
                     pay_wallet="1" if cfg.get("pay_wallet")
                     else "")
        req.form = form2
        _handle_sales_section_post(app, req, conn, scope, base,
                                   reseller)
        form3 = dict(form, section="panel")
        req.form = form3
        _handle_sales_section_post(app, req, conn, scope, base,
                                   reseller)
        form4 = dict(form, section="texts")
        req.form = form4
        _handle_sales_section_post(app, req, conn, scope, base,
                                   reseller)
        req.form = form
        return resp
    # Reseller legacy form: bot identity + card/texts/gateways.
    card = re.sub(r"\D", "", form.get("card_number") or "")
    if card and not valid_card(card):
        return master.redirect(req, base + "?err=card")
    bot = DnsSalesBot(app, scope)
    for key, limit in (("card_holder", 80), ("support", 120),
                       ("welcome", 2000), ("rules", 8000),
                       ("faq", 8000), ("banner", 500)):
        bot._save_seller(conn, key,
                         (form.get(key) or "").strip()[:limit])
    bot._save_seller(conn, "card_number", card)
    bot._save_seller(conn, "trial_days",
                     _fint(form, "trial_days", 0, 0, 30))
    bot._save_seller(conn, "referral_percent",
                     _fint(form, "referral_percent", 0, 0, 100))
    _gw_err = _gateway_form_error(form)
    if _gw_err:
        import urllib.parse as _up3
        return master.redirect(
            req, base + "?err=sales_error&err_text="
            + _up3.quote(_gw_err))
    current = load_gateway_config(
        app, reseller["bot_gateways_enc"] or "")
    _save_gateway_config(app, conn, scope,
                         _parse_gateway_form(form, current))
    conn.commit()
    form["section"] = "sales"
    req.form = form
    return _handle_sales_section_post(app, req, conn, scope, base,
                                      reseller)



def _dashboard_html(app, conn, lang, scope):
    """14-day sales/user chart + finance breakdown (web panel).

    Pure inline bars (no JS library): revenue per day, approved
    orders and new buyers, plus revenue split by kind and payment
    method. Scoped to this seller only.
    """
    en = lang == "en"
    now = app.now()
    today = datetime.datetime.fromtimestamp(now, _tehran_tz()).date()
    starts = []
    for offset in range(13, -1, -1):
        day = today - datetime.timedelta(days=offset)
        starts.append(int(datetime.datetime(
            day.year, day.month, day.day,
            tzinfo=_tehran_tz()).timestamp()))
    rows = []
    max_rev = 1
    for i, lo in enumerate(starts):
        hi = starts[i + 1] if i + 1 < len(starts) else \
            tehran_day_start(now + 90000)
        r = conn.execute(
            "SELECT COUNT(*) AS n, COALESCE(SUM(price),0) AS rev "
            "FROM sales_orders WHERE owner=? AND status='approved' "
            "AND created_at>=? AND created_at<?",
            (scope, lo, hi)).fetchone()
        users = conn.execute(
            "SELECT COUNT(*) AS c FROM sales_bot_users WHERE "
            "scope=? AND first_seen_at>=? AND first_seen_at<?",
            (scope, lo, hi)).fetchone()["c"]
        rows.append((lo, r["n"] or 0, r["rev"] or 0, users))
        max_rev = max(max_rev, r["rev"] or 0)
    bars = "".join(
        '<div style="flex:1;text-align:center;min-width:0">'
        '<div title="%s · %s" style="height:%dpx;background:'
        'linear-gradient(180deg,#00e5ff,#00e5a0);border-radius:4px '
        '4px 0 0;margin:0 2px"></div>'
        '<div class="muted" style="font-size:10px">%s</div></div>' % (
            esc(fmt_jalali_ts(lo, lang)), esc(fmt_price(rev, lang)),
            max(3, int(90 * rev / max_rev)),
            esc(fmt_jalali_date(lo, lang)[5:]))
        for lo, _n, rev, _u in rows)
    total_rev = sum(r[2] for r in rows)
    total_orders = sum(r[1] for r in rows)
    total_users = sum(r[3] for r in rows)
    kind_rows = "".join(
        '<tr><td>%s</td><td>%d</td><td>%s</td></tr>' % (
            esc(({"dns": "اشتراک DNS", "reseller": "پنل نمایندگی",
                  "wallet": "شارژ کیف پول",
                  "panel_wallet": "شارژ کیف پول پنل"}
                 if not en else
                 {"dns": "DNS subscription",
                  "reseller": "Reseller panel",
                  "wallet": "Wallet charge",
                  "panel_wallet": "Panel wallet charge"}).get(
                     r["kind"], r["kind"])),
            r["n"], esc(fmt_price(r["rev"], lang)))
        for r in conn.execute(
            "SELECT kind,COUNT(*) AS n,COALESCE(SUM(price),0) AS rev "
            "FROM sales_orders WHERE owner=? AND status='approved' "
            "GROUP BY kind ORDER BY rev DESC", (scope,)).fetchall())
    method_rows = "".join(
        '<tr><td dir="ltr">%s</td><td>%d</td><td>%s</td></tr>' % (
            esc(payment_method_label(
                r["payment_method"], lang)), r["n"],
            esc(fmt_price(r["rev"], lang)))
        for r in conn.execute(
            "SELECT payment_method,COUNT(*) AS n,"
            "COALESCE(SUM(price),0) AS rev FROM sales_orders WHERE "
            "owner=? AND status='approved' GROUP BY payment_method "
            "ORDER BY rev DESC", (scope,)).fetchall())
    pending = conn.execute(
        "SELECT COUNT(*) AS c,COALESCE(SUM(price),0) AS rev FROM "
        "sales_orders WHERE owner=? AND status='pending'",
        (scope,)).fetchone()
    open_tickets = conn.execute(
        "SELECT COUNT(*) AS c FROM sales_tickets WHERE scope=? AND "
        "status='open'", (scope,)).fetchone()["c"]
    return (
        '<div class="card"><h2>%s</h2>'
        '<p class="muted small">%s: <b>%s</b> · %s: %d · %s: %d · '
        '%s: %d (%s) · %s: %d</p>'
        '<div style="display:flex;align-items:flex-end;gap:2px;'
        'padding-top:8px">%s</div></div>'
        '<div class="card"><h2>%s</h2><div class="grid2">'
        '<div><h3>%s</h3><table class="tbl">%s</table></div>'
        '<div><h3>%s</h3><table class="tbl">%s</table></div>'
        '</div></div>' % (
            "Sales dashboard (14 days)" if en else
            "داشبورد فروش (۱۴ روز اخیر)",
            "Revenue" if en else "درآمد", esc(fmt_price(total_rev, lang)),
            "Approved orders" if en else "سفارش تأییدشده", total_orders,
            "New buyers" if en else "خریدار تازه", total_users,
            "Pending" if en else "در انتظار تأیید", pending["c"],
            esc(fmt_price(pending["rev"], lang)),
            "Open tickets" if en else "تیکت باز", open_tickets,
            bars,
            "Finance report" if en else "گزارش مالی",
            "By product" if en else "بر اساس محصول",
            kind_rows or '<tr><td class="muted">—</td></tr>',
            "By payment method" if en else "بر اساس روش پرداخت",
            method_rows or '<tr><td class="muted">—</td></tr>'))


PANEL_TEXT_KEYS = ("menu_panel_intro", "faq_panel",
                   "education_panel_intro", "panel_intro")


def _texts_html(settings, cfg, base, csrf, en, scope=MAIN):
    def L(fa, en_text):
        return en_text if en else fa
    inner = ('<style>.text-item{border-top:1px solid #22313a;'
             'padding:10px 0}</style>'
             '<label for="text-search">%s</label>'
             '<input type="search" id="text-search" '
             'aria-label="%s" placeholder="%s">' % (
                 L("جستجو در متن‌ها", "Search texts"),
                 L("جستجو در متن‌ها", "Search texts"),
                 L("نام یا دسته متن…", "Text name or category…")))
    catalog = TEXT_CATALOG_EN if en else TEXT_CATALOG
    for key, (category, label, _default) in catalog.items():
        if scope != MAIN and key in PANEL_TEXT_KEYS:
            continue
        value = custom_text(settings, key,
                            "en" if en else "fa")
        inner += (
            '<div class="text-item" data-search="%s %s %s">'
            '<label for="text-%s">%s · %s</label>'
            '<textarea id="text-%s" name="text_%s" '
            'aria-label="%s · %s" rows="%d">%s</textarea>'
            '<details><summary>%s</summary><div class="card">%s'
            '</div></details>'
            '<button class="btn small ghost" type="submit" '
            'name="action" value="reset:%s">%s</button></div>' % (
                esc(category), esc(label), esc(key), esc(key),
                esc(category), esc(label), esc(key), esc(key),
                esc(category), esc(label),
                8 if key == "buy_intro" else
                5 if key in ("rules", "faq") else 2,
                esc(value), L("پیش‌نمایش", "Preview"),
                esc(value).replace("\n", "<br>"), key,
                L("بازگردانی به پیش‌فرض", "Reset to default")))
    inner += _field(L("پشتیبانی", "Support"), "support",
                    settings["support"], kind="text")
    inner += _image_picker("banner", L("عکس بنر شروع",
                                       "Start banner image"),
                           settings.get("banner") or "", en)
    inner += _field(L("لینک حمایت مالی (دونیت)", "Donation link"),
                    "donate_url", cfg.get("donate_url") or "",
                    kind="text")
    inner += ("<script>var ts=document.getElementById('text-search');"
              "ts.addEventListener('keydown',function(e){"
              "if(e.key==='Enter')e.preventDefault()});"
              "ts.addEventListener('input',function(){var q=this.value"
              ".trim();document.querySelectorAll('.text-item')"
              ".forEach(function(el){el.style.display="
              "(!q||el.dataset.search.indexOf(q)>-1)?'':'none'})});"
              "</script>" + _image_picker_js(en))
    return _section_card(L("متن‌های ربات", "Bot texts"), base, csrf,
                         "texts", inner, en)


def _image_picker_js(en=False):
    message = ("Image must be at most 600 KB." if en else
               "عکس حداکثر ۶۰۰ کیلوبایت باشد.")
    return """<script>
document.querySelectorAll('input[type=file][data-img-target]')
.forEach(function(f){f.addEventListener('change',function(){
var file=f.files[0];if(!file)return;
if(file.size>600*1024){alert(%r);
f.value='';return}
var r=new FileReader();r.onload=function(){
document.querySelector('[name='+f.dataset.imgTarget+']').value=r.result;
var img=document.querySelector('[data-img-preview='+f.dataset.imgTarget+']');
if(img){img.src=r.result;img.style.display=''}};
r.readAsDataURL(file)})});
</script>""" % message


def _image_picker(name, label, current, en=False):
    preview = ('<img data-img-preview="%s_data" alt="" '
               'style="max-width:100%%;max-height:160px;'
               'border-radius:10px;%s" src="%s">' % (
                   name, "" if current else "display:none",
                   esc(current) if current else ""))
    remove = _check(
        name + "_remove",
        "Remove current image" if en else "حذف عکس فعلی",
        False) if current else ""
    return ('<div class="img-picker"><label>%s</label>%s'
            '<input type="file" accept="image/png,image/jpeg,'
            'image/webp" data-img-target="%s_data">'
            '<input type="hidden" name="%s_data" value="">'
            '<p class="muted small">%s</p>'
            '%s</div>' % (
                esc(label), preview, name, name,
                ("Choose the image directly (PNG/JPEG/WebP up "
                 "to 600 KB); no link needed." if en else
                 "عکس را مستقیم انتخاب کنید "
                 "(PNG/JPEG/WebP تا ۶۰۰ کیلوبایت)؛ لینک لازم نیست."),
                remove))


def _layout_rows(prefix, allowed, labels, layout, styles=None,
                 en=False):
    order = [k for k in (layout.get("order") or []) if k in allowed]
    order += [k for k in allowed if k not in order]
    hidden = set(layout.get("hidden") or [])
    styles = styles or {}
    rows = ('<div class="drag-list" data-prefix="%s">' % prefix)
    for key in order:
        color = ""
        if prefix == "menu":
            opts = "".join(
                '<option value="%s"%s>%s</option>' % (
                    value,
                    " selected" if styles.get(key, "default")
                    == value else "", label)
                for value, label in (
                    ("default", "Default color" if en
                     else "رنگ پیش‌فرض"),
                    ("primary", "🔵 Blue" if en else "🔵 آبی"),
                    ("success", "🟢 Green" if en else "🟢 سبز"),
                    ("danger", "🔴 Red" if en else "🔴 قرمز")))
            color = ('<select name="menu_style_%s" '
                     'aria-label="%s: %s">%s</select>' % (
                         key,
                         "Button color" if en else "رنگ دکمه",
                         esc(labels[key]), opts))
        rows += (
            '<div class="layout-row" draggable="true" '
            'data-key="%s" data-label="%s">'
            '<span class="drag-handle" title="%s">⠿</span>'
            '<input type="hidden" name="%s_order" value="%s">'
            '<span class="layout-label">%s</span>%s%s</div>' % (
                key, esc(labels[key]),
                "Drag" if en else "بکشید", prefix, key,
                esc(labels[key]), color,
                ('<label class="check"><input type="checkbox" '
                 'name="%s" value="1" checked disabled>'
                 '<span>%s</span></label>' % (
                     prefix + "_show_" + key,
                     "Always shown" if en else "همیشه نمایش")
                 if prefix == "menu" and key in (
                     "section_panel", "section_dns") else
                 _check(prefix + "_show_" + key,
                        "Show" if en else "نمایش",
                        key not in hidden))))
    return rows + "</div>"


def _appearance_html(settings, cfg, base, csrf, en, sub="",
                     scope=MAIN):
    def L(fa, en_text):
        return en_text if en else fa
    appearance = cfg.get("appearance") or {}
    menu = cfg.get("menu_layout") or {}
    # A reseller bot has only the DNS section: its layout
    # editor never shows panel-section buttons.
    menu_items = MENU_ITEMS if scope == MAIN else tuple(
        key for key in MENU_ITEMS if key not in (
            "buy_panel", "mypanels", "section_panel",
            "section_dns"))
    profile = cfg.get("profile_layout") or {}
    trust = cfg.get("trust_channel") or {}
    misc = cfg.get("misc") or {}
    part = sub or "all"
    titles = {
        "keyboard": L("چیدمان کیبورد", "Keyboard layout"),
        "menu": L("منوی سفارشی", "Custom menu"),
        "account": L("چیدمان حساب", "Account layout"),
        "colors": L("رنگ‌بندی دکمه‌ها", "Button colors"),
        "look": L("تنظیمات ظاهر", "Appearance"),
        "misc": L("تنظیمات متفرقه", "Misc"),
        "trust": L("کانال اعتماد", "Trust channel"),
        "banners": L("تنظیم بنر", "Banners"),
        "all": L("ظاهر و چیدمان", "Appearance & layout"),
    }
    inner = ('<style>.drag-list{display:grid;gap:6px}'
             '.layout-row{display:flex;align-items:center;gap:8px;'
             'border:1px solid #22313a;border-radius:12px;'
             'padding:8px 10px;background:rgba(255,255,255,.03);'
             'cursor:grab}.layout-row.dragging{opacity:.45}'
             '.layout-row.drop-target{border-color:#00e5ff}'
             '.drag-handle{font-size:18px;touch-action:none;'
             'cursor:grab;padding:4px}.layout-label{flex:1}'
             '.layout-row select{width:auto;max-width:30vw;flex:none}'
             '.layout-label{min-width:0}.layout-row label{'
             'margin:0;display:flex;gap:4px;align-items:center}'
             '.img-picker{border-top:1px solid #22313a;'
             'padding:10px 0}</style>'
             '<input type="hidden" name="appearance_part" '
             'value="%s">' % part)
    if part in ("all", "keyboard", "menu"):
        inner += "<h3>%s</h3>" % L(
            "چیدمان کیبورد منوی خریدار" if part != "menu"
            else "دکمه‌های منوی خریدار",
            "Buyer menu keyboard layout")
        inner += ('<p class="muted small">%s</p>' % L(
            "منوی ربات دو بخش دارد: بخش خرید اشتراک DNS "
            "(پیش‌فرض) و بخش خرید پنل؛ ربات نماینده فقط بخش "
            "اشتراک را دارد. ردیف‌های هر بخش ثابت‌اند؛ نمایش "
            "و رنگ هر دکمه از همین‌جا تنظیم می‌شود و چیدمان "
            "ذخیره‌شدهٔ قبلی (ترتیب و ستون) حفظ می‌شود.",
            "The bot menu has two sections: DNS subscription "
            "(default) and panel; a reseller bot only has the "
            "DNS section. Section rows are fixed; button "
            "visibility and colour are set here and a "
            "previously saved layout (order/columns) is kept."))
        inner += _layout_rows(
            "menu", menu_items,
            MENU_LABELS_EN if en else MENU_LABELS, menu,
            appearance.get("button_styles"), en)
        inner += _field(L("تعداد ستون منو (۱ تا ۳)",
                          "Menu columns"),
                        "menu_columns", menu.get("columns") or 2,
                        attrs='min="1" max="3"')
        # Exact preview data: the real two-section fixed rows
        # with only the buttons this bot actually shows
        # (features, trial days, sell mode), never every
        # layout item in drag order/columns.
        _labels = MENU_LABELS_EN if en else MENU_LABELS
        _mode = settings.get("sell_mode") or "both"
        _sections = []
        for _sec in ("dns", "panel"):
            if scope != MAIN and _sec == "panel":
                continue
            if scope == MAIN and _mode not in ("both", _sec):
                continue
            _avail = {"buy", "buy_panel", "mysubs", "mypanels",
                      "education", "faq"}
            if feature_on(settings, "wallet"):
                _avail.add("wallet")
            if feature_on(settings, "support") and \
                    feature_on(settings, "tickets"):
                _avail.add("support")
            if _trial_available(settings, _sec):
                _avail.add("trial")
            if feature_on(settings, "referral"):
                _avail.add("referral")
            if scope == MAIN and _mode == "both":
                _avail |= {"section_panel", "section_dns"}
            _rows = [[{"key": k, "label": _labels[k]}
                      for k in row if k in _avail]
                     for row in MENU_SECTION_ROWS[_sec]]
            _rows = [r for r in _rows if r]
            if feature_on(settings, "miniapp"):
                _rows.append([{
                    "key": "miniapp",
                    "label": cfg.get("miniapp_button_text")
                    or _labels["miniapp"]}])
            _sections.append({
                "title": L("بخش خرید اشتراک DNS",
                           "DNS subscription section")
                if _sec == "dns" else
                L("بخش خرید پنل", "Panel section"),
                "core": "buy" if _sec == "dns" else "buy_panel",
                "rows": _rows})
        inner += ('<div id="menu-preview" class="card" '
                  'style="display:grid;gap:6px"></div>'
                  '<script>window.__menuPreview=%s;</script>'
                  % json.dumps(_sections, ensure_ascii=False)
                  .replace("</", "<\\/"))
    if part in ("all", "account"):
        inner += "<h3>%s</h3>" % L("چیدمان حساب/پروفایل",
                                   "Account/profile layout")
        inner += _layout_rows(
            "profile", PROFILE_FIELDS,
            PROFILE_LABELS_EN if en else PROFILE_LABELS,
            profile, en=en)
    if part in ("all", "colors", "look"):
        style_opts = "".join(
            '<option value="%s"%s>%s</option>' % (
                value,
                " selected" if appearance.get("button_style")
                == value else "", label)
            for value, label in (
                ("default", L("پیش‌فرض تلگرام",
                              "Telegram default")),
                ("primary", L("اصلی/آبی", "Primary")),
                ("success", L("موفق/سبز", "Success")),
                ("danger", L("خطر/قرمز", "Danger"))))
        inner += ('<div class="grid2"><div><label>%s</label>'
                  '<select name="button_style">%s</select></div>'
                  '%s</div>' % (
                      L("رنگ دکمه‌های تلگرام",
                        "Telegram button style"), style_opts,
                      _field(L("رنگ اصلی مینی‌اپ/پنل",
                               "Mini App/panel accent"),
                             "accent_color",
                             appearance.get("accent_color")
                             or "#00e5ff", kind="color")))
    if part == "colors":
        inner += ('<p class="muted small">%s</p>' % L(
            "رنگ هر دکمه جدا از چیدمان کیبورد انتخاب می‌شود.",
            "Per-button colors are picked in keyboard layout."))
        inner += _layout_rows(
            "menu", menu_items,
            MENU_LABELS_EN if en else MENU_LABELS, menu,
            appearance.get("button_styles"), en)
    if part in ("all", "look"):
        inner += _field(
            L("نام برند ربات/مینی‌اپ", "Bot/Mini App brand name"),
            "brand_name", appearance.get("brand_name") or "",
            kind="text")
        inner += _image_picker(
            "logo_url", L("لوگوی ربات", "Bot logo"),
            appearance.get("logo_url") or "", en)
        inner += _image_picker(
            "panel_logo_url", L("لوگوی پنل/مینی‌اپ",
                                "Panel/Mini App logo"),
            appearance.get("panel_logo_url") or "", en)
    if part in ("all", "banners"):
        inner += "<h3>%s</h3>" % L("بنر تصویری هر بخش",
                                   "Banner image per section")
        banners = cfg.get("section_banners") or {}
        for key in BANNER_SECTIONS:
            inner += _image_picker(
                "banner_" + key,
                (BANNER_LABELS_EN if en else BANNER_LABELS)[key],
                banners.get(key) or "", en)
    if part in ("all", "trust"):
        inner += "<h3>%s</h3>" % L("کانال اعتماد خرید",
                                   "Purchase trust channel")
        inner += _check("trust_enabled",
                        L("کانال اعتماد فعال باشد",
                          "Trust channel on"),
                        trust.get("enabled"))
        inner += ('<div class="grid2">%s%s</div>' % (
            _field(L("آیدی کانال (مثل @channel)", "Channel ID"),
                   "trust_chat", trust.get("chat") or "",
                   kind="text"),
            _field(L("عنوان کانال", "Channel title"),
                   "trust_title", trust.get("title") or "",
                   kind="text")))
        inner += _field(L("لینک کانال", "Channel link"),
                        "trust_link", trust.get("link") or "",
                        kind="text")
        inner += _check(
            "trust_post_purchases",
            L("خرید موفق ناشناس در کانال منتشر شود",
              "Post anonymized successful purchases"),
            trust.get("post_purchases", True))
        inner += _check("trust_show_button",
                        L("دکمه کانال در منو و مینی‌اپ دیده شود",
                          "Show channel button"),
                        trust.get("show_button", True))
    if part in ("all", "misc"):
        inner += "<h3>%s</h3>" % L("تنظیمات متفرقه",
                                   "Misc settings")
        inner += _check(
            "misc_receipt_to_topic",
            L("رسید/سفارش به تاپیک خرید گروه گزارش هم برود",
              "Send receipts to report purchase topic"),
            misc.get("receipt_to_topic"))
        inner += _check(
            "misc_get_link_button",
            L("دکمه دریافت لینک اشتراک دیده شود",
              "Show get-subscription-link button"),
            misc.get("get_link_button", True))
        inner += _check(
            "misc_show_errors",
            L("مشاهده خطاهای اخیر در مدیریت ربات",
              "Show recent errors in bot admin"),
            misc.get("show_errors"))
    inner += _image_picker_js(en) + (r"""<script>
(function(){
var box=document.getElementById('menu-preview');
var colors={primary:'#2a7fff',success:'#1faa59',danger:'#d64545'};
function draw(){
if(!box)return;
var list=document.querySelector('.drag-list[data-prefix=menu]');
if(!list)return;
var state={};
[].slice.call(list.querySelectorAll('.layout-row')).forEach(function(r){
var cb=r.querySelector('input[type=checkbox]');
var sel=r.querySelector('select');
state[r.dataset.key]={show:!cb||cb.checked||cb.disabled,
style:sel?sel.value:''}});
box.innerHTML='';
(window.__menuPreview||[]).forEach(function(sec){
var h=document.createElement('b');h.textContent=sec.title;
box.appendChild(h);
var shown=0;
sec.rows.forEach(function(row){
var cells=row.filter(function(c){
return !state[c.key]||state[c.key].show});
if(!cells.length)return;
shown+=cells.length;
var div=document.createElement('div');
div.style.display='flex';div.style.gap='6px';
cells.forEach(function(c){
var b=document.createElement('button');b.type='button';
b.className='btn ghost';b.textContent=c.label;
b.style.flex='1';
var st=state[c.key]?state[c.key].style:'';
if(colors[st]){b.style.background=colors[st];b.style.color='#fff';
b.style.borderColor=colors[st]}
div.appendChild(b)});
box.appendChild(div)});
if(!shown){
var core=null;
sec.rows.forEach(function(row){row.forEach(function(c){
if(c.key===sec.core)core=c})});
if(core){var div2=document.createElement('div');
div2.style.display='flex';
var b2=document.createElement('button');b2.type='button';
b2.className='btn ghost';b2.textContent=core.label;
b2.style.flex='1';div2.appendChild(b2);box.appendChild(div2)}}})}
document.querySelectorAll('.drag-list').forEach(function(list){
var drag=null;
list.addEventListener('dragstart',function(e){
drag=e.target.closest('.layout-row');
if(drag)drag.classList.add('dragging')});
list.addEventListener('dragend',function(){
if(drag)drag.classList.remove('dragging');drag=null;draw()});
list.addEventListener('dragover',function(e){
e.preventDefault();if(!drag)return;
var row=e.target.closest('.layout-row');
if(!row||row===drag)return;
var rect=row.getBoundingClientRect();
var after=(e.clientY-rect.top)>rect.height/2;
list.insertBefore(drag,after?row.nextSibling:row);draw()});
list.querySelectorAll('.drag-handle').forEach(function(h){
h.addEventListener('pointerdown',function(e){
var row=h.closest('.layout-row');row.classList.add('dragging');
function move(ev){
var el=document.elementFromPoint(ev.clientX,ev.clientY);
var over=el&&el.closest?el.closest('.layout-row'):null;
if(over&&over!==row&&over.parentNode===list){
var rect=over.getBoundingClientRect();
var after=(ev.clientY-rect.top)>rect.height/2;
list.insertBefore(row,after?over.nextSibling:over);draw()}}
function up(){row.classList.remove('dragging');
document.removeEventListener('pointermove',move);
document.removeEventListener('pointerup',up);draw()}
document.addEventListener('pointermove',move);
document.addEventListener('pointerup',up);
e.preventDefault()})});
});
document.addEventListener('input',draw);
document.addEventListener('change',draw);draw()})();
</script>""")
    return _section_card(titles.get(part, titles["all"]), base,
                         csrf, "appearance", inner, en)


EMOJI_NAME_EN = {
    'آتش': 'Fire',
    'جشن': 'Party',
    'قلب': 'Heart',
    'لایک': 'Thumbs up',
    'دیسلایک': 'Thumbs down',
    'مدفوع': 'Poop',
    'عاشق': 'In love',
    'تشویق': 'Applause',
    'خندهٔ پهن': 'Grin',
    'فکر کردن': 'Thinking',
    'انفجار ذهن': 'Mind blown',
    'ترس شدید': 'Scream',
    'فحش': 'Swearing',
    'گریه': 'Cry',
    'ستاره‌چشم': 'Star-struck',
    'تهوع': 'Vomit',
    'دعا و تشکر': 'Prayer / thanks',
    'اوکی': 'OK hand',
    'کبوتر': 'Dove',
    'دلقک': 'Clown',
    'خمیازه': 'Yawn',
    'گیج': 'Woozy',
    'قلب‌چشم': 'Heart eyes',
    'نهنگ': 'Whale',
    'قلب آتشین': 'Heart on fire',
    'ماه': 'Moon',
    'هات‌داگ': 'Hot dog',
    'صد': 'Hundred',
    'خندهٔ غلتان': 'Rolling laugh',
    'برق': 'Lightning',
    'موز': 'Banana',
    'جام': 'Trophy',
    'قلب شکسته': 'Broken heart',
    'ابروی بالا': 'Raised eyebrow',
    'بی‌حالت': 'Neutral face',
    'توت‌فرنگی': 'Strawberry',
    'شامپاین': 'Champagne',
    'بوسه': 'Kiss',
    'انگشت وسط': 'Middle finger',
    'شیطانک': 'Devil',
    'خواب': 'Sleep',
    'زار زدن': 'Sobbing',
    'درس‌خوان': 'Nerd',
    'روح': 'Ghost',
    'برنامه‌نویس': 'Programmer',
    'چشم‌ها': 'Eyes',
    'کدو هالووین': 'Halloween pumpkin',
    'میمون ندیدن': 'See-no-evil monkey',
    'فرشته': 'Angel',
    'هراس': 'Fear',
    'دست دادن': 'Handshake',
    'نوشتن': 'Writing',
    'بغل': 'Hug',
    'احترام نظامی': 'Salute',
    'بابانوئل': 'Santa',
    'درخت کریسمس': 'Christmas tree',
    'آدم‌برفی': 'Snowman',
    'لاک ناخن': 'Nail polish',
    'دیوانه‌بازی': 'Zany face',
    'مجسمهٔ موآی': 'Moai statue',
    'کول': 'Cool',
    'قلب تیرخورده': 'Heart with arrow',
    'میمون نشنیدن': 'Hear-no-evil monkey',
    'تک‌شاخ': 'Unicorn',
    'بوس فرستادن': 'Blowing a kiss',
    'قرص': 'Pill',
    'میمون نگفتن': 'Speak-no-evil monkey',
    'عینک آفتابی': 'Sunglasses',
    'هیولای بازی': 'Game monster',
    'شانه بالا انداختن': 'Shrug',
    'شانه بالا انداختن مرد': 'Man shrugging',
    'شانه بالا انداختن زن': 'Woman shrugging',
    'عصبانی': 'Angry',
    'اشک شوق': 'Tears of joy',
    'انگشت بالا': 'Point up',
    'تیک': 'Check mark',
    'پیروزی': 'Victory',
    'درخشش': 'Sparkles',
    'برف': 'Snow',
    'کیک تولد': 'Birthday cake',
    'آتش‌بازی': 'Fireworks',
    'بادکنک': 'Balloon',
    'کنفتی': 'Confetti',
    'پرچم دزد دریایی': 'Pirate flag',
    'رد پا': 'Paw prints',
    'زبان': 'Tongue',
    'دست تکان دادن': 'Waving hand',
    'تاج': 'Crown',
    'پلیس': 'Police officer',
    'رقص زن': 'Woman dancing',
    'الماس': 'Diamond',
    'دسته‌گل': 'Bouquet',
    'انفجار': 'Explosion',
    'پول پرنده': 'Flying money',
    'بالا': 'Top',
    'مثبت ۱۸': '18+',
    'رقص مرد': 'Man dancing',
    'سلام ولکان': 'Vulcan salute',
    'لبخند': 'Smile',
    'خسته': 'Tired',
    'سرگیجه': 'Dizzy',
    'انگشت ایتالیایی': 'Italian gesture',
    'قلب سفید': 'White heart',
    'قلب قهوه‌ای': 'Brown heart',
    'پول‌دوست': 'Money face',
    'بیمار': 'Sick',
    'زخمی': 'Injured',
    'شاخ راک': 'Rock horns',
    'دروغگو': 'Liar',
    'دست به صورت': 'Facepalm',
    'خندهٔ پنهان': 'Giggle',
    'مهمانی': 'Partying',
    'گرما': 'Hot',
    'سرما': 'Cold',
    'توپ دیسکو': 'Disco ball',
    'ذوب شدن': 'Melting',
    'لب گزیدن': 'Biting lip',
    'لرزش': 'Shaking',
    'اشاره به تو': 'Pointing at you',
    'قلب دستی': 'Heart hands',
    'هلو': 'Peach',
    'بادمجان': 'Eggplant',
}
EMOJI_CATEGORY_EN = {
    "محبوب": "Popular", "جشن و نماد": "Celebration & symbols",
    "قلب و احساس": "Hearts & feelings",
    "دست و اشاره": "Hands & gestures", "چهره": "Faces",
    "حیوان و طبیعت": "Animals & nature",
    "اشیا و خوراکی": "Objects & food",
}


def _emoji_name(name, en):
    return EMOJI_NAME_EN.get(name, name) if en else name


def _emoji_category(category, en):
    return EMOJI_CATEGORY_EN.get(category, category) \
        if en else category


def _emoji_picker_tools(kind, categories, en):
    """Search + category filter shared by the effect and
    reaction pickers in the bot web panel."""
    def L(fa, en_text):
        return en_text if en else fa
    opts = '<option value="">%s</option>' % L(
        "همهٔ دسته‌ها", "All categories")
    opts += "".join(
        '<option value="%s">%s</option>' % (
            esc(c), esc(_emoji_category(c, en)))
        for c in categories)
    return (
        '<div class="grid2" style="margin:8px 0">'
        '<div><label for="%s-search">%s</label>'
        '<input type="search" id="%s-search" aria-label="%s" '
        'placeholder="%s"></div>'
        '<div><label for="%s-cat">%s</label>'
        '<select id="%s-cat" aria-label="%s">%s</select>'
        '</div></div>' % (
            kind, L("جست‌وجو", "Search"), kind,
            L("جست‌وجوی ایموجی", "Search emoji"),
            L("نام یا ایموجی…", "Name or emoji…"),
            kind, L("دسته‌بندی", "Category"), kind,
            L("دسته‌بندی ایموجی", "Emoji category"), opts))


def _emoji_select_html(name, current, entries, en, kind,
                       label=""):
    """One picker row select.

    The full catalog is shipped once as JSON (see
    _emoji_picker_js) and every select is populated from it;
    rendering all options into every select made the features
    page ~383KB. Server-side each select carries only Off
    plus its current value, so a no-JS save keeps the current
    choice instead of clearing it."""
    def L(fa, en_text):
        return en_text if en else fa
    options = '<option value="">🚫 %s</option>' % L(
        "خاموش", "Off")
    preview = "🚫 " + L("خاموش", "Off")
    for value, emoji, fa_name, category in entries:
        if current == value:
            preview = "%s %s" % (
                emoji, _emoji_name(fa_name, en))
            options += (
                '<option value="%s" selected>%s %s · %s</option>'
                % (esc(value), esc(emoji),
                   esc(_emoji_name(fa_name, en)),
                   esc(_emoji_category(category, en))))
            break
    return (
        '<span class="%s-preview" data-for="%s" '
        'style="font-size:20px;min-width:120px">%s</span>'
        '<select name="%s" class="%s-select" aria-label="%s" '
        'data-current="%s" '
        'style="min-width:190px;max-width:60vw">%s</select>' % (
            kind, esc(name), esc(preview), esc(name), kind,
            esc(label or name), esc(current or ""), options))


def _emoji_picker_js(kind, entries, en):
    catalog = [[value, emoji, _emoji_name(fa_name, en),
                category, _emoji_category(category, en),
                fa_name]
               for value, emoji, fa_name, category in entries]
    off = "🚫 Off" if en else "🚫 خاموش"
    return (
        "<script>(function(){"
        "var CAT=" + json.dumps(catalog, ensure_ascii=False)
        .replace("</", "<\\/") + ";"
        "var OFF=" + json.dumps(off, ensure_ascii=False) + ";"
        "var q=document.getElementById('" + kind + "-search');"
        "var c=document.getElementById('" + kind + "-cat');"
        "var sels=[].slice.call(document.querySelectorAll("
        "'." + kind + "-select'));"
        "sels.forEach(function(sel){"
        "var cur=sel.dataset.current||'';"
        "sel.innerHTML='';"
        "var o0=document.createElement('option');"
        "o0.value='';o0.textContent=OFF;"
        "o0.dataset.name='';o0.dataset.cat='';"
        "o0.dataset.emoji='';o0.dataset.fa='';"
        "sel.appendChild(o0);"
        "CAT.forEach(function(e){"
        "var o=document.createElement('option');"
        "o.value=e[0];o.textContent=e[1]+' '+e[2]+' · '+e[4];"
        "o.dataset.name=e[2];o.dataset.cat=e[3];"
        "o.dataset.emoji=e[1];o.dataset.fa=e[5];"
        "sel.appendChild(o);});"
        "sel.value=cur;});"
        "function preview(sel){"
        "var o=sel.options[sel.selectedIndex];"
        "var p=document.querySelector('." + kind +
        "-preview[data-for=\"'+sel.name+'\"]');"
        "if(p&&o)p.textContent=o.value?"
        "(o.dataset.emoji+' '+o.dataset.name):o.textContent;}"
        "function draw(){var query=q?q.value.trim().toLowerCase():'';"
        "var cat=c?c.value:'';"
        "sels.forEach(function(sel){"
        "[].slice.call(sel.options).forEach(function(o){"
        "var show=!o.value||((!query||"
        "o.dataset.name.toLowerCase().indexOf(query)>-1||"
        "o.dataset.fa.indexOf(query)>-1||"
        "o.dataset.emoji.indexOf(query)>-1)&&"
        "(!cat||o.dataset.cat===cat));"
        "o.hidden=!show;o.disabled=!show&&!o.selected;});"
        "preview(sel);});}"
        "sels.forEach(function(sel){"
        "sel.addEventListener('change',function(){"
        "preview(sel);});});"
        "if(q){q.addEventListener('input',draw);"
        "q.addEventListener('keydown',function(e){"
        "if(e.key==='Enter')e.preventDefault();});}"
        "if(c)c.addEventListener('change',draw);draw();"
        "})();</script>")


def _effects_picker_html(settings, scope, en):
    def L(fa, en_text):
        return en_text if en else fa
    entries = [(eid, emoji, name, cat)
               for emoji, eid, name, cat in
               MESSAGE_EFFECT_CATALOG]
    rows = ""
    for key, label_fa, label_en in EFFECT_SECTIONS:
        if scope != MAIN and key in EFFECT_PANEL_SECTIONS:
            continue
        rows += (
            '<div style="display:flex;gap:10px;flex-wrap:wrap;'
            'align-items:center;justify-content:space-between;'
            'padding:7px 0;border-top:'
            '1px solid rgba(128,128,128,.25)">'
            '<span>%s</span>%s</div>' % (
                esc(label_en if en else label_fa),
                _emoji_select_html(
                    "effect_" + key,
                    effect_id_for(settings, key),
                    entries, en, "effect",
                    label_en if en else label_fa)))
    return (
        '<div class="card" style="margin-top:10px">'
        '<b>%s</b><p class="muted">%s</p>%s%s</div>%s' % (
            L("✨ افکت پیام تلگرام", "✨ Telegram message effects"),
            L("برای هر بخش یک افکت انتخاب کنید یا خاموش "
              "بگذارید؛ پیش‌فرض منوی اصلی 🔥 آتش است و بقیه "
              "بدون افکت‌اند. اگر تلگرام افکتی را قبول نکند، "
              "همان پیام بدون افکت ارسال می‌شود. تنظیم این "
              "ربات جدا از ربات‌های دیگر است.",
              "Pick an effect per section or leave it off; "
              "the main menu defaults to 🔥 fire and the rest "
              "have none. If Telegram rejects an effect, the "
              "same message is sent without it. This bot's "
              "setting is independent of other bots."),
            _emoji_picker_tools(
                "effect", MESSAGE_EFFECT_CATEGORIES, en),
            rows, _emoji_picker_js("effect", entries, en)))


def _reactions_picker_html(reactions_now, en):
    def L(fa, en_text):
        return en_text if en else fa
    entries = [(emoji, emoji, name, cat)
               for emoji, name, cat in REACTION_CATALOG]
    rows = ""
    for key, label in REACTION_SECTIONS:
        rows += (
            '<div style="display:flex;gap:10px;flex-wrap:wrap;'
            'align-items:center;justify-content:space-between;'
            'padding:7px 0;border-top:'
            '1px solid rgba(128,128,128,.25)">'
            '<span>%s</span>%s</div>' % (
                esc(REACTION_LABELS_EN[key] if en else label),
                _emoji_select_html(
                    "reaction_" + key,
                    reactions_now.get(key) or "",
                    entries, en, "reaction",
                    REACTION_LABELS_EN[key] if en else label)))
    return (
        '<div class="card" style="margin-top:10px">'
        '<b>%s</b><p class="muted">%s</p>%s%s</div>%s' % (
            L("😀 ری‌اکشن‌ها", "😀 Reactions"),
            L("برای هر دستور/بخش یک ری‌اکشن از فهرست کامل "
              "مجاز تلگرام انتخاب کنید؛ ربات روی پیام کاربر "
              "همان ایموجی را می‌گذارد.",
              "Pick one reaction per command/section from "
              "Telegram's full allowed list; the bot puts "
              "that emoji on the user message."),
            _emoji_picker_tools(
                "reaction", REACTION_CATEGORIES, en),
            rows, _emoji_picker_js("reaction", entries, en)))


def _render_sales_page(app, req, conn, scope, base, reseller=None,
                       form_error="", form_values=None,
                       form_target="", status=200):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    csrf = req.csrf_token()
    settings = settings_for(app, conn, scope)
    cfg = settings.get("config") or {}
    stats = owner_stats(conn, scope)
    tabs = SALES_TABS_MAIN if scope == MAIN else \
        SALES_TABS_RESELLER
    tab = req.query.get("tab") or \
        ("plans" if form_target else "sales")
    if tab not in [t[0] for t in tabs]:
        tab = "sales"
    sub = req.query.get("sub") or ""
    if sub not in ("keyboard", "menu", "account", "colors",
                   "look", "misc", "trust", "banners") \
            and sub not in _gateways.GATEWAYS:
        sub = ""
    def L(fa, en_text):
        return en_text if en else fa
    body = _sales_flash(req, lang)
    if form_error:
        body += master.alert_html("err", form_error)
    if req.query.get("note_text"):
        body += master.alert_html(
            "ok", _sales_message_text(
                req.query.get("note_text")[:300], lang))
    body += '<div class="page-head"><h1>%s</h1></div>' % L(
        "پنل تحت وب ربات", "Bot web panel")
    stat_items = [
        _stat(L("در انتظار", "Pending"), stats["pending"]),
        _stat(L("تأییدشده", "Approved"), stats["approved"]),
        _stat(L("درآمد", "Revenue"),
              esc(fmt_price(stats["revenue"], lang))),
        _stat(L("ربات", "Bot"),
              esc(settings["bot_username"] or "—")),
    ]
    body += '<div class="stats">%s</div>' % "".join(stat_items)
    req.sidebar_extra = _sales_tabs(lang, base, tab, scope, sub)

    if tab == "readiness":
        bot = DnsSalesBot(app, scope,
                          transport=app.telegram_transport())
        rows_html = "".join(
            '<tr><td>%s</td><td>%s</td><td><a class="btn small" '
            'href="%s?tab=%s">%s</a></td></tr>' % (
                "✅" if ok else "❌", esc(label), base,
                {"plans": "plans", "pay": "pay", "join": "join",
                 "sales": "sales",
                 "panels": "panel" if scope == MAIN else "sales",
                 "texts": "texts", "shop": "texts",
                 "technical": "sales"}.get(target, "sales"),
                L("تنظیم", "Configure"))
            for label, ok, target in bot._readiness_items(
                conn, settings, lang))
        body += ('<div class="card"><h2>%s</h2>'
                 '<table class="tbl">%s</table></div>' % (
                     L("آمادگی فروش", "Sales readiness"),
                     rows_html))
    elif tab == "education":
        guides = ([
            ("📌 آموزش فعال‌سازی مینی‌اپ در BotFather",
             "BotFather ← /mybots ← ربات ← Bot Settings ← "
             "Menu Button ← Configure Menu Button؛ آدرس "
             "مینی‌اپ همین پنل را وارد و متن دکمه را ذخیره "
             "کنید."),
            ("🖥 سرورهای اشتراک",
             "وضعیت سرورها در داشبورد دیده می‌شود؛ اگر سروری "
             "آفلاین بود، از پشتیبانی پیگیری کنید."),
            ("👛 شارژ کیف پول پنل",
             "شارژ از همین پنل انجام می‌شود و هزینه‌ها "
             "دقیقه‌ای از همان کیف پول کم می‌شود."),
            ("🌐 دامنه اشتراک",
             "رکورد CNAME و TXT نشان‌داده‌شده را در DNS "
             "دامنه بگذارید و بررسی اتصال را بزنید؛ "
             "نیم‌سرور عوض نمی‌شود."),
        ] if not en else [
            ("📌 Enable the Mini App in BotFather",
             "BotFather ← /mybots ← your bot ← Bot Settings "
             "← Menu Button ← Configure Menu Button; enter "
             "this panel's Mini App URL and save the button "
             "text."),
            ("🖥 Subscription servers",
             "Server status is shown on the dashboard; if a "
             "server is offline, contact support."),
            ("👛 Panel wallet charging",
             "Charge from this panel; costs are deducted "
             "per minute from the same wallet."),
            ("🌐 Subscription domain",
             "Add the shown CNAME and TXT records to the "
             "domain DNS and check the connection; "
             "nameservers do not change."),
        ])
        body += "".join(
            '<div class="card"><h2>%s</h2><p>%s</p></div>' %
            (esc(title), esc(text)) for title, text in guides)
        bot = DnsSalesBot(app, scope,
                          transport=app.telegram_transport())
        edu_rows = "".join(
            '<tr><td>%s</td><td>%s</td><td>'
            '<form method="post" action="%s">%s'
            '<input type="hidden" name="section" '
            'value="education"><button class="btn small ghost" '
            'name="action" value="remove:%d">%s</button>'
            '</form></td></tr>' % (
                esc(item["title"]), esc(item["body"][:160]),
                base, master.csrf_field(csrf), idx,
                L("حذف", "Delete"))
            for idx, item in enumerate(
                bot.education_items(settings, lang)))
        body += ('<div class="card"><h2>%s</h2>'
                 '<table class="tbl">%s</table></div>' % (
                     L("آموزش‌های خریدار", "Buyer guides"),
                     edu_rows))
        body += _section_card(
            L("افزودن/ویرایش آموزش بخش اشتراک DNS",
              "Add/edit DNS-section guide"), base, csrf,
            "education",
            '<input type="hidden" name="action" value="add">' +
            _field(L("عنوان", "Title"), "edu_title", "",
                   kind="text") +
            '<label for="edu-body">%s</label>'
            '<textarea id="edu-body" name="edu_body" '
            'aria-label="%s" rows="4"></textarea>' % (
                L("متن آموزش", "Guide text"),
                L("متن آموزش", "Guide text")) +
            '<p class="muted small">%s</p>' % L(
                "برای ویرایش، دکمه ذخیره با action ویرایش در "
                "مدیریت ربات هم هست؛ اینجا افزودن و حذف انجام "
                "می‌شود.",
                "Add and delete here; edit also in bot admin."),
            en, save_label=L("افزودن آموزش", "Add guide"))
        if scope == MAIN:
            panel_rows = "".join(
                '<tr><td>%s</td><td>%s</td><td>'
                '<form method="post" action="%s">%s'
                '<input type="hidden" name="section" '
                'value="education"><button class="btn small ghost" '
                'name="action" value="panel_remove:%d">%s</button>'
                '</form></td></tr>' % (
                    esc(item["title"]), esc(item["body"][:160]),
                    base, master.csrf_field(csrf), idx,
                    L("حذف", "Delete"))
                for idx, item in enumerate(
                    bot.education_items(settings, lang, "panel")))
            body += ('<div class="card"><h2>%s</h2>'
                     '<table class="tbl">%s</table></div>' % (
                         L("آموزش‌های بخش پنل",
                           "Panel-section guides"),
                         panel_rows))
            body += _section_card(
                L("افزودن آموزش بخش پنل",
                  "Add panel-section guide"), base, csrf,
                "education",
                '<input type="hidden" name="action" '
                'value="panel_add">' +
                _field(L("عنوان", "Title"), "edu_title", "",
                       kind="text") +
                '<label for="edu-body-panel">%s</label>'
                '<textarea id="edu-body-panel" name="edu_body" '
                'aria-label="%s" rows="4"></textarea>' % (
                    L("متن آموزش", "Guide text"),
                    L("متن آموزش", "Guide text")),
                en, save_label=L("افزودن آموزش پنل",
                                 "Add panel guide"))
    elif tab == "features":
        # Marker distinguishes the full form (unchecked
        # checkbox = off) from a partial post (absent field
        # = keep), so features can still be switched off.
        inner = '<input type="hidden" name="features_form" value="1">'
        for key, label in (
                ("rules", L("قوانین", "Rules")),
                ("trial", L("تست رایگان", "Free trial")),
                ("referral", L("زیرمجموعه‌گیری", "Referral")),
                ("wallet", L("کیف پول", "Wallet")),
                ("tickets", L("تیکت", "Tickets")),
                ("miniapp", L("مینی‌اپ", "Mini App")),
                ("new_user_notify",
                 L("اعلان کاربر جدید", "New-user notify")),
                ("support", L("پشتیبانی", "Support"))):
            inner += _check("feat_" + key, label,
                            feature_on(settings, key))
        anti = cfg.get("antispam") or {}
        inner += ('<div class="grid2">%s%s</div>' % (
            _field(L("آنتی‌اسپم: سقف پیام (۰=خاموش)",
                     "Antispam max messages (0=off)"),
                   "antispam_max", anti.get("max_messages") or 0),
            _field(L("بازه آنتی‌اسپم (ثانیه)",
                     "Antispam window seconds"),
                   "antispam_window",
                   anti.get("window_seconds") or 60)))
        reactions_now = anti.get("reactions") or {}
        inner += _effects_picker_html(settings, scope, en)
        inner += _reactions_picker_html(reactions_now, en)
        body += _section_card(
            L("مرکز وضعیت قابلیت‌ها", "Feature centre"), base,
            csrf, "features", inner, en)
    elif tab == "sales":
        inner = ""
        if scope == MAIN:
            mode_opts = "".join(
                '<option value="%s"%s>%s</option>' % (
                    value,
                    " selected" if settings["sell_mode"] == value
                    else "", label)
                for value, label in (
                    ("both", L("هم پنل و هم اشتراک",
                               "Both panel & subscription")),
                    ("dns", L("فقط اشتراک", "Subscription only")),
                    ("panel", L("فقط پنل", "Panel only"))))
            nodes = conn.execute(
                "SELECT n.id,n.name,g.name AS gateway_name FROM "
                "nodes n JOIN gateways g ON g.id=n.gateway_id "
                "WHERE g.owner_reseller_id='' "
                "ORDER BY n.created_at").fetchall()
            node_opts = '<option value="">%s</option>' % L(
                "کم‌بارترین (خودکار)", "Least loaded (automatic)") \
                + "".join(
                    '<option value="%s"%s>%s · %s</option>' % (
                        esc(n["id"]),
                        " selected" if settings["default_node_id"]
                        == n["id"] else "",
                        esc(n["name"]), esc(n["gateway_name"]))
                    for n in nodes)
            inner += _check(
                "enabled",
                L("فروش در ربات اصلی فعال باشد",
                  "Enable sales in the main bot"),
                settings["enabled"])
            inner += ('<label>%s</label><select name="sell_mode">'
                      '%s</select>' % (
                          L("ربات چه بفروشد", "What the bot sells"),
                          mode_opts))
            inner += _check(
                "pause_panel",
                L("تعمیرات: توقف فروش پنل",
                  "Maintenance: pause panel sales"),
                settings["pause_panel"])
            inner += ('<div class="grid2">%s%s</div>' % (
                _field(L("روز تست رایگان پنل (۰=خاموش)",
                         "Free panel trial days (0=off)"),
                       "panel_trial_days",
                       settings["panel_trial_days"],
                       attrs='min="0" max="30"'),
                _field(L("سقف کاربر تست پنل",
                         "Panel trial user cap"),
                       "panel_trial_max_users",
                       settings["panel_trial_max_users"],
                       attrs='min="1"')))
            inner += ('<label>%s</label><select '
                      'name="default_node_id">%s</select>' % (
                          L("سرور پیش‌فرض کاربران جدید",
                            "Default server for new users"),
                          node_opts))
            inner += ('<p class="muted small">%s</p>' % L(
                "توکن و اتصال تلگرام ربات در «تنظیمات ← ربات» "
                "مدیریت می‌شود.",
                "Bot token/webhook are managed in Settings → Bot."))
        else:
            inner += _check(
                "enabled",
                L("ربات فعال باشد (اتصال تلگرام خودکار ثبت "
                  "می‌شود)",
                  "Bot enabled (webhook registers automatically)"),
                reseller["bot_enabled"])
            if reseller["bot_webhook_status"]:
                inner += ('<p class="muted small">Webhook: '
                          '<b>%s</b>%s</p>' % (
                              esc(reseller["bot_webhook_status"]),
                              (" · " + esc(
                                  reseller["bot_webhook_error"]))
                              if reseller["bot_webhook_error"]
                              else ""))
            inner += ('<div class="grid2">%s%s</div>' % (
                _field(L("یوزرنیم ربات", "Bot username"),
                       "bot_username", settings["bot_username"],
                       kind="text"),
                '<div><label>%s</label><input type="password" '
                'name="bot_token" dir="ltr" autocomplete="off" '
                'placeholder="%s"></div>' % (
                    L("توکن ربات", "Bot token"),
                    L("بدون تغییر", "unchanged")
                    if reseller["bot_token_enc"] else "")))
            inner += _field(
                L("آیدی عددی تلگرام شما (هشدار/تأیید سفارش)",
                  "Your Telegram numeric ID"),
                "admin_telegram_id", settings["admin_id"],
                kind="text", attrs='inputmode="numeric"')
        inner += _check(
            "pause_dns",
            L("تعمیرات: توقف فروش اشتراک",
              "Maintenance: pause subscription sales"),
            settings["pause_dns"])
        inner += ('<div class="grid2">%s%s</div>' % (
            _field(L("روز تست رایگان اشتراک (۰=خاموش)",
                     "Free trial days (0=off)"),
                   "trial_days", settings["trial_days"],
                   attrs='min="0" max="30"'),
            _field(L("هر خریدار حداکثر چند سفارش "
                     "پرداخت‌نشده/در انتظار تأیید داشته باشد؟ "
                     "(پیش‌فرض ۳؛ ۰=نامحدود)",
                     "Max unpaid/pending orders per buyer "
                     "(default 3; 0=unlimited)"),
                   "pending_limit",
                   cfg.get("pending_limit", 3),
                   attrs='min="0"')))
        inner += ('<p class="muted small">%s</p>' % L(
            "سفارش در انتظار یعنی خریدار سفارش را ساخته ولی "
            "هنوز پولش پرداخت یا رسیدش تأیید نشده است؛ این "
            "سقف جلوی سفارش‌های الکی و اسپم را می‌گیرد.",
            "A pending order is created but not paid/approved "
            "yet; this limit stops spam orders."))
        inner += ('<label>%s</label><select name="trial_plan">'
                  '<option value="gaming"%s>%s</option></select>' % (
                      L("پلن تست رایگان", "Free trial plan"),
                      " selected" if settings.get("trial_plan")
                      == "gaming" else "",
                      L("گیمینگ", "Gaming")))
        inner += _field(
            L("روزهای یادآوری انقضا (مثل 3,1)",
              "Expiry reminder days (e.g. 3,1)"),
            "reminder_days",
            ",".join(str(d) for d in cfg.get("reminder_days")
                     or [3, 1]), kind="text")
        inner += _check("daily_report",
                        L("گزارش روزانه فروش",
                          "Daily sales report"),
                        cfg.get("daily_report"))
        inner += _check(
            "miniapp_enabled",
            L("مینی‌اپ تلگرام فعال باشد",
              "Telegram Mini App enabled"),
            cfg.get("miniapp_enabled", True))
        inner += _field(
            L("متن دکمه مینی‌اپ", "Mini App button text"),
            "miniapp_button_text",
            cfg.get("miniapp_button_text") or "🚀 ورود به مینی‌اپ",
            kind="text")
        import miniapp as miniapp_mod
        _mini_url = miniapp_mod.miniapp_url(app, conn, scope)
        if _mini_url:
            inner += ('<p class="muted small">%s: '
                      '<span dir="ltr">%s</span></p>' % (
                          L("آدرس مینی‌اپ", "Mini App URL"),
                          esc(_mini_url)))
        body += _section_card(
            L("فروش و حالت فروش", "Sales & sell mode"), base, csrf,
            "sales", inner, en)

    elif tab == "pay" and sub in _gateways.GATEWAYS:
        inner = ('<input type="hidden" name="pay_part" '
                 'value="%s">' % sub)
        inner += _gateways_html(lang, settings.get("gateways")
                                or {}, only_ids=(sub,))
        body += _section_card(
            _gateways.GATEWAYS[sub][1] if en else _gateways.GATEWAYS[sub][0],
            base, csrf, "pay", inner, en)
    elif tab == "pay":
        inner = ('<p class="muted small">%s</p>' % L(
            "هر روش پرداخت جدا روشن/خاموش می‌شود؛ خریدار فقط روش "
            "فعال را می‌بیند و دکمه قدیمی روش غیرفعال رد می‌شود. "
            "می‌شود کارت‌به‌کارت را خاموش کرد و فقط درگاه ماند.",
            "Each payment method is switched separately; buyers "
            "only see enabled methods."))
        inner += _check("pay_card", L("کارت‌به‌کارت فعال باشد",
                                      "Card-to-card enabled"),
                        cfg.get("pay_card"))
        inner += ('<div class="grid2">%s%s</div>' % (
            _field(L("شماره کارت", "Card number"), "card_number",
                   grouped_card(settings["card_number"]),
                   kind="text", attrs='inputmode="numeric"'),
            _field(L("نام صاحب کارت", "Card holder"),
                   "card_holder", settings["card_holder"],
                   kind="text")))
        inner += _check("pay_wallet",
                        L("پرداخت از کیف پول فعال باشد",
                          "Pay from wallet enabled"),
                        cfg.get("pay_wallet"))
        inner += ('<div class="grid2">%s%s</div>' % (
            _field(L("حداقل شارژ کیف پول (تومان)",
                     "Min wallet charge (Toman)"),
                   "min_charge", cfg.get("min_charge") or 1000),
            _field(L("حداکثر شارژ کیف پول (تومان)",
                     "Max wallet charge (Toman)"),
                   "max_charge", cfg.get("max_charge") or 0)))
        inner += _field(
            L("مبلغ‌های آماده شارژ (با ویرگول)",
              "Preset charge amounts (comma separated)"),
            "charge_amounts",
            ",".join(str(a) for a in cfg.get("charge_amounts")
                     or []), kind="text")
        mode_opts = "".join(
            '<option value="%s"%s>%s</option>' % (
                value,
                " selected" if cfg.get("card_review_mode")
                == value else "", label)
            for value, label in (
                ("manual", L("با بررسی مدیر", "Manual review")),
                ("none", L("بدون بررسی", "No review")),
                ("auto", L("خودکار زمان‌دار", "Timed auto"))))
        inner += ('<label>%s</label><select '
                  'name="card_review_mode">%s</select>' % (
                      L("تأیید رسید کارت‌به‌کارت",
                        "Card receipt approval"), mode_opts))
        inner += ('<div class="grid2">%s%s</div>' % (
            _field(L("دقیقه تأیید خودکار رسید",
                     "Auto-approve after minutes"),
                   "card_auto_minutes",
                   cfg.get("card_auto_minutes") or 30,
                   attrs='min="1"'),
            _field(L("کش‌بک کارت (٪)", "Card cashback %"),
                   "card_cashback_percent",
                   cfg.get("card_cashback_percent") or 0,
                   attrs='min="0" max="100"')))
        inner += _check(
            "card_show_after_first",
            L("نمایش شماره کارت فقط بعد از اولین پرداخت موفق",
              "Show card only after first successful payment"),
            cfg.get("card_show_after_first"))
        inner += _gateways_summary_html(
            lang, settings.get("gateways") or {}, base)
        body += _section_card(
            L("روش‌های پرداخت و درگاه‌ها",
              "Payment methods & gateways"), base, csrf, "pay",
            inner, en)
        import gateways as gw
        _gw_cfg = settings.get("gateways") or {}
        test_rows = "".join(
            '<form method="post" action="%s" '
            'style="display:inline-block;margin:4px">%s'
            '<input type="hidden" name="section" value="pay">'
            '<button class="btn small ghost" type="submit" '
            'name="action" value="test_gateway:%s">🧪 %s %s'
            '</button></form>' % (
                base, master.csrf_field(csrf), gw_id,
                L("تست", "Test"), esc(label))
            for gw_id, (_fa, _en, _f) in gw.GATEWAYS.items()
            if (_gw_cfg.get(gw_id) or {}).get("enabled")
            for label in [_en if en else _fa]) or (
            '<p class="muted small">%s</p>' % L(
                "درگاه فعالی نیست؛ اول یک درگاه را از صفحهٔ "
                "خودش روشن کنید.",
                "No gateway is enabled yet; enable one from "
                "its own page first."))
        body += ('<div class="card"><h2>%s</h2>'
                 '<p class="muted small">%s</p>%s</div>' % (
                     L("تست درگاه", "Gateway test"),
                     L("لینک تست ۱٬۰۰۰ تومانی ساخته می‌شود "
                       "(ریالیت: حداقل ۵۰٬۰۰۰ تومان)؛ "
                       "پرداختش نکنید.",
                       "Creates a 1,000 Toman test link "
                       "(Rialit: its 50,000 Toman minimum); "
                       "do not pay it."), test_rows))

    elif tab == "plans":
        body += _offers_html(conn, lang, scope, base, csrf,
                             form_values=form_values,
                             form_target=form_target)
        body += _section_card(
            L("تغییر گروهی قیمت پلن‌ها", "Bulk plan price change"),
            base, csrf, "plans",
            '<p class="muted small">%s</p><div class="grid2">%s%s</div>' % (
                L("درصد مثبت یعنی گران‌تر، منفی یعنی ارزان‌تر؛ فقط "
                  "پلن‌های اشتراک همین ربات تغییر می‌کنند.",
                  "Positive percent raises prices, negative lowers; "
                  "only this bot's DNS plans change."),
                _field(L("درصد تغییر قیمت", "Price change percent"),
                       "bulk_percent", 0,
                       attrs='min="-90" max="500"'),
                _check("bulk_enabled_only",
                       L("فقط پلن‌های فعال", "Enabled plans only"),
                       True)), en)

    elif tab == "panel" and scope == MAIN:
        cap = int(settings["panel_sales_cap"] or 0)
        count = conn.execute(
            "SELECT COUNT(*) AS c FROM resellers WHERE enabled=1"
        ).fetchone()["c"]
        _active, _cap, _left = panel_cap_state(conn)
        inner = ('<p class="muted small">%s</p>' % L(
            ("%d پنل فعال است؛ سقف فروش %s و %s جای خالی "
             "مانده است." % (
                 _active, _cap if _cap else "نامحدود",
                 _left if _left is not None else "—")),
            "%d active panels." % _active))
        inner += ('<div class="grid2"><div><label>%s</label>%s</div>'
                  '%s</div>' % (
            L("سقف فروش پنل", "Panel sales cap"),
            master.cap_field_html(
                "panel_sales_cap", cap, lang, max_value=1000000),
            _field(L("وقتی چند جای خالی ماند هشدار بدهم؟ "
                     "(۰=فقط وقتی سقف پر شد)",
                     "Alert when this many slots remain "
                     "(0=only when full)"),
                   "cap_alert_remaining",
                   cfg.get("cap_alert_remaining", 5),
                   attrs='min="0"')))
        inner += ('<div><label>%s</label>%s</div>' % (
            L("سقف تعداد کاربر پنل‌های تازه (پنل‌های موجود "
              "سقف فعلی‌شان را نگه می‌دارند)",
              "User cap for new panels (existing panels keep "
              "their current cap)"),
            master.cap_field_html(
                "panel_max_users",
                int(settings.get("panel_max_users") or 0), lang,
                max_value=1000000)))
        inner += _field(
            L("حداقل موجودی کیف پول ربات برای ساخت پنل "
              "(تومان؛ هنگام ساخت از کیف پول ربات کم و به "
              "کیف پول پنل همان کاربر اضافه می‌شود)",
              "Min bot-wallet balance to create a panel "
              "(moved into the panel wallet)"),
            "panel_min_balance", panel_min_balance(conn))
        _payg = master.payg_prices(conn)
        inner += ('<p class="muted small">%s</p>' % L(
            "مدل‌های فروش پنل: Pay as you go (هزینهٔ ثابت و هر "
            "کاربر فعال دقیقه‌ای از کیف پول پنل کم می‌شود) و "
            "دستی (مدت/سقف کاربر/سقف حجم/قیمت ثابت). محصول‌ها "
            "از «پلن‌ها» با انتخاب نوع اضافه می‌شوند؛ سقف کاربر "
            "پنل تازهٔ Pay as you go از فیلد بالا تنظیم می‌شود و "
            "دستگاه هر کاربر ۱ تا ۵ است.",
            "Panel sales models: Pay as you go (fixed fee + per "
            "active user per minute from the panel wallet) and "
            "Manual (fixed duration/user/traffic caps and "
            "price). Products are added from Plans by picking "
            "the type first; the new Pay-as-you-go panel user "
            "cap is set above and each user can have 1 to 5 "
            "devices."))
        inner += ('<div class="grid2">%s%s</div>' % (
            _field(L("قیمت نمایشی دی‌ان‌اس کاربری (تومان)",
                     "Display DNS price (Toman)"),
                   "payg_display_dns_price",
                   _payg["display_dns_price"]),
            _field(L("هزینهٔ ثابت پنل در ساعت (تومان)",
                     "Fixed panel fee / hour (Toman)"),
                   "payg_fixed_hourly", _payg["fixed_hourly"])))
        inner += ('<div class="grid2">%s%s</div>' % (
            _field(L("هر کاربر فعال در ساعت (تومان)",
                     "Per active user / hour (Toman)"),
                   "payg_user_hourly", _payg["user_hourly"]),
            _field(L("حداقل شارژ کیف پول پنل (تومان)",
                     "Min panel-wallet charge (Toman)"),
                   "payg_min_charge", _payg["min_charge"],
                   attrs='min="1"')))
        inner += ('<p class="muted small">%s</p>' % L(
            "هر کاربر فعال در ماه: %s تومان "
            "(خودکار: ساعتی × ۲۴ × ۳۰)"
            % "{:,}".format(_payg["user_hourly"] * 24 * 30),
            "Each active user per month: %s Toman "
            "(automatic: hourly × 24 × 30)"
            % "{:,}".format(_payg["user_hourly"] * 24 * 30)))
        _dnm = settings.get("panel_default_node_mode") or "own"
        inner += (
            '<div><label>%s</label>'
            '<select name="panel_default_node_mode">'
            '<option value="own"%s>%s</option>'
            '<option value="master"%s>%s</option>'
            '</select></div>'
            '<p class="muted small">%s</p>' % (
                L("سرور پنل‌های تازه (خریدار انتخاب نمی‌کند)",
                  "Server for new panels (buyer never chooses)"),
                " selected" if _dnm != "master" else "",
                L("نود خودش", "Reseller's own node"),
                " selected" if _dnm == "master" else "",
                L("نودهای مستر", "Master nodes"),
                L("برای هر نماینده جدا هم از ویرایش نماینده "
                  "قابل تغییر است؛ در حالت نودهای مستر، "
                  "نودهای مجاز همان‌جا انتخاب می‌شوند.",
                  "Can be changed per reseller in the reseller "
                  "edit form; allowed master nodes are picked "
                  "there.")))
        body += _section_card(
            L("پنل نمایندگی و قیمت‌گذاری Pay as you go",
              "Reseller panel & Pay-as-you-go pricing"),
            base, csrf, "panel", inner, en)

    elif tab == "wallet":
        body += _wallet_html(conn, lang, scope, base, csrf)

    elif tab == "discount":
        camp = cfg.get("campaign") or {}
        inner = _check("campaign_enabled",
                       L("کمپین تخفیف زمان‌دار فعال باشد",
                         "Timed discount campaign enabled"),
                       camp.get("enabled"))
        inner += ('<div class="grid2">%s%s</div>' % (
            _field(L("درصد کمپین", "Campaign percent"),
                   "campaign_percent", camp.get("percent") or 0,
                   attrs='min="0" max="100"'),
            _field(L("مدت کمپین از الان (روز، ۰=بدون تغییر)",
                     "Campaign days from now (0=keep)"),
                   "campaign_days", 0)))
        inner += _field(L("عنوان کمپین", "Campaign title"),
                        "campaign_title", camp.get("title") or "",
                        kind="text")
        if camp.get("ends_at"):
            inner += ('<p class="muted small">%s: %s</p>' % (
                L("پایان کمپین", "Campaign ends"),
                esc(fmt_jalali_ts(camp["ends_at"], lang))))
        inner += ('<div class="grid2">%s%s</div>' % (
            _field(L("تخفیف خرید اول ٪ (۰=خاموش)",
                     "First-buy discount % (0=off)"),
                   "first_buy_percent",
                   cfg.get("first_buy_percent") or 0,
                   attrs='min="0" max="100"'),
            _field(L("درصد کمیسیون زیرمجموعه",
                     "Referral commission %"),
                   "referral_percent",
                   settings["referral_percent"],
                   attrs='min="0" max="100"')))
        body += _section_card(
            L("کمپین، تخفیف خرید اول و کمیسیون",
              "Campaign, first-buy & commission"), base, csrf,
            "discount", inner, en)
        body += _discounts_html(
            conn, lang, scope, base, csrf,
            mask_codes=(scope == MAIN and getattr(
                req, "admin_role", "admin") in
                ("viewer", "operator")))
        top = conn.execute(
            "SELECT referrer_id,COUNT(*) AS c FROM sales_bot_users "
            "WHERE scope=? AND referrer_id<>'' GROUP BY "
            "referrer_id ORDER BY c DESC LIMIT 10",
            (scope,)).fetchall()
        items = "".join(
            '<tr><td dir="ltr">%s</td><td>%d</td></tr>' % (
                esc(r["referrer_id"]), r["c"]) for r in top)
        body += ('<div class="card"><h2>%s</h2>'
                 '<table class="tbl">%s</table></div>' % (
                     L("برترین دعوت‌کننده‌ها", "Top referrers"),
                     items or '<tr><td class="muted">—</td></tr>'))

    elif tab == "tickets":
        body += _tickets_html(conn, lang, scope, base, csrf,
                              status=req.query.get("tstatus") or "")
        dept_rows = "".join(
            '<tr><td>%s</td><td><form method="post" action="%s">'
            '%s<input type="hidden" name="section" value="tickets">'
            '<input type="hidden" name="department" value="%s">'
            '<button class="btn small danger" name="action" '
            'value="dept_remove">%s</button></form></td></tr>' % (
                esc(department_label(dep, lang)), base,
                master.csrf_field(csrf), esc(dep),
                L("حذف", "Delete"))
            for dep in cfg.get("ticket_departments") or [])
        body += ('<div class="card"><h2>%s</h2>'
                 '<table class="tbl">%s</table></div>' % (
                     L("دپارتمان‌های تیکت", "Ticket departments"),
                     dept_rows))
        body += _section_card(
            L("افزودن دپارتمان", "Add department"), base, csrf,
            "tickets",
            _field(L("نام دپارتمان", "Department"),
                   "department", "", kind="text") +
            '<input type="hidden" name="action" '
            'value="dept_add">', en,
            save_label=L("افزودن", "Add"))

    elif tab == "texts":
        body += _texts_html(settings, cfg, base, csrf, en, scope)
    elif tab == "appearance":
        body += _appearance_html(settings, cfg, base, csrf, en, sub, scope)
    elif tab == "join":
        rows_html = ""
        for idx, channel in enumerate(cfg.get("join_channels")
                                      or []):
            rows_html += (
                '<tr><td>%s</td><td dir="ltr">%s</td><td>'
                '<form method="post" action="%s">%s'
                '<input type="hidden" name="section" value="join">'
                '<button class="btn small danger" type="submit" '
                'name="action" value="remove:%d">%s</button>'
                '</form></td></tr>' % (
                    esc(channel["title"]), esc(channel["chat"]),
                    base, master.csrf_field(csrf), idx,
                    L("حذف", "Delete")))
        inner = ('<p class="muted small">%s</p>'
                 '<table class="tbl">%s</table>' % (
                     L("خریدار قبل از خرید باید عضو این کانال‌ها "
                       "باشد؛ ربات باید در کانال ادمین باشد.",
                       "Buyers must join these channels before "
                       "buying; the bot must be a channel admin."),
                     rows_html or
                     '<tr><td class="muted">—</td></tr>'))
        inner += ('<div class="grid2">%s%s</div>' % (
            _field(L("آیدی کانال (مثل @mychannel)",
                     "Channel ID (e.g. @mychannel)"),
                   "join_chat", "", kind="text"),
            _field(L("عنوان کانال", "Channel title"), "join_title",
                   "", kind="text")))
        inner += _field(L("لینک عضویت (اختیاری)",
                          "Join link (optional)"), "join_link", "",
                        kind="text")
        body += ('<div class="card"><h2>%s</h2>'
                 '<form method="post" action="%s">%s'
                 '<input type="hidden" name="section" value="join">'
                 '%s<div class="form-foot">'
                 '<button class="btn ghost" type="submit" '
                 'name="action" value="test">%s</button>'
                 '<button class="btn" type="submit" name="action" '
                 'value="add">%s</button></div></form></div>' % (
                     L("جوین اجباری کانال", "Forced channel join"),
                     base, master.csrf_field(csrf), inner,
                     L("🧪 تست کانال‌ها", "🧪 Test channels"),
                     L("افزودن کانال", "Add channel")))

        rg = cfg.get("report_group") or {}
        topics = rg.get("topics") or {}
        body += _section_card(
            L("گروه گزارش و تاپیک‌ها", "Report group & topics"),
            base, csrf, "join",
            _field(L("آیدی عددی گروه گزارش",
                     "Report group chat ID"), "report_chat",
                   rg.get("chat") or "", kind="text") +
            '<div class="grid2">%s%s</div>' % (
                _field(L("تاپیک خرید", "Purchase topic"),
                       "topic_purchase", topics.get("purchase", 0)),
                _field(L("تاپیک تیکت", "Ticket topic"),
                       "topic_ticket", topics.get("ticket", 0))) +
            _field(L("تاپیک خطا", "Error topic"), "topic_error",
                   topics.get("error", 0)) +
            '<input type="hidden" name="action" '
            'value="report_group">', en)
    elif tab == "bcast":
        audience_opts = ('<option value="dns">%s</option>'
                         '<option value="all">%s</option>' % (
                             L("خریدارهای اشتراک",
                               "Subscription buyers"),
                             L("همه کاربران ربات", "All bot users")))
        if scope == MAIN:
            audience_opts += '<option value="panel">%s</option>' \
                % L("نماینده‌ها", "Resellers")
        inner = ('<label>%s</label><select name="audience">%s'
                 '</select>' % (L("گیرنده‌ها", "Audience"),
                                audience_opts))
        inner += ('<label>%s</label><textarea '
                  'name="broadcast_text" rows="3" '
                  'maxlength="3000"></textarea>'
                  % L("متن پیام", "Message"))
        inner += _field(L("ارسال با تأخیر (ساعت، برای زمان‌بندی)",
                          "Delay hours (for scheduling)"),
                        "delay_hours", 0)
        body += ('<div class="card"><h2>%s</h2>'
                 '<form method="post" action="%s">%s'
                 '<input type="hidden" name="section" value="bcast">'
                 '%s<div class="form-foot">'
                 '<button class="btn ghost" type="submit" '
                 'name="action" value="schedule">%s</button>'
                 '<button class="btn" type="submit" name="action" '
                 'value="send">%s</button></div></form></div>' % (
                     L("پیام همگانی", "Broadcast"), base,
                     master.csrf_field(csrf), inner,
                     L("🗓 زمان‌بندی", "🗓 Schedule"),
                     L("ارسال الان", "Send now")))
        # Round 78: pending first, all of them up to the cap
        # (was a mixed LIMIT 10: a pending message past the
        # tenth row was invisible and uncancellable), then the
        # most recent sent ones for history.
        scheduled = conn.execute(
            "SELECT * FROM sales_scheduled_broadcasts WHERE "
            "scope=? AND sent_at IS NULL "
            "ORDER BY send_at,id LIMIT ?",
            (scope, MAX_PENDING_SCHEDULED)).fetchall()
        scheduled += conn.execute(
            "SELECT * FROM sales_scheduled_broadcasts WHERE "
            "scope=? AND sent_at IS NOT NULL "
            "ORDER BY send_at DESC LIMIT 10",
            (scope,)).fetchall()
        items = ""
        for row in scheduled:
            items += (
                '<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td>'
                '<td>%s</td></tr>' % (
                    esc(fmt_jalali_ts(row["send_at"], lang)),
                    esc({"dns": L("خریدارهای اشتراک",
                                   "Subscription buyers"),
                          "all": L("همه کاربران ربات",
                                   "All bot users"),
                          "panel": L("نماینده‌ها",
                                     "Resellers")}.get(
                              row["audience"], row["audience"])),
                    esc(row["text"][:80]),
                    esc(L("ارسال شد (%d)" % row["sent_count"],
                          "sent (%d)" % row["sent_count"])
                        if row["sent_at"] else
                        L("در انتظار (تا حالا %d ارسال شده)"
                          % row["sent_count"],
                          "pending (%d sent so far)"
                          % row["sent_count"])
                        if row["sent_count"] else
                        L("در انتظار", "pending")),
                    ('<form method="post" action="%s">%s'
                     '<input type="hidden" name="section" '
                     'value="bcast"><button class="btn small '
                     'danger" type="submit" name="action" '
                     'value="cancel:%s">%s</button></form>' % (
                         base, master.csrf_field(csrf), row["id"],
                         L("لغو", "Cancel")))
                    if not row["sent_at"] else ""))
        body += ('<div class="card"><h2>%s</h2>'
                 '<div class="table-wrap"><table '
                 'class="responsive"><tbody>%s</tbody></table>'
                 '</div></div>' % (
                     L("پیام‌های زمان‌بندی‌شده",
                       "Scheduled broadcasts"),
                     items or '<tr><td class="muted">—</td></tr>'))

    elif tab == "stats":
        body += _dashboard_html(app, conn, lang, scope)
        now = app.now()
        bounds = tehran_period_bounds(now)
        rows_html = ""
        for label, since, until in (
                (L("کل", "All"), 0, now),
                (L("ساعت اخیر", "Last hour"), now - 3600, now),
                (L("امروز", "Today"), bounds["today"], now),
                (L("دیروز", "Yesterday"), bounds["yesterday"],
                 bounds["today"] - 1),
                (L("ماه فعلی", "This month"), bounds["month"], now),
                (L("ماه قبل", "Last month"), bounds["prev_month"],
                 bounds["month"] - 1)):
            st = stats_range(conn, scope, since, until)
            rows_html += (
                '<tr><td>%s</td><td>%d</td><td>%d</td><td>%d</td>'
                '<td>%d</td><td>%s</td><td>%d (%s%s)</td>'
                '<td>%s%s</td><td>%s</td><td>%s</td></tr>' % (
                    esc(label), st["users"], st["buyers"],
                    st["trials"], st["sales"],
                    esc(fmt_price(st["revenue"], lang)),
                    st["renewals"], st["renew_percent"],
                    "%" if en else "٪",
                    st["conversion_percent"],
                    "%" if en else "٪",
                    esc(fmt_price(st["avg_purchase"], lang)),
                    esc(fmt_price(st["forecast_month"], lang))))
        inner = ('<div class="table-wrap"><table '
                 'class="responsive"><thead><tr><th>%s</th>'
                 '<th>%s</th><th>%s</th><th>%s</th><th>%s</th>'
                 '<th>%s</th><th>%s</th><th>%s</th><th>%s</th>'
                 '<th>%s</th></tr></thead><tbody>%s</tbody>'
                 '</table></div>' % (
                     L("بازه", "Period"), L("کاربر", "Users"),
                     L("خریدار", "Buyers"), L("تست", "Trials"),
                     L("فروش", "Sales"), L("درآمد", "Revenue"),
                     L("تمدید", "Renewals"),
                     L("نرخ تبدیل", "Conversion"),
                     L("میانگین خرید", "Avg purchase"),
                     L("پیش‌بینی ماه", "Forecast"), rows_html))
        inner += _check("daily_report",
                        L("گزارش روزانه فروش به ادمین‌ها",
                          "Daily sales report to admins"),
                        cfg.get("daily_report"))
        inner += ('<p><a class="btn ghost" href="%s/export.csv">'
                  '⬇️ %s</a></p>' % (
                      base, L("خروجی اکسل/CSV فروش و سفارش‌ها",
                              "Excel/CSV export")))
        body += ('<div class="card"><h2>%s</h2>'
                 '<form method="post" action="%s">%s'
                 '<input type="hidden" name="section" '
                 'value="stats">%s<div class="form-foot">'
                 '<button class="btn ghost" type="submit" '
                 'name="action" value="report_now">%s</button>'
                 '<button class="btn" type="submit">%s</button>'
                 '</div></form></div>' % (
                     L("آمار و گزارش روزانه", "Stats & daily report"),
                     base, master.csrf_field(csrf), inner,
                     L("📤 ارسال گزارش الان", "📤 Send report now"),
                     L("ذخیره", "Save")))
        body += _orders_html(app, conn, lang, scope, base, csrf,
                             req)

    elif tab == "users":
        query = (req.query.get("q") or "").strip()
        ufilter = req.query.get("ufilter") or "all"
        buyers = search_buyers(conn, scope, query, limit=30) \
            if query else filtered_buyers(
                conn, scope, ufilter, limit=30)
        items = ""
        for row in buyers:
            _uid = row["telegram_user_id"]
            _subs = conn.execute(
                "SELECT COUNT(*) AS c FROM node_users WHERE "
                "telegram_user_id=? AND reseller_id=?",
                (_uid, "" if scope == MAIN else scope)).fetchone()["c"]
            _ord = conn.execute(
                "SELECT COUNT(*) AS c,COALESCE(SUM(price),0) AS rev "
                "FROM sales_orders WHERE owner=? AND "
                "telegram_user_id=? AND status='approved'",
                (scope, _uid)).fetchone()
            items += (
                '<tr><td dir="ltr">%s</td><td>%s</td><td>%s</td>'
                '<td>%s</td><td>'
                '<form method="post" action="%s?tab=users">%s'
                '<input type="hidden" name="section" value="users">'
                '<input type="hidden" name="target" value="%s">'
                '<button class="btn small %s" type="submit" '
                'name="action" value="%s">%s</button></form>'
                '</td></tr>' % (
                    esc(row["telegram_user_id"]),
                    esc("@" + row["username"]
                        if row["username"] else "—"),
                    esc(fmt_price(row["balance"], lang)),
                    esc(L("بن شده", "banned") if row["blocked"]
                        else L("فعال", "active")) +
                    ('<span class="sub">%s: %d · %s: %d · %s: %s</span>'
                     % (L("اشتراک", "Subs"), _subs,
                        L("خرید", "Orders"), _ord["c"],
                        L("خرج‌کرده", "Spent"),
                        esc(fmt_price(_ord["rev"], lang)))),
                    base, master.csrf_field(csrf),
                    esc(row["telegram_user_id"]),
                    "" if row["blocked"] else "danger",
                    "unban" if row["blocked"] else "ban",
                    L("رفع بن", "Unban") if row["blocked"]
                    else L("بن خریدار", "Ban buyer")))
        body += (
            '<div class="card"><h2>%s</h2>'
            '<form class="toolbar" method="get" action="%s">'
            '<input type="hidden" name="tab" value="users">'
            '<span class="search">%s<input type="text" name="q" '
            'value="%s" placeholder="%s"></span>'
            '<button class="btn ghost" type="submit">%s</button>'
            '</form><p class="muted small">%s</p>'
            '<div class="table-wrap"><table '
            'class="responsive"><thead><tr><th>Telegram ID</th>'
            '<th>%s</th><th>%s</th><th>%s</th><th></th></tr>'
            '</thead><tbody>%s</tbody></table></div></div>' % (
                L("کاربران ربات", "Bot users"), base,
                master.icon("search"), esc(query),
                L("جست‌وجوی آیدی/یوزرنیم…", "Search ID/username…"),
                L("جست‌وجو", "Search"),
                " · ".join(
                    '<a href="%s?tab=users&ufilter=%s">%s</a>' % (
                        base, key, L(fa, en))
                    for key, fa, en in (
                        ("all", "کل", "All"),
                        ("balance", "دارای موجودی", "Balance"),
                        ("referral", "زیرمجموعه‌دار", "Referrers"),
                        ("active_sub", "اشتراک فعال", "Active sub"),
                        ("reseller", "نماینده", "Resellers"))),
                L("یوزرنیم", "Username"),
                L("کیف پول", "Wallet"), L("وضعیت", "Status"),
                items or '<tr><td class="muted">—</td></tr>'))
        if query:
            orders = search_orders(conn, scope, query, limit=20)
            o_items = "".join(
                '<tr><td><b class="mono">%s</b></td><td>%s</td>'
                '<td>%s</td><td>%s</td></tr>' % (
                    esc(order_code(o["id"])),
                    esc(o["offer_title"] or o["kind"]),
                    esc(fmt_price(o["price"], lang)),
                    esc(master.order_status_label(
                        o["status"], lang))) for o in orders)
            body += ('<div class="card"><h2>%s</h2>'
                     '<div class="table-wrap"><table '
                     'class="responsive"><tbody>%s</tbody></table>'
                     '</div></div>' % (
                         L("سفارش‌های پیدا‌شده", "Matching orders"),
                         o_items or
                         '<tr><td class="muted">—</td></tr>'))

        body += _section_card(
            L("عملیات همگانی", "Bulk actions"), base, csrf,
            "users",
            ('<label>%s</label><select name="bulk_mode">%s'
             '</select><input type="hidden" name="bulk_batch" '
             'value="%s">' % (
                 L("حالت شارژ همگانی", "Bulk charge mode"),
                 "".join(
                     '<option value="%s">%s</option>' % (v, L(f, e))
                     for v, f, e in (
                         ("smart",
                          "هوشمند: پنل‌دار ← کیف پول پنل، "
                          "بقیه ← کیف پول ربات",
                          "Smart: panel owners to panel wallet, "
                          "others to bot wallet"),
                         ("panel",
                          "فقط کیف پول پنل پنل‌دارها",
                          "Panel wallet of panel owners only"),
                         ("bot", "کیف پول ربات همه کاربران",
                          "Bot wallet of all users"))
                     if scope == MAIN or v == "bot"),
                 uuid.uuid4().hex)) +
            '<div class="grid2">%s%s</div>' % (
                _field(L("شارژ همگانی هر کاربر (تومان)",
                         "Bulk charge per user"),
                       "bulk_amount", 0),
                _field(L("تمدید همگانی DNS (روز)",
                         "Bulk DNS extension days"),
                       "bulk_days", 0)) +
            _check("confirm_bulk",
                   L("تأیید عملیات همگانی", "Confirm bulk action"),
                   False) +
            '<div class="form-foot">'
            '<button class="btn ghost" type="submit" '
            'name="action" value="bulk_charge">%s</button>'
            '<button class="btn" type="submit" name="action" '
            'value="bulk_extend">%s</button></div>' % (
                L("شارژ همگانی", "Bulk charge"),
                L("تمدید همگانی", "Bulk extend")), en)
    elif tab == "admins":
        items = ('<tr><td dir="ltr">%s</td><td>%s</td><td></td>'
                 '</tr>' % (esc(settings["admin_id"] or "—"),
                            L("ادمین اصلی", "Primary admin")))
        for extra in extra_admin_ids(conn, scope):
            items += (
                '<tr><td dir="ltr">%s</td><td>%s</td><td>'
                '<form method="post" action="%s">%s'
                '<input type="hidden" name="section" '
                'value="admins"><button class="btn small danger" '
                'type="submit" name="action" value="remove:%s">'
                '%s</button></form></td></tr>' % (
                    esc(extra), L("ادمین", "Admin"), base,
                    master.csrf_field(csrf), esc(extra),
                    L("حذف", "Delete")))
        inner = ('<p class="muted small">%s</p>'
                 '<table class="tbl">%s</table>' % (
                     L("همه ادمین‌ها سفارش و تیکت را می‌گیرند و "
                       "مدیریت داخل ربات را دارند؛ بکاپ و مدیریت "
                       "ادمین‌ها فقط با ادمین اصلی است.",
                       "All admins get order/ticket alerts and "
                       "in-bot management."),
                     items))
        inner += _field(L("آیدی عددی ادمین جدید",
                          "New admin Telegram ID"), "admin_id", "",
                        kind="text", attrs='inputmode="numeric"')
        body += ('<div class="card"><h2>%s</h2>'
                 '<form method="post" action="%s">%s'
                 '<input type="hidden" name="section" '
                 'value="admins">%s<div class="form-foot">'
                 '<button class="btn" type="submit" name="action" '
                 'value="add">%s</button></div></form></div>' % (
                     L("ادمین‌های ربات", "Bot admins"), base,
                     master.csrf_field(csrf), inner,
                     L("افزودن ادمین", "Add admin")))

    elif tab == "tools":
        inner = ('<p><a class="btn ghost" '
                 'href="%s/backup.json">💾 %s</a></p>' % (
                     base,
                     L("بکاپ تنظیمات ربات",
                       "Bot settings backup")))
        inner += ('<p class="muted small">%s</p>' % L(
            "بکاپ شامل تنظیمات، پلن‌ها، کدهای تخفیف و ادمین‌هاست؛ "
            "توکن ربات و مرچنت درگاه در آن نیست.",
            "Backup covers settings, plans, discounts and "
            "admins; no bot token or gateway secrets."))
        inner += ('<label>%s</label>'
                  '<input type="file" id="backup-file" '
                  'accept=".json,application/json">'
                  '<input type="hidden" name="backup_json" '
                  'id="backup-json" value="">'
                  '<p class="muted small" id="backup-name">%s</p>'
                  '<script>document.getElementById('
                  "'backup-file').addEventListener('change',"
                  'function(){var f=this.files[0];if(!f)return;'
                  'if(f.size>2*1024*1024){alert('
                  "'فایل بکاپ حداکثر ۲ مگابایت باشد.');"
                  'this.value="";return}'
                  'var r=new FileReader();r.onload=function(){'
                  'document.getElementById('
                  "'backup-json').value=r.result;"
                  'document.getElementById('
                  "'backup-name').textContent="
                  "'فایل انتخاب شد: '+f.name};"
                  'r.readAsText(f)});</script>' % (
                      L("فایل بکاپ برای برگرداندن",
                        "Backup file to restore"),
                      L("همان فایلی را انتخاب کنید که با دکمه "
                        "«بکاپ تنظیمات ربات» دانلود کرده‌اید؛ "
                        "متن خام لازم نیست.",
                        "Pick the file downloaded with the "
                        "backup button; no raw text needed.")))
        inner += _check(
            "confirm_restore",
            L("تأیید می‌کنم تنظیمات و پلن‌های فعلی با بکاپ "
              "جایگزین شود (سفارش و کیف پول دست نمی‌خورد)",
              "Replace current settings/plans with the backup"),
            False)
        body += ('<div class="card"><h2>%s</h2>'
                 '<form method="post" action="%s">%s'
                 '<input type="hidden" name="section" '
                 'value="tools">%s<div class="form-foot">'
                 '<button class="btn ghost" type="submit" '
                 'name="action" value="conn_test">%s</button>'
                 '<button class="btn" type="submit" name="action" '
                 'value="restore">%s</button></div></form></div>' % (
                     L("بکاپ و برگرداندن",
                       "Backup & restore"), base,
                     master.csrf_field(csrf), inner,
                     L("🧪 تست اتصال ربات", "🧪 Test bot connection"),
                     L("♻️ برگرداندن بکاپ", "♻️ Restore backup")))
        log_items = "".join(
            '<tr><td>%s</td><td dir="ltr">%s</td><td>%s</td>'
            '<td>%s</td></tr>' % (
                esc(fmt_jalali_ts(r["created_at"], lang)),
                esc(r["actor"]), esc(r["action"]),
                esc(r["detail"]))
            for r in conn.execute(
                "SELECT * FROM sales_admin_log WHERE scope=? "
                "ORDER BY created_at DESC, id DESC LIMIT 50",
                (scope,)).fetchall())
        body += ('<div class="card"><h2>%s</h2>'
                 '<div class="table-wrap"><table '
                 'class="responsive"><tbody>%s</tbody></table>'
                 '</div></div>' % (
                     L("لاگ کارهای ادمین‌ها", "Admin action log"),
                     log_items or
                     '<tr><td class="muted">—</td></tr>'))

    # Unsaved form values survive tab/sub switches and error
    # redirects (sessionStorage, this browser tab only).
    # Passwords, files, CSRF and image payloads are never
    # stored; a successful save clears the draft.
    body += """<script>(function(){
var q=new URLSearchParams(location.search);
var base='rmd-sales-draft:'+location.pathname+':'+
 (q.get('tab')||'sales')+':'+(q.get('sub')||'');
function key(f){var s=f.querySelector('[name=section]');
 return base+':'+(f.getAttribute('action')||'')+':'+
 (s?s.value:'');}
function fields(f){return Array.prototype.slice.call(
 f.querySelectorAll('input,select,textarea')).filter(
 function(el){return el.name&&el.type!=='password'&&
 el.type!=='file'&&el.type!=='hidden'&&el.type!=='submit'&&
 el.name!=='csrf_token'&&el.name.indexOf('banner_data')!==0&&
 el.name!=='backup_json';});}
if(q.get('msg')==='sales_saved'||q.get('note_text')){
 try{Object.keys(sessionStorage).forEach(function(k){
  if(k.indexOf(base+':')===0)
   sessionStorage.removeItem(k);});}catch(e){}}
document.querySelectorAll('form').forEach(function(f){
 var k=key(f),draft=null;
 try{draft=JSON.parse(sessionStorage.getItem(k)||'null');}
 catch(e){}
 if(draft){fields(f).forEach(function(el){
  if(!(el.name in draft))return;var v=draft[el.name];
  if(el.type==='checkbox'||el.type==='radio')
   el.checked=Array.isArray(v)?v.indexOf(el.value)>=0:v===el.value;
  else if(el.multiple&&Array.isArray(v))
   Array.prototype.forEach.call(el.options,function(o){
    o.selected=v.indexOf(o.value)>=0;});
  else el.value=v;
  el.dispatchEvent(new Event('change',{bubbles:true}));});}
 function save(){var out={};fields(f).forEach(function(el){
   if(el.type==='checkbox'||el.type==='radio'){
    out[el.name]=out[el.name]||[];
    if(el.checked)out[el.name].push(el.value);}
   else if(el.multiple)out[el.name]=
    Array.prototype.filter.call(el.options,function(o){
     return o.selected;}).map(function(o){return o.value;});
   else out[el.name]=el.value;});
  try{sessionStorage.setItem(k,JSON.stringify(out));}
  catch(e){}}
 f.addEventListener('input',save);
 f.addEventListener('change',save);});
})();</script>"""
    title = L("پنل تحت وب ربات", "Bot web panel")
    if scope == MAIN:
        return master.respond(req, status, master.page(
            req, title, body, authed=True, csrf=csrf))
    return master.respond(req, status, master.reseller_page(
        req, reseller, title, body, csrf=csrf))


def handle_admin_sales(app, req, conn):
    if req.method == "POST":
        form = req.form
        if form.get("section") or form.get("wallet_form") or \
                form.get("broadcast_form") or \
                form.get("gateways_form"):
            return _handle_sales_section_post(
                app, req, conn, MAIN, "/admin/sales")
        return _legacy_sales_post(app, req, conn, MAIN,
                                  "/admin/sales")
    return _render_sales_page(app, req, conn, MAIN, "/admin/sales")


def handle_reseller_sales(app, req, conn, reseller):
    if req.method == "POST":
        form = req.form
        if form.get("section") or form.get("wallet_form") or \
                form.get("broadcast_form"):
            return _handle_sales_section_post(
                app, req, conn, reseller["id"], "/reseller/sales",
                reseller)
        return _legacy_sales_post(app, req, conn, reseller["id"],
                                  "/reseller/sales", reseller)
    return _render_sales_page(app, req, conn, reseller["id"],
                              "/reseller/sales", reseller)
